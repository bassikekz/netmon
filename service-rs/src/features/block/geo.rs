//! Страна и владелец (AS) IP-адреса — офлайн, по базе iptoasn.com (раз в неделю).
//! База — SQLite (data/geo.db, формат прежней службы), в памяти только кэш последних запросов.
//! Ваши адреса никуда не отправляются: скачивается общий файл целиком, поиск локальный.
use crate::l10n::tl;

use crate::store::now;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

pub const URL: &str = "https://iptoasn.com/data/ip2asn-combined.tsv.gz";
pub const REFRESH: f64 = 7.0 * 86400.0;
const CACHE: usize = 8192;

const COUNTRIES: &[(&str, &str)] = &[
    ("RU", "Россия"), ("KZ", "Казахстан"), ("UA", "Украина"), ("BY", "Беларусь"), ("UZ", "Узбекистан"),
    ("KG", "Киргизия"), ("TJ", "Таджикистан"), ("TM", "Туркменистан"), ("AZ", "Азербайджан"),
    ("AM", "Армения"), ("GE", "Грузия"), ("MD", "Молдова"), ("LT", "Литва"), ("LV", "Латвия"),
    ("EE", "Эстония"), ("US", "США"), ("CA", "Канада"), ("MX", "Мексика"), ("BR", "Бразилия"),
    ("AR", "Аргентина"), ("GB", "Великобритания"), ("IE", "Ирландия"), ("DE", "Германия"),
    ("FR", "Франция"), ("NL", "Нидерланды"), ("BE", "Бельгия"), ("LU", "Люксембург"), ("CH", "Швейцария"),
    ("AT", "Австрия"), ("IT", "Италия"), ("ES", "Испания"), ("PT", "Португалия"), ("PL", "Польша"),
    ("CZ", "Чехия"), ("SK", "Словакия"), ("HU", "Венгрия"), ("RO", "Румыния"), ("BG", "Болгария"),
    ("RS", "Сербия"), ("HR", "Хорватия"), ("SI", "Словения"), ("GR", "Греция"), ("TR", "Турция"),
    ("CY", "Кипр"), ("SE", "Швеция"), ("NO", "Норвегия"), ("FI", "Финляндия"), ("DK", "Дания"),
    ("IS", "Исландия"), ("IL", "Израиль"), ("AE", "ОАЭ"), ("SA", "Саудовская Аравия"), ("IR", "Иран"),
    ("IQ", "Ирак"), ("IN", "Индия"), ("PK", "Пакистан"), ("CN", "Китай"), ("HK", "Гонконг"),
    ("TW", "Тайвань"), ("JP", "Япония"), ("KR", "Южная Корея"), ("KP", "КНДР"), ("SG", "Сингапур"),
    ("MY", "Малайзия"), ("TH", "Таиланд"), ("VN", "Вьетнам"), ("ID", "Индонезия"), ("PH", "Филиппины"),
    ("AU", "Австралия"), ("NZ", "Новая Зеландия"), ("ZA", "ЮАР"), ("EG", "Египет"), ("NG", "Нигерия"),
    ("SC", "Сейшелы"), ("PA", "Панама"), ("BZ", "Белиз"), ("VG", "Брит. Виргинские о-ва"), ("MN", "Монголия"),
];

pub fn country_name(cc: &str) -> String {
    COUNTRIES.iter().find(|c| c.0 == cc).map(|c| tl(c.1).to_string()).unwrap_or_else(|| cc.to_string())
}

/// Флаг-эмодзи по коду страны.
pub fn flag(cc: &str) -> String {
    if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_alphabetic()) {
        return String::new();
    }
    cc.to_ascii_uppercase().bytes().filter_map(|b| char::from_u32(0x1F1E6 + (b - b'A') as u32)).collect()
}

/// Единый ключ для v4 и v6: 32 hex-символа (v4 — как ::ffff:a.b.c.d).
pub fn key(ip: &str) -> Option<String> {
    let a: IpAddr = ip.trim().parse().ok()?;
    let v6 = match a {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    };
    Some(format!("{:032x}", u128::from(v6)))
}

/// Строка ip2asn: начало, конец, AS, страна, владелец -> запись базы (AS 0 — «не маршрутизируется» — пропуск).
pub fn parse_line(line: &str) -> Option<(String, String, i64, String, String)> {
    let p: Vec<&str> = line.trim_end_matches(['\n', '\r']).split('\t').collect();
    if p.len() < 5 || p[2] == "0" {
        return None;
    }
    Some((key(p[0])?, key(p[1])?, p[2].parse().ok()?, p[3].to_string(), p[4].chars().take(80).collect()))
}

pub struct Geo {
    path: PathBuf,
    db: Mutex<Option<Connection>>,
    pub updated: Mutex<Option<f64>>,
    pub error: Mutex<Option<String>>,
    cache: Mutex<HashMap<String, Value>>,
    busy: Mutex<()>,
}

impl Geo {
    pub fn new(data_dir: &std::path::Path) -> Self {
        let g = Geo { path: data_dir.join("geo.db"), db: Mutex::new(None), updated: Mutex::new(None),
            error: Mutex::new(None), cache: Mutex::new(HashMap::new()), busy: Mutex::new(()) };
        if g.path.exists() {
            g.open();
        }
        g
    }

    fn open(&self) {
        let Ok(db) = Connection::open(&self.path) else { return };
        let Ok(upd) = db.query_row("SELECT v FROM meta WHERE k='updated'", [], |r| r.get::<_, String>(0)).optional()
        else { return };
        *self.updated.lock().unwrap() = upd.and_then(|s| s.parse().ok());
        *self.db.lock().unwrap() = Some(db);
        self.cache.lock().unwrap().clear();
    }

    pub fn stale(&self) -> bool {
        self.updated.lock().unwrap().is_none_or(|u| now() - u > REFRESH)
    }

    pub fn update(&self) -> Result<(), String> {
        let Ok(_g) = self.busy.try_lock() else { return Ok(()) };
        let gz = self.path.with_extension("db.gz");
        {
            let r = super::intel::agent(300).get(URL).call().map_err(|e| e.to_string())?;
            let mut f = std::fs::File::create(&gz).map_err(|e| e.to_string())?;
            std::io::copy(&mut r.into_reader(), &mut f).map_err(|e| e.to_string())?;
        }
        let f = std::fs::File::open(&gz).map_err(|e| e.to_string())?;
        let res = self.build(flate2::read::MultiGzDecoder::new(f), 1000);
        let _ = std::fs::remove_file(&gz);
        res
    }

    /// Собрать базу из распакованного TSV (min — меньше записей считается испорченным файлом).
    pub fn build(&self, src: impl Read, min: usize) -> Result<(), String> {
        let tmp = self.path.with_extension("db.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut db = Connection::open(&tmp).map_err(|e| e.to_string())?;
        db.execute_batch("PRAGMA journal_mode=OFF;
            CREATE TABLE r(start TEXT PRIMARY KEY, end TEXT, asn INT, cc TEXT, name TEXT) WITHOUT ROWID;
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);").map_err(|e| e.to_string())?;
        let mut n = 0usize;
        {
            let tx = db.transaction().map_err(|e| e.to_string())?;
            {
                let mut st = tx.prepare("INSERT OR REPLACE INTO r VALUES(?,?,?,?,?)").map_err(|e| e.to_string())?;
                for line in std::io::BufReader::new(src).lines() {
                    let line = line.map_err(|e| e.to_string())?;
                    let Some((s, e, asn, cc, name)) = parse_line(&line) else { continue };
                    st.execute(params![s, e, asn, cc, name]).map_err(|e| e.to_string())?;
                    n += 1;
                }
            }
            if n < min {
                return Err(tr!("в файле слишком мало записей ({})", n));
            }
            tx.execute("INSERT INTO meta VALUES('updated', ?)", params![now().to_string()]).map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
        }
        drop(db);
        *self.db.lock().unwrap() = None;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        self.open();
        Ok(())
    }

    /// {"cc","country","flag","asn","as"} или null.
    pub fn lookup(&self, ip: &str) -> Value {
        if let Some(v) = self.cache.lock().unwrap().get(ip) {
            return v.clone();
        }
        let v = self.lookup_db(ip).unwrap_or(Value::Null);
        let mut c = self.cache.lock().unwrap();
        if c.len() >= CACHE {
            c.clear();
        }
        c.insert(ip.to_string(), v.clone());
        v
    }

    fn lookup_db(&self, ip: &str) -> Option<Value> {
        let k = key(ip)?;
        let g = self.db.lock().unwrap();
        let db = g.as_ref()?;
        let (end, asn, cc, name): (String, i64, String, String) = db.query_row(
            "SELECT end, asn, cc, name FROM r WHERE start <= ? ORDER BY start DESC LIMIT 1", params![k],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default()))).ok()?;
        if end < k {
            return None;
        }
        let cc = (!cc.is_empty() && cc != "None").then_some(cc);
        let name = (name != "Not routed").then_some(name);
        Some(json!({"cc": cc, "country": cc.as_deref().map(country_name), "flag": flag(cc.as_deref().unwrap_or("")),
            "asn": asn, "as": name}))
    }

    pub fn status(&self, enabled: bool) -> Value {
        json!({"enabled": enabled, "updated": *self.updated.lock().unwrap(), "error": *self.error.lock().unwrap(),
            "ready": self.db.lock().unwrap().is_some()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn keys_and_flags() {
        assert_eq!(key("1.2.3.4").unwrap(), "00000000000000000000ffff01020304");
        assert_eq!(key("2001:db8::1").unwrap(), "20010db8000000000000000000000001");
        assert_eq!(flag("de"), "🇩🇪");
        assert_eq!(flag("ZZZ"), "");
        assert_eq!(country_name("RU"), "Россия");
        assert_eq!(country_name("XX"), "XX");
        assert!(parse_line("1.0.0.0\t1.0.0.255\t0\tNone\tNot routed").is_none());
    }

    #[test]
    fn build_from_gzip_and_lookup() {
        let dir = std::env::temp_dir().join(format!("netmon-geo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut tsv = String::new();
        for i in 0..1100u32 {
            let b = (i >> 8) as u8 + 10;
            let c = (i & 0xff) as u8;
            tsv += &format!("{b}.{c}.0.0\t{b}.{c}.255.255\t{}\tDE\tTEST-AS-{i}\n", 64500 + i);
        }
        tsv += "2a00::\t2a00:ffff:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET\n";
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(tsv.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let g = Geo::new(&dir);
        assert!(g.lookup("10.0.1.1").is_null());
        g.build(flate2::read::MultiGzDecoder::new(&gz[..]), 1000).unwrap();
        let r = g.lookup("10.5.7.7");
        assert_eq!(r["cc"], "DE");
        assert_eq!(r["country"], "Германия");
        assert_eq!(r["asn"], 64505);
        assert_eq!(r["as"], "TEST-AS-5");
        assert_eq!(g.lookup("2a00:1450::1")["as"], "CLOUDFLARENET");
        assert!(g.lookup("200.1.1.1").is_null());
        assert!(g.status(true)["ready"] == true);
        // мало записей — ошибка, старая база остаётся
        assert!(g.build(&b"1.0.0.0\t1.0.0.255\t13335\tUS\tX\n"[..], 1000).is_err());
        assert_eq!(Geo::new(&dir).lookup("10.5.7.7")["asn"], 64505);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
