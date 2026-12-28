//! Самообновление с GitHub Releases.
//!
//! Служба работает от root, поэтому обновление — это код, который получит root. Правила:
//! - адрес репозитория и открытый ключ Ed25519 вшиваются при сборке в CI (`NETMON_REPO`,
//!   `NETMON_UPDATE_PUBKEY`); у сборки без ключа (собрана локально) обновление выключено;
//! - `latest.json` релиза подписан закрытым ключом из секретов GitHub; подпись проверяется
//!   до разбора, в манифесте — sha256 каждого файла; файлы скачиваются только из релизов
//!   этого же репозитория; версия только выше текущей (откат на старую уязвимую — нельзя);
//! - перед заменой новая служба запускается с `version` и должна назвать ожидаемую версию;
//! - замена атомарная (rename), прежние файлы остаются как `.old`; если новая версия трижды
//!   не продержалась 90 секунд, при следующем запуске возвращаются старые файлы, а эта версия
//!   больше не ставится.
//!
//! Обновляются служба, окно и значок (если они установлены рядом). Linux: systemd перезапускает
//! службу (Restart=always). Windows: перезапуск задания Планировщика.
use crate::l10n::tl;

use super::{ApiResult, Feature, Qs};
use crate::engine::Engine;
use crate::store::now;
use crate::sys::SourceStatus;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Версия этой сборки: из тега релиза (CI) или из Cargo.toml.
pub fn version() -> &'static str {
    option_env!("NETMON_VERSION").filter(|v| !v.is_empty()).unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn repo() -> Option<&'static str> {
    option_env!("NETMON_REPO").filter(|r| r.contains('/') && !r.contains(".."))
}

fn pubkey() -> Option<[u8; 32]> {
    let h = option_env!("NETMON_UPDATE_PUBKEY")?.trim();
    hex32(h)
}

pub fn hex32(h: &str) -> Option<[u8; 32]> {
    let b = hex(h)?;
    b.try_into().ok()
}

pub fn hex(h: &str) -> Option<Vec<u8>> {
    let h = h.trim();
    if h.len() % 2 != 0 {
        return None;
    }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect()
}

pub fn platform() -> String {
    format!("{}-{}", if cfg!(windows) { "windows" } else { "linux" }, std::env::consts::ARCH)
}

/// Сравнение версий по числам: 0.10.0 > 0.9.3.
pub fn newer(a: &str, b: &str) -> bool {
    let k = |s: &str| s.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    k(a) > k(b)
}

/// Проверка подписи Ed25519.
pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(pk) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(sig) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

// ------------------------------------------------------------ файлы

fn exe_name(base: &str) -> String {
    if cfg!(windows) { format!("{base}.exe") } else { base.to_string() }
}

fn with_suffix(p: &Path, suf: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suf);
    PathBuf::from(s)
}

/// Что обновлять: (имя в манифесте, путь). Служба — только установленная копия.
fn targets() -> Result<Vec<(&'static str, PathBuf)>, String> {
    let svc = match std::env::var_os("NETMON_UPDATE_TARGET") {
        Some(t) => PathBuf::from(t), // для проверок
        None => {
            let me = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
            let inst = crate::sys::service::installed_bin();
            if me != inst.canonicalize().unwrap_or(inst.clone()) {
                return Err(tr!("обновляется только установленная служба ({}), а эта запущена из {}", inst.display(), me.display()));
            }
            me
        }
    };
    let dir = svc.parent().map(Path::to_path_buf).unwrap_or_default();
    // Linux: /opt/netmon/bin/netmon-svc, окно и значок — в /opt/netmon; Windows — рядом
    let gui_dir = if dir.file_name().is_some_and(|n| n == "bin") { dir.parent().map(Path::to_path_buf).unwrap_or(dir.clone()) } else { dir.clone() };
    let mut v = vec![("netmon-svc", svc)];
    for n in ["netmon-gpui", "netmon-tray"] {
        let p = gui_dir.join(exe_name(n));
        if p.exists() {
            v.push((n, p));
        }
    }
    Ok(v)
}

fn state_path(data: &Path) -> PathBuf {
    data.join("update.json")
}

fn load(data: &Path) -> Value {
    std::fs::read_to_string(state_path(data)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}))
}

fn save(data: &Path, v: &Value) {
    let p = state_path(data);
    let tmp = with_suffix(&p, ".tmp");
    if std::fs::write(&tmp, v.to_string()).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Перезапуск службы новой версией.
fn restart_soon() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(1));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // задание завершится вместе с процессом; через ~3 с запускаем его снова
            let _ = std::process::Command::new("cmd")
                .args(["/C", "ping -n 4 127.0.0.1 >NUL & schtasks /Run /TN netmon"])
                .creation_flags(0x0800_0000 | 0x0000_0008) // CREATE_NO_WINDOW | DETACHED_PROCESS
                .spawn();
        }
        // Linux: systemd перезапустит (Restart=always)
        std::process::exit(0);
    });
}

/// Вызывается в самом начале `run`: считает запуски после обновления и откатывает,
/// если новая версия не может проработать 90 секунд.
pub fn boot_guard(data: &Path) {
    // юнит systemd — по текущей версии (самообновление меняет только файлы программ)
    #[cfg(target_os = "linux")]
    std::thread::spawn(crate::sys::service::refresh_unit);
    let mut st = load(data);
    let Some(pending) = st["pending"].as_str().map(String::from) else { return };
    if pending != version() {
        // работает не та версия, что ставили (откатили вручную) — забыть
        st.as_object_mut().map(|o| o.remove("pending"));
        save(data, &st);
        return;
    }
    let n = st["attempts"].as_i64().unwrap_or(0) + 1;
    st["attempts"] = json!(n);
    if n <= 3 {
        save(data, &st);
        return;
    }
    eprintln!("! обновление до {pending} не запускается — возвращаю прежнюю версию");
    for f in st["files"].as_array().cloned().unwrap_or_default() {
        if let Some(p) = f.as_str().map(PathBuf::from) {
            let old = with_suffix(&p, ".old");
            if old.exists() {
                let _ = std::fs::rename(&old, &p);
            }
        }
    }
    st["bad_version"] = json!(pending);
    st["rolled_back"] = json!({"version": pending, "ts": now()});
    st.as_object_mut().map(|o| o.remove("pending"));
    save(data, &st);
    restart_soon();
    std::thread::sleep(Duration::from_secs(5));
}

// ------------------------------------------------------------ сеть

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(20)).timeout(Duration::from_secs(600))
        .user_agent(&format!("netmon/{}", version())).build()
}

fn fetch(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let r = agent().get(url).call().map_err(|e| format!("{url}: {e}"))?;
    let mut buf = Vec::new();
    r.into_reader().take(limit + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() as u64 > limit {
        return Err(tr!("{}: слишком большой файл", url));
    }
    Ok(buf)
}

fn base_url(repo: &str) -> String {
    std::env::var("NETMON_UPDATE_URL").unwrap_or_else(|_| format!("https://github.com/{repo}/releases"))
}

/// Скачать и проверить подписанный манифест.
fn manifest(repo: &str, pk: &[u8; 32]) -> Result<Value, String> {
    let base = base_url(repo);
    let body = fetch(&format!("{base}/latest/download/latest.json"), 1 << 20)?;
    let sig = fetch(&format!("{base}/latest/download/latest.json.sig"), 1024)?;
    if !verify(pk, &body, &sig) {
        return Err(tl("подпись latest.json не совпала — обновление отклонено").into());
    }
    serde_json::from_slice(&body).map_err(|e| format!("latest.json: {e}"))
}

// ------------------------------------------------------------ модуль

pub struct Update {
    status: Mutex<Value>,
    busy: Mutex<()>,
}

pub fn new() -> Update {
    Update { status: Mutex::new(json!({})), busy: Mutex::new(()) }
}

impl Update {
    fn set(&self, f: impl FnOnce(&mut Value)) {
        f(&mut self.status.lock().unwrap_or_else(|p| p.into_inner()));
    }

    fn auto(e: &Engine) -> bool {
        e.get_setting("auto_update").as_bool().unwrap_or(true)
    }

    /// Проверить и (если install) поставить.
    fn check(&self, e: &Engine, install: bool) -> Result<String, String> {
        let Ok(_g) = self.busy.try_lock() else { return Err(tl("проверка уже идёт").into()) };
        let (Some(repo), Some(pk)) = (repo(), pubkey()) else {
            return Err(tl("сборка без ключа обновлений (собрана локально) — обновляйтесь через install.sh").into());
        };
        let m = manifest(repo, &pk)?;
        let latest = m["version"].as_str().unwrap_or("").to_string();
        self.set(|s| {
            s["latest"] = json!(latest);
            s["notes"] = m["notes"].clone();
            s["last_check"] = json!(now());
            s["error"] = Value::Null;
        });
        if !newer(&latest, version()) {
            return Ok(tr!("установлена последняя версия {}", version()));
        }
        let data = e.data_dir.clone();
        if load(&data)["bad_version"].as_str() == Some(latest.as_str()) {
            return Ok(tr!("версия {} не запустилась здесь и была отменена — ждём следующую", latest));
        }
        if !install {
            return Ok(tr!("доступна версия {}", latest));
        }
        let files = m["files"][platform()].as_object().cloned().ok_or(tr!("в релизе {} нет сборки для {}", latest, platform()))?;
        let prefix = format!("{}/download/", base_url(repo));
        let tg = targets()?;
        self.set(|s| s["state"] = json!("installing"));
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        let cleanup = |staged: &[(PathBuf, PathBuf)]| staged.iter().for_each(|(n, _)| { let _ = std::fs::remove_file(n); });
        for (name, path) in &tg {
            let Some(f) = files.get(*name) else {
                if *name == "netmon-svc" {
                    return Err(tr!("в релизе нет {}", name));
                }
                continue;
            };
            let url = f["url"].as_str().unwrap_or("");
            let want = f["sha256"].as_str().unwrap_or("").to_lowercase();
            if !url.starts_with(&prefix) || url.contains("..") || want.len() != 64 {
                cleanup(&staged);
                return Err(tr!("{}: чужой адрес или нет sha256 в манифесте", name));
            }
            let gz = fetch(url, 300 << 20).inspect_err(|_| cleanup(&staged))?;
            // распаковка сразу в .new с хешем на лету — без копии всей программы в памяти
            let new = with_suffix(path, ".new");
            let _ = std::fs::remove_file(&new);
            let written = (|| -> std::io::Result<String> {
                use sha2::{Digest, Sha256};
                struct Tee<W: std::io::Write>(W, Sha256);
                impl<W: std::io::Write> std::io::Write for Tee<W> {
                    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                        let n = self.0.write(b)?;
                        self.1.update(&b[..n]);
                        Ok(n)
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        self.0.flush()
                    }
                }
                let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&new)?;
                let mut t = Tee(std::io::BufWriter::new(f), Sha256::new());
                std::io::copy(&mut flate2::read::GzDecoder::new(&gz[..]).take(600 << 20), &mut t)?;
                std::io::Write::flush(&mut t)?;
                t.0.get_ref().sync_all()?; // на диск до замены: при сбое питания не останется пустой программы
                Ok(t.1.finalize().iter().map(|x| format!("{x:02x}")).collect())
            })();
            drop(gz);
            if written.as_deref().ok() != Some(want.as_str()) {
                let _ = std::fs::remove_file(&new);
                cleanup(&staged);
                return Err(match written {
                    Err(e) => format!("{}: {e}", new.display()),
                    Ok(_) => tr!("{}: sha256 не совпал — файл отклонён", name),
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755));
            }
            staged.push((new, path.clone()));
        }
        // новая служба должна запуститься и назвать свою версию
        let svc_new = &staged[0].0;
        let out = std::process::Command::new(svc_new).arg("version").output();
        let ok = out.as_ref().is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(&latest));
        if !ok {
            cleanup(&staged);
            return Err(tr!("новая версия {} не запускается на этом компьютере — обновление отменено", latest));
        }
        // замена всех файлов или ни одного: при сбое на середине вернуть уже заменённые
        let mut swapped: Vec<&PathBuf> = Vec::new();
        let undo = |swapped: &[&PathBuf]| {
            for p in swapped.iter().rev() {
                let _ = std::fs::rename(with_suffix(p, ".old"), p);
            }
        };
        for (new, path) in &staged {
            let old = with_suffix(path, ".old");
            let _ = std::fs::remove_file(&old);
            if let Err(err) = std::fs::rename(path, &old) {
                undo(&swapped);
                cleanup(&staged);
                return Err(format!("{}: {err}", path.display()));
            }
            if let Err(err) = std::fs::rename(new, path) {
                let _ = std::fs::rename(&old, path);
                undo(&swapped);
                cleanup(&staged);
                return Err(format!("{}: {err}", path.display()));
            }
            swapped.push(path);
        }
        let files: Vec<String> = staged.iter().map(|(_, p)| p.display().to_string()).collect();
        let mut st = load(&data);
        st["pending"] = json!(latest);
        st["from"] = json!(version());
        st["attempts"] = json!(0);
        st["files"] = json!(files);
        st["ts"] = json!(now());
        save(&data, &st);
        println!("netmon: обновлено {} → {latest}, перезапуск", version());
        restart_soon();
        Ok(tr!("обновлено до {}, служба перезапускается", latest))
    }

    fn run_check(&self, e: &Engine, install: bool) -> Result<String, String> {
        let r = self.check(e, install);
        self.set(|s| {
            s["last_check"] = json!(now());
            s["state"] = json!(if r.is_ok() { "idle" } else { "error" });
            s["error"] = r.as_ref().err().map(|x| json!(x)).unwrap_or(Value::Null);
            s["message"] = r.as_ref().ok().map(|x| json!(x)).unwrap_or(Value::Null);
        });
        r
    }

    fn status(&self, e: &Engine) -> Value {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let st = load(&e.data_dir.clone());
        s["current"] = json!(version());
        s["platform"] = json!(platform());
        s["enabled"] = json!(repo().is_some() && pubkey().is_some());
        s["repo"] = json!(repo());
        s["auto"] = json!(Self::auto(e));
        s["newer"] = json!(s["latest"].as_str().is_some_and(|l| newer(l, version())));
        s["updated_from"] = st["ok_from"].clone();
        s["rolled_back"] = st["rolled_back"].clone();
        s
    }
}

impl Feature for Update {
    fn name(&self) -> &'static str {
        "update"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        // новая версия продержалась 90 секунд — обновление удалось
        let e2 = e.clone();
        std::thread::Builder::new()
            .name("update".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(90));
                let data = e2.data_dir.clone();
                let mut st = load(&data);
                if st["pending"].as_str() == Some(version()) {
                    st["ok_from"] = st["from"].clone();
                    st["ok_ts"] = json!(now());
                    st.as_object_mut().map(|o| { o.remove("pending"); o.remove("attempts"); });
                    save(&data, &st);
                }
                let first = std::env::var("NETMON_UPDATE_DELAY").ok().and_then(|s| s.parse().ok()).unwrap_or(600u64);
                std::thread::sleep(Duration::from_secs(first.saturating_sub(90)));
                loop {
                    if let Some(f) = e2.feats().iter().find(|f| f.name() == "update") {
                        f.post(&e2, "/api/update/auto", &Value::Null, &Qs::new());
                    }
                    std::thread::sleep(Duration::from_secs(86400));
                }
            })
            .ok();
        let ok = repo().is_some() && pubkey().is_some();
        vec![SourceStatus { name: "update", ok, error: (!ok).then(|| tl("обновления: сборка без ключа (локальная)").to_string()) }]
    }

    fn get(&self, e: &Arc<Engine>, path: &str, qs: &Qs) -> Option<ApiResult> {
        if path != "/api/update" || qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None;
        }
        Some(Ok(self.status(e)))
    }

    fn post(&self, e: &Arc<Engine>, path: &str, data: &Value, qs: &Qs) -> Option<ApiResult> {
        if qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return None;
        }
        match path {
            "/api/update/auto" => {
                // по расписанию: ставить сразу, только если включено авто
                let _ = self.run_check(e, Self::auto(e));
                Some(Ok(json!({"ok": true})))
            }
            "/api/update_check" => {
                let install = data["install"].as_bool().unwrap_or(false);
                Some(match self.run_check(e, install) {
                    Ok(m) => Ok(json!({"ok": true, "message": m, "status": self.status(e)})),
                    Err(m) => Ok(json!({"ok": false, "error": m, "status": self.status(e)})),
                })
            }
            _ => None,
        }
    }

    fn summary(&self, e: &Engine, out: &mut serde_json::Map<String, Value>) {
        let s = self.status(e);
        out.insert("version".into(), json!(version()));
        if s["newer"] == true {
            out.insert("update_available".into(), s["latest"].clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.10.0", "0.9.3"));
        assert!(newer("1.0.0", "0.99.99"));
        assert!(!newer("0.2.0", "0.2.0"));
        assert!(!newer("0.1.9", "0.2.0"));
    }

    #[test]
    fn signature() {
        // вектор сделан openssl 3 (genpkey ed25519 + pkeyutl -sign -rawin), как в tools/release/sign.sh
        let pk = hex32("429b3f582c0147417535f42a8f654dd84cbde51ae92990340a7b95eed3a83222").unwrap();
        let sig = hex("4b17bb1a7630f4f70688d2185d3b02345886d6774bd209dc33d7d8d5bde993ecaa05697c4f3c2a15440f2e495486fcf7cfc884c452775255e3a7f2050f498000").unwrap();
        assert!(verify(&pk, b"netmon test vector", &sig));
        assert!(!verify(&pk, b"netmon test vector!", &sig));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!verify(&pk, b"netmon test vector", &bad));
        assert!(!verify(&pk, b"netmon test vector", &sig[..63]));
        assert!(hex("zz").is_none());
        assert_eq!(hex("0aff").unwrap(), vec![10, 255]);
    }
}
