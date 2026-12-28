//! Контроль «закрепления»: места, через которые программа прописывается в автозапуск
//! или получает права. Обход раз в 30 с (в Linux — сразу после изменения в наблюдаемых
//! папках, через inotify), изменения — с diff и тревогой. Хеши и текст — в таблице persist.
//!
//! Windows: ключи Run/RunOnce (HKLM и загруженные профили HKU), папки «Автозагрузка»,
//! задачи Планировщика (файлы в System32\Tasks), службы (ImagePath), Winlogon/AppInit/IFEO,
//! профили PowerShell.
use crate::l10n::tl;

use super::netconf::{self, CAT_CA};
use super::util;
use crate::engine::Engine;
use crate::store::{now, p};
use crate::sys::{basename, SourceStatus};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub struct PCat {
    pub name: &'static str,
    pub level: &'static str,
    pub desc: &'static str,
    /// {home} — домашние папки; в Windows reg:КЛЮЧ\…\ЗНАЧЕНИЕ (* — все подключи/значения).
    pub pats: &'static [&'static str],
}

#[cfg(not(windows))]
const CATS: &[PCat] = &[
    PCat { name: "Автозапуск при входе", level: "serious",
        desc: "Программы, которые стартуют автоматически при входе в систему.",
        pats: &["{home}/.config/autostart/*", "/etc/xdg/autostart/*"] },
    PCat { name: "Службы systemd", level: "serious", desc: "Службы и таймеры: запускаются автоматически, часто от root.",
        pats: &["/etc/systemd/system/**", "{home}/.config/systemd/user/**"] },
    PCat { name: "Расписание cron", level: "serious", desc: "Команды, которые выполняются по расписанию.",
        pats: &["/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
            "/etc/cron.monthly/*", "/var/spool/cron/crontabs/*"] },
    PCat { name: "Профиль оболочки", level: "serious",
        desc: "Выполняется при каждом открытии терминала или входе — удобное место для подмены команд.",
        pats: &["{home}/.bashrc", "{home}/.profile", "{home}/.bash_profile", "{home}/.bash_login", "{home}/.bash_logout",
            "{home}/.zshrc", "{home}/.zprofile", "{home}/.zshenv", "{home}/.xprofile", "{home}/.xsessionrc",
            "{home}/.pam_environment", "{home}/.config/environment.d/*", "/etc/profile", "/etc/profile.d/*",
            "/etc/bash.bashrc", "/etc/environment", "/etc/zsh/*"] },
    PCat { name: "Удалённый вход SSH", level: "critical", desc: "Кто может войти на компьютер по SSH.",
        pats: &["{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2", "/etc/ssh/sshd_config",
            "/etc/ssh/sshd_config.d/*"] },
    PCat { name: "Права администратора", level: "critical", desc: "Кто и как может получить root.",
        pats: &["/etc/sudoers", "/etc/sudoers.d/*", "/etc/passwd", "/etc/group"] },
    PCat { name: "Подгрузка библиотек", level: "critical",
        desc: "Библиотеки, которые подгружаются в каждую программу — так ставят руткиты.",
        pats: &["/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/*"] },
    PCat { name: "Команды в PATH", level: "warning", desc: "Папки, где система ищет команды раньше или вместе с системными.",
        pats: &["{home}/.local/bin/*", "{home}/bin/*", "{home}/.npm-global/bin/*", "/usr/local/bin/*", "/usr/local/sbin/*"] },
    PCat { name: "Правила udev и rc.local", level: "warning", desc: "Запуск команд при подключении устройств и загрузке.",
        pats: &["/etc/udev/rules.d/*", "/etc/rc.local"] },
    PCat { name: netconf::CAT_CA, level: "serious",
        desc: "Кому система доверяет в HTTPS. Чужой корневой сертификат позволяет читать весь зашифрованный трафик.",
        pats: &["/usr/local/share/ca-certificates/**", "/etc/ca-certificates.conf", "/etc/ssl/certs/ca-certificates.crt"] },
    PCat { name: netconf::CAT_NET, level: "warning",
        desc: "Куда на самом деле ведут имена сайтов: подмена в hosts или DNS отправляет на чужой сервер.",
        pats: &["/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/systemd/resolved.conf",
            "/etc/systemd/resolved.conf.d/*", "/etc/NetworkManager/conf.d/*", "/etc/NetworkManager/dnsmasq.d/*",
            "/etc/dnsmasq.conf", "/etc/dnsmasq.d/*"] },
    PCat { name: netconf::CAT_PKG, level: "warning",
        desc: "Откуда apt и pip берут программы. Чужой источник может прислать «обновление», которое встанет с правами root.",
        pats: &["/etc/apt/sources.list", "/etc/apt/sources.list.d/*", "/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*",
            "/etc/apt/keyrings/*", "/etc/apt/preferences.d/*", "/etc/apt/apt.conf.d/*", "/etc/pip.conf",
            "/etc/xdg/pip/pip.conf", "{home}/.config/pip/pip.conf", "{home}/.pip/pip.conf"] },
];

#[cfg(windows)]
const CATS: &[PCat] = &[
    PCat { name: "Автозапуск при входе", level: "serious",
        desc: "Программы, которые стартуют автоматически при входе в систему (ключи Run, папка «Автозагрузка»).",
        pats: &[r"reg:HKLM\Software\Microsoft\Windows\CurrentVersion\Run\*",
            r"reg:HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce\*",
            r"reg:HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run\*",
            r"reg:HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce\*",
            r"reg:HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\*",
            r"reg:HKU\*\Software\Microsoft\Windows\CurrentVersion\Run\*",
            r"reg:HKU\*\Software\Microsoft\Windows\CurrentVersion\RunOnce\*",
            r"reg:HKU\*\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\*",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*",
            r"C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*"] },
    PCat { name: "Задачи планировщика", level: "serious", desc: "Команды, которые выполняются по расписанию или при событиях.",
        pats: &[r"C:\Windows\System32\Tasks\**"] },
    PCat { name: "Службы Windows", level: "serious", desc: "Службы и драйверы: запускаются автоматически, часто от SYSTEM.",
        pats: &[r"reg:HKLM\SYSTEM\CurrentControlSet\Services\*\ImagePath"] },
    PCat { name: "Вход в систему и подмена программ", level: "critical",
        desc: "Winlogon (Shell, Userinit), AppInit_DLLs, отладчики IFEO, BootExecute — так ставят руткиты и бэкдоры.",
        pats: &[r"reg:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
            r"reg:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
            r"reg:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Taskman",
            r"reg:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
            r"reg:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*\Debugger",
            r"reg:HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"] },
    PCat { name: "Профиль PowerShell", level: "serious",
        desc: "Выполняется при каждом запуске PowerShell — удобное место для подмены команд.",
        pats: &[r"C:\Users\*\Documents\WindowsPowerShell\*profile.ps1", r"C:\Users\*\Documents\PowerShell\*profile.ps1",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\*profile.ps1"] },
    PCat { name: netconf::CAT_CA, level: "serious",
        desc: "Кому система доверяет в HTTPS. Чужой корневой сертификат позволяет читать весь зашифрованный трафик.",
        pats: &[r"reg:HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\*\Blob",
            r"reg:HKU\*\Software\Microsoft\SystemCertificates\Root\Certificates\*\Blob"] },
    PCat { name: netconf::CAT_NET, level: "warning",
        desc: "Куда на самом деле ведут имена сайтов: подмена в hosts или DNS отправляет на чужой сервер.",
        pats: &[r"C:\Windows\System32\drivers\etc\hosts"] },
];

pub fn categories() -> &'static [PCat] {
    CATS
}

#[cfg_attr(windows, allow(dead_code))]
const SYSTEM_BIN: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const MAX_TEXT: usize = 64 * 1024;
#[cfg_attr(windows, allow(dead_code))]
const UPDATERS: &[&str] = &["dpkg", "apt", "apt-get", "aptitude", "dpkg-deb"];

/// Отпечаток: (sha, размер, mtime, текст).
#[derive(Debug, Clone, PartialEq)]
pub struct Fp {
    pub sha: String,
    pub size: i64,
    pub mtime: f64,
    pub text: Option<String>,
}

fn mtime_of(m: &std::fs::Metadata) -> f64 {
    m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn lmtime(path: &str) -> Option<f64> {
    std::fs::symlink_metadata(path).ok().map(|m| mtime_of(&m))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn fingerprint(path: &str) -> Option<Fp> {
    fingerprint_as(path, None)
}

/// Отпечаток файла. owner — файл из домашней папки: служба работает от root, поэтому файл
/// открывается без перехода по ссылке и принимается, только если он принадлежит владельцу
/// этой папки (иначе пользователь мог подложить ссылку на чужой файл и прочитать его в тревоге).
pub fn fingerprint_as(path: &str, owner: Option<u32>) -> Option<Fp> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(path).ok()?;
    if m.file_type().is_symlink() {
        let t = std::fs::read_link(path).ok()?.to_string_lossy().into_owned();
        return Some(Fp { sha: format!("link:{t}"), size: 0, mtime: mtime_of(&m), text: Some(format!("→ {t}")) });
    }
    if !m.is_file() {
        return None;
    }
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = o.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() {
        return None;
    }
    #[cfg(unix)]
    if let Some(u) = owner {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != u {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    let mut head = Vec::new();
    (&mut f).take(MAX_TEXT as u64 + 1).read_to_end(&mut head).ok()?;
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&head);
    if head.len() > MAX_TEXT {
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    let sha: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let text = (head.len() <= MAX_TEXT && !head[..head.len().min(4096)].contains(&0))
        .then(|| String::from_utf8_lossy(&head).into_owned());
    Some(Fp { sha, size: m.len() as i64, mtime: mtime_of(&m), text })
}

fn text_fp(text: String) -> Fp {
    Fp { sha: util::sha_hex(text.as_bytes()), size: text.len() as i64, mtime: 0.0, text: Some(text) }
}

/// Идёт ли сейчас обновление пакетов (тогда изменения в /etc ожидаемы).
pub fn updating() -> bool {
    #[cfg(windows)]
    {
        false
    }
    #[cfg(not(windows))]
    {
        if lmtime("/var/log/dpkg.log").is_some_and(|t| now() - t < 180.0) {
            return true;
        }
        for d in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = d.file_name().to_string_lossy().into_owned();
            if !pid.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            let comm = comm.trim();
            if UPDATERS.contains(&comm) {
                return true;
            }
            // сама установка, а не фоновый -shutdown
            if comm == "unattended-upgr" {
                let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                if !String::from_utf8_lossy(&cmd).contains("shutdown") {
                    return true;
                }
            }
        }
        false
    }
}

/// Где искать: путь -> (индекс категории, Some(текст) — не файл, а значение реестра).
/// Третье поле — владелец домашней папки, если файл в ней (см. fingerprint_as).
type Targets = BTreeMap<String, (usize, Option<String>, Option<u32>)>;

/// Предел глубины и числа записей для «папка/**» (на одну папку шаблона).
const WALK_DEPTH: usize = 8;
const WALK_MAX: usize = 5000;

fn glob_paths(pat: &str) -> Vec<String> {
    // «папка/**» — все файлы на любой глубине. Крейт glob ходит по ссылкам на папки
    // (ln -s . a; ln -s . b — экспоненциальный обход), поэтому обходим сами, без ссылок.
    if let Some(dir) = pat.strip_suffix("/**").or_else(|| pat.strip_suffix("\\**")) {
        if !dir.contains(['*', '?', '[']) {
            let mut out = Vec::new();
            let mut budget = WALK_MAX;
            walk(std::path::Path::new(dir), 0, &mut budget, &mut out);
            return out;
        }
    }
    let opts = glob::MatchOptions { case_sensitive: cfg!(not(windows)), require_literal_separator: true,
        require_literal_leading_dot: true };
    // одиночные «*» раскрываются на одном уровне; число путей ограничено
    glob::glob_with(pat, opts)
        .map(|g| g.flatten().take(WALK_MAX).map(|p| p.to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

/// Все записи (кроме папок) под dir: в папки-ссылки не входим, скрытые имена пропускаем
/// (как glob с require_literal_leading_dot), глубина и число записей ограничены.
fn walk(dir: &std::path::Path, depth: usize, budget: &mut usize, out: &mut Vec<String>) {
    if depth > WALK_DEPTH || *budget == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut subdirs = Vec::new();
    for d in rd.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        if d.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        // DirEntry::file_type не переходит по ссылкам
        let Ok(ft) = d.file_type() else { continue };
        if ft.is_dir() {
            subdirs.push(d.path());
        } else {
            out.push(d.path().to_string_lossy().into_owned());
        }
    }
    for s in subdirs {
        walk(&s, depth + 1, budget, out);
    }
}

/// Шаблоны категории с подставленными домашними папками и NETMON_ROOT.
fn expand_pats(pat: &str, homes: &[String]) -> Vec<String> {
    if pat.contains("{home}") {
        homes.iter().map(|h| pat.replace("{home}", h)).collect()
    } else if pat.starts_with("reg:") {
        vec![pat.to_string()]
    } else {
        vec![util::sys_path(pat)]
    }
}

pub fn targets() -> Targets {
    let homes = util::homes(true);
    let mut out = Targets::new();
    for (i, c) in CATS.iter().enumerate() {
        for pat in c.pats {
            for pp in expand_pats(pat, &homes) {
                #[cfg(windows)]
                if let Some(r) = pp.strip_prefix("reg:") {
                    for (path, text) in super::winreg::expand(r) {
                        out.insert(path, (i, Some(text), None));
                    }
                    continue;
                }
                let home = pat.contains("{home}").then(|| homes.iter().find(|h| pp.starts_with(h.as_str()))).flatten();
                let canon_home = home.and_then(|h| std::fs::canonicalize(h).ok());
                for f in glob_paths(&pp) {
                    let Ok(m) = std::fs::symlink_metadata(&f) else { continue };
                    if m.is_dir() {
                        continue;
                    }
                    #[cfg_attr(not(unix), allow(unused_mut))]
                    let mut owner = None;
                    if let Some(h) = home {
                        // glob идёт и по ссылкам на папки: файл должен реально лежать в этой домашней папке
                        if !canon_home.as_ref().is_some_and(|ch| inside_home(&f, ch)) {
                            continue;
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            owner = std::fs::metadata(h).ok().map(|m| m.uid());
                        }
                        #[cfg(not(unix))]
                        let _ = h;
                    }
                    out.insert(f, (i, None, owner));
                }
            }
        }
    }
    out
}

/// Папка файла (с раскрытыми ссылками) лежит внутри домашней папки.
fn inside_home(f: &str, canon_home: &std::path::Path) -> bool {
    std::path::Path::new(f).parent().and_then(|d| std::fs::canonicalize(d).ok()).is_some_and(|d| d.starts_with(canon_home))
}

/// Папки, за которыми смотреть через inotify (Linux).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn watch_dirs(t: &Targets) -> HashSet<String> {
    let homes = util::homes(true);
    let mut out = HashSet::new();
    for path in t.keys() {
        if let Some(d) = std::path::Path::new(path).parent() {
            out.insert(d.to_string_lossy().into_owned());
        }
    }
    for c in CATS {
        for pat in c.pats {
            for pp in expand_pats(pat, &homes) {
                // до первого шаблонного символа
                let fixed: Vec<&str> = pp.split('/').take_while(|s| !s.contains(['*', '?', '['])).collect();
                let mut d = fixed.join("/");
                if fixed.len() == pp.split('/').count() {
                    d = std::path::Path::new(&pp).parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                }
                if !d.is_empty() && std::path::Path::new(&d).is_dir() {
                    out.insert(d);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
struct PRow {
    category: String,
    sha: String,
    mtime: Option<f64>,
    content: Option<String>,
}

pub struct Persist {
    state: Mutex<HashMap<String, PRow>>,
    first: AtomicBool,
    live: Mutex<(BTreeMap<String, usize>, Option<f64>)>,
    scan_lock: Mutex<()>,
    interval: u64,
    /// Категории, исходное состояние которых уже запомнено. Новая категория (после обновления
    /// netmon) первый раз только запоминается — иначе тревога на каждый уже существующий файл.
    based: Mutex<HashSet<String>>,
}

impl Persist {
    pub fn new(e: &Engine) -> Self {
        let state: HashMap<String, PRow> = e.store.q("SELECT * FROM persist", &[]).into_iter().map(|r| {
            (r["path"].as_str().unwrap_or("").to_string(), PRow {
                category: r["category"].as_str().unwrap_or("").into(),
                sha: r["sha"].as_str().unwrap_or("").into(),
                mtime: r["mtime"].as_f64(),
                content: r["content"].as_str().map(String::from),
            })
        }).collect();
        let first = state.is_empty();
        let saved = e.lock().state.get("persist_cats").and_then(|v| v.as_array().cloned());
        let based: HashSet<String> = match saved {
            Some(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            // установка до появления этого ключа: старые категории уже наблюдались
            None if !first => CATS.iter().filter(|c| !netconf::is_netconf(c.name)).map(|c| c.name.to_string()).collect(),
            None => HashSet::new(),
        };
        Persist { state: Mutex::new(state), first: AtomicBool::new(first), live: Mutex::new((BTreeMap::new(), None)),
            scan_lock: Mutex::new(()), interval: 30, based: Mutex::new(based) }
    }

    /// (число файлов по категориям, время последнего обхода).
    pub fn live(&self) -> (BTreeMap<String, usize>, Option<f64>) {
        self.live.lock().unwrap().clone()
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>) -> SourceStatus {
        let (me, e2) = (self.clone(), e.clone());
        let r = std::thread::Builder::new().name("persist".into()).spawn(move || me.run(&e2));
        SourceStatus { name: "persist", ok: r.is_ok(), error: r.err().map(|x| tr!("автозапуск: {}", x)) }
    }

    fn run(&self, e: &Engine) {
        #[cfg(target_os = "linux")]
        let ino = inotify::Watcher::new();
        loop {
            let t = self.scan(e);
            #[cfg(target_os = "linux")]
            {
                if let Some(w) = &ino {
                    w.watch(&watch_dirs(&t));
                    // изменение в папке — обойти через 2 с; не чаще раза в 5 с
                    if w.wait(self.interval * 1000) {
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        w.drain();
                        std::thread::sleep(std::time::Duration::from_secs(3));
                    }
                    continue;
                }
            }
            drop(t);
            std::thread::sleep(std::time::Duration::from_secs(self.interval));
        }
    }

    /// Один обход. Возвращает найденные пути.
    pub fn scan(&self, e: &Engine) -> Targets {
        let _g = self.scan_lock.lock().unwrap();
        let t = targets();
        let mut counts = BTreeMap::new();
        for (ci, _, _) in t.values() {
            *counts.entry(CATS[*ci].name.to_string()).or_insert(0) += 1;
        }
        let mut upd: Option<bool> = None;
        let mut upd_now = || *upd.get_or_insert_with(updating);
        let mut seen = HashSet::new();
        let based = self.based.lock().unwrap().clone();
        for (path, (ci, val, owner)) in &t {
            let c = &CATS[*ci];
            let quiet = !based.contains(c.name);
            seen.insert(path.clone());
            let old = self.state.lock().unwrap().get(path).cloned();
            let fp = match val {
                Some(text) => text_fp(text.clone()),
                None => {
                    if let Some(o) = &old {
                        if o.mtime.is_some() && o.mtime == lmtime(path) && !o.sha.starts_with("link:") {
                            continue;
                        }
                    }
                    let Some(mut fp) = fingerprint_as(path, *owner) else { continue };
                    if c.name == CAT_CA {
                        // сертификаты — списком имён: diff покажет, какой добавили; не сертификат — без текста
                        fp.text = netconf::ca_file_summary(path);
                    } else if netconf::is_netconf(c.name) {
                        fp.text = fp.text.map(|t| netconf::redact(&t));
                    }
                    fp
                }
            };
            #[cfg(windows)]
            let fp = if c.name == CAT_CA {
                // значение Blob двоичное; имя ключа — отпечаток SHA-1 сертификата
                let thumb = path.rsplit('\\').nth(1).unwrap_or("?");
                Fp { text: Some(tr!("сертификат {}", thumb)), ..fp }
            } else {
                fp
            };
            if let Some(o) = &old {
                if o.sha == fp.sha {
                    if val.is_none() && o.mtime != Some(fp.mtime) {
                        self.save(e, path, c.name, &fp, o.content.clone());
                    }
                    continue;
                }
            }
            let change = if old.is_none() { "added" } else { "modified" };
            let u = upd_now();
            self.change(e, path, c.name, c.level, change, old.as_ref().and_then(|o| o.content.as_deref()),
                fp.text.as_deref(), Some(&fp.sha), u, quiet);
            self.save(e, path, c.name, &fp, fp.text.clone());
        }
        let gone: Vec<(String, PRow)> = {
            let mut st = self.state.lock().unwrap();
            let paths: Vec<String> = st.keys().filter(|p| !seen.contains(*p)).cloned().collect();
            paths.into_iter().filter_map(|p| st.remove(&p).map(|r| (p, r))).collect()
        };
        for (path, old) in gone {
            let level = CATS.iter().find(|c| c.name == old.category).map(|c| c.level).unwrap_or("warning");
            let u = upd_now();
            let quiet = !based.contains(old.category.as_str());
            self.change(e, &path, &old.category, level, "removed", old.content.as_deref(), None, None, u, quiet);
            e.store.x("DELETE FROM persist WHERE path=?", &[p(path.as_str())]);
        }
        self.first.store(false, Ordering::Relaxed);
        if based.len() != CATS.len() || CATS.iter().any(|c| !based.contains(c.name)) {
            let all: HashSet<String> = CATS.iter().map(|c| c.name.to_string()).collect();
            let mut v: Vec<&String> = all.iter().collect();
            v.sort();
            {
                let mut st = e.lock();
                st.state.insert("persist_cats".into(), serde_json::json!(v));
                e.save_state(&st);
            }
            *self.based.lock().unwrap() = all;
        }
        *self.live.lock().unwrap() = (counts, Some(now()));
        t
    }

    fn save(&self, e: &Engine, path: &str, cat: &str, fp: &Fp, content: Option<String>) {
        self.state.lock().unwrap().insert(path.to_string(), PRow { category: cat.into(), sha: fp.sha.clone(),
            mtime: Some(fp.mtime), content: content.clone() });
        e.store.x("INSERT INTO persist(path, category, sha, size, mtime, content, updated) VALUES(?,?,?,?,?,?,?) \
            ON CONFLICT(path) DO UPDATE SET category=excluded.category, sha=excluded.sha, size=excluded.size, \
            mtime=excluded.mtime, content=excluded.content, updated=excluded.updated",
            &[p(path), p(cat), p(fp.sha.as_str()), p(fp.size), p(fp.mtime), p(content), p(now())]);
    }

    #[allow(clippy::too_many_arguments)]
    fn change(&self, e: &Engine, path: &str, cat: &str, level: &str, change: &str, old_text: Option<&str>,
        new_text: Option<&str>, sha: Option<&str>, during_update: bool, quiet: bool) {
        if quiet || self.first.load(Ordering::Relaxed) {
            return; // первый проход — просто запоминаем исходное состояние
        }
        let learning = e.learning();
        // сеть и доверие: уровень по смыслу изменения (запись лаборатории в hosts — не тревога)
        let (nl, nnotes) = if netconf::is_netconf(cat) { netconf::analyze(cat, path, change, old_text, new_text) } else { (None, Vec::new()) };
        let (level, mut notes) = judge(path, cat, nl.unwrap_or(level), change, during_update, learning);
        notes.splice(0..0, nnotes);
        let diff = if old_text.is_some() || new_text.is_some() {
            util::cut(&util::unified_diff(old_text.unwrap_or(""), new_text.unwrap_or(""), 1), 6000)
        } else if change != "removed" {
            tr!("двоичный файл, sha256 {}…", util::cut(sha.unwrap_or(""), 16))
        } else {
            String::new()
        };
        let what = match change {
            "added" => tl("Новый файл"),
            "modified" => tl("Изменён"),
            _ => tl("Удалён"),
        };
        let mut aid = None;
        if matches!(level, "critical" | "serious" | "warning") {
            let mut reasons: Vec<(&'static str, String)> =
                vec![(if level != "warning" { "serious" } else { "warning" }, tr!("{}: {}. Категория «{}».", what, path, tl(cat)))];
            reasons.extend(notes.iter().cloned());
            reasons.push(("info", tl("Если это сделали вы (установили программу, правили настройки) — отметьте \
                просмотренным. Посмотрите вкладку «Запуски» за это время: кто мог это сделать.").into()));
            if !diff.is_empty() {
                reasons.push(("diff", diff.clone()));
            }
            let sev = if matches!(level, "critical" | "serious") { "critical" } else { "warning" };
            aid = e.raise(sev, "persist", path, &format!("persist:{path}|{}|{change}", sha.unwrap_or("None")),
                &if netconf::is_netconf(cat) { tr!("Изменение сети и доверия: {}", tl(cat)) } else { tr!("Изменение автозапуска: {}", tl(cat)) }, &format!("{what}: {path}"), reasons, vec![], None, None);
        }
        let notes_txt: Vec<&str> = notes.iter().map(|n| n.1.as_str()).collect();
        e.store.x("INSERT INTO persist_changes(ts, path, category, change, diff, level, during_update, notes, alert_id) \
            VALUES(?,?,?,?,?,?,?,?,?)",
            &[p(now()), p(path), p(cat), p(change), p(diff), p(level), p(during_update as i64), p(notes_txt.join("\n")),
                aid.map(Value::from).unwrap_or(Value::Null)]);
    }
}

/// Уровень изменения и пояснения.
pub fn judge(path: &str, cat: &str, level: &str, change: &str, during_update: bool, learning: bool)
    -> (&'static str, Vec<(&'static str, String)>) {
    let mut level: &'static str = match level {
        "critical" => "critical",
        "serious" => "serious",
        "warning" => "warning",
        _ => "info",
    };
    let mut notes: Vec<(&'static str, String)> = Vec::new();
    let name = basename(path);
    #[cfg(not(windows))]
    if cat == "Команды в PATH" && change != "removed" {
        let shadow: Vec<&str> = SYSTEM_BIN.iter().copied().filter(|d| std::path::Path::new(&format!("{d}/{name}")).exists())
            .collect();
        let local = path.starts_with("/usr/local/") || util::test_root()
            .is_some_and(|r| path.starts_with(&format!("{}/usr/local/", r.display())));
        if !shadow.is_empty() && !local {
            level = "critical";
            notes.push(("critical", tr!("Файл называется так же, как системная команда {}/{}. Если папка стоит \
                в PATH раньше системных, вместо настоящей команды будет запускаться этот файл (так крадут пароль sudo).", shadow[0], name)));
        } else if level == "warning" {
            level = "info"; // просто установили новую утилиту
        }
    }
    #[cfg(windows)]
    let _ = (cat, change);
    if name.starts_with("snap-") || name.starts_with("snap.") || path.contains("/snap") {
        level = "info";
        notes.push(("info", tl("Изменение от snapd (обновление snap-пакетов).").into()));
    }
    if during_update && level != "critical" {
        notes.push(("info", tl("Во время обновления пакетов (apt/dpkg) — скорее всего, это оно.").into()));
        level = "info";
    }
    if learning && level != "critical" {
        level = "info";
    }
    (level, notes)
}

#[cfg(target_os = "linux")]
mod inotify {
    //! inotify: проснуться сразу после изменения в наблюдаемой папке.
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::sync::Mutex;

    pub struct Watcher {
        fd: i32,
        dirs: Mutex<HashSet<String>>,
    }

    impl Watcher {
        pub fn new() -> Option<Self> {
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            (fd >= 0).then(|| Watcher { fd, dirs: Mutex::new(HashSet::new()) })
        }

        pub fn watch(&self, dirs: &HashSet<String>) {
            let mut have = self.dirs.lock().unwrap();
            let mask = libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO
                | libc::IN_CREATE | libc::IN_DELETE | libc::IN_ONLYDIR;
            for d in dirs {
                if have.contains(d) || have.len() > 4000 {
                    continue;
                }
                let Ok(c) = CString::new(d.as_str()) else { continue };
                if unsafe { libc::inotify_add_watch(self.fd, c.as_ptr(), mask) } >= 0 {
                    have.insert(d.clone());
                }
            }
        }

        /// Ждать событие не дольше ms. true — что-то изменилось.
        pub fn wait(&self, ms: u64) -> bool {
            let mut pfd = libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 };
            let r = unsafe { libc::poll(&mut pfd, 1, ms.min(i32::MAX as u64) as i32) };
            r > 0
        }

        pub fn drain(&self) {
            let mut buf = [0u8; 16384];
            // удалённые папки ядро снимает с наблюдения само — забудем их, чтобы поставить снова
            let mut gone = false;
            loop {
                let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n <= 0 {
                    break;
                }
                let mut off = 0usize;
                while off + 16 <= n as usize {
                    let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
                    let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
                    if mask & libc::IN_IGNORED != 0 {
                        gone = true;
                    }
                    off += 16 + len;
                }
            }
            if gone {
                self.dirs.lock().unwrap().clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let dir = std::env::temp_dir().join(format!("hostsec-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.sh");
        std::fs::write(&f, "echo hi\n").unwrap();
        let fp = fingerprint(f.to_str().unwrap()).unwrap();
        assert_eq!(fp.sha, util::sha_hex(b"echo hi\n"));
        assert_eq!(fp.text.as_deref(), Some("echo hi\n"));
        let b = dir.join("bin");
        std::fs::write(&b, [0u8, 1, 2, 3]).unwrap();
        assert_eq!(fingerprint(b.to_str().unwrap()).unwrap().text, None);
        let big = dir.join("big");
        let data = vec![b'x'; MAX_TEXT + 10];
        std::fs::write(&big, &data).unwrap();
        let fp = fingerprint(big.to_str().unwrap()).unwrap();
        assert_eq!(fp.sha, util::sha_hex(&data));
        assert_eq!(fp.text, None);
        #[cfg(unix)]
        {
            let l = dir.join("lnk");
            std::os::unix::fs::symlink("/usr/bin/true", &l).unwrap();
            let fp = fingerprint(l.to_str().unwrap()).unwrap();
            assert_eq!(fp.sha, "link:/usr/bin/true");
            assert_eq!(fp.text.as_deref(), Some("→ /usr/bin/true"));
        }
        assert!(fingerprint(dir.to_str().unwrap()).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn home_symlinks() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("hostsec-home-{}", std::process::id()));
        let home = base.join("home/u");
        let outside = base.join("root-secret");
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("key"), "secret").unwrap();
        std::fs::write(home.join(".bashrc"), "echo hi").unwrap();
        // ~/.config/autostart -> папка вне дома: файлы из неё не берём
        std::os::unix::fs::symlink(&outside, home.join(".config/autostart")).unwrap();
        let ch = std::fs::canonicalize(&home).unwrap();
        assert!(inside_home(home.join(".bashrc").to_str().unwrap(), &ch));
        assert!(!inside_home(home.join(".config/autostart/key").to_str().unwrap(), &ch));
        // файл чужого владельца не читается
        let me = std::fs::metadata(home.join(".bashrc")).unwrap().uid();
        let f = home.join(".bashrc");
        assert!(fingerprint_as(f.to_str().unwrap(), Some(me)).is_some());
        assert!(fingerprint_as(f.to_str().unwrap(), Some(me + 12345)).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(not(windows))]
    #[test]
    fn judging() {
        // файл с именем системной команды в ~/.local/bin — критично
        let (l, n) = judge("/home/u/.local/bin/sudo", "Команды в PATH", "warning", "added", false, false);
        assert_eq!(l, "critical");
        assert_eq!(n.len(), 1);
        // новая утилита — просто к сведению
        let (l, _) = judge("/home/u/.local/bin/my-own-tool-xyz", "Команды в PATH", "warning", "added", false, false);
        assert_eq!(l, "info");
        // /usr/local/bin ставит сам администратор — не подмена
        let (l, _) = judge("/usr/local/bin/sudo", "Команды в PATH", "warning", "added", false, false);
        assert_eq!(l, "info");
        // обновление пакетов и обучение снижают всё, кроме критичного
        assert_eq!(judge("/etc/cron.d/x", "Расписание cron", "serious", "added", true, false).0, "info");
        assert_eq!(judge("/etc/sudoers.d/x", "Права администратора", "critical", "added", true, true).0, "critical");
        assert_eq!(judge("/etc/cron.d/x", "Расписание cron", "serious", "added", false, true).0, "info");
        assert_eq!(judge("/etc/systemd/system/snap-core.mount", "Службы systemd", "serious", "added", false, false).0, "info");
    }

    #[cfg(not(windows))]
    #[test]
    fn expand_patterns() {
        let homes = vec!["/home/a".to_string(), "/home/b".to_string()];
        assert_eq!(expand_pats("{home}/.bashrc", &homes), vec!["/home/a/.bashrc", "/home/b/.bashrc"]);
        assert_eq!(categories().len(), 12);
        let dir = std::env::temp_dir().join(format!("hostsec-glob-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub/deep")).unwrap();
        std::fs::write(dir.join("top.service"), "x").unwrap();
        std::fs::write(dir.join("sub/deep/a.timer"), "x").unwrap();
        let mut got = glob_paths(&format!("{}/**", dir.display()));
        got.retain(|p| std::path::Path::new(p).is_file());
        got.sort();
        assert_eq!(got.len(), 2, "{got:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_loops() {
        // ln -s . a; ln -s . b — glob шёл бы по ссылкам экспоненциально (миллионы путей)
        let dir = std::env::temp_dir().join(format!("hostsec-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("x.service"), "x").unwrap();
        std::fs::write(dir.join("sub/y.timer"), "x").unwrap();
        for n in ["a", "b", "c", "d"] {
            std::os::unix::fs::symlink(".", dir.join(n)).unwrap();
            std::os::unix::fs::symlink("..", dir.join("sub").join(n)).unwrap();
        }
        let t = std::time::Instant::now();
        let got = glob_paths(&format!("{}/**", dir.display()));
        assert!(t.elapsed().as_secs() < 2);
        // ссылки — как записи (их цель покажет отпечаток), но внутрь не заходим
        assert_eq!(got.len(), 2 + 8, "{got:?}");
        assert!(got.iter().all(|p| !p.contains("/a/") && !p.contains("/b/")), "{got:?}");
        // предел числа записей: широкая папка не раздувает список
        let wide = dir.join("wide");
        std::fs::create_dir_all(&wide).unwrap();
        for i in 0..(WALK_MAX + 100) {
            std::fs::write(wide.join(format!("f{i}")), "").unwrap();
        }
        assert!(glob_paths(&format!("{}/**", wide.display())).len() <= WALK_MAX);
        // предел глубины
        let mut deep = dir.join("deep");
        for i in 0..(WALK_DEPTH + 5) {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("z"), "").unwrap();
        assert!(glob_paths(&format!("{}/**", dir.join("deep").display())).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
