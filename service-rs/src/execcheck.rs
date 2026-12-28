//! Контроль запусков: откуда запущено, кем, с какой командной строкой. Подозрительное —
//! тревога; обычное для этого компьютера выучивается в profile_exec.yaml.
use crate::l10n::tl;

use crate::profile::{load_yaml, save_yaml};
use crate::sys::{self, basename, norm_exe};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::OnceLock;

const RISKY_PARENTS: &[&str] = &["brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin",
    "thunderbird", "telegram-desktop", "Telegram", "evince", "okular", "atril", "xreader", "soffice.bin",
    "libreoffice", "discord", "slack", "zoom", "skypeforlinux", "teams", "teams-for-linux", "wps", "et", "wpp",
    "file-roller", "engrampa", "ark", "evolution", "geary", "transmission-gtk", "qbittorrent", "vlc", "totem", "eog",
    "gimp", "msedge", "winword", "excel", "powerpnt", "outlook", "acrord32", "acrobat"];
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox", "cmd", "powershell",
    "pwsh"];
const DANGEROUS_EXTRA: &[&str] = &["python", "python3", "perl", "ruby", "php", "node", "curl", "wget", "nc", "ncat",
    "netcat", "socat", "base64", "openssl", "telnet", "ssh", "scp", "crontab", "systemctl", "chmod", "pkexec", "sudo",
    "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin"];
const INTERPRETERS: &[&str] = &["python", "python3", "perl", "ruby", "php", "node"];

const CMD_PATTERNS: &[(&str, &str, &str, &str)] = &[
    ("pipe_sh", "critical", r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da|z)?sh\b",
        "Скачивает скрипт из интернета и сразу выполняет его (curl | sh)."),
    ("pipe_py", "critical", r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(python|perl|ruby|node)",
        "Скачивает и сразу выполняет код (curl | python)."),
    ("devtcp", "critical", r"/dev/(tcp|udp)/", "Открывает сетевое соединение средствами bash — типичный reverse shell."),
    ("nc_exec", "critical", r"\b(nc|ncat|netcat)\b.*\s-[a-z]*[ec]\b",
        "netcat запускает командную оболочку для удалённого управления."),
    ("socat_exec", "critical", r"\bsocat\b.*\b(exec|system):", "socat запускает программу для удалённого управления."),
    ("b64_sh", "critical", r"base64\s+(-d|--decode)[^|]*\|\s*(ba|da|z)?sh",
        "Расшифровывает скрытый (base64) скрипт и выполняет его."),
    ("py_revshell", "critical", r"python[0-9.]*\s+-c\s+.*socket.*(subprocess|pty|dup2)",
        "Однострочник Python с сокетом и запуском оболочки — reverse shell."),
    ("perl_socket", "serious", r"\bperl\s+-e\s+.*socket", "Однострочник Perl с сетевым сокетом."),
    ("chmod_tmp", "serious", r"chmod\s+[+0-7ugoa]*x?\S*\s+/(tmp|dev/shm|var/tmp)/",
        "Делает исполняемым файл во временной папке."),
    ("authkeys", "critical", r">>?\s*\S*\.ssh/authorized_keys",
        "Дописывает ключ в authorized_keys — даёт кому-то удалённый вход по SSH."),
    ("nohist", "serious", r"unset\s+HISTFILE|history\s+-c|HISTFILE=/dev/null|HISTSIZE=0",
        "Отключает историю команд — заметает следы."),
    ("preload", "serious", r"\bLD_PRELOAD=", "Подгружает стороннюю библиотеку (LD_PRELOAD)."),
    ("miner", "critical", r"xmrig|minerd|cpuminer|stratum\+(tcp|ssl)://|--donate-level", "Признаки майнера криптовалюты."),
    ("dl_tmp_exec", "critical",
        r"\b(curl|wget)\b.*-[oO]\s*/(tmp|dev/shm|var/tmp)/\S+.*(&&|;)\s*\S*(chmod|/(tmp|dev/shm|var/tmp)/)",
        "Скачивает файл во временную папку и запускает его."),
    ("ps_encoded", "critical", r"powershell(\.exe)?\s.*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
        "PowerShell выполняет скрытую (закодированную) команду."),
    ("ps_download", "critical", r"(iex|invoke-expression).*(downloadstring|invoke-webrequest|iwr|net\.webclient)",
        "PowerShell скачивает и сразу выполняет код."),
    ("certutil_dl", "critical", r"certutil(\.exe)?\s.*-urlcache", "certutil скачивает файл — частый приём вредоносов."),
];

fn cmd_rx() -> &'static Vec<(&'static str, &'static str, Regex, &'static str)> {
    static R: OnceLock<Vec<(&str, &str, Regex, &str)>> = OnceLock::new();
    R.get_or_init(|| {
        CMD_PATTERNS
            .iter()
            .map(|(i, l, r, t)| (*i, *l, RegexBuilder::new(r).case_insensitive(true).build().unwrap(), *t))
            .collect()
    })
}

fn download_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[/\\](Downloads|Загрузки|Desktop|Рабочий стол)[/\\]").unwrap())
}

/// Имя без версии и расширения: python3.12 -> python, powershell.exe -> powershell.
pub fn base(path: &str) -> String {
    let b = basename(path).trim_end_matches(".exe").trim_end_matches(".EXE");
    let s = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if s.is_empty() { b.to_string() } else { s.to_string() }
}

pub struct ExecProfile {
    path: PathBuf,
    pub d: Map<String, Value>,
    pub dirty: bool,
}

impl ExecProfile {
    pub fn load(path: PathBuf) -> Self {
        let mut d = load_yaml(&path);
        for k in ["unusual_parents", "cmd_allow", "allowed_paths", "known_unpackaged"] {
            if !d.get(k).is_some_and(|v| v.is_array()) {
                d.insert(k.into(), json!([]));
            }
        }
        if !d.get("chains").is_some_and(|v| v.is_object()) {
            d.insert("chains".into(), json!({}));
        }
        ExecProfile { path, d, dirty: false }
    }

    pub fn save(&mut self) {
        save_yaml(&self.path, "# Профиль запусков (netmon). unusual_parents — кому можно запускать из /tmp и\n\
            # памяти; chains — какие дочерние программы нормальны для браузеров/офиса и т.п.\n", &self.d);
        self.dirty = false;
    }

    fn has(&self, key: &str, v: &str) -> bool {
        self.d[key].as_array().is_some_and(|a| a.iter().any(|x| x == v))
    }

    fn add(&mut self, key: &str, v: &str) {
        if v.is_empty() || self.has(key, v) {
            return;
        }
        let a = self.d.get_mut(key).and_then(|x| x.as_array_mut()).unwrap();
        a.push(json!(v));
        a.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
        self.dirty = true;
    }

    fn chain_ok(&self, parent: &str, child: &str) -> bool {
        self.d["chains"][parent].as_array().is_some_and(|a| a.iter().any(|x| x == child))
    }

    fn add_chain(&mut self, parent: &str, child: &str) {
        if self.chain_ok(parent, child) {
            return;
        }
        let ch = self.d.get_mut("chains").and_then(|c| c.as_object_mut()).unwrap();
        let l = ch.entry(parent.to_string()).or_insert_with(|| json!([]));
        if let Some(a) = l.as_array_mut() {
            a.push(json!(child));
        }
        self.dirty = true;
    }

    pub fn allow(&mut self, act: &Value) {
        let s = |k: &str| act[k].as_str().unwrap_or("").to_string();
        match act["type"].as_str().unwrap_or("") {
            "exec_parent" => self.add("unusual_parents", &s("parent")),
            "exec_chain" => self.add_chain(&s("parent"), &s("child")),
            "exec_cmd" => self.add("cmd_allow", &format!("{}|{}", s("parent"), s("pattern"))),
            "exec_path" => self.add("allowed_paths", &s("path")),
            _ => {}
        }
        self.save();
    }
}

/// Итог проверки запуска.
pub struct Checked {
    pub row: Map<String, Value>,
    /// (severity, key, detail, reasons, allows) — если нужна тревога.
    pub alert: Option<(String, String, String, Vec<(&'static str, String)>, Vec<Value>)>,
}

pub fn check(prof: &mut ExecProfile, learning: bool, pid: u32, ppid: u32, uid: u32, filename: &str) -> Option<Checked> {
    let me = sys::my_pid();
    if pid == me || ppid == me {
        return None;
    }
    let chain = sys::ancestors(ppid, 6);
    if chain.iter().any(|c| c.pid == me) {
        return None; // собственные подпроцессы netmon
    }
    let info = sys::proc_info(pid);
    let real = info.real.clone().unwrap_or_else(|| filename.to_string());
    let cmdline = if info.cmdline.is_empty() { filename.to_string() } else { info.cmdline.clone() };
    let (pexe, pname) = match chain.first() {
        Some(p) => (
            p.exe.clone().unwrap_or_else(|| format!("<{}>", p.name)),
            p.exe.as_deref().map(base).filter(|b| !b.is_empty()).unwrap_or_else(|| p.name.clone()),
        ),
        None => (format!("<{}>", info.parent), info.parent.clone()),
    };
    let mut package = sys::package_of(&real);
    if package.is_none() && real.starts_with('/') && !std::path::Path::new(&real).exists() && info.other_mnt {
        package = Some(tl("внутри snap/контейнера").into());
    }
    let pkg = package.clone().unwrap_or_default();
    let tmp = |p: &str| sys::is_tmp(p);
    // (level, id, text, action, allowed)
    let mut flags: Vec<(&str, String, String, Option<Value>, bool)> = Vec::new();

    // 1. откуда запущено
    let fd_launch = filename.starts_with("/dev/fd/") || filename.starts_with("/proc/self/fd/");
    let fexec_pkg = fd_launch && !info.deleted && real.starts_with('/') && !real.starts_with("/memfd:")
        && (pkg.starts_with("deb:") || pkg.starts_with("snap:"));
    let loc = if (real.starts_with("/memfd:") || fd_launch || info.deleted) && !fexec_pkg {
        Some(("critical", "memfd", tl("Программа запущена из памяти или удалённого файла — «бесфайловый» запуск, так прячутся вредоносы.")))
    } else if tmp(&real) || tmp(filename) {
        Some(("critical", "tmp", tl("Программа запущена из временной папки — нормальные приложения туда себя не ставят.")))
    } else if INTERPRETERS.contains(&base(&real).as_str()) && cmdline.split_whitespace().skip(1).any(tmp) {
        Some(("serious", "tmp_script", tl("Интерпретатор выполняет скрипт из временной папки.")))
    } else {
        None
    };
    if let Some((l, id, t)) = loc {
        let ok = prof.has("unusual_parents", &pexe);
        if learning {
            prof.add("unusual_parents", &pexe);
        }
        flags.push((l, id.into(), t.into(),
            Some(json!({"label": tr!("Нормально для {}: разрешить ему такие запуски", pname), "type": "exec_parent",
                "parent": pexe})), ok || learning));
    }
    if download_rx().is_match(&real) || download_rx().is_match(filename) {
        let ok = prof.has("allowed_paths", &real) || prof.has("allowed_paths", filename);
        if learning {
            prof.add("allowed_paths", &real);
        }
        flags.push(("serious", "downloads".into(),
            tl("Запущен файл из «Загрузок» / с рабочего стола — проверьте, что вы его знаете.").into(),
            Some(json!({"label": tl("Я знаю этот файл"), "type": "exec_path", "path": real})), ok || learning));
    }

    // 2. кто запустил
    let child = base(&real);
    let script_child = cmdline.split_whitespace().next().map(base).unwrap_or_else(|| child.clone());
    let dangerous = |c: &str| SHELLS.contains(&c) || DANGEROUS_EXTRA.contains(&c);
    if RISKY_PARENTS.contains(&pname.as_str()) && (dangerous(&child) || dangerous(&script_child)) {
        let ok = prof.chain_ok(&pexe, &child);
        if learning {
            prof.add_chain(&pexe, &child);
        }
        flags.push(("critical", "chain".into(),
            tr!("{} запустил {}. Браузеры, офис, мессенджеры и просмотрщики открывают чужие файлы — запуск \
                оболочки/интерпретатора из них — типичный признак эксплойта или вредного макроса.", pname, child),
            Some(json!({"label": tr!("Нормально: разрешить {} → {}", pname, child), "type": "exec_chain",
                "parent": pexe, "child": child})), ok || learning));
    }

    // 3. что делает
    for (id, level, rx, text) in cmd_rx() {
        if rx.is_match(&cmdline) {
            let key = format!("{pexe}|{id}");
            let ok = prof.has("cmd_allow", &key);
            if learning {
                prof.add("cmd_allow", &key);
            }
            flags.push((level, format!("cmd:{id}"), tl(text).to_string(),
                Some(json!({"label": tl("Это я / это нормально"), "type": "exec_cmd", "parent": pexe, "pattern": id})),
                ok || learning));
        }
    }

    // 4. новый файл не из пакета (только пометка)
    if real.starts_with('/') && package.is_none() && !tmp(&real) {
        let n = norm_exe(&real);
        if !prof.has("known_unpackaged", &n) {
            prof.add("known_unpackaged", &n);
            if !learning {
                flags.push(("info", "new_binary".into(), tl("Новый исполняемый файл не из пакета — раньше не запускался.").into(),
                    None, true));
            }
        }
    }

    let chain_rev: Vec<&sys::Ancestor> = chain.iter().rev().collect();
    let chain_txt = {
        let s = chain_rev.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(" › ");
        if s.is_empty() { "?".to_string() } else { s }
    };
    let chain_json: Vec<Value> = chain_rev.iter().map(|c| json!({"pid": c.pid, "name": c.name, "exe": c.exe})).collect();
    let flags_json: Vec<Value> = flags.iter().map(|(l, i, t, _, a)| json!({"level": l, "id": i, "text": t, "allowed": a}))
        .collect();
    let std = crate::standard::exec_reason(filename, &real, &cmdline, &pkg, &chain_json, &flags_json);
    let mut row = Map::new();
    row.insert("ts".into(), json!(crate::store::now()));
    row.insert("pid".into(), json!(pid));
    row.insert("ppid".into(), json!(ppid));
    row.insert("uid".into(), json!(uid));
    row.insert("user".into(), json!(info.user));
    row.insert("path".into(), json!(filename));
    row.insert("real".into(), json!(real));
    row.insert("exe".into(), json!(norm_exe(&real)));
    row.insert("cmdline".into(), json!(cmdline.chars().take(2000).collect::<String>()));
    row.insert("chain".into(), json!(Value::Array(chain_json).to_string()));
    row.insert("package".into(), json!(package));
    row.insert("flags".into(), json!(Value::Array(flags_json).to_string()));
    row.insert("std".into(), json!(std));

    let alert_flags: Vec<_> = flags.iter().filter(|f| !f.4 && matches!(f.0, "critical" | "serious")).collect();
    let alert = if alert_flags.is_empty() {
        None
    } else {
        let sev = if alert_flags.iter().any(|f| f.0 == "critical") { "critical" } else { "warning" };
        let mut reasons: Vec<(&'static str, String)> = flags
            .iter()
            .filter(|f| !f.4)
            .map(|f| (static_level(f.0), f.2.clone()))
            .collect();
        let short_cmd: String = cmdline.chars().take(400).collect();
        reasons.push(("info", tr!("Цепочка запуска: {} › {}", chain_txt, child)));
        reasons.push(("info", tr!("Командная строка: {}", short_cmd)));
        reasons.push(("info", tr!("Файл: {}{}; пользователь: {}; {}", real, if filename != real { tr!(" (скрипт {})", filename) } else { String::new() }, info.user, package.as_deref().unwrap_or(tl("не из пакета")))));
        let allows: Vec<Value> = alert_flags.iter().filter_map(|f| f.3.clone()).collect();
        let mut ids: Vec<&str> = alert_flags.iter().map(|f| f.1.as_str()).collect();
        ids.sort();
        ids.dedup();
        let key = format!("exec:{pexe}|{}|{}", norm_exe(&real), ids.join(","));
        let detail = format!("{chain_txt} › {}", cmdline.chars().take(200).collect::<String>());
        Some((sev.to_string(), key, detail, reasons, allows))
    };
    Some(Checked { row, alert })
}

fn static_level(l: &str) -> &'static str {
    match l {
        "critical" => "critical",
        "serious" => "serious",
        "warning" => "warning",
        _ => "info",
    }
}
