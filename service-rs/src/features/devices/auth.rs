//! Входы и права: SSH, sudo, su, pkexec, новые пользователи и группы.
//!
//! Linux: если есть journald — `journalctl -f -o json` (встроенная программа systemd): запись
//! принимается, только если её отправил root или ожидаемая программа (_UID/_EXE ставит journald,
//! logger их не подделает). Иначе — /var/log/auth.log с конца, с учётом ротации; отправитель
//! проверяется по pid из тега, а если процесс уже завершился — тревога не выше предупреждения.
//! Каждое событие — строка в auth_events, важные — тревога:
//!   * вход по SSH (по паролю — критично), серия неудачных попыток;
//!   * неверный пароль sudo/su 3+ раз за 10 минут; попытка sudo от пользователя без прав;
//!   * новый пользователь, добавление в группы sudo/adm/docker/lxd/libvirt, смена пароля.
//! Windows: журнал безопасности пока не читается.

// Windows: разбор есть, источника пока нет
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::l10n::tl;

use super::add_row;
use crate::engine::Engine;
use crate::explain::Flag;
use crate::store::now;
use crate::sys::SourceStatus;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const IDENTS: &[&str] = &["sshd", "sshd-session", "sudo", "su", "pkexec", "polkitd", "useradd", "userdel",
    "usermod", "groupadd", "gpasswd", "passwd", "chpasswd", "adduser", "chage"];
const POWER_GROUPS: &[&str] = &["sudo", "adm", "docker", "lxd", "libvirt", "wheel", "root", "shadow", "disk"];

/// Разобранное сообщение.
#[derive(Debug, PartialEq)]
pub enum Ev {
    SshOk { method: String, user: String, ip: String },
    SshFail { user: String, ip: String },
    SshInvalid { user: String, ip: String },
    SudoCmd { user: String, tty: String, as_user: String, command: String },
    SudoFail { user: String, n: u32 },
    SudoNotAllowed { user: String },
    AuthFail { svc: String, who: String },
    SuOk { user: String },
    UserNew { user: String },
    UserDel { user: String },
    GroupAdd { user: String, group: String },
    GroupNew { group: String },
    Passwd { user: String },
    Pkexec { user: String, as_user: String, command: String },
}

fn rx() -> &'static [(&'static str, Regex)] {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        [
            ("ssh_ok", r"Accepted (\S+) for (\S+) from (\S+) port (\d+)"),
            ("ssh_fail", r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)"),
            ("ssh_invalid", r"Invalid user (\S*) from (\S+)"),
            ("sudo_fail", r"^\s*(\S+) : (\d+) incorrect password attempts?"),
            ("sudo_notallowed", r"^\s*(\S+) : (?:user NOT in sudoers|command not allowed)"),
            // после sudo_fail/sudo_notallowed: в их строках тоже есть «TTY=… ; COMMAND=…»
            ("sudo_cmd", r"^\s*(\S+) : (?:.*?; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)$"),
            ("auth_fail", r"pam_unix\((\w+)(?:-l)?:auth\): authentication failure;.*?(?:ruser=(\S*))?.*?user=(\S+)"),
            ("su_ok", r"\(to (\S+)\) (\S+) on"),
            ("user_new", r"new user: name=([^,]+)"),
            ("user_del", r"delete user '([^']+)'"),
            ("group_add", r"add '([^']+)' to (?:shadow )?group '([^']+)'"),
            ("group_add2", r"user (\S+) added by \S+ to group (\S+)"),
            ("group_new", r"new group: name=([^,]+)"),
            ("passwd", r"password changed for (\S+)"),
            ("pkexec", r"(\S+): Executing command \[USER=(\S+)\] \[TTY=\S*\] \[CWD=\S*\] \[COMMAND=(.*)\]"),
        ]
        .into_iter()
        .map(|(k, r)| (k, Regex::new(r).expect("regex")))
        .collect()
    })
}

/// Сообщение журнала -> событие (первое подходящее правило, как в прежней службе).
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse(msg: &str) -> Option<Ev> {
    parse_rules(msg, |_| true)
}

/// Какая программа может написать событие этого вида. Иначе любой пользователь подделает
/// «вход по SSH» через `sudo echo "Accepted password for root …"` (sudo пишет команду в журнал)
/// или через logger с чужим именем.
fn kind_ok(ident: &str, kind: &str) -> bool {
    match kind {
        "ssh_ok" | "ssh_fail" | "ssh_invalid" => ident.starts_with("sshd"),
        "sudo_fail" | "sudo_notallowed" | "sudo_cmd" => ident == "sudo",
        "su_ok" => ident == "su",
        "user_new" | "user_del" | "group_new" => ["useradd", "userdel", "groupadd", "adduser"].contains(&ident),
        "group_add" | "group_add2" => ["usermod", "gpasswd", "useradd", "adduser"].contains(&ident),
        "passwd" => ["passwd", "chpasswd"].contains(&ident),
        "pkexec" => ident == "pkexec",
        _ => true, // auth_fail: служба PAM сверяется в parse_from
    }
}

/// Событие с учётом программы, которая его записала.
pub fn parse_from(ident: &str, msg: &str) -> Option<Ev> {
    let ev = parse_rules(msg, |k| kind_ok(ident, k))?;
    if let Ev::AuthFail { svc, .. } = &ev {
        let ok = svc == ident || (svc == "polkit-1" && ["polkitd", "pkexec"].contains(&ident))
            || (svc == "sshd" && ident.starts_with("sshd"));
        if !ok {
            return None;
        }
    }
    Some(ev)
}

fn parse_rules(msg: &str, allow: impl Fn(&str) -> bool) -> Option<Ev> {
    for (kind, r) in rx() {
        if !allow(kind) {
            continue;
        }
        let Some(c) = r.captures(msg) else { continue };
        let g = |i: usize| c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default();
        return Some(match *kind {
            "ssh_ok" => Ev::SshOk { method: g(1), user: g(2), ip: g(3) },
            "ssh_fail" => Ev::SshFail { user: g(2), ip: g(3) },
            "ssh_invalid" => Ev::SshInvalid { user: g(1), ip: g(2) },
            "sudo_cmd" => Ev::SudoCmd { user: g(1), tty: g(2), as_user: g(4), command: g(5) },
            "sudo_fail" => Ev::SudoFail { user: g(1), n: g(2).parse().unwrap_or(0) },
            "sudo_notallowed" => Ev::SudoNotAllowed { user: g(1) },
            "auth_fail" => {
                let ruser = g(2);
                Ev::AuthFail { svc: g(1), who: if ruser.is_empty() { g(3) } else { ruser } }
            }
            "su_ok" => Ev::SuOk { user: g(2) },
            "user_new" => Ev::UserNew { user: g(1) },
            "user_del" => Ev::UserDel { user: g(1) },
            "group_add" | "group_add2" => Ev::GroupAdd { user: g(1), group: g(2) },
            "group_new" => Ev::GroupNew { group: g(1) },
            "passwd" => Ev::Passwd { user: g(1) },
            _ => Ev::Pkexec { user: g(1), as_user: g(2), command: g(3) },
        });
    }
    None
}

/// Строка syslog -> (программа, сообщение). Форматы: «2026-12-24T15:45:01.80+05:00 host prog[pid]: msg»
/// и классический «Dec 24 15:45:01 host prog[pid]: msg».
#[cfg_attr(not(test), allow(dead_code))]
pub fn split_syslog(line: &str) -> Option<(&str, &str)> {
    split_syslog_pid(line).map(|(i, _, m)| (i, m))
}

/// То же с pid из тега «prog[pid]».
pub fn split_syslog_pid(line: &str) -> Option<(&str, Option<u32>, &str)> {
    let first = line.split(' ').next()?;
    let skip = if first.len() > 10 && first.as_bytes()[0].is_ascii_digit() && first.contains('T') { 2 } else { 4 };
    let mut rest = line;
    for _ in 0..skip {
        rest = rest.trim_start_matches(' ');
        rest = &rest[rest.find(' ')? + 1..];
    }
    let colon = rest.find(": ")?;
    let tag = &rest[..colon];
    let msg = &rest[colon + 2..];
    let ident = tag.split('[').next()?;
    let pid = tag.split_once('[').and_then(|(_, p)| p.strip_suffix(']')).and_then(|p| p.parse().ok());
    Some((ident, pid, msg))
}

/// Насколько можно верить записи журнала.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trust {
    /// Записала ожидаемая программа (или root).
    Ok,
    /// Проверить нельзя (процесс уже завершился): серьёзность понижается.
    Unverified,
    /// Записала другая программа под чужим именем — запись не учитывается.
    Forged,
}

/// Имена исполняемых файлов, которые пишут в журнал под этим именем.
fn exe_names(ident: &str) -> &[&str] {
    match ident {
        "sshd" | "sshd-session" => &["sshd", "sshd-session", "sshd-auth"],
        _ => std::slice::from_ref(IDENTS.iter().find(|i| **i == ident).unwrap_or(&"")),
    }
}

/// Проверка записи: uid отправителя 0 (подделать без root нельзя) или исполняемый файл —
/// ожидаемая системная программа (sudo, pkexec, passwd пишут с uid вызвавшего пользователя).
pub fn verify(ident: &str, uid: Option<u32>, exe: Option<&str>) -> Trust {
    if uid == Some(0) {
        return Trust::Ok;
    }
    let Some(exe) = exe.filter(|x| !x.is_empty()) else { return Trust::Unverified };
    let p = std::path::Path::new(exe);
    let sys = ["/usr/", "/bin/", "/sbin/"].iter().any(|d| exe.starts_with(d)) && !exe.starts_with("/usr/local/");
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if sys && exe_names(ident).contains(&name) {
        Trust::Ok
    } else {
        Trust::Forged
    }
}

/// auth.log: проверить по pid из тега (процесс ещё жив — его исполняемый файл и uid).
#[cfg(target_os = "linux")]
fn verify_pid(ident: &str, pid: Option<u32>) -> Trust {
    let Some(pid) = pid.filter(|p| *p > 0) else { return Trust::Unverified };
    let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else { return Trust::Unverified };
    let exe = exe.to_string_lossy().into_owned();
    // ожидаемая программа — верим; иначе это может быть и uid 0 (root пишет что угодно)
    let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| {
        s.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()?.parse().ok())
    });
    verify(ident, uid, Some(exe.trim_end_matches(" (deleted)")))
}

#[derive(Default)]
pub struct Auth {
    fails: Mutex<HashMap<(String, String), VecDeque<f64>>>,
    active: AtomicBool,
    error: Mutex<Option<String>>,
}

fn hour() -> i64 {
    (now() / 3600.0) as i64
}

impl Auth {
    pub fn start(self: Arc<Self>, e: Arc<Engine>) -> SourceStatus {
        #[cfg(target_os = "linux")]
        {
            let me = self.clone();
            std::thread::Builder::new().name("auth".into()).spawn(move || me.run(e)).ok();
            SourceStatus { name: "auth", ok: true, error: None }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = e;
            let msg = tl("журнал входов Windows пока не читается").to_string();
            *self.error.lock().unwrap() = Some(msg.clone());
            SourceStatus { name: "auth", ok: false, error: Some(msg) }
        }
    }

    pub fn status(&self) -> Value {
        json!({"active": self.active.load(Ordering::Relaxed), "error": *self.error.lock().unwrap()})
    }

    #[cfg(target_os = "linux")]
    fn run(&self, e: Arc<Engine>) {
        let path = std::env::var("NETMON_AUTH_LOG").ok();
        // journald надёжнее auth.log: в нём uid и исполняемый файл отправителя проставляет
        // ядро/journald, их не подделать через logger
        let journald = path.is_none() && std::path::Path::new("/run/systemd/journal/socket").exists();
        let path = path.unwrap_or_else(|| "/var/log/auth.log".into());
        loop {
            if journald && self.journal(&e) {
                std::thread::sleep(std::time::Duration::from_secs(10));
                continue;
            }
            match std::fs::File::open(&path) {
                Ok(_) => {
                    *self.error.lock().unwrap() = None;
                    self.tail_file(&e, &path);
                }
                Err(er) if er.kind() == std::io::ErrorKind::NotFound && !journald => {
                    if !self.journal(&e) {
                        return;
                    }
                }
                Err(er) => {
                    *self.error.lock().unwrap() = Some(format!("{path}: {er}"));
                    self.active.store(false, Ordering::Relaxed);
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
    }

    /// Следить за файлом журнала (как tail -F). Возвращается, если файл пропал.
    #[cfg(target_os = "linux")]
    fn tail_file(&self, e: &Arc<Engine>, path: &str) {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;
        let Ok(mut f) = std::fs::File::open(path) else { return };
        let mut ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
        let mut pos = f.seek(SeekFrom::End(0)).unwrap_or(0); // только новые строки
        self.active.store(true, Ordering::Relaxed);
        let mut part = Vec::<u8>::new();
        let mut buf = vec![0u8; 65536];
        loop {
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pos += n as u64;
                        part.extend_from_slice(&buf[..n]);
                        while let Some(i) = part.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = part.drain(..=i).collect();
                            let line = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
                            if let Some((ident, pid, msg)) = split_syslog_pid(&line) {
                                if IDENTS.contains(&ident) {
                                    // в auth.log нет данных об отправителе: проверяем живой процесс по pid
                                    self.handle(e, ident, msg, verify_pid(ident, pid));
                                }
                            }
                        }
                        if part.len() > 1 << 20 {
                            part.clear();
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
            // ротация: новый файл под тем же именем или файл обрезан
            match std::fs::metadata(path) {
                Ok(m) if m.ino() != ino || m.len() < pos => {
                    let Ok(nf) = std::fs::File::open(path) else { return };
                    f = nf;
                    ino = m.ino();
                    pos = 0;
                    part.clear();
                }
                Ok(_) => {}
                Err(_) => {
                    self.active.store(false, Ordering::Relaxed);
                    return;
                }
            }
        }
    }

    /// Нет auth.log — журнал systemd через journalctl. false — journalctl нет.
    #[cfg(target_os = "linux")]
    fn journal(&self, e: &Arc<Engine>) -> bool {
        use std::io::BufRead;
        let mut cmd = std::process::Command::new("journalctl");
        cmd.args(["-f", "-n", "0", "-o", "json"]);
        for (i, id) in IDENTS.iter().enumerate() {
            if i > 0 {
                cmd.arg("+");
            }
            cmd.arg(format!("SYSLOG_IDENTIFIER={id}"));
        }
        let mut child = match cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn() {
            Ok(c) => c,
            Err(er) => {
                *self.error.lock().unwrap() = Some(tr!("нет /var/log/auth.log, journalctl: {}", er));
                return false;
            }
        };
        self.active.store(true, Ordering::Relaxed);
        if let Some(out) = child.stdout.take() {
            for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let Ok(obj) = serde_json::from_str::<Value>(&line) else { continue };
                let msg = match &obj["MESSAGE"] {
                    Value::String(s) => s.clone(),
                    Value::Array(a) => String::from_utf8_lossy(&a.iter().filter_map(|x| x.as_u64().map(|b| b as u8)).collect::<Vec<_>>())
                        .into_owned(),
                    _ => continue,
                };
                let ident = obj["SYSLOG_IDENTIFIER"].as_str().unwrap_or("").to_string();
                // поля с «_» journald заполняет сам (из учётных данных сокета и /proc), не отправитель
                let uid = obj["_UID"].as_str().and_then(|s| s.parse().ok());
                let trust = verify(&ident, uid, obj["_EXE"].as_str());
                self.handle(e, &ident, &msg, trust);
            }
        }
        let _ = child.wait();
        self.active.store(false, Ordering::Relaxed);
        true
    }

    fn rec(e: &Engine, kind: &str, user: &str, src: &str, detail: &str, aid: Option<i64>) {
        let d: String = detail.chars().take(500).collect();
        add_row(e, "auth_events", json!({"ts": now(), "kind": kind, "user": user, "src": src, "detail": d,
            "alert_id": aid}));
    }

    /// n+ событий за окно (10 минут) по ключу.
    fn burst(&self, kind: &str, who: &str, n: usize) -> bool {
        let t = now();
        let mut m = self.fails.lock().unwrap();
        if m.len() > 10000 {
            m.retain(|_, q| q.back().is_some_and(|&x| t - x < 600.0));
        }
        let q = m.entry((kind.to_string(), who.to_string())).or_default();
        q.push_back(t);
        while q.front().is_some_and(|&x| t - x > 600.0) {
            q.pop_front();
        }
        q.len() >= n
    }

    fn cut(s: &str, n: usize) -> String {
        s.chars().take(n).collect()
    }

    pub fn handle(&self, e: &Arc<Engine>, ident: &str, msg: &str, trust: Trust) {
        if trust == Trust::Forged {
            println!("! журнал входов: запись под именем {ident} от другой программы — пропущена");
            return;
        }
        let Some(ev) = parse_from(ident, msg) else { return };
        let raise = |sev: &str, key: String, title: &str, detail: String, mut reasons: Vec<Flag>| {
            // не подтверждено, что запись сделала настоящая программа — не выше «предупреждения»
            let (sev, detail) = if trust == Trust::Unverified {
                reasons.push(("info", tl("Не удалось проверить, что запись сделала именно эта программа: \
                    процесс уже завершился. Любой пользователь может записать в журнал похожую строку.").into()));
                (if sev == "critical" { "warning" } else { sev }, tr!("не подтверждено: {}", detail))
            } else {
                (sev, detail)
            };
            e.raise(sev, "auth", "(вход)", &key, title, &detail, reasons, vec![], None, None)
        };
        match ev {
            Ev::SshOk { method, user, ip } => {
                let crit = method == "password" || method == "keyboard-interactive/pam";
                let aid = raise(if crit { "critical" } else { "warning" }, format!("ssh_ok:{user}|{ip}|{}", hour()),
                    tl("Вход по SSH"), tr!("{} с {} ({})", user, ip, method),
                    vec![(if crit { "critical" } else { "serious" },
                        tr!("На этот компьютер вошли по SSH под пользователем {} с адреса {}, способ: {}.", user, ip, method)),
                        ("info", tl("Если это не вы — сразу смените пароль, проверьте ~/.ssh/authorized_keys и выключите \
                            SSH-сервер: sudo systemctl disable --now ssh").into())]);
                Self::rec(e, "ssh_ok", &user, &ip, msg, aid);
            }
            Ev::SshFail { user, ip } | Ev::SshInvalid { user, ip } => {
                Self::rec(e, "ssh_fail", &user, &ip, msg, None);
                if self.burst("ssh", &ip, 5) {
                    raise("warning", format!("ssh_brute:{ip}|{}", hour()), tl("Подбор пароля SSH"),
                        tr!("с {}: 5+ неудачных входов за 10 минут", ip),
                        vec![("serious", tr!("С адреса {} пробуют войти по SSH (последний раз — как {}).", ip, user)),
                            ("info", tl("Если SSH-сервер не нужен — выключите его; если нужен — только ключи \
                                (PasswordAuthentication no).").into())]);
                }
            }
            Ev::SudoCmd { user, tty, as_user, command } => {
                if ident == "sudo" {
                    Self::rec(e, "sudo", &user, &tty, &format!("{as_user}: {command}"), None);
                }
            }
            Ev::SudoFail { user, n } => {
                Self::rec(e, "sudo_fail", &user, "", msg, None);
                if n >= 3 {
                    self.fail_alert(e, &user, &tr!("{} неверных пароля sudo подряд", n));
                }
            }
            Ev::SudoNotAllowed { user } => {
                if user == "nobody" && msg.contains("COMMAND=/usr/bin/true") {
                    return; // самопроверка netmon
                }
                let tail = Self::cut(msg.rsplit(';').next().unwrap_or("").trim(), 150);
                let aid = raise("critical", format!("sudo_denied:{user}"), tl("Попытка sudo без прав"), format!("{user}: {tail}"),
                    vec![("critical", tr!("Пользователь {} не имеет права на sudo, но попробовал. Так выглядит \
                        попытка повысить права от имени служебного пользователя (веб-сервер, взломанная служба).", user)),
                        ("info", Self::cut(msg, 300))]);
                Self::rec(e, "sudo_denied", &user, "", msg, aid);
            }
            Ev::AuthFail { svc, who } => {
                Self::rec(e, &format!("{svc}_fail"), &who, "", msg, None);
                if ["sudo", "su", "polkit-1", "pkexec"].contains(&svc.as_str()) && self.burst(&svc, &who, 3) {
                    self.fail_alert(e, &who, &tr!("неверный пароль ({}) 3+ раз за 10 минут", svc));
                }
            }
            Ev::SuOk { user } => {
                if ident == "su" {
                    Self::rec(e, "su", &user, "", msg, None);
                }
            }
            Ev::Pkexec { user, as_user, command } => Self::rec(e, "pkexec", &user, "", &format!("{as_user}: {command}"), None),
            Ev::UserNew { user } => {
                let aid = raise("critical", format!("user_new:{user}"), tl("Создан пользователь"), user.clone(),
                    vec![("critical", tr!("В системе появился пользователь {}. Создание скрытого пользователя — \
                        способ закрепиться после взлома.", user)),
                        ("info", Self::cut(msg, 300)),
                        ("info", tl("Пакеты при установке тоже создают служебных пользователей (без пароля и оболочки) — \
                            это норма.").into())]);
                Self::rec(e, "user_new", &user, "", msg, aid);
            }
            Ev::UserDel { user } => Self::rec(e, "user_del", &user, "", msg, None),
            Ev::GroupAdd { user, group } => {
                let mut aid = None;
                if POWER_GROUPS.contains(&group.as_str()) {
                    aid = raise("critical", format!("group:{user}|{group}"), tl("Пользователю дали права"),
                        tr!("{} → группа {}", user, group),
                        vec![("critical", tr!("{} добавлен в группу {} — это права администратора или \
                            равносильные им.", user, group)), ("info", Self::cut(msg, 300))]);
                }
                Self::rec(e, "group_add", &user, &group, msg, aid);
            }
            Ev::GroupNew { group } => Self::rec(e, "group_new", &group, "", msg, None),
            Ev::Passwd { user } => {
                let aid = raise("warning", format!("passwd:{user}|{}", (now() / 60.0) as i64), tl("Сменён пароль"), user.clone(),
                    vec![("serious", tr!("Пароль пользователя {} изменён. Если это не вы — кто-то получил root.", user))]);
                Self::rec(e, "passwd", &user, "", msg, aid);
            }
        }
    }

    fn fail_alert(&self, e: &Arc<Engine>, user: &str, what: &str) {
        e.raise("warning", "auth", "(вход)", &format!("sudo_fail:{user}|{}", hour()), tl("Неверный пароль sudo"),
            &format!("{user}: {what}"),
            vec![("serious", tl("Несколько неверных паролей подряд. Если это не вы ошиблись — какая-то программа подбирает \
                ваш пароль, чтобы получить root.").into()),
                ("info", tl("Посмотрите «Запуски» за эти минуты: кто вызывал sudo.").into())],
            vec![], None, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_split() {
        assert_eq!(split_syslog("2026-12-24T15:45:01.805973+05:00 pc sshd[123]: Accepted publickey for a from 1.2.3.4 port 5 ssh2"),
            Some(("sshd", "Accepted publickey for a from 1.2.3.4 port 5 ssh2")));
        assert_eq!(split_syslog("Dec  4 15:45:01 pc sudo:     bob : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"),
            Some(("sudo", "    bob : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")));
        assert_eq!(split_syslog("garbage"), None);
    }

    #[test]
    fn parses() {
        assert_eq!(parse("Accepted password for bob from 10.0.0.5 port 4242 ssh2"),
            Some(Ev::SshOk { method: "password".into(), user: "bob".into(), ip: "10.0.0.5".into() }));
        assert_eq!(parse("Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"),
            Some(Ev::SshFail { user: "admin".into(), ip: "1.2.3.4".into() }));
        assert_eq!(parse("Invalid user test from 5.6.7.8 port 1"), Some(Ev::SshInvalid { user: "test".into(), ip: "5.6.7.8".into() }));
        assert_eq!(parse("    bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update"),
            Some(Ev::SudoCmd { user: "bob".into(), tty: "pts/1".into(), as_user: "root".into(), command: "/usr/bin/apt update".into() }));
        assert_eq!(parse("    bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"),
            Some(Ev::SudoFail { user: "bob".into(), n: 3 }));
        assert_eq!(parse("www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"),
            Some(Ev::SudoNotAllowed { user: "www-data".into() }));
        assert_eq!(parse("pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/1 ruser=bob rhost=  user=bob"),
            Some(Ev::AuthFail { svc: "sudo".into(), who: "bob".into() }));
        assert_eq!(parse("pam_unix(su-l:auth): authentication failure; logname= uid=1000 euid=0 tty=pts/2 ruser= rhost=  user=root"),
            Some(Ev::AuthFail { svc: "su".into(), who: "root".into() }));
        assert_eq!(parse("(to root) bob on pts/3"), Some(Ev::SuOk { user: "bob".into() }));
        assert_eq!(parse("new user: name=evil, UID=1001, GID=1001, home=/home/evil, shell=/bin/bash, from=/dev/pts/1"),
            Some(Ev::UserNew { user: "evil".into() }));
        assert_eq!(parse("add 'evil' to group 'sudo'"), Some(Ev::GroupAdd { user: "evil".into(), group: "sudo".into() }));
        assert_eq!(parse("add 'evil' to shadow group 'sudo'"), Some(Ev::GroupAdd { user: "evil".into(), group: "sudo".into() }));
        assert_eq!(parse("user evil added by root to group docker"), Some(Ev::GroupAdd { user: "evil".into(), group: "docker".into() }));
        assert_eq!(parse("new group: name=g1, GID=1002"), Some(Ev::GroupNew { group: "g1".into() }));
        assert_eq!(parse("pam_unix(passwd:chauthtok): password changed for bob"), Some(Ev::Passwd { user: "bob".into() }));
        assert_eq!(parse("bob: Executing command [USER=root] [TTY=unknown] [CWD=/home/bob] [COMMAND=/usr/bin/true]"),
            Some(Ev::Pkexec { user: "bob".into(), as_user: "root".into(), command: "/usr/bin/true".into() }));
        assert_eq!(parse("pam_unix(cron:session): session opened for user root"), None);
    }

    #[test]
    fn forged_entries() {
        let fake = "Accepted password for root from 203.0.113.5 port 22 ssh2";
        // logger -t sshd: пишет пользователь (uid 1000), исполняемый файл — logger
        assert_eq!(verify("sshd", Some(1000), Some("/usr/bin/logger")), Trust::Forged);
        assert_eq!(verify("sshd", Some(1000), None), Trust::Unverified);
        assert_eq!(verify("sshd", Some(0), None), Trust::Ok);
        assert_eq!(verify("sshd", Some(1000), Some("/usr/sbin/sshd")), Trust::Ok);
        assert_eq!(verify("sudo", Some(1000), Some("/usr/bin/sudo")), Trust::Ok);
        assert_eq!(verify("sudo", Some(1000), Some("/home/u/sudo")), Trust::Forged);
        assert_eq!(verify("sudo", Some(1000), Some("/usr/local/bin/sudo")), Trust::Forged);
        assert_eq!(verify("useradd", Some(1000), Some("/usr/bin/sudo")), Trust::Forged);
        // настоящий sudo пишет команду пользователя: «вход по SSH» из неё не извлекается
        let sudo_line = format!("    bob : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/echo {fake}");
        assert!(matches!(parse_from("sudo", &sudo_line), Some(Ev::SudoCmd { .. })));
        assert!(matches!(parse_from("sshd", fake), Some(Ev::SshOk { .. })));
        assert!(!matches!(parse_from("sudo", "x new user: name=evil, UID=1"), Some(Ev::UserNew { .. })));
        assert!(!matches!(parse_from("sudo", "add 'evil' to group 'sudo'"), Some(Ev::GroupAdd { .. })));
        assert!(matches!(parse_from("usermod", "add 'evil' to group 'sudo'"), Some(Ev::GroupAdd { .. })));
        // служба PAM должна совпадать с программой
        assert_eq!(parse_from("sudo", "pam_unix(su:auth): authentication failure; logname= uid=1000 euid=0 tty= ruser= rhost=  user=root"), None);
        assert!(parse_from("su", "pam_unix(su:auth): authentication failure; logname= uid=1000 euid=0 tty= ruser= rhost=  user=root").is_some());
        assert_eq!(split_syslog_pid("Dec  4 15:45:01 pc sshd[77]: hi"), Some(("sshd", Some(77), "hi")));
    }
}
