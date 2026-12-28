//! Проверка настроек безопасности компьютера: что открыто, что не включено, как исправить.
//!
//! Каждая проверка → {id, group, title, status: ok|warn|bad|info, detail, fix, why}.
//! Запускается через минуту после старта, раз в сутки и по кнопке; результат хранится в памяти.
//! Ничего не меняет — только смотрит и подсказывает команду.
//!
//! Linux: файлы системы, /proc, /sys, sock_diag (вместо ss), сокет Docker (вместо docker ps),
//! /proc/self/mountinfo и /sys/block (вместо lsblk/findmnt), разбор sshd_config (вместо sshd -T).
//! Встроенные программы — только где без них никак: nft (правила файрвола), apt и snap
//! (ожидающие обновления), gsettings (блокировка экрана, от имени пользователя).
//! Windows: пока не перенесено.
use crate::l10n::tl;

use crate::engine::Engine;
use crate::sys::SourceStatus;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub fn r(id: &str, group: &str, title: &str, status: &str, detail: impl Into<String>, fix: Option<String>, why: Option<&str>) -> Value {
    json!({"id": id, "group": group, "title": title, "status": status, "detail": detail.into(), "fix": fix, "why": why})
}

#[derive(Default)]
pub struct Audit {
    results: Mutex<(Vec<Value>, Option<f64>)>,
    running: AtomicBool,
}

impl Audit {
    pub fn start(self: Arc<Self>, e: Arc<Engine>) -> SourceStatus {
        let me = self.clone();
        std::thread::Builder::new()
            .name("audit".into())
            .spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(
                    std::env::var("NETMON_AUDIT_DELAY").ok().and_then(|s| s.parse().ok()).unwrap_or(60)));
                loop {
                    me.run(&e);
                    std::thread::sleep(std::time::Duration::from_secs(86400));
                }
            })
            .ok();
        SourceStatus { name: "audit", ok: true, error: None }
    }

    pub fn run_async(self: Arc<Self>, e: Arc<Engine>) {
        if !self.running.load(Ordering::Relaxed) {
            std::thread::Builder::new().name("audit-now".into()).spawn(move || self.run(&e)).ok();
        }
    }

    pub fn run(&self, e: &Engine) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let out = checks::all(e);
        *self.results.lock().unwrap() = (out, Some(crate::store::now()));
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn status(&self) -> Value {
        let (res, ts) = self.results.lock().unwrap().clone();
        let n = |s: &str| res.iter().filter(|r| r["status"] == s).count();
        json!({"ts": ts, "running": self.running.load(Ordering::Relaxed), "results": res,
            "counts": {"ok": n("ok"), "warn": n("warn"), "bad": n("bad"), "info": n("info")}})
    }
}

#[cfg(not(target_os = "linux"))]
mod checks {
    use super::*;

    pub fn all(_e: &Engine) -> Vec<Value> {
        vec![r("os", tl("Прочее"), tl("Проверка настроек"), "info",
            tl("в Windows проверка настроек безопасности пока не перенесена"), None, None)]
    }
}

#[cfg(target_os = "linux")]
pub mod checks {
    use super::super::{fname, human_users, ls, read, run_cmd, HumanUser};
    use crate::features::aiwatch::safe::{self, Base};
    use super::*;
    use regex::Regex;
    use std::collections::{BTreeSet, HashMap};
    use std::path::Path;
    use std::time::Duration;

    type Check = fn(&Engine) -> Vec<Value>;

    pub fn all(e: &Engine) -> Vec<Value> {
        let list: &[(&str, Check)] = &[
            ("firewall", firewall), ("listening", listening), ("docker", docker), ("ssh_server", ssh_server),
            ("ssh_keys", ssh_keys), ("cloud_creds", cloud_creds), ("updates", updates), ("reboot", reboot),
            ("sudo", sudo), ("kernel", kernel), ("secure_boot", secure_boot), ("disk", disk),
            ("screen_lock", screen_lock), ("remote_desktop", remote_desktop), ("autologin", autologin), ("kdeconnect", kdeconnect),
            ("browser_ext_hint", browser_ext_hint), ("pentest_isolation", pentest_isolation), ("trust", trust), ("netmon_self", netmon_self),
        ];
        let mut out = Vec::new();
        out.extend(super::super::risk::checks(e));
        for (name, f) in list {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(e))) {
                Ok(v) => out.extend(v),
                Err(_) => out.push(r(name, tl("Прочее"), name, "info", tl("проверка не удалась"), None, None)),
            }
        }
        out
    }

    fn rd(p: impl AsRef<Path>) -> String {
        read(p).unwrap_or_default()
    }

    fn which(name: &str) -> bool {
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
        path.split(':').any(|d| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(Path::new(d).join(name)).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    }

    fn cmd(prog: &str, args: &[&str], secs: u64) -> (i32, String, String) {
        let mut c = std::process::Command::new(prog);
        c.args(args).env("LC_ALL", "C");
        run_cmd(&mut c, Duration::from_secs(secs))
    }

    // ------------------------------------------------------------ сеть

    /// Есть ли цепочка input с политикой drop в выводе `nft list ruleset`.
    pub fn nft_drop_input(out: &str) -> bool {
        let re = Regex::new(r"chain (\S+) \{\s*type filter hook input priority [^;]+; policy (\w+);").unwrap();
        let found = re.captures_iter(out).any(|c| &c[2] == "drop");
        found
    }

    fn firewall(_e: &Engine) -> Vec<Value> {
        let (rc, out, _) = cmd("nft", &["list", "ruleset"], 15);
        if rc != 0 {
            return vec![r("fw", tl("Сеть"), tl("Файрвол на входящие"), "info",
                if crate::sys::is_root() { tl("не удалось прочитать правила nftables") } else { tl("не удалось прочитать правила nftables (нужен root)") },
                None, None)];
        }
        let ufw_on = rd("/etc/ufw/ufw.conf").contains("ENABLED=yes");
        if nft_drop_input(&out) || ufw_on {
            return vec![r("fw", tl("Сеть"), tl("Файрвол на входящие"), "ok",
                tr!("входящие соединения по умолчанию запрещены{}", if ufw_on { " (ufw)" } else { "" }), None, None)];
        }
        vec![r("fw", tl("Сеть"), tl("Файрвол на входящие"), "bad",
            tl("входящие не фильтруются: любой порт, открытый программой на 0.0.0.0, доступен всем в той же сети \
             (кафе, гостиница, офис)"),
            Some("sudo ufw default deny incoming && sudo ufw default allow outgoing && sudo ufw enable".into()),
            Some(tl("Docker публикует порты в обход ufw — для него см. отдельную проверку.")))]
    }

    /// Слушающие сокеты: (proto, адрес, порт, имя процесса).
    fn listeners() -> Option<Vec<(&'static str, std::net::IpAddr, u16, String)>> {
        use crate::sys::sockdiag;
        let nl = crate::sys::netlink::Netlink::open(4, 0).ok()?;
        let socks = sockdiag::snapshot(&nl).ok()?;
        let ls: Vec<_> = socks
            .into_iter()
            .filter(|s| (s.proto == "tcp" && s.state == 10) || (s.proto == "udp" && s.state == 7))
            .collect();
        let want: BTreeSet<u32> = ls.iter().map(|s| s.inode).collect();
        let owners = inode_owners(&want);
        Some(ls.into_iter().map(|s| {
            let name = owners.get(&s.inode).map(|pid| rd(format!("/proc/{pid}/comm")).trim().to_string())
                .filter(|n| !n.is_empty()).unwrap_or_else(|| "?".into());
            (s.proto, s.src, s.sport, name)
        }).collect())
    }

    /// inode сокета -> pid (по /proc/*/fd; чужие процессы видны только root).
    fn inode_owners(want: &BTreeSet<u32>) -> HashMap<u32, u32> {
        let mut out = HashMap::new();
        for d in ls("/proc") {
            let Some(pid) = fname(&d).parse::<u32>().ok() else { continue };
            for fd in ls(d.join("fd")) {
                let Ok(l) = std::fs::read_link(&fd) else { continue };
                let l = l.to_string_lossy();
                if let Some(ino) = l.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|n| n.parse::<u32>().ok()) {
                    if want.contains(&ino) {
                        out.entry(ino).or_insert(pid);
                    }
                }
            }
            if out.len() == want.len() {
                break;
            }
        }
        out
    }

    fn listening(_e: &Engine) -> Vec<Value> {
        let Some(l) = listeners() else { return vec![] };
        let exposed: BTreeSet<String> = l.iter().filter(|s| s.1.is_unspecified()).map(|s| format!("{}/{} ({})", s.0, s.2, s.3)).collect();
        if exposed.is_empty() {
            return vec![r("listen", tl("Сеть"), tl("Порты, открытые в сеть"), "ok", tl("все службы слушают только этот компьютер"), None, None)];
        }
        let v: Vec<&str> = exposed.iter().take(20).map(|s| s.as_str()).collect();
        vec![r("listen", tl("Сеть"), tl("Порты, открытые в сеть"), if exposed.len() < 6 { "warn" } else { "bad" },
            tr!("доступны с других устройств сети: {}", v.join(", ")),
            Some(tl("закройте ненужные службы (sudo systemctl disable --now ИМЯ) или привяжите их к 127.0.0.1").into()),
            Some(tl("Каждый открытый порт — дверь, через которую атакуют без вашего участия.")))]
    }

    fn group_members(name: &str) -> Vec<String> {
        rd("/etc/group").lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4 && f[0] == name).then(|| f[3].split(',').filter(|s| !s.is_empty()).map(String::from).collect())
        }).unwrap_or_default()
    }

    /// GET к API Docker через его unix-сокет (HTTP/1.0, без сторонних программ).
    fn docker_get(path: &str) -> Option<Value> {
        use std::io::{Read, Write};
        let sock = ["/var/run/docker.sock", "/run/docker.sock"].into_iter().find(|p| Path::new(p).exists())?;
        let mut s = std::os::unix::net::UnixStream::connect(sock).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        write!(s, "GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").ok()?;
        let mut buf = Vec::new();
        s.take(16 << 20).read_to_end(&mut buf).ok()?;
        let t = String::from_utf8_lossy(&buf);
        let (head, body) = t.split_once("\r\n\r\n")?;
        if !head.starts_with("HTTP/1.") || !head.split(' ').nth(1).is_some_and(|c| c == "200") {
            return None;
        }
        serde_json::from_str(body).ok()
    }

    /// Порты контейнеров, опубликованные на все интерфейсы: «имя:порт».
    pub fn docker_published(list: &Value) -> Vec<String> {
        let mut out = BTreeSet::new();
        for c in list.as_array().into_iter().flatten() {
            let name = c["Names"][0].as_str().unwrap_or("?").trim_start_matches('/');
            for p in c["Ports"].as_array().into_iter().flatten() {
                let ip = p["IP"].as_str().unwrap_or("");
                if let (true, Some(port)) = (ip == "0.0.0.0" || ip == "::", p["PublicPort"].as_u64()) {
                    out.insert(format!("{name}:{port}"));
                }
            }
        }
        out.into_iter().collect()
    }

    fn docker(_e: &Engine) -> Vec<Value> {
        let mut out = Vec::new();
        let members = group_members("docker");
        if !members.is_empty() {
            out.push(r("docker_group", "Docker", tl("Группа docker"), "warn",
                tr!("в группе docker: {} — это равносильно root: любая программа под этим пользователем может \
                    смонтировать весь диск в контейнер", members.join(", ")),
                Some(tr!("sudo gpasswd -d {} docker   # и запускать через sudo docker, или rootless Docker / Podman", members[0])),
                None));
        }
        if let Some(list) = docker_get("/containers/json") {
            let pubs = docker_published(&list);
            if !pubs.is_empty() {
                let v: Vec<&str> = pubs.iter().take(15).map(|s| s.as_str()).collect();
                out.push(r("docker_ports", "Docker", tl("Порты контейнеров"), "bad",
                    tr!("опубликованы на все интерфейсы (в обход ufw!): {}", v.join(", ")),
                    Some(tl("в docker run / compose пишите -p 127.0.0.1:ПОРТ:ПОРТ").into()),
                    Some(tl("Docker сам добавляет правила iptables раньше ufw, поэтому файрвол эти порты не закрывает."))));
            } else {
                out.push(r("docker_ports", "Docker", tl("Порты контейнеров"), "ok",
                    tl("запущенные контейнеры не публикуют порты наружу"), None, None));
            }
        }
        out
    }

    /// Итоговые настройки sshd: первое значение каждого ключа (как у sshd), с Include, без Match.
    pub fn sshd_config(main: &str, include: &dyn Fn(&str) -> Vec<String>) -> HashMap<String, String> {
        let mut out = HashMap::new();
        fn walk(t: &str, include: &dyn Fn(&str) -> Vec<String>, out: &mut HashMap<String, String>, depth: u32) {
            let mut in_match = false;
            for l in t.lines() {
                let l = l.split('#').next().unwrap_or("").trim();
                if l.is_empty() {
                    continue;
                }
                let mut it = l.splitn(2, |c: char| c.is_whitespace() || c == '=');
                let k = it.next().unwrap_or("").to_lowercase();
                let v = it.next().unwrap_or("").trim().trim_start_matches('=').trim().to_string();
                if k == "match" {
                    in_match = true;
                    continue;
                }
                if in_match {
                    continue;
                }
                if k == "include" && depth < 4 {
                    for pat in v.split_whitespace() {
                        for body in include(pat) {
                            walk(&body, include, out, depth + 1);
                        }
                    }
                    continue;
                }
                out.entry(k).or_insert(v.to_lowercase());
            }
        }
        walk(main, include, &mut out, 0);
        out
    }

    /// Простейший шаблон Include: «/etc/ssh/sshd_config.d/*.conf».
    fn include_glob(pat: &str) -> Vec<String> {
        let pat = if pat.starts_with('/') { pat.to_string() } else { format!("/etc/ssh/{pat}") };
        let p = Path::new(&pat);
        let (dir, mask) = (p.parent().unwrap_or(Path::new("/")), fname(p));
        if !mask.contains('*') {
            return read(p).into_iter().collect();
        }
        let (pre, suf) = mask.split_once('*').unwrap_or((&mask, ""));
        ls(dir).into_iter().filter(|f| {
            let n = fname(f);
            n.starts_with(pre) && n.ends_with(suf) && n.len() >= pre.len() + suf.len()
        }).filter_map(read).collect()
    }

    fn ssh_server(_e: &Engine) -> Vec<Value> {
        let procs = |u: &str| !rd(format!("/sys/fs/cgroup/system.slice/{u}/cgroup.procs")).trim().is_empty();
        let mut active = procs("ssh.service") || procs("sshd.service");
        if !active {
            // ssh.socket: порт 22 слушает systemd
            active = listeners().is_some_and(|l| l.iter().any(|s| s.0 == "tcp" && s.2 == 22));
        }
        if !active {
            return vec![r("sshd", tl("Доступ"), tl("SSH-сервер"), "ok", tl("не запущен"), None, None)];
        }
        let cfg = sshd_config(&rd("/etc/ssh/sshd_config"), &include_glob);
        let mut bad = Vec::new();
        if cfg.get("passwordauthentication").map(|s| s.as_str()).unwrap_or("yes") == "yes" {
            bad.push(tl("вход по паролю разрешён"));
        }
        if cfg.get("permitrootlogin").map(|s| s.as_str()) == Some("yes") {
            bad.push(tl("root может входить"));
        }
        if !bad.is_empty() {
            return vec![r("sshd", tl("Доступ"), tl("SSH-сервер"), "bad", tr!("запущен; {}", bad.join(", ")),
                Some(tl("в /etc/ssh/sshd_config.d/hardening.conf: PasswordAuthentication no, PermitRootLogin no; затем \
                    sudo systemctl reload ssh. Не нужен — sudo systemctl disable --now ssh").into()), None)];
        }
        vec![r("sshd", tl("Доступ"), tl("SSH-сервер"), "warn", tl("запущен (только ключи). Если не заходите на этот компьютер по SSH — выключите"),
            Some("sudo systemctl disable --now ssh".into()), None)]
    }

    fn b64(s: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\n' | b'\r' | b' ' => continue,
                _ => return None,
            } as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        Some(out)
    }

    /// Some(true/false) — зашифрован ли приватный ключ; None — не ключ.
    pub fn ssh_key_encrypted(t: &str) -> Option<bool> {
        if !t.contains("PRIVATE KEY") {
            return None;
        }
        if t.contains("BEGIN OPENSSH PRIVATE KEY") {
            let body: String = t.lines().filter(|l| !l.is_empty() && !l.contains("-----")).collect();
            let raw = b64(&body)?;
            if !raw.starts_with(b"openssh-key-v1\0") || raw.len() < 19 {
                return None;
            }
            let n = u32::from_be_bytes(raw[15..19].try_into().ok()?) as usize;
            return Some(raw.get(19..19 + n)? != b"none");
        }
        Some(t.contains("ENCRYPTED"))
    }

    /// Домашняя папка пользователя как корень безопасного чтения: служба от root, а
    /// пользователь может подложить ссылку на чужой файл, FIFO или /dev/zero.
    fn home_base(u: &HumanUser) -> Option<Base> {
        Base::new(&u.home, u.uid)
    }

    fn ssh_keys(e: &Engine) -> Vec<Value> {
        let honey = super::super::state_get(e, "honey");
        let (mut plain, mut enc) = (Vec::new(), 0);
        for u in human_users() {
            let Some(b) = home_base(&u) else { continue };
            let mut budget = 2000;
            for (p, md) in safe::ls(&b, &b.join(&[".ssh"]), &mut budget) {
                let n = fname(&p);
                if [".pub", "known_hosts", "known_hosts.old", "config", "authorized_keys"].iter().any(|s| n.ends_with(s)) || !md.is_file() {
                    continue;
                }
                let ps = p.to_string_lossy().into_owned();
                if honey.get(&ps).is_some() {
                    continue; // приманка
                }
                // только обычный файл владельца, без ссылок (ссылка на ключ root выдала бы, зашифрован ли он)
                let Some(t) = safe::read_text(&b, &p, 65536) else { continue };
                match ssh_key_encrypted(&t) {
                    Some(true) => enc += 1,
                    Some(false) => plain.push(ps),
                    None => {}
                }
            }
        }
        if !plain.is_empty() {
            return vec![r("sshkeys", tl("Секреты"), tl("SSH-ключи без пароля"), "bad",
                tr!("ключ без пароля: {}. Украденный файл сразу даёт вход на ваши серверы и в GitHub", plain.join(", ")),
                Some(tr!("ssh-keygen -p -f {}   # задать пароль; ssh-agent запомнит его на сессию. Ещё лучше — ключ на \
                    YubiKey: ssh-keygen -t ed25519-sk", plain[0])), None)];
        }
        if enc > 0 {
            return vec![r("sshkeys", tl("Секреты"), tl("SSH-ключи"), "ok", tr!("все {} ключей защищены паролем", enc), None, None)];
        }
        vec![r("sshkeys", tl("Секреты"), tl("SSH-ключи"), "info", tl("приватных ключей не найдено"), None, None)]
    }

    fn cloud_creds(_e: &Engine) -> Vec<Value> {
        let mut found = Vec::new();
        let tok = Regex::new(r"(_authToken|password)").unwrap();
        for u in human_users() {
            let Some(b) = home_base(&u) else { continue };
            for (rel, what) in [(".aws/credentials", "AWS"), (".kube/config", "Kubernetes"),
                (".config/gcloud/credentials.db", "Google Cloud"), (".azure/msal_token_cache.json", "Azure"),
                (".docker/config.json", "Docker registry"), (".git-credentials", tl("git (пароли/токены открытым текстом)")),
                (".npmrc", tl("npm-токен")), (".pypirc", tl("PyPI-токен")), (".config/gh/hosts.yml", "GitHub CLI")] {
                let p = b.join(&rel.split('/').collect::<Vec<_>>());
                // только обычный файл владельца без ссылок; содержимое — с пределом
                if safe::open(&b, &p).is_none() {
                    continue;
                }
                let text = || safe::read_text(&b, &p, safe::SMALL_MAX).unwrap_or_default();
                if rel == ".docker/config.json" && !text().contains("\"auth\"") {
                    continue;
                }
                if (rel == ".npmrc" || rel == ".pypirc") && !tok.is_match(&text()) {
                    continue;
                }
                found.push(format!("{what}: ~/{rel}"));
            }
        }
        if found.is_empty() {
            return vec![r("creds", tl("Секреты"), tl("Токены облаков в файлах"), "ok", tl("открытых токенов в стандартных местах нет"), None, None)];
        }
        vec![r("creds", tl("Секреты"), tl("Токены облаков в файлах"), "warn",
            tr!("лежат открытым текстом: {}. Любая программа под вашим пользователем может их прочитать (netmon \
                сообщит, если это не та программа)", found.join("; ")),
            Some(tl("AWS: aws-vault; git: git config --global credential.helper libsecret; kube: короткоживущие токены (oidc). \
                Ненужные — удалить").into()), None)]
    }

    // ------------------------------------------------------------ система

    fn updates(_e: &Engine) -> Vec<Value> {
        let mut out = Vec::new();
        let auto: String = ls("/etc/apt/apt.conf.d").iter().map(rd).collect::<Vec<_>>().join(" ");
        if Regex::new(r#"APT::Periodic::Unattended-Upgrade\s+"1""#).unwrap().is_match(&auto) {
            out.push(r("autoupd", tl("Система"), tl("Автоматические обновления безопасности"), "ok", tl("unattended-upgrades включён"), None, None));
        } else {
            out.push(r("autoupd", tl("Система"), tl("Автоматические обновления безопасности"), "bad",
                tl("не включены — исправления уязвимостей ставятся только вручную"),
                Some("sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades".into()), None));
        }
        let (rc, lst, _) = cmd("apt", &["list", "--upgradable"], 60);
        if rc == 0 {
            let pk: Vec<&str> = lst.lines().filter(|l| l.contains('/')).collect();
            let sec = pk.iter().filter(|l| l.contains("-security")).count();
            let st = if sec > 5 { "bad" } else if !pk.is_empty() { "warn" } else { "ok" };
            out.push(r("pending", tl("Система"), tl("Ожидающие обновления"), st,
                if pk.is_empty() { tl("система обновлена").into() } else { tr!("доступно {} обновлений, из них безопасности: {}", pk.len(), sec) },
                (!pk.is_empty()).then(|| "sudo apt update && sudo apt full-upgrade".into()), None));
        }
        if which("snap") {
            let (_, s, _) = cmd("snap", &["refresh", "--list"], 30);
            let n = s.lines().filter(|l| !l.trim().is_empty()).count().saturating_sub(1);
            if n > 0 {
                out.push(r("snaps", tl("Система"), tl("Обновления snap"), "info", tr!("ожидают обновления: {}", n),
                    Some("sudo snap refresh".into()), None));
            }
        }
        out
    }

    fn reboot(_e: &Engine) -> Vec<Value> {
        if !Path::new("/var/run/reboot-required").exists() {
            return vec![];
        }
        let pk: Vec<String> = rd("/var/run/reboot-required.pkgs").split_whitespace().take(6).map(String::from).collect();
        vec![r("reboot", tl("Система"), tl("Нужна перезагрузка"), "warn",
            tr!("обновления ядра/библиотек не вступили в силу{}", if pk.is_empty() { String::new() } else { format!(": {}", pk.join(", ")) }),
            Some(tl("перезагрузите компьютер, когда удобно").into()), None)]
    }

    fn sudo(_e: &Engine) -> Vec<Value> {
        let mut files = vec![std::path::PathBuf::from("/etc/sudoers")];
        files.extend(ls("/etc/sudoers.d"));
        let Some(main) = read("/etc/sudoers") else {
            return vec![r("sudo_nopw", tl("Доступ"), tl("sudo без пароля"), "info", tl("/etc/sudoers не читается (нужен root)"), None, None)];
        };
        let mut nopw = Vec::new();
        let mut cfg = main;
        for p in &files {
            let t = rd(p);
            for line in t.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if l.contains("NOPASSWD") {
                    nopw.push(format!("{}: {}", fname(p), l.chars().take(80).collect::<String>()));
                }
            }
            if p != Path::new("/etc/sudoers") {
                cfg.push(' ');
                cfg.push_str(&t);
            }
        }
        let mut out = Vec::new();
        if !nopw.is_empty() {
            let v: Vec<&str> = nopw.iter().take(5).map(|s| s.as_str()).collect();
            out.push(r("sudo_nopw", tl("Доступ"), tl("sudo без пароля"), "bad",
                tr!("{}. Любая программа под этим пользователем сразу получает root", v.join("; ")),
                Some(tl("sudo visudo -f ФАЙЛ   # убрать NOPASSWD").into()), None));
        } else {
            out.push(r("sudo_nopw", tl("Доступ"), tl("sudo без пароля"), "ok", tl("sudo всегда спрашивает пароль"), None, None));
        }
        if let Some(c) = Regex::new(r"timestamp_timeout\s*=\s*(-?\d+)").unwrap().captures(&cfg) {
            let v: i64 = c[1].parse().unwrap_or(0);
            if !(0..=15).contains(&v) {
                out.push(r("sudo_ts", tl("Доступ"), tl("Пароль sudo запоминается"), "warn", tr!("timestamp_timeout={} мин — долго", v),
                    Some("Defaults timestamp_timeout=5".into()), None));
            }
        }
        out
    }

    pub fn kernel_bad(get: &dyn Fn(&str) -> Option<i64>) -> (Vec<(String, i64, &'static str)>, usize) {
        let want: &[(&str, i64, &str)] = &[
            ("kernel/yama/ptrace_scope", 1, tl("чужие процессы нельзя читать через ptrace (кража паролей из памяти браузера)")),
            ("kernel/kptr_restrict", 1, tl("адреса ядра скрыты (мешает эксплойтам)")),
            ("kernel/dmesg_restrict", 1, tl("журнал ядра только для root")),
            ("kernel/unprivileged_bpf_disabled", 1, tl("eBPF только для root")),
            ("fs/protected_symlinks", 1, tl("защита от подмены ссылок в /tmp")),
            ("fs/protected_hardlinks", 1, ""),
            ("fs/protected_regular", 1, ""),
            ("net/ipv4/conf/all/rp_filter", 1, tl("защита от подделки адресов")),
            ("net/ipv4/conf/all/accept_redirects", 0, tl("не принимать ICMP-перенаправления (подмена маршрута в чужой сети)")),
            ("net/ipv6/conf/all/accept_redirects", 0, ""),
        ];
        let (mut bad, mut ok) = (Vec::new(), 0);
        for (k, v, why) in want {
            let Some(c) = get(k) else { continue };
            let good = if k.ends_with("rp_filter") { c == 1 || c == 2 } else if *v != 0 { c >= *v } else { c == 0 };
            if good {
                ok += 1;
            } else {
                bad.push((k.replace('/', "."), *v, *why));
            }
        }
        (bad, ok)
    }

    fn kernel(_e: &Engine) -> Vec<Value> {
        let get = |k: &str| -> Option<i64> { read(format!("/proc/sys/{k}"))?.split_whitespace().next()?.parse().ok() };
        let (bad, ok) = kernel_bad(&get);
        if bad.is_empty() {
            return vec![r("sysctl", tl("Система"), tl("Защитные настройки ядра"), "ok",
                tr!("все {} проверенных параметров в безопасном значении", ok), None, None)];
        }
        let detail: Vec<String> = bad.iter().map(|(k, v, w)| tr!("{} (нужно {}{})", k, v, if w.is_empty() { String::new() } else { format!(" — {w}") })).collect();
        let lines: Vec<String> = bad.iter().map(|(k, v, _)| format!("{k} = {v}")).collect();
        vec![r("sysctl", tl("Система"), tl("Защитные настройки ядра"), "warn", detail.join("; "),
            Some(format!("printf '{}\\n' | sudo tee /etc/sysctl.d/90-hardening.conf && sudo sysctl --system", lines.join("\\n"))), None)]
    }

    fn secure_boot(_e: &Engine) -> Vec<Value> {
        if !Path::new("/sys/firmware/efi").is_dir() {
            return vec![r("sb", tl("Загрузка"), "Secure Boot", "info", tl("загрузка не через UEFI"), None, None)];
        }
        let f = ls("/sys/firmware/efi/efivars").into_iter().find(|p| fname(p).starts_with("SecureBoot-"));
        if let Some(f) = f {
            match std::fs::read(&f).ok().and_then(|b| b.last().copied()) {
                Some(1) => return vec![r("sb", tl("Загрузка"), "Secure Boot", "ok", tl("включён"), None, None)],
                Some(_) => return vec![r("sb", tl("Загрузка"), "Secure Boot", "warn",
                    tl("выключен: загрузчик и ядро могут быть подменены (буткит)"),
                    Some(tl("включите Secure Boot в настройках UEFI (BIOS)").into()), None)],
                None => {}
            }
        }
        vec![r("sb", tl("Загрузка"), "Secure Boot", "info", tl("состояние неизвестно"), None, None)]
    }

    /// Устройство (MAJ:MIN) или что-то под ним — LUKS (dm-crypt)?
    fn dev_crypt(majmin: &str, depth: u32) -> bool {
        let base = format!("/sys/dev/block/{majmin}");
        if rd(format!("{base}/dm/uuid")).starts_with("CRYPT-") {
            return true;
        }
        if depth > 6 {
            return false;
        }
        // раздел -> диск не нужен; идём вниз по slaves (LVM поверх LUKS)
        ls(format!("{base}/slaves")).iter().any(|s| {
            let mm = rd(s.join("dev")).trim().to_string();
            !mm.is_empty() && dev_crypt(&mm, depth + 1)
        })
    }

    /// MAJ:MIN корневой файловой системы из mountinfo.
    pub fn root_majmin(mountinfo: &str) -> Option<String> {
        mountinfo.lines().find_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.len() > 4 && f[4] == "/").then(|| f[2].to_string())
        })
    }

    fn disk(_e: &Engine) -> Vec<Value> {
        if let Some(mm) = root_majmin(&rd("/proc/self/mountinfo")) {
            if dev_crypt(&mm, 0) {
                return vec![r("luks", tl("Загрузка"), tl("Шифрование диска"), "ok", tl("системный раздел зашифрован (LUKS)"), None, None)];
            }
        }
        let any_crypt = ls("/sys/block").iter().any(|b| rd(b.join("dm/uuid")).starts_with("CRYPT-"));
        vec![r("luks", tl("Загрузка"), tl("Шифрование диска"), if any_crypt { "info" } else { "warn" },
            tl("системный раздел не зашифрован: при краже ноутбука или выносе диска все файлы, ключи и сессии браузера \
             читаются без пароля"),
            Some(tl("только переустановкой с шифрованием (Ubuntu: «Advanced features → LVM and encryption») — сначала \
                резервная копия").into()), None)]
    }

    /// gsettings get от имени пользователя (root — с его uid/gid; иначе только свой).
    fn gsettings(u: &HumanUser, schema: &str, key: &str) -> Option<String> {
        use std::os::unix::process::CommandExt;
        let me = unsafe { libc::geteuid() };
        let mut c = std::process::Command::new("gsettings");
        c.args(["get", schema, key]);
        if me == 0 {
            c.uid(u.uid).gid(u.gid).env_clear()
                .env("HOME", &u.home)
                .env("PATH", "/usr/bin:/bin")
                .env("XDG_RUNTIME_DIR", format!("/run/user/{}", u.uid))
                .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{}/bus", u.uid));
        } else if me != u.uid {
            return None;
        }
        let (rc, out, _) = run_cmd(&mut c, Duration::from_secs(15));
        (rc == 0).then(|| out.trim().to_string())
    }

    fn screen_lock(_e: &Engine) -> Vec<Value> {
        let mut out = Vec::new();
        for u in human_users().into_iter().filter(|u| u.shell_ok) {
            let Some(v) = gsettings(&u, "org.gnome.desktop.screensaver", "lock-enabled") else { continue };
            let d = gsettings(&u, "org.gnome.desktop.session", "idle-delay").unwrap_or_default();
            let delay: i64 = d.chars().filter(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0);
            let title = tr!("Блокировка экрана ({})", u.name);
            if v != "true" {
                out.push(r("lock", tl("Доступ"), &title, "bad", tl("экран не блокируется"),
                    Some(tl("Настройки → Конфиденциальность → Блокировка экрана → включить").into()), None));
            } else if delay == 0 || delay > 600 {
                out.push(r("lock", tl("Доступ"), &title, "warn",
                    tr!("гаснет через {} мин", if delay > 0 { (delay / 60).to_string() } else { "∞".into() }),
                    Some("gsettings set org.gnome.desktop.session idle-delay 300".into()), None));
            } else {
                out.push(r("lock", tl("Доступ"), &title, "ok", tr!("через {} мин", delay / 60), None, None));
            }
        }
        out
    }

    fn remote_desktop(_e: &Engine) -> Vec<Value> {
        let mut out = Vec::new();
        for u in human_users().into_iter().filter(|u| u.shell_ok) {
            let rdp = gsettings(&u, "org.gnome.desktop.remote-desktop.rdp", "enable");
            let vnc = gsettings(&u, "org.gnome.desktop.remote-desktop.vnc", "enable");
            if rdp.is_none() && vnc.is_none() {
                continue;
            }
            let on: Vec<&str> = [("RDP", &rdp), ("VNC", &vnc)].iter()
                .filter(|(_, v)| v.as_deref() == Some("true")).map(|(n, _)| *n).collect();
            let title = tr!("Общий доступ к экрану ({})", u.name);
            if on.is_empty() {
                out.push(r("remote_desktop", tl("Доступ"), &title, "ok", tl("выключен"), None, None));
            } else {
                out.push(r("remote_desktop", tl("Доступ"), &title, "warn",
                    tr!("включён: {} — к экрану можно подключиться по сети", on.join(", ")),
                    Some(tl("если не нужен: Настройки → Система → Удалённый рабочий стол → выключить").into()),
                    Some(tl("Удалённый рабочий стол даёт видеть экран и управлять компьютером. Включайте только на время, когда он нужен."))));
            }
        }
        // запущенные программы удалённого доступа
        let tools: BTreeSet<String> = crate::sys::proc_list().into_iter()
            .filter_map(|p| crate::features::netguard_tool(&p.comm, p.real.as_deref(), &p.args).map(|t| tl(t).to_string())).collect();
        if !tools.is_empty() {
            out.push(r("remote_tools", tl("Доступ"), tl("Программы удалённого доступа"), "warn",
                tr!("запущены: {}", tools.into_iter().collect::<Vec<_>>().join(", ")),
                Some(tl("если не пользуетесь — удалите программу; если пользуетесь — задайте пароль и выключите прямые подключения из сети").into()),
                Some(tl("Через такие программы можно видеть экран и управлять компьютером; их же просят поставить телефонные мошенники."))));
        } else {
            out.push(r("remote_tools", tl("Доступ"), tl("Программы удалённого доступа"), "ok", tl("не запущены"), None, None));
        }
        out
    }

    fn autologin(_e: &Engine) -> Vec<Value> {
        let t = rd("/etc/gdm3/custom.conf");
        if Regex::new(r"(?mi)^\s*AutomaticLoginEnable\s*=\s*true").unwrap().is_match(&t) {
            return vec![r("autologin", tl("Доступ"), tl("Автовход"), "bad", tl("вход без пароля при включении"),
                Some(tl("в /etc/gdm3/custom.conf: AutomaticLoginEnable=false").into()), None)];
        }
        vec![r("autologin", tl("Доступ"), tl("Автовход"), "ok", tl("выключен"), None, None)]
    }

    fn kdeconnect(_e: &Engine) -> Vec<Value> {
        if listeners().is_some_and(|l| l.iter().any(|s| s.0 == "tcp" && s.2 == 1716)) {
            return vec![r("kdeconnect", tl("Сеть"), "KDE Connect / GSConnect", "warn",
                tl("слушает порт 1716 во всей сети: связь с телефоном. Если не пользуетесь — отключите"),
                Some(tl("отключите расширение GSConnect или sudo apt remove kdeconnect").into()), None)];
        }
        vec![]
    }

    fn browser_ext_hint(_e: &Engine) -> Vec<Value> {
        let (mut n, mut names) = (0, BTreeSet::new());
        let re = Regex::new(r#""name"\s*:\s*"([^"]+)""#).unwrap();
        for u in human_users() {
            let Some(b) = home_base(&u) else { continue };
            let mut budget = safe::MAX_ENTRIES;
            for rel in ["snap/brave/current/.config/BraveSoftware/Brave-Browser", ".config/BraveSoftware/Brave-Browser",
                ".config/google-chrome"] {
                for prof in super::super::ext::subdirs(&b, &super::super::ext::rel_dir(&b, rel), &mut budget) {
                    for ext in super::super::ext::subdirs(&b, &prof.join("Extensions"), &mut budget) {
                        if fname(&ext) == "Temp" {
                            continue;
                        }
                        n += 1;
                        // manifest.json — только обычный файл владельца, без ссылок и с пределом
                        let man = super::super::ext::subdirs(&b, &ext, &mut budget).into_iter()
                            .find_map(|v| safe::read_text(&b, &v.join("manifest.json"), safe::SMALL_MAX));
                        if let Some(c) = man.as_deref().and_then(|m| re.captures(m)) {
                            if !c[1].starts_with("__MSG_") {
                                names.insert(c[1].to_string());
                            }
                        }
                    }
                }
            }
        }
        if n == 0 {
            return vec![];
        }
        let v: Vec<&str> = names.iter().take(12).map(|s| s.as_str()).collect();
        vec![r("ext", tl("Браузер"), tl("Расширения браузера"), if n > 8 { "warn" } else { "info" },
            tr!("установлено {}{}. Расширение видит все страницы и пароли, которые вы вводите; популярные \
                расширения покупают и превращают во вредоносные", n, if v.is_empty() { String::new() } else { format!(": {}", v.join(", ")) }),
            Some(tl("оставьте только нужные (brave://extensions)").into()), None)]
    }

    fn pentest_isolation(_e: &Engine) -> Vec<Value> {
        let mut found: Vec<String> = ["nuclei", "subfinder", "httpx", "ffuf", "sqlmap", "msfconsole", "nmap", "hydra",
            "gobuster", "feroxbuster", "katana", "naabu"].iter().filter(|t| which(t)).map(|t| t.to_string()).collect();
        for u in human_users() {
            let Some(b) = home_base(&u) else { continue };
            let mut budget = 5000;
            for d in ["tools", "exploits", "git", "src", "pentest", "opt"] {
                // без перехода по ссылкам: только папки самого пользователя
                for x in super::super::ext::subdirs(&b, &b.join(&[d]), &mut budget) {
                    if std::fs::symlink_metadata(x.join(".git")).is_ok_and(|m| m.is_dir()) {
                        found.push(fname(&x));
                    }
                }
            }
        }
        if found.is_empty() {
            return vec![];
        }
        found.truncate(15);
        vec![r("isolate", tl("Работа"), tl("Инструменты пентеста на основной системе"), "warn",
            tr!("найдены: {}. Инструмент или эксплойт с бэкдором получит ваши ключи, браузер и Telegram", found.join(", ")),
            Some(tl("держите их в отдельной виртуалке или distrobox: distrobox create -n pt -i kalilinux/kali-rolling && \
                distrobox enter pt (дом можно не пробрасывать: --home ~/pt-home)").into()), None)]
    }

    // ------------------------------------------------------------ доверие и сеть

    fn walk_files(dir: &Path, depth: u32, out: &mut Vec<std::path::PathBuf>) {
        for x in ls(dir) {
            let Ok(m) = std::fs::symlink_metadata(&x) else { continue };
            if m.is_dir() && depth > 0 {
                walk_files(&x, depth - 1, out);
            } else if m.is_file() && out.len() < 200 {
                out.push(x);
            }
        }
    }

    fn trust(_e: &Engine) -> Vec<Value> {
        use crate::features::hostsec::netconf as nc;
        let g = tl("Доверие и сеть");
        let mut out = Vec::new();
        // корневые сертификаты, добавленные вручную
        let mut files = Vec::new();
        walk_files(Path::new("/usr/local/share/ca-certificates"), 3, &mut files);
        let (mut mitm, mut other) = (Vec::new(), Vec::new());
        for f in &files {
            let Some(sum) = nc::ca_file_summary(&f.to_string_lossy()) else { continue };
            for l in sum.lines() {
                let item = format!("{l} ({})", f.display());
                if nc::intercept_ca(l) { mitm.push((item, f.clone())) } else { other.push(item) }
            }
        }
        if !mitm.is_empty() {
            let rm: Vec<String> = mitm.iter().map(|(_, f)| format!("sudo rm '{}'", f.display())).collect::<BTreeSet<_>>().into_iter().collect();
            out.push(r("ca_mitm", &g, tl("Сертификат перехвата HTTPS в системе"), "warn",
                tr!("{}. Кто владеет его закрытым ключом, читает весь HTTPS этого компьютера — во всех программах, не только в браузере",
                    mitm.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join("; ")),
                Some(tr!("для пентеста импортируйте его только в отдельный профиль браузера; из системы убрать: {} && sudo update-ca-certificates",
                    rm.join(" && "))), None));
        }
        if !other.is_empty() {
            other.truncate(10);
            out.push(r("ca_local", &g, tl("Корневые сертификаты, добавленные вручную"), "info", other.join("; "),
                None, Some(tl("Компьютер доверяет сайтам, подписанным этими сертификатами. Если какой-то вам незнаком — удалите его."))));
        } else if mitm.is_empty() {
            out.push(r("ca_local", &g, tl("Корневые сертификаты, добавленные вручную"), "ok", tl("нет — только стандартные сертификаты системы"), None, None));
        }
        // подмена известных сайтов в hosts
        let ov = nc::hosts_overrides(&rd("/etc/hosts"));
        if ov.is_empty() {
            out.push(r("hosts", &g, tl("Подмена сайтов в /etc/hosts"), "ok", tl("известные сайты не перенаправлены"), None, None));
        } else {
            let list: Vec<String> = ov.iter().take(10).map(|(ip, h)| format!("{h} → {ip}")).collect();
            out.push(r("hosts", &g, tl("Подмена сайтов в /etc/hosts"), "bad", list.join(", "),
                Some(tl("если это не ваша настройка — удалите эти строки: sudo nano /etc/hosts").into()),
                Some(tl("Запись в hosts отправляет вас на другой сервер вместо настоящего: так подменяют сайты, обновления и пакеты."))));
        }
        // источники apt без проверки подписи
        let mut src = vec![std::path::PathBuf::from("/etc/apt/sources.list")];
        src.extend(ls("/etc/apt/sources.list.d"));
        let mut bad_src = Vec::new();
        for f in &src {
            for l in rd(f).lines() {
                let t = l.trim();
                if !t.starts_with('#') && nc::insecure_source(t) {
                    bad_src.push(format!("{}: {}", f.display(), nc::redact(t)));
                }
            }
        }
        let conf: String = ls("/etc/apt/apt.conf.d").iter().map(rd).collect::<Vec<_>>().join("\n");
        let re_uns = Regex::new(r#"(?im)^[^#/\n]*(AllowUnauthenticated|AllowInsecureRepositories)"?\s+"?(true|1)"#).unwrap();
        for c in re_uns.captures_iter(&conf) {
            bad_src.push(format!("apt.conf.d: {}", &c[1]));
        }
        if bad_src.is_empty() {
            out.push(r("apt_sig", &g, tl("Подпись пакетов apt"), "ok", tl("проверяется во всех источниках"), None, None));
        } else {
            bad_src.truncate(8);
            out.push(r("apt_sig", &g, tl("Подпись пакетов apt"), "bad", bad_src.join("; "),
                Some(tl("уберите trusted=yes и подключите ключ источника через signed-by=/etc/apt/keyrings/….gpg").into()),
                Some(tl("Без проверки подписи кто угодно в сети или на сервере источника подменит пакет, и он установится с правами root."))));
        }
        // прокси для всей системы и для apt
        let mut prox = Vec::new();
        let re_env = Regex::new(r"(?im)^\s*(?:export\s+)?((?:https?|ftp|all)_proxy)\s*=\s*(.+)$").unwrap();
        for c in re_env.captures_iter(&rd("/etc/environment")) {
            prox.push(format!("/etc/environment {}={}", &c[1], nc::redact(c[2].trim().trim_matches('"'))));
        }
        let re_apt = Regex::new(r#"(?im)^[^#/\n]*Acquire::(https?)::Proxy\s+"([^"]+)""#).unwrap();
        for c in re_apt.captures_iter(&conf) {
            if !c[2].eq_ignore_ascii_case("DIRECT") && !c[2].eq_ignore_ascii_case("false") {
                prox.push(format!("apt {}: {}", &c[1], nc::redact(&c[2])));
            }
        }
        if prox.is_empty() {
            out.push(r("proxy", &g, tl("Системный прокси"), "ok", tl("не задан — программы ходят в сеть напрямую"), None, None));
        } else {
            out.push(r("proxy", &g, tl("Системный прокси"), "info", prox.join("; "), None,
                Some(tl("Весь трафик программ идёт через этот сервер. Если вы его не настраивали — уберите строки из /etc/environment и /etc/apt/apt.conf.d."))));
        }
        out
    }

    fn netmon_self(_e: &Engine) -> Vec<Value> {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).unwrap_or_default();
        let dir = exe.parent().unwrap_or(Path::new("/")).to_path_buf();
        let safe = exe.starts_with("/opt/") && std::fs::metadata(&dir).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
            && std::fs::metadata(&exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
        if !safe {
            return vec![r("self", "netmon", tl("Код netmon защищён от изменений"), "bad",
                tr!("служба работает из {}, которую может менять обычный пользователь", dir.display()),
                Some("sudo ./install.sh".into()), None)];
        }
        vec![r("self", "netmon", tl("Код netmon защищён от изменений"), "ok", tr!("{}, владелец root", dir.display()), None, None)]
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn nft() {
            let s = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}";
            assert!(nft_drop_input(s));
            assert!(!nft_drop_input(&s.replace("drop", "accept")));
        }

        #[test]
        fn sshd() {
            let inc = |p: &str| if p.contains("sshd_config.d") { vec!["PasswordAuthentication no\n".to_string()] } else { vec![] };
            let c = sshd_config("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin=yes\n\
                Match User x\n  PermitRootLogin no\n", &inc);
            assert_eq!(c["passwordauthentication"], "no");
            assert_eq!(c["permitrootlogin"], "yes");
        }

        #[test]
        fn keys() {
            // openssh-key-v1\0 + длина 4 + "none"
            let mut raw = b"openssh-key-v1\0".to_vec();
            raw.extend_from_slice(&[0, 0, 0, 4]);
            raw.extend_from_slice(b"none");
            let enc = |b: &[u8]| {
                const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut s = String::new();
                for ch in b.chunks(3) {
                    let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
                    for i in 0..=ch.len() {
                        s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                    }
                }
                s
            };
            let k = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", enc(&raw));
            assert_eq!(ssh_key_encrypted(&k), Some(false));
            let mut raw2 = b"openssh-key-v1\0".to_vec();
            raw2.extend_from_slice(&[0, 0, 0, 10]);
            raw2.extend_from_slice(b"aes256-ctr");
            let k2 = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", enc(&raw2));
            assert_eq!(ssh_key_encrypted(&k2), Some(true));
            assert_eq!(ssh_key_encrypted("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"), Some(true));
            assert_eq!(ssh_key_encrypted("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"), Some(false));
            assert_eq!(ssh_key_encrypted("ssh-ed25519 AAAA"), None);
        }

        #[test]
        fn docker_ports() {
            let v = json!([{"Names": ["/web"], "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                {"IP": "127.0.0.1", "PrivatePort": 5432, "PublicPort": 5432}]}, {"Names": ["/db"], "Ports": [{"PrivatePort": 1}]}]);
            assert_eq!(docker_published(&v), vec!["web:8080"]);
        }

        #[test]
        fn sysctl() {
            let vals: HashMap<&str, i64> = [("kernel/yama/ptrace_scope", 0), ("net/ipv4/conf/all/rp_filter", 2),
                ("net/ipv4/conf/all/accept_redirects", 1), ("fs/protected_regular", 2)].into_iter().collect();
            let (bad, ok) = kernel_bad(&|k| vals.get(k).copied());
            assert_eq!(ok, 2);
            assert_eq!(bad.iter().map(|b| b.0.as_str()).collect::<Vec<_>>(),
                vec!["kernel.yama.ptrace_scope", "net.ipv4.conf.all.accept_redirects"]);
        }

        #[test]
        fn mountinfo() {
            let m = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n23 22 0:5 / /dev rw - devtmpfs udev rw\n";
            assert_eq!(root_majmin(m), Some("259:2".into()));
        }
    }
}
