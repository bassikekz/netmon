//! Блокировка: адреса и домены — своей таблицей nftables (Linux) или правилами брандмауэра
//! Windows (netsh advfirewall); программы — через отдельную cgroup v2 (Linux) или правило
//! брандмауэра с program= (Windows).
//!
//! Список блокировок хранится в state.json («blocks», как у прежней службы) и
//! восстанавливается при запуске. Снять всё вручную: sudo nft delete table inet netmon
//! (Windows: netsh advfirewall firewall delete rule name=netmon-block-ip / netmon-block-exe).
//!
//! NETMON_BLOCK_DRYRUN=1 — пробный режим: правила только собираются (видны в /api/blocks,
//! поле rules), ничего не применяется. Нужен для проверки без root.
use crate::l10n::tl;

use super::rules;
use crate::engine::Engine;
use crate::store::now;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Программы, без которых система не работает: их сеть не отключаем.
const PROTECTED: &[&str] = &["systemd", "init", "sshd", "Xorg", "Xwayland", "gnome-shell", "netmon", "netmon-svc",
    "systemd-resolved", "NetworkManager", "dbus-daemon", "gdm", "gdm3", "kwin_wayland", "kwin_x11", "plasmashell",
    "sddm", "polkitd",
    // Windows
    "System", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "explorer.exe", "dwm.exe", "netmon-svc.exe"];

#[derive(Default, Clone)]
pub struct Lists {
    /// адрес/подсеть -> {note, ts}
    pub ips: Map<String, Value>,
    /// домен -> {note, ts, ips: []}
    pub domains: Map<String, Value>,
    /// программа -> {note, ts}
    pub exes: Map<String, Value>,
}

impl Lists {
    pub fn from_state(v: Option<&Value>) -> Self {
        let m = |k: &str| v.and_then(|v| v.get(k)).and_then(|x| x.as_object()).cloned().unwrap_or_default();
        Lists { ips: m("ips"), domains: m("domains"), exes: m("exes") }
    }
    pub fn to_value(&self) -> Value {
        json!({"ips": self.ips, "domains": self.domains, "exes": self.exes})
    }
    pub fn len(&self) -> usize {
        self.ips.len() + self.domains.len() + self.exes.len()
    }
    /// Все адреса для правил: заблокированные вручную + известные адреса доменов.
    pub fn addrs(&self) -> Vec<String> {
        let mut v: Vec<String> = self.ips.keys().cloned().collect();
        for d in self.domains.values() {
            if let Some(a) = d["ips"].as_array() {
                v.extend(a.iter().filter_map(|x| x.as_str().map(String::from)));
            }
        }
        v
    }
}

pub struct Blocker {
    pub lists: Mutex<Lists>,
    apply_lock: Mutex<()>,
    pub error: Mutex<Option<String>>,
    pub available: bool,
    pub dry_run: bool,
    cgroup_ok: AtomicBool,
    /// Последний собранный набор правил (текст nft или команды netsh).
    pub last_rules: Mutex<String>,
    #[cfg(target_os = "linux")]
    orig_cg: Mutex<std::collections::HashMap<u32, String>>,
}

/// Сколько адресов домена (по ответам DNS) держать в блокировке.
pub const MAX_DOMAIN_IPS: usize = 64;

/// Адрес из ответа DNS можно блокировать: глобальный, не резолвер и не шлюз.
fn dns_addr_ok(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().is_ok_and(|a| super::is_global(&a) && !crate::sys::dnsmatch::is_infra(&a))
}

fn basename(exe: &str) -> &str {
    let first = exe.split(' ').next().unwrap_or(exe);
    first.rsplit(['/', '\\']).next().unwrap_or(first)
}

pub fn check_exe_allowed(exe: &str, comm: &str) -> Result<(), String> {
    let name = basename(exe);
    if PROTECTED.contains(&name) || PROTECTED.contains(&comm) {
        return Err(tr!("{} — системная программа, её блокировка сломает систему", name));
    }
    Ok(())
}

fn note_ts(note: &str) -> Value {
    json!({"note": note, "ts": now()})
}

impl Blocker {
    pub fn new(state: Option<&Value>) -> Self {
        let dry_run = std::env::var("NETMON_BLOCK_DRYRUN").is_ok_and(|v| v == "1");
        Blocker {
            lists: Mutex::new(Lists::from_state(state)),
            apply_lock: Mutex::new(()),
            error: Mutex::new(None),
            available: dry_run || os::available(),
            dry_run,
            cgroup_ok: AtomicBool::new(false),
            last_rules: Mutex::new(String::new()),
            #[cfg(target_os = "linux")]
            orig_cg: Mutex::new(Default::default()),
        }
    }

    pub fn snapshot(&self) -> Lists {
        self.lists.lock().unwrap().clone()
    }

    pub fn is_blocked_exe(&self, exe: &str) -> bool {
        self.lists.lock().unwrap().exes.contains_key(exe)
    }

    fn set_error(&self, e: Option<String>) {
        *self.error.lock().unwrap() = e;
    }

    fn need(&self) -> Result<(), String> {
        if self.available { Ok(()) } else { Err(tr!("блокировка недоступна: {}", tl(os::NEED))) }
    }

    /// Полностью пересобрать правила по текущему списку.
    pub fn apply(&self, e: &Engine) {
        let _g = self.apply_lock.lock().unwrap();
        if !self.available {
            self.set_error(Some(tl(os::NEED).into()));
            return;
        }
        let l = self.snapshot();
        let addrs = l.addrs();
        #[cfg(target_os = "linux")]
        {
            let _ = e;
            let mut cg_err = None;
            if self.dry_run {
                self.cgroup_ok.store(true, Ordering::Relaxed);
            } else {
                match os::ensure_cgroup() {
                    Ok(()) => self.cgroup_ok.store(true, Ordering::Relaxed),
                    Err(ex) => {
                        self.cgroup_ok.store(false, Ordering::Relaxed);
                        cg_err = Some(format!("cgroup: {ex}"));
                    }
                }
            }
            let script = rules::nft_script(addrs.iter().map(|s| s.as_str()), self.cgroup_ok.load(Ordering::Relaxed));
            *self.last_rules.lock().unwrap() = script.clone();
            if self.dry_run {
                self.set_error(None);
                return;
            }
            match os::nft_apply(&script) {
                Ok(()) => self.set_error(cg_err),
                Err(ex) => {
                    println!("! блокировка: {ex}");
                    self.set_error(Some(ex));
                }
            }
            if !l.exes.is_empty() {
                self.sweep(&l);
            }
        }
        #[cfg(windows)]
        {
            self.cgroup_ok.store(true, Ordering::Relaxed);
            // у правил брандмауэра нет масок — нужен настоящий путь файла
            let progs: Vec<String> = l.exes.keys().filter_map(|k| {
                let k = k.split(' ').next().unwrap_or(k);
                if !k.contains('*') {
                    return Some(k.to_string());
                }
                e.store.q("SELECT real FROM procs WHERE exe=? AND real IS NOT NULL", &[crate::store::p(k)]).first()
                    .and_then(|r| r["real"].as_str().map(String::from))
            }).collect();
            let cmds = rules::netsh_commands(addrs.iter().map(|s| s.as_str()), &progs);
            *self.last_rules.lock().unwrap() = cmds.iter().map(|c| format!("netsh {}", c.join(" "))).collect::<Vec<_>>().join("\n");
            if self.dry_run {
                self.set_error(None);
                return;
            }
            self.set_error(os::netsh_apply(&cmds).err());
        }
    }

    // ------------------------------------------------------------ API
    pub fn block_ip(&self, ip: &str, note: &str) -> Result<(), String> {
        self.need()?;
        let n = rules::parse_net(ip).ok_or_else(|| tr!("не адрес и не подсеть: {}", ip))?;
        if n.0.is_ipv4() && n.1 < 32 && !super::is_global(&n.0) {
            return Err(tl("локальные сети целиком не блокируются").into());
        }
        self.lists.lock().unwrap().ips.insert(rules::net_str(n), note_ts(note));
        Ok(())
    }

    pub fn block_domain(&self, domain: &str, note: &str, known: Vec<String>) -> Result<String, String> {
        self.need()?;
        let d = domain.trim().trim_matches('.').to_lowercase();
        if !d.contains('.') || d.contains(char::is_whitespace) {
            return Err(tl("нужен домен вида example.com").into());
        }
        // адреса, уже известные по DNS: те же ограничения, что и в on_dns
        let known: Vec<String> = known.into_iter().filter(|ip| dns_addr_ok(ip)).take(MAX_DOMAIN_IPS).collect();
        let mut v = note_ts(note);
        v["ips"] = json!(known);
        self.lists.lock().unwrap().domains.insert(d.clone(), v);
        Ok(d)
    }

    pub fn block_exe(&self, exe: &str, note: &str) -> Result<(), String> {
        self.need()?;
        if exe.is_empty() {
            return Err(tl("не указана программа").into());
        }
        check_exe_allowed(exe, "")?;
        self.lists.lock().unwrap().exes.insert(exe.to_string(), note_ts(note));
        Ok(())
    }

    pub fn unblock(&self, kind: &str, key: &str) -> Result<(), String> {
        let mut l = self.lists.lock().unwrap();
        match kind {
            "ip" => l.ips.remove(key),
            "domain" => l.domains.remove(key),
            "exe" => l.exes.remove(key),
            _ => return Err("kind".into()),
        };
        Ok(())
    }

    /// Новый ответ DNS для заблокированного домена: true — адрес добавлен (нужно применить).
    /// Частные, служебные адреса, адреса резолверов и шлюзов не добавляются: иначе подделанный
    /// ответ «x.<домен> A <шлюз>» отрезал бы сеть.
    pub fn on_dns(&self, ip: &str, name: &str) -> bool {
        if !dns_addr_ok(ip) {
            return false;
        }
        let mut l = self.lists.lock().unwrap();
        let name = name.trim_end_matches('.').to_lowercase();
        for (d, v) in l.domains.iter_mut() {
            if name == *d || name.ends_with(&format!(".{d}")) {
                let ips = v.as_object_mut().map(|o| o.entry("ips").or_insert(json!([])));
                if let Some(Value::Array(a)) = ips {
                    if !a.iter().any(|x| x == ip) {
                        a.push(json!(ip));
                        // не больше MAX_DOMAIN_IPS на домен: старые вытесняются
                        let extra = a.len().saturating_sub(MAX_DOMAIN_IPS);
                        a.drain(..extra);
                        return true;
                    }
                }
                return false;
            }
        }
        false
    }

    pub fn counters(&self) -> Map<String, Value> {
        if !self.available || self.dry_run {
            return Map::new();
        }
        #[cfg(target_os = "linux")]
        {
            os::nft_list().map(|o| rules::parse_counters(&o)).unwrap_or_default()
        }
        #[cfg(windows)]
        {
            Map::new() // у брандмауэра Windows нет счётчиков пакетов по правилу
        }
    }

    pub fn status(&self) -> Value {
        let l = self.snapshot();
        json!({"available": self.available, "error": *self.error.lock().unwrap(),
            "cgroup": self.cgroup_ok.load(Ordering::Relaxed), "ips": l.ips, "domains": l.domains, "exes": l.exes,
            "dropped": self.counters(), "dry_run": self.dry_run, "rules": *self.last_rules.lock().unwrap()})
    }

    // ------------------------------------------------------------ программы (Linux: cgroup)
    /// Перенести процесс в cgroup заблокированных (дети наследуют).
    #[allow(unused_variables)]
    pub fn move_pid(&self, pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            if !self.cgroup_ok.load(Ordering::Relaxed) || self.dry_run || pid == 0 {
                return false;
            }
            if let Some(cur) = os::cgroup_of(pid) {
                if !cur.starts_with(&format!("/{}", rules::CG_NAME)) {
                    let mut o = self.orig_cg.lock().unwrap();
                    if o.len() > 5000 {
                        o.clear();
                    }
                    o.insert(pid, cur);
                }
            }
            os::cg_write(&format!("{}/{}/cgroup.procs", os::CG_ROOT, rules::CG_NAME), pid)
        }
        #[cfg(windows)]
        {
            false // на Windows правило брандмауэра действует на программу целиком
        }
    }

    #[cfg(target_os = "linux")]
    fn sweep(&self, l: &Lists) {
        let Ok(rd) = std::fs::read_dir("/proc") else { return };
        for d in rd.flatten() {
            let Some(pid) = d.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if l.exes.contains_key(&crate::sys::proc_info(pid).exe) {
                self.move_pid(pid);
            }
        }
    }

    /// Вернуть процессы снятой с блокировки программы в исходную cgroup.
    #[allow(unused_variables)]
    pub fn release_exe(&self, exe: &str) {
        #[cfg(target_os = "linux")]
        {
            if !self.cgroup_ok.load(Ordering::Relaxed) || self.dry_run {
                return;
            }
            let procs = format!("{}/{}/cgroup.procs", os::CG_ROOT, rules::CG_NAME);
            let pids = std::fs::read_to_string(&procs).unwrap_or_default();
            for pid in pids.split_whitespace().filter_map(|s| s.parse::<u32>().ok()) {
                if crate::sys::proc_info(pid).exe != exe {
                    continue;
                }
                let orig = self.orig_cg.lock().unwrap().remove(&pid);
                let mut dests: Vec<String> = orig.map(|o| format!("{}/{}/cgroup.procs", os::CG_ROOT, o.trim_start_matches('/')))
                    .into_iter().collect();
                dests.push(format!("{}/cgroup.procs", os::CG_ROOT));
                for d in dests {
                    if os::cg_write(&d, pid) {
                        break;
                    }
                }
            }
        }
    }

    /// Оборвать уже открытое TCP-соединение программы: cgroup действует только на новые
    /// сокеты, а первое соединение новой программы уже успело начаться.
    #[allow(unused_variables)]
    pub fn cut_conn(&self, pid: u32, raddr: &str, rport: u16) -> bool {
        #[cfg(target_os = "linux")]
        {
            !self.dry_run && super::sockkill::destroy(pid, raddr, rport) > 0
        }
        #[cfg(windows)]
        {
            false
        }
    }
}

// ------------------------------------------------------------------ ОС
#[cfg(target_os = "linux")]
mod os {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    pub const NEED: &str = "нужны root и nftables (nft)";
    pub const CG_ROOT: &str = "/sys/fs/cgroup";

    fn nft_path() -> Option<&'static str> {
        ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"].into_iter().find(|p| std::path::Path::new(p).exists())
    }

    pub fn available() -> bool {
        crate::sys::is_root() && nft_path().is_some()
    }

    /// Запустить с ограничением по времени: (код, stdout, stderr).
    fn run(args: &[&str], input: Option<&str>, timeout: Duration) -> Result<(i32, String, String), String> {
        let nft = nft_path().ok_or(crate::l10n::tl("нет nft"))?;
        let mut ch = Command::new(nft).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| e.to_string())?;
        if let Some(mut si) = ch.stdin.take() {
            if let Some(t) = input {
                let _ = si.write_all(t.as_bytes());
            }
        }
        let t0 = Instant::now();
        loop {
            match ch.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if t0.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = ch.kill();
                    let _ = ch.wait();
                    return Err(crate::l10n::tl("nft не ответил вовремя").into());
                }
            }
        }
        let out = ch.wait_with_output().map_err(|e| e.to_string())?;
        Ok((out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned()))
    }

    pub fn nft_apply(script: &str) -> Result<(), String> {
        let (code, _, err) = run(&["-f", "-"], Some(script), Duration::from_secs(10))?;
        if code != 0 {
            let e: String = err.trim().chars().take(300).collect();
            return Err(if e.is_empty() { tr!("nft код {}", code) } else { e });
        }
        Ok(())
    }

    pub fn nft_list() -> Option<String> {
        run(&["list", "table", "inet", "netmon"], None, Duration::from_secs(5)).ok().map(|r| r.1)
    }

    pub fn ensure_cgroup() -> std::io::Result<()> {
        let p = format!("{CG_ROOT}/{}", super::rules::CG_NAME);
        if !std::path::Path::new(&p).is_dir() {
            std::fs::create_dir(&p)?;
        }
        Ok(())
    }

    /// Текущая cgroup v2 процесса (строка «0::…»).
    pub fn cgroup_of(pid: u32) -> Option<String> {
        let t = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        t.lines().find_map(|l| l.strip_prefix("0::")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }

    pub fn cg_write(path: &str, pid: u32) -> bool {
        std::fs::OpenOptions::new().write(true).open(path).and_then(|mut f| f.write_all(pid.to_string().as_bytes())).is_ok()
    }
}

#[cfg(windows)]
mod os {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    pub const NEED: &str = "нужны права администратора (netsh advfirewall)";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn netsh() -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        format!("{root}\\System32\\netsh.exe")
    }

    pub fn available() -> bool {
        crate::sys::is_root() && std::path::Path::new(&netsh()).exists()
    }

    pub fn netsh_apply(cmds: &[Vec<String>]) -> Result<(), String> {
        let mut err = None;
        for c in cmds {
            let mut cmd = Command::new(netsh());
            cmd.creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
            for a in c {
                // program="C:\Program Files\…" — передать как есть, без экранирования Rust
                cmd.raw_arg(a);
            }
            let out = cmd.output().map_err(|e| e.to_string())?;
            let delete = c.get(2).is_some_and(|s| s == "delete");
            if !out.status.success() && !delete && err.is_none() {
                let t = String::from_utf8_lossy(&out.stdout).trim().chars().take(300).collect::<String>();
                err = Some(if t.is_empty() { crate::l10n::tl("netsh: ошибка").to_string() } else { format!("netsh: {t}") });
            }
        }
        err.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answers_filtered_and_bounded() {
        let b = Blocker::new(None);
        b.lists.lock().unwrap().domains.insert("bad.example".into(), json!({"note": "", "ts": 0, "ips": []}));
        // частные, loopback, link-local, multicast, CGNAT, ULA — не добавляются
        for ip in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "100.64.0.1", "fd00::1",
            "fe80::1", "::1", "не адрес"] {
            assert!(!b.on_dns(ip, "x.bad.example"), "{ip}");
        }
        // замеченный «резолвер» не исключение: иначе `dig @<адрес C2>` выключал бы блокировку
        let mut w = crate::sys::dnsmatch::QueryWindow::default();
        w.query(1.0, 1, 1, "93.184.216.35".parse().unwrap(), "a.com");
        if cfg!(target_os = "linux") {
            assert!(b.on_dns("93.184.216.35", "x.bad.example"));
        }
        assert!(!b.on_dns("93.184.216.34", "other.example"));
        assert!(b.on_dns("93.184.216.34", "x.bad.example."));
        assert!(!b.on_dns("93.184.216.34", "bad.example"));
        // не больше MAX_DOMAIN_IPS, старые вытесняются
        for i in 0..100u32 {
            b.on_dns(&format!("8.{}.{}.1", i / 200, i % 200 + 1), "bad.example");
        }
        let l = b.snapshot();
        let ips = l.domains["bad.example"]["ips"].as_array().unwrap();
        assert_eq!(ips.len(), MAX_DOMAIN_IPS);
        assert!(!ips.iter().any(|x| x == "93.184.216.34"));
        assert!(ips.iter().any(|x| x == "8.0.100.1"));
    }
}
