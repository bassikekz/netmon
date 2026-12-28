//! Обходные пути: утечки мимо VPN, программы удалённого доступа к экрану, установка программ
//! «мимо пакетов» (curl | sh, pip/npm с чужих источников, опечатки в именах пакетов).
//! Подмену шлюза (ARP) ловит devices/lan.rs.
//!
//! Обход раз в 10 с (удалённый доступ — раз в 30 с), запуски — по событию on_exec.
//! «Это нормально» в тревоге запоминается в state.json (ng_allow).
use crate::l10n::tl;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod installs;
mod remote;
#[allow(unused_imports)]
pub use remote::tool_of;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod vpn;

use super::{ApiResult, Feature, Qs};
use crate::engine::Engine;
use crate::store::Row;
#[cfg(target_os = "linux")]
use crate::store::now;
use crate::sys::{self, SourceStatus};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub fn new() -> Arc<dyn Feature> {
    Arc::new(NetGuard(Arc::new(Core::default())))
}

pub struct NetGuard(Arc<Core>);

#[derive(Default)]
struct Core {
    main: OnceLock<usize>,
    st: Mutex<St>,
}

#[derive(Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct St {
    vpn: Value,
    vpn_session: String,
    leak_alerted: HashSet<String>,
    /// сокеты, открытые до включения VPN (их адрес — от сетевой карты, это не утечка)
    pre: HashSet<u32>,
    pre_set: bool,
    wg_eps: Vec<std::net::IpAddr>,
    remote: Vec<Value>,
}

type Alert = (&'static str, &'static str, String, String, String, Vec<(&'static str, String)>, Vec<Value>, Option<u32>);

fn state_get(e: &Engine, k: &str) -> Option<Value> {
    e.lock().state.get(k).cloned()
}

fn state_set(e: &Engine, k: &str, v: Value) {
    let mut st = e.lock();
    st.state.insert(k.to_string(), v);
    e.save_state(&st);
}

fn allow_list(e: &Engine) -> HashSet<String> {
    state_get(e, "ng_allow").and_then(|v| v.as_array().cloned()).unwrap_or_default().iter()
        .filter_map(|x| x.as_str().map(String::from)).collect()
}

fn allowed(e: &Engine, key: &str) -> bool {
    allow_list(e).contains(key)
}

fn ok_action(label: String, keys: Vec<String>) -> Value {
    json!({"label": label, "type": "ng_ok", "keys": keys})
}

fn raise_all(e: &Engine, alerts: Vec<Alert>) {
    for (sev, kind, exe, key, title, reasons, allows, pid) in alerts {
        let detail = reasons.first().map(|r| r.1.clone()).unwrap_or_default();
        let detail: String = detail.chars().take(240).collect();
        e.raise(sev, kind, &exe, &key, &title, &detail, reasons, allows, pid, Some(String::new()));
    }
}

fn args_of(row: &Row, pid: u32) -> Vec<String> {
    sys::proc_brief(pid).map(|b| b.args).filter(|a| !a.is_empty()).unwrap_or_else(|| {
        row.get("cmdline").and_then(|v| v.as_str()).unwrap_or("").split_whitespace().map(String::from).collect()
    })
}

impl Core {
    fn is_main(&self, e: &Engine) -> bool {
        self.main.get().is_none_or(|m| *m == e as *const Engine as usize)
    }

    fn run(&self, e: &Arc<Engine>) {
        let mut i: u64 = 0;
        loop {
            #[cfg(target_os = "linux")]
            {
                let v = self.vpn_tick(e);
                raise_all(e, v);
            }
            if i % 3 == 0 {
                let r = self.remote_tick(e);
                raise_all(e, r);
            }
            i += 1;
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
    }

    // ------------------------------------------------------------ VPN

    #[cfg(target_os = "linux")]
    fn vpn_tick(&self, e: &Engine) -> Vec<Alert> {
        let rd = |p: String| std::fs::read_to_string(p).unwrap_or_default();
        let (mut vpn_if, mut phys_if) = (Vec::new(), Vec::new());
        for d in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
            let name = d.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let typ: u32 = rd(format!("/sys/class/net/{name}/type")).trim().parse().unwrap_or(1);
            if vpn::is_vpn_iface(&name, typ) {
                if rd(format!("/sys/class/net/{name}/operstate")).trim() != "down" {
                    vpn_if.push(name);
                }
            } else {
                phys_if.push(name);
            }
        }
        vpn_if.sort();
        let mut st = self.st.lock().unwrap();
        if vpn_if.is_empty() {
            st.vpn = json!({"on": false});
            st.vpn_session.clear();
            return Vec::new();
        }
        drop(st);
        let route = |args: &[&str]| -> Option<String> {
            let mut c = std::process::Command::new("ip");
            c.args(args).env("LC_ALL", "C");
            let (_, o, _) = super::devices::run_cmd(&mut c, std::time::Duration::from_secs(5));
            vpn::route_dev(&o)
        };
        let dev4 = route(&["-4", "route", "get", "1.1.1.1"]);
        let dev6 = route(&["-6", "route", "get", "2606:4700:4700::1111"]);
        let full = dev4.as_ref().is_some_and(|d| vpn_if.contains(d));
        let v6_bypass = full && dev6.as_ref().is_some_and(|d| !vpn_if.contains(d));
        let session = format!("{}|{}", vpn_if.join(","), dev4.clone().unwrap_or_default());
        let mut st = self.st.lock().unwrap();
        if session != st.vpn_session {
            st.leak_alerted.clear();
            st.pre.clear();
            st.pre_set = false;
            st.vpn_session = session.clone();
            // конечные точки WireGuard (их соединение и идёт мимо туннеля)
            let mut c = std::process::Command::new("wg");
            c.args(["show", "all", "endpoints"]);
            let (_, o, _) = super::devices::run_cmd(&mut c, std::time::Duration::from_secs(5));
            st.wg_eps = vpn::wg_endpoints(&o);
        }
        let eps = st.wg_eps.clone();
        drop(st);
        let mut leaks: Vec<Value> = Vec::new();
        let mut by_exe: BTreeMap<String, (Option<u32>, String, bool, Vec<String>)> = BTreeMap::new();
        if full {
            let addrs = iface_addrs();
            let phys: HashMap<std::net::IpAddr, String> =
                addrs.into_iter().filter(|(n, _)| phys_if.contains(n)).map(|(n, a)| (a, n)).collect();
            let mut socks: Vec<_> = sys::sockdiag::inet_all().unwrap_or_default().into_iter().filter(|s| {
                let live = if s.proto == "tcp" { s.state == 1 || s.state == 2 } else { s.dport != 0 };
                live && phys.contains_key(&s.src) && vpn::public(&s.dst) && !eps.contains(&s.dst)
            }).collect();
            {
                let mut st = self.st.lock().unwrap();
                if !st.pre_set {
                    st.pre = socks.iter().map(|s| s.inode).collect();
                    st.pre_set = true;
                    socks.clear();
                } else {
                    socks.retain(|s| !st.pre.contains(&s.inode));
                }
            }
            let want: HashSet<u32> = socks.iter().map(|s| s.inode).filter(|i| *i != 0).collect();
            let own = if want.is_empty() { HashMap::new() } else { owners(&want) };
            for s in socks {
                let pid = own.get(&s.inode).copied();
                let b = pid.and_then(sys::proc_brief);
                let name = b.as_ref().and_then(|b| b.real.clone()).or_else(|| b.as_ref().map(|b| b.comm.clone()));
                if pid.is_none() && s.proto == "udp" {
                    continue; // ядро (WireGuard) или процесс без доступа
                }
                if b.as_ref().is_some_and(|b| vpn::is_vpn_client(&b.comm) || b.real.as_deref().is_some_and(vpn::is_vpn_client)) {
                    continue;
                }
                let exe = name.unwrap_or_else(|| "?".into());
                let dev = phys.get(&s.src).cloned().unwrap_or_default();
                let dst = format!("{}:{}", s.dst, s.dport);
                let dns = s.dport == 53 || s.dport == 853 || exe.ends_with("systemd-resolved");
                leaks.push(json!({"exe": exe, "pid": pid, "proto": s.proto, "dst": dst, "dev": dev, "dns": dns}));
                let ent = by_exe.entry(exe).or_insert((pid, dev, dns, Vec::new()));
                if ent.3.len() < 6 && !ent.3.contains(&dst) {
                    ent.3.push(dst);
                }
            }
        }
        let mut out = Vec::new();
        let allow = allow_list(e); // до блокировки st: порядок блокировок — только движок, потом модуль не нужен
        let mut st = self.st.lock().unwrap();
        st.vpn = json!({"on": true, "ifaces": vpn_if, "dev4": dev4, "dev6": dev6, "full": full,
            "ipv6_bypass": v6_bypass, "leaks": leaks.iter().take(50).collect::<Vec<_>>()});
        if v6_bypass && st.leak_alerted.insert("ipv6".into()) && !allow.contains("vpn_v6") {
            out.push(("warning", "vpn_leak", String::new(), format!("vpn_v6:{session}"), tl("IPv6 идёт мимо VPN").to_string(), vec![
                ("serious", tr!("VPN ({}) заворачивает только IPv4, а IPv6 идёт напрямую через {}: сайты с IPv6 видят ваш \
                    настоящий адрес, провайдер — куда вы ходите.", vpn_if.join(", "), dev6.clone().unwrap_or_default())),
                ("info", tl("Что делать: включите в VPN-клиенте защиту от утечек IPv6 или выключите IPv6 на сетевой карте, \
                    пока работает VPN.").into()),
            ], vec![ok_action(tl("Это нормально").into(), vec!["vpn_v6".into()])], None));
        }
        for (exe, (pid, dev, dns, dsts)) in by_exe {
            let k = if dns { "vpnleak:dns".to_string() } else { format!("vpnleak:{exe}") };
            if !st.leak_alerted.insert(k.clone()) || allow.contains(&k) {
                continue;
            }
            let short = exe.rsplit('/').next().unwrap_or(&exe).to_string();
            let (title, why, fix) = if dns {
                (tl("DNS-запросы идут мимо VPN").to_string(),
                    tr!("{} отправляет DNS-запросы через {} мимо туннеля ({}): провайдер и владелец сети видят, какие сайты \
                        вы открываете.", short, dev, dsts.join(", ")),
                    tl("Что делать: включите в VPN-клиенте «DNS через VPN» или защиту от утечек DNS."))
            } else {
                (tr!("{} ходит в интернет мимо VPN", short),
                    tr!("VPN включён и заворачивает весь интернет, но {} подключается через {} с настоящим адресом \
                        компьютера: {}.", short, dev, dsts.join(", ")),
                    tl("Так бывает, если программа привязана к сетевой карте, есть правило маршрутизации в обход VPN или \
                        VPN-клиент пропускает её специально (раздельное туннелирование). Если вы это настраивали — \
                        отметьте «Это нормально»."))
            };
            out.push(("warning", "vpn_leak", exe.clone(), format!("vpn_leak:{k}"), title,
                vec![("serious", why), ("info", fix.into())], vec![ok_action(tl("Это нормально").into(), vec![k])], pid));
        }
        out
    }

    // ------------------------------------------------------------ удалённый доступ

    fn remote_tick(&self, e: &Engine) -> Vec<Alert> {
        let mut found: BTreeMap<&'static str, Vec<(u32, String)>> = BTreeMap::new();
        for p in sys::proc_list() {
            if let Some(t) = remote::tool_of(&p.comm, p.real.as_deref(), &p.args) {
                found.entry(t).or_default().push((p.pid, p.real.clone().unwrap_or_else(|| p.comm.clone())));
            }
        }
        let hint: Vec<u32> = found.values().flatten().map(|x| x.0).collect();
        let open: Vec<sys::Listener> = sys::tcp_listen(&hint).into_iter()
            .filter(|l| remote::port_name(l.port).is_some() && !l.addr.is_loopback()).collect();
        let mut known: Vec<String> = state_get(e, "ng_remote_known").and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        let mut ports_seen: Vec<String> = state_get(e, "ng_rports").and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        let (k0, p0) = (known.len(), ports_seen.len());
        let mut out = Vec::new();
        let mut status = Vec::new();
        for (tool, procs) in &found {
            let exe = procs[0].1.clone();
            let pids: Vec<u32> = procs.iter().map(|x| x.0).collect();
            let ports: Vec<Value> = open.iter().filter(|l| match l.pid {
                    Some(p) => pids.contains(&p),
                    // без root владелец не виден: порт этой программы по номеру
                    None => remote::port_name(l.port).is_some_and(|w| tool.contains(w)),
                })
                .map(|l| json!({"addr": l.addr.to_string(), "port": l.port, "what": remote::port_name(l.port)})).collect();
            status.push(json!({"name": tool, "exe": exe, "pids": pids, "ports": ports}));
            if !known.iter().any(|k| k == tool) {
                known.push(tool.to_string());
                let k = format!("remote:{tool}");
                if !allowed(e, &k) {
                    out.push(("warning", "remote_access", exe.clone(), k.clone(),
                        tr!("Запущена программа удалённого доступа: {}", tl(tool)), vec![
                            ("serious", tr!("{} ({}) позволяет видеть экран и управлять компьютером. Мошенники по \
                                телефону просят поставить именно такие программы.", tl(tool), exe)),
                            ("info", tl("Если вы её ставили сами и пользуетесь — отметьте «Это нормально». Если нет — \
                                удалите программу и смените пароли.").into()),
                        ], vec![ok_action(tl("Это нормально").into(), vec![k])], Some(pids[0])));
                }
            }
        }
        for l in &open {
            let what = remote::port_name(l.port).unwrap_or("?");
            // без root владелец чужого сокета не виден — тогда по программе, чей это порт
            let owner = l.pid.and_then(sys::proc_brief).map(|b| b.real.unwrap_or(b.comm))
                .or_else(|| found.keys().find(|t| t.contains(what)).map(|t| t.to_string()))
                .unwrap_or_else(|| "?".into());
            let k = format!("rport:{}:{}", l.port, owner);
            if ports_seen.contains(&k) || allowed(e, &k) {
                continue;
            }
            ports_seen.push(k.clone());
            out.push(("warning", "remote_access", owner.clone(), k.clone(),
                tr!("Удалённый доступ к экрану открыт в сеть: порт {} ({})", l.port, what), vec![
                    ("serious", tr!("{} принимает подключения из сети на {}:{} — к экрану можно подключиться напрямую и \
                        подбирать пароль.", owner, l.addr, l.port)),
                    ("info", tl("Если прямой доступ не нужен — выключите его в настройках программы или закройте порт \
                        файрволом.").into()),
                ], vec![ok_action(tl("Это нормально").into(), vec![k])], l.pid));
        }
        self.st.lock().unwrap().remote = status;
        if known.len() != k0 {
            state_set(e, "ng_remote_known", json!(known));
        }
        if ports_seen.len() != p0 {
            state_set(e, "ng_rports", json!(ports_seen));
        }
        out
    }

    // ------------------------------------------------------------ установки

    fn on_exec_row(&self, e: &Engine, row: &Row) {
        let num = |k: &str| row.get(k).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let (pid, ppid, uid) = (num("pid"), num("ppid"), num("uid"));
        if pid == 0 {
            return;
        }
        let args = args_of(row, pid);
        #[cfg(target_os = "linux")]
        remember_downloader(ppid, &args);
        let mut alerts = Vec::new();
        if let Some(mut i) = installs::classify(&args, uid) {
            // root внутри контейнера (docker build) — обычное дело
            if uid == 0 && sys::proc_info(pid).other_mnt {
                i.flags.retain(|f| f.1 != "root");
            }
            let key_of = |f: &(&str, &str, String, Option<String>)| match &f.3 {
                Some(pkg) => format!("inst:{}:{}:{pkg}", i.tool, f.1),
                None => format!("inst:{}:{}", i.tool, f.1),
            };
            let allow = allow_list(e);
            let fl: Vec<_> = i.flags.iter().filter(|f| !allow.contains(&key_of(f))).collect();
            if !fl.is_empty() {
                let sev = if fl.iter().any(|f| f.0 == "critical") || uid == 0 { "critical" } else { "warning" };
                let mut ids: Vec<&str> = fl.iter().map(|f| f.1).collect();
                ids.sort();
                ids.dedup();
                let mut reasons: Vec<(&'static str, String)> = fl.iter().map(|f| (f.0, f.2.clone())).collect();
                let cmd = crate::features::hostsec::netconf::redact(&args.join(" "));
                reasons.push(("info", tr!("Команда: {}", cmd.chars().take(400).collect::<String>())));
                if !i.packages.is_empty() {
                    reasons.push(("info", tr!("Пакеты: {}", i.packages.join(", "))));
                }
                let mut keys: Vec<String> = fl.iter().map(|f| key_of(f)).collect();
                keys.sort();
                keys.dedup();
                let typos: Vec<&str> = fl.iter().filter_map(|f| f.3.as_deref()).collect();
                alerts.push((sev, "install_risk", row.get("real").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    format!("install:{}:{}:{}", i.tool, ids.join(","), typos.join(",")),
                    tr!("Рискованная установка пакетов ({})", i.tool), reasons,
                    vec![ok_action(tl("Это нормально для меня").into(), keys)], Some(pid)));
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(a) = pipe_check(e, row, pid, ppid, uid, &args) {
            alerts.push(a);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = ppid;
        raise_all(e, alerts);
    }
}

// ------------------------------------------------------------ curl | sh

#[cfg(target_os = "linux")]
fn stat_ppid(pid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    s.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// Недавние запуски загрузчиков (родитель, время, аргументы): скрипт мог успеть скачаться,
/// и curl уже завершился, пока до нас дошёл запуск оболочки.
#[cfg(target_os = "linux")]
static RECENT_DL: Mutex<Vec<(u32, f64, Vec<String>)>> = Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
fn remember_downloader(ppid: u32, args: &[String]) {
    if !args.first().is_some_and(|a| installs::DOWNLOADERS.contains(&installs::base(a).as_str())) {
        return;
    }
    let t = now();
    let mut r = RECENT_DL.lock().unwrap();
    r.retain(|x| t - x.1 < 60.0);
    if r.len() >= 64 {
        r.remove(0);
    }
    r.push((ppid, t, args.to_vec()));
}

/// Дети процесса: быстро — /proc/PID/task/*/children; в ядрах без CONFIG_PROC_CHILDREN
/// (этого файла нет) — обход /proc по PPID.
#[cfg(target_os = "linux")]
fn children_of(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut have_file = false;
    for t in std::fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
        let Ok(c) = std::fs::read_to_string(t.path().join("children")) else { continue };
        have_file = true;
        out.extend(c.split_whitespace().filter_map(|x| x.parse::<u32>().ok()));
        if out.len() > 4096 {
            return out;
        }
    }
    if !have_file {
        out = children_scan(pid);
    }
    out
}

#[cfg(target_os = "linux")]
fn children_scan(pid: u32) -> Vec<u32> {
    std::fs::read_dir("/proc").into_iter().flatten().flatten()
        .filter_map(|d| d.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .filter(|p| stat_ppid(*p) == Some(pid))
        .take(4096)
        .collect()
}

/// Соседний процесс (ребёнок одного из parents), который пишет в канал fd0 и подходит под условие.
#[cfg(target_os = "linux")]
fn pipe_writer(pid: u32, fd0: &str, parents: &[u32], want: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    for par in parents {
        for cp in children_of(*par) {
            if cp == pid {
                continue;
            }
            let fd1 = std::fs::read_link(format!("/proc/{cp}/fd/1")).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default();
            if fd1 != fd0 {
                continue;
            }
            if let Some(b) = sys::proc_brief(cp) {
                if b.args.first().is_some_and(|a| want(a)) {
                    return Some(b.args);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn interactive(pid: u32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/fd/0")).is_ok_and(|l| {
        let l = l.to_string_lossy();
        l.starts_with("/dev/pts/") || l.starts_with("/dev/tty")
    })
}

#[cfg(target_os = "linux")]
fn pipe_check(e: &Engine, row: &Row, pid: u32, ppid: u32, uid: u32, args: &[String]) -> Option<Alert> {
    let reads = installs::reads_stdin(args);
    let b0 = installs::base(args.first()?);
    let is_c = installs::SHELLS.contains(&b0.as_str()) && args.iter().position(|a| a == "-c")
        .and_then(|i| args.get(i + 1)).is_some_and(|s| s.len() > 200 && s.contains('\n'));
    if !reads && !is_c {
        return None;
    }
    // родитель и цепочка sudo/doas над ним (sudo с use_pty — два процесса sudo)
    let mut parents = vec![ppid];
    let mut cur = ppid;
    for _ in 0..4 {
        let Some(pb) = sys::proc_brief(cur) else { break };
        if !matches!(pb.comm.as_str(), "sudo" | "doas" | "pkexec" | "run0" | "su" | "sudo-rs") || pb.ppid <= 1 {
            break;
        }
        parents.push(pb.ppid);
        cur = pb.ppid;
    }
    // bash -c "$(curl …)" — только из терминала (make и сборщики тоже запускают длинные sh -c)
    let c_script = is_c && interactive(*parents.last().unwrap_or(&ppid));
    if !reads && !c_script {
        return None;
    }
    let mut src: Option<Vec<String>> = None;
    if reads {
        let fd0 = std::fs::read_link(format!("/proc/{pid}/fd/0")).ok()?.to_string_lossy().into_owned();
        if !fd0.starts_with("pipe:") {
            return None;
        }
        src = pipe_writer(pid, &fd0, &parents, |a| installs::DOWNLOADERS.contains(&installs::base(a).as_str()));
    }
    if src.is_none() {
        let t = row.get("ts").and_then(|v| v.as_f64()).unwrap_or_else(now);
        src = RECENT_DL.lock().unwrap().iter().rev()
            .find(|x| parents.contains(&x.0) && t - x.1 < 30.0 && x.1 <= t + 2.0 && installs::url_of(&x.2).is_some())
            .map(|x| x.2.clone());
    }
    let sa = src?;
    let url = installs::url_of(&sa).unwrap_or_else(|| "?".into());
    let host = installs::host_of(&url);
    let k = format!("pipe:{host}");
    if !host.is_empty() && allowed(e, &k) {
        return None;
    }
    let root = uid == 0;
    let dl = installs::base(&sa[0]);
    let mut reasons = vec![
        (if root { "critical" } else { "serious" }, tr!("{} скачал {} и сразу передал в {}{} — скрипт не сохранился на диске, \
            и проверить, что он сделал, можно только по журналу запусков.", dl, url, b0, if root { tl(" с правами root") } else { "" })),
        ("info", tl("Безопаснее: скачать в файл, прочитать и только потом запустить. Если это официальная установка (Docker, \
            Rust, Ollama…) и запускали её вы — нажмите «Доверять».").into()),
    ];
    if c_script {
        reasons.insert(1, ("info", tl("Скрипт передан целиком в командной строке (bash -c \"$(curl …)\").").into()));
    }
    // без известного сайта «Доверять» не предлагаем — иначе одним нажатием доверились бы всем
    let allows = if host.is_empty() { vec![] } else { vec![ok_action(tr!("Доверять {}", host), vec![k])] };
    Some((if root { "critical" } else { "warning" }, "install_pipe",
        row.get("real").and_then(|v| v.as_str()).unwrap_or("").to_string(), format!("install_pipe:{host}:{b0}"),
        tl("Скрипт из интернета выполнен сразу, без сохранения").to_string(), reasons, allows, Some(pid)))
}

// ------------------------------------------------------------ системное (Linux)

/// Адреса интерфейсов: (имя, адрес).
#[cfg(target_os = "linux")]
fn iface_addrs() -> Vec<(String, std::net::IpAddr)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        out.push((name, IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))));
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        out.push((name, IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr))));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// Владельцы сокетов: inode -> pid (обход /proc/*/fd, пока не найдены все).
#[cfg(target_os = "linux")]
fn owners(want: &HashSet<u32>) -> HashMap<u32, u32> {
    let mut left = want.clone();
    let mut out = HashMap::new();
    for d in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if left.is_empty() {
            break;
        }
        let Some(pid) = d.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(l) = std::fs::read_link(fd.path()) else { continue };
            let l = l.to_string_lossy();
            if let Some(ino) = l.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')).and_then(|x| x.parse::<u32>().ok()) {
                if left.remove(&ino) {
                    out.insert(ino, pid);
                }
            }
        }
    }
    out
}

impl Feature for NetGuard {
    fn name(&self) -> &'static str {
        "netguard"
    }

    fn start(&self, e: Arc<Engine>) -> Vec<SourceStatus> {
        let _ = self.0.main.set(Arc::as_ptr(&e) as usize);
        let me = self.0.clone();
        let r = std::thread::Builder::new().name("netguard".into()).spawn(move || me.run(&e));
        vec![SourceStatus { name: "netguard", ok: r.is_ok(), error: r.err().map(|x| x.to_string()) }]
    }

    fn get(&self, e: &Arc<Engine>, path: &str, _qs: &Qs) -> Option<ApiResult> {
        if path != "/api/netguard" {
            return None;
        }
        if !self.0.is_main(e) {
            return Some(Ok(json!({"remote": true})));
        }
        let st = self.0.st.lock().unwrap();
        Some(Ok(json!({"vpn": st.vpn, "remote": st.remote})))
    }

    fn resolve(&self, e: &Arc<Engine>, act: &Value, _alert: &Row) -> Option<Result<String, String>> {
        if act["type"] != "ng_ok" {
            return None;
        }
        let keys: Vec<String> = act["keys"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mut cur: Vec<Value> = state_get(e, "ng_allow").and_then(|v| v.as_array().cloned()).unwrap_or_default();
        for k in keys {
            if !cur.iter().any(|x| x == &k) {
                cur.push(json!(k));
            }
        }
        state_set(e, "ng_allow", Value::Array(cur));
        Some(Ok("allowed".into()))
    }

    fn on_exec(&self, e: &Arc<Engine>, row: &Row) {
        if self.0.is_main(e) {
            self.0.on_exec_row(e, row);
        }
    }

    /// Состояние — ещё и в /api/devices (раздел «Устройства» окна).
    fn amend_get(&self, e: &Arc<Engine>, path: &str, qs: &Qs, out: &mut Value) {
        if path != "/api/devices" || !out.is_object() || !self.0.is_main(e)
            || qs.get("host").is_some_and(|h| !h.is_empty() && h != "local") {
            return;
        }
        let st = self.0.st.lock().unwrap();
        out["netguard"] = json!({"vpn": st.vpn, "remote": st.remote});
    }

    fn summary(&self, e: &Engine, out: &mut Map<String, Value>) {
        if !self.0.is_main(e) {
            return;
        }
        let st = self.0.st.lock().unwrap();
        out.insert("netguard".into(), json!({
            "vpn": st.vpn.get("on").cloned().unwrap_or(json!(false)),
            "leaks": st.vpn.get("leaks").and_then(|l| l.as_array()).map(|a| a.len()).unwrap_or(0),
            "remote": st.remote.len(),
        }));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn finds_pipe_writer() {
        // sh -c 'sleep 30 | sleep 30': второй sleep читает канал первого, оба — дети sh
        struct Kill(std::process::Child);
        impl Drop for Kill {
            fn drop(&mut self) {
                let sh = self.0.id();
                // сначала дети sh (sleep), потом сам sh
                if let Ok(rd) = std::fs::read_dir("/proc") {
                    for p in rd.flatten().filter_map(|d| d.file_name().to_str().and_then(|s| s.parse::<u32>().ok())) {
                        if stat_ppid(p) == Some(sh) {
                            let _ = std::process::Command::new("kill").arg(p.to_string()).status();
                        }
                    }
                }
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let ch = Kill(std::process::Command::new("sh").args(["-c", "sleep 30 | sleep 30"])
            // в CI stdin тестов — тоже канал: без null первый sleep унаследовал бы его
            .stdin(std::process::Stdio::null()).spawn().unwrap());
        let sh = ch.0.id();
        // на медленных машинах (CI) процессы появляются не сразу — ждём до 5 с
        let mut reader = None;
        for _ in 0..100 {
            let kids: Vec<u32> = std::fs::read_dir("/proc").unwrap().flatten()
                .filter_map(|d| d.file_name().to_str().and_then(|s| s.parse().ok()))
                .filter(|p: &u32| stat_ppid(*p) == Some(sh)).collect();
            let sleeping = kids.iter().filter(|p| std::fs::read_link(format!("/proc/{p}/exe"))
                .is_ok_and(|l| installs::base(&l.to_string_lossy()) == "sleep")).count();
            // читатель — тот, чей fd 0 — канал, в который пишет fd 1 соседа
            let link = |p: u32, fd: u32| std::fs::read_link(format!("/proc/{p}/fd/{fd}")).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default();
            reader = kids.iter().copied().find(|&p| {
                let l = link(p, 0);
                l.starts_with("pipe:") && kids.iter().any(|&q| q != p && link(q, 1) == l)
            });
            if sleeping == 2 && reader.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let reader = reader.expect("не дождался sleep, читающего канал");
        let fd0 = std::fs::read_link(format!("/proc/{reader}/fd/0")).unwrap().to_string_lossy().into_owned();
        let w = pipe_writer(reader, &fd0, &[sh], |a| installs::base(a) == "sleep").unwrap();
        assert_eq!(w, vec!["sleep".to_string(), "30".to_string()]);
        assert!(pipe_writer(reader, &fd0, &[sh], |a| installs::base(a) == "curl").is_none());
        // запасной путь для ядер без /proc/PID/task/*/children даёт тех же детей
        let mut a = children_of(sh);
        let mut b = children_scan(sh);
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!(b.len(), 2);
    }
}
