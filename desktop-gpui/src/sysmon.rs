//! Диспетчер задач: процессор, память, видеокарта, диск, сеть и процессы.
//! Всё читается из /proc и /sys напрямую, без службы netmon и без root.
//! Загрузка видеокарты — по счётчикам drm-engine-* в /proc/PID/fdinfo (так считают
//! gnome-system-monitor и nvtop); у процессов других пользователей их не видно.
use netmon_i18n::t as tl;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::time::Instant;

pub use crate::sysmon_types::*;

#[derive(Default)]
struct PrevProc {
    ticks: u64,
    drm_fds: Vec<String>,
    fd_scan: Option<Instant>,
}

pub struct Sampler {
    t: Option<Instant>,
    cpu: Vec<(u64, u64)>, // (busy, total) на ядро, [0] — всего
    procs: HashMap<i32, PrevProc>,
    gpu_ns: HashMap<(String, String), (u64, HashMap<String, u64>)>, // (pdev, client) -> (pid, engine->ns)
    disk: Option<(u64, u64, u64)>,
    net: Option<(u64, u64)>,
    users: HashMap<u32, String>,
    my_uid: u32,
    cpu_name: String,
    ncpu: usize,
    page: u64,
    h: [VecDeque<f64>; 5],
}

fn read(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_default()
}

fn num<T: std::str::FromStr + Default>(s: &str) -> T {
    s.trim().parse().unwrap_or_default()
}

impl Sampler {
    pub fn new() -> Self {
        let mut users = HashMap::new();
        for l in read("/etc/passwd").lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() > 2 {
                users.insert(num::<u32>(f[2]), f[0].to_string());
            }
        }
        let cpu_name = read("/proc/cpuinfo")
            .lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split(':').nth(1))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let ncpu = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        Sampler {
            t: None,
            cpu: vec![],
            procs: HashMap::new(),
            gpu_ns: HashMap::new(),
            disk: None,
            net: None,
            users,
            my_uid: unsafe { libc::getuid() },
            cpu_name,
            ncpu,
            page: unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64,
            h: Default::default(),
        }
    }

    pub fn sample(&mut self, with_procs: bool) -> Snapshot {
        let now = Instant::now();
        let dt = self.t.map(|t| now.duration_since(t).as_secs_f64()).unwrap_or(0.0);
        self.t = Some(now);
        let mut s = Snapshot { cpu_name: self.cpu_name.clone(), ..Default::default() };

        // процессор
        let mut cur = vec![];
        for l in read("/proc/stat").lines().filter(|l| l.starts_with("cpu")) {
            let v: Vec<u64> = l.split_whitespace().skip(1).map(num).collect();
            if v.len() < 5 {
                continue;
            }
            let idle = v[3] + v.get(4).copied().unwrap_or(0);
            let total: u64 = v.iter().take(8).sum();
            cur.push((total - idle, total));
        }
        let pct = |a: (u64, u64), b: (u64, u64)| {
            let dt = b.1.saturating_sub(a.1) as f64;
            if dt <= 0.0 { 0.0 } else { (b.0.saturating_sub(a.0) as f64 / dt * 100.0).clamp(0.0, 100.0) }
        };
        if self.cpu.len() == cur.len() {
            s.cpu = pct(self.cpu[0], cur[0]);
            s.cores = (1..cur.len()).map(|i| pct(self.cpu[i], cur[i])).collect();
        } else {
            s.cores = vec![0.0; cur.len().saturating_sub(1)];
        }
        let cpu_total_delta = if self.cpu.is_empty() { 0 } else { cur[0].1.saturating_sub(self.cpu[0].1) };
        self.cpu = cur;
        let freqs: Vec<f64> = (0..self.ncpu)
            .filter_map(|i| fs::read_to_string(format!("/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq")).ok())
            .map(|x| num::<f64>(&x) / 1000.0)
            .collect();
        if !freqs.is_empty() {
            s.freq_mhz = freqs.iter().sum::<f64>() / freqs.len() as f64;
        }
        s.temp = cpu_temp();
        let la: Vec<f64> = read("/proc/loadavg").split_whitespace().take(3).map(num).collect();
        if la.len() == 3 {
            s.load = [la[0], la[1], la[2]];
        }
        s.uptime = num(read("/proc/uptime").split_whitespace().next().unwrap_or("0"));

        // память
        let mut mi = HashMap::new();
        for l in read("/proc/meminfo").lines() {
            if let Some((k, v)) = l.split_once(':') {
                mi.insert(k.to_string(), num::<u64>(v.trim().trim_end_matches(" kB")) * 1024);
            }
        }
        let g = |k: &str| mi.get(k).copied().unwrap_or(0);
        s.mem_total = g("MemTotal");
        s.mem_used = s.mem_total.saturating_sub(g("MemAvailable"));
        s.mem_cache = g("Cached") + g("Buffers") + g("SReclaimable");
        s.swap_total = g("SwapTotal");
        s.swap_used = s.swap_total.saturating_sub(g("SwapFree"));

        // диск
        let (mut rd, mut wr, mut busy) = (0u64, 0u64, 0u64);
        for l in read("/proc/diskstats").lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 14 || !is_disk(f[2]) {
                continue;
            }
            s.disks.push(f[2].to_string());
            rd += num::<u64>(f[5]) * 512;
            wr += num::<u64>(f[9]) * 512;
            busy = busy.max(num::<u64>(f[12]));
        }
        if let (Some((r0, w0, b0)), true) = (self.disk, dt > 0.0) {
            s.disk_r = rd.saturating_sub(r0) as f64 / dt;
            s.disk_w = wr.saturating_sub(w0) as f64 / dt;
            s.disk_busy = (busy.saturating_sub(b0) as f64 / (dt * 1000.0) * 100.0).clamp(0.0, 100.0);
        }
        self.disk = Some((rd, wr, busy));

        // сеть
        let (mut rx, mut tx) = (0u64, 0u64);
        for l in read("/proc/net/dev").lines().skip(2) {
            let Some((name, rest)) = l.split_once(':') else { continue };
            let name = name.trim();
            if name == "lo" || name.starts_with("veth") || name.starts_with("docker") || name.starts_with("br-") {
                continue;
            }
            let f: Vec<u64> = rest.split_whitespace().map(num).collect();
            if f.len() > 8 {
                rx += f[0];
                tx += f[8];
                if f[0] + f[8] > 0 {
                    s.ifaces.push(name.to_string());
                }
            }
        }
        if let (Some((r0, t0)), true) = (self.net, dt > 0.0) {
            s.net_rx = rx.saturating_sub(r0) as f64 / dt;
            s.net_tx = tx.saturating_sub(t0) as f64 / dt;
        }
        self.net = Some((rx, tx));
        s.battery = battery();

        // процессы и видеокарта
        let mut gpu_now: HashMap<(String, String), (u64, HashMap<String, u64>)> = HashMap::new();
        let mut gpu_mem: HashMap<String, u64> = HashMap::new();
        let mut seen = HashSet::new();
        let mut procs = vec![];
        if let Ok(rd) = fs::read_dir("/proc") {
            for e in rd.flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
                let stat = read(&format!("/proc/{pid}/stat"));
                let (Some(a), Some(b)) = (stat.find('('), stat.rfind(')')) else { continue };
                let name = stat[a + 1..b].to_string();
                let f: Vec<&str> = stat[b + 2..].split_whitespace().collect();
                if f.len() < 22 {
                    continue;
                }
                seen.insert(pid);
                let ticks = num::<u64>(f[11]) + num::<u64>(f[12]);
                let threads: u32 = num(f[17]);
                s.threads_n += threads as u64;
                let rss = num::<u64>(f[21]) * self.page;
                let prev = self.procs.entry(pid).or_default();
                let cpu = if cpu_total_delta > 0 && prev.ticks > 0 {
                    // тики процесса и /proc/stat в одних единицах; доля от всех ядер
                    (ticks.saturating_sub(prev.ticks) as f64 / cpu_total_delta as f64 * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                };
                prev.ticks = ticks;
                if !with_procs {
                    continue;
                }
                let uid: u32 = read(&format!("/proc/{pid}/status"))
                    .lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .map(num)
                    .unwrap_or(0);
                let mine = uid == self.my_uid;
                // drm-дескрипторы ищем раз в 10 с: обходить все fd каждую секунду дорого
                if mine && prev.fd_scan.map(|t| t.elapsed().as_secs() >= 10).unwrap_or(true) {
                    prev.fd_scan = Some(Instant::now());
                    prev.drm_fds.clear();
                    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
                        for fd in fds.flatten() {
                            if let Ok(t) = fs::read_link(fd.path()) {
                                if t.to_string_lossy().starts_with("/dev/dri/") {
                                    prev.drm_fds.push(fd.file_name().to_string_lossy().to_string());
                                }
                            }
                        }
                    }
                }
                let mut p_gpu_mem = 0;
                for fd in prev.drm_fds.clone() {
                    let info = read(&format!("/proc/{pid}/fdinfo/{fd}"));
                    let (mut pdev, mut client) = (String::new(), String::new());
                    let mut eng = HashMap::new();
                    let mut mem = 0;
                    for l in info.lines() {
                        let Some((k, v)) = l.split_once(':') else { continue };
                        let v = v.trim();
                        if k == "drm-pdev" {
                            pdev = v.to_string();
                        } else if k == "drm-client-id" {
                            client = v.to_string();
                        } else if let Some(e) = k.strip_prefix("drm-engine-") {
                            if !e.starts_with("capacity") {
                                eng.insert(e.to_string(), num::<u64>(v.trim_end_matches(" ns")));
                            }
                        } else if k.starts_with("drm-resident-") && !k.contains("stolen") {
                            mem += num::<u64>(v.trim_end_matches(" KiB")) * 1024;
                        }
                    }
                    if client.is_empty() || gpu_now.contains_key(&(pdev.clone(), client.clone())) {
                        continue;
                    }
                    p_gpu_mem += mem;
                    *gpu_mem.entry(pdev.clone()).or_default() += mem;
                    gpu_now.insert((pdev, client), (pid as u64, eng));
                }
                let cmd = read(&format!("/proc/{pid}/cmdline")).replace('\0', " ").trim().to_string();
                let exe = fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                procs.push(Proc {
                    pid,
                    name: if cmd.is_empty() { format!("[{name}]") } else { name },
                    user: self.users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
                    cmd,
                    exe,
                    cpu,
                    rss,
                    gpu: 0.0,
                    gpu_mem: p_gpu_mem,
                    threads,
                    state: f[0].chars().next().unwrap_or('?'),
                    mine,
                });
            }
        }
        self.procs.retain(|p, _| seen.contains(p));
        s.procs_n = seen.len();

        // загрузка движков видеокарты = прирост занятого времени / прошедшее время
        let mut by_dev: HashMap<String, HashMap<String, f64>> = HashMap::new();
        let mut by_pid: HashMap<u64, f64> = HashMap::new();
        if with_procs && dt > 0.0 {
            for (k, (pid, eng)) in &gpu_now {
                let Some((_, old)) = self.gpu_ns.get(k) else { continue };
                let mut pmax: f64 = 0.0;
                for (e, ns) in eng {
                    let d = ns.saturating_sub(*old.get(e).unwrap_or(ns)) as f64 / (dt * 1e9) * 100.0;
                    *by_dev.entry(k.0.clone()).or_default().entry(e.clone()).or_default() += d;
                    pmax = pmax.max(d);
                }
                let v = by_pid.entry(*pid).or_default();
                *v = v.max(pmax);
            }
            self.gpu_ns = gpu_now;
        }
        for p in procs.iter_mut() {
            p.gpu = by_pid.get(&(p.pid as u64)).copied().unwrap_or(0.0).min(100.0);
        }
        s.gpus = gpus(&by_dev, &gpu_mem);
        s.procs = procs;

        // история для графиков
        let gpu_busy = s.gpus.iter().map(|g| g.busy).fold(0.0, f64::max);
        let vals = [
            s.cpu,
            if s.mem_total > 0 { s.mem_used as f64 / s.mem_total as f64 * 100.0 } else { 0.0 },
            gpu_busy,
            s.disk_busy,
            s.net_rx + s.net_tx,
        ];
        if dt > 0.0 {
            for (h, v) in self.h.iter_mut().zip(vals) {
                h.push_back(v);
                while h.len() > HIST {
                    h.pop_front();
                }
            }
        }
        s.h_cpu = self.h[0].iter().copied().collect();
        s.h_mem = self.h[1].iter().copied().collect();
        s.h_gpu = self.h[2].iter().copied().collect();
        s.h_disk = self.h[3].iter().copied().collect();
        s.h_net = self.h[4].iter().copied().collect();
        s
    }
}

fn is_disk(n: &str) -> bool {
    let tail_digits = |p: &str| n.strip_prefix(p).map(|r| !r.is_empty()).unwrap_or(false);
    (n.starts_with("nvme") && !n.contains('p') && n.contains('n'))
        || (n.starts_with("sd") && n.len() == 3)
        || (n.starts_with("vd") && n.len() == 3)
        || (tail_digits("mmcblk") && !n.contains('p'))
}

fn cpu_temp() -> Option<f64> {
    let rd = fs::read_dir("/sys/class/hwmon").ok()?;
    let mut fallback = None;
    for e in rd.flatten() {
        let name = read(&format!("{}/name", e.path().display()));
        let t = read(&format!("{}/temp1_input", e.path().display()));
        if t.trim().is_empty() {
            continue;
        }
        let v = num::<f64>(&t) / 1000.0;
        match name.trim() {
            "coretemp" | "k10temp" | "zenpower" => return Some(v),
            "acpitz" => fallback = Some(v),
            _ => {}
        }
    }
    fallback
}

fn battery() -> Option<(f64, String)> {
    for e in fs::read_dir("/sys/class/power_supply").ok()?.flatten() {
        let p = e.path();
        if read(&format!("{}/type", p.display())).trim() == "Battery" {
            let cap = num::<f64>(&read(&format!("{}/capacity", p.display())));
            let st = match read(&format!("{}/status", p.display())).trim() {
                "Charging" => tl("заряжается"),
                "Discharging" => tl("от батареи"),
                "Full" => tl("заряжена"),
                "Not charging" => tl("не заряжается"),
                _ => "",
            };
            return Some((cap, st.to_string()));
        }
    }
    None
}

fn gpu_name(vendor: &str, driver: &str) -> String {
    let v = match vendor {
        "0x8086" => "Intel",
        "0x10de" => "NVIDIA",
        "0x1002" => "AMD",
        _ => "GPU",
    };
    format!("{v} ({driver})")
}

fn gpus(by_dev: &HashMap<String, HashMap<String, f64>>, mem: &HashMap<String, u64>) -> Vec<Gpu> {
    let mut out = vec![];
    let Ok(rd) = fs::read_dir("/sys/class/drm") else { return out };
    let mut cards: Vec<_> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("card") && !n.contains('-'))
        .collect();
    cards.sort();
    for c in cards {
        let base = format!("/sys/class/drm/{c}");
        let vendor = read(&format!("{base}/device/vendor")).trim().to_string();
        let driver = fs::read_link(format!("{base}/device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
            .unwrap_or_default();
        let pdev = fs::read_link(format!("{base}/device"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
            .unwrap_or_default();
        let mut g = Gpu { name: gpu_name(&vendor, &driver), mem: mem.get(&pdev).copied().unwrap_or(0), ..Default::default() };
        if let Some(lspci) = pci_name(&pdev) {
            g.name = lspci;
        }
        let mut engines: Vec<(String, f64)> = by_dev.get(&pdev).map(|m| m.iter().map(|(k, v)| (k.clone(), v.min(100.0))).collect()).unwrap_or_default();
        engines.sort_by(|a, b| a.0.cmp(&b.0));
        // AMD отдаёт готовый процент
        let amd = read(&format!("{base}/device/gpu_busy_percent"));
        if !amd.trim().is_empty() && engines.is_empty() {
            engines.push(("gfx".into(), num(&amd)));
        }
        g.busy = engines.iter().map(|e| e.1).fold(0.0, f64::max);
        g.engines = engines;
        let act = read(&format!("{base}/gt_act_freq_mhz"));
        let max = read(&format!("{base}/gt_max_freq_mhz"));
        if !max.trim().is_empty() {
            g.freq = Some((num(&act), num(&max)));
        }
        if vendor == "0x10de" {
            nvidia(&mut g);
        }
        out.push(g);
    }
    out
}

fn pci_name(pdev: &str) -> Option<String> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<String>>>> = std::sync::OnceLock::new();
    let c = CACHE.get_or_init(Default::default);
    if let Some(v) = c.lock().unwrap().get(pdev) {
        return v.clone();
    }
    let v = pci_name_uncached(pdev);
    c.lock().unwrap().insert(pdev.to_string(), v.clone());
    v
}

fn pci_name_uncached(pdev: &str) -> Option<String> {
    let o = std::process::Command::new("lspci").args(["-s", pdev]).output().ok()?;
    let s = String::from_utf8_lossy(&o.stdout);
    let name = s.split_once(": ")?.1.trim();
    let short = name.split(" (rev").next().unwrap_or(name);
    Some(short.replace("Corporation ", "").to_string())
}

fn nvidia(g: &mut Gpu) {
    let Ok(o) = std::process::Command::new("nvidia-smi")
        .args(["--query-gpu=utilization.gpu,memory.used,name", "--format=csv,noheader,nounits"])
        .output()
    else {
        g.note = Some(tl("для загрузки NVIDIA нужен nvidia-smi").into());
        return;
    };
    let s = String::from_utf8_lossy(&o.stdout);
    let f: Vec<&str> = s.lines().next().unwrap_or("").split(", ").collect();
    if f.len() >= 3 {
        g.busy = num(f[0]);
        g.mem = num::<u64>(f[1]) * 1024 * 1024;
        g.name = f[2].trim().to_string();
    }
}

/// SIGTERM / SIGKILL; для чужих процессов вернёт ошибку прав.
pub fn signal(pid: i32, kill: bool) -> Result<(), String> {
    let r = unsafe { libc::kill(pid, if kill { libc::SIGKILL } else { libc::SIGTERM }) };
    if r == 0 {
        Ok(())
    } else {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EPERM) {
            Err(tl("нет прав: процесс другого пользователя (нужен sudo kill)").into())
        } else {
            Err(e.to_string())
        }
    }
}
