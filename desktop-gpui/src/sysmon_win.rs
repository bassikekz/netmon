//! Диспетчер задач для Windows (и других систем без /proc) — через крейт sysinfo,
//! который читает счётчики самой системы (Win32 API), без сторонних программ.
use netmon_i18n::t as tl;

pub use crate::sysmon_types::*;
use std::collections::VecDeque;
use std::time::Instant;
use sysinfo::{Networks, Pid, ProcessesToUpdate, System};

pub struct Sampler {
    sys: System,
    nets: Networks,
    t: Option<Instant>,
    h: [VecDeque<f64>; 5],
}

impl Sampler {
    pub fn new() -> Self {
        Sampler { sys: System::new_all(), nets: Networks::new_with_refreshed_list(), t: None, h: Default::default() }
    }

    fn push(&mut self, i: usize, v: f64) -> Vec<f64> {
        let h = &mut self.h[i];
        h.push_back(v);
        while h.len() > HIST {
            h.pop_front();
        }
        h.iter().copied().collect()
    }

    pub fn sample(&mut self, with_procs: bool) -> Snapshot {
        let now = Instant::now();
        let dt = self.t.map(|t| now.duration_since(t).as_secs_f64()).unwrap_or(0.0).max(0.001);
        self.t = Some(now);
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        self.nets.refresh(true);
        let ncpu = self.sys.cpus().len().max(1) as f64;
        let cores: Vec<f64> = self.sys.cpus().iter().map(|c| c.cpu_usage() as f64).collect();
        let cpu = self.sys.global_cpu_usage() as f64;
        let (mut rx, mut tx) = (0u64, 0u64);
        let mut ifaces = Vec::new();
        for (name, d) in self.nets.iter() {
            rx += d.received();
            tx += d.transmitted();
            ifaces.push(name.clone());
        }
        let (mut dr, mut dw) = (0u64, 0u64);
        let mut procs = Vec::new();
        let mut threads = 0u64;
        for (pid, p) in self.sys.processes() {
            let du = p.disk_usage();
            dr += du.read_bytes;
            dw += du.written_bytes;
            threads += p.tasks().map(|t| t.len() as u64).unwrap_or(1);
            if with_procs {
                procs.push(Proc {
                    pid: pid.as_u32() as i32,
                    name: p.name().to_string_lossy().into_owned(),
                    user: String::new(),
                    cmd: p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                    exe: p.exe().map(|e| e.display().to_string()).unwrap_or_default(),
                    cpu: p.cpu_usage() as f64 / ncpu,
                    rss: p.memory(),
                    gpu: 0.0,
                    gpu_mem: 0,
                    threads: 0,
                    state: 'R',
                    mine: true,
                });
            }
        }
        let mem_total = self.sys.total_memory();
        let mem_used = self.sys.used_memory();
        let net_rx = rx as f64 / dt;
        let net_tx = tx as f64 / dt;
        let h_cpu = self.push(0, cpu);
        let h_mem = self.push(1, if mem_total > 0 { mem_used as f64 * 100.0 / mem_total as f64 } else { 0.0 });
        let h_gpu = self.push(2, 0.0);
        let h_disk = self.push(3, (dr + dw) as f64 / dt);
        let h_net = self.push(4, net_rx + net_tx);
        Snapshot {
            cpu_name: self.sys.cpus().first().map(|c| c.brand().to_string()).unwrap_or_default(),
            cpu,
            cores,
            freq_mhz: self.sys.cpus().first().map(|c| c.frequency() as f64).unwrap_or(0.0),
            temp: None,
            load: [0.0; 3],
            uptime: System::uptime() as f64,
            procs_n: self.sys.processes().len(),
            threads_n: threads,
            mem_total,
            mem_used,
            mem_cache: 0,
            swap_total: self.sys.total_swap(),
            swap_used: self.sys.used_swap(),
            gpus: vec![Gpu { name: tl("Видеокарта").into(), note: Some(tl("загрузка видеокарты в Windows-версии пока не считается").into()), ..Default::default() }],
            disk_r: dr as f64 / dt,
            disk_w: dw as f64 / dt,
            disk_busy: 0.0,
            disks: vec![],
            net_rx,
            net_tx,
            ifaces,
            battery: None,
            procs,
            h_cpu,
            h_mem,
            h_gpu,
            h_disk,
            h_net,
        }
    }
}

/// Завершить процесс (kill = принудительно).
pub fn signal(pid: i32, kill: bool) -> Result<(), String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid as u32)]), true);
    let p = sys.process(Pid::from_u32(pid as u32)).ok_or(tl("процесса уже нет"))?;
    let ok = if kill { p.kill() } else { p.kill_with(sysinfo::Signal::Term).unwrap_or_else(|| p.kill()) };
    if ok { Ok(()) } else { Err(tl("нет прав: процесс другого пользователя (запустите окно от администратора)").into()) }
}
