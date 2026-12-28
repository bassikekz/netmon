//! Данные диспетчера задач — общие для Linux и Windows.

pub const HIST: usize = 60;

#[derive(Clone, Default)]
pub struct Proc {
    pub pid: i32,
    pub name: String,
    pub user: String,
    pub cmd: String,
    pub exe: String,
    pub cpu: f64,  // % от всего процессора (как в диспетчере Windows)
    pub rss: u64,  // байты
    pub gpu: f64,  // % самого загруженного движка
    pub gpu_mem: u64,
    pub threads: u32,
    pub state: char,
    pub mine: bool,
}

#[derive(Clone, Default)]
pub struct Gpu {
    pub name: String,
    pub busy: f64,
    pub engines: Vec<(String, f64)>,
    pub freq: Option<(u32, u32)>,
    pub mem: u64,
    pub note: Option<String>,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub cpu_name: String,
    pub cpu: f64,
    pub cores: Vec<f64>,
    pub freq_mhz: f64,
    pub temp: Option<f64>,
    pub load: [f64; 3],
    pub uptime: f64,
    pub procs_n: usize,
    pub threads_n: u64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_cache: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub gpus: Vec<Gpu>,
    pub disk_r: f64,
    pub disk_w: f64,
    pub disk_busy: f64,
    pub disks: Vec<String>,
    pub net_rx: f64,
    pub net_tx: f64,
    pub ifaces: Vec<String>,
    pub battery: Option<(f64, String)>,
    pub procs: Vec<Proc>,
    pub h_cpu: Vec<f64>,
    pub h_mem: Vec<f64>,
    pub h_gpu: Vec<f64>,
    pub h_disk: Vec<f64>,
    pub h_net: Vec<f64>,
}

