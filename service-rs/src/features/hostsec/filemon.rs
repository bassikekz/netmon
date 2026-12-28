//! Кто читает секреты: ключи SSH, пароли и cookies браузеров, облачные токены, связку ключей,
//! Telegram, /etc/shadow, камеру и устройства ввода. Механизм ядра fanotify (нужен root):
//! ядро сообщает pid того, кто открыл файл, ещё до того, как данные куда-то уйдут.
//! Микрофон и запись экрана приходят из pwwatch через `access`.
//!
//! Профиль profile_files.yaml: категория -> программы (exe), которым это можно.

#![cfg_attr(windows, allow(dead_code))] // в Windows доступ к секретам пока не виден
use crate::l10n::tl;

use super::util;
use crate::engine::Engine;
use crate::profile::{load_yaml, save_yaml};
use crate::store::{now, Row};
use crate::sys::{self, basename, ProcInfo, SourceStatus};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const BROWSERS: &[&str] = &["brave", "chrome", "chromium", "google-chrome", "firefox", "firefox-bin", "msedge",
    "opera", "vivaldi", "yandex_browser", "chrome_crashpad_handler", "crashpad_handler"];

pub struct Cat {
    pub id: &'static str,
    pub name: &'static str,
    pub level: &'static str,
    pub why: &'static str,
    /// Шаблоны путей: ~/ — от домашних папок, иначе абсолютные.
    pub pats: &'static [&'static str],
    /// Кому можно по умолчанию (короткие имена).
    pub allowed: &'static [&'static str],
    /// + все браузеры.
    pub browsers: bool,
}

pub const CATS: &[Cat] = &[
    Cat { id: "ssh", name: "Ключи SSH", level: "critical",
        why: "Приватные ключи дают вход на ваши серверы и в GitHub без пароля.",
        pats: &["~/.ssh"],
        allowed: &["ssh", "ssh-add", "ssh-agent", "ssh-keygen", "scp", "sftp", "sshd", "sshd-session", "sshd-auth", "git",
            "gnome-keyring-daemon", "seahorse", "ssh-keyscan", "rsync", "mosh-client", "gcr-ssh-agent"],
        browsers: false },
    Cat { id: "browser", name: "Пароли и cookies браузера", level: "critical",
        why: "Сохранённые пароли, cookies сессий (вход на сайты без пароля), автозаполнение.",
        pats: &["~/.config/BraveSoftware/Brave-Browser/*", "~/.config/BraveSoftware/Brave-Browser/*/Network",
            "~/snap/brave/*/.config/BraveSoftware/Brave-Browser/*",
            "~/snap/brave/*/.config/BraveSoftware/Brave-Browser/*/Network",
            "~/.config/google-chrome/*", "~/.config/google-chrome/*/Network",
            "~/.config/chromium/*", "~/.config/chromium/*/Network",
            "~/snap/chromium/common/chromium/*", "~/snap/chromium/common/chromium/*/Network",
            "~/.config/microsoft-edge/*", "~/.config/vivaldi/*", "~/.config/opera",
            "~/.mozilla/firefox/*", "~/snap/firefox/common/.mozilla/firefox/*"],
        allowed: &[], browsers: true },
    Cat { id: "cloud", name: "Облачные и рабочие токены", level: "critical",
        why: "Ключи AWS/GCP/Azure, kubeconfig, Docker, GitHub CLI, git-credentials, npm/PyPI, Claude.",
        pats: &["~/.aws", "~/.kube", "~/.config/gcloud", "~/.azure", "~/.docker/config.json", "~/.config/gh/hosts.yml",
            "~/.git-credentials", "~/.netrc", "~/.npmrc", "~/.pypirc", "~/.claude/.credentials.json", "~/.config/hub",
            "~/.terraform.d/credentials.tfrc.json", "~/.vault-token"],
        allowed: &["aws", "kubectl", "helm", "k9s", "gcloud", "az", "docker", "docker-credential-desktop", "gh", "git",
            "git-remote-https", "git-credential-libsecret", "npm", "node", "pip", "pip3", "twine", "terraform", "vault",
            "claude", "minikube", "kind", "lens", "dockerd", "containerd", "curl"],
        browsers: false },
    Cat { id: "keyring", name: "Связка ключей и GPG", level: "critical",
        why: "Хранилище паролей рабочего стола (Wi-Fi, почта, браузеры) и ключи GPG.",
        pats: &["~/.local/share/keyrings", "~/.gnupg", "~/.gnupg/private-keys-v1.d"],
        allowed: &["gnome-keyring-daemon", "gpg", "gpg-agent", "gpgsm", "seahorse", "scdaemon", "keyboxd", "dirmngr",
            "kwalletd5", "kwalletd6", "pass", "gpg2", "git", "secret-tool", "gcr-viewer", "gpgconf"],
        browsers: false },
    Cat { id: "messenger", name: "Сессии мессенджеров", level: "critical",
        why: "Файлы сессии Telegram: с ними вход в ваш аккаунт без кода.",
        pats: &["~/.local/share/TelegramDesktop/tdata", "~/snap/telegram-desktop/*/.local/share/TelegramDesktop/tdata",
            "~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata"],
        allowed: &["telegram-desktop", "Telegram", "telegram", "Updater"], browsers: false },
    Cat { id: "system", name: "Пароли системы", level: "critical",
        why: "Хеши паролей пользователей: их подбирают, чтобы получить вход и root.",
        pats: &["/etc/shadow", "/etc/gshadow", "/etc/security/opasswd"],
        allowed: &["unix_chkpwd", "sudo", "su", "login", "passwd", "sshd", "sshd-session", "sshd-auth",
            "gdm-session-worker", "polkit-agent-helper-1", "chpasswd", "usermod", "useradd", "userdel", "chage", "pwck",
            "grpck", "gpasswd", "groupadd", "groupdel", "cron", "systemd-homed", "accounts-daemon", "lightdm",
            "sddm-helper", "chfn", "chsh", "newgrp", "vipw", "pkexec", "pam_timestamp_check", "run0", "systemd-run",
            "dpkg", "unattended-upgr", "kscreenlocker_greet", "gnome-shell", "cockpit-session"],
        browsers: false },
    Cat { id: "camera", name: "Камера", level: "critical",
        why: "Кто включает веб-камеру. Шпионские программы снимают без вашего ведома.",
        pats: &["/dev/video*"],
        allowed: &["pipewire", "wireplumber", "zoom", "ZoomWebviewHost", "teams", "teams-for-linux", "telegram-desktop",
            "Telegram", "obs", "cheese", "snapshot", "guvcview", "kamoso", "v4l2-ctl", "v4l_id", "systemd-udevd",
            "skypeforlinux", "slack", "discord", "Discord", "gnome-shell", "xdg-desktop-portal", "upowerd", "fwupd",
            "howdy"],
        browsers: true },
    Cat { id: "input", name: "Клавиатура и мышь", level: "critical",
        why: "Чтение устройств ввода напрямую — так работают кейлоггеры: видят каждое нажатие, включая пароли.",
        pats: &["/dev/input/event*"],
        allowed: &["systemd-logind", "Xorg", "Xwayland", "gnome-shell", "mutter", "kwin_wayland", "kwin_x11", "sway",
            "weston", "Hyprland", "acpid", "upowerd", "thermald", "iio-sensor-proxy", "systemd-udevd", "keyd",
            "input-remapper-service", "kanata", "fwupd", "gdm-wayland-session", "gdm-x-session", "gsd-media-keys",
            "gsd-power", "inputplumber", "steam", "libinput", "libinput-debug-events", "evtest", "touchegg", "fusuma",
            "ydotoold", "gnome-remote-desktop-daemon", "sddm-greeter", "plasmashell", "kded6", "kded5",
            "power-profiles-daemon", "tlp", "hid-sensor-hub", "brltty", "orca", "ibus-daemon", "fcitx5", "solaar",
            "piper", "ratbagd", "openrgb", "polychromatic", "gamemoded", "upower"],
        browsers: false },
    Cat { id: "mic", name: "Микрофон", level: "critical", why: "Кто записывает звук (по данным PipeWire).",
        pats: &[],
        allowed: &["zoom", "ZoomWebviewHost", "teams", "teams-for-linux", "telegram-desktop", "Telegram", "obs",
            "discord", "Discord", "slack", "skypeforlinux", "audacity", "pavucontrol", "gnome-control-center",
            "gnome-shell", "plasmashell", "kmix", "easyeffects", "pwvucontrol", "helvum", "qpwgraph",
            "gnome-sound-recorder", "signal-desktop", "Signal", "whatsapp", "element-desktop", "speech-dispatcher",
            "pipewire", "wireplumber", "pipewire-pulse", "ardour", "mumble"],
        browsers: true },
    Cat { id: "screen", name: "Запись экрана или камеры", level: "critical",
        why: "Видеопоток через PipeWire: демонстрация экрана, запись экрана или камера через портал.",
        pats: &[],
        allowed: &["gnome-shell", "xdg-desktop-portal", "xdg-desktop-portal-gnome", "xdg-desktop-portal-kde", "obs",
            "zoom", "ZoomWebviewHost", "teams", "teams-for-linux", "telegram-desktop", "Telegram", "discord", "Discord",
            "slack", "kooha", "spectacle", "simplescreenrecorder", "vokoscreenNG", "krfb",
            "gnome-remote-desktop-daemon", "wireplumber", "pipewire", "snapshot", "cheese", "peek",
            "gpu-screen-recorder"],
        browsers: true },
    Cat { id: "honey", name: "Приманка", level: "critical",
        why: "Фальшивый секрет, созданный netmon. Обычным программам он не нужен: кто его открыл — ищет пароли и ключи.",
        pats: &[], allowed: &["gnome-keyring-daemon", "gcr-ssh-agent"], browsers: false },
];

fn alert_title(cat: &str) -> Option<&'static str> {
    Some(match cat {
        "camera" => tl("Включена камера"),
        "input" => tl("Чтение клавиатуры (кейлоггер?)"),
        "mic" => tl("Запись с микрофона"),
        "screen" => tl("Запись экрана или камеры"),
        "honey" => tl("Тронута приманка"),
        _ => return None,
    })
}

/// Индексаторы и резервное копирование читают всё подряд.
const ALWAYS_OK: &[&str] = &["tracker-miner-fs-3", "tracker-extract-3", "baloo_file", "baloo_file_extractor", "deja-dup",
    "duplicity", "borg", "restic", "rsnapshot", "timeshift", "updatedb", "clamscan", "clamd", "freshclam", "rkhunter",
    "chkrootkit", "aide", "netmon", "netmon-svc"];
/// В браузерных папках ловим только эти файлы.
const BROWSER_FILES: &[&str] = &["Login Data", "Login Data For Account", "Cookies", "Web Data", "Local State",
    "logins.json", "key4.db", "cookies.sqlite", "signons.sqlite", "formhistory.sqlite", "Login Data-journal",
    "Cookies-journal"];
const TELEGRAM_SKIP: &[&str] = &["user_data", "emoji", "tdummy"];
const SSH_NOT_SECRET: &[&str] = &["known_hosts", "known_hosts.old", "config", "environment", "authorized_keys",
    "authorized_keys2", "rc"];

pub fn cat(id: &str) -> Option<&'static Cat> {
    CATS.iter().find(|c| c.id == id)
}

pub fn cat_name(id: &str) -> &'static str {
    cat(id).map(|c| c.name).unwrap_or("?")
}

fn allowed_by_default(c: &Cat, name: &str) -> bool {
    c.allowed.contains(&name) || (c.browsers && BROWSERS.contains(&name))
}

fn parent_dir(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(i) => &p[..i],
        None => "",
    }
}

/// Категория открытого файла (None — не секрет).
pub fn category(path: &str, marked: &HashMap<String, String>, honey: &HashSet<String>) -> Option<String> {
    if honey.contains(path) {
        return Some("honey".into());
    }
    let c = marked.get(path).or_else(|| marked.get(parent_dir(path)))?;
    let base = basename(path);
    match c.as_str() {
        "browser" if !BROWSER_FILES.contains(&base) => None,
        "messenger" if TELEGRAM_SKIP.iter().any(|s| path.contains(s)) => None,
        // не секреты; изменения authorized_keys ловит «Автозапуск»
        "ssh" if base.ends_with(".pub") || SSH_NOT_SECRET.contains(&base) => None,
        _ => Some(c.clone()),
    }
}

fn own_browser(name: &str, path: &str) -> bool {
    let p = path.to_lowercase();
    (p.contains("brave") && name.contains("brave"))
        || (p.contains("chrom") && name.contains("chrom"))
        || (p.contains("firefox") && name.contains("firefox"))
        || (p.contains("vivaldi") && name.contains("vivaldi"))
        || (p.contains("opera") && name.contains("opera"))
        || (p.contains("edge") && name.contains("msedge"))
}

/// Решение: None — не смотреть вовсе (индексатор), Some(true) — можно, Some(false) — чужой.
pub fn decide(cat_id: &str, name: &str, comm: &str, exe: &str, path: &str, learned: &[String]) -> Option<bool> {
    let c = cat(cat_id)?;
    let sensors = matches!(cat_id, "camera" | "mic" | "screen" | "input");
    if (ALWAYS_OK.contains(&comm) || ALWAYS_OK.contains(&name)) && !sensors {
        return None;
    }
    Some(allowed_by_default(c, name) || allowed_by_default(c, comm) || learned.iter().any(|x| x == exe)
        || (cat_id == "browser" && own_browser(name, path)))
}

/// Короткое имя программы: из настоящего пути (или ключа exe).
pub fn short_name(info: &ProcInfo) -> String {
    let src = info.real.clone().unwrap_or_else(|| info.exe.clone());
    basename(src.split(' ').next().unwrap_or("")).to_string()
}

struct Prof {
    path: PathBuf,
    cats: Map<String, Value>,
    dirty: bool,
}

impl Prof {
    fn list(&self, c: &str) -> Vec<String> {
        self.cats.get(c).and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    fn add(&mut self, c: &str, exe: &str) {
        let mut l = self.list(c);
        if !l.iter().any(|x| x == exe) {
            l.push(exe.into());
            l.sort();
            self.cats.insert(c.into(), json!(l));
            self.dirty = true;
        }
    }

    fn save(&mut self) {
        let ids: Vec<&str> = CATS.iter().map(|c| c.id).collect();
        save_yaml(&self.path, &format!("# Кому можно читать секреты (netmon). Категории: {}\n", ids.join(", ")),
            &self.cats);
        self.dirty = false;
    }
}

pub struct FileMon {
    prof: Mutex<Prof>,
    #[allow(dead_code)]
    fd: Mutex<Option<i32>>,
    error: Mutex<Option<String>>,
    /// путь -> категория (поставлена метка fanotify)
    marked: Mutex<HashMap<String, String>>,
    /// пути приманок (заполняет honey)
    honey: Mutex<HashSet<String>>,
    last: Mutex<HashMap<(String, String), f64>>,
    events: AtomicU64,
}

impl FileMon {
    pub fn new(path: PathBuf) -> Self {
        let mut cats = load_yaml(&path);
        for c in CATS {
            if !cats.get(c.id).is_some_and(|v| v.is_array()) {
                cats.insert(c.id.into(), json!([]));
            }
        }
        FileMon {
            prof: Mutex::new(Prof { path, cats, dirty: false }),
            fd: Mutex::new(None),
            error: Mutex::new(None),
            marked: Mutex::new(HashMap::new()),
            honey: Mutex::new(HashSet::new()),
            last: Mutex::new(HashMap::new()),
            events: AtomicU64::new(0),
        }
    }

    pub fn active_error(&self) -> (bool, Option<String>) {
        let err = self.error.lock().unwrap().clone();
        (self.fd.lock().unwrap().is_some() && err.is_none(), err)
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>) -> SourceStatus {
        #[cfg(target_os = "linux")]
        let r = fan::start(self, e);
        #[cfg(not(target_os = "linux"))]
        let r: Result<(), String> = {
            let _ = e;
            Err(tl("в Windows пока нет: доступ к секретам виден только через fanotify Linux").into())
        };
        if let Err(err) = &r {
            *self.error.lock().unwrap() = Some(err.clone());
        }
        SourceStatus { name: "files", ok: r.is_ok(), error: r.err().map(|e| tr!("доступ к секретам: {}", e)) }
    }

    pub fn set_honey(&self, paths: HashSet<String>) {
        // метка — только на сам файл приманки: обычный файл владельца папки, открытый без
        // перехода по ссылкам (иначе ln -s /etc/shadow давал бы тревогу на каждое его чтение)
        #[cfg(target_os = "linux")]
        let paths: HashSet<String> = paths.into_iter().filter(|p| {
            let Some(f) = super::honey::open_bait(p) else { return false };
            let Some(fd) = *self.fd.lock().unwrap() else { return true };
            self.marked.lock().unwrap().remove(p.as_str());
            fan::mark_file(fd, &self.marked, &f, p, "honey")
        }).collect();
        *self.honey.lock().unwrap() = paths;
    }

    /// Решение по доступу: можно / выучить / тревога. Зовут fanotify и PipeWire.
    pub fn access(&self, e: &Engine, cat_id: &str, pid: u32, path: &str, info: Option<ProcInfo>) {
        let Some(c) = cat(cat_id) else { return };
        let info = info.unwrap_or_else(|| sys::proc_info(pid));
        let exe = info.exe.clone();
        let name = short_name(&info);
        let comm = if info.comm.is_empty() || info.comm == "?" { name.clone() } else { info.comm.clone() };
        let learned = self.prof.lock().unwrap().list(cat_id);
        let Some(mut ok) = decide(cat_id, &name, &comm, &exe, path, &learned) else { return };
        let t = now();
        {
            let mut last = self.last.lock().unwrap();
            let k = (exe.clone(), path.to_string());
            if t - last.get(&k).copied().unwrap_or(0.0) < 600.0 {
                return;
            }
            if last.len() > 5000 {
                last.clear();
            }
            last.insert(k, t);
        }
        let learn = cat_id != "honey" && e.learning(); // приманки не выучиваются
        if !ok && learn {
            self.prof.lock().unwrap().add(cat_id, &exe);
            ok = true;
        }
        let aid = if ok { None } else { self.alert(e, c, &info, &exe, &name, path, pid) };
        let row: Row = json!({"ts": t, "exe": exe, "pid": pid, "comm": comm, "user": info.user, "path": path,
            "category": cat_id, "allowed": ok as i64, "tty": info.tty as i64, "parent": info.parent, "alert_id": aid})
            .as_object().cloned().unwrap_or_default();
        e.store.insert("file_access", &row);
    }

    #[allow(clippy::too_many_arguments)]
    fn alert(&self, e: &Engine, c: &Cat, info: &ProcInfo, exe: &str, name: &str, path: &str, pid: u32) -> Option<i64> {
        let tty = info.tty;
        let sev = if tty && c.id != "honey" && c.id != "input" { "warning" } else { c.level };
        let chain = if pid > 0 { util::ancestors_text(pid, 5) } else { String::new() };
        let verb = match c.id {
            "mic" => tl("записывает"),
            "screen" => tl("получает видеопоток:"),
            _ => tl("открыл"),
        };
        let who = if !chain.is_empty() { chain } else if !info.parent.is_empty() { info.parent.clone() } else { "?".into() };
        let mut reasons: Vec<(&'static str, String)> = vec![
            (if sev == "critical" { "critical" } else { "warning" }, format!("{name} {verb} {path}. {}", tl(c.why))),
            ("info", tr!("Кто запустил: {}.", who)),
            ("info", tr!("Командная строка: {}.", util::cut(&info.cmdline, 300))),
        ];
        if tty {
            reasons.push(("info", tl("Запущено из терминала — возможно, это вы сами (cat, cp, grep, редактор, evtest).").into()));
        } else if matches!(c.id, "camera" | "mic" | "screen") {
            reasons.push(("serious", tl("Если вы сейчас не в звонке и не записываете — программа следит за вами. \
                Завершите её и проверьте, откуда она запущена.").into()));
        } else if c.id == "input" {
            reasons.push(("serious", tl("Обычным программам клавиатуру напрямую читать не нужно — нажатия им передаёт \
                рабочий стол.").into()));
        } else {
            reasons.push(("serious", tl("Так начинают воры паролей и ключей: читают эти файлы, затем отправляют их на \
                свой сервер. Проверьте вкладки «Данные» и «Лента» по этой программе.").into()));
        }
        let label = if c.id == "honey" {
            tr!("Разрешить {} читать приманки (например, ваш бэкап)", name)
        } else {
            tr!("Разрешить {} доступ: {}", name, tl(c.name).to_lowercase())
        };
        let title = alert_title(c.id).map(String::from).unwrap_or_else(|| tr!("Чтение секретов: {}", tl(c.name)));
        e.raise(sev, "file", exe, &format!("file:{exe}|{}", c.id), &title, &format!("{name} (pid {pid}) → {path}"),
            reasons, vec![json!({"label": label, "type": "file_allow", "category": c.id})],
            (pid > 0).then_some(pid), None)
    }

    pub fn allow(&self, cat_id: &str, exe: &str) {
        if cat(cat_id).is_none() {
            return;
        }
        let mut p = self.prof.lock().unwrap();
        p.add(cat_id, exe);
        p.save();
    }

    pub fn tick(&self, _e: &Engine) {
        let mut p = self.prof.lock().unwrap();
        if p.dirty {
            p.save();
        }
    }

    pub fn status(&self) -> Value {
        let mut per: HashMap<String, Vec<String>> = HashMap::new();
        for (p, c) in self.marked.lock().unwrap().iter() {
            per.entry(c.clone()).or_default().push(p.clone());
        }
        let prof = self.prof.lock().unwrap();
        let (active, error) = self.active_error();
        let cats: Vec<Value> = CATS
            .iter()
            .map(|c| {
                let mut w = per.remove(c.id).unwrap_or_default();
                w.sort();
                let mut allowed: Vec<&str> = c.allowed.to_vec();
                if c.browsers {
                    allowed.extend(BROWSERS);
                }
                allowed.sort();
                allowed.dedup();
                json!({"id": c.id, "name": tl(c.name), "desc": tl(c.why), "watched": w, "allowed": allowed,
                    "learned": prof.list(c.id)})
            })
            .collect();
        json!({"active": active, "error": error, "events": self.events.load(Ordering::Relaxed), "categories": cats})
    }
}

/// Развернуть шаблон пути (~/ — во всех домашних папках).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn expand(pat: &str) -> Vec<String> {
    let opts = glob::MatchOptions { case_sensitive: true, require_literal_separator: true,
        require_literal_leading_dot: true };
    let pats: Vec<String> = match pat.strip_prefix("~/") {
        Some(rest) => util::homes(true).iter().map(|h| format!("{h}/{rest}")).collect(),
        None => vec![util::sys_path(pat)],
    };
    pats.iter()
        .filter_map(|p| glob::glob_with(p, opts).ok())
        .flat_map(|g| g.flatten().map(|p| p.to_string_lossy().into_owned()))
        .collect()
}

#[cfg(target_os = "linux")]
mod fan {
    //! fanotify: метки на файлы и папки, чтение событий.
    use super::*;
    use std::ffi::CString;
    use std::path::Path;

    const FAN_CLOEXEC: u32 = 0x1;
    const FAN_CLASS_NOTIF: u32 = 0x0;
    const FAN_UNLIMITED_QUEUE: u32 = 0x10;
    const FAN_MARK_ADD: u32 = 0x1;
    const FAN_MARK_DONT_FOLLOW: u32 = 0x4;
    const FAN_OPEN: u64 = 0x20;
    const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
    const FAN_Q_OVERFLOW: u64 = 0x4000;
    const META: usize = 24;

    /// Событие: (длина, mask, fd, pid) из struct fanotify_event_metadata.
    pub fn parse(buf: &[u8]) -> Vec<(u64, i32, i32)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + META <= buf.len() {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let mask = u64::from_ne_bytes(buf[off + 8..off + 16].try_into().unwrap());
            let fd = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
            let pid = i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap());
            out.push((mask, fd, pid));
            off += if len >= META { len } else { META };
        }
        out
    }

    pub fn start(fm: &Arc<FileMon>, e: &Arc<Engine>) -> Result<(), String> {
        if !sys::is_root() {
            return Err(tl("нужен root").into());
        }
        let fd = unsafe {
            libc::fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_UNLIMITED_QUEUE,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32)
        };
        if fd < 0 {
            return Err(tr!("fanotify недоступен: {}", std::io::Error::last_os_error()));
        }
        *fm.fd.lock().unwrap() = Some(fd);
        mark_all(fd, &fm.marked);
        let (f2, e2) = (fm.clone(), e.clone());
        std::thread::Builder::new().name("fanotify".into()).spawn(move || reader(fd, &f2, &e2))
            .map_err(|e| e.to_string())?;
        let f3 = fm.clone();
        std::thread::Builder::new().name("fanotify-mark".into()).spawn(move || loop {
            // новые профили браузера, появившиеся ~/.aws и т.п.
            std::thread::sleep(std::time::Duration::from_secs(300));
            mark_all(fd, &f3.marked);
        }).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn mark(fd: i32, marked: &Mutex<HashMap<String, String>>, path: &str, cat: &str) {
        if marked.lock().unwrap().contains_key(path) {
            return;
        }
        let Ok(c) = CString::new(path) else { return };
        // последнее звено-ссылка не раскрывается: в домашней папке ~/.aws -> /etc не должно
        // ставить метку на /etc
        let Ok(md) = std::fs::symlink_metadata(path) else { return };
        if md.file_type().is_symlink() {
            return; // метка встала бы на саму ссылку — событий не будет, а в окне «наблюдается»
        }
        let dir = md.is_dir();
        let mask = FAN_OPEN | if dir { FAN_EVENT_ON_CHILD } else { 0 };
        let r = unsafe {
            libc::fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW, mask, libc::AT_FDCWD, c.as_ptr())
        };
        if r == 0 {
            marked.lock().unwrap().insert(path.to_string(), cat.to_string());
        }
    }

    /// Метка на уже открытый файл (fanotify_mark с dirfd и пустым путём — сам этот файл).
    pub fn mark_file(fd: i32, marked: &Mutex<HashMap<String, String>>, f: &std::fs::File, path: &str, cat: &str)
        -> bool {
        use std::os::fd::AsRawFd;
        let r = unsafe { libc::fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN, f.as_raw_fd(), std::ptr::null()) };
        if r == 0 {
            marked.lock().unwrap().insert(path.to_string(), cat.to_string());
        }
        r == 0
    }

    fn mark_all(fd: i32, marked: &Mutex<HashMap<String, String>>) {
        for c in CATS {
            for pat in c.pats {
                for p in expand(pat) {
                    let path = Path::new(&p);
                    if c.id == "browser" && path.is_dir() {
                        let b = basename(&p);
                        let profile = matches!(b, "Default" | "Network" | "opera") || b.starts_with("Profile ")
                            || path.join("logins.json").exists() || path.join("cookies.sqlite").exists();
                        if !profile {
                            continue;
                        }
                    }
                    mark(fd, marked, &p, c.id);
                }
            }
        }
    }

    fn reader(fd: i32, fm: &FileMon, e: &Arc<Engine>) {
        let me = std::process::id() as i32;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                *fm.error.lock().unwrap() = Some(err.to_string());
                return;
            }
            for (mask, efd, pid) in parse(&buf[..n as usize]) {
                let mut path = None;
                if efd >= 0 {
                    path = std::fs::read_link(format!("/proc/self/fd/{efd}")).ok()
                        .map(|p| p.to_string_lossy().into_owned());
                    unsafe { libc::close(efd) };
                }
                let Some(path) = path else { continue };
                if mask & FAN_Q_OVERFLOW != 0 || pid == me || pid <= 0 {
                    continue;
                }
                fm.events.fetch_add(1, Ordering::Relaxed);
                let cat = {
                    let marked = fm.marked.lock().unwrap();
                    let honey = fm.honey.lock().unwrap();
                    category(&path, &marked, &honey)
                };
                if let Some(c) = cat {
                    fm.access(e, &c, pid as u32, &path, None);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_events() {
            let mut b = Vec::new();
            for (pid, fd) in [(1234i32, 7i32), (99, -1)] {
                b.extend_from_slice(&24u32.to_ne_bytes());
                b.extend_from_slice(&[3, 0]);
                b.extend_from_slice(&24u16.to_ne_bytes());
                b.extend_from_slice(&FAN_OPEN.to_ne_bytes());
                b.extend_from_slice(&fd.to_ne_bytes());
                b.extend_from_slice(&pid.to_ne_bytes());
            }
            let ev = parse(&b);
            assert_eq!(ev, vec![(FAN_OPEN, 7, 1234), (FAN_OPEN, -1, 99)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_of_paths() {
        let mut m = HashMap::new();
        m.insert("/h/.ssh".to_string(), "ssh".to_string());
        m.insert("/h/.config/google-chrome/Default".to_string(), "browser".to_string());
        m.insert("/h/.local/share/TelegramDesktop/tdata".to_string(), "messenger".to_string());
        m.insert("/etc/shadow".to_string(), "system".to_string());
        let mut honey = HashSet::new();
        honey.insert("/h/.aws/credentials.bak".to_string());
        assert_eq!(category("/h/.ssh/id_ed25519", &m, &honey).as_deref(), Some("ssh"));
        assert_eq!(category("/h/.ssh/id_ed25519.pub", &m, &honey), None);
        assert_eq!(category("/h/.ssh/known_hosts", &m, &honey), None);
        assert_eq!(category("/h/.config/google-chrome/Default/Cookies", &m, &honey).as_deref(), Some("browser"));
        assert_eq!(category("/h/.config/google-chrome/Default/History", &m, &honey), None);
        assert_eq!(category("/h/.local/share/TelegramDesktop/tdata/key_datas", &m, &honey).as_deref(), Some("messenger"));
        assert_eq!(category("/h/.local/share/TelegramDesktop/tdata/emoji", &m, &honey), None);
        assert_eq!(category("/etc/shadow", &m, &honey).as_deref(), Some("system"));
        assert_eq!(category("/h/.aws/credentials.bak", &m, &honey).as_deref(), Some("honey"));
        assert_eq!(category("/h/other", &m, &honey), None);
    }

    #[test]
    fn decisions() {
        // своя программа
        assert_eq!(decide("ssh", "ssh", "ssh", "/usr/bin/ssh", "/h/.ssh/id_rsa", &[]), Some(true));
        // чужая
        assert_eq!(decide("ssh", "python3", "python3", "/usr/bin/python3 /tmp/x.py", "/h/.ssh/id_rsa", &[]), Some(false));
        // выученная
        let l = vec!["/usr/bin/python3 /tmp/x.py".to_string()];
        assert_eq!(decide("ssh", "python3", "python3", "/usr/bin/python3 /tmp/x.py", "/h/.ssh/id_rsa", &l), Some(true));
        // индексатор: не смотреть, но датчики — смотреть
        assert_eq!(decide("ssh", "tracker-miner-fs-3", "tracker-miner-f", "/usr/libexec/x", "/h/.ssh/a", &[]), None);
        assert_eq!(decide("camera", "netmon", "netmon", "/x/netmon", "/dev/video0", &[]), Some(false));
        // браузер — свой профиль, а не чужой
        assert_eq!(decide("browser", "brave", "brave", "/opt/brave", "/h/.config/BraveSoftware/x/Cookies", &[]), Some(true));
        assert_eq!(decide("camera", "firefox", "firefox", "/usr/lib/firefox/firefox", "/dev/video0", &[]), Some(true));
        assert!(own_browser("chrome", "/h/.config/google-chrome/Default/Cookies"));
        assert!(!own_browser("firefox", "/h/.config/google-chrome/Default/Cookies"));
        // неизвестная категория
        assert_eq!(decide("nope", "x", "x", "x", "x", &[]), None);
    }

    #[test]
    fn profile_learn_and_save() {
        let dir = std::env::temp_dir().join(format!("hostsec-fm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile_files.yaml");
        let fm = FileMon::new(path.clone());
        fm.allow("ssh", "/usr/bin/python3 /x.py");
        fm.allow("nope", "/x");
        let fm2 = FileMon::new(path.clone());
        assert_eq!(fm2.prof.lock().unwrap().list("ssh"), vec!["/usr/bin/python3 /x.py".to_string()]);
        let st = fm2.status();
        assert_eq!(st["categories"].as_array().unwrap().len(), CATS.len());
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("# Кому можно читать секреты"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parent() {
        assert_eq!(parent_dir("/etc/shadow"), "/etc");
        assert_eq!(parent_dir("/x"), "/");
    }
}
