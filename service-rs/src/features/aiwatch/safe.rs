//! Безопасное чтение файлов в чужих домашних папках службой с правами root.
//!
//! Пользователь управляет своей домашней папкой: может подложить ссылку на /proc/kmsg или
//! /root/…, FIFO, огромный файл или подменить папку ссылкой во время чтения. Поэтому:
//! - путь проходится от корня (домашней папки) по одному звену через openat с O_NOFOLLOW —
//!   ни одно звено не может быть ссылкой, в том числе при подмене во время обхода;
//! - каталоги на пути принадлежат владельцу корня или root, сам файл — только владельцу корня
//!   (жёсткая ссылка на чужой файл не пройдёт);
//! - файл обычный, размер больше 0 (файлы /proc и /sys — нулевой длины) и не больше предела,
//!   открывается с O_NONBLOCK (FIFO не повесит поток), читается не больше предела.
//!
//! Обход каталогов (модели на диске) — через symlink_metadata: ссылки не открываются, звенья
//! пути проверяются так же (владелец, не ссылка), число просмотренных записей ограничено.

use std::path::{Component, Path, PathBuf};

/// Предел манифеста/небольшого файла настроек.
pub const SMALL_MAX: u64 = 1024 * 1024;
/// Сколько записей каталогов просматривать за один обход моделей.
pub const MAX_ENTRIES: usize = 20_000;

/// Корень, внутри которого читаем: домашняя папка пользователя или системный каталог службы.
#[derive(Clone, Debug)]
pub struct Base {
    pub dir: PathBuf,
    /// Владелец корня: файлы внутри должны принадлежать ему (Windows: не проверяется).
    pub uid: u32,
}

/// Сведения об открытом файле (из fstat открытого дескриптора).
#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    /// Права (Unix), None в Windows.
    pub mode: Option<u32>,
}

impl Base {
    /// Домашняя папка с владельцем из passwd. u32::MAX (проверочная папка NETMON_TEST_HOME) —
    /// владелец самой папки. Папка не ссылка, каталог и принадлежит владельцу.
    pub fn new(dir: &Path, uid: u32) -> Option<Base> {
        let dir = std::fs::canonicalize(dir).ok()?;
        let md = std::fs::symlink_metadata(&dir).ok()?;
        if !md.is_dir() {
            return None;
        }
        let owner = uid_of(&md);
        let uid = if uid == u32::MAX { owner } else { uid };
        if cfg!(unix) && owner != uid {
            return None;
        }
        Some(Base { dir, uid })
    }

    /// Каталог с владельцем, каким он есть (системные каталоги служб: /usr/share/ollama).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn owned(dir: &Path) -> Option<Base> {
        Base::new(dir, u32::MAX)
    }

    pub fn join(&self, rel: &[&str]) -> PathBuf {
        rel.iter().fold(self.dir.clone(), |p, c| p.join(c))
    }

    /// Звенья пути внутри корня (без «..», «.», корня); None — путь вне корня.
    fn parts<'a>(&self, path: &'a Path) -> Option<Vec<&'a std::ffi::OsStr>> {
        let rel = path.strip_prefix(&self.dir).ok()?;
        let mut v = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(s) => v.push(s),
                _ => return None,
            }
        }
        Some(v)
    }

    fn dir_owner_ok(&self, uid: u32) -> bool {
        !cfg!(unix) || uid == self.uid || uid == 0
    }
}

#[cfg(unix)]
fn uid_of(md: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    md.uid()
}

#[cfg(not(unix))]
fn uid_of(_md: &std::fs::Metadata) -> u32 {
    0
}

/// Прочитать файл внутри корня; None — нет, не обычный файл, ссылка где-то на пути, чужой
/// владелец, пустой или больше limit.
pub fn read(b: &Base, path: &Path, limit: u64) -> Option<Vec<u8>> {
    read_ex(b, path, limit).map(|x| x.0)
}

/// То же, что read, текстом (неверный UTF-8 заменяется).
pub fn read_text(b: &Base, path: &Path, limit: u64) -> Option<String> {
    read(b, path, limit).map(|v| String::from_utf8_lossy(&v).into_owned())
}

#[cfg(unix)]
mod fdw {
    //! Обход пути по одному звену через openat(O_NOFOLLOW).
    use super::Base;
    use std::ffi::{CString, OsStr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub fn open_at(dirfd: i32, s: &OsStr, fl: i32) -> Option<OwnedFd> {
        let c = CString::new(s.as_bytes()).ok()?;
        let fd = unsafe { libc::openat(dirfd, c.as_ptr(), fl) };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn fstat(fd: &OwnedFd) -> Option<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } == 0).then_some(st)
    }

    pub fn is(st: &libc::stat, t: libc::mode_t) -> bool {
        st.st_mode & libc::S_IFMT == t
    }

    pub const DFL: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    /// Открыть каталог-корень и каталоги dirs по одному звену: ни одно не ссылка, корень —
    /// владельца корня, остальные — его или root.
    pub fn open_dirs(b: &Base, dirs: &[&OsStr]) -> Option<OwnedFd> {
        let mut dir = open_at(libc::AT_FDCWD, b.dir.as_os_str(), DFL)?;
        let st = fstat(&dir)?;
        if !is(&st, libc::S_IFDIR) || st.st_uid != b.uid {
            return None;
        }
        for c in dirs {
            dir = open_at(dir.as_raw_fd(), c, DFL)?;
            let st = fstat(&dir)?;
            if !is(&st, libc::S_IFDIR) || !b.dir_owner_ok(st.st_uid) {
                return None;
            }
        }
        Some(dir)
    }

    /// Открыть обычный файл владельца корня (без ссылок, FIFO и устройств).
    pub fn open_file(b: &Base, path: &Path) -> Option<(std::fs::File, libc::stat)> {
        let parts = b.parts(path)?;
        let (name, dirs) = parts.split_last()?;
        let dir = open_dirs(b, dirs)?;
        // до открытия: обычный файл (устройство или FIFO не открываем вовсе)
        let c = CString::new(name.as_bytes()).ok()?;
        let mut pre: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut pre, libc::AT_SYMLINK_NOFOLLOW) } != 0
            || !is(&pre, libc::S_IFREG)
        {
            return None;
        }
        let fd = open_at(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
            | libc::O_NOCTTY)?;
        let st = fstat(&fd)?;
        if !is(&st, libc::S_IFREG) || st.st_dev != pre.st_dev || st.st_ino != pre.st_ino || st.st_uid != b.uid {
            return None;
        }
        Some((std::fs::File::from(fd), st))
    }
}

/// Открыть обычный файл внутри корня (проверки как у read, без предела размера) — например,
/// чтобы поставить метку fanotify на сам файл, а не на то, куда ведёт подменённый путь.
#[cfg(unix)]
pub fn open(b: &Base, path: &Path) -> Option<std::fs::File> {
    fdw::open_file(b, path).map(|x| x.0)
}

#[cfg(unix)]
pub fn read_ex(b: &Base, path: &Path, limit: u64) -> Option<(Vec<u8>, Info)> {
    use std::io::Read;
    let (f, st) = fdw::open_file(b, path)?;
    if st.st_size <= 0 || st.st_size as u64 > limit {
        return None;
    }
    let mut v = Vec::with_capacity((st.st_size as u64).min(limit) as usize);
    f.take(limit).read_to_end(&mut v).ok()?;
    Some((v, Info { mode: Some(st.st_mode as u32 & 0o7777) }))
}

#[cfg(not(unix))]
pub fn read_ex(b: &Base, path: &Path, limit: u64) -> Option<(Vec<u8>, Info)> {
    use std::io::Read;
    let parts = b.parts(path)?;
    // папки — от корня до родителя (path_ok требует, чтобы каждое звено было каталогом,
    // поэтому сам файл в неё не передаём); сам файл — обычный, не ссылка
    if parts.is_empty() || !path_ok(b, path.parent()?) {
        return None;
    }
    let md = std::fs::symlink_metadata(path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() || md.len() == 0 || md.len() > limit {
        return None;
    }
    let f = std::fs::File::open(path).ok()?;
    let mut v = Vec::new();
    f.take(limit).read_to_end(&mut v).ok()?;
    Some((v, Info::default()))
}

/// Каждое звено от корня до path (включительно) — каталог, не ссылка, владелец — владелец
/// корня или root.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn path_ok(b: &Base, path: &Path) -> bool {
    let Some(parts) = b.parts(path) else { return false };
    let mut p = b.dir.clone();
    let Ok(md) = std::fs::symlink_metadata(&p) else { return false };
    if !md.is_dir() || (cfg!(unix) && uid_of(&md) != b.uid) {
        return false;
    }
    for c in parts {
        p.push(c);
        let Ok(md) = std::fs::symlink_metadata(&p) else { return false };
        if md.file_type().is_symlink() || !md.is_dir() || !b.dir_owner_ok(uid_of(&md)) {
            return false;
        }
    }
    true
}

/// Записи каталога (без перехода по ссылкам), отсортированы; budget — сколько записей ещё
/// можно просмотреть. Каталог должен пройти path_ok.
pub fn ls(b: &Base, dir: &Path, budget: &mut usize) -> Vec<(PathBuf, std::fs::Metadata)> {
    if *budget == 0 {
        return Vec::new();
    }
    // Linux: каталог открыт по звеньям без ссылок, читаем через его дескриптор — подмена
    // на ссылку после проверки ничего не даст. Иначе — проверка пути и чтение по имени.
    #[cfg(target_os = "linux")]
    let (_fd, rd) = {
        use std::os::fd::AsRawFd;
        let Some(parts) = b.parts(dir) else { return Vec::new() };
        let Some(fd) = fdw::open_dirs(b, &parts) else { return Vec::new() };
        let Ok(rd) = std::fs::read_dir(format!("/proc/self/fd/{}", fd.as_raw_fd())) else { return Vec::new() };
        (fd, rd)
    };
    #[cfg(not(target_os = "linux"))]
    let rd = {
        if !path_ok(b, dir) {
            return Vec::new();
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
        rd
    };
    let mut v = Vec::new();
    for d in rd.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        // DirEntry::metadata не переходит по ссылкам (fstatat относительно открытого каталога)
        let Ok(md) = d.metadata() else { continue };
        if md.file_type().is_symlink() {
            continue;
        }
        v.push((dir.join(d.file_name()), md));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// Время изменения из уже полученных сведений.
pub fn mtime(md: &std::fs::Metadata) -> f64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("netmon-aiw-safe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    #[test]
    fn rejects_links_fifo_proc() {
        let root = tmp("links");
        let home = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "ANTHROPIC_API_KEY=sk-ant-api03-outsideoutsideoutside00").unwrap();
        std::fs::write(home.join(".profile"), "ok").unwrap();
        std::fs::write(home.join("empty"), "").unwrap();
        std::fs::write(home.join("big"), vec![b'x'; 2048]).unwrap();
        // ссылка на файл вне папки, на /proc и каталог-ссылка
        std::os::unix::fs::symlink(outside.join("secret"), home.join(".bashrc")).unwrap();
        std::os::unix::fs::symlink("/proc/self/status", home.join(".env")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".codex")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".config").join("Claude")).unwrap();
        // FIFO: открытие без O_NONBLOCK повесило бы поток навсегда
        let fifo = std::ffi::CString::new(home.join(".zshrc").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let b = Base::owned(&home).unwrap();
        assert_eq!(read(&b, &home.join(".profile"), 100).as_deref(), Some(&b"ok"[..]));
        assert!(read(&b, &home.join(".bashrc"), 1 << 20).is_none());
        assert!(read(&b, &home.join(".env"), 1 << 20).is_none());
        assert!(read(&b, &home.join(".codex").join("secret"), 1 << 20).is_none());
        assert!(read(&b, &home.join(".config").join("Claude").join("secret"), 1 << 20).is_none());
        assert!(read(&b, &home.join(".zshrc"), 1 << 20).is_none());
        assert!(read(&b, &home.join("empty"), 1 << 20).is_none());
        assert!(read(&b, &home.join("big"), 1024).is_none());
        // вне корня и с «..»
        assert!(read(&b, &outside.join("secret"), 1 << 20).is_none());
        assert!(read(&b, &home.join("..").join("outside").join("secret"), 1 << 20).is_none());
        // файлы /proc — нулевой длины
        let pb = Base::owned(Path::new("/proc/self")).unwrap();
        assert!(read(&pb, Path::new("/proc/self/status"), 1 << 20).is_none());
        // обход каталогов: ссылки не видны и не проходятся
        let mut budget = 100;
        let names: Vec<String> = ls(&b, &home, &mut budget).iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert!(!names.contains(&".bashrc".to_string()) && !names.contains(&".codex".to_string()), "{names:?}");
        assert!(names.contains(&".zshrc".to_string()));
        assert!(!path_ok(&b, &home.join(".codex")));
        assert!(ls(&b, &home.join(".config").join("Claude"), &mut budget).is_empty());
        // ссылка на /dev/zero: не читается и не открывается (раньше — бесконечное чтение, OOM)
        std::os::unix::fs::symlink("/dev/zero", home.join("zero")).unwrap();
        assert!(read(&b, &home.join("zero"), 1 << 20).is_none());
        assert!(open(&b, &home.join("zero")).is_none());
        assert!(open(&b, &home.join(".zshrc")).is_none());
        assert!(open(&b, &home.join(".profile")).is_some());
        // ls каталога, ставшего ссылкой: пусто (каталог открывается по звеньям без ссылок)
        std::fs::create_dir_all(home.join("d")).unwrap();
        std::fs::write(home.join("d").join("f"), "1").unwrap();
        assert_eq!(ls(&b, &home.join("d"), &mut budget).len(), 1);
        assert_eq!(ls(&b, &home.join("d"), &mut budget)[0].0, home.join("d").join("f"));
        std::fs::rename(home.join("d"), home.join("d2")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("d")).unwrap();
        assert!(ls(&b, &home.join("d"), &mut budget).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
