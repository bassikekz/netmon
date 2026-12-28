//! Файлы-приманки: правдоподобные фальшивые секреты в домашних папках.
//!
//! Обычные программы их не открывают — значит, любое чтение почти наверняка вор паролей
//! или человек, который роется в ваших файлах. В каждом файле уникальная метка: если она
//! появится в отправляемых данных (вкладка «Данные»), видно, куда её унесли (`find_in`).
//!
//! Файл создаётся, только если такого пути ещё нет; удаляется, только если в нём наша метка.
//! Список приманок — в state.json ("honey": путь -> метка, "honey_dirs": созданные папки).

#![cfg_attr(not(unix), allow(unused_mut, unused_variables))]

use super::filemon::FileMon;
use super::util;
use crate::features::aiwatch::safe::{self, Base};
use crate::engine::Engine;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[cfg_attr(not(unix), allow(dead_code))]
const FILES: &[(&str, &str)] = &[
    (".ssh/id_rsa.old", "ssh"),
    (".aws/credentials.bak", "aws"),
    (".git-credentials.old", "git"),
    (".local/share/passwords-backup.csv", "csv"),
];

/// Метки для поиска в отправках: путь -> (метка, фрагменты base64 ключа SSH).
fn marks() -> &'static Mutex<HashMap<String, (String, Vec<String>)>> {
    static M: OnceLock<Mutex<HashMap<String, (String, Vec<String>)>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Метка приманки в отправляемых данных -> путь приманки. Можно звать из любого модуля
/// (блокировка движка не берётся).
#[allow(dead_code)]
pub fn find_in(data: &[u8]) -> Option<String> {
    let m = marks().lock().unwrap();
    if m.is_empty() || data.is_empty() {
        return None;
    }
    let text: String = data.iter().map(|&b| b as char).collect(); // latin-1
    m.iter()
        .find(|(_, (tok, frag))| text.contains(tok.as_str()) || frag.iter().any(|f| !f.is_empty() && text.contains(f.as_str())))
        .map(|(p, _)| p.clone())
}

/// Фрагменты строк base64 ключа (строки 2..12, символы 8..40; первая строка у всех ключей OpenSSH без пароля одинакова — её не берём).
fn ssh_frags(text: &str) -> Vec<String> {
    text.lines().skip(2).take(10).filter_map(|l| l.get(8..40.min(l.len())).map(String::from))
        .filter(|f| f.len() >= 16).collect()
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn content(kind: &str, token: &str) -> String {
    const UP: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let urlsafe = |n: usize| util::rand_from(&format!("{ALNUM}-_"), n);
    match kind {
        "ssh" => {
            let mut body = b"openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none".to_vec();
            body.extend_from_slice(token.as_bytes());
            body.extend(util::rand_bytes(1200));
            let b = util::b64(&body);
            let lines: Vec<&str> = b.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"))
        }
        "aws" => {
            let sec = format!("{token}{}", util::rand_from(&format!("{ALNUM}/+"), 40 - token.len().min(40)));
            format!("[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {sec}\nregion = eu-central-1\n\n\
                [prod]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n",
                util::rand_from(UP, 16), util::rand_from(UP, 16), urlsafe(40))
        }
        "git" => format!("https://deploy:ghp_{token}{}@github.com\n", util::rand_hex(6)),
        // csv — экспорт паролей браузера
        _ => {
            let rows = [("https://mail.google.com", "me@gmail.com", token.to_string()),
                ("https://github.com", "dev", urlsafe(16)),
                ("https://bank.example.kz", "client", urlsafe(14)),
                ("https://vpn.company.local", "admin", urlsafe(19))];
            let mut s = String::from("name,url,username,password\n");
            for (u, n, p) in rows {
                s += &format!("{},{u},{n},{p}\n", u.split("//").nth(1).unwrap_or(u));
            }
            s
        }
    }
}

#[derive(Default)]
pub struct Honey {
    lock: Mutex<()>,
}

fn state_map(e: &Engine, key: &str) -> Map<String, Value> {
    e.st.lock().unwrap().state.get(key).and_then(|v| v.as_object()).cloned().unwrap_or_default()
}

fn state_dirs(e: &Engine) -> Vec<String> {
    e.st.lock().unwrap().state.get("honey_dirs").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn put_state(e: &Engine, files: &Map<String, Value>, dirs: &[String]) {
    let mut st = e.st.lock().unwrap();
    st.state.insert("honey".into(), Value::Object(files.clone()));
    st.state.insert("honey_dirs".into(), json!(dirs));
    e.save_state(&st);
}

/// Предел чтения приманки (сами приманки — несколько КБ).
const BAIT_MAX: u64 = 64 * 1024;

/// Корень безопасного чтения для пути внутри домашней папки пользователя.
/// Путь возвращается внутри раскрытой домашней папки (/home может быть ссылкой на /var/home).
fn base_of(path: &str) -> Option<(Base, std::path::PathBuf)> {
    let u = util::users().into_iter().find(|u| !u.home.is_empty() && path.starts_with(&format!("{}/", u.home)))?;
    let rel = path.strip_prefix(&format!("{}/", u.home))?;
    let full = std::fs::canonicalize(&u.home).ok()?.join(rel);
    Some((Base::new(Path::new(&u.home), u.uid)?, full))
}

/// Прочитать приманку: без ссылок на пути, только обычный файл владельца папки, без FIFO,
/// с пределом размера (пользователь мог заменить приманку ссылкой на /dev/zero или /etc/shadow).
fn read_bait(path: &str) -> Option<String> {
    let (b, full) = base_of(path)?;
    safe::read_text(&b, &full, BAIT_MAX)
}

/// Открыть приманку для метки fanotify (те же проверки, что у read_bait).
#[cfg(unix)]
pub fn open_bait(path: &str) -> Option<std::fs::File> {
    let (b, full) = base_of(path)?;
    safe::open(&b, &full)
}

fn refresh_marks(files: &Map<String, Value>) {
    // читаем до блокировки marks(): find_in зовут из других потоков
    let v: Vec<(String, (String, Vec<String>))> = files.iter().map(|(p, t)| {
        let frag = if p.ends_with("id_rsa.old") { read_bait(p).map(|t| ssh_frags(&t)).unwrap_or_default() } else { Vec::new() };
        (p.clone(), (t.as_str().unwrap_or("").to_string(), frag))
    }).collect();
    let mut m = marks().lock().unwrap();
    m.clear();
    m.extend(v);
}

impl Honey {
    /// Создать недостающие приманки и поставить на них метки fanotify.
    pub fn ensure(&self, e: &Engine, fm: &FileMon) {
        let _g = self.lock.lock().unwrap();
        let mut files = state_map(e, "honey");
        let mut dirs = state_dirs(e);
        #[cfg(unix)]
        if crate::sys::is_root() || util::test_root().is_some() {
            let mut changed = false;
            for u in util::users() {
                if ["/usr/sbin/nologin", "/bin/false", "/sbin/nologin"].contains(&u.shell.as_str()) {
                    continue;
                }
                for (rel, kind) in FILES {
                    let path = format!("{}/{rel}", u.home);
                    // уже наша (даже если удалили — не навязываемся, но метку помним: могли унести)
                    if files.contains_key(&path) {
                        continue;
                    }
                    if Path::new(&path).symlink_metadata().is_ok() {
                        continue;
                    }
                    match create(&u, &path, kind, &mut dirs) {
                        Ok(token) => {
                            files.insert(path, json!(token));
                            changed = true;
                        }
                        Err(err) => println!("! приманка {path}: {err}"),
                    }
                }
            }
            if changed {
                put_state(e, &files, &dirs);
            }
        }
        refresh_marks(&files);
        // ссылка вместо приманки не в счёт: метка встала бы на её цель (/etc/shadow)
        fm.set_honey(files.keys().filter(|p| Path::new(p).symlink_metadata().is_ok_and(|m| m.is_file())).cloned().collect());
    }

    /// Убрать все приманки (только файлы с нашей меткой) и созданные нами пустые папки.
    pub fn remove_all(&self, e: &Engine, fm: Option<&FileMon>) -> usize {
        let _g = self.lock.lock().unwrap();
        let files = state_map(e, "honey");
        let frags: HashMap<String, Vec<String>> =
            marks().lock().unwrap().iter().map(|(p, (_, f))| (p.clone(), f.clone())).collect();
        let mut n = 0;
        let users = util::users();
        for (path, tok) in &files {
            let Some(u) = users.iter().find(|u| !u.home.is_empty() && path.starts_with(&format!("{}/", u.home))) else {
                continue;
            };
            let _as_user = AsUser::enter(u.uid, u.gid);
            if crate::sys::is_root() && !_as_user.0 {
                continue;
            }
            // без ссылок, FIFO и с пределом: приманку могли подменить
            let Some(text) = read_bait(path) else { continue };
            let tok = tok.as_str().unwrap_or("");
            let ours = (!tok.is_empty() && text.contains(tok))
                || frags.get(path).is_some_and(|f| f.iter().any(|x| text.contains(x.as_str())));
            if ours && std::fs::remove_file(path).is_ok() {
                n += 1;
            }
        }
        let mut dirs = state_dirs(e);
        dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
        for d in &dirs {
            let Some(u) = users.iter().find(|u| !u.home.is_empty() && d.starts_with(&format!("{}/", u.home))) else {
                continue;
            };
            let _as_user = AsUser::enter(u.uid, u.gid);
            if !crate::sys::is_root() || _as_user.0 {
                let _ = std::fs::remove_dir(d); // только пустые
            }
        }
        put_state(e, &Map::new(), &[]);
        marks().lock().unwrap().clear();
        if let Some(fm) = fm {
            fm.set_honey(HashSet::new());
        }
        n
    }

    pub fn status(&self, e: &Engine) -> Value {
        let mut v: Vec<String> = state_map(e, "honey").keys().cloned().collect();
        v.sort();
        json!(v.iter().map(|p| json!({"path": p, "exists": Path::new(p).exists()})).collect::<Vec<_>>())
    }
}

/// Права файловой системы потока = права пользователя (Linux: setfsuid/setfsgid действуют только
/// на текущий поток). Новые файлы и папки сразу его, доступ проверяется как у него. Без root — ничего.
struct AsUser(bool);

impl AsUser {
    fn enter(uid: u32, gid: u32) -> AsUser {
        #[cfg(target_os = "linux")]
        if uid != u32::MAX && uid != 0 && crate::sys::is_root() {
            unsafe {
                libc::setfsgid(gid);
                libc::setfsuid(uid);
                // setfsuid не сообщает об ошибке: проверяем, что смена действительно случилась
                if libc::setfsuid(u32::MAX) as u32 == uid {
                    return AsUser(true);
                }
                libc::setfsuid(0);
                libc::setfsgid(0);
            }
            return AsUser(false);
        }
        let _ = (uid, gid);
        AsUser(false)
    }
}

impl Drop for AsUser {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.0 {
            unsafe {
                libc::setfsuid(0);
                libc::setfsgid(0);
            }
        }
    }
}

#[cfg(unix)]
fn create(u: &util::User, path: &str, kind: &str, dirs: &mut Vec<String>) -> std::io::Result<String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    // Всё — с правами владельца папки (fsuid/fsgid потока): иначе пользователь подменой
    // промежуточной папки на символьную ссылку заставил бы root создать или отдать ему чужой файл.
    let _as_user = AsUser::enter(u.uid, u.gid);
    if crate::sys::is_root() && !_as_user.0 {
        return Err(std::io::Error::other("не удалось сменить права на пользователя"));
    }
    let d = Path::new(path).parent().unwrap_or(Path::new("/"));
    let mut made = Vec::new();
    let mut cur = d;
    while !cur.exists() {
        made.push(cur.to_path_buf());
        cur = cur.parent().unwrap_or(Path::new("/"));
    }
    for m in made.iter().rev() {
        std::fs::DirBuilder::new().mode(0o700).create(m)?;
        let s = m.to_string_lossy().into_owned();
        dirs.push(s);
    }
    let token = util::rand_hex(10);
    let text = content(kind, &token);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW).open(path)?;
    f.write_all(text.as_bytes())?;
    // время — как у соседних файлов, на 40 дней раньше
    if let Ok(mt) = std::fs::metadata(d).and_then(|m| m.modified()) {
        let t = mt.checked_sub(std::time::Duration::from_secs(86400 * 40)).unwrap_or(mt);
        let _ = f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t));
    }
    drop(f);
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_have_token() {
        let tok = util::rand_hex(10);
        for k in ["ssh", "aws", "git", "csv"] {
            let c = content(k, &tok);
            if k == "ssh" {
                assert!(c.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
                assert!(c.lines().skip(1).all(|l| l.len() <= 70));
                assert!(ssh_frags(&c).len() >= 9);
            } else {
                assert!(c.contains(&tok), "{k}: {c}");
            }
        }
        let aws = content("aws", &tok);
        let sec = aws.lines().nth(2).unwrap();
        assert_eq!(sec.trim_start_matches("aws_secret_access_key = ").len(), 40);
    }

    #[test]
    fn find_token_in_data() {
        let tok = util::rand_hex(10);
        let key = content("ssh", "zzz");
        let frags = ssh_frags(&key);
        {
            let mut m = marks().lock().unwrap();
            m.insert("/t/.aws/credentials.bak".into(), (tok.clone(), vec![]));
            m.insert("/t/.ssh/id_rsa.old".into(), ("nomatch-token-xyz".into(), frags.clone()));
        }
        let body = format!("POST /x HTTP/1.1\r\n\r\nsecret={tok}");
        assert_eq!(find_in(body.as_bytes()).as_deref(), Some("/t/.aws/credentials.bak"));
        assert_eq!(find_in(frags[3].as_bytes()).as_deref(), Some("/t/.ssh/id_rsa.old"));
        assert_eq!(find_in(b"nothing here"), None);
        let mut m = marks().lock().unwrap();
        m.remove("/t/.aws/credentials.bak");
        m.remove("/t/.ssh/id_rsa.old");
    }
}
