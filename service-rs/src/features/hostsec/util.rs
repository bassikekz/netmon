//! Общие мелочи модуля: домашние папки, хеши, diff, base64, сведения из /proc.
use crate::l10n::tl;

use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// Папка для проверки (NETMON_ROOT): все системные пути — внутри неё.
pub fn test_root() -> Option<PathBuf> {
    std::env::var_os("NETMON_ROOT").filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Путь системы с учётом NETMON_ROOT.
#[allow(dead_code)]
pub fn sys_path(p: &str) -> String {
    match test_root() {
        Some(r) if p.starts_with('/') => format!("{}{p}", r.display()),
        _ => p.to_string(),
    }
}

/// Пользователь из /etc/passwd.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

#[allow(dead_code)]
pub fn parse_passwd(text: &str) -> Vec<User> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(User { name: f[0].into(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, home: f[5].into(),
                shell: f[6].into() })
        })
        .collect()
}

/// Обычные пользователи (uid 1000…65000) с домашней папкой; при NETMON_ROOT — папки $ROOT/home/*.
#[allow(dead_code)]
pub fn users() -> Vec<User> {
    if let Some(r) = test_root() {
        let mut out: Vec<User> = std::fs::read_dir(r.join("home"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|d| d.path().is_dir())
            .map(|d| User { name: d.file_name().to_string_lossy().into_owned(), uid: u32::MAX, gid: u32::MAX,
                home: d.path().to_string_lossy().into_owned(), shell: "/bin/bash".into() })
            .collect();
        out.sort_by(|a, b| a.home.cmp(&b.home));
        return out;
    }
    #[cfg(unix)]
    {
        parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
            .into_iter()
            .filter(|u| (1000..65000).contains(&u.uid) && std::path::Path::new(&u.home).is_dir())
            .collect()
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Домашние папки (+ /root, если есть).
#[allow(dead_code)]
pub fn homes(with_root: bool) -> Vec<String> {
    let mut v: Vec<String> = users().into_iter().map(|u| u.home).collect();
    if with_root && test_root().is_none() && std::path::Path::new("/root").is_dir() {
        v.push("/root".into());
    }
    v.sort();
    v.dedup();
    v
}

pub fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// sha256 файла потоком (большие программы не читаются в память целиком).
pub fn sha_file(path: impl AsRef<std::path::Path>) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    std::io::copy(&mut std::io::BufReader::with_capacity(64 << 10, f), &mut h).ok()?;
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn ancestors_text(pid: u32, n: usize) -> String {
    crate::sys::ancestors(pid, n).iter().map(|a| a.name.clone()).collect::<Vec<_>>().join(" ← ")
}

/// Первые n символов.
pub fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= ch.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Случайные байты из ядра.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    if getrandom::getrandom(&mut v).is_err() {
        // запасной вариант: время + адрес — только чтобы не упасть
        let t = crate::store::now().to_bits();
        for (i, b) in v.iter_mut().enumerate() {
            *b = (t.rotate_left(i as u32 * 7) & 0xff) as u8 ^ i as u8;
        }
    }
    v
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn rand_hex(nbytes: usize) -> String {
    rand_bytes(nbytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Случайная строка из алфавита.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn rand_from(alphabet: &str, n: usize) -> String {
    let a: Vec<char> = alphabet.chars().collect();
    rand_bytes(n * 2).chunks(2).map(|c| a[(u16::from_le_bytes([c[0], c[1]]) as usize) % a.len()]).collect()
}

// ------------------------------------------------------------------ unified diff

fn split_lines(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

fn range(start: usize, stop: usize) -> String {
    let len = stop - start;
    let beg = start + 1;
    match len {
        1 => format!("{beg}"),
        0 => format!("{},0", beg - 1),
        _ => format!("{beg},{len}"),
    }
}

/// Как difflib.unified_diff(..., fromfile="было", tofile="стало", n=ctx).
pub fn unified_diff(old: &str, new: &str, ctx: usize) -> String {
    let a = split_lines(old);
    let b = split_lines(new);
    // общие начало и конец, середина — по LCS (если не слишком большая)
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf] {
        suf += 1;
    }
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    if am.is_empty() && bm.is_empty() {
        return String::new();
    }
    // операции: (тег, индекс в a, индекс в b) ' ' '-' '+'
    let mut ops: Vec<(char, usize, usize)> = (0..pre).map(|i| (' ', i, i)).collect();
    if am.len() * bm.len() <= 2_000_000 {
        let (n, m) = (am.len(), bm.len());
        let mut dp = vec![0u32; (n + 1) * (m + 1)];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * (m + 1) + j] = if am[i] == bm[j] {
                    dp[(i + 1) * (m + 1) + j + 1] + 1
                } else {
                    dp[(i + 1) * (m + 1) + j].max(dp[i * (m + 1) + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && am[i] == bm[j] {
                ops.push((' ', pre + i, pre + j));
                i += 1;
                j += 1;
            } else if j < m && (i == n || dp[i * (m + 1) + j + 1] >= dp[(i + 1) * (m + 1) + j]) {
                // difflib сначала показывает удалённое, затем добавленное — переставим ниже
                ops.push(('+', pre + i, pre + j));
                j += 1;
            } else {
                ops.push(('-', pre + i, pre + j));
                i += 1;
            }
        }
    } else {
        ops.extend((0..am.len()).map(|i| ('-', pre + i, pre)));
        ops.extend((0..bm.len()).map(|j| ('+', pre + am.len(), pre + j)));
    }
    ops.extend((0..suf).map(|k| (' ', a.len() - suf + k, b.len() - suf + k)));
    // в каждом блоке изменений: сначала «-», потом «+»
    let mut k = 0;
    while k < ops.len() {
        if ops[k].0 == ' ' {
            k += 1;
            continue;
        }
        let s = k;
        while k < ops.len() && ops[k].0 != ' ' {
            k += 1;
        }
        ops[s..k].sort_by_key(|o| o.0 != '-');
    }
    // группы с контекстом
    let changed: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 != ' ').map(|(i, _)| i).collect();
    let mut out = format!("--- {}\n+++ {}\n", tl("было"), tl("стало"));
    let mut gi = 0;
    while gi < changed.len() {
        let lo = changed[gi].saturating_sub(ctx);
        let mut hi = changed[gi];
        while gi < changed.len() && changed[gi] <= hi + 2 * ctx + 1 {
            hi = changed[gi];
            gi += 1;
        }
        let hi = (hi + ctx).min(ops.len() - 1);
        let grp = &ops[lo..=hi];
        let a0 = grp.iter().map(|o| o.1).min().unwrap_or(0);
        let b0 = grp.iter().map(|o| o.2).min().unwrap_or(0);
        let na = grp.iter().filter(|o| o.0 != '+').count();
        let nb = grp.iter().filter(|o| o.0 != '-').count();
        out += &format!("@@ -{} +{} @@\n", range(a0, a0 + na), range(b0, b0 + nb));
        for o in grp {
            let line = match o.0 {
                '+' => b[o.2],
                _ => a[o.1],
            };
            out.push(o.0);
            out += line;
            if !line.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_simple() {
        let d = unified_diff("a\nb\nc\nd\n", "a\nb\nX\nd\n", 1);
        assert_eq!(d, "--- было\n+++ стало\n@@ -2,3 +2,3 @@\n b\n-c\n+X\n d\n");
        let d = unified_diff("", "new\n", 1);
        assert_eq!(d, "--- было\n+++ стало\n@@ -0,0 +1 @@\n+new\n");
        let d = unified_diff("x\n", "", 1);
        assert_eq!(d, "--- было\n+++ стало\n@@ -1 +0,0 @@\n-x\n");
        assert_eq!(unified_diff("same\n", "same\n", 1), "");
        // два удалённых друг от друга изменения — два блока
        let old: String = (0..20).map(|i| format!("{i}\n")).collect();
        let new = old.replace("3\n", "три\n").replace("15\n", "пятнадцать\n");
        let d = unified_diff(&old, &new, 1);
        assert_eq!(d.matches("@@ -").count(), 2);
        assert!(d.contains("-3\n+три\n"));
    }

    #[test]
    fn base64() {
        assert_eq!(b64(b"hello"), "aGVsbG8=");
        assert_eq!(b64(b"hi!"), "aGkh");
        assert_eq!(b64(b"a"), "YQ==");
    }

    #[test]
    fn passwd() {
        let u = parse_passwd("root:x:0:0:root:/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/zsh\nbad\n");
        assert_eq!(u.len(), 2);
        assert_eq!(u[1].uid, 1000);
        assert_eq!(u[1].home, "/home/bob");
    }

    #[test]
    fn random() {
        assert_eq!(rand_hex(10).len(), 20);
        assert_ne!(rand_hex(10), rand_hex(10));
        assert!(rand_from("AB", 30).chars().all(|c| c == 'A' || c == 'B'));
    }
}
