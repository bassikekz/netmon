//! Windows: чтение реестра (ключи автозапуска) и список драйверов — только Win32 API.

use std::collections::BTreeMap;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(b: &[u16]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..end])
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(root: HKEY, path: &str) -> Option<Key> {
    let mut h: HKEY = std::ptr::null_mut();
    let w = wide(path);
    let r = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
    (r == ERROR_SUCCESS).then_some(Key(h))
}

fn subkeys(k: &Key) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0.. {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let r = unsafe {
            RegEnumKeyExW(k.0, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(),
                std::ptr::null_mut())
        };
        if r != ERROR_SUCCESS {
            break;
        }
        out.push(from_wide(&buf[..len as usize]));
    }
    out
}

/// Значение как текст.
fn text(ty: u32, data: &[u8]) -> String {
    let w: Vec<u16> = data.chunks(2).map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect();
    match ty {
        REG_SZ | REG_EXPAND_SZ => from_wide(&w),
        REG_MULTI_SZ => w.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy)
            .collect::<Vec<_>>().join("\n"),
        REG_DWORD if data.len() >= 4 => u32::from_le_bytes(data[..4].try_into().unwrap()).to_string(),
        REG_QWORD if data.len() >= 8 => u64::from_le_bytes(data[..8].try_into().unwrap()).to_string(),
        _ => data.iter().take(64).map(|b| format!("{b:02x}")).collect(),
    }
}

fn values(k: &Key) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = [0u16; 16384];
        let mut nlen = name.len() as u32;
        let mut ty = 0u32;
        let mut data = vec![0u8; 65536];
        let mut dlen = data.len() as u32;
        let r = unsafe {
            RegEnumValueW(k.0, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen)
        };
        if r != ERROR_SUCCESS {
            break;
        }
        out.push((from_wide(&name[..nlen as usize]), text(ty, &data[..dlen as usize])));
    }
    out
}

fn value(k: &Key, name: &str) -> Option<String> {
    let w = wide(name);
    let mut ty = 0u32;
    let mut data = vec![0u8; 65536];
    let mut dlen = data.len() as u32;
    let r = unsafe { RegQueryValueExW(k.0, w.as_ptr(), std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen) };
    (r == ERROR_SUCCESS).then(|| text(ty, &data[..dlen as usize]))
}

/// Профили пользователей, загруженные в HKU (S-1-5-21-…, без _Classes).
fn user_sids() -> Vec<String> {
    let Some(k) = open(HKEY_USERS, "") else { return Vec::new() };
    subkeys(&k).into_iter().filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes")).collect()
}

/// reg:-шаблон «HKLM\a\*\b\ЗНАЧЕНИЕ» -> [(путь, текст)]. * в ключе — все подключи, * в значении — все значения.
pub fn expand(pat: &str) -> Vec<(String, String)> {
    let parts: Vec<&str> = pat.split('\\').collect();
    if parts.len() < 2 {
        return Vec::new();
    }
    let (root, rname) = match parts[0] {
        "HKLM" => (HKEY_LOCAL_MACHINE, "HKLM"),
        "HKU" => (HKEY_USERS, "HKU"),
        _ => return Vec::new(),
    };
    let val = parts[parts.len() - 1];
    let keys = &parts[1..parts.len() - 1];
    // развернуть * в пути ключа
    let mut paths: Vec<String> = vec![String::new()];
    for (i, comp) in keys.iter().enumerate() {
        let mut next = Vec::new();
        for p in &paths {
            if *comp == "*" {
                let subs = if rname == "HKU" && i == 0 {
                    user_sids()
                } else {
                    open(root, p).map(|k| subkeys(&k)).unwrap_or_default()
                };
                next.extend(subs.into_iter().map(|s| if p.is_empty() { s } else { format!("{p}\\{s}") }));
            } else {
                next.push(if p.is_empty() { comp.to_string() } else { format!("{p}\\{comp}") });
            }
        }
        paths = next;
    }
    let mut out = Vec::new();
    for p in paths {
        let Some(k) = open(root, &p) else { continue };
        if val == "*" {
            for (n, t) in values(&k) {
                out.push((format!("{rname}\\{p}\\{}", if n.is_empty() { "(по умолчанию)" } else { &n }), t));
            }
        } else if let Some(t) = value(&k, val) {
            out.push((format!("{rname}\\{p}\\{val}"), t));
        }
    }
    out
}

/// Загруженные драйверы: имя -> путь файла.
pub fn drivers() -> BTreeMap<String, String> {
    use windows_sys::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW};
    let mut bases = vec![std::ptr::null_mut(); 2048];
    let mut need = 0u32;
    let ok = unsafe {
        EnumDeviceDrivers(bases.as_mut_ptr(), (bases.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32, &mut need)
    };
    let mut out = BTreeMap::new();
    if ok == 0 {
        return out;
    }
    let n = (need as usize / std::mem::size_of::<*mut core::ffi::c_void>()).min(bases.len());
    for b in &bases[..n] {
        let mut name = [0u16; 260];
        let mut file = [0u16; 520];
        let ln = unsafe { GetDeviceDriverBaseNameW(*b, name.as_mut_ptr(), name.len() as u32) };
        let lf = unsafe { GetDeviceDriverFileNameW(*b, file.as_mut_ptr(), file.len() as u32) };
        if ln > 0 {
            out.insert(from_wide(&name[..ln as usize]), from_wide(&file[..lf as usize]));
        }
    }
    out
}
