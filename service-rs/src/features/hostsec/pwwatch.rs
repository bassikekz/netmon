//! Микрофон и запись экрана: раз в 5 с читаем граф PipeWire пользователя (pw-dump — входит в
//! Ubuntu вместе с PipeWire) и смотрим потоки записи — Stream/Input/Audio (микрофон) и
//! Stream/Input/Video (экран/камера). У каждого потока PipeWire знает программу и её pid.
//! Решение — общее с fanotify (filemon::access), категории mic и screen.
use crate::l10n::tl;

use super::filemon::FileMon;
use crate::engine::Engine;
use crate::store::now;
use crate::sys::{self, ProcInfo, SourceStatus};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::process::Command;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub cat: &'static str,
    pub pid: Option<u32>,
    pub binary: Option<String>,
    pub app: Option<String>,
    pub node: Option<String>,
    pub state: Option<String>,
}

fn s(v: &Value) -> Option<String> {
    match v {
        Value::String(x) if !x.is_empty() => Some(x.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Потоки записи из вывода pw-dump: id узла -> поток.
pub fn parse_dump(objs: &[Value]) -> BTreeMap<i64, Stream> {
    let clients: HashMap<i64, &Value> = objs.iter()
        .filter(|o| o["type"] == "PipeWire:Interface:Client")
        .filter_map(|o| Some((o["id"].as_i64()?, &o["info"]["props"])))
        .collect();
    let mut out = BTreeMap::new();
    for o in objs.iter().filter(|o| o["type"] == "PipeWire:Interface:Node") {
        let props = &o["info"]["props"];
        let cl = props["client.id"].as_i64().and_then(|c| clients.get(&c)).copied().unwrap_or(&Value::Null);
        let get = |k: &str| s(&props[k]).or_else(|| s(&cl[k]));
        let cls = s(&props["media.class"]).unwrap_or_default();
        if cls != "Stream/Input/Audio" && cls != "Stream/Input/Video" {
            continue;
        }
        let state = s(&o["info"]["state"]);
        if !matches!(state.as_deref(), Some("running") | Some("idle") | None) {
            continue;
        }
        let Some(id) = o["id"].as_i64() else { continue };
        out.insert(id, Stream {
            cat: if cls.ends_with("Audio") { "mic" } else { "screen" },
            pid: get("application.process.id").and_then(|p| p.parse().ok()),
            binary: get("application.process.binary"),
            app: get("application.name").or_else(|| s(&props["node.name"])),
            node: s(&props["node.name"]).or_else(|| s(&props["media.name"])),
            state,
        });
    }
    out
}

#[derive(Default)]
struct W {
    /// "uid:id" -> (поток, пользователь, с какого времени)
    active: BTreeMap<String, (Stream, String, f64)>,
    error: Option<String>,
    running: bool,
}

#[derive(Default)]
pub struct PwWatch {
    w: Mutex<W>,
}

/// Пользователи с живой сессией PipeWire (без root — только свой).
fn users() -> Vec<(u32, u32, String)> {
    let me = unsafe { libc::geteuid() };
    let root = me == 0;
    let mut out = Vec::new();
    for d in std::fs::read_dir("/run/user").into_iter().flatten().flatten() {
        let Ok(uid) = d.file_name().to_string_lossy().parse::<u32>() else { continue };
        if (!root && uid != me) || !d.path().join("pipewire-0").exists() {
            continue;
        }
        let gid = std::fs::read_to_string("/etc/passwd").ok().and_then(|t| {
            super::util::parse_passwd(&t).into_iter().find(|u| u.uid == uid).map(|u| u.gid)
        }).unwrap_or(uid);
        out.push((uid, gid, sys::user_name(uid)));
    }
    out
}

fn dump(uid: u32, gid: u32) -> Result<Vec<Value>, String> {
    let root = unsafe { libc::geteuid() } == 0;
    let mut cmd = if root && uid != 0 {
        let mut c = Command::new("setpriv");
        c.args([format!("--reuid={uid}"), format!("--regid={gid}"), "--init-groups".into(), "--".into(),
            "pw-dump".into(), "--no-colors".into()]);
        c
    } else {
        let mut c = Command::new("pw-dump");
        c.arg("--no-colors");
        c
    };
    cmd.env_clear().env("XDG_RUNTIME_DIR", format!("/run/user/{uid}")).env("PATH", "/usr/bin:/bin");
    let o = cmd.output().map_err(|e| format!("pw-dump: {e}"))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
        return Err(super::util::cut(if err.is_empty() { "pw-dump" } else { &err }, 200));
    }
    let text = String::from_utf8_lossy(&o.stdout);
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(&text).map_err(|e| format!("pw-dump: {e}"))
}

impl PwWatch {
    pub fn new() -> Self {
        PwWatch::default()
    }

    pub fn start(self: &Arc<Self>, e: &Arc<Engine>, fm: Arc<FileMon>) -> SourceStatus {
        let have = ["/usr/bin/pw-dump", "/bin/pw-dump"].iter().any(|p| std::path::Path::new(p).exists());
        if !have {
            let err = tl("pw-dump не установлен").to_string();
            self.w.lock().unwrap().error = Some(err.clone());
            return SourceStatus { name: "pipewire", ok: false, error: Some(tr!("микрофон и экран: {}", err)) };
        }
        let (me, e2) = (self.clone(), e.clone());
        let r = std::thread::Builder::new().name("pipewire".into()).spawn(move || me.run(&e2, &fm));
        SourceStatus { name: "pipewire", ok: r.is_ok(), error: r.err().map(|x| tr!("микрофон и экран: {}", x)) }
    }

    fn run(&self, e: &Engine, fm: &FileMon) {
        self.w.lock().unwrap().running = true;
        loop {
            let mut seen: BTreeMap<String, (Stream, String, f64)> = BTreeMap::new();
            let mut err = None;
            for (uid, gid, name) in users() {
                match dump(uid, gid) {
                    Ok(objs) => {
                        for (id, st) in parse_dump(&objs) {
                            let key = format!("{uid}:{id}");
                            let since = self.w.lock().unwrap().active.get(&key).map(|a| a.2).unwrap_or_else(now);
                            seen.insert(key, (st, name.clone(), since));
                        }
                    }
                    Err(x) => err = Some(x),
                }
            }
            let new: Vec<(Stream, String)> = {
                let mut w = self.w.lock().unwrap();
                let new = seen.iter().filter(|(k, _)| !w.active.contains_key(*k)).map(|(_, v)| (v.0.clone(), v.1.clone()))
                    .collect();
                w.active = seen;
                w.error = err;
                new
            };
            for (st, user) in new {
                report(e, fm, &st, &user);
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }

    pub fn status(&self) -> Value {
        let w = self.w.lock().unwrap();
        let active: Vec<Value> = w.active.values().map(|(s, user, since)| json!({"cat": s.cat, "pid": s.pid,
            "binary": s.binary, "app": s.app, "node": s.node, "user": user, "since": since, "state": s.state})).collect();
        json!({"error": w.error, "running": w.running, "active": active})
    }
}

fn report(e: &Engine, fm: &FileMon, s: &Stream, user: &str) {
    let mut info: Option<ProcInfo> = s.pid.map(sys::proc_info);
    if let Some(i) = &info {
        if (i.real.is_none() || i.exe == sys::UNKNOWN) && s.binary.is_some() {
            info = None;
        }
    }
    // flatpak/другое пространство pid — берём имя из PipeWire
    let info = info.unwrap_or_else(|| {
        let b = s.binary.clone().or_else(|| s.app.clone()).unwrap_or_else(|| "?".into());
        ProcInfo { pid: s.pid.unwrap_or(0), exe: format!("(pipewire) {b}"), real: Some(b.clone()), comm: b,
            parent: "?".into(), user: user.into(), ..Default::default() }
    });
    let what = if s.cat == "mic" { tl("микрофон") } else { tl("видеопоток") };
    let path = format!("{what}: {} ({})", s.app.as_deref().unwrap_or("?"), s.node.as_deref().unwrap_or("?"));
    fm.access(e, s.cat, s.pid.unwrap_or(0), &path, Some(info));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dump_parsing() {
        let objs: Vec<Value> = serde_json::from_str(r#"[
          {"id": 50, "type": "PipeWire:Interface:Client", "info": {"props": {"application.process.id": 4242,
            "application.process.binary": "zoom", "application.name": "ZOOM VoiceEngine"}}},
          {"id": 60, "type": "PipeWire:Interface:Node", "info": {"state": "running", "props": {
            "media.class": "Stream/Input/Audio", "client.id": 50, "node.name": "zoom-in"}}},
          {"id": 61, "type": "PipeWire:Interface:Node", "info": {"state": "suspended", "props": {
            "media.class": "Stream/Input/Audio", "client.id": 50}}},
          {"id": 62, "type": "PipeWire:Interface:Node", "info": {"state": "idle", "props": {
            "media.class": "Stream/Input/Video", "application.process.id": "77", "application.name": "OBS",
            "media.name": "screen"}}},
          {"id": 63, "type": "PipeWire:Interface:Node", "info": {"state": "running", "props": {
            "media.class": "Audio/Sink", "node.name": "speakers"}}}
        ]"#).unwrap();
        let st = parse_dump(&objs);
        assert_eq!(st.len(), 2);
        let a = &st[&60];
        assert_eq!(a.cat, "mic");
        assert_eq!(a.pid, Some(4242));
        assert_eq!(a.binary.as_deref(), Some("zoom"));
        assert_eq!(a.app.as_deref(), Some("ZOOM VoiceEngine"));
        let v = &st[&62];
        assert_eq!(v.cat, "screen");
        assert_eq!(v.pid, Some(77));
        assert_eq!(v.node.as_deref(), Some("screen"));
    }
}
