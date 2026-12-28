//! Модели на диске: Ollama (манифесты), Hugging Face (кэш hub), LM Studio, файлы *.gguf.

use serde_json::{json, Value};
use super::safe::{self, Base};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Model {
    pub name: String,
    /// ollama | huggingface | lmstudio | gguf
    pub source: &'static str,
    pub path: String,
    pub size: u64,
    pub mtime: f64,
}

impl Model {
    pub fn key(&self) -> String {
        format!("{}|{}", self.source, self.path)
    }
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "source": self.source, "path": self.path, "size": self.size, "mtime": self.mtime})
    }
}

/// Сколько моделей показывать.
const MAX_MODELS: usize = 2000;

/// Обход одного корня: записи каталогов считаются (safe::MAX_ENTRIES на весь обход).
pub struct Walk<'a> {
    pub base: &'a Base,
    pub budget: usize,
}

impl Walk<'_> {
    fn ls(&mut self, p: &Path) -> Vec<(PathBuf, std::fs::Metadata)> {
        safe::ls(self.base, p, &mut self.budget)
    }
}

fn fname(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Манифест Ollama: сумма размеров слоёв (и конфигурации).
pub fn parse_ollama_manifest(text: &str) -> Option<u64> {
    let v: Value = serde_json::from_str(text).ok()?;
    let layers = v.get("layers")?.as_array()?;
    let mut n: u64 = layers.iter().filter_map(|l| l.get("size").and_then(|s| s.as_u64())).fold(0u64, |a, b| a.saturating_add(b));
    n = n.saturating_add(v.get("config").and_then(|c| c.get("size")).and_then(|s| s.as_u64()).unwrap_or(0));
    Some(n)
}

/// manifests/<реестр>/<пространство>/<модель>/<метка> -> имя как в `ollama list`.
pub fn ollama_name(host: &str, ns: &str, model: &str, tag: &str) -> String {
    if host == "registry.ollama.ai" && ns == "library" {
        format!("{model}:{tag}")
    } else if host == "registry.ollama.ai" {
        format!("{ns}/{model}:{tag}")
    } else {
        format!("{host}/{ns}/{model}:{tag}")
    }
}

/// Модели Ollama в каталоге models (с подкаталогами manifests и blobs).
pub fn scan_ollama(w: &mut Walk, models: &Path, out: &mut Vec<Model>) {
    let man = models.join("manifests");
    for (host, hm) in w.ls(&man) {
        if !hm.is_dir() {
            continue;
        }
        for (ns, nm) in w.ls(&host) {
            if !nm.is_dir() {
                continue;
            }
            for (model, mm) in w.ls(&ns) {
                if !mm.is_dir() {
                    continue;
                }
                for (tag, md) in w.ls(&model) {
                    if !md.is_file() || out.len() >= MAX_MODELS {
                        continue;
                    }
                    let Some(t) = safe::read_text(w.base, &tag, safe::SMALL_MAX) else { continue };
                    let Some(size) = parse_ollama_manifest(&t) else { continue };
                    out.push(Model { name: ollama_name(&fname(&host), &fname(&ns), &fname(&model), &fname(&tag)),
                        source: "ollama", path: tag.to_string_lossy().into_owned(), size, mtime: safe::mtime(&md) });
                }
            }
        }
    }
}

/// Размер файлов в каталоге (без перехода по ссылкам), глубина ограничена.
fn dir_size(w: &mut Walk, p: &Path, depth: u32) -> (u64, f64) {
    let (mut n, mut mt) = (0u64, 0f64);
    for (c, md) in w.ls(p) {
        if md.is_file() {
            n = n.saturating_add(md.len());
            mt = mt.max(safe::mtime(&md));
        } else if md.is_dir() && depth > 0 {
            let (a, b) = dir_size(w, &c, depth - 1);
            n = n.saturating_add(a);
            mt = mt.max(b);
        }
    }
    (n, mt)
}

/// Кэш Hugging Face: hub/models--org--name.
pub fn scan_hf(w: &mut Walk, hub: &Path, out: &mut Vec<Model>) {
    for (d, md) in w.ls(hub) {
        let n = fname(&d);
        let Some(rest) = n.strip_prefix("models--") else { continue };
        if !md.is_dir() || out.len() >= MAX_MODELS {
            continue;
        }
        let name = rest.replacen("--", "/", 1);
        let (size, mt) = dir_size(w, &d.join("blobs"), 0);
        out.push(Model { name, source: "huggingface", path: d.to_string_lossy().into_owned(), size,
            mtime: if mt > 0.0 { mt } else { safe::mtime(&md) } });
    }
}

/// Файлы моделей (*.gguf, *.safetensors) в каталоге: LM Studio, Jan, GPT4All, свои папки.
pub fn scan_files(w: &mut Walk, root: &Path, source: &'static str, out: &mut Vec<Model>) {
    fn walk(w: &mut Walk, root: &Path, p: &Path, depth: u32, source: &'static str, out: &mut Vec<Model>) {
        for (c, md) in w.ls(p) {
            if out.len() >= MAX_MODELS {
                return;
            }
            if md.is_dir() && depth > 0 {
                walk(w, root, &c, depth - 1, source, out);
            } else if md.is_file() {
                let f = fname(&c).to_lowercase();
                if !(f.ends_with(".gguf") || f.ends_with(".safetensors") || f.ends_with(".llamafile")) || md.len() < 1024 * 1024 {
                    continue;
                }
                let rel = c.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| fname(&c));
                out.push(Model { name: rel, source, path: c.to_string_lossy().into_owned(), size: md.len(), mtime: safe::mtime(&md) });
            }
        }
    }
    walk(w, root, root, 4, source, out);
}

/// Все модели: домашние папки + системные каталоги Ollama ((корень, каталог models)).
pub fn scan(homes: &[Base], system: &[(Base, PathBuf)]) -> Vec<Model> {
    let mut out = Vec::new();
    for (b, models) in system {
        let mut w = Walk { base: b, budget: safe::MAX_ENTRIES };
        scan_ollama(&mut w, models, &mut out);
    }
    for h in homes {
        let mut w = Walk { base: h, budget: safe::MAX_ENTRIES };
        scan_ollama(&mut w, &h.join(&[".ollama", "models"]), &mut out);
        scan_hf(&mut w, &h.join(&[".cache", "huggingface", "hub"]), &mut out);
        for rel in [&[".cache", "lm-studio", "models"][..], &[".lmstudio", "models"]] {
            scan_files(&mut w, &h.join(rel), "lmstudio", &mut out);
        }
        for rel in [&["jan", "models"][..], &[".local", "share", "nomic.ai", "GPT4All"], &["AppData", "Local", "nomic.ai", "GPT4All"]] {
            scan_files(&mut w, &h.join(rel), "gguf", &mut out);
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|m| seen.insert(m.key()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ollama_manifest() {
        let t = r#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json",
            "config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:aa","size":485},
            "layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:bb","size":4661211424},
                      {"mediaType":"application/vnd.ollama.image.template","digest":"sha256:cc","size":1429},
                      {"mediaType":"application/vnd.ollama.image.license","digest":"sha256:dd","size":7712}]}"#;
        assert_eq!(parse_ollama_manifest(t), Some(4661211424 + 1429 + 7712 + 485));
        assert_eq!(parse_ollama_manifest("{}"), None);
        assert_eq!(parse_ollama_manifest("not json"), None);
        assert_eq!(ollama_name("registry.ollama.ai", "library", "llama3", "latest"), "llama3:latest");
        assert_eq!(ollama_name("registry.ollama.ai", "user", "m", "q4"), "user/m:q4");
        assert_eq!(ollama_name("hf.co", "org", "repo", "Q4_K_M"), "hf.co/org/repo:Q4_K_M");
    }

    #[test]
    fn scan_tree() {
        let root = std::env::temp_dir().join(format!("netmon-aiw-models-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = root.join("home");
        let m = d.join(".ollama/models/manifests/registry.ollama.ai/library/qwen3");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(m.join("8b"), r#"{"layers":[{"size":100}],"config":{"size":5}}"#).unwrap();
        let hf = d.join(".cache/huggingface/hub/models--org--name/blobs");
        std::fs::create_dir_all(&hf).unwrap();
        std::fs::write(hf.join("abc"), vec![0u8; 10]).unwrap();
        let lm = d.join(".lmstudio/models/pub/repo");
        std::fs::create_dir_all(&lm).unwrap();
        std::fs::write(lm.join("m.Q4.gguf"), vec![0u8; 1024 * 1024 + 1]).unwrap();
        std::fs::write(lm.join("small.gguf"), b"x").unwrap();
        // ссылки наружу: каталог моделей, манифест, файл модели — не учитываются
        let out = root.join("outside");
        std::fs::create_dir_all(out.join("sub")).unwrap();
        std::fs::write(out.join("sub/big.gguf"), vec![0u8; 1024 * 1024 + 1]).unwrap();
        std::fs::write(out.join("man"), r#"{"layers":[{"size":7}]}"#).unwrap();
        #[cfg(unix)]
        {
            std::fs::create_dir_all(d.join(".cache/lm-studio")).unwrap();
            std::os::unix::fs::symlink(&out, d.join(".cache/lm-studio/models")).unwrap();
            std::os::unix::fs::symlink(out.join("sub"), lm.join("linked")).unwrap();
            std::os::unix::fs::symlink(out.join("man"), m.join("evil")).unwrap();
            std::os::unix::fs::symlink(&out, d.join("jan")).unwrap();
        }
        let b = Base::owned(&d).unwrap();
        let r = scan(&[b], &[]);
        let names: Vec<_> = r.iter().map(|m| (m.source, m.name.clone(), m.size)).collect();
        assert!(names.contains(&("ollama", "qwen3:8b".into(), 105)), "{names:?}");
        assert!(names.contains(&("huggingface", "org/name".into(), 10)), "{names:?}");
        assert!(names.contains(&("lmstudio", "pub/repo/m.Q4.gguf".into(), 1024 * 1024 + 1)), "{names:?}");
        assert_eq!(r.len(), 3, "{names:?}");
        // предел записей
        let b = Base::owned(&d).unwrap();
        let mut w = Walk { base: &b, budget: 2 };
        let mut few = Vec::new();
        // путь — от Base: в Windows корень канонический (\\?\C:\…, длинные имена вместо RUNNER~1)
        scan_files(&mut w, &b.join(&[".lmstudio", "models"]), "lmstudio", &mut few);
        assert!(few.is_empty() && w.budget == 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
