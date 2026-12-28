//! Ключи ИИ-сервисов в файлах пользователя (rc-файлы оболочки, .env в домашней папке,
//! настройки ИИ-программ). Значение ключа никогда не выводится: только первые 4 символа и длина.

use regex::Regex;
use serde_json::{json, Value};
use super::safe::{self, Base};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const VARS: &str = "ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_OAUTH_TOKEN|OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|\
    MISTRAL_API_KEY|GROQ_API_KEY|DEEPSEEK_API_KEY|OPENROUTER_API_KEY|XAI_API_KEY|TOGETHER_API_KEY|COHERE_API_KEY|\
    PERPLEXITY_API_KEY|FIREWORKS_API_KEY|REPLICATE_API_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|HUGGINGFACEHUB_API_TOKEN|\
    AZURE_OPENAI_API_KEY|GITHUB_COPILOT_TOKEN";

/// (вид, шаблон «голого» ключа)
fn token_rx() -> &'static [(&'static str, Regex)] {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        let rx = |s: &str| Regex::new(s).expect("aiwatch: шаблон ключа");
        vec![
            ("anthropic", rx(r"sk-ant-[A-Za-z0-9_-]{20,}")),
            ("openai", rx(r"sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}")),
            ("openai", rx(r"\bsk-[A-Za-z0-9]{32,}")),
            ("huggingface", rx(r"\bhf_[A-Za-z0-9]{30,}")),
            ("google", rx(r"\bAIza[0-9A-Za-z_-]{35}")),
            ("groq", rx(r"\bgsk_[A-Za-z0-9]{40,}")),
            ("xai", rx(r"\bxai-[A-Za-z0-9]{40,}")),
            ("openrouter", rx(r"sk-or-v1-[a-f0-9]{40,}")),
            ("github", rx(r"\bgh[opsu]_[A-Za-z0-9]{30,}")),
        ]
    })
}

fn var_rx() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(&format!(r#"["']?\b({})["']?\s*[=:]\s*["']?([^\s"'#,;}}]+)"#, VARS.replace(' ', ""))).unwrap()
    })
}

/// Короткий безопасный вид: первые 4 символа, «…» и длина.
pub fn preview(v: &str) -> String {
    let n = v.chars().count();
    let head: String = v.chars().take(4).collect();
    format!("{head}…({n})")
}

/// Найденный ключ: (номер строки с 1, вид, значение). Значение наружу не отдавать.
pub fn find_in_text(text: &str) -> Vec<(usize, String, String)> {
    let mut out: Vec<(usize, String, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        let mut seen: Vec<String> = Vec::new();
        for c in var_rx().captures_iter(line) {
            let v = c[2].to_string();
            // подстановки ($VAR, $(cmd), ${…}) и заглушки — не ключ
            if v.starts_with('$') || v.starts_with('<') || v.len() < 12 || v.chars().all(|c| c == 'x' || c == 'X' || c == '*') {
                continue;
            }
            seen.push(v.clone());
            out.push((i + 1, c[1].to_string(), v));
        }
        for (kind, rx) in token_rx() {
            for m in rx.find_iter(line) {
                let v = m.as_str().to_string();
                if seen.iter().any(|s| s.contains(&v) || v.contains(s.as_str())) {
                    continue;
                }
                seen.push(v.clone());
                out.push((i + 1, kind.to_string(), v));
            }
        }
    }
    out
}

/// Скрытый вид значения: длинное (ключ) — первые 4 символа и длина, короткое (пароль) — ***.
fn mask(v: &str) -> String {
    if v.chars().count() >= 20 {
        preview(v)
    } else {
        "***".into()
    }
}

/// Спрятать ключи и пароли в тексте (командная строка, аргументы MCP, адреса).
pub fn redact_text(s: &str) -> String {
    // (шаблон, номер группы со значением) — всё до значения остаётся как есть
    static PRE: OnceLock<Vec<Regex>> = OnceLock::new();
    let pre = PRE.get_or_init(|| {
        let rx = |s: &str| Regex::new(s).expect("aiwatch: шаблон скрытия");
        vec![
            // scheme://user:pass@ в любом аргументе
            rx(r"(?P<pre>\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:'\x22]+:)(?P<v>[^\s/@'\x22]+)@"),
            // Authorization: Basic|Bearer …, X-API-Key: …, любой *-key/*-token/*-secret: заголовок, Cookie
            rx(r"(?i)(?P<pre>\b(proxy-)?authorization\s*:\s*((basic|bearer|token|digest|negotiate)\s+)?)(?P<v>[^\s'\x22]+)"),
            rx(r"(?i)(?P<pre>\b([a-z0-9]+[-_])*(key|token|secret|apikey|api-key|password|cookie)\s*:\s*)(?P<v>[^\s'\x22]+)"),
            // curl -u user:pass, --user, --proxy-user
            rx(r"(?P<pre>(^|\s)(-u|-U|--user|--proxy-user)(\s+|=)['\x22]?[^\s:'\x22]*:)(?P<v>[^\s'\x22]+)"),
            // mysql -pПАРОЛЬ
            rx(r"(?P<pre>\b(mysql|mariadb|mysqldump|mysqladmin|mariadb-dump|mariadb-admin)\b[^;&|]*?\s-p)(?P<v>[^\s'\x22]+)"),
            // sshpass -p ПАРОЛЬ
            rx(r"(?P<pre>\bsshpass\b[^;&|]*?\s-p\s*)(?P<v>[^\s'\x22]+)"),
        ]
    });
    // адрес с ?параметрами (там бывают ключи) — параметры убрать
    static QUERY: OnceLock<Regex> = OnceLock::new();
    let query = QUERY.get_or_init(|| Regex::new(r"(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s?#'\x22]*)\?[^\s'\x22]*").unwrap());
    let mut out = query.replace_all(s, "$1?…").into_owned();
    for r in pre {
        out = r.replace_all(&out, |c: &regex::Captures| {
            let v = &c["v"];
            if v.contains('…') || v.starts_with('$') || v == "***" {
                c[0].to_string()
            } else {
                // группа после значения (например, «@» в адресе) сохраняется
                let (m0, mv) = (c.get(0).expect("совпадение"), c.name("v").expect("группа v"));
                let tail = &m0.as_str()[mv.end() - m0.start()..];
                format!("{}{}{}", &c["pre"], mask(v), tail)
            }
        }).into_owned();
    }
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    let rs = R.get_or_init(|| {
        let mut v: Vec<Regex> = token_rx().iter().map(|(_, r)| r.clone()).collect();
        v.push(Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}").unwrap());
        v
    });
    for r in rs {
        out = r.replace_all(&out, |c: &regex::Captures| preview(&c[0])).into_owned();
    }
    // VAR=значение, --token значение, --api-key=значение, --api_key значение
    static KV: OnceLock<Regex> = OnceLock::new();
    let kv = KV.get_or_init(|| {
        Regex::new(r#"(?i)((?:\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PASSPHRASE|CREDENTIALS?)\b\s*=\s*)|(?:(?:^|\s)--?[a-z0-9_-]*(?:key|token|secret|password|passwd|passphrase|credentials?)[a-z0-9_-]*(?:\s+|=)))(["']?)([^\s"']{3,})"#)
            .unwrap()
    });
    out = kv.replace_all(&out, |c: &regex::Captures| {
        let v = &c[3];
        if v.contains('…') || v.starts_with('$') || v == "***" {
            c[0].to_string()
        } else {
            format!("{}{}{}", &c[1], &c[2], mask(v))
        }
    }).into_owned();
    out
}

/// Права файла: (строка «0644», доступен группе, доступен другим).
fn mode_bits(mode: Option<u32>) -> (Option<String>, bool, bool) {
    match mode {
        Some(m) => (Some(format!("{m:04o}")), m & 0o040 != 0, m & 0o004 != 0),
        None => (None, false, false),
    }
}

/// Папку могут открыть другие пользователи (o+x).
#[cfg(unix)]
pub fn others_can_enter(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).is_ok_and(|m| m.permissions().mode() & 0o001 != 0)
}

#[cfg(not(unix))]
pub fn others_can_enter(_p: &Path) -> bool {
    false
}

/// Какие файлы смотреть в домашней папке.
pub fn candidates(home: &Path) -> Vec<PathBuf> {
    let rel: &[&[&str]] = &[
        &[".bashrc"], &[".bash_profile"], &[".bash_login"], &[".profile"], &[".zshrc"], &[".zshenv"], &[".zprofile"],
        &[".config", "fish", "config.fish"], &[".env"], &[".env.local"], &[".envrc"],
        &[".claude", "settings.json"], &[".claude.json"], &[".codex", "auth.json"], &[".codex", "config.toml"],
        &[".config", "Claude", "claude_desktop_config.json"], &[".cursor", "mcp.json"], &[".gemini", "settings.json"],
        &[".gemini", ".env"], &[".aider.conf.yml"], &[".env.aider"], &[".continue", "config.json"],
        &[".continue", "config.yaml"], &[".cache", "huggingface", "token"], &[".huggingface", "token"],
        &[".config", "github-copilot", "apps.json"], &[".config", "github-copilot", "hosts.json"],
        &[".config", "opencode", "opencode.json"], &[".local", "share", "opencode", "auth.json"],
        &[".codeium", "windsurf", "mcp_config.json"],
        &["AppData", "Roaming", "Claude", "claude_desktop_config.json"],
    ];
    let mut v: Vec<PathBuf> = rel.iter().map(|r| r.iter().fold(home.to_path_buf(), |p, c| p.join(c))).collect();
    // *.env и .env.* прямо в домашней папке (тип записи — без перехода по ссылке)
    if let Ok(rd) = std::fs::read_dir(home) {
        for d in rd.flatten().take(10_000) {
            let n = d.file_name().to_string_lossy().into_owned();
            if (n.ends_with(".env") || n.starts_with(".env.")) && !v.iter().any(|p| p.ends_with(&n))
                && d.file_type().is_ok_and(|t| t.is_file()) && v.len() < 100
            {
                v.push(d.path());
            }
        }
    }
    v
}

/// Ключи в файлах одного пользователя (только сведения, без значений).
pub fn scan(home: &Base) -> Vec<Value> {
    let mut out = Vec::new();
    let home_open = others_can_enter(&home.dir);
    for p in candidates(&home.dir) {
        let Some((b, info)) = safe::read_ex(home, &p, 4 * 1024 * 1024) else { continue };
        let text = String::from_utf8_lossy(&b);
        let found = find_in_text(&text);
        if found.is_empty() {
            continue;
        }
        let (mode, grp, oth) = mode_bits(info.mode);
        let risk = if oth && home_open {
            Some("others")
        } else if grp || oth {
            Some("group")
        } else {
            None
        };
        for (line, kind, v) in found.into_iter().take(20) {
            out.push(json!({"file": p.to_string_lossy(), "line": line, "kind": kind, "preview": preview(&v),
                "length": v.chars().count(), "mode": mode, "risk": risk}));
        }
        if out.len() >= 300 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_and_redact() {
        let key = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let text = format!("# ANTHROPIC_API_KEY=sk-ant-old\nexport ANTHROPIC_API_KEY=\"{key}\"\nexport OPENAI_API_KEY=$(pass show oa)\n\
            HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz0123456789\nfoo {key}x\n");
        let f = find_in_text(&text);
        assert_eq!(f.len(), 3, "{f:?}");
        assert_eq!(f[0].0, 2);
        assert_eq!(f[0].1, "ANTHROPIC_API_KEY");
        assert_eq!(f[1].1, "HF_TOKEN");
        assert_eq!(f[2].1, "anthropic");
        let p = preview(key);
        assert_eq!(p, format!("sk-a…({})", key.len()));
        assert!(!p.contains("api03"));

        let r = redact_text(&format!("curl -H 'x-api-key: {key}' -H 'Authorization: Bearer abcdefghijklmnop' https://x"));
        assert!(!r.contains("AbCdEf") && !r.contains("abcdefghijklmnop"), "{r}");
        let r = redact_text("OPENAI_API_KEY=supersecretvalue123 tool --api-key=hunter22 --token abcdef1234 --verbose");
        assert!(!r.contains("supersecretvalue123") && !r.contains("hunter22") && !r.contains("abcdef1234"), "{r}");
        assert!(r.contains("--verbose"));
        assert_eq!(redact_text("ls -la /tmp"), "ls -la /tmp");
    }

    #[test]
    fn redact_more() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("git clone https://bob:hunter2pass@git.example.com/r.git", &["hunter2pass"], &["bob", "git.example.com/r.git"]),
            ("psql postgres://app:S3cr3tPw@db:5432/x", &["S3cr3tPw"], &["db:5432"]),
            ("mysql -u root -pRootPw99 shop", &["RootPw99"], &["mysql -u root", "shop"]),
            ("mariadb -h h -u u -pAbc123 db", &["Abc123"], &["db"]),
            ("sshpass -p MyPass123 ssh u@h", &["MyPass123"], &["ssh u@h"]),
            ("curl -u admin:adminpw https://x/api", &["adminpw"], &["admin:"]),
            ("curl --user admin:adminpw https://x", &["adminpw"], &[]),
            ("curl -H Authorization: Basic YWRtaW46cGFzcw== https://x", &["YWRtaW46cGFzcw"], &["Authorization: Basic"]),
            ("curl -H Authorization: Bearer abc.def.ghi https://x", &["abc.def.ghi"], &[]),
            ("curl -H X-API-Key: k123456 https://x", &["k123456"], &["X-API-Key:"]),
            ("curl -H X-Auth-Token: tok999 -H Private-Key: pk777 https://x", &["tok999", "pk777"], &[]),
            ("tool --api_key abcd1234 --auth_token=efgh5678 --x 1", &["abcd1234", "efgh5678"], &["--x 1"]),
            ("curl https://api.x.com/v1/q?key=AAAA1111&token=BBBB2222 -o out", &["AAAA1111", "BBBB2222"], &["https://api.x.com/v1/q", "-o out"]),
            ("wget 'https://x/f?sig=ZZZZ9999'", &["ZZZZ9999"], &[]),
        ];
        for (inp, gone, kept) in cases {
            let r = redact_text(inp);
            for g in *gone {
                assert!(!r.contains(g), "{inp} -> {r}");
            }
            for k in *kept {
                assert!(r.contains(k), "{inp} -> {r} (нет {k})");
            }
        }
        // обычные команды не портятся
        for c in ["git push -u origin main", "cargo build --release", "ssh-keygen -t ed25519", "echo https://example.com/a/b"] {
            assert_eq!(redact_text(c), c);
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_skips_links() {
        let root = std::env::temp_dir().join(format!("netmon-aiw-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        let k = "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123";
        std::fs::write(root.join("outside/secret"), k).unwrap();
        std::fs::write(home.join(".profile"), k).unwrap();
        std::os::unix::fs::symlink(root.join("outside/secret"), home.join(".bashrc")).unwrap();
        std::os::unix::fs::symlink(root.join("outside/secret"), home.join("x.env")).unwrap();
        let b = Base::owned(&home).unwrap();
        let r = scan(&b);
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(r[0]["file"].as_str().unwrap().ends_with(".profile"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
