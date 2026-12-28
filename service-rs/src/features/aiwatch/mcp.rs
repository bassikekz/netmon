//! Серверы MCP (инструменты, которые ИИ-агенты запускают сами): разбор настроек Claude Code,
//! Claude Desktop, Cursor, Codex, VS Code, Gemini CLI, opencode, Windsurf.
//! Значения переменных окружения и заголовков (там бывают ключи) не сохраняются — только имена.

use super::keys::redact_text;
use super::safe::{self, Base};
use super::cut;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Сколько серверов брать из одного файла.
const MAX_PER_FILE: usize = 100;
/// Глубина вложенности значений TOML и длина значения.
const TOML_DEPTH: u32 = 32;
const TOML_MAX: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    pub name: String,
    /// stdio | http | sse
    pub transport: String,
    /// Команда с аргументами (секреты спрятаны).
    pub command: String,
    /// Адрес без параметров запроса и без логина/пароля.
    pub url: String,
    pub env: Vec<String>,
    pub headers: Vec<String>,
    /// claude | claude_desktop | cursor | codex | vscode | gemini | opencode | windsurf
    pub tool: String,
    pub source: String,
    /// global или путь проекта.
    pub scope: String,
    /// Отпечаток команды/адреса — по нему видно, что сервер изменили.
    pub fp: String,
}

impl Server {
    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.tool, self.scope, self.name)
    }
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "transport": self.transport, "command": self.command, "url": self.url,
            "env": self.env, "headers": self.headers, "tool": self.tool, "source": self.source, "scope": self.scope})
    }
}

/// Адрес без ?параметров (там бывают ключи) и без user:pass@.
pub fn redact_url(u: &str) -> String {
    let u = u.split(['?', '#']).next().unwrap_or("");
    match u.split_once("://") {
        Some((sch, rest)) => {
            let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, String::new()));
            let host = host.rsplit('@').next().unwrap_or(host);
            format!("{sch}://{host}{path}")
        }
        None => u.to_string(),
    }
}

fn keys_of(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = match v {
        Value::Object(m) => m.keys().take(50).map(|s| cut(s, 80)).collect(),
        // ["KEY=value", …] или ["KEY", …]
        Value::Array(a) => a.iter().filter_map(|x| x.as_str()).take(50).map(|s| cut(s.split('=').next().unwrap_or(""), 80)).collect(),
        _ => Vec::new(),
    };
    k.sort();
    k
}

fn quote(a: &str) -> String {
    if a.is_empty() || a.contains(char::is_whitespace) {
        format!("'{a}'")
    } else {
        a.to_string()
    }
}

static SALT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Соль установки для отпечатков (задаётся один раз при первом обходе).
pub fn set_salt(s: &str) {
    let _ = SALT.set(s.to_string());
}

fn salt() -> &'static str {
    SALT.get().map(String::as_str).unwrap_or("")
}

/// Отпечаток с солью установки (state.json ai_salt): по короткому отпечатку не подобрать
/// секрет из аргументов, а замену секрета всё равно видно.
fn fingerprint(salt: &str, cmd: &[String], url: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update([0]);
    for a in cmd {
        h.update(a.as_bytes());
        h.update([0]);
    }
    h.update(url.as_bytes());
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Один сервер из объекта JSON (формат mcpServers и похожие).
pub fn server_from(name: &str, v: &Value, tool: &str, source: &str, scope: &str) -> Option<Server> {
    let o = v.as_object()?;
    let mut cmd: Vec<String> = Vec::new();
    match o.get("command") {
        Some(Value::String(s)) => cmd.push(s.clone()),
        Some(Value::Array(a)) => cmd.extend(a.iter().filter_map(|x| x.as_str().map(String::from))),
        _ => {}
    }
    if let Some(a) = o.get("args").and_then(|a| a.as_array()) {
        cmd.extend(a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())));
    }
    let url_raw = o.get("url").or(o.get("serverUrl")).or(o.get("httpUrl")).and_then(|u| u.as_str()).unwrap_or("");
    if cmd.is_empty() && url_raw.is_empty() {
        return None;
    }
    let ty = o.get("type").or(o.get("transport")).and_then(|t| t.as_str()).unwrap_or("").to_lowercase();
    let transport = if !url_raw.is_empty() {
        if ty.contains("sse") { "sse" } else { "http" }
    } else {
        "stdio"
    };
    let env = keys_of(o.get("env").or(o.get("environment")).unwrap_or(&Value::Null));
    let headers = keys_of(o.get("headers").or(o.get("http_headers")).unwrap_or(&Value::Null));
    Some(Server {
        name: cut(name, 80),
        transport: transport.into(),
        command: cut(&redact_text(&cmd.iter().take(200).map(|a| quote(&a.chars().take(4096).collect::<String>())).collect::<Vec<_>>().join(" ")), 300),
        url: cut(&redact_text(&redact_url(url_raw)), 300),
        env,
        headers,
        tool: tool.into(),
        source: source.into(),
        scope: cut(scope, 200),
        fp: fingerprint(salt(), &cmd, url_raw),
    })
}

fn from_map(m: Option<&Value>, tool: &str, source: &str, scope: &str) -> Vec<Server> {
    m.and_then(|m| m.as_object())
        .map(|o| o.iter().filter_map(|(k, v)| server_from(k, v, tool, source, scope)).take(MAX_PER_FILE).collect())
        .unwrap_or_default()
}

/// ~/.claude.json: mcpServers верхнего уровня и у каждого проекта. Возвращает и пути проектов
/// (у них бывает свой .mcp.json).
pub fn parse_claude_json(text: &str, source: &str) -> (Vec<Server>, Vec<String>) {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return (Vec::new(), Vec::new()) };
    let mut out = from_map(v.get("mcpServers"), "claude", source, "global");
    let mut projects = Vec::new();
    if let Some(p) = v.get("projects").and_then(|p| p.as_object()) {
        for (path, pv) in p.iter().take(1000) {
            if out.len() < MAX_PER_FILE {
                out.extend(from_map(pv.get("mcpServers"), "claude", source, path));
            }
            projects.push(path.clone());
        }
    }
    out.truncate(MAX_PER_FILE);
    (out, projects)
}

/// Файл вида {"mcpServers": {...}} (Claude Desktop, Cursor, .mcp.json, Gemini CLI, Windsurf).
pub fn parse_mcp_servers(text: &str, tool: &str, source: &str, scope: &str) -> Vec<Server> {
    let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(text)) else { return Vec::new() };
    from_map(v.get("mcpServers"), tool, source, scope)
}

/// VS Code: settings.json ("mcp": {"servers": …} или "mcp.servers") и mcp.json ("servers").
pub fn parse_vscode(text: &str, source: &str) -> Vec<Server> {
    let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(text)) else { return Vec::new() };
    let m = v.get("mcp").and_then(|m| m.get("servers")).or(v.get("mcp.servers")).or(v.get("servers"));
    from_map(m, "vscode", source, "global")
}

/// opencode: {"mcp": {name: {type: local|remote, command: [...], url, environment}}}.
pub fn parse_opencode(text: &str, source: &str) -> Vec<Server> {
    let Ok(v) = serde_json::from_str::<Value>(&strip_jsonc(text)) else { return Vec::new() };
    from_map(v.get("mcp"), "opencode", source, "global")
}

/// JSON с комментариями и висячими запятыми (настройки VS Code) -> обычный JSON.
pub fn strip_jsonc(s: &str) -> String {
    let b: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        let c = b[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 1;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
        } else if c == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
            continue;
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        } else if c == ',' {
            // висячая запятая перед } или ]
            let mut j = i + 1;
            while j < b.len() && b[j].is_whitespace() {
                j += 1;
            }
            if j < b.len() && (b[j] == '}' || b[j] == ']') {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------- Codex: config.toml

/// Значение TOML в упрощённом виде: строка, массив строк или таблица (только ключи).
/// Вложенность ограничена (TOML_DEPTH), длина значения — TOML_MAX: иначе `[[[[…]]]]` из
/// файла пользователя переполнил бы стек всей службы.
fn toml_value(s: &str) -> Value {
    toml_value_d(s, 0)
}

fn toml_value_d(s: &str, depth: u32) -> Value {
    let s = s.trim();
    if depth > TOML_DEPTH || s.len() > TOML_MAX {
        return Value::Null;
    }
    if let Some(r) = s.strip_prefix('[') {
        let inner = r.rsplit_once(']').map(|x| x.0).unwrap_or(r);
        return Value::Array(split_top(inner, ',').iter().take(1000).map(|x| toml_value_d(x, depth + 1))
            .filter(|v| !v.is_null()).collect());
    }
    if let Some(r) = s.strip_prefix('{') {
        let inner = r.rsplit_once('}').map(|x| x.0).unwrap_or(r);
        let mut m = Map::new();
        for kv in split_top(inner, ',').iter().take(1000) {
            if let Some((k, v)) = kv.split_once('=') {
                m.insert(unquote(k.trim()), toml_value_d(v, depth + 1));
            }
        }
        return Value::Object(m);
    }
    if s.starts_with('"') || s.starts_with('\'') {
        return Value::String(unquote(s));
    }
    if s.is_empty() {
        return Value::Null;
    }
    Value::String(s.to_string())
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let mut out = String::new();
        let mut it = s[1..s.len() - 1].chars();
        while let Some(c) = it.next() {
            if c == '\\' {
                match it.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(o) => out.push(o),
                    None => {}
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

/// Разбить по разделителю вне кавычек и скобок.
fn split_top(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let (mut cur, mut depth, mut q) = (String::new(), 0i32, None::<char>);
    let mut esc = false;
    for c in s.chars() {
        if let Some(qc) = q {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' && qc == '"' {
                esc = true;
            } else if c == qc {
                q = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => q = Some(c),
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            _ => {}
        }
        if c == sep && depth == 0 {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Убрать комментарий # вне кавычек.
fn strip_comment(l: &str) -> &str {
    let mut q = None::<char>;
    let mut esc = false;
    for (i, c) in l.char_indices() {
        if let Some(qc) = q {
            if esc {
                esc = false;
            } else if c == '\\' && qc == '"' {
                esc = true;
            } else if c == qc {
                q = None;
            }
        } else if c == '"' || c == '\'' {
            q = Some(c);
        } else if c == '#' {
            return &l[..i];
        }
    }
    l
}

fn balance(s: &str) -> i32 {
    let mut d = 0;
    let mut q = None::<char>;
    for c in s.chars() {
        match q {
            Some(qc) if c == qc => q = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' => q = Some(c),
                '[' | '{' => d += 1,
                ']' | '}' => d -= 1,
                _ => {}
            },
        }
    }
    d
}

/// ~/.codex/config.toml: таблицы [mcp_servers.ИМЯ] (и [mcp_servers.ИМЯ.env]).
pub fn parse_codex_toml(text: &str, source: &str) -> Vec<Server> {
    let mut servers: Vec<(String, Map<String, Value>)> = Vec::new();
    // (сервер, подтаблица)
    let mut cur: Option<(String, Option<String>)> = None;
    let mut pending = String::new();
    for raw in text.lines() {
        let l = strip_comment(raw);
        if !pending.is_empty() {
            pending.push(' ');
            pending.push_str(l.trim());
            if pending.len() > TOML_MAX {
                pending.clear(); // незакрытая скобка — значение слишком длинное, пропустить
                continue;
            }
            if balance(&pending) > 0 {
                continue;
            }
        } else {
            let t = l.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('[') && !t.contains('=') {
                let h = t.trim_start_matches('[').trim_end_matches(']').trim();
                let parts = split_top(h, '.').into_iter().map(|p| unquote(&p)).collect::<Vec<_>>();
                cur = match parts.first().map(String::as_str) {
                    Some("mcp_servers") if parts.len() >= 2 => {
                        if !servers.iter().any(|s| s.0 == parts[1]) && servers.len() < MAX_PER_FILE {
                            servers.push((parts[1].clone(), Map::new()));
                        }
                        Some((parts[1].clone(), parts.get(2).cloned()))
                    }
                    _ => None,
                };
                continue;
            }
            pending = t.to_string();
            if balance(&pending) > 0 {
                continue;
            }
        }
        let line = std::mem::take(&mut pending);
        let Some((srv, sub)) = &cur else { continue };
        let Some((k, v)) = line.split_once('=') else { continue };
        let Some(m) = servers.iter_mut().find(|s| &s.0 == srv).map(|s| &mut s.1) else { continue };
        let k = unquote(k.trim());
        match sub {
            Some(sub) => {
                let t = m.entry(sub.clone()).or_insert_with(|| json!({}));
                if let Some(o) = t.as_object_mut() {
                    o.insert(k, json!(null)); // только имя: значение может быть секретом
                }
            }
            None => {
                m.insert(k, toml_value(v));
            }
        }
    }
    servers.iter().filter_map(|(n, m)| server_from(n, &Value::Object(m.clone()), "codex", source, "global")).take(MAX_PER_FILE).collect()
}

// ---------------------------------------------------------------- обход файлов

const FILE_MAX: u64 = 16 * 1024 * 1024;

fn read(b: &Base, p: &Path) -> Option<String> {
    safe::read_text(b, p, FILE_MAX)
}

/// .mcp.json проекта из ~/.claude.json: только внутри той же домашней папки (путь из файла
/// пользователя — служба с root иначе прочитала бы, например, /root/proj/.mcp.json).
fn project_file(b: &Base, pr: &str) -> Option<std::path::PathBuf> {
    let p = Path::new(pr);
    (p.is_absolute() && p.starts_with(&b.dir)).then(|| p.join(".mcp.json"))
}

/// Все серверы MCP одного пользователя.
pub fn scan(b: &Base) -> Vec<Server> {
    let mut out = Vec::new();
    let src = |p: &Path| p.to_string_lossy().into_owned();
    let p = b.join(&[".claude.json"]);
    if let Some(t) = read(b, &p) {
        let (s, projects) = parse_claude_json(&t, &src(&p));
        out.extend(s);
        for pr in projects.iter().take(100) {
            let Some(mp) = project_file(b, pr) else { continue };
            if let Some(t) = read(b, &mp) {
                out.extend(parse_mcp_servers(&t, "claude", &src(&mp), pr));
            }
        }
    }
    let files: &[(&[&str], &str)] = &[
        (&[".config", "Claude", "claude_desktop_config.json"], "claude_desktop"),
        (&["AppData", "Roaming", "Claude", "claude_desktop_config.json"], "claude_desktop"),
        (&["Library", "Application Support", "Claude", "claude_desktop_config.json"], "claude_desktop"),
        (&[".cursor", "mcp.json"], "cursor"),
        (&[".gemini", "settings.json"], "gemini"),
        (&[".codeium", "windsurf", "mcp_config.json"], "windsurf"),
    ];
    for (rel, tool) in files {
        let p = b.join(rel);
        if let Some(t) = read(b, &p) {
            out.extend(parse_mcp_servers(&t, tool, &src(&p), "global"));
        }
    }
    let p = b.join(&[".codex", "config.toml"]);
    if let Some(t) = read(b, &p) {
        out.extend(parse_codex_toml(&t, &src(&p)));
    }
    for rel in [&[".config", "Code", "User", "settings.json"][..], &[".config", "Code", "User", "mcp.json"],
        &["AppData", "Roaming", "Code", "User", "settings.json"], &["AppData", "Roaming", "Code", "User", "mcp.json"]]
    {
        let p = b.join(rel);
        if let Some(t) = read(b, &p) {
            out.extend(parse_vscode(&t, &src(&p)));
        }
    }
    let p = b.join(&[".config", "opencode", "opencode.json"]);
    if let Some(t) = read(b, &p) {
        out.extend(parse_opencode(&t, &src(&p)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_json() {
        let t = r#"{"numStartups": 5, "mcpServers": {
              "fs": {"type": "stdio", "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                     "env": {"GITHUB_TOKEN": "ghp_secretsecretsecretsecretsecret12"}},
              "remote": {"type": "sse", "url": "https://user:pw@mcp.example.com/sse?key=SECRET", "headers": {"Authorization": "Bearer x"}}},
            "projects": {"/home/u/proj": {"mcpServers": {"db": {"command": "uvx", "args": ["mcp-db", "--password", "hunter2hunter"]}}},
                         "/home/u/other": {"allowedTools": []}}}"#;
        let (s, projects) = parse_claude_json(t, "/h/.claude.json");
        assert_eq!(projects.len(), 2);
        assert_eq!(s.len(), 3);
        let fs = s.iter().find(|x| x.name == "fs").unwrap();
        assert_eq!(fs.transport, "stdio");
        assert_eq!(fs.command, "npx -y @modelcontextprotocol/server-filesystem /tmp");
        assert_eq!(fs.env, vec!["GITHUB_TOKEN"]);
        let js = fs.to_json().to_string();
        assert!(!js.contains("ghp_secret"));
        let r = s.iter().find(|x| x.name == "remote").unwrap();
        assert_eq!(r.transport, "sse");
        assert_eq!(r.url, "https://mcp.example.com/sse");
        assert_eq!(r.headers, vec!["Authorization"]);
        let db = s.iter().find(|x| x.name == "db").unwrap();
        assert_eq!(db.scope, "/home/u/proj");
        assert!(!db.command.contains("hunter2hunter"), "{}", db.command);
        assert_eq!(db.key(), "claude|/home/u/proj|db");
    }

    #[test]
    fn codex_toml() {
        let t = r#"
model = "gpt-5"  # модель
[mcp_servers.docs]
command = "npx"
args = ["-y", "mcp-docs", "--root", "/srv/a # not comment"]
env = { "API_KEY" = "sk-secretsecretsecretsecretsecretsecret00", OTHER = "1" }

[mcp_servers."my.server"]
command = 'uvx'
args = [
  "my-server",
  "--port", "9000",
]
[mcp_servers."my.server".env]
TOKEN = "abc"

[mcp_servers.web]
url = "https://mcp.example.com/mcp?token=x"

[profiles.x]
command = "nope"
"#;
        let s = parse_codex_toml(t, "/h/.codex/config.toml");
        assert_eq!(s.len(), 3, "{s:?}");
        assert_eq!(s[0].name, "docs");
        assert_eq!(s[0].command, "npx -y mcp-docs --root '/srv/a # not comment'");
        assert_eq!(s[0].env, vec!["API_KEY", "OTHER"]);
        assert!(!format!("{s:?}").contains("sk-secret"));
        assert_eq!(s[1].name, "my.server");
        assert_eq!(s[1].command, "uvx my-server --port 9000");
        assert_eq!(s[1].env, vec!["TOKEN"]);
        assert_eq!(s[2].transport, "http");
        assert_eq!(s[2].url, "https://mcp.example.com/mcp");
    }

    #[test]
    fn vscode_jsonc() {
        let t = "{\n // комментарий\n \"editor.fontSize\": 14, /* блок */\n \"mcp\": {\"servers\": {\"gh\": {\"type\": \"http\", \
            \"url\": \"https://api.githubcopilot.com/mcp/\"},}},\n \"x\": \"a//b\",\n}";
        let s = parse_vscode(t, "settings.json");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].url, "https://api.githubcopilot.com/mcp/");
        let o = parse_opencode(r#"{"mcp": {"ctx": {"type": "local", "command": ["bunx", "ctx-mcp"], "environment": {"K": "v"}}}}"#, "o");
        assert_eq!(o[0].command, "bunx ctx-mcp");
        assert_eq!(o[0].env, vec!["K"]);
    }

    #[test]
    fn codex_toml_deep_nesting() {
        // 20000 вложенных скобок раньше переполняли стек и роняли службу
        let deep = format!("[mcp_servers.x]\ncommand = \"npx\"\nargs = {}{}\n", "[".repeat(20000), "]".repeat(20000));
        let s = parse_codex_toml(&deep, "c");
        assert_eq!(s.len(), 1);
        assert!(s[0].command.starts_with("npx"), "{}", s[0].command);
        let obj = format!("[mcp_servers.y]\ncommand = \"a\"\nargs = [{}]\n", "{k=".repeat(5000));
        assert_eq!(parse_codex_toml(&obj, "c").len(), 1);
        // незакрытая скобка на много строк и очень длинное значение
        let open = format!("[mcp_servers.z]\ncommand = \"b\"\nargs = [\n{}", "\"x\",\n".repeat(20000));
        assert_eq!(parse_codex_toml(&open, "c").len(), 1);
        let long = format!("[mcp_servers.w]\ncommand = \"{}\"\n", "a".repeat(100_000));
        assert!(parse_codex_toml(&long, "c").is_empty());
        assert!(toml_value(&format!("{}{}", "[".repeat(40), "]".repeat(40))).is_array());
    }

    #[test]
    fn fields_capped() {
        let name = "n".repeat(500);
        let t = format!(r#"{{"mcpServers": {{"{name}": {{"command": "{}"}}}}}}"#, "c".repeat(5000));
        let s = parse_mcp_servers(&t, "cursor", "f", &"s".repeat(500));
        assert!(s[0].name.chars().count() <= 81 && s[0].command.chars().count() <= 301 && s[0].scope.chars().count() <= 201);
        let many: Vec<String> = (0..300).map(|i| format!(r#""s{i}": {{"command": "x"}}"#)).collect();
        let t = format!(r#"{{"mcpServers": {{{}}}}}"#, many.join(","));
        assert_eq!(parse_mcp_servers(&t, "cursor", "f", "global").len(), MAX_PER_FILE);
    }

    #[cfg(unix)]
    #[test]
    fn projects_outside_home() {
        let root = std::env::temp_dir().join(format!("netmon-aiw-mcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(home.join("proj")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        let outside = std::fs::canonicalize(&outside).unwrap();
        let mcp = |n: &str| format!(r#"{{"mcpServers": {{"{n}": {{"command": "x-{n}"}}}}}}"#);
        std::fs::write(home.join("proj/.mcp.json"), mcp("inside")).unwrap();
        std::fs::write(outside.join(".mcp.json"), mcp("outside")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("link")).unwrap();
        let cj = json!({"projects": {
            home.join("proj").to_string_lossy(): {},
            outside.to_string_lossy(): {},
            "/root/proj": {},
            home.join("link").to_string_lossy(): {},
            format!("{}/proj/../../outside", home.display()): {},
            "relative/proj": {}}});
        std::fs::write(home.join(".claude.json"), cj.to_string()).unwrap();
        let b = Base::owned(&home).unwrap();
        let names: Vec<String> = scan(&b).into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["inside".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
