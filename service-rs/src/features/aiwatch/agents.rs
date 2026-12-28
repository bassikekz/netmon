//! Кто из процессов — ИИ-агент, ИИ-редактор или локальный сервер языковых моделей.
//! Только по пути программы, имени процесса и командной строке (без новых крючков ядра).

use crate::sys::basename;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Агент в терминале: сам запускает команды (Claude Code, Codex, Aider…).
    Agent,
    /// Редактор или расширение: команды ИИ не отличить от команд человека в терминале редактора.
    Ide,
    /// Клиент локальной модели (ollama run, lms).
    Client,
    /// Локальный сервер моделей (ollama serve, llama-server, vLLM…).
    Server,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Agent => "agent",
            Kind::Ide => "ide",
            Kind::Client => "client",
            Kind::Server => "server",
        }
    }
    /// Считать ли запуски потомков командами ИИ.
    pub fn runs_cmds(self) -> bool {
        matches!(self, Kind::Agent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: Kind,
}

const fn hit(id: &'static str, name: &'static str, kind: Kind) -> Option<Hit> {
    Some(Hit { id, name, kind })
}

/// Обычные порты локальных серверов (по ним сокет приписывается серверу, если владельца
/// не видно — например, ollama работает от своего пользователя, а служба запущена без root).
pub fn default_ports(id: &str) -> &'static [u16] {
    match id {
        "ollama" => &[11434],
        "lmstudio" => &[1234],
        "llamacpp" => &[8080],
        "localai" => &[8080],
        "vllm" => &[8000],
        "sglang" => &[30000],
        "tgi" => &[8080, 3000],
        "textgen" => &[7860, 5000],
        "koboldcpp" => &[5001],
        "comfyui" => &[8188],
        "openwebui" => &[8080, 3000],
        "jan" => &[1337],
        "gpt4all" => &[4891],
        _ => &[],
    }
}

/// Как закрыть сервер от сети (русский ключ перевода).
pub fn fix_hint(id: &str) -> &'static str {
    match id {
        "ollama" => "Ollama: задайте OLLAMA_HOST=127.0.0.1 — для службы: sudo systemctl edit ollama, в разделе [Service] \
            строка Environment=\"OLLAMA_HOST=127.0.0.1\", затем sudo systemctl restart ollama.",
        "lmstudio" => "LM Studio: вкладка Developer → Settings → выключите «Serve on Local Network».",
        "llamacpp" => "llama.cpp: запускайте llama-server с --host 127.0.0.1.",
        "vllm" => "vLLM: запускайте с --host 127.0.0.1.",
        "sglang" => "SGLang: запускайте с --host 127.0.0.1.",
        "textgen" => "text-generation-webui: уберите параметры --listen и --share.",
        "koboldcpp" => "KoboldCpp: уберите --host 0.0.0.0 (или укажите --host 127.0.0.1).",
        "comfyui" => "ComfyUI: уберите параметр --listen (или укажите --listen 127.0.0.1).",
        "openwebui" => "Open WebUI: запускайте с --host 127.0.0.1; в Docker — -p 127.0.0.1:3000:8080.",
        "localai" => "LocalAI: задайте --address 127.0.0.1:8080 (или LOCALAI_ADDRESS).",
        "jan" => "Jan: Settings → Local API Server → адрес 127.0.0.1.",
        _ => "Привяжите сервер к адресу 127.0.0.1 или закройте порт межсетевым экраном.",
    }
}

fn is_interp(b: &str) -> bool {
    let s = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(s, "node" | "nodejs" | "bun" | "deno" | "python" | "pythonw" | "uv" | "uvx" | "npx" | "pipx" | "bunx" | "pnpx"
        | "electron")
}

/// Программы, в аргументах которых имя ИИ-инструмента — просто текст (путь, сообщение коммита).
fn is_bystander(b: &str) -> bool {
    matches!(b, "vim" | "vi" | "nvim" | "nano" | "emacs" | "micro" | "helix" | "hx" | "kate" | "gedit" | "less" | "more"
        | "cat" | "bat" | "batcat" | "head" | "tail" | "git" | "grep" | "rg" | "find" | "fd" | "ls" | "cp" | "mv" | "rm"
        | "ln" | "sed" | "awk" | "tar" | "unzip" | "zip" | "du" | "file" | "stat" | "man" | "curl" | "wget" | "ssh"
        | "scp" | "rsync" | "sudo" | "doas" | "pkexec" | "tee" | "xdg-open" | "code" | "touch" | "chmod" | "chown"
        | "bash" | "sh" | "zsh" | "dash" | "fish" | "tmux" | "screen" | "watch" | "strace" | "gdb" | "kill" | "pkill")
}

fn norm(s: &str) -> String {
    let b = basename(s).to_lowercase();
    b.strip_suffix(".exe").map(str::to_string).unwrap_or(b)
}

/// Что запускает интерпретатор: (скрипт или пакет — полный путь/имя, модуль python -m).
/// Флаги интерпретатора и подкоманды запуска (uv run, npx -y, pipx run) пропускаются.
fn interp_target(args: &[String]) -> (String, String) {
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-c" | "-e" | "--eval") {
            return (String::new(), String::new()); // код в строке, не скрипт
        }
        if a == "-m" {
            return (String::new(), args.get(i + 1).map(|m| m.to_lowercase()).unwrap_or_default());
        }
        if let Some(m) = a.strip_prefix("-m").filter(|m| !m.is_empty() && !a.starts_with("--")) {
            return (String::new(), m.to_lowercase());
        }
        if a.starts_with('-') || matches!(a, "run" | "tool" | "x" | "exec" | "dlx") {
            // флаги со значением отдельным аргументом
            if matches!(a, "-r" | "--require" | "--import" | "--loader" | "-p" | "--package" | "--with" | "--from" | "--python") {
                i += 1;
            }
            i += 1;
            continue;
        }
        return (a.to_lowercase().replace('\\', "/"), String::new());
    }
    (String::new(), String::new())
}

/// Определить по пути, имени процесса и аргументам.
pub fn classify(real: Option<&str>, comm: &str, args: &[String]) -> Option<Hit> {
    // вспомогательные процессы Chromium/Electron (рендереры, GPU) — не отдельные программы
    if args.iter().skip(1).any(|a| a.starts_with("--type=")) {
        return None;
    }
    let real_l = real.unwrap_or("").to_lowercase().replace('\\', "/");
    let base = real.map(norm).unwrap_or_default();
    let a0 = args.first().map(|a| norm(a)).unwrap_or_default();
    let a0_full = args.first().map(|a| a.to_lowercase().replace('\\', "/")).unwrap_or_default();
    let comm = comm.to_lowercase();
    if is_bystander(&base) || (base.is_empty() && is_bystander(&a0)) {
        return None;
    }
    // интерпретатор: смотреть только на его скрипт/пакет/модуль, не на любой аргумент
    let (target, module) = if is_interp(&base) || is_interp(&a0) { interp_target(args) } else { (String::new(), String::new()) };
    let script = if target.is_empty() { String::new() } else { norm(&target) };
    // где искать подстроки: путь программы, argv[0], скрипт интерпретатора, модуль
    let cl = format!("{real_l} {a0_full} {target} {module}");
    let modis = |m: &str| module == m || module.starts_with(&format!("{m}."));
    let named = |n: &str| base == n || a0 == n || script == n;
    let sub = |n: &str| args.iter().skip(1).any(|a| a == n);

    // --- локальные модели
    if named("ollama") || comm == "ollama" {
        return if sub("serve") || sub("runner") { hit("ollama", "Ollama", Kind::Server) } else { hit("ollama_cli", "Ollama (клиент)", Kind::Client) };
    }
    if base.starts_with("ollama_llama_server") || base == "ollama-lib" {
        return hit("ollama", "Ollama", Kind::Server);
    }
    if named("lms") {
        return hit("lms", "LM Studio CLI", Kind::Client);
    }
    // --- агенты и редакторы
    if base == "claude-desktop" || cl.contains("claude-desktop") || (base == "claude" && real_l.contains("/claude/app")) {
        // команды приложения (помощники Electron, MCP) не отличить от действий человека — как редактор
        return hit("claude_desktop", "Claude Desktop", Kind::Ide);
    }
    if real_l.contains("/claude/versions/") || named("claude") || comm == "claude" || cl.contains("@anthropic-ai/claude-code") {
        return hit("claude", "Claude Code", Kind::Agent);
    }
    if base == "cursor-agent" || script == "cursor-agent" || a0 == "cursor-agent" {
        return hit("cursor_agent", "Cursor Agent", Kind::Agent);
    }
    if base.starts_with("codex") || a0 == "codex" || script == "codex" || cl.contains("@openai/codex") {
        return hit("codex", "Codex CLI", Kind::Agent);
    }
    if named("aider") || modis("aider") {
        return hit("aider", "Aider", Kind::Agent);
    }
    if named("gemini") || cl.contains("@google/gemini-cli") {
        return hit("gemini", "Gemini CLI", Kind::Agent);
    }
    if named("qwen") || cl.contains("@qwen-code") {
        return hit("qwen", "Qwen Code", Kind::Agent);
    }
    if cl.contains("@github/copilot") || named("copilot") {
        return hit("copilot_cli", "GitHub Copilot CLI", Kind::Agent);
    }
    if cl.contains("copilot-language-server") || base.starts_with("copilot-language-server") {
        return hit("copilot", "GitHub Copilot", Kind::Ide);
    }
    if named("opencode") || cl.contains("opencode-ai") {
        return hit("opencode", "opencode", Kind::Agent);
    }
    if named("goose") || named("goosed") {
        return hit("goose", "Goose", Kind::Agent);
    }
    if named("crush") {
        return hit("crush", "Crush", Kind::Agent);
    }
    if cl.contains("@sourcegraph/amp") || script == "amp" {
        return hit("amp", "Amp", Kind::Agent);
    }
    if cl.contains("continue-binary") || base.starts_with("continue-binary") {
        return hit("continue", "Continue", Kind::Ide);
    }
    if base == "cursor" || comm == "cursor" {
        return hit("cursor", "Cursor", Kind::Ide);
    }
    if base == "windsurf" {
        return hit("windsurf", "Windsurf", Kind::Ide);
    }
    if base == "kiro" {
        return hit("kiro", "Kiro", Kind::Ide);
    }
    if real_l.contains("lm studio") || real_l.contains("lm-studio") || real_l.contains("lmstudio") || base == "lm-studio" {
        return hit("lmstudio", "LM Studio", Kind::Server);
    }
    if matches!(base.as_str(), "llama-server" | "llama-cpp-server" | "llamafile") || base.ends_with(".llamafile")
        || modis("llama_cpp") || a0 == "llama-server"
    {
        return hit("llamacpp", "llama.cpp", Kind::Server);
    }
    if named("vllm") || modis("vllm") {
        return hit("vllm", "vLLM", Kind::Server);
    }
    if modis("sglang") {
        return hit("sglang", "SGLang", Kind::Server);
    }
    if matches!(base.as_str(), "text-generation-launcher" | "text-generation-router") {
        return hit("tgi", "Text Generation Inference", Kind::Server);
    }
    if cl.contains("text-generation-webui") || cl.contains("oobabooga") {
        return hit("textgen", "text-generation-webui", Kind::Server);
    }
    if cl.contains("koboldcpp") || base.starts_with("koboldcpp") {
        return hit("koboldcpp", "KoboldCpp", Kind::Server);
    }
    if matches!(base.as_str(), "local-ai" | "localai") {
        return hit("localai", "LocalAI", Kind::Server);
    }
    if cl.contains("comfyui") {
        return hit("comfyui", "ComfyUI", Kind::Server);
    }
    if cl.contains("open-webui") || cl.contains("open_webui") {
        return hit("openwebui", "Open WebUI", Kind::Server);
    }
    if base == "jan" || base == "cortex-server" || (base == "cortex" && real_l.contains("jan")) {
        return hit("jan", "Jan", Kind::Server);
    }
    if base.contains("gpt4all") {
        return hit("gpt4all", "GPT4All", Kind::Server);
    }

    None
}

/// Браузеры и редакторы с ИИ-помощниками: их обращения к ИИ-сервисам ожидаемы.
pub fn expected_ai_client(real: Option<&str>, comm: &str) -> bool {
    let b = real.map(norm).unwrap_or_else(|| comm.to_lowercase());
    const KNOWN: &[&str] = &["brave", "chrome", "chromium", "chromium-browser", "google-chrome", "firefox", "firefox-bin",
        "msedge", "opera", "vivaldi", "vivaldi-bin", "epiphany", "yandex_browser", "librewolf", "zen", "zen-bin", "code",
        "code-insiders", "codium", "vscodium", "zed", "zed-editor", "idea", "pycharm", "webstorm", "goland", "clion",
        "rider", "rustrover", "phpstorm", "datagrip", "android-studio", "studio", "netmon-svc", "netmon-desktop",
        "telegram-desktop", "warp", "warp-terminal"];
    KNOWN.contains(&b.as_str()) || b.starts_with("jetbrains")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn classify_tools() {
        let c = |r: &str, comm: &str, args: &[&str]| classify(Some(r), comm, &a(args)).map(|h| h.id);
        assert_eq!(c("/home/u/.local/share/claude/versions/2.1.3", "claude", &["claude", "--resume"]), Some("claude"));
        assert_eq!(c("/usr/bin/node", "node", &["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"]),
            Some("claude"));
        assert_eq!(c("/usr/local/bin/codex", "codex", &["codex"]), Some("codex"));
        assert_eq!(c("/usr/bin/node", "node", &["node", "/home/u/.npm/bin/gemini"]), Some("gemini"));
        assert_eq!(c("/usr/bin/python3.12", "python3", &["python3", "/home/u/.local/bin/aider", "--model", "x"]),
            Some("aider"));
        assert_eq!(c("/usr/local/bin/ollama", "ollama", &["/usr/local/bin/ollama", "serve"]), Some("ollama"));
        assert_eq!(c("/usr/local/bin/ollama", "ollama", &["ollama", "run", "llama3"]), Some("ollama_cli"));
        assert_eq!(c("/opt/llama/llama-server", "llama-server", &["llama-server", "-m", "x.gguf"]), Some("llamacpp"));
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "-m", "vllm.entrypoints.openai.api_server"]), Some("vllm"));
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "/srv/ComfyUI/main.py", "--listen"]), Some("comfyui"));
        // помощники Electron не считаются
        assert_eq!(c("/opt/cursor/cursor", "cursor", &["/opt/cursor/cursor", "--type=renderer"]), None);
        assert_eq!(c("/opt/cursor/cursor", "cursor", &["/opt/cursor/cursor"]), Some("cursor"));
        assert_eq!(c("/usr/bin/bash", "bash", &["bash", "-c", "ls"]), None);
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "server.py"]), None);
        assert!(!classify(Some("/usr/bin/vim"), "vim", &a(&["vim"])).is_some());
        // имя инструмента в аргументах посторонней программы или в коде строки — не он сам
        assert_eq!(c("/usr/bin/git", "git", &["git", "clone", "https://github.com/comfyanonymous/ComfyUI"]), None);
        assert_eq!(c("/usr/bin/vim.basic", "vim", &["vim", "/home/u/ComfyUI/x.py"]), None);
        assert_eq!(c("/usr/bin/less", "less", &["less", "/var/log/ollama.log"]), None);
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "-c", "import comfyui"]), None);
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "tool.py", "--input", "/data/ComfyUI/out"]), None);
        assert_eq!(c("/usr/bin/node", "node", &["node", "server.js", "--model", "claude-desktop"]), None);
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "-u", "-m", "aider", "--model", "x"]), Some("aider"));
        assert_eq!(c("/usr/bin/python3", "python3", &["python3", "-m", "sglang.launch_server"]), Some("sglang"));
        assert_eq!(c("/usr/bin/node", "npx", &["npx", "-y", "@openai/codex"]), Some("codex"));
        assert_eq!(c("/usr/bin/python3", "python3", &["/home/u/ComfyUI/venv/bin/python", "main.py"]), Some("comfyui"));
        assert_eq!(classify(Some("/usr/lib/claude-desktop/claude-desktop"), "claude-desktop", &a(&["claude-desktop"])).unwrap().kind,
            Kind::Ide);
        assert_eq!(classify(Some("/x/claude"), "claude", &a(&["claude"])).unwrap().kind, Kind::Agent);
    }
}
