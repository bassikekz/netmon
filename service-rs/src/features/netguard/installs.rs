//! Установка программ «мимо пакетов»: скрипт из интернета сразу в оболочку (curl | sh),
//! pip/npm с чужими индексами, по прямой ссылке, от root, и пакеты с именем-опечаткой.
//!
//! Чистые функции разбора — здесь; поиск «кто пишет в stdin» по /proc — в mod.rs.
use crate::l10n::tl;

pub const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "fish", "busybox"];
pub const INTERP: &[&str] = &["python", "perl", "ruby", "node", "php"];
pub const DOWNLOADERS: &[&str] = &["curl", "wget", "fetch", "aria2c", "http", "xh"];

/// Имя без пути, версии и .exe: /usr/bin/python3.12 -> python.
pub fn base(p: &str) -> String {
    crate::execcheck::base(p)
}

/// Оболочка или интерпретатор читает программу из stdin (sh, bash -s, python3 -, sudo bash).
pub fn reads_stdin(args: &[String]) -> bool {
    let Some(a0) = args.first() else { return false };
    let b = base(a0);
    if !SHELLS.contains(&b.as_str()) && !INTERP.contains(&b.as_str()) {
        return false;
    }
    let mut it = args[1..].iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-" | "-s" | "--" => return true,
            "-c" | "-e" | "-m" => return false,
            x if x.starts_with('-') => {
                // python -u, bash -x, sh -eu …
                if b == "busybox" {
                    return false;
                }
            }
            // busybox sh
            "sh" | "ash" if b == "busybox" => {}
            // первый не-флаг — файл скрипта, а не stdin (аргументы после - / -s не важны)
            _ => return false,
        }
    }
    true
}

/// Флаги curl/wget со значением (значение — не адрес).
const VALUE_FLAGS: &[&str] = &["-o", "-O", "-H", "-d", "-u", "-A", "-e", "-x", "-X", "-T", "-F", "-b", "-c", "-K", "-P",
    "-U", "-w", "-m", "-r", "--output", "--header", "--data", "--data-raw", "--data-binary", "--user", "--user-agent",
    "--referer", "--proxy", "--request", "--upload-file", "--form", "--cookie", "--cookie-jar", "--config",
    "--output-document", "--directory-prefix", "--max-time", "--connect-timeout", "--retry", "--range", "--write-out"];

/// Адрес из командной строки загрузчика (в том числе без http://: curl get.docker.com).
pub fn url_of(args: &[String]) -> Option<String> {
    let cut = |u: &str| crate::features::hostsec::netconf::redact(&u.chars().take(300).collect::<String>());
    if let Some(u) = args.iter().skip(1).find(|a| a.starts_with("http://") || a.starts_with("https://")) {
        return Some(cut(u));
    }
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a.starts_with('-') {
            if VALUE_FLAGS.contains(&a.as_str()) {
                it.next();
            }
            continue;
        }
        let host = a.split('/').next().unwrap_or("");
        if host.contains('.') && !host.starts_with('.') && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:@".contains(c)) {
            return Some(cut(a));
        }
    }
    None
}

pub fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let h = rest.split(['/', '?', '#']).next().unwrap_or("");
    let h = h.rsplit('@').next().unwrap_or(h);
    h.split(':').next().unwrap_or("").to_ascii_lowercase()
}

// ------------------------------------------------------------ pip / npm

const PY_POPULAR: &[&str] = &["requests", "numpy", "pandas", "urllib3", "setuptools", "django", "flask", "boto3",
    "botocore", "cryptography", "pyyaml", "pillow", "beautifulsoup4", "selenium", "scrapy", "matplotlib", "tensorflow",
    "torch", "colorama", "paramiko", "impacket", "pwntools", "certifi", "idna", "charset-normalizer", "six",
    "python-dateutil", "jinja2", "click", "pytest", "aiohttp", "httpx", "fastapi", "uvicorn", "pydantic", "sqlalchemy",
    "psycopg2", "pymysql", "redis", "celery", "scipy", "scikit-learn", "openai", "anthropic", "transformers",
    "langchain", "pycryptodome", "pyopenssl", "lxml", "tqdm", "rich", "typer", "docker", "kubernetes", "ansible",
    "playwright", "pyinstaller", "virtualenv", "wheel", "pip", "termcolor", "discord", "telethon", "aiogram"];
const NPM_POPULAR: &[&str] = &["react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "moment",
    "webpack", "typescript", "eslint", "prettier", "next", "vue", "jquery", "dotenv", "debug", "uuid", "yargs",
    "request", "async", "underscore", "body-parser", "cors", "mongoose", "socket.io", "discord.js", "electron",
    "puppeteer", "playwright", "nodemon", "jest", "mocha", "vite", "tailwindcss", "openai", "ethers", "web3",
    "colors", "minimist", "node-fetch", "cross-env", "rimraf", "glob", "ws", "jsonwebtoken", "bcrypt"];

/// Расстояние Левенштейна (короткие строки).
fn lev(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + (ca != cb) as usize).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Настоящие пакеты, похожие по написанию на популярные (не опечатки).
const REAL_LOOKALIKES: &[&str] = &["scapy", "psycopg", "pymssql", "jinja", "typed", "openapi", "preact", "color",
    "tslint", "dotenvx", "expresso", "pandas-ta", "aiohttp-cors", "requests-oauthlib", "pyopengl", "pymongo", "pyqt5",
    "pyqt6", "click-log", "flask-cors", "django-cors-headers", "httpie", "httplib2", "pytest-cov", "matplotlib-inline",
    "torchvision", "torchaudio", "redis-py", "celery-redbeat", "react-dom", "react-is", "vue-router", "socket.io-client",
    "web3-utils", "ethers5", "bcryptjs", "colorette", "commander-js", "jest-cli", "mocha-lcov", "vitest", "esbuild"];

/// Имя похоже на популярный пакет, но не совпадает: Some(популярный).
pub fn typo_of(name: &str, npm: bool) -> Option<&'static str> {
    let n = name.to_ascii_lowercase().replace('_', "-");
    let list = if npm { NPM_POPULAR } else { PY_POPULAR };
    // короткие имена слишком часто совпадают с настоящими пакетами случайно
    if n.len() < 6 || list.contains(&n.as_str()) || REAL_LOOKALIKES.contains(&n.as_str()) {
        return None;
    }
    let squash = |s: &str| s.replace(['-', '.'], "");
    list.iter().copied().find(|p| {
        p.len() >= 5 && (lev(&n, p) == 1 || (squash(&n) == squash(p) && n != *p) || (n.len() == p.len() && {
            // переставленные соседние буквы: reqeusts
            let (a, b): (Vec<char>, Vec<char>) = (n.chars().collect(), p.chars().collect());
            let d: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
            d.len() == 2 && d[1] == d[0] + 1 && a[d[0]] == b[d[1]] && a[d[1]] == b[d[0]]
        }))
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Install {
    pub tool: &'static str,
    /// (уровень, id, текст, пакет — для опечатки)
    pub flags: Vec<(&'static str, &'static str, String, Option<String>)>,
    pub packages: Vec<String>,
}

/// Имя пакета из спецификации: requests==2.0, react@18, @scope/x@1 -> имя.
fn pkg_name(spec: &str, npm: bool) -> String {
    if npm {
        let s = spec.strip_prefix('@').map(|r| format!("@{}", r.split('@').next().unwrap_or(""))).unwrap_or_else(|| spec.split('@').next().unwrap_or("").to_string());
        return s;
    }
    spec.split(['=', '<', '>', '!', '~', '[', ';', ' ']).next().unwrap_or("").to_string()
}

fn is_url(s: &str) -> bool {
    s.contains("://") || s.starts_with("git+") || s.starts_with("github:") || s.ends_with(".whl") || s.ends_with(".tgz")
        || s.ends_with(".tar.gz") || s.ends_with(".zip")
}

const PYPI_HOSTS: &[&str] = &["pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org"];

/// Разбор `pip install …`, `python -m pip install …`, `npm/pnpm/yarn/bun install|add|i …`.
pub fn classify(args: &[String], uid: u32) -> Option<Install> {
    let b0 = base(args.first()?);
    let (tool, rest): (&'static str, &[String]) = if b0 == "pip" {
        ("pip", &args[1..])
    } else if INTERP.contains(&b0.as_str()) && b0 == "python" && args.get(1).is_some_and(|a| a == "-m") && args.get(2).is_some_and(|a| a == "pip") {
        ("pip", &args[3..])
    } else if matches!(b0.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
        (match b0.as_str() { "npm" => "npm", "pnpm" => "pnpm", "yarn" => "yarn", _ => "bun" }, &args[1..])
    } else if b0 == "uv" && args.get(1).is_some_and(|a| a == "pip") {
        ("pip", &args[2..])
    } else {
        return None;
    };
    let npm = tool != "pip";
    let cmd = rest.iter().position(|a| !a.starts_with('-'))?;
    let verb = rest[cmd].as_str();
    let installs = if npm { matches!(verb, "install" | "i" | "add" | "in" | "isntall") } else { verb == "install" };
    if !installs {
        return None;
    }
    let mut flags = Vec::new();
    let mut packages = Vec::new();
    let mut global = false;
    let mut req_file = false;
    let mut it = rest[cmd + 1..].iter().peekable();
    while let Some(a) = it.next() {
        let (k, inline) = match a.split_once('=') {
            Some((k, v)) if a.starts_with("--") => (k, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let mut val = || inline.clone().or_else(|| it.next().cloned()).unwrap_or_default();
        match k {
            "-i" | "--index-url" | "--extra-index-url" | "--registry" => {
                let v = val();
                let h = host_of(&v);
                let official = PYPI_HOSTS.contains(&h.as_str()) || h == "registry.npmjs.org" || h == "registry.yarnpkg.com";
                if !official {
                    let extra = k == "--extra-index-url";
                    flags.push(("serious", if extra { "extra_index" } else { "index" }, if extra {
                        tr!("Дополнительный источник пакетов {}: пакет с тем же именем там может оказаться новее и \
                            встанет вместо настоящего (подмена зависимостей).", crate::features::hostsec::netconf::redact(&v))
                    } else {
                        tr!("Пакеты берутся не из официального каталога, а с {}.", crate::features::hostsec::netconf::redact(&v))
                    }, None));
                }
            }
            "--trusted-host" => {
                let v = val();
                flags.push(("serious", "trusted_host", tr!("Не проверяется сертификат {}: пакеты можно подменить по дороге.", v), None));
            }
            "-r" | "--requirement" | "-c" | "--constraint" => {
                val();
                req_file = true;
            }
            "-e" | "--editable" | "-t" | "--target" | "--prefix" | "--root" | "-f" | "--find-links" => {
                let v = val();
                if (k == "-f" || k == "--find-links") && v.contains("://") {
                    flags.push(("serious", "find_links", tr!("Пакеты ищутся ещё и на {}.", crate::features::hostsec::netconf::redact(&v)), None));
                }
            }
            "-g" | "--global" | "--location=global" => global = true,
            "--unsafe-perm" => flags.push(("serious", "unsafe_perm",
                tl("--unsafe-perm: скрипты установки пакета выполнятся с правами root.").into(), None)),
            "--break-system-packages" if uid == 0 => flags.push(("serious", "break_system",
                tl("pip от root с --break-system-packages: файлы пакета перемешаются с системными, а его код выполнится от root.").into(), None)),
            x if x.starts_with('-') => {}
            spec => {
                if is_url(spec) {
                    flags.push(("serious", "url", tr!("Пакет ставится прямо по ссылке или из файла, без каталога: {}",
                        crate::features::hostsec::netconf::redact(spec)), None));
                } else {
                    let n = pkg_name(spec, npm);
                    if !n.is_empty() {
                        if let Some(p) = typo_of(&n, npm) {
                            flags.push(("critical", "typo", tr!("«{}» похоже на опечатку в имени популярного пакета «{}» — \
                                так подсовывают вредоносные пакеты. Проверьте имя.", n, p), Some(n.clone())));
                        }
                        packages.push(n);
                    }
                }
            }
        }
    }
    if uid == 0 && !flags.iter().any(|f| f.1 == "break_system") && (tool == "pip" || global) {
        flags.push(("serious", "root", tr!("{} install от root: код установки пакета выполняется с правами root. Ставьте в \
            виртуальное окружение (python -m venv) или для пользователя.", tool), None));
    }
    let _ = req_file;
    packages.truncate(20);
    Some(Install { tool, flags, packages })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn stdin() {
        assert!(reads_stdin(&v("bash")));
        assert!(reads_stdin(&v("/bin/sh -s -- --yes")));
        assert!(reads_stdin(&v("python3 -")));
        assert!(reads_stdin(&v("sh -eux")));
        assert!(!reads_stdin(&v("bash script.sh")));
        assert!(!reads_stdin(&v("bash -c ls")));
        assert!(!reads_stdin(&v("curl x")));
        assert!(!reads_stdin(&v("python3 -m http.server")));
        assert_eq!(url_of(&v("curl -fsSL https://get.example.sh/install")), Some("https://get.example.sh/install".into()));
        assert_eq!(host_of("https://u:p@get.example.sh:8443/x"), "get.example.sh");
        assert_eq!(url_of(&v("curl -fsSL get.docker.com")), Some("get.docker.com".into()));
        assert_eq!(url_of(&v("wget -qO- -O /tmp/x.sh example.com/install.sh")), Some("example.com/install.sh".into()));
        assert_eq!(url_of(&v("curl -o out.txt")), None);
        assert_eq!(host_of("get.docker.com"), "get.docker.com");
    }

    #[test]
    fn typos() {
        assert_eq!(typo_of("reqeusts", false), Some("requests"));
        assert_eq!(typo_of("requets", false), Some("requests"));
        assert_eq!(typo_of("python_dateutil", false), None); // то же имя через _
        assert_eq!(typo_of("requests", false), None);
        assert_eq!(typo_of("expres", true), Some("express"));
        assert_eq!(typo_of("lodahs", true), Some("lodash"));
        assert_eq!(typo_of("flask", false), None);
        for real in ["scapy", "psycopg", "pymssql", "jinja", "typed", "openapi"] {
            assert_eq!(typo_of(real, false), None, "{real}");
        }
        for real in ["preact", "color", "tslint", "dotenvx", "expresso"] {
            assert_eq!(typo_of(real, true), None, "{real}");
        }
        assert_eq!(typo_of("my-internal-tool", false), None);
    }

    #[test]
    fn installs() {
        assert_eq!(classify(&v("pip install requests"), 1000).unwrap().flags, vec![]);
        assert_eq!(classify(&v("pip list"), 1000), None);
        let i = classify(&v("pip install --extra-index-url https://tok:sec@pkgs.example/simple foo"), 1000).unwrap();
        assert_eq!(i.flags[0].1, "extra_index");
        assert!(!i.flags[0].2.contains("sec@"));
        assert_eq!(classify(&v("pip3 install -i https://pypi.org/simple x"), 1000).unwrap().flags, vec![]);
        let i = classify(&v("sudo-less python3 -m pip install x"), 0);
        assert!(i.is_none());
        let i = classify(&v("python3 -m pip install reqeusts"), 0).unwrap();
        let ids: Vec<&str> = i.flags.iter().map(|f| f.1).collect();
        assert_eq!(ids, vec!["typo", "root"]);
        let i = classify(&v("npm i -g git+https://github.com/x/y.git"), 0).unwrap();
        let ids: Vec<&str> = i.flags.iter().map(|f| f.1).collect();
        assert_eq!(ids, vec!["url", "root"]);
        assert_eq!(classify(&v("npm install"), 1000).unwrap().flags, vec![]);
        assert_eq!(classify(&v("yarn add react@18 @types/node@20"), 1000).unwrap().packages, vec!["react", "@types/node"]);
        assert_eq!(classify(&v("pip install --trusted-host pkgs.example x"), 1000).unwrap().flags[0].1, "trusted_host");
        assert_eq!(classify(&v("npm run build"), 1000), None);
    }
}
