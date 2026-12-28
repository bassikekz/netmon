# netmon — who is talking to whom

**netmon** is a host network and security monitor for your own computer, written entirely in Rust.
It shows which programs connect where and why, **what they actually send**, which programs are
launched and by whom, and what gets added to autostart. It learns a baseline profile of normal
behavior and raises an alert — a desktop notification (optional) and a card in the netmon window —
explaining **why** something looks suspicious.

> I built netmon in my spare time for my own machine. It is free and open source under the
> [MIT license](LICENSE): use it, fork it, change it, ship it — just keep the copyright notice.
> Issues and pull requests are welcome.

[Русская версия](README.ru.md)

## Screenshots

*Screenshots use demo data.*

**Alerts** — every alert explains its reasons and offers one-click actions.

![Alerts](docs/screenshots/alerts.png)

**System** — a task-manager view: CPU per core, memory, GPU (Intel/AMD/NVIDIA), disk, network, processes.

![System](docs/screenshots/system.png)

**Traffic** — who sent how much, hourly chart, countries, and beacon (C2-like) detection.

![Traffic](docs/screenshots/traffic.png)

**Vulnerabilities** — known security notices for installed packages, the running kernel and
pip/npm packages, highlighting the ones that are in use right now.

![Vulnerabilities](docs/screenshots/vulnerabilities.png)

## Components

| Part | Folder | What it is |
|---|---|---|
| `netmon-svc` | `service-rs/` | The monitoring service (runs as root / SYSTEM) with a local API on `127.0.0.1:8787` |
| `netmon-gpui` | `desktop-gpui/` | Desktop app (Rust + [GPUI](https://www.gpui.rs/)) — all management happens here, there is no web UI |
| `netmon-tray` | `tray-rs/` | Tray icon with status color, recent alerts and notifications with action buttons |
| `netmon-i18n` | `i18n/` | Translations shared by all three |

Only built-in kernel and OS interfaces are used — no eBPF compiler, no Python, no bpftrace, no
third-party agents. Linux is the main platform; Windows is partially supported (see below).
The old Python prototype is kept in `legacy/python/` for reference only.

## Installation

### Linux (Ubuntu / Debian based, x86_64)

**Option 1 — prebuilt release (no Rust needed).** Download `netmon-linux-x86_64.tar.gz` from
[Releases](../../releases), then:

```bash
tar xzf netmon-linux-x86_64.tar.gz
cd netmon
sudo ./install.sh
```

Release builds update themselves (signed updates, see below).

**Option 2 — from source.** Install Rust for your user ([rustup.rs](https://rustup.rs)) and the
usual build libraries, then:

```bash
git clone https://github.com/bassikekz/netmon.git
cd netmon
sudo ./install.sh              # builds as your user (~/.cargo), installs to /opt/netmon
```

Build dependencies on Ubuntu (for the desktop app):


```bash
sudo apt install build-essential pkg-config libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev \
  libxcb1-dev libx11-xcb-dev libx11-dev libfontconfig1-dev libfreetype-dev libvulkan-dev libasound2-dev libzstd-dev
```

**After installing:**

```bash
sudo netmon-svc selftest       # check that all event sources work
/opt/netmon/netmon-gpui        # open the window (or "netmon" in the app menu)
journalctl -u netmon -f        # service log
```

`install.sh` copies the programs to `/opt/netmon` (owned by root), installs the systemd unit
`netmon`, a desktop entry and the tray icon autostart. The service binary must not live in a folder
your user can write to — otherwise any program running as you could get root on the next restart.
Running `sudo ./install.sh` again updates the programs; profiles, history and settings are kept.

No terminal? Open the window and press **Overview → 🛡 Run with privileges** — the system asks for
your password (pkexec) and the service is installed and started.

On first start with an empty profile netmon runs in **learning mode**. Switch modes in the window
(Overview) or with `sudo netmon-svc learn --hours 24` / `sudo netmon-svc monitor`.

Uninstall: `sudo netmon-svc uninstall`; remove all blocking rules manually with
`sudo nft delete table inet netmon`.

> **Do I need a .deb / .exe / installer?** No. netmon ships as plain binaries in an archive plus
> `install.sh` (Linux) or a zip (Windows). There is nothing to package yourself — CI builds the
> archives when a version tag is pushed.

### Windows 10/11 (x86_64) — experimental

The service, window and tray icon build for Windows, but have so far been verified only by the
compiler, not on a real Windows machine.

**Prebuilt:** download `netmon-windows-x86_64.zip` from Releases, unpack it, run `netmon-gpui.exe`
and press **Run with privileges** (UAC). The service is registered in Task Scheduler as SYSTEM;
data goes to `%ProgramData%\netmon`.

**From source** (Developer PowerShell with Rust, MSVC and the Windows SDK): run
`cargo build --release` in `service-rs`, `desktop-gpui` and `tray-rs`, put `netmon-svc.exe` and
`netmon-tray.exe` next to `netmon-gpui.exe`, then proceed as above.

### macOS

Not supported yet — the service needs its own event sources there.

## Where the data comes from (Linux)

| What | How |
|---|---|
| Connections (outgoing, incoming, ports) | kernel sock_diag (netlink) every 0.75 s, owner via `/proc/*/fd` |
| Traffic volume | kernel per-socket byte counters (tcp_info) per program; the first day learns the norm, then "large upload" alerts |
| Program launches | kernel proc connector (netlink) + `/proc`: path, command line, parent chain |
| Domains | DNS responses via a packet socket with a classic BPF filter, matched to real queries |
| Site name | TLS ClientHello and QUIC Initial (SNI) |
| DNS queries per program | packet socket on udp/53 + socket owner |
| Unencrypted content | outgoing TCP payloads (not 443, 853, 993…) — first 2 sends per connection, up to 384 bytes |
| Package of a program | dpkg database, snap, flatpak; md5 from the package |
| Secrets, camera, keyboard | fanotify |
| Autostart | inotify + a scan every 30 s: autostart, systemd, cron, shell rc files, authorized_keys, sudoers, ld.so.preload, PATH |
| Vulnerabilities | daily: Canonical's open security notice database (OVAL/USN) for your Ubuntu release, compared locally with dpkg, the running kernel and `apt list --upgradable`; who uses a vulnerable library — via `/proc/*/maps`. pip/npm packages via osv.dev — **only if enabled** (names and versions are sent) |
| Kernel | `/proc/modules` and taint, TracerPid, parent chains of root processes |
| USB, LAN | uevent (netlink), `/sys/bus/usb`; neighbors and routes, NetworkManager |
| Logins | `/var/log/auth.log` or journald |
| Blocking | nftables, cgroups, killing connections via SOCK_DESTROY |

HTTPS/TLS **content is never visible** (that would need eBPF probes on `SSL_write`); addresses and
site names (SNI) are. Passwords, tokens, cookies and private keys are **redacted before anything is
written to disk** (configurable); leak detection runs before redaction. The database lives in
`/opt/netmon/data/` with mode 700, root only.

## Features

- **Alerts with explanations** — suspicious launches (from `/tmp`, `/dev/shm`, memory, Downloads;
  a browser or messenger spawning a shell; `curl | sh`; reverse shells; miners), sensitive data in
  outgoing traffic (private keys, `/etc/shadow`, AWS keys, SQLite files, plaintext passwords),
  autostart changes, VPN leaks (including DNS and IPv6), remote-desktop tools, installs bypassing the
  package manager (`curl | sudo bash`, pip/npm from foreign indexes, typosquatted names), new root CA
  certificates (Burp, mitmproxy…), hosts-file hijacks, unsigned apt sources, new programs, ports,
  destinations and listening sockets, connection spikes, changed executables.
- **Less noise** — about 3/4 of alerts on a typical workstation are standard behavior (build scripts
  in temp folders, IDE shell integration, snap launches, package root helpers…). These are tagged
  "standard", don't notify and are hidden by default; one click shows them.
- **Where and why** — every destination with domain, owner (Google, GitHub…), network type, port
  meaning and purpose (telemetry, updates, ads, CDN, AI, tunnels like ngrok, paste sites, OAST…);
  bytes and duration per destination; DNS questions per program.
- **Traffic** — per-program volume, hourly chart, countries (offline iptoasn database), beacons:
  ≥7 connections to one address at near-equal intervals.
- **Blocking** — nftables table `inet netmon` for addresses and domains, "cut network for this
  program" via cgroup, kill process; threat lists (abuse.ch Feodo, Spamhaus DROP, Emerging Threats,
  IPsum, HaGeZi TIF) checked locally; optional **ask mode** that blocks new programs until allowed.
- **Secrets & devices** — who reads SSH keys, browser passwords and cookies, cloud tokens, keyrings,
  Telegram sessions; honeypot files with unique markers; camera, microphone and keylogger access;
  new USB keyboards (BadUSB) and network adapters; ARP spoofing, DHCP changes, port scans; SSH logins
  and brute force, sudo failures, new users; browser extensions and their permissions.
- **AI agents & local LLMs** — Claude Code, Codex, aider, Gemini CLI and others: which AI services they
  talk to, which commands they ran (dangerous ones alert), whether they read secrets; MCP server
  configs; local LLM servers (Ollama, LM Studio, llama.cpp, vLLM, ComfyUI…) exposed to the network;
  models on disk; API keys in shell profiles.
- **System audit** — firewall, open ports, Docker, unprotected SSH keys, cloud tokens, updates, sudo,
  sysctl, Secure Boot, disk encryption, screen lock, setuid/capabilities outside packages,
  root-owned files writable by the user, CPU vulnerabilities, AppArmor — with a fix command each.
- **Vulnerabilities** — see the screenshot above.
- **Timeline** — everything around an alert (child processes, connections, data sent, files, logins,
  USB, autostart), exportable as JSON.
- **AI review** — a report for an hour/day/week or a single alert with personal data redacted;
  shown to you in full first, then "Send to Claude" (API key required) or "Copy" to any chat.
- **Multiple computers** — one netmon acts as a server and collects alerts, launches, connections and
  traffic from clients (`sudo netmon-svc server on` / `sudo netmon-svc join CODE`). TLS pinned to the
  server certificate in the join code, a separate token per client.
- **Phone notifications** — Telegram bot and/or ntfy, critical only by default. Daily summary at 21:00.
- **Self-protection** — alert if netmon was killed or its files changed; optional healthchecks.io ping.
- **11 languages** — English, Русский, Қазақша, 中文, Español, Português, Français, Deutsch, Türkçe,
  日本語, العربية (beta).

Each event source works independently: an error in one does not disable the others. The Overview tab
shows the state of each; `sudo netmon-svc selftest` checks the main ones.

### Windows support

| | Windows |
|---|---|
| Connections | TCP/UDP tables with owner (iphlpapi) |
| Launches | process snapshots (ToolHelp) every 0.3 s |
| Blocking | `netsh advfirewall` |
| Autostart | Run/RunOnce keys, Startup folders, scheduled tasks, services, Winlogon/IFEO |
| Network & trust | root certificates, hosts file |
| LAN | gateway, neighbors, DHCP |
| Not yet | DNS and SNI, traffic volume, secrets, USB, logins, payload content, fleet |

## Profile (`profile.yaml`)

```yaml
/usr/bin/curl:
  hosts: [github.com, "*.ubuntu.com", 10.0.0.0/8]   # or hosts: any
  remote_ports: [tcp/443]
  listen: []
  max_conns: 5          # simultaneous connections
  max_per_min: 20       # new connections per minute
```

Edit by hand if you like — netmon reloads it automatically. "Allow" buttons in alerts add entries
for you. Related files: `profile_exec.yaml` (normal launches), `profile_files.yaml` (who may read
secrets), `profile_kernel.yaml` (kernel modules).

## Releases and self-update

GitHub Actions (`.github/workflows/release.yml`) builds Linux and Windows archives when a tag
`vX.Y.Z` is pushed. A release contains `netmon-linux-x86_64.tar.gz`, `netmon-windows-x86_64.zip`,
compressed binaries for updates, `latest.json` with sha256 sums and its signature `latest.json.sig`.

The installed service checks for a new release once a day and installs it (Settings → Updates).
Safety:
- the manifest is signed with Ed25519; the public key is compiled into the service, the private key
  lives only in GitHub secrets — nothing beyond the manifest is downloaded without a valid signature;
- files only from this repository's releases with a matching sha256, and only newer versions;
- the new service must start and report its version before the swap; old files are kept as `.old`;
  if the new version fails to run for 90 seconds three times, the previous one is restored;
- builds from source do not self-update. Manual: `sudo netmon-svc update [--check]`.

**One-time setup before the first release (maintainer):**

```bash
openssl genpkey -algorithm ed25519 -out netmon-sign.pem          # private key — keep offline
openssl pkey -in netmon-sign.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'; echo
```

Repository → Settings → Secrets and variables → Actions: secret `NETMON_SIGN_KEY` (the whole
`netmon-sign.pem`) and variable `NETMON_UPDATE_PUBKEY` (output of the second command).
Release: `git tag v0.1.0 && git push origin v0.1.0`.

## API security

The service listens on 127.0.0.1 only and answers only with a token (`X-Netmon-Token` header).
The token is regenerated on every start and stored in `/run/netmon/token` with mode 0600 for the
desktop user — other users and websites can't read it; requests with a foreign Host or Origin are
rejected. Port 8788 (fleet) is opened only when server mode is on.

## Project layout

- `service-rs/` — `netmon-svc`: `run`, `install`, `uninstall`, `status`, `learn [--hours H]`, `monitor`,
  `show`, `selftest`, `server on|off|code|newcode`, `join CODE|off`, `update [--check]`, `version`.
  Features are modules in `src/features/`.
- `desktop-gpui/` — the window; `tray-rs/` — the tray icon; `i18n/` — translations
  (key = the Russian source string, catalogs in `i18n/locales/<lang>.json`).
- `tools/` — i18n helpers, release signing, an isolated GNOME session for GUI tests.
- `.claude/agents/` — Claude Code agents used to develop this project.
- History: `data/netmon.db` (SQLite), retention configurable (default one month).

## License

[MIT](LICENSE) © 2026 bassikekz
