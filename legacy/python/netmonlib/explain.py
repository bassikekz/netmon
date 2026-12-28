"""Человеческие пояснения: что за порт, что за адрес, что за программа и чем подозрительно."""
import functools
import hashlib
import ipaddress
import os
import socket
import subprocess

# порт -> (название, что это)
PORTS = {
    20: ("FTP-data", "передача файлов по FTP"),
    21: ("FTP", "передача файлов, без шифрования"),
    22: ("SSH", "удалённый доступ к командной строке / git по SSH"),
    23: ("Telnet", "удалённый доступ без шифрования — сегодня почти не используется"),
    25: ("SMTP", "отправка почты между серверами"),
    53: ("DNS", "запрос «какой IP у этого имени»"),
    67: ("DHCP", "получение IP-адреса от роутера"),
    68: ("DHCP", "получение IP-адреса от роутера"),
    80: ("HTTP", "веб без шифрования"),
    123: ("NTP", "синхронизация времени"),
    137: ("NetBIOS", "сетевое окружение Windows"),
    138: ("NetBIOS", "сетевое окружение Windows"),
    139: ("SMB", "общие папки Windows"),
    143: ("IMAP", "получение почты"),
    443: ("HTTPS", "шифрованный веб-трафик (сайты, API, обновления)"),
    445: ("SMB", "общие папки Windows"),
    465: ("SMTPS", "отправка почты (шифрованная)"),
    546: ("DHCPv6", "получение IPv6-адреса"),
    547: ("DHCPv6", "получение IPv6-адреса"),
    587: ("SMTP", "отправка почты клиентом"),
    631: ("IPP", "печать (CUPS)"),
    853: ("DNS-over-TLS", "шифрованные DNS-запросы"),
    993: ("IMAPS", "получение почты (шифрованное)"),
    995: ("POP3S", "получение почты (шифрованное)"),
    1194: ("OpenVPN", "VPN-туннель"),
    1716: ("KDE Connect", "связь с телефоном (KDE Connect / GSConnect)"),
    1900: ("SSDP", "поиск устройств в локальной сети (UPnP)"),
    3000: ("dev-сервер", "часто — локальный веб-сервер разработки"),
    3306: ("MySQL", "база данных MySQL"),
    3478: ("STUN", "звонки и видеосвязь (WebRTC)"),
    5222: ("XMPP", "мессенджеры / push-уведомления"),
    5228: ("Google push", "push-уведомления Google"),
    5353: ("mDNS", "поиск устройств в локальной сети (Avahi/Bonjour)"),
    5355: ("LLMNR", "поиск имён в локальной сети"),
    5432: ("PostgreSQL", "база данных PostgreSQL"),
    6379: ("Redis", "база данных Redis"),
    8080: ("HTTP-alt", "веб/прокси на альтернативном порту"),
    8443: ("HTTPS-alt", "шифрованный веб на альтернативном порту"),
    9418: ("git", "протокол git"),
    11211: ("memcached", "кэш memcached"),
    27017: ("MongoDB", "база данных MongoDB"),
    51820: ("WireGuard", "VPN-туннель"),
}

# порт -> почему подозрителен
SUSPICIOUS_PORTS = {
    23: "Telnet — нешифрованный удалённый доступ, используется ботнетами",
    1080: "SOCKS-прокси — может использоваться для туннелирования трафика",
    1337: "«leet»-порт, любимый вредоносами и бэкдорами",
    3333: "порт майнинг-пулов (Stratum)",
    3389: "RDP — удалённый рабочий стол Windows",
    4444: "порт по умолчанию Metasploit / reverse shell",
    5555: "ADB (отладка Android) / майнинг",
    6666: "IRC — каналы управления ботнетами",
    6667: "IRC — каналы управления ботнетами",
    6697: "IRC — каналы управления ботнетами",
    8333: "сеть Bitcoin",
    9001: "Tor (ретранслятор)",
    9050: "Tor (SOCKS)",
    9150: "Tor Browser (SOCKS)",
    14444: "порт майнинг-пулов (Monero)",
    31337: "«elite»-порт, классический бэкдор",
}

# суффикс домена -> владелец
ORGS = [
    ("anthropic.com", "Anthropic"), ("claude.ai", "Anthropic"),
    ("google.com", "Google"), ("googleapis.com", "Google"), ("gstatic.com", "Google"),
    ("googleusercontent.com", "Google"), ("1e100.net", "Google"), ("youtube.com", "Google"),
    ("ytimg.com", "Google"), ("googlevideo.com", "Google"), ("doubleclick.net", "Google (реклама)"),
    ("cloudflare.com", "Cloudflare"), ("cloudflare-dns.com", "Cloudflare DNS"),
    ("akamaitechnologies.com", "Akamai CDN"), ("akamaiedge.net", "Akamai CDN"),
    ("amazonaws.com", "Amazon AWS"), ("cloudfront.net", "Amazon CloudFront"),
    ("microsoft.com", "Microsoft"), ("live.com", "Microsoft"), ("azure.com", "Microsoft Azure"),
    ("visualstudio.com", "Microsoft (VS Code)"), ("vscode-cdn.net", "Microsoft (VS Code)"),
    ("github.com", "GitHub"), ("githubusercontent.com", "GitHub"), ("ghcr.io", "GitHub"),
    ("telegram.org", "Telegram"), ("t.me", "Telegram"),
    ("ubuntu.com", "Canonical (Ubuntu)"), ("canonical.com", "Canonical (Ubuntu)"),
    ("snapcraft.io", "Canonical (Snap Store)"), ("launchpad.net", "Canonical (Launchpad)"),
    ("mozilla.org", "Mozilla"), ("mozilla.net", "Mozilla"), ("firefox.com", "Mozilla"),
    ("brave.com", "Brave"), ("bravesoftware.com", "Brave"),
    ("jetbrains.com", "JetBrains"), ("intellij.net", "JetBrains"),
    ("docker.io", "Docker"), ("docker.com", "Docker"),
    ("pypi.org", "PyPI"), ("pythonhosted.org", "PyPI"), ("npmjs.org", "npm"),
    ("apple.com", "Apple"), ("icloud.com", "Apple"),
    ("facebook.com", "Meta"), ("fbcdn.net", "Meta"), ("whatsapp.net", "Meta (WhatsApp)"),
    ("yandex.ru", "Яндекс"), ("yandex.net", "Яндекс"), ("ya.ru", "Яндекс"),
    ("mail.ru", "VK / Mail.ru"), ("vk.com", "VK"),
    ("kz", "Казахстан (.kz)"),
]

INTERPRETERS = {"python", "python3", "perl", "ruby", "php", "node", "bash", "sh", "dash",
                "zsh", "nc", "ncat", "netcat", "socat", "telnet", "busybox"}
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")


def port_info(proto, port):
    if port in (None, 0, "eph"):
        return {"num": port, "name": "случайный", "text": "временный порт, выбранный системой",
                "suspicious": None}
    name, text = PORTS.get(port, (None, None))
    if not name:
        try:
            name = socket.getservbyport(port, proto).upper()
            text = "стандартная служба " + name
        except (OSError, OverflowError):
            name, text = "?", "нестандартный порт — назначение неизвестно"
    if proto == "udp" and port == 443:
        name, text = "QUIC", "шифрованный веб-трафик поверх UDP (HTTP/3)"
    return {"num": port, "name": name, "text": text, "suspicious": SUSPICIOUS_PORTS.get(port)}


def org_of(domain):
    if not domain:
        return None
    d = domain.lower()
    for suf, org in ORGS:
        if d == suf or d.endswith("." + suf):
            return org
    return None


GEO = None      # engine подставляет netmonlib.geo.Geo


def dest_info(ip, domain=None, domain_src=None):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "domain": domain, "domain_src": domain_src, "scope": "?",
                "scope_text": "", "org": org_of(domain)}
    if a.is_loopback:
        scope, text = "local", "этот компьютер (loopback)"
    elif a.is_multicast:
        scope, text = "multicast", "широковещательная рассылка в локальной сети"
    elif a.is_unspecified:
        scope, text = "any", "все сетевые интерфейсы"
    elif a.is_private or a.is_link_local:
        scope, text = "lan", "локальная сеть (роутер, другие устройства)"
        if str(a).startswith("172.17.") or str(a).startswith("172.18."):
            text = "сеть Docker-контейнеров"
    else:
        scope, text = "internet", "интернет"
    geo = None
    if scope == "internet" and GEO is not None:
        try:
            geo = GEO.lookup(ip)
        except Exception:
            geo = None
    from .purpose import classify_flow
    pur = classify_flow(domain, None, None, scope)
    return {"ip": ip, "domain": domain, "domain_src": domain_src, "scope": scope,
            "scope_text": text, "org": org_of(domain) or pur.get("owner"), "geo": geo,
            "purpose": pur}


@functools.lru_cache(maxsize=2048)
def package_of(real):
    if not real:
        return None
    if real.startswith("/snap/"):
        return "snap: " + real.split("/")[2]
    if "/flatpak/" in real:
        return "flatpak"
    try:
        out = subprocess.run(["dpkg", "-S", real], capture_output=True, text=True,
                             timeout=5).stdout
        if out:
            return "deb: " + out.split(":", 1)[0]
        # /usr/bin -> /bin (usrmerge)
        if real.startswith("/usr/"):
            out = subprocess.run(["dpkg", "-S", real[4:]], capture_output=True, text=True,
                                 timeout=5).stdout
            if out:
                return "deb: " + out.split(":", 1)[0]
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def dpkg_verified(real):
    """Файл совпадает с тем, что установил пакет (md5 из базы dpkg) — значит, это
    обновление пакета, а не подмена."""
    pkg = package_of(real)
    if not pkg or not pkg.startswith("deb: "):
        return False
    try:
        h = hashlib.md5()
        with open(real, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        md5 = h.hexdigest()
    except OSError:
        return False
    rel = {real.lstrip("/"), real.lstrip("/").removeprefix("usr/")}
    for name in pkg[5:].split(", "):
        for cand in {name, name + ":amd64", name.split(":")[0]}:
            try:
                with open(f"/var/lib/dpkg/info/{cand}.md5sums") as f:
                    for line in f:
                        s, _, path = line.strip().partition("  ")
                        if path in rel:
                            return s == md5
            except OSError:
                continue
    return False


def program_flags(info, package):
    """Признаки риска самой программы: [(level, текст)], level: critical|serious|warning|info."""
    flags = []
    real = info.get("real") or ""
    base = os.path.basename(real)
    if info.get("deleted"):
        flags.append(("critical", "Файл программы удалён с диска после запуска — так часто "
                                  "делают вредоносы, чтобы замести следы (или программа "
                                  "просто обновилась и ещё не перезапущена)."))
    if real.startswith(TMP_DIRS):
        flags.append(("critical", "Программа запущена из временной папки — нормальные "
                                  "приложения так почти никогда не делают."))
    if real and not package:
        if real.startswith(os.path.expanduser("~")) or real.startswith("/home/") \
                or real.startswith("/opt/"):
            flags.append(("info", "Установлена вручную (не из пакетного менеджера)."))
        else:
            flags.append(("warning", "Файл не принадлежит ни одному пакету системы."))
    if not real:
        flags.append(("warning", "Не удалось определить файл программы (процесс уже "
                                 "завершился или нет прав)."))
    b = base.rstrip("0123456789.")
    if b in INTERPRETERS:
        flags.append(("warning", f"Это интерпретатор/утилита ({base}): сеть использует "
                                 "скрипт или команда — смотрите командную строку."))
    return flags


def flow_flags(dest, port, kind):
    flags = []
    if port.get("suspicious"):
        flags.append(("serious", f"Порт {port['num']}: {port['suspicious']}."))
    if kind == "out" and dest["scope"] == "internet" and not dest.get("domain"):
        flags.append(("info", "У адреса нет DNS-имени в кэше — программа могла "
                              "подключиться по IP напрямую."))
    if kind == "in" and dest["scope"] == "internet":
        flags.append(("warning", "Входящее подключение из интернета."))
    return flags
