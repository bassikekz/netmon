"""Подозрительный DNS: случайные имена (DGA), передача данных в DNS (туннель),
DNS в обход системы (DoH/DoT/прямой :53).

Источник запросов без процесса — поток systemd-resolved (resolvectl monitor);
с процессом — домены соединений и сами соединения.
"""
import math
import time
from collections import Counter, defaultdict, deque

# публичные DoH/DoT-резолверы: HTTPS на эти адреса не от браузера — DNS мимо системы
DOH_IPS = {
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "9.9.9.9", "149.112.112.112", "9.9.9.11", "2620:fe::fe", "2620:fe::9",
    "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220",
    "45.90.28.0", "45.90.30.0", "185.228.168.9", "76.76.2.0", "76.76.10.0",
    "77.88.8.8", "77.88.8.1", "194.242.2.2", "86.54.11.1",
}
# кому можно ходить в DNS напрямую
DNS_CLIENTS = {"systemd-resolved", "dnsmasq", "NetworkManager", "dockerd", "containerd",
               "avahi-daemon", "unbound", "named", "stubby", "dnscrypt-proxy", "cloudflared",
               "tailscaled", "openvpn", "wg-quick", "nm-openvpn-service", "chronyd", "slirp4netns",
               "pasta", "passt", "rootlessport", "k3s", "kubelet", "coredns"}
SKIP_SUFFIX = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain")
# легальные длинные/случайные имена: CDN, антивирусные репутации, облака
NOISY_BASES = {"akamaiedge.net", "akamai.net", "cloudfront.net", "amazonaws.com", "googleapis.com",
               "gvt1.com", "gvt2.com", "1e100.net", "azureedge.net", "trafficmanager.net",
               "msedge.net", "windows.net", "fastly.net", "spamhaus.org", "sophosxl.net",
               "mcafee.com", "avast.com", "avg.com", "spotify.com", "googlevideo.com",
               "doubleclick.net", "cloudflare.net", "edgekey.net", "edgesuite.net",
               "apple.com", "icloud.com", "office.com", "live.com", "dropbox.com",
               "docker.io", "github.com", "githubusercontent.com", "ubuntu.com", "snapcraft.io"}
VOWELS = set("aeiouy")


def base_of(d):
    parts = d.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def dga_score(domain):
    """0..1: насколько регистрируемое имя похоже на сгенерированное."""
    d = domain.lower().rstrip(".")
    if d.endswith(SKIP_SUFFIX) or d.startswith("xn--"):
        return 0.0
    b = base_of(d)
    if b in NOISY_BASES:
        return 0.0
    label = b.split(".")[0]
    if len(label) < 10 or "-" in label:
        return 0.0
    letters = [ch for ch in label if ch.isalpha()]
    digits = sum(ch.isdigit() for ch in label)
    vowel_ratio = sum(ch in VOWELS for ch in letters) / max(1, len(letters))
    ent = entropy(label)
    # самая длинная серия согласных
    run = best = 0
    for ch in label:
        run = run + 1 if ch.isalpha() and ch not in VOWELS else 0
        best = max(best, run)
    score = 0.0
    score += 0.35 if ent >= 3.5 else 0.15 if ent >= 3.2 else 0
    score += 0.25 if vowel_ratio < 0.22 else 0.1 if vowel_ratio < 0.3 else 0
    score += 0.2 if best >= 5 else 0
    score += 0.2 if 3 <= digits <= len(label) - 3 else 0
    score += 0.1 if len(label) >= 16 else 0
    if len(label) >= 12 and all(ch in "0123456789abcdef" for ch in label) and digits >= 3:
        score += 0.3                     # hex-строка — типично для DGA
    return min(score, 1.0)


def tunnel_like(qname):
    d = qname.lower().rstrip(".")
    if d.endswith(SKIP_SUFFIX) or base_of(d) in NOISY_BASES:
        return False
    sub = d[: -len(base_of(d))].rstrip(".")
    return len(sub) >= 60 or any(len(lbl) >= 45 for lbl in sub.split("."))


class DnsWatch:
    """Окно в 5 минут по запросам из systemd-resolved; тревоги — через engine."""

    def __init__(self, engine):
        self.e = engine
        self.q = deque()                 # (ts, qname, rcode, qtype)
        self.counts = Counter()          # для сводки
        self.last_eval = 0

    # -- поток DNS без процесса -------------------------------------------------
    def on_query(self, qname, qtype, rcode):
        now = time.time()
        self.q.append((now, qname.lower().rstrip("."), rcode, qtype))
        while self.q and now - self.q[0][0] > 300:
            self.q.popleft()
        if now - self.last_eval >= 30:
            self.last_eval = now
            try:
                self._evaluate()
            except Exception as ex:
                print(f"! dnswatch: {ex!r}", flush=True)

    def _who(self, names):
        """Какая программа спрашивала эти имена (по eBPF-пробе DNS-запросов)."""
        c = Counter()
        for n in names:
            exe, _ = self.e.dests.who_asked(n, within=600)
            if exe:
                c[exe] += 1
        return c.most_common(1)[0][0] if c else None

    def _evaluate(self):
        if self.e.mode() != "monitor":
            return
        # 1) DGA: много случайных имён, особенно несуществующих
        dga = {}
        for _, qn, rc, _ in self.q:
            if qn not in dga:
                s = dga_score(qn)
                if s >= 0.6:
                    dga[qn] = rc
        nx = [qn for qn, rc in dga.items() if rc in (3, "NXDOMAIN", "nxdomain")]
        if len(dga) >= 8 or len(nx) >= 5:
            sample = ", ".join(sorted(dga)[:8])
            who = self._who(dga)
            self.e.alert("critical" if len(nx) >= 5 else "warning", "dns", who or "(DNS)",
                         f"dga:{int(time.time() // 3600)}",
                         "Запросы к случайным доменам (похоже на DGA)",
                         f"за 5 минут {len(dga)} случайных имён, из них несуществующих {len(nx)}",
                         [("serious", "Вредоносные программы генерируют имена доменов по "
                                      "алгоритму (DGA) и перебирают их, пока не найдут "
                                      "живой сервер управления. Большинство таких имён "
                                      "не существует."),
                          ("info", f"Примеры: {sample}."),
                          ("serious", f"Спрашивала программа: {who}.") if who else
                          ("info", "Какая программа спрашивала, неизвестно: посмотрите "
                                   "«Ленту» и «Запуски» за это время.")], [])
        # 2) туннель: много длинных уникальных поддоменов одного домена
        per_base = defaultdict(set)
        txt = Counter()
        for _, qn, _, qt in self.q:
            b = base_of(qn)
            if tunnel_like(qn):
                per_base[b].add(qn)
            if qt in (16, "TXT", "txt", 10, "NULL", "null"):
                txt[b] += 1
        for b, names in per_base.items():
            if len(names) >= 15:
                self._tunnel(b, len(names), "длинных уникальных поддоменов", sorted(names)[:3],
                             self._who(names))
        for b, n in txt.items():
            if n >= 60 and b not in NOISY_BASES and not b.endswith(SKIP_SUFFIX):
                self._tunnel(b, n, "TXT-запросов", [],
                             self._who([qn for _, qn, _, _ in self.q if base_of(qn) == b]))

    def _tunnel(self, base, n, what, sample, who=None):
        self.e.alert("critical", "dns", who or "(DNS)", f"tunnel:{base}",
                     "Передача данных через DNS",
                     f"{base}: {n} {what} за 5 минут",
                     [("critical", f"К домену {base} идёт поток запросов с длинными случайными "
                                   "поддоменами. Так через DNS выносят данные или управляют "
                                   "заражённой машиной (DNS-туннель): DNS обычно не блокируют."),
                      *([("info", "Примеры: " + ", ".join(s[:90] for s in sample))] if sample else []),
                      *([("serious", f"Спрашивала программа: {who}.")] if who else []),
                      ("info", "Если вы сами запускали dnscat/iodine или сканер DNS — это оно.")],
                     [], ctx={"domain": base})

    # -- соединения конкретной программы ----------------------------------------
    def check_flow(self, exe, name, info, ev, domain):
        """Вызывается из Engine._check для исходящих соединений. Возвращает тревогу или None."""
        rport, proto, ip = ev["rport"], ev["proto"], ev["raddr"]
        comm = info.get("comm") or name
        if comm in DNS_CLIENTS or name in DNS_CLIENTS:
            return None
        from .engine import BROWSERS
        if rport == 853:
            return ("warning", f"dot:{exe}", "DNS-over-TLS в обход системы",
                    f"{name} → {ip}:853",
                    [("warning", "Программа сама шифрует DNS-запросы и отправляет их мимо "
                                 "системного резолвера. Так делают и приватные приложения, "
                                 "и вредоносные — чтобы их запросы не было видно.")])
        if rport == 53 and not ip.startswith("127.") and ip != "::1":
            return ("warning", f"dns53:{exe}|{ip}", "DNS в обход системы",
                    f"{name} → {ip}:53 ({proto})",
                    [("warning", "Программа спрашивает DNS напрямую у сервера, минуя системный "
                                 "резолвер. Обычные программы так не делают; так делают "
                                 "сканеры (dig, subfinder…) и вредоносные программы.")])
        if rport == 443 and ip in DOH_IPS and name not in BROWSERS:
            return ("warning", f"doh:{exe}|{ip}", "DNS-over-HTTPS в обход системы",
                    f"{name} → {ip}:443",
                    [("warning", f"{ip} — публичный DoH-резолвер. Не браузер, который ходит к нему "
                                 "по HTTPS, скорее всего прячет свои DNS-запросы.")])
        if domain and name not in BROWSERS:
            s = dga_score(domain)
            if s >= 0.7:
                return ("warning", f"dgaflow:{exe}|{base_of(domain)}", "Случайное имя домена",
                        f"{name} → {domain}",
                        [("warning", f"Имя {base_of(domain)} похоже на сгенерированное "
                                     f"алгоритмом (оценка {s:.1f} из 1): так выглядят адреса "
                                     "серверов управления вредоносных программ.")])
        return None
