"""Имя сайта из начала TLS-соединения (SNI) — для любой программы, даже при DoH и прямом IP.

Сырой пакетный сокет (AF_PACKET) с фильтром в ядре (classic BPF): в Python попадают только
  * TCP-сегменты, начинающиеся с TLS ClientHello (16 03 xx .. .. 01) — на любом порту;
  * UDP-пакеты QUIC v1 Initial (длинный заголовок, версия 1).
Остальной трафик фильтр отбрасывает в ядре, поэтому загрузка при скачивании гигабайт не растёт.

QUIC Initial шифруется ключом, выводимым из DCID по RFC 9001 — его можно расшифровать
(это не взлом: ключ публичный по стандарту). Chrome дробит ClientHello на куски CRYPTO
в случайном порядке и по двум пакетам — собираем по смещениям.

Исходящие пакеты отличаются от входящих (PACKET_OUTGOING); на lo не смотрим.
"""
import ctypes
import hashlib
import hmac
import ipaddress
import socket
import struct
import threading
import time

ETH_P_ALL = 0x0003
SOL_SOCKET = 1
SO_ATTACH_FILTER = 26
SKF_AD_OFF = -0x1000
SKF_AD_PROTOCOL = 0
SKF_AD_PKTTYPE = 4
SKF_AD_IFINDEX = 8
PACKET_OUTGOING = 4

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


# ---------------------------------------------------------------- classic BPF
def _ins(code, jt, jf, k):
    return (code, jt, jf, k & 0xffffffff)


def build_filter():
    """Программа cBPF. Смещения — от сетевого заголовка (SOCK_DGRAM)."""
    LD_W_ABS, LD_H_ABS, LD_B_ABS = 0x20, 0x28, 0x30
    LD_B_IND, LD_W_IND = 0x50, 0x40
    LDX_MSH = 0xb1
    JEQ, JSET = 0x15, 0x45
    RSH, AND, ADD, ADD_X = 0x74, 0x54, 0x04, 0x0c
    TAX = 0x07
    RET = 0x06
    prog, labels, fix = [], {}, []

    def op(code, k=0):
        prog.append([code, 0, 0, k])

    def jmp(code, k, t, f):
        fix.append((len(prog), t, f))
        prog.append([code, 0, 0, k])

    def label(n):
        labels[n] = len(prog)

    def tcp_tail():                                  # X = начало TCP-данных
        op(LD_B_IND, 0)
        jmp(JEQ, 0x16, None, "drop")
        op(LD_B_IND, 1)
        jmp(JEQ, 3, None, "drop")
        op(LD_B_IND, 5)
        jmp(JEQ, 1, "accept", "drop")

    op(LD_W_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE)
    jmp(JEQ, PACKET_OUTGOING, None, "drop")
    op(LD_W_ABS, SKF_AD_OFF + SKF_AD_IFINDEX)
    jmp(JEQ, 1, "drop", None)                       # lo
    op(LD_W_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL)
    jmp(JEQ, 0x0800, None, "v6")
    # --- IPv4
    op(LD_H_ABS, 6)
    jmp(JSET, 0x1fff, "drop", None)                 # фрагмент
    op(LDX_MSH, 0)                                  # X = длина IP-заголовка
    op(LD_B_ABS, 9)
    jmp(JEQ, 17, "udp", None)
    jmp(JEQ, 6, None, "drop")
    op(LD_B_IND, 12)                                # data offset TCP
    op(RSH, 2)
    op(AND, 0x3c)
    op(ADD_X)                                       # A += X
    op(TAX)
    tcp_tail()
    # --- IPv6 (без заголовков расширения)
    label("v6")
    jmp(JEQ, 0x86dd, None, "drop")
    op(0x01, 40)                                    # LDX #40
    op(LD_B_ABS, 6)
    jmp(JEQ, 17, "udp", None)
    jmp(JEQ, 6, None, "drop")
    op(LD_B_ABS, 40 + 12)
    op(RSH, 2)
    op(AND, 0x3c)
    op(ADD, 40)
    op(TAX)
    tcp_tail()
    # --- UDP: X = смещение UDP-заголовка
    label("udp")
    op(LD_B_IND, 8)                                 # первый байт QUIC
    op(AND, 0xb0)                                   # long header + тип пакета
    jmp(JEQ, 0x80, None, "drop")                    # 1.00 xxxx → Initial
    op(LD_W_IND, 9)
    jmp(JEQ, 1, "accept", "drop")                   # версия 1
    label("accept")
    op(RET, 0x10000)
    label("drop")
    op(RET, 0)

    for i, t, f in fix:
        prog[i][1] = 0 if t is None else labels[t] - i - 1
        prog[i][2] = 0 if f is None else labels[f] - i - 1
        assert 0 <= prog[i][1] < 256 and 0 <= prog[i][2] < 256
    return [(c, t, f, k & 0xffffffff) for c, t, f, k in prog]


# ---------------------------------------------------------------- TLS ClientHello
def _vec(b, i, n):
    ln = int.from_bytes(b[i:i + n], "big")
    return b[i + n:i + n + ln], i + n + ln


def parse_client_hello(hs):
    """hs — сообщение Handshake (тип 1, длина 3 байта, тело). Возвращает (sni, alpn) —
    обрезанное сообщение тоже разбирается, сколько есть."""
    if len(hs) < 4 or hs[0] != 1:
        return None, None
    b = hs[4:]
    try:
        i = 2 + 32
        _, i = _vec(b, i, 1)          # session id
        _, i = _vec(b, i, 2)          # cipher suites
        _, i = _vec(b, i, 1)          # compression
        ext_len = int.from_bytes(b[i:i + 2], "big")
        i += 2
        end = min(len(b), i + ext_len)
        sni = alpn = None
        while i + 4 <= end:
            et = int.from_bytes(b[i:i + 2], "big")
            el = int.from_bytes(b[i + 2:i + 4], "big")
            body = b[i + 4:i + 4 + el]
            i += 4 + el
            if len(body) < el:
                break
            if et == 0 and len(body) > 5:
                lst, _ = _vec(body, 0, 2)
                j = 0
                while j + 3 <= len(lst):
                    nt = lst[j]
                    name, j = _vec(lst, j + 1, 2)
                    if nt == 0 and name:
                        sni = name.decode("ascii", "replace").lower().rstrip(".")
                        break
            elif et == 16 and len(body) > 2:
                lst, _ = _vec(body, 0, 2)
                j, protos = 0, []
                while j < len(lst):
                    p, j = _vec(lst, j, 1)
                    protos.append(p.decode("ascii", "replace"))
                alpn = ",".join(protos[:4])
        return sni, alpn
    except (IndexError, ValueError):
        return None, None


# ---------------------------------------------------------------- QUIC Initial
def _hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret, label, length):
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    out, t, n = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([n]), hashlib.sha256).digest()
        out += t
        n += 1
    return out[:length]


def _varint(b, i):
    v = b[i]
    n = 1 << (v >> 6)
    x = v & 0x3f
    for k in range(1, n):
        x = (x << 8) | b[i + k]
    return x, i + n


_AES = None


def _aes():
    global _AES
    if _AES is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            _AES = (Cipher, algorithms, modes, AESGCM)
        except ImportError:
            _AES = False
    return _AES


def quic_initial_crypto(pkt):
    """Расшифровать QUIC v1 Initial клиента. Возвращает (dcid, [(offset, data), ...]) или None.
    Пакет может содержать несколько склеенных QUIC-пакетов — берём первый (Initial)."""
    lib = _aes()
    if not lib:
        return None
    Cipher, algorithms, modes, AESGCM = lib
    try:
        if pkt[0] & 0xb0 != 0x80 or pkt[1:5] != b"\x00\x00\x00\x01":
            return None
        i = 5
        dl = pkt[i]
        dcid = pkt[i + 1:i + 1 + dl]
        i += 1 + dl
        sl = pkt[i]
        i += 1 + sl
        tok_len, i = _varint(pkt, i)
        i += tok_len
        length, i = _varint(pkt, i)
        pn_off = i
        initial = _hkdf_extract(QUIC_V1_SALT, dcid)
        cs = _hkdf_expand_label(initial, b"client in", 32)
        key = _hkdf_expand_label(cs, b"quic key", 16)
        iv = _hkdf_expand_label(cs, b"quic iv", 12)
        hp = _hkdf_expand_label(cs, b"quic hp", 16)
        sample = pkt[pn_off + 4:pn_off + 20]
        if len(sample) < 16:
            return None
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()
        first = pkt[0] ^ (mask[0] & 0x0f)
        pn_len = (first & 0x03) + 1
        pn_bytes = bytes(pkt[pn_off + k] ^ mask[1 + k] for k in range(pn_len))
        header = bytes([first]) + bytes(pkt[1:pn_off]) + pn_bytes
        pn = int.from_bytes(pn_bytes, "big")
        nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
        ct = bytes(pkt[pn_off + pn_len:pn_off + length])
        plain = AESGCM(key).decrypt(nonce, ct, header)
    except Exception:
        return None
    frames, j = [], 0
    try:
        while j < len(plain):
            t = plain[j]
            if t == 0x00 or t == 0x01:              # PADDING, PING
                j += 1
            elif t == 0x06:                         # CRYPTO
                off, j = _varint(plain, j + 1)
                ln, j = _varint(plain, j)
                frames.append((off, plain[j:j + ln]))
                j += ln
            elif t in (0x02, 0x03):                 # ACK
                _, j = _varint(plain, j + 1)
                _, j = _varint(plain, j)
                cnt, j = _varint(plain, j)
                _, j = _varint(plain, j)
                for _ in range(cnt * 2):
                    _, j = _varint(plain, j)
                if t == 0x03:
                    for _ in range(3):
                        _, j = _varint(plain, j)
            else:
                break
    except IndexError:
        pass
    return bytes(dcid), frames


def _enc_varint(x):
    if x < 64:
        return bytes([x])
    if x < 16384:
        return struct.pack("!H", 0x4000 | x)
    return struct.pack("!I", 0x80000000 | x)


def build_test_initial(sni):
    """QUIC v1 Initial с ClientHello для selftest (шифруется так же, как у браузера)."""
    import os as _os
    import ssl
    lib = _aes()
    if not lib:
        return None
    Cipher, algorithms, modes, AESGCM = lib
    ctx = ssl.create_default_context()
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(i, o, server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hs = o.read()[5:]
    dcid = _os.urandom(8)
    payload = b"\x06" + _enc_varint(0) + _enc_varint(len(hs)) + hs
    payload += b"\x00" * max(0, 1150 - len(payload))
    cs = _hkdf_expand_label(_hkdf_extract(QUIC_V1_SALT, dcid), b"client in", 32)
    key, iv, hp = (_hkdf_expand_label(cs, b"quic key", 16), _hkdf_expand_label(cs, b"quic iv", 12),
                   _hkdf_expand_label(cs, b"quic hp", 16))
    pnb = b"\x00\x00\x00\x00"
    hdr = bytes([0xc3]) + b"\x00\x00\x00\x01" + bytes([len(dcid)]) + dcid + b"\x00" + \
        _enc_varint(0) + _enc_varint(len(pnb) + len(payload) + 16) + pnb
    ct = AESGCM(key).encrypt(iv, payload, hdr)
    pn_off = len(hdr) - 4
    sample = ct[:16]
    e = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = e.update(sample) + e.finalize()
    h = bytearray(hdr)
    h[0] ^= mask[0] & 0x0f
    for k in range(4):
        h[pn_off + k] ^= mask[1 + k]
    return bytes(h) + ct


# ---------------------------------------------------------------- сокет
class SniWatch:
    def __init__(self, on_sni):
        """on_sni(proto, lport, raddr, rport, sni, alpn)."""
        self.on_sni = on_sni
        self.lock = threading.Lock()
        self.flows = {}         # (proto, lport, raddr, rport) -> (sni, alpn, ts)
        self.quic = {}          # dcid -> {"ts", "chunks": {off: data}, "tuple"}
        self.active = False
        self.error = None
        self.count = 0

    def start(self):
        threading.Thread(target=self._run, daemon=True, name="sni").start()

    def get(self, proto, lport, raddr, rport):
        with self.lock:
            r = self.flows.get((proto, int(lport), raddr, int(rport)))
        return r

    def _run(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
            prog = build_filter()
            arr = (ctypes.c_ubyte * (8 * len(prog)))()
            buf = b"".join(struct.pack("HBBI", *p) for p in prog)
            ctypes.memmove(arr, buf, len(buf))
            fprog = struct.pack("HL", len(prog), ctypes.addressof(arr))
            s.setsockopt(SOL_SOCKET, SO_ATTACH_FILTER, fprog)
            # пакеты, пришедшие до установки фильтра
            s.setblocking(False)
            try:
                while True:
                    s.recv(65535)
            except BlockingIOError:
                pass
            s.setblocking(True)
        except Exception as ex:
            self.error = f"нужен root: {ex}" if isinstance(ex, PermissionError) else str(ex)
            return
        self.active = True
        if not _aes():
            self.error = "QUIC не разбирается: нет python3-cryptography"
        last_sweep = time.time()
        while True:
            try:
                data, addr = s.recvfrom(65535)
            except OSError:
                time.sleep(1)
                continue
            try:
                self._packet(data, addr[1])
            except Exception as ex:      # разбор чужих пакетов не должен ронять поток
                self.error = f"разбор: {ex!r}"
            now = time.time()
            if now - last_sweep > 30:
                last_sweep = now
                self._sweep(now)

    def _sweep(self, now):
        with self.lock:
            for k in [k for k, v in self.flows.items() if now - v[2] > 3600]:
                del self.flows[k]
            for k in [k for k, v in self.quic.items() if now - v["ts"] > 10]:
                del self.quic[k]

    def _packet(self, data, ethertype):
        v = data[0] >> 4
        if v == 4:
            ihl = (data[0] & 0x0f) * 4
            proto = data[9]
            dst = str(ipaddress.IPv4Address(data[16:20]))
            l4 = data[ihl:]
        elif v == 6:
            proto = data[6]
            dst = str(ipaddress.IPv6Address(data[24:40]))
            l4 = data[40:]
        else:
            return
        sport, dport = struct.unpack(">HH", l4[:4])
        if proto == 6:
            off = (l4[12] >> 4) * 4
            payload = l4[off:]
            # TLS record: 16 03 0x len(2); handshake внутри
            sni, alpn = parse_client_hello(payload[5:])
            if sni:
                self._found("tcp", sport, dst, dport, sni, alpn)
        elif proto == 17:
            self._quic(sport, dst, dport, l4[8:])

    def _quic(self, sport, dst, dport, pkt):
        r = quic_initial_crypto(pkt)
        if not r:
            return
        dcid, frames = r
        now = time.time()
        with self.lock:
            st = self.quic.get(dcid)
            if not st:
                st = self.quic[dcid] = {"ts": now, "chunks": {}, "done": False}
            if st["done"]:
                return
            for off, d in frames:
                st["chunks"][off] = d
            # непрерывный кусок с нуля
            buf, pos = b"", 0
            for off in sorted(st["chunks"]):
                d = st["chunks"][off]
                if off > pos:
                    break
                if off + len(d) > pos:
                    buf += d[pos - off:]
                    pos = off + len(d)
        if len(buf) < 4:
            return
        sni, alpn = parse_client_hello(buf)
        need = 4 + int.from_bytes(buf[1:4], "big")
        if sni or len(buf) >= need:
            with self.lock:
                st["done"] = True
        if sni:
            self._found("udp", sport, dst, dport, sni, alpn or "h3")

    def _found(self, proto, lport, raddr, rport, sni, alpn):
        if raddr.startswith("::ffff:"):
            raddr = raddr[7:]
        with self.lock:
            self.flows[(proto, lport, raddr, rport)] = (sni, alpn, time.time())
            self.count += 1
        try:
            self.on_sni(proto, lport, raddr, rport, sni, alpn)
        except Exception as ex:
            print(f"! sni listener: {ex!r}", flush=True)

    def status(self):
        return {"active": self.active, "error": self.error, "seen": self.count,
                "quic": bool(_aes())}
