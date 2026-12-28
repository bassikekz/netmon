#!/usr/bin/env python3
"""Перевод исходников Rust на netmon-i18n.

  convert.py --apply ФАЙЛ.rs…    обернуть русские строки: "…" → tl("…"), format!("…{x}", …) → tr!("…{}", x, …)
  convert.py --extract ФАЙЛ.rs…  вывести JSON-список ключей (строки внутри tl(…) / tr!(…) и в const-таблицах)

Не трогает: комментарии, журналы (println!/eprintln!/panic!/expect/write!), образцы match (… =>),
const/static (их переводят там, где используют), строки, уже обёрнутые в t()/tr!().
"""
import json
import re
import sys

CYR = re.compile(r"[А-Яа-яЁё]")
SKIP_MACROS = ("println!", "eprintln!", "print!", "eprint!", "panic!", "unreachable!", "assert!", "assert_eq!",
               "debug_assert!", "write!", "writeln!", "log::", "concat!", "include_str!", "env!", "todo!")


TR, USE = "netmon_i18n::tr!", "use netmon_i18n::t as tl;"


def lex(src):
    """Токены: (kind, start, end). kind: str | rawstr | char | comment | other."""
    i, n = 0, len(src)
    out = []
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(("comment", i, j))
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(("comment", i, j))
            i = j
        elif c == "r" and re.match(r'r#*"', src[i:i + 10]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'r(#*)"', src[i:])
            hashes = m.group(1)
            end = src.find('"' + hashes, i + len(m.group(0)))
            j = end + 1 + len(hashes)
            out.append(("rawstr", i, j))
            i = j
        elif c == "b" and src.startswith('b"', i):
            j = i + 2
            while src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(("other", i, j + 1))
            i = j + 1
        elif c == '"':
            j = i + 1
            while src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(("str", i, j + 1))
            i = j + 1
        elif c == "'":
            # символ или время жизни
            m = re.match(r"'(\\u\{[0-9a-fA-F]+\}|\\.|[^\\'])'", src[i:])
            if m:
                out.append(("char", i, i + len(m.group(0))))
                i += len(m.group(0))
            else:
                out.append(("other", i, i + 1))
                i += 1
        else:
            out.append(("other", i, i + 1))
            i += 1
    return out


def unescape(body):
    """Содержимое строкового литерала Rust → настоящая строка."""
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        nx = body[i + 1]
        if nx == "\n":
            i += 2
            while i < len(body) and body[i] in " \t\n\r":
                i += 1
            continue
        if nx == "u":
            j = body.index("}", i)
            out.append(chr(int(body[i + 3:j], 16)))
            i = j + 1
            continue
        if nx == "x":
            out.append(chr(int(body[i + 2:i + 4], 16)))
            i += 4
            continue
        out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}[nx])
        i += 2
    return "".join(out)


def const_ranges(src, toks):
    """Диапазоны const/static-элементов (до ; на нулевой глубине)."""
    ranges = []
    code_mask = [True] * len(src)
    for k, a, b in toks:
        if k != "other":
            for x in range(a, b):
                code_mask[x] = False
    for m in re.finditer(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+[A-Z_][A-Z0-9_]*\s*:", src):
        if not code_mask[m.start() + len(m.group(0)) - 1]:
            continue
        depth, j = 0, m.end()
        while j < len(src):
            if code_mask[j]:
                ch = src[j]
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                elif ch == ";" and depth == 0:
                    break
            j += 1
        ranges.append((m.start(), j))
    return ranges


def prev_code(src, toks_idx, toks, k):
    """Текст кода перед токеном k (до 60 символов, без пробелов в конце)."""
    a = toks[k][1]
    return src[max(0, a - 80):a].rstrip()


def split_args(s):
    """Разбить список аргументов макроса по запятым верхнего уровня."""
    args, depth, cur, i = [], 0, [], 0
    toks = lex(s)
    for kind, a, b in toks:
        piece = s[a:b]
        if kind == "other":
            if piece in "([{":
                depth += 1
            elif piece in ")]}":
                depth -= 1
            elif piece == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
                continue
        cur.append(piece)
    if "".join(cur).strip():
        args.append("".join(cur).strip())
    return args


def find_close(src, toks, k):
    """Индекс токена закрывающей скобки для открывающей в токене k."""
    depth = 0
    for j in range(k, len(toks)):
        kind, a, b = toks[j]
        if kind != "other":
            continue
        ch = src[a]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return j
    return None


PH = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")


def convert_format(lit_body, args):
    """format!("…", args) → (новый литерал, список выражений) или None."""
    pos = [a for a in args if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=[^=]", a)]
    named = {}
    for a in args:
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=([^=].*)$", a, re.S)
        if m:
            named[m.group(1)] = m.group(2).strip()
    out_args, nxt = [], 0

    def repl(m):
        nonlocal nxt
        if m.group(0) in ("{{", "}}"):
            return m.group(0)
        inner = m.group(1)
        name, _, spec = inner.partition(":")
        if name == "":
            if nxt >= len(pos):
                raise ValueError("мало аргументов")
            expr = pos[nxt]
            nxt += 1
        elif name.isdigit():
            expr = pos[int(name)]
        else:
            expr = named.get(name, name)
        if spec:
            expr = 'format!("{:%s}", %s)' % (spec, expr)
        out_args.append(expr)
        return "{}"

    new = PH.sub(repl, lit_body)
    return new, out_args


def apply(path):
    src = open(path, encoding="utf-8").read()
    toks = lex(src)
    consts = const_ranges(src, toks)
    in_const = lambda p: any(a <= p < b for a, b in consts)
    edits = []  # (start, end, replacement)
    k = 0
    while k < len(toks):
        kind, a, b = toks[k]
        if kind not in ("str", "rawstr") or not CYR.search(src[a:b]) or in_const(a):
            k += 1
            continue
        before = src[max(0, a - 120):a]
        bs = before.rstrip()
        # уже обёрнуто
        if re.search(r"(?:\btl?\(|tr!\()\s*$", bs):
            k += 1
            continue
        # журналы и паники
        if any(re.search(re.escape(mac) + r"\s*\(\s*(?:[^()]*,\s*)?$", bs) for mac in SKIP_MACROS) or re.search(r"\.expect\(\s*$", bs):
            k += 1
            continue
        # образец match
        after = src[b:b + 40].lstrip()
        if after.startswith("=>") or (after.startswith("|") and not after.startswith("||")):
            k += 1
            continue
        m = re.search(r"format!\(\s*$", bs)
        if m and kind == "str":
            # найти открывающую скобку format!( и её пару
            open_pos = before.rfind("(") + (a - len(before))
            ko = next(j for j in range(k, -1, -1) if toks[j][1] == open_pos)
            kc = find_close(src, toks, ko)
            inner = src[b:toks[kc][1]]
            args = split_args(inner.lstrip(",")) if inner.strip().startswith(",") else []
            body = src[a + 1:b - 1]
            try:
                new_body, exprs = convert_format(body, args)
            except (ValueError, IndexError) as e:
                print(f"{path}:{src.count(chr(10), 0, a) + 1}: пропуск format! ({e})", file=sys.stderr)
                k += 1
                continue
            mac_start = src.rfind("format!", 0, a)
            rep = TR + '("%s"%s)' % (new_body, "".join(", " + e for e in exprs))
            edits.append((mac_start, toks[kc][2], rep))
            k = kc + 1
            continue
        if kind == "str":
            edits.append((a, b, "tl(%s)" % src[a:b]))
        k += 1
    if not edits:
        return 0
    for s0, e0, rep in sorted(edits, reverse=True):
        src = src[:s0] + rep + src[e0:]
    if USE not in src and re.search(r"(?<![A-Za-z_:])tl\(\"", src):
        # после внутренних атрибутов и документации модуля
        lines = src.split("\n")
        ins = 0
        for i, l in enumerate(lines):
            if l.startswith("//!") or l.startswith("#!["):
                ins = i + 1
            elif l.strip() and not l.startswith("//"):
                break
        lines.insert(ins, USE)
        src = "\n".join(lines)
    open(path, "w", encoding="utf-8").write(src)
    return len(edits)


def test_ranges(src, toks):
    """Модули `#[cfg(test)] mod tests { … }` (могут стоять посреди файла)."""
    strs = [(a, b) for k, a, b in toks if k in ("str", "rawstr", "char", "comment")]
    out = []
    for m in re.finditer(r"#\[cfg\(test\)\]\s*\n\s*mod \w+\s*\{", src):
        depth, i = 0, m.end() - 1
        while i < len(src):
            hit = next(((a, b) for a, b in strs if a <= i < b), None)
            if hit:
                i = hit[1]
                continue
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            if depth == 0:
                break
            i += 1
        out.append((m.start(), i + 1))
    return out


def extract(paths, every=False):
    """Ключи: обёрнутые строки и константы; every — все русские строки вне тестов и журналов
    (служба переводит и строки из переменных: `tl(&cat)`)."""
    keys = []
    seen = set()
    for p in paths:
        src = open(p, encoding="utf-8").read()
        toks = lex(src)
        consts = const_ranges(src, toks)
        tests = test_ranges(src, toks)
        for kind, a, b in toks:
            if kind != "str" or not CYR.search(src[a:b]) or any(x <= a < y for x, y in tests):
                continue
            before = src[max(0, a - 40):a].rstrip()
            wide = src[max(0, a - 120):a].rstrip()
            logged = any(re.search(re.escape(mac) + r"\s*\(\s*(?:[^()]*,\s*)?$", wide) for mac in SKIP_MACROS) or re.search(r"\.expect\(\s*$", wide)
            if re.search(r"(?:\btl?\(|tr!\()\s*$", before) or any(x <= a < y for x, y in consts) or (every and not logged):
                s = unescape(src[a + 1:b - 1])
                if s not in seen:
                    seen.add(s)
                    keys.append(s)
    return keys


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--svc" in args:  # служба: свой tl/tr! (в тестах без перевода)
        args.remove("--svc")
        TR, USE = "tr!", "use crate::l10n::tl;"
    mode, files = args[0], args[1:]
    if mode == "--apply":
        for f in files:
            n = apply(f)
            print(f"{f}: {n}", file=sys.stderr)
    else:
        every = mode == "--extract-all"
        print(json.dumps(extract(files, every), ensure_ascii=False, indent=0))
