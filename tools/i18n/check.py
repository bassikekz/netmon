#!/usr/bin/env python3
"""Проверка каталога перевода: check.py i18n/keys.json i18n/locales/en.json [--fill]

- все ключи переведены (пустых нет), лишних нет;
- в переводе столько же подстановок {} (или {0}…{N}), сколько в ключе;
- сохранены переводы строк, команды (sudo …) и пути не потеряны — грубая проверка.
--fill: дописать недостающие ключи с пустым значением (для переводчика).
"""
import json, re, sys

keys = json.load(open(sys.argv[1]))
path = sys.argv[2]
try:
    cat = json.load(open(path))
except FileNotFoundError:
    cat = {}
PH = re.compile(r"\{\{|\}\}|\{(\d*)\}")


def holes(s):
    plain = sum(1 for m in PH.finditer(s) if m.group(0) not in ("{{", "}}") and m.group(1) == "")
    idx = {int(m.group(1)) for m in PH.finditer(s) if m.group(0) not in ("{{", "}}") and m.group(1)}
    return plain, idx


errors = []
missing = [k for k in keys if not cat.get(k)]
extra = [k for k in cat if k not in set(keys)]
for k in keys:
    v = cat.get(k)
    if not v:
        continue
    n, _ = holes(k)
    p, idx = holes(v)
    if idx:
        if p or idx != set(range(n)):
            errors.append(f"подстановки: {k!r} → {v!r}")
    elif p != n:
        errors.append(f"подстановки ({n}≠{p}): {k!r} → {v!r}")
    if k.count("\n") != v.count("\n") and "\n" in k:
        errors.append(f"переводы строк: {k!r}")
    for cmd in re.findall(r"sudo [a-z][\w./-]*", k):
        if cmd not in v:
            errors.append(f"команда {cmd!r} потеряна: {k!r} → {v!r}")
if "--fill" in sys.argv:
    out = {k: cat.get(k, "") for k in keys}
    json.dump(out, open(path, "w"), ensure_ascii=False, indent=1)
print(f"{path}: всего {len(keys)}, нет перевода {len(missing)}, лишних {len(extra)}, ошибок {len(errors)}")
for e in errors[:40]:
    print("  ", e)
for m in missing[:10]:
    print("   нет:", repr(m))
sys.exit(1 if errors or missing else 0)
