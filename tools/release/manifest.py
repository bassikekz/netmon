#!/usr/bin/env python3
"""Манифест релиза latest.json для самообновления netmon.

  manifest.py DIST REPO TAG [NOTES_FILE]

В DIST лежат файлы вида netmon-svc-linux-x86_64.gz, netmon-gpui-windows-x86_64.exe.gz.
sha256 считается по распакованному файлу (его и проверяет служба после распаковки).
Подпись делает sign.sh — служба принимает манифест только с верной подписью.
"""
import gzip, hashlib, json, pathlib, re, sys

dist, repo, tag = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
notes = pathlib.Path(sys.argv[4]).read_text()[:4000] if len(sys.argv) > 4 else ""
files = {}
for f in sorted(dist.glob("netmon-*.gz")):
    m = re.fullmatch(r"(netmon-(?:svc|gpui|tray))-([a-z]+-[a-z0-9_]+)(?:\.exe)?\.gz", f.name)
    if not m:
        continue
    name, plat = m.groups()
    data = gzip.decompress(f.read_bytes())
    files.setdefault(plat, {})[name] = {
        "url": f"https://github.com/{repo}/releases/download/{tag}/{f.name}",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }
for plat, v in files.items():
    if "netmon-svc" not in v:
        sys.exit(f"нет netmon-svc для {plat}")
out = {"version": tag.removeprefix("v"), "tag": tag, "notes": notes, "files": files}
(dist / "latest.json").write_text(json.dumps(out, ensure_ascii=False, indent=1))
print(json.dumps({p: sorted(v) for p, v in files.items()}, ensure_ascii=False))
