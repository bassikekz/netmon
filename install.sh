#!/bin/sh
# Установка/обновление netmon в /opt/netmon (владелец root — код службы нельзя подменить
# из-под обычного пользователя). Повторный запуск обновляет программы, профили и данные не трогает.
#   sudo ./install.sh
# Из исходников — собирает (нужен Rust у пользователя); из архива релиза (есть bin/) — ставит готовое.
# Сборки из релизов дальше обновляются сами (подписанные обновления с GitHub).
# Всё на Rust: служба netmon-svc, окно netmon-gpui, значок у часов netmon-tray.
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
DST=/opt/netmon
[ "$(id -u)" = 0 ] || { echo "Нужен root: sudo ./install.sh"; exit 1; }
[ "$SRC" = "$DST" ] && { echo "Запускайте из папки с исходниками, а не из $DST"; exit 1; }
USER_NAME=${SUDO_USER:-${PKEXEC_UID:+$(getent passwd "$PKEXEC_UID" | cut -d: -f1)}}
[ -n "$USER_NAME" ] || { echo "Запускайте через sudo от своего пользователя"; exit 1; }
USER_HOME=$(getent passwd "$USER_NAME" | cut -d: -f6)

if [ -x "$SRC/bin/netmon-svc" ]; then
  # архив релиза с GitHub: программы уже собраны
  SVC="$SRC/bin/netmon-svc"; GUI="$SRC/bin/netmon-gpui"; TRAY="$SRC/bin/netmon-tray"
else
CARGO="$USER_HOME/.cargo/bin/cargo"
[ -x "$CARGO" ] || { echo "Нужен Rust (cargo) у пользователя $USER_NAME: https://rustup.rs"; exit 1; }

# сборка — от пользователя (у root нет его ~/.cargo)
build() {
  echo "Сборка $1 (первый раз — несколько минут)…"
  runuser -u "$USER_NAME" -- env HOME="$USER_HOME" PATH="$USER_HOME/.cargo/bin:$PATH" \
    sh -c "cd '$SRC/$1' && cargo build --release -q"
}
build service-rs
build desktop-gpui
build tray-rs
SVC="$SRC/service-rs/target/release/netmon-svc"
GUI="$SRC/desktop-gpui/target/release/netmon-gpui"
TRAY="$SRC/tray-rs/target/release/netmon-tray"
fi

systemctl stop netmon 2>/dev/null || true
mkdir -p "$DST/bin"
put() { install -m 755 "$1" "$2.new" && mv -f "$2.new" "$2"; }
put "$SVC" "$DST/bin/netmon-svc"
put "$GUI" "$DST/netmon-gpui"
put "$TRAY" "$DST/netmon-tray"
cp -a "$SRC/README.md" "$DST/"
# профили и данные — только при первой установке
for f in profile.yaml profile_exec.yaml profile_files.yaml profile_kernel.yaml; do
  if [ -f "$SRC/$f" ] && [ ! -f "$DST/$f" ]; then cp -a "$SRC/$f" "$DST/"; fi
done
if [ -d "$SRC/data" ] && [ ! -d "$DST/data" ]; then cp -a "$SRC/data" "$DST/"; fi
# прежняя служба на Python больше не нужна (база, профили и настройки остаются)
rm -rf "$DST/netmonlib" "$DST/netmon.py" "$DST/netmon_desktop.py" "$DST/venv" "$DST/netmon-python.service.bak"
chown -R root:root "$DST"
chmod -R go-w "$DST"
[ -d "$DST/data" ] && chmod 700 "$DST/data"

"$DST/bin/netmon-svc" install --user "$USER_NAME"
ln -sf "$DST/bin/netmon-svc" /usr/local/bin/netmon-svc

# значок у часов и пункт меню — от пользователя
runuser -u "$USER_NAME" -- env HOME="$USER_HOME" "$DST/netmon-tray" --install || true
pkill -u "$USER_NAME" -f "netmon_desktop.py" 2>/dev/null || true
sleep 3
systemctl --no-pager --lines=0 status netmon | head -4
echo
echo "Окно: netmon в меню приложений (или $DST/netmon-gpui)."
echo "Значок у часов без перезахода: $DST/netmon-tray &"
echo "Проверка: sudo netmon-svc selftest"
