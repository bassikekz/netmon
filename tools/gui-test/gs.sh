#!/bin/bash
# Изолированный сеанс GNOME (headless Wayland) для проверки окна netmon и значка у часов.
# Свой D-Bus, свои настройки и папки — уведомления и окна НЕ попадают на рабочий стол
# пользователя, а снимки делаются только внутри этого сеанса.
#
#   gs.sh start                 запустить сеанс (1400×900)
#   gs.sh stop                  остановить сеанс и всё, что в нём запущено
#   gs.sh eval 'JS'             выполнить JS в gnome-shell (Shell.Eval)
#   gs.sh app URL TOKEN [ВКЛАДКА]  запустить окно netmon-gpui против службы URL с токеном из файла TOKEN
#   gs.sh tray URL TOKEN        запустить значок netmon-tray
#   gs.sh win                   прямоугольник окна netmon: x y w h
#   gs.sh shot FILE.png         снимок ТОЛЬКО окна netmon
#   gs.sh panel FILE.png        снимок правой части верхней панели (значок у часов)
#   gs.sh click X Y [пауза]     клик в координатах окна
#   gs.sh notes                 уведомления в сеансе (заголовок / текст [кнопки])
#   gs.sh env                   переменные окружения сеанса (для своих команд)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
G=${NETMON_GS_DIR:-${TMPDIR:-/tmp}/netmon-gs-$(id -un)}
DISP=wl-netmon-test
mkdir -p "$G"/{rt,cfg/glib-2.0/settings,data/gnome-shell/extensions/nmtest@local,cache}
chmod 700 "$G/rt"

senv() {
  export XDG_RUNTIME_DIR=$G/rt XDG_CONFIG_HOME=$G/cfg XDG_DATA_HOME=$G/data XDG_CACHE_HOME=$G/cache GSETTINGS_BACKEND=keyfile
  [ -f "$G/bus" ] && export DBUS_SESSION_BUS_ADDRESS=$(cat "$G/bus")
}

ev() { senv; gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell --method org.gnome.Shell.Eval "$1"; }

case "${1:-}" in
start)
  # расширение, которое разрешает Shell.Eval (только в этом сеансе)
  cat > "$G/data/gnome-shell/extensions/nmtest@local/extension.js" <<'EOF'
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
export default class NmTest extends Extension {
    enable() { global.context.unsafe_mode = true; }
    disable() {}
}
EOF
  echo '{"uuid": "nmtest@local", "name": "nmtest", "description": "test helper", "shell-version": ["46", "47", "48"]}' \
    > "$G/data/gnome-shell/extensions/nmtest@local/metadata.json"
  cat > "$G/cfg/glib-2.0/settings/keyfile" <<'EOF'
[org/gnome/shell]
enabled-extensions=['nmtest@local', 'ubuntu-appindicators@ubuntu.com']
disabled-extensions=['ding@rastersoft.com', 'ubuntu-dock@ubuntu.com', 'tiling-assistant@ubuntu.com']
disable-user-extensions=false
welcome-dialog-last-shown-version='99'
[org/gnome/desktop/notifications]
show-banners=false
EOF
  cat > "$G/session.sh" <<EOF
#!/bin/bash
export XDG_RUNTIME_DIR=$G/rt XDG_CONFIG_HOME=$G/cfg XDG_DATA_HOME=$G/data XDG_CACHE_HOME=$G/cache GSETTINGS_BACKEND=keyfile
echo "\$DBUS_SESSION_BUS_ADDRESS" > $G/bus
exec gnome-shell --headless --wayland --no-x11 --virtual-monitor 1400x900 --wayland-display=$DISP
EOF
  chmod +x "$G/session.sh"
  setsid dbus-run-session -- "$G/session.sh" > "$G/shell.log" 2>&1 < /dev/null &
  for _ in $(seq 20); do sleep 1; ev '1' 2>/dev/null | grep -q true && break; done
  ev 'Main.overview.hide(); 1' > /dev/null && echo "сеанс запущен: $G" || { echo "сеанс не поднялся, см. $G/shell.log"; exit 1; }
  ;;
stop)
  pkill -f "netmon-gpui.*--open" -U "$(id -u)" 2>/dev/null
  pkill -f "wayland-display=$DISP"; rm -f "$G/bus"; echo "остановлен"
  ;;
eval) ev "$2" ;;
env) senv; env | grep -E '^(XDG_|DBUS_SESSION|GSETTINGS)'; echo "WAYLAND_DISPLAY=$DISP" ;;
app)
  senv; pkill -f "$ROOT/desktop-gpui/target/release/netmon-gpui" ; sleep 0.5
  WAYLAND_DISPLAY=$DISP NETMON_URL=$2 NETMON_TOKEN_FILE=$3 setsid "$ROOT/desktop-gpui/target/release/netmon-gpui" --open "${4:-overview}" \
    > "$G/app.log" 2>&1 < /dev/null &
  sleep 5; ev 'Main.overview.hide(); 1' > /dev/null
  ;;
tray)
  senv; pkill -f "$ROOT/tray-rs/target/release/netmon-tray"; sleep 0.3
  NETMON_URL=$2 NETMON_TOKEN_FILE=$3 NETMON_DEBUG=1 setsid "$ROOT/tray-rs/target/release/netmon-tray" > "$G/tray.log" 2>&1 < /dev/null &
  sleep 4; cat "$G/tray.log"
  ;;
win)
  ev "(() => { const w = global.get_window_actors().map(a => a.meta_window).find(w => (w.get_title()||'').startsWith('netmon')); if (!w) return ''; const r = w.get_frame_rect(); return [r.x, r.y, r.width, r.height].join(' '); })()" \
    | sed -E "s/^\(true, .(.*).\)$/\1/" | tr -d "\"'"
  ;;
shot|panel)
  if [ "$1" = shot ]; then read -r X Y W H < <("$0" win); [ -z "${W:-}" ] && { echo "нет окна netmon"; exit 1; }
  else X=1000; Y=0; W=400; H=32; fi
  senv; gdbus call --session --dest org.gnome.Shell.Screenshot --object-path /org/gnome/Shell/Screenshot \
    --method org.gnome.Shell.Screenshot.ScreenshotArea "$X" "$Y" "$W" "$H" false "$(realpath -m "$2")" > /dev/null && echo "$2"
  ;;
click)
  read -r WX WY _ _ < <("$0" win)
  AX=$((WX + $2)); AY=$((WY + $3))
  ev "(() => { const Clutter = imports.gi.Clutter, GLib = imports.gi.GLib; const seat = Clutter.get_default_backend().get_default_seat(); global._vp = global._vp || seat.create_virtual_device(Clutter.InputDeviceType.POINTER_DEVICE); global._vp.notify_absolute_motion(GLib.get_monotonic_time(), $AX, $AY); return 'ok'; })()" > /dev/null
  sleep 0.3
  ev "(() => { const Clutter = imports.gi.Clutter, GLib = imports.gi.GLib; global._vp.notify_button(GLib.get_monotonic_time(), Clutter.BUTTON_PRIMARY, Clutter.ButtonState.PRESSED); return 'ok'; })()" > /dev/null
  sleep 0.08
  ev "(() => { const Clutter = imports.gi.Clutter, GLib = imports.gi.GLib; global._vp.notify_button(GLib.get_monotonic_time(), Clutter.BUTTON_PRIMARY, Clutter.ButtonState.RELEASED); return 'ok'; })()" > /dev/null
  sleep "${4:-2}"
  ;;
notes)
  ev "Main.messageTray.getSources().map(s=>s.title+': '+s.notifications.map(n=>n.title+' / '+n.body.slice(0,100)+' ['+n.actions.map(a=>a.label).join(', ')+']').join(' | ')).join(' ;; ')"
  ;;
*) sed -n 2,19p "$0"; exit 2 ;;
esac
