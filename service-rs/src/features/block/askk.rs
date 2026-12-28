//! Режим «спрашивать». В прежней службе было два уровня:
//!  1) в ядре — пробы bpftrace на connect()/sendto() отклоняли соединение новой программы ещё
//!     до первого пакета (карты @ask_on/@ask_ok меняла bpftool);
//!  2) обычный — новая программа сразу переносится в cgroup без сети, первое соединение
//!     обрывается.
//! Служба на Rust пользуется только встроенными средствами системы: компилятора eBPF и
//! bpftool нет, поэтому уровень (1) не перенесён. Уровень (2) работает (mod.rs, amend_alert):
//! на Linux — cgroup + nftables + SOCK_DESTROY, на Windows — правило брандмауэра.

use serde_json::{json, Value};

pub const MODES: &[&str] = &["off", "unpackaged", "all"];

#[cfg(target_os = "linux")]
const WHY: &str = "в службе на Rust нет eBPF-проб (bpftrace): соединение не отклоняется заранее — новая программа \
    отключается от сети через cgroup сразу после первого соединения, оно обрывается";
#[cfg(windows)]
const WHY: &str = "в Windows пока нет: новая программа отключается от сети правилом брандмауэра после первого соединения";

/// Поле ask_kernel сводки (форма как у прежней службы).
pub fn status() -> Value {
    json!({"on": false, "error": crate::l10n::tl(WHY), "allowed": 0, "available": false})
}
