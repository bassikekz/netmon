//! Удалённый доступ к экрану: запущенные программы удалённого управления (AnyDesk,
//! TeamViewer, RustDesk, VNC, RDP …) и их порты, открытые в сеть.

/// (имя процесса или файла без пути и .exe, название программы)
const TOOLS: &[(&str, &str)] = &[
    ("anydesk", "AnyDesk"), ("teamviewer", "TeamViewer"), ("teamviewerd", "TeamViewer"),
    ("teamviewer_service", "TeamViewer"), ("rustdesk", "RustDesk"), ("x11vnc", "x11vnc (VNC)"),
    ("vino-server", "Vino (VNC)"), ("krfb", "KDE Desktop Sharing"), ("xrdp", "xrdp (RDP)"),
    ("xrdp-sesman", "xrdp (RDP)"), ("sunshine", "Sunshine"), ("parsecd", "Parsec"), ("parsec", "Parsec"),
    ("chrome-remote-desktop-host", "Chrome Remote Desktop"), ("remoting_me2me_host", "Chrome Remote Desktop"),
    ("remoting_host", "Chrome Remote Desktop"), ("meshagent", "MeshCentral"), ("xtightvnc", "TightVNC"),
    ("tightvncserver", "TightVNC"), ("xvnc", "VNC"), ("x0vncserver", "TigerVNC"), ("x0tigervncserver", "TigerVNC"),
    ("tigervncserver", "TigerVNC"), ("winvnc", "VNC"), ("tvnserver", "TightVNC"), ("vncserver", "VNC"),
    ("vncserver-x11", "RealVNC"), ("vncserver-x11-serviced", "RealVNC"), ("dwagent", "DWService"),
    ("dwagsvc", "DWService"), ("screenconnect.clientservice", "ScreenConnect"), ("screenconnect", "ScreenConnect"),
    ("connectwisecontrol.client", "ScreenConnect"), ("splashtop-streamer", "Splashtop"), ("srservice", "Splashtop"),
    ("nxserver", "NoMachine"), ("nxnode", "NoMachine"), ("nxd", "NoMachine"), ("ammyy_admin", "Ammyy Admin"),
    ("aa_v3", "Ammyy Admin"), ("supremo", "Supremo"), ("supremoservice", "Supremo"), ("ateraagent", "Atera"),
    ("tacticalrmm", "Tactical RMM"), ("action1_agent", "Action1"), ("zohoassist", "Zoho Assist"),
    ("remotepc", "RemotePC"), ("getscreen", "Getscreen"), ("aeroadmin", "AeroAdmin"), ("litemanager", "LiteManager"),
    ("romserver", "LiteManager"), ("rutserv", "Remote Utilities"), ("rfusclient", "Remote Utilities"),
    ("gnome-remote-desktop-daemon", "Удалённый рабочий стол GNOME"), ("grdctl", "Удалённый рабочий стол GNOME"),
];

/// Порты удалённого доступа (если слушают не только на этом компьютере).
pub fn port_name(p: u16) -> Option<&'static str> {
    Some(match p {
        3389 => "RDP",
        5900..=5910 => "VNC",
        5938 => "TeamViewer",
        6568 | 7070 => "AnyDesk",
        21115..=21119 => "RustDesk",
        4000 => "NoMachine",
        47984 | 47989 | 47990 | 48010 => "Sunshine",
        _ => return None,
    })
}

/// Название программы удалённого доступа по имени процесса или пути.
pub fn tool_of(comm: &str, exe: Option<&str>, args: &[String]) -> Option<&'static str> {
    let norm = |s: &str| {
        let b = s.rsplit(['/', '\\']).next().unwrap_or(s).to_ascii_lowercase();
        b.strip_suffix(".exe").map(String::from).unwrap_or(b)
    };
    let names = [Some(norm(comm)), exe.map(norm)];
    for n in names.iter().flatten() {
        // comm в Linux обрезается до 15 символов
        if let Some((_, t)) = TOOLS.iter().find(|(k, _)| n == k || (n.len() == 15 && k.starts_with(n.as_str()))) {
            // системная служба GNOME запущена всегда и ждёт входа по RDP — важен только открытый порт
            if n.starts_with("gnome-remote-de") && args.iter().any(|a| a == "--system") {
                return None;
            }
            return Some(t);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools() {
        assert_eq!(tool_of("anydesk", Some("/usr/bin/anydesk"), &[]), Some("AnyDesk"));
        assert_eq!(tool_of("TeamViewer.exe", None, &[]), Some("TeamViewer"));
        // comm обрезается до 15 символов
        assert_eq!(tool_of("gnome-remote-de", Some("/usr/libexec/gnome-remote-desktop-daemon"),
            &["/usr/libexec/gnome-remote-desktop-daemon".into(), "--system".into()]), None);
        assert_eq!(tool_of("gnome-remote-de", Some("/usr/libexec/gnome-remote-desktop-daemon"), &[]),
            Some("Удалённый рабочий стол GNOME"));
        assert_eq!(tool_of("bash", Some("/usr/bin/bash"), &[]), None);
        assert_eq!(tool_of("levelup", None, &[]), None);
        assert_eq!(port_name(5901), Some("VNC"));
        assert_eq!(port_name(22), None);
    }
}
