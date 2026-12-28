//! Если не установлены libxkbcommon-dev / libxkbcommon-x11-dev, компоновщику не хватает
//! только ссылок libxkbcommon*.so — сами библиотеки (.so.0) в Ubuntu стоят всегда.
//! Создаём ссылки в OUT_DIR, чтобы собирать без sudo.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out = std::env::var("OUT_DIR").unwrap();
    let dirs = ["/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib"];
    let mut made = false;
    for lib in ["libxkbcommon", "libxkbcommon-x11"] {
        if dirs.iter().any(|d| Path::new(&format!("{d}/{lib}.so")).exists()) {
            continue;
        }
        if let Some(src) = dirs.iter().map(|d| format!("{d}/{lib}.so.0")).find(|p| Path::new(p).exists()) {
            let dst = format!("{out}/{lib}.so");
            let _ = std::fs::remove_file(&dst);
            #[cfg(unix)]
            std::os::unix::fs::symlink(&src, &dst).expect("symlink");
            made = true;
        }
    }
    if made {
        println!("cargo:rustc-link-search=native={out}");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
