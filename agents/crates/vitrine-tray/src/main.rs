#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        let code = vitrine_tray::ui_win::run_tray_main();
        std::process::exit(code);
    }

    #[cfg(not(windows))]
    {
        eprintln!("vitrine-tray-template is a Windows-only GUI binary.");
        std::process::exit(1);
    }
}
