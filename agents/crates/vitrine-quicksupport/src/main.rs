#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        let code = vitrine_quicksupport::ui_win::run_quicksupport_main();
        std::process::exit(code);
    }

    #[cfg(not(windows))]
    {
        eprintln!("vitrine-quicksupport-template is a Windows-only GUI binary.");
        std::process::exit(1);
    }
}
