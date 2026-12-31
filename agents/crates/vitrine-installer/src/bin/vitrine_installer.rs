#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = vitrine_installer::run_entry(false, &args);
    std::process::exit(code);
}
