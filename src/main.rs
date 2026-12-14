#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cleaner;
mod environment;
mod guard;
mod catalog;
mod inventory;
mod incremental;
mod fingerprints;
mod gui;
mod heuristics;
mod icons;
mod mft;
mod names;
mod policy;
mod packages;
mod context;
mod radar;
mod rules;
mod safety;
mod scanner;

#[cfg(test)]
mod regression;
#[cfg(test)]
mod scenarios;

fn main() {
    if let Err(e) = gui::launch_desktop_app() {
        eprintln!("启动桌面窗口失败: {}", e);
        std::process::exit(1);
    }
}
