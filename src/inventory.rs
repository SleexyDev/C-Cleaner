//! Read-only uninstall inventory. Missing registration alone says nothing about portable apps.
use std::{collections::HashMap, path::Path, ptr::{null, null_mut}};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Present, Missing, Unknown }

#[derive(Default, Debug, Clone)]
pub struct Inventory {
    pub apps: HashMap<String, State>,
    pub incomplete: bool,
}

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) { unsafe { RegCloseKey(self.0); } }
}

fn value(key: &Key, sub: &[u16], name: &str) -> Option<String> {
    let mut buf = [0u16; 2048];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe { RegGetValueW(key.0, sub.as_ptr(), wide(name).as_ptr(),
        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    if rc != 0 { return None; }
    String::from_utf16(&buf[..buf.iter().position(|&c| c == 0)?]).ok()
}

impl Inventory {
    pub fn read(volume: char) -> Self {
        // Session-only history lets a later scan recognize a removed registration.
        // Never persist installed applications or cache paths on disk.
        static PREVIOUS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, std::path::PathBuf>>> =
            std::sync::OnceLock::new();
        let mut current = HashMap::new();
        let mut out = Self::default();
        let uninstall = wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall");
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                let mut raw = null_mut();
                let rc = unsafe { RegOpenKeyExW(hive, uninstall.as_ptr(), 0, KEY_READ | view, &mut raw) };
                if rc == ERROR_FILE_NOT_FOUND { continue; }
                if rc != 0 { out.incomplete = true; continue; }
                let key = Key(raw);
                for i in 0.. {
                    let mut sub = [0u16; 512];
                    let mut len = sub.len() as u32;
                    let rc = unsafe { RegEnumKeyExW(key.0, i, sub.as_mut_ptr(), &mut len,
                        null(), null_mut(), null_mut(), null_mut()) };
                    if rc == ERROR_NO_MORE_ITEMS { break; }
                    if rc != 0 { out.incomplete = true; break; }
                    let Some(name) = value(&key, &sub, "DisplayName") else { continue };
                    let location = value(&key, &sub, "InstallLocation").unwrap_or_default();
                    let path = Path::new(location.trim().trim_matches('"'));
                    let state = if crate::environment::on_volume(path, volume) {
                        match std::fs::symlink_metadata(path) {
                            Ok(m) if m.is_dir() && crate::guard::plain_path(path) => State::Present,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Missing,
                            _ => State::Unknown,
                        }
                    } else { State::Unknown };
                    if state == State::Present {
                        current.insert(name.trim().to_lowercase(), path.to_owned());
                    }
                    out.add(&name, state);
                }
            }
        }
        if !out.incomplete {
            if let Ok(mut previous) = PREVIOUS.get_or_init(Default::default).lock() {
                for (name, old) in previous.iter() {
                    if !out.apps.contains_key(name) && crate::environment::on_volume(old, volume)
                        && std::fs::symlink_metadata(old).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                        out.add(name, State::Missing);
                    }
                }
                previous.extend(current);
            }
        }
        out
    }

    pub fn add(&mut self, name: &str, state: State) {
        self.apps.entry(name.trim().to_lowercase()).and_modify(|old| {
            if *old != state {
                *old = if [*old, state].contains(&State::Present) { State::Present } else { State::Unknown };
            }
        }).or_insert(state);
    }

    pub fn state(&self, name: &str) -> State {
        match self.apps.get(&name.to_lowercase()).copied().unwrap_or(State::Unknown) {
            State::Missing if self.incomplete => State::Unknown,
            other => other,
        }
    }
}
