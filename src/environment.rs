//! Resolve paths once per scan. Tests inject independent layouts, never mutate process variables.
use crate::rules::{is_subpath_of, normalize_path_str, valid_local_path};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub paths: BTreeMap<String, PathBuf>,
    pub personal: Vec<String>,
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetFolderPathW(hwnd: isize, folder: i32, token: isize, flags: u32, path: *mut u16) -> i32;
    fn SHGetKnownFolderPath(id: *const u128, flags: u32, token: isize, path: *mut *mut u16) -> i32;
}
#[link(name = "ole32")]
extern "system" {
    fn CoTaskMemFree(ptr: *mut std::ffi::c_void);
}

fn folder(id: i32) -> Option<String> {
    let mut buf = [0u16; 260];
    if unsafe { SHGetFolderPathW(0, id | 0x4000, 0, 0, buf.as_mut_ptr()) } != 0 { return None; }
    String::from_utf16(&buf[..buf.iter().position(|&c| c == 0)?]).ok()
}

fn downloads() -> Option<String> {
    // FOLDERID_Downloads, in Windows GUID byte order.
    let id = u128::from_le_bytes([0x90,0xe2,0x4d,0x37,0x3f,0x12,0x65,0x45,
        0x91,0x64,0x39,0xc4,0x92,0x5e,0x46,0x7b]);
    let mut ptr = std::ptr::null_mut();
    unsafe {
        let hr = SHGetKnownFolderPath(&id, 0x4000, 0, &mut ptr);
        if ptr.is_null() { return None; }
        let mut result = None;
        if hr == 0 {
            let mut n = 0;
            while *ptr.add(n) != 0 { n += 1; }
            result = String::from_utf16(std::slice::from_raw_parts(ptr, n)).ok();
        }
        CoTaskMemFree(ptr.cast());
        result
    }
}

impl Layout {
    pub fn detect() -> Self {
        let mut layout = Self::default();
        for (key, id) in [("USERPROFILE",40), ("LOCALAPPDATA",28), ("APPDATA",26),
            ("PROGRAMDATA",35), ("SYSTEMROOT",36), ("PROGRAMFILES",38), ("PROGRAMFILES(X86)",42)] {
            if let Some(p) = folder(id).or_else(|| std::env::var(key).ok()) {
                layout.paths.insert(key.into(), PathBuf::from(p));
            }
        }
        if let Some(profile) = layout.paths.get("USERPROFILE") {
            layout.paths.insert("LOCALLOW".into(), profile.join(r"AppData\LocalLow"));
        }
        if let Some(dl) = downloads() {
            layout.paths.insert("DOWNLOADS".into(), PathBuf::from(dl));
        }
        layout.personal = [16,5,13,14,39].into_iter().filter_map(folder).collect();
        for name in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Ok(path) = std::env::var(name) {
                if valid_local_path(&path) { layout.personal.push(path); }
            }
        }
        for name in ["TEMP", "TMP", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "CARGO_HOME", "GRADLE_USER_HOME", "GOPATH"] {
            if let Ok(path) = std::env::var(name) {
                if valid_local_path(&path) { layout.paths.insert(name.into(), path.into()); }
            }
        }
        layout
    }

    pub fn expand(&self, pattern: &str) -> String {
        let lower = pattern.to_ascii_lowercase();
        for (prefix, key) in [(r"c:\windows", "SYSTEMROOT"), (r"c:\programdata", "PROGRAMDATA"),
            (r"c:\program files (x86)", "PROGRAMFILES(X86)"), (r"c:\program files", "PROGRAMFILES")] {
            if lower.starts_with(prefix) && lower.as_bytes().get(prefix.len()) == Some(&b'\\') {
                if let Some(p) = self.paths.get(key) {
                    return format!("{}{}", p.display(), &pattern[prefix.len()..]);
                }
            }
        }
        if let Some(rest) = pattern.strip_prefix('%') {
            if let Some((key, suffix)) = rest.split_once('%') {
                if let Some(p) = self.paths.get(&key.to_ascii_uppercase()) {
                    return format!("{}{suffix}", p.display());
                }
            }
        }
        pattern.into()
    }

    pub fn under(&self, path: &str, keys: &[&str]) -> bool {
        keys.iter().filter_map(|k| self.paths.get(*k)).any(|p| {
            let root = normalize_path_str(&p.to_string_lossy());
            root == path || is_subpath_of(path, &root)
        })
    }

    pub fn roots(&self, volume: char) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        for key in ["LOCALAPPDATA", "APPDATA", "LOCALLOW", "PROGRAMDATA", "USERPROFILE"] {
            if let Some(path) = self.paths.get(key) {
                if on_volume(path, volume) && !roots.contains(path) { roots.push(path.clone()); }
            }
        }
        roots
    }
}

pub fn on_volume(path: &Path, volume: char) -> bool {
    path.to_str().is_some_and(|s| valid_local_path(s)
        && s.as_bytes()[0].eq_ignore_ascii_case(&(volume as u8)))
}
