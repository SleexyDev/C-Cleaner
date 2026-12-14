//! Contextual exceptions are tied to the detected application root. A name or
//! extension on its own never grants permission to remove a directory.
use crate::{guard, rules::{normalize_path_str, RulesConfig}};
use std::path::{Path, PathBuf};

pub fn node_roots(cfg: &RulesConfig) -> impl Iterator<Item = PathBuf> + '_ {
    [("LOCALAPPDATA", r"node-gyp\Cache"), ("USERPROFILE", ".node-gyp")]
        .into_iter().filter_map(|(key, sub)| cfg.layout.paths.get(key).map(|p| p.join(sub)))
}

pub fn version(p: &Path) -> bool {
    let Some(s) = p.file_name().and_then(|s| s.to_str()) else { return false };
    let s = s.strip_prefix('v').unwrap_or(s);
    s.split('.').count() == 3 && s.split('.').all(|part|
        !part.is_empty() && part.len() <= 6 && part.bytes().all(|b| b.is_ascii_digit()))
}

pub fn same(a: &Path, b: &Path) -> bool {
    normalize_path_str(&a.to_string_lossy()) == normalize_path_str(&b.to_string_lossy())
}

pub fn node_location(cfg: &RulesConfig, p: &Path) -> bool {
    version(p) && p.parent().is_some_and(|parent| node_roots(cfg).any(|r| same(&r, parent)))
}

#[derive(Clone, Debug, Default)]
pub struct NodeSdk {
    marker: bool,
    node: bool,
    version_header: bool,
    config: bool,
    library: bool,
    unexpected: bool,
}

impl NodeSdk {
    pub fn merge(&mut self, part: Self) {
        self.marker |= part.marker;
        self.node |= part.node;
        self.version_header |= part.version_header;
        self.config |= part.config;
        self.library |= part.library;
        self.unexpected |= part.unexpected;
    }

    pub fn issue(&self) -> Option<&'static str> {
        if self.unexpected { Some("版本目录中混有非标准开发文件，已保留整个版本") }
        else if !(self.marker && self.node && self.version_header && self.config && self.library) {
            Some("缺少安装标记、Node 头文件、构建配置或链接库")
        } else { None }
    }

    pub fn observe(&mut self, p: &Path, depth: usize, dir: bool, bytes: u64) {
        if depth == 0 { return; }
        let Some(root) = p.ancestors().nth(depth) else { self.unexpected = true; return };
        let rel = p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/").to_ascii_lowercase();
        let parts = rel.split('/').collect::<Vec<_>>();
        let ok = match parts.as_slice() {
            ["installversion"] if !dir => { self.marker = (1..=32).contains(&bytes); true }
            ["x64" | "ia32" | "arm64" | "arm" | "x86", "node.lib"] if !dir => {
                self.library |= bytes > 0; true
            }
            ["include"] | ["include", "node"] | ["x64" | "ia32" | "arm64" | "arm" | "x86"] => dir,
            ["include", "node", file] if !dir => {
                match *file {
                    "node.h" => { self.node = bytes > 0; true }
                    "node_version.h" => { self.version_header = bytes > 0; true }
                    "config.gypi" | "common.gypi" => { self.config |= bytes > 0; true }
                    "uv.h" | "v8.h" | "v8config.h" | "zlib.h" | "zconf.h" | "js_native_api.h" |
                    "js_native_api_types.h" | "node_api.h" | "node_api_types.h" | "node_buffer.h" |
                    "node_object_wrap.h" | "node_version_config.h" => true,
                    _ => file.starts_with("v8-") && file.ends_with(".h"),
                }
            }
            ["include", "node", "uv" | "openssl" | "cppgc" | "libplatform", ..] =>
                dir || rel.ends_with(".h"),
            _ => false,
        };
        self.unexpected |= !ok;
    }
}

pub fn explorer_db(cfg: &RulesConfig, p: &Path) -> bool {
    cfg.layout.paths.get("LOCALAPPDATA").is_some_and(|local| p.parent().is_some_and(|parent|
        same(parent, &local.join(r"Microsoft\Windows\Explorer")))) && crate::policy::thumbnail(p)
}

// A project file copied into a download cache is not a package. For unpacked
// wheels require package metadata next to the extracted module. Check once per
// archive, not once per source file.
pub fn uv_package(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    entries.flatten().any(|entry| {
        let path = entry.path();
        path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("dist-info"))
            && guard::plain_path(&path)
            && ["METADATA", "RECORD"].iter().all(|name| {
                let marker = path.join(name);
                guard::plain_path(&marker) && marker.is_file()
            })
    })
}

pub fn firefox_thumbnail(cfg: &RulesConfig, p: &Path) -> bool {
    let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") else { return false };
    let Some(dir) = p.parent() else { return false };
    let Some(profile) = dir.parent() else { return false };
    let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { return false };
    dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("thumbnails"))
        && profile.parent().is_some_and(|r| same(r, &local.join(r"Mozilla\Firefox\Profiles")))
        && p.extension().is_some_and(|s| s.eq_ignore_ascii_case("png"))
        && stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

// Require the corresponding source, not just a .pyc suffix. Do not remove
// sourceless distributions or unrelated files placed in __pycache__.
pub fn python_bytecode(p: &Path) -> bool {
    let Some(dir) = p.parent() else { return false };
    let Some(project) = dir.parent() else { return false };
    let Some(file) = p.file_name().and_then(|s| s.to_str()) else { return false };
    let Some(stem) = file.strip_suffix(".pyc") else { return false };
    let stem = stem.strip_suffix(".opt-1").or_else(|| stem.strip_suffix(".opt-2")).unwrap_or(stem);
    let Some((module, tag)) = stem.rsplit_once(".cpython-") else { return false };
    if !dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("__pycache__"))
        || !(2..=3).contains(&tag.len()) || !tag.bytes().all(|b| b.is_ascii_digit())
        || module.is_empty() || !module.chars().all(|c| c == '_' || c.is_alphanumeric()) {
        return false;
    }
    let source = project.join(format!("{module}.py"));
    source.is_file() && guard::plain_path(&source)
        && ["pyproject.toml", "setup.py", "requirements.txt", "pytest.ini"].iter().any(|name| {
            let path = project.join(name);
            path.is_file() && guard::plain_path(&path)
        })
}
