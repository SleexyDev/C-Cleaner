//! Candidate enumeration only. Neither a name nor an MFT size authorizes cleaning.
use crate::environment::on_volume;
use crate::mft::MftIndex;
use crate::rules::{normalize_path_str, CleanMode, RiskCategory, RulesConfig};
use crate::scanner::{MatchedPath, RuleScanItem};
use rayon::prelude::*;
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;

const MIB: u64 = 1024 * 1024;
const APPS: &[&str] = &["LOCALAPPDATA", "APPDATA", "LOCALLOW", "PROGRAMDATA"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind { Browser, Logs, Update, Build, Modules, Temp, Tools }

fn kind(name: &str) -> Option<Kind> {
    Some(match name.to_ascii_lowercase().as_str() {
        "cache_data" | "code cache" | "gpucache" | "dawncache" | "dawngraphitecache"
        | "dawnwebgpucache" | "grshadercache" | "shadercache" | "cachestorage"
        | "cache" | "shader_cache" | "dxcache" | "glcache" => Kind::Browser,
        "log" | "logs" | "crashdumps" | "reports" | "crashpad" => Kind::Logs,
        "updatecache" | "update_cache" | "installer" | "installers" => Kind::Update,
        "__pycache__" | ".pytest_cache" | ".ruff_cache" | ".mypy_cache" | ".parcel-cache" => Kind::Tools,
        "target" => Kind::Build,
        "node_modules" => Kind::Modules,
        "temp" | "tmp" => Kind::Temp,
        _ => return None,
    })
}

pub fn minimum(id: &str) -> u64 {
    if id.starts_with("heur-chromium-") { 2 * MIB }
    else if id.starts_with("heur-log-") { 10 * MIB }
    else if id.starts_with("heur-upd-") { 20 * MIB }
    else if id.starts_with("heur-rust-") { 50 * MIB }
    else if id.starts_with("heur-node-") { 80 * MIB }
    else { 1 }
}

pub fn usable(index: &MftIndex, volume: char) -> bool {
    index.drive_letter.eq_ignore_ascii_case(&volume)
        && index.slots.get(5).is_some_and(|s| s.used && s.is_dir)
}

fn marker(name: &str) -> u8 {
    if name.eq_ignore_ascii_case("index") { 1 }
    else if name.eq_ignore_ascii_case("data_0") { 2 }
    else { 0 }
}

fn prefilter_min(k: Kind) -> u64 {
    match k {
        Kind::Browser => MIB,
        Kind::Logs => 5 * MIB,
        Kind::Update => 10 * MIB,
        Kind::Build => 25 * MIB,
        Kind::Modules => 40 * MIB,
        Kind::Temp | Kind::Tools => 1,
    }
}

fn indexed(index: &MftIndex) -> Vec<PathBuf> {
    // Only pre-prune by aggregated directory size when a real MFT pass populated root totals.
    let has_sizes = index.slots.get(5).is_some_and(|s| s.total_size > 0);
    // Join sibling markers by record number, including unfamiliar directory names.
    let mut markers = std::collections::HashMap::<usize, u8>::new();
    let mut candidates = HashSet::new();
    for (i, slot) in index.slots.iter().enumerate() {
        if !slot.used { continue; }
        if slot.is_dir {
            if slot.name.eq_ignore_ascii_case("index-dir") {
                *markers.entry(slot.parent_ref as usize).or_default() |= 4;
            }
            if let Some(k) = kind(&slot.name) {
                if !has_sizes || slot.total_size >= prefilter_min(k) {
                    candidates.insert(i);
                }
            }
        } else {
            let bit = marker(&slot.name);
            if bit != 0 {
                *markers.entry(slot.parent_ref as usize).or_default() |= bit;
            }
        }
    }
    candidates.extend(markers.into_iter().filter_map(|(i, flags)| {
        (matches!(flags, 3 | 5 | 7)
            && index.slots.get(i).is_some_and(|s| {
                s.used && s.is_dir && (!has_sizes || s.total_size >= prefilter_min(Kind::Browser))
            }))
        .then_some(i)
    }));
    candidates.into_iter().filter_map(|i| index.build_path(i).map(PathBuf::from)).collect()
}

fn excluded(path: &str) -> bool {
    path.split('\\').any(|s| matches!(s, "$recycle.bin" | "system volume information" |
        ".git" | ".ssh" | "indexeddb" | "local storage" | "extensions" |
        "saved games" | "saves" | "backups" | "package cache"))
}

fn walked(config: &RulesConfig, volume: char) -> Vec<PathBuf> {
    let roots = config.layout.roots(volume);
    let protected = config.protection_keys();
    let root_names: HashSet<_> = roots.iter()
        .map(|p| normalize_path_str(&p.to_string_lossy())).collect();
    roots.par_iter().flat_map_iter(|root| {
        let mut hits = Vec::new();
        if !crate::guard::plain_path(root) { return hits; }
        let mut stack = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            let mut flags = 0;
            for entry in rd.flatten() {
                let Ok(meta) = entry.metadata() else { continue };
                if meta.file_attributes() & 0x400 != 0 { continue; }
                if !meta.is_dir() {
                    flags |= marker(&entry.file_name().to_string_lossy());
                    continue;
                }
                let p = entry.path();
                let Some(raw) = p.to_str() else { continue };
                let key = normalize_path_str(raw);
                if root_names.contains(&key) || excluded(&key) || protected.iter().any(|p| *p == key || crate::rules::is_subpath_of(&key, p)) {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
                if name.eq_ignore_ascii_case("index-dir") { flags |= 4; }
                if kind(name).is_some() {
                    hits.push(p.clone());
                    if name.eq_ignore_ascii_case("cache") && p.join("Cache_Data").is_dir() {
                        hits.push(p.join("Cache_Data"));
                    }
                    if !matches!(kind(name), Some(Kind::Temp | Kind::Build)) { continue; }
                }
                if depth < 10 {
                    stack.push((p, depth + 1));
                }
            }
            if matches!(flags, 3 | 5 | 7) && depth > 0 { hits.push(dir); }
        }
        hits
    }).collect()
}

fn item(config: &RulesConfig, p: PathBuf) -> Option<RuleScanItem> {
    let path = p.to_str()?.to_owned();
    let key = normalize_path_str(&path);
    let app = config.layout.under(&key, APPS);
    let parent = p.parent()?;
    let name = p.file_name()?.to_str()?;
    let configured_temp = config.layout.paths.iter().any(|(k, root)|
        matches!(k.as_str(), "TMP" | "TEMP") && normalize_path_str(&root.to_string_lossy()) == key);
    // CacheStorage buckets have their own indexes, but belong to one offline
    // store. Never expose one bucket as an independent disposable web cache.
    if key.rsplit('\\').skip(1).any(|part| part == "cachestorage") {
        return None;
    }
    // MFT also finds the indexes inside Code Cache. Its branches belong to the
    // parent snapshot, just as in the directory walk. Never offer them separately.
    if !configured_temp && parent.file_name().is_some_and(|s| s.eq_ignore_ascii_case("code cache"))
        && (name.eq_ignore_ascii_case("js") || name.eq_ignore_ascii_case("wasm")) {
        return None;
    }
    // Reserve the whole SDK tree for the per-version detector, even when an
    // unknown subfolder looks like a Chromium cache.
    if key.contains("node-gyp") && crate::context::node_roots(config).any(|root| {
        let r = normalize_path_str(&root.to_string_lossy());
        key == r || crate::rules::is_subpath_of(&key, &r)
    }) { return None; }
    let ty = if configured_temp { Kind::Temp } else { kind(name).unwrap_or(Kind::Browser) };
    // Reject obvious non-candidates in memory before hitting filesystem syscalls.
    if excluded(&key)
        || config.layout.under(&key, &["SYSTEMROOT", "PROGRAMFILES", "PROGRAMFILES(X86)"])
        || (!app && key[2..].starts_with(r"\users\") && !config.layout.under(&key, &["USERPROFILE"]))
    {
        return None;
    }
    if name.eq_ignore_ascii_case("reports") &&
        !parent.file_name()?.to_str()?.eq_ignore_ascii_case("crashpad") { return None; }
    if ty == Kind::Temp && (!configured_temp ||
        (!app && !matches!(name.to_ascii_lowercase().as_str(), "temp" | "tmp"))) {
        return None;
    }
    if config.check_protected(&p).is_some() || !crate::guard::plain_path(&p) || !p.is_dir() {
        return None;
    }
    if name.eq_ignore_ascii_case("cache") && p.join("Cache_Data").is_dir()
        && !crate::packages::owns(config, &p) { return None; }
    if kind(name).is_none() && !configured_temp &&
        (!p.join("index").is_file() || !(p.join("data_0").is_file() || p.join("index-dir").join("the-real-index").is_file())) {
        return None;
    }
    if ty == Kind::Tools {
        let markers: &[&str] = if name.eq_ignore_ascii_case(".parcel-cache") { &["package.json"] }
            else { &["pyproject.toml", "requirements.txt", "setup.py", "pytest.ini"] };
        if !markers.iter().any(|m| parent.join(m).is_file()) { return None; }
    }
    if matches!(ty, Kind::Build | Kind::Modules) {
        let manifest = if ty == Kind::Build { "Cargo.toml" } else { "package.json" };
        if !parent.join(manifest).is_file() { return None; }
        if ty == Kind::Modules && fs::metadata(&p).ok()?.modified().ok()?.elapsed().ok()?.as_secs()
            < 30 * 86400 { return None; }
    }
    let (prefix, label) = match ty {
        Kind::Browser => ("chromium", "渲染缓存"),
        Kind::Logs => ("log", "日志与崩溃转储"),
        Kind::Update => ("upd", "安装和更新目录"),
        Kind::Build => ("rust", "Rust 构建目录"),
        Kind::Modules => ("node", "项目依赖"),
        Kind::Tools => ("tools", match name.to_ascii_lowercase().as_str() {
            "__pycache__" => "Python 字节码缓存",
            ".pytest_cache" => "pytest 测试缓存",
            ".ruff_cache" => "Ruff 检查缓存",
            ".mypy_cache" => "mypy 类型检查缓存",
            _ => "Parcel 构建缓存",
        }),
        Kind::Temp => ("temp", "临时目录"),
    };
    let dev = matches!(ty, Kind::Build | Kind::Modules | Kind::Tools);
    let eligible = app && kind(name).is_some() && matches!(ty, Kind::Browser | Kind::Logs)
        && !name.eq_ignore_ascii_case("CacheStorage")
        && parent.parent().is_some_and(|base|
            config.layout.under(&normalize_path_str(&base.to_string_lossy()), APPS));
    let owner = parent.file_name()?.to_str()?;
    Some(RuleScanItem {
        id: format!("heur-{prefix}-{key}"),
        name: format!("{} {label}", crate::names::compact(owner)),
        category: if dev { RiskCategory::DevCache } else if eligible { RiskCategory::Safe }
            else { RiskCategory::Review },
        clean_mode: if dev { CleanMode::RemoveDir } else { CleanMode::EmptyContents },
        default_checked: eligible,
        description: format!("根据目录位置和结构识别的{label}"),
        impact: if eligible { "核验文件类型、结构和最后修改时间".into() }
            else { "未确认可恢复性，请核对目录内容".into() },
        size_bytes: 0, file_count: 0,
        matched_paths: vec![MatchedPath { path, size_bytes: 0, file_count: 0, stamp: None, cache_kind: None }],
    })
}

pub fn discover(config: &RulesConfig, index: Option<&MftIndex>, mut seen: HashSet<String>)
    -> Vec<RuleScanItem> {
    let volume = config.volume.unwrap_or('C');
    let mut paths = match index.filter(|m| usable(m, volume)) {
        Some(m) => indexed(m),
        None => walked(config, volume),
    };
    for key in ["TEMP", "TMP"] {
        if let Some(p) = config.layout.paths.get(key) { paths.push(p.clone()); }
    }
    paths.sort();
    paths.retain(|p| on_volume(p, volume) && seen.insert(normalize_path_str(&p.to_string_lossy())));
    paths.into_par_iter().filter_map(|p| item(config, p)).collect()
}

#[cfg(test)]
mod boundaries {
    use super::*;

    #[test]
    fn chromium_default() {
        let fixture = crate::regression::Fixture::new();
        fixture.put("Demo/CacheStorage/notes.sqlite", &vec![1; 5 * 1024 * 1024]);
        let mut cfg: RulesConfig = serde_json::from_str(crate::rules::EMBEDDED_RULES_JSON).unwrap();
        cfg.volume = fixture.0.to_str().unwrap().chars().next();
        cfg.layout.paths.insert("LOCALAPPDATA".into(), fixture.0.clone());
        let mut items = discover(&cfg, None, HashSet::new());
        crate::scanner::finalize_items(&cfg, &mut items);
        assert_eq!(items.len(), 1);
        assert!(!items[0].default_checked);
        assert_eq!(items[0].category, RiskCategory::Review);
    }
}
