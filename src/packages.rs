//! Narrow exceptions for package payloads with an independent local copy.
use crate::{catalog, guard, radar, safety::Features, scanner::RuleScanItem};
use crate::rules::{CleanMode, RiskCategory, RulesConfig, normalize_path_str, is_subpath_of};
use std::{fs::{self, File}, path::{Path, PathBuf}};

fn key(p: &Path) -> String { normalize_path_str(&p.to_string_lossy()) }
fn name(p: &Path) -> Option<&str> { p.file_name()?.to_str() }
fn version(s: &str) -> Option<Vec<u32>> {
    let parts = s.split('.').map(|n| n.parse::<u32>().ok()).collect::<Option<Vec<_>>>()?;
    (3..=4).contains(&parts.len()).then_some(parts)
}
fn builder(cfg: &RulesConfig, root: &Path) -> bool {
    let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") else { return false };
    let k = key(root);
    let base = key(local);
    let Some(tail) = k.strip_prefix(&base) else { return false };
    if tail == r"\electron-builder\cache" { return true; }
    matches!(tail.split('\\').collect::<Vec<_>>().as_slice(),
        ["", "packages", package, "localcache", "local", "electron-builder", "cache"] if package.contains('_'))
}
fn plugins(cfg: &RulesConfig, root: &Path) -> bool {
    cfg.layout.paths.get("USERPROFILE").is_some_and(|h|
        key(root) == key(&h.join(r".zcode\cli\plugins\cache")))
}
pub fn owns(cfg: &RulesConfig, root: &Path) -> bool {
    name(root).is_some_and(|n| n.eq_ignore_ascii_case("cache"))
        && (builder(cfg,root) || plugins(cfg,root))
}
fn dirs(p: &Path) -> Vec<PathBuf> {
    if !guard::plain_path(p) { return vec![]; }
    fs::read_dir(p).into_iter().flatten().flatten().take(512)
        .map(|e| e.path()).filter(|p| guard::plain_path(p) && p.is_dir()).collect()
}
fn bucket(p: &Path) -> bool {
    name(p).is_some_and(|s| s.len()==64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

// Replace generic whole-cache rows; unmatched siblings never inherit permission.
pub fn split(cfg: &RulesConfig, items: &mut Vec<RuleScanItem>) {
    let mut children = Vec::new();
    let mut reserved = Vec::new();
    for row in items.iter_mut() {
        if !row.id.starts_with("heur-chromium-") || row.matched_paths.len()!=1 { continue; }
        let root = PathBuf::from(&row.matched_paths[0].path);
        let tools = builder(cfg, &root);
        if !tools && !plugins(cfg, &root) { continue; }
        reserved.push(key(&root));
        let mut paths = Vec::new();
        if tools {
            paths.extend(dirs(&root.join("downloads")).into_iter().filter(|p| bucket(p)));
        } else {
            for market in dirs(&root) {
                for plugin in dirs(&market) {
                    let versions = dirs(&plugin);
                    for p in &versions {
                        if newer_install(p).is_some() { paths.push(p.clone()); }
                    }
                }
            }
        }
        let label = if tools {
            if key(&root).contains(r"\packages\openai.codex_") { "Codex 安装包" } else { "Electron 安装包" }
        } else { "ZCode 插件" };
        if paths.is_empty() {
            row.id = "heur-package-reserved".into();
            row.name = format!("{label}缓存");
            crate::policy::inspect_only(row, if tools { "未找到可独立核验的下载副本" }
                else { "未确认有可替代的新版插件，保留当前版本" });
        } else {
            for p in paths {
                let mut child = row.clone();
                let family = if tools { "download" } else { "plugin" };
                child.id = format!("heur-package-{family}-{}", blake3::hash(key(&root).as_bytes()));
                child.name = if tools { format!("{label}下载副本") } else { format!("{label}旧版副本") };
                child.clean_mode = CleanMode::RemoveDir;
                child.category = RiskCategory::DevCache;
                child.default_checked = false;
                child.matched_paths[0].path = p.to_string_lossy().into_owned();
                child.description = "仅检查有独立副本的软件包".into();
                child.impact = "请先关闭相关应用，后续可能需要重新下载".into();
                children.push(child);
            }
            row.matched_paths.clear();
        }
    }
    if reserved.is_empty() { return; }
    for row in items.iter_mut() {
        row.matched_paths.retain(|mp| {
            let k = normalize_path_str(&mp.path);
            !reserved.iter().any(|r| is_subpath_of(&k,r) || is_subpath_of(r,&k) ||
                (r == &k && row.id != "heur-package-reserved"))
        });
    }
    items.extend(children);
}

fn newer_install(old: &Path) -> Option<PathBuf> {
    let plugin = old.parent()?;
    let market = plugin.parent()?;
    let base = market.parent()?.parent()?;
    let old_version = version(name(old)?)?;
    let inventory = catalog::metadata_json(&base.join("installed_plugins.json"))?;
    let id = format!("{}@{}",name(plugin)?,name(market)?);
    let entries = inventory.get("plugins")?.get(&id)?.as_array()?;
    if entries.len()!=1 { return None; }
    let current = PathBuf::from(entries[0].get("installPath")?.as_str()?);
    if key(current.parent()?) != key(plugin) || version(name(&current)?)? <= old_version
        || !guard::plain_path(&current) || !current.is_dir() { return None; }
    Some(current)
}

fn archive(root: &Path, target: &Path) -> Option<PathBuf> {
    let mut entries = fs::read_dir(target).ok()?;
    let file = entries.next()?.ok()?.path();
    if entries.next().is_some() || !guard::plain_path(&file) || !file.is_file() { return None; }
    let archive = name(&file)?;
    let stem = archive.strip_suffix(".tar.gz").or_else(|| archive.strip_suffix(".7z"))?;
    let family = if stem == "icons-bundle" { "icons@" }
        else if matches!(stem,"7zip-win-x64"|"7zip-win-arm64"|"7zip-win-ia32") { "7zip@" }
        else if let Some(v) = stem.strip_prefix("nsis-resources-").or_else(|| stem.strip_prefix("nsis-")) {
            version(v)?; stem
        } else { return None };
    for tool in dirs(root) {
        let n = name(&tool)?;
        if n != stem && !(family.ends_with('@') && n.strip_prefix(family).and_then(version).is_some()) { continue; }
        let copy = tool.join(archive);
        if guard::plain_path(&copy) && copy.is_file() && dirs(&tool).iter().any(|d| {
            let Some(s) = name(d) else { return false };
            let state = tool.join(format!("{s}.state"));
            s.strip_prefix(stem).is_some_and(|tail| tail.starts_with('-') && tail.len()>1)
                && guard::plain_path(&state) && state.is_file()
        }) { return Some(tool); }
    }
    None
}

fn extension(dir: &Path) -> Option<PathBuf> {
    if !catalog::extension_inactive(dir,true) { return None; }
    let root = dir.parent()?;
    let manifest = catalog::metadata_json(&dir.join("package.json"))?;
    let prefix = format!("{}.{}-{}",manifest.get("publisher")?.as_str()?,
        manifest.get("name")?.as_str()?,manifest.get("version")?.as_str()?).to_lowercase();
    let active = catalog::active_extension_dirs(root)?;
    let mut matches = active.iter().filter(|n| **n==prefix ||
        n.strip_prefix(&prefix).is_some_and(|s| s.starts_with("-win32-")));
    let copy = root.join(matches.next()?);
    if matches.next().is_some() || !guard::plain_path(&copy) { return None; }
    Some(copy)
}

fn survivor(cfg: &RulesConfig, id: &str, p: &Path) -> Option<PathBuf> {
    if id.starts_with("heur-ext-uuid-") { return extension(p); }
    if id.starts_with("heur-package-download") {
        let downloads = p.parent()?;
        let root = downloads.parent()?;
        if !bucket(p) || name(downloads)? != "downloads" || !builder(cfg,root) { return None; }
        return archive(root,p);
    }
    if id.starts_with("heur-package-plugin") {
        let plugin = p.parent()?;
        let market = plugin.parent()?;
        let cache = market.parent()?;
        if !plugins(cfg,cache) { return None; }
        let current = newer_install(p)?;
        let copy = cache.parent()?.join("marketplaces").join(name(market)?)
            .join("plugins").join(name(plugin)?);
        for path in [p,&copy,&current] {
            let meta = catalog::metadata_json(&path.join("package.json"))?;
            if meta.get("name")?.as_str()? != name(plugin)? ||
                meta.get("version")?.as_str()? != name(if path == current { &current } else { p })? { return None; }
        }
        return Some(copy);
    }
    None
}

// Every target file must have a byte-identical peer at the same relative path.
// Keep read locks until cleanup completes, including for batch operations.
pub fn verify(cfg: &RulesConfig, id: &str, p: &Path, f: &Features, batch: &[String])
    -> Result<Vec<File>, &'static str> {
    let missing = "无法核实独立副本，保留原文件";
    let changed = "文件与软件包副本不一致，保留原文件";
    if f.files==0 || f.files>2048 || f.bytes>256*1024*1024 || !guard::plain_path(p) { return Err(missing); }
    let copy = survivor(cfg,id,p).ok_or(missing)?;
    let k = key(&copy);
    if batch.iter().any(|b| *b == k || is_subpath_of(&k,b) || is_subpath_of(b,&k)) { return Err("保留副本也在清理范围内"); }
    let mut locks = Vec::new();
    let mut dirs = vec![p.to_owned()];
    let mut total = 0u64;
    let mut nodes = 0;
    while let Some(folder) = dirs.pop() {
        for e in fs::read_dir(&folder).map_err(|_|missing)? {
            nodes += 1;
            let src = e.map_err(|_|missing)?.path();
            if nodes>4096 || !guard::plain_path(&src) || cfg.check_protected(&src).is_some() { return Err(missing); }
            let dst = copy.join(src.strip_prefix(p).map_err(|_|missing)?);
            if !guard::plain_path(&dst) || cfg.check_protected(&dst).is_some() { return Err(missing); }
            if src.is_dir() && dst.is_dir() { dirs.push(src); continue; }
            if !src.is_file() || !dst.is_file() { return Err(changed); }
            let len = fs::metadata(&src).map_err(|_|missing)?.len();
            total = total.saturating_add(len);
            if total>f.bytes || fs::metadata(&dst).map_err(|_|missing)?.len()!=len ||
                radar::get_windows_file_id(&src).ok_or(missing)? == radar::get_windows_file_id(&dst).ok_or(missing)? {
                return Err(changed);
            }
            let hash = radar::hash_full_blake3(&src).map_err(|_|missing)?;
            locks.push(guard::lock_copy(&dst,hash).ok_or(changed)?);
        }
    }
    if total!=f.bytes || locks.len() as u64 != f.files { return Err(changed); }
    Ok(locks)
}
