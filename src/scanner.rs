use crate::heuristics;
use crate::mft::{is_elevated, MftIndex};
use crate::rules::{
    expand_env_vars, normalize_path_str, resolve_pattern_paths, CleanMode, RiskCategory,
    RulesConfig,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskStats {
    pub drive: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStats {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_percent: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedPath {
    #[serde(default)]
    pub cache_kind: Option<crate::fingerprints::CacheKind>,
    pub stamp: Option<crate::guard::Stamp>,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleScanItem {
    pub id: String,
    pub name: String,
    pub category: RiskCategory,
    pub clean_mode: CleanMode,
    pub default_checked: bool,
    pub description: String,
    pub impact: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub matched_paths: Vec<MatchedPath>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub disk: DiskStats,
    pub memory: MemoryStats,
    pub rules_source: String,
    pub engine_mode: String,
    pub is_elevated: bool,
    pub scan_duration_ms: u128,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub dev_reclaimable_bytes: u64,
    pub review_reclaimable_bytes: u64,
    pub items: Vec<RuleScanItem>,
    pub protected_paths: Vec<String>,
    pub user_protected_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopDirEntry {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopDirsReport {
    pub scan_duration_ms: u128,
    pub entries: Vec<TopDirEntry>,
}

pub fn get_disk_stats(drive_root: &str) -> DiskStats {
    let wide: Vec<u16> = drive_root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail as *mut u64,
            &mut total as *mut u64,
            &mut total_free as *mut u64,
        )
    };

    if ok == 0 || total == 0 {
        return DiskStats {
            drive: drive_root.to_string(),
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
            used_percent: 0.0,
        };
    }

    let used = total.saturating_sub(total_free);
    let pct = (used as f64 / total as f64) * 100.0;
    DiskStats {
        drive: drive_root.to_string(),
        total_bytes: total,
        used_bytes: used,
        free_bytes: total_free,
        used_percent: (pct * 10.0).round() / 10.0,
    }
}

pub fn get_memory_stats() -> MemoryStats {
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let ok = unsafe { GlobalMemoryStatusEx(&mut status as *mut MEMORYSTATUSEX) };
    if ok == 0 {
        return MemoryStats {
            total_bytes: 0,
            used_bytes: 0,
            avail_bytes: 0,
            used_percent: 0,
        };
    }
    let used = status.ullTotalPhys.saturating_sub(status.ullAvailPhys);
    MemoryStats {
        total_bytes: status.ullTotalPhys,
        used_bytes: used,
        avail_bytes: status.ullAvailPhys,
        used_percent: status.dwMemoryLoad,
    }
}

/// Fast, symlink-safe recursive directory size calculator using Rayon parallelism.
pub fn dir_size_fast(root: &Path, skip_dir_names: &[&str]) -> (u64, u64) {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return (0, 0);
    }
    if meta.is_file() {
        return (meta.len(), 1);
    }
    if !meta.is_dir() {
        return (0, 0);
    }

    let entries = match fs::read_dir(root) {
        Ok(rd) => rd.flatten().collect::<Vec<_>>(),
        Err(_) => return (0, 0),
    };

    let mut local_bytes = 0u64;
    let mut local_files = 0u64;
    let mut subdirs = Vec::new();

    for entry in entries {
        let m = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        if m.is_file() {
            local_bytes = local_bytes.saturating_add(m.len());
            local_files = local_files.saturating_add(1);
        } else if m.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if skip_dir_names.iter().any(|&s| s == name) {
                continue;
            }
            subdirs.push(entry.path());
        }
    }

    let (sub_bytes, sub_files) = subdirs
        .par_iter()
        .map(|d| dir_size_fast(d, skip_dir_names))
        .reduce(|| (0, 0), |a, b| (a.0.saturating_add(b.0), a.1.saturating_add(b.1)));

    (
        local_bytes.saturating_add(sub_bytes),
        local_files.saturating_add(sub_files),
    )
}

/// Explicit user action, independent of the initial scan recommendations.
pub(crate) fn all_safe_ids(items: &[RuleScanItem]) -> HashSet<String> {
    items.iter().filter(|item| item.category == RiskCategory::Safe)
        .map(|item| item.id.clone()).collect()
}

/// A selection refers to a specific snapshot, never just a rule ID.
pub(crate) fn reconcile_selection(
    old: &[RuleScanItem], current: &[RuleScanItem], selected: &HashSet<String>,
) -> HashSet<String> {
    let prior: std::collections::HashMap<_, _> =
        old.iter().map(|it| (it.id.as_str(), it)).collect();
    // A regrouped path is not a new recommendation. Respect prior opt-outs.
    let seen: HashSet<_> = old.iter().flat_map(|r| &r.matched_paths)
        .map(|m| normalize_path_str(&m.path)).collect();
    current.iter().filter(|it| {
        let Some(prev) = prior.get(it.id.as_str()) else {
            return it.default_checked && it.category == RiskCategory::Safe
                && it.matched_paths.iter().all(|m| !seen.contains(&normalize_path_str(&m.path)));
        };
        selected.contains(&it.id) && it.category == prev.category
            && it.clean_mode == prev.clean_mode && it.default_checked == prev.default_checked
            && it.matched_paths.len() == prev.matched_paths.len()
            && it.matched_paths.iter().zip(&prev.matched_paths).all(|(a, b)|
                a.stamp.is_some() && a.path == b.path && a.stamp == b.stamp)
    }).map(|it| it.id.clone()).collect()
}

/// Returns true when a rule's matched paths represent individual files rather than directories.
pub(crate) fn is_single_file_rule(id: &str) -> bool {
    id.starts_with("heur-leaf-") || id.starts_with("heur-agent-file-")
        || id.starts_with("heur-dl-installer")
        || id.starts_with("heur-dl-partial")
        || id.starts_with("heur-inst-file-")
        || id.starts_with("heur-old-pkg-")
        || id.starts_with("heur-sys-file-")
}

/// Apply one final policy to static and discovered candidates, before selection.
pub(crate) fn finalize_items(config: &RulesConfig, items: &mut Vec<RuleScanItem>) {
    use crate::rules::{EMBEDDED_RULES_JSON};
    let builtin: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
    items.par_iter_mut().for_each(|item| {
        let rule = config.rules.iter().find(|r| r.id == item.id);
        let trusted = rule.is_some_and(|r| builtin.rules.iter().any(|b|
            b.id == r.id && b.paths == r.paths && b.category == r.category
            && b.clean_mode == r.clean_mode && b.default_checked == r.default_checked
            && !r.paths.iter().any(|p| p.contains(['*', '?']))));
        let framework = rule.is_none() && item.id.starts_with("heur-chromium-");
        let mut review = (rule.is_some() && !trusted).then_some("外部或通配符规则");
        use crate::safety::Decision;
        let mut decision = Decision::Recommend;
        let mut evidence = None;
        let mut locked = None;
        let mut reused = 0;
        item.matched_paths.retain_mut(|mp| {
            let p = Path::new(&mp.path);
            if config.check_rule(p, &item.id).is_some() { return false; }
            let log_file = item.id.starts_with("heur-agent-file-");
            let single_file = is_single_file_rule(&item.id);
            let inspection = if single_file {
                crate::guard::inspect_object(p, false).map(|v| (v, false))
            } else {
                crate::incremental::session().inspect(p, item.category != RiskCategory::Safe && !item.id.starts_with("heur-sdk-node-"))
            };
            let Some(((stamp, f), hit)) = inspection else { return false };
            if log_file && (f.shared || f.personal || f.within_month) { return false; }
            if !log_file && crate::catalog::agent_area(config, &normalize_path_str(&mp.path))
                && (f.personal || f.shared) { return false; }
            if item.clean_mode != CleanMode::InspectOnly {
                if let Err(reason) = crate::policy::check(config, &item.id, p, !single_file, &f, &[]) {
                    if single_file { return false; }
                    locked.get_or_insert(reason);
                }
            }
            if hit { reused += 1; }
            if f.bytes < heuristics::minimum(&item.id) { return false; }
            mp.stamp = Some(stamp);
            mp.size_bytes = f.bytes;
            mp.file_count = f.files;
            if item.category == RiskCategory::Safe {
                match f.assess(p, framework) {
                    Ok(result) => decision = decision.min(result),
                    Err(reason) => review = Some(reason),
                }
            }
            evidence = Some(f);
            true
        });
        if let Some(reason) = review {
            item.category = RiskCategory::Review;
            item.impact = format!("{reason}，请手动核对");
        } else if item.category == RiskCategory::Safe {
            item.default_checked &= decision == Decision::Recommend;
            item.impact = match decision {
                Decision::Recommend if framework => "缓存结构完整，已至少七天未修改",
                Decision::Recommend => "仅含至少七天未修改的日志",
                Decision::Manual if framework => "符合缓存结构，默认未勾选",
                Decision::Manual => "诊断文件，默认未勾选",
                Decision::Review | Decision::Discourage => {
                    item.category = RiskCategory::Review;
                    if decision == Decision::Discourage { "用途不明确，不建议清理" }
                    else { "请核对文件用途" }
                }
            }.into();
        }
        item.default_checked &= item.category == RiskCategory::Safe;
        if let Some(f) = evidence {
            crate::fingerprints::describe(config, item, &f);
        }
        if let Some(reason) = locked {
            crate::policy::inspect_only(item, reason);
        }
        if reused > 0 { item.description.push_str(" · 增量复用"); }
    });

    resolve_scopes(items);
    crate::fingerprints::merge(items);
    let mut ids = HashSet::new();
    for item in items {
        while !ids.insert(item.id.clone()) { item.id.push('#'); }
    }
}

// Resolve actual targets before grouping. Subtracting a child's bytes from a
// parent would still leave the entire parent executable by the cleaner.
pub(crate) fn resolve_scopes(items: &mut Vec<RuleScanItem>) {
    use std::collections::BTreeMap;
    let mut paths = BTreeMap::new();
    for (i, item) in items.iter().enumerate() {
        for (j, mp) in item.matched_paths.iter().enumerate() {
            paths.entry(normalize_path_str(&mp.path)).or_insert_with(Vec::new).push((i, j));
        }
    }
    let mut keep = HashSet::new();
    let mut manual = HashSet::new();
    let mut ancestors = std::collections::HashMap::<String, (usize, usize, bool)>::new();
    for (path, mut hits) in paths {
        // Prefer a veto, then the narrower operation. Disagreement never
        // inherits automatic selection from one of the detectors.
        hits.sort_by_key(|&(i, _)| {
            let row = &items[i];
            (row.clean_mode != CleanMode::InspectOnly, row.clean_mode == CleanMode::RemoveDir,
             row.category != RiskCategory::Review, row.category == RiskCategory::Safe,
             row.default_checked, &row.id)
        });
        let (i, j) = hits[0];
        let row = &items[i];
        let parent = path.rmatch_indices('\\').find_map(|(n, _)| ancestors.get(&path[..n])).copied();
        if let Some((pi, pj, protected)) = parent {
            if protected { continue; }
            keep.remove(&(pi, pj));
        }
        let locked = row.clean_mode == CleanMode::InspectOnly;
        // Dedicated rules reserve entire trees (models, installed versions,
        // downloads). A generic content veto may still have a clean sibling.
        let protected = locked && hits.iter().any(|&(k, _)| {
            items[k].clean_mode == CleanMode::InspectOnly && !items[k].id.starts_with("heur-group-")
        });
        ancestors.insert(path, (i, j, protected));
        if parent.is_some() && locked && !protected { continue; }
        if parent.is_some() || hits.iter().any(|&(k, _)| {
            items[k].category != row.category || items[k].clean_mode != row.clean_mode
                || items[k].default_checked != row.default_checked
        }) {
            manual.insert((i, j));
        }
        keep.insert((i, j));
    }
    for &(i, _) in manual.intersection(&keep) {
        let row = &mut items[i];
        if row.clean_mode != CleanMode::InspectOnly {
            row.category = RiskCategory::Review;
            row.default_checked = false;
            row.impact = "请核对文件用途".into();
        }
    }
    for (i, item) in items.iter_mut().enumerate() {
        let mut j = 0;
        item.matched_paths.retain(|_| { j += 1; keep.contains(&(i, j - 1)) });
        item.size_bytes = item.matched_paths.iter().map(|m| m.size_bytes).sum();
        item.file_count = item.matched_paths.iter().map(|m| m.file_count).sum();
    }
    items.retain(|it| !it.matched_paths.is_empty());
}

fn static_items(config: &RulesConfig) -> Vec<RuleScanItem> {
    if config.protection_error.is_some() { return Vec::new(); }
    config
        .rules
        .par_iter()
        .filter_map(|rule| {
            // Old external catalogs may still contain whole application homes.
            if matches!(rule.id.as_str(), "gradle-cache" | "npm-cache" | "pip-uv-cache" |
                "nuget-cache" | "rust-maturin-cache" | "jetbrains-caches" | "vscode-cached-vsix" |
                "vs-sdks-leftover" | "legacy-wechat-3x" | "jianying-user-data" | "android-avd" |
                "stm32-cube-repo" | "huawei-harmony-sdk") { return None; }
            let mut matched_paths = Vec::new();
            for pat in &rule.paths {
                let expanded = config.layout.expand(pat);
                let probe = expanded.replace(['*', '?'], "x");
                if !crate::environment::on_volume(Path::new(&probe), config.volume.unwrap_or('C')) {
                    continue;
                }
                for p in resolve_pattern_paths(&expanded) {
                    let Some(path) = p.to_str() else { continue };
                    if config.check_protected(&p).is_none() && p.is_dir() {
                        matched_paths.push(MatchedPath {
                            cache_kind: None,
                            stamp: None, path: path.to_owned(), size_bytes: 0, file_count: 0,
                        });
                    }
                }
            }
            if matched_paths.is_empty() {
                return None;
            }
            Some(RuleScanItem {
                id: rule.id.clone(),
                name: rule.name.clone(),
                category: rule.category.clone(),
                clean_mode: rule.clean_mode.clone(),
                default_checked: rule.default_checked,
                description: rule.description.clone(),
                impact: rule.impact.clone(),
                size_bytes: 0,
                file_count: 0,
                matched_paths,
            })
        })
        .collect()
}

pub(crate) fn collect_items(config: &RulesConfig, index: Option<&MftIndex>) -> Vec<RuleScanItem> {
    if config.protection_error.is_some() { return Vec::new(); }
    let mut items = static_items(config);
    items.extend(crate::catalog::discover(config));
    // Collect already-matched paths so heuristic discovery never double-counts
    let mut matched_norm = HashSet::new();
    for it in &items {
        for mp in &it.matched_paths {
            matched_norm.insert(normalize_path_str(&mp.path));
        }
    }

    // Run universal heuristic discovery (Electron/Chromium caches, generic updaters/logs, cold project builds)
    let heuristic_items = heuristics::discover(config, index, matched_norm);
    items.extend(heuristic_items);
    crate::policy::prepare(config, &mut items);
    finalize_items(config, &mut items);

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    items
}

/// Fast first-paint pass: scans built-in rules only (skips slow full-volume heuristic walk)
/// so the UI displays real results within ~1s while MFT + full discovery finish in background.
pub fn scan_rules_fast_pass(config: &RulesConfig, rules_source: &str) -> ScanReport {
    let start = Instant::now();
    let volume = config.volume.unwrap_or('C');
    let disk = get_disk_stats(&format!("{volume}:\\"));
    let memory = get_memory_stats();
    let mut items = static_items(config);
    crate::policy::prepare(config, &mut items);
    finalize_items(config, &mut items);
    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    build_scan_report(
        config,
        rules_source,
        disk,
        memory,
        "快速首屏扫描".to_string(),
        start.elapsed().as_millis(),
        items,
    )
}

fn build_scan_report(
    config: &RulesConfig,
    rules_source: &str,
    disk: DiskStats,
    memory: MemoryStats,
    engine_mode: String,
    scan_duration_ms: u128,
    items: Vec<RuleScanItem>,
) -> ScanReport {
    let mut safe_total = 0u64;
    let mut dev_total = 0u64;
    let mut review_total = 0u64;
    for item in &items {
        if item.clean_mode == CleanMode::InspectOnly { continue; }
        match item.category {
            RiskCategory::Safe => safe_total += item.size_bytes,
            RiskCategory::DevCache => dev_total += item.size_bytes,
            RiskCategory::Review => review_total += item.size_bytes,
        }
    }
    let mut display_protected = Vec::new();
    let mut seen_protected = HashSet::new();
    for raw in &config.protected_paths {
        let resolved = config.layout.expand(raw);
        let key = normalize_path_str(&resolved);
        if !key.is_empty() && seen_protected.insert(key) {
            display_protected.push(resolved);
        }
    }
    ScanReport {
        disk,
        memory,
        rules_source: rules_source.to_string(),
        engine_mode,
        is_elevated: is_elevated(),
        scan_duration_ms,
        total_reclaimable_bytes: safe_total + dev_total + review_total,
        safe_reclaimable_bytes: safe_total,
        dev_reclaimable_bytes: dev_total,
        review_reclaimable_bytes: review_total,
        items,
        protected_paths: display_protected,
        user_protected_paths: config.user_protected_paths.clone(),
    }
}

pub fn scan_rules(config: &RulesConfig, rules_source: &str, index: Option<&MftIndex>) -> ScanReport {
    let start = Instant::now();
    let volume = config.volume.unwrap_or('C');
    let disk = get_disk_stats(&format!("{volume}:\\"));
    let memory = get_memory_stats();
    let index = index.filter(|m| heuristics::usable(m, volume));
    let items = collect_items(config, index);
    let engine_mode = if index.is_some() {
        "NTFS $MFT 索引 + 文件特征核验".to_string()
    } else {
        "目录遍历 + 文件特征核验".to_string()
    };
    build_scan_report(
        config,
        rules_source,
        disk,
        memory,
        engine_mode,
        start.elapsed().as_millis(),
        items,
    )
}

/// Top directories: instant O(N) readout from NTFS $MFT index if available,
/// otherwise falls back to parallel directory scan (skipping slow Packages).
pub fn scan_top_dirs(mft: Option<&MftIndex>, limit: usize, min_bytes: u64) -> TopDirsReport {
    let start = Instant::now();
    if let Some(index) = mft {
        let entries = index
            .top_directories(limit, min_bytes)
            .into_iter()
            .map(|(path, size_bytes, file_count, group)| TopDirEntry {
                path,
                size_bytes,
                file_count,
                group,
            })
            .collect();
        return TopDirsReport {
            scan_duration_ms: start.elapsed().as_millis(),
            entries,
        };
    }

    let scan_roots: Vec<(String, PathBuf, Vec<&str>)> = vec![
        (
            "AppData\\Local".to_string(),
            PathBuf::from(expand_env_vars("%LOCALAPPDATA%")),
            vec!["packages"],
        ),
        (
            "AppData\\Roaming".to_string(),
            PathBuf::from(expand_env_vars("%APPDATA%")),
            vec![],
        ),
        (
            "用户目录".to_string(),
            PathBuf::from(expand_env_vars("%USERPROFILE%")),
            vec!["appdata"],
        ),
        ("ProgramData".to_string(), PathBuf::from("C:\\ProgramData"), vec![]),
        (
            "Program Files (x86)".to_string(),
            PathBuf::from("C:\\Program Files (x86)"),
            vec![],
        ),
    ];

    let mut candidate_dirs: Vec<(String, PathBuf)> = Vec::new();
    for (group, root, skip_names) in &scan_roots {
        if let Ok(rd) = fs::read_dir(root) {
            for entry in rd.flatten() {
                let m = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if !m.is_dir() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if skip_names.iter().any(|&s| s == name) {
                    continue;
                }
                candidate_dirs.push((group.clone(), entry.path()));
            }
        }
    }

    let mut entries: Vec<TopDirEntry> = candidate_dirs
        .par_iter()
        .filter_map(|(group, path)| {
            let (bytes, files) = dir_size_fast(path, &["packages"]);
            if bytes >= min_bytes {
                Some(TopDirEntry {
                    path: path.to_string_lossy().to_string(),
                    size_bytes: bytes,
                    file_count: files,
                    group: group.clone(),
                })
            } else {
                None
            }
        })
        .collect();

    entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    entries.truncate(limit);

    TopDirsReport {
        scan_duration_ms: start.elapsed().as_millis(),
        entries,
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}
