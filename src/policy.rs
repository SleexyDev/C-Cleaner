//! Narrow ambiguous catalog matches before grouping. Never delete a mixed parent.
use crate::{catalog, guard, rules::{CleanMode, RiskCategory, RulesConfig, normalize_path_str},
    safety::Features, scanner::RuleScanItem};
use std::{collections::HashSet, fs, path::Path, time::Duration};

pub fn inspect_only(item: &mut RuleScanItem, reason: &str) {
    item.clean_mode = CleanMode::InspectOnly;
    item.category = RiskCategory::Review;
    item.default_checked = false;
    item.impact = reason.into();
}

fn hex(s: &str, min: usize) -> bool {
    s.len() >= min && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn thumbnail(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    let Some(stem) = name.strip_suffix(".db") else { return false };
    stem.strip_prefix("thumbcache_").or_else(|| stem.strip_prefix("iconcache_"))
        .is_some_and(|s| matches!(s, "idx" | "custom_stream" | "exif" | "wide" | "wide_alternate" |
            "sr" | "16" | "32" | "48" | "96" | "256" | "768" | "1280" | "1920" | "2560"))
}

fn leaf_kind(id: &str, p: &Path) -> Option<&'static str> {
    if id == "heur-firefox-thumbnails" { return Some("firefox"); }
    if id.starts_with("heur-tools-") && p.file_name().is_some_and(|s| s.eq_ignore_ascii_case("__pycache__")) {
        return Some("pyc");
    }
    if matches!(id, "user-temp" | "windows-temp") || id.starts_with("heur-temp-") {
        return Some("temp");
    }
    if id.starts_with("heur-upd-") || matches!(id, "local-app-updaters" | "lenovo-driver-installers" | "google-updater") {
        return Some("setup");
    }
    if id.starts_with("heur-inst-dir-") && p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("SquirrelTemp") || n.eq_ignore_ascii_case("Downloader")) { return Some("setup"); }
    if id.starts_with("heur-gpu-steam-") { return None; }
    if id.starts_with("heur-gpu-") { return Some("shader"); }
    if id.starts_with("heur-uwp-") { return Some("temp"); }
    if id.starts_with("heur-app-cache-") {
        if id.ends_with("netease") || id.ends_with("qqmusic") || id.ends_with("bilibili") {
            return Some("media");
        }
        return Some("temp");
    }
    if id == "heur-sys-minidump" { return Some("dump"); }
    if id == "heur-sys-wer" { return Some("wer"); }
    if id.starts_with("heur-dev-") {
        let key = normalize_path_str(&p.to_string_lossy());
        if key.ends_with(r"\pkgs") { return Some("conda"); }
        if key.ends_with(r"\.android\cache") || key.ends_with(r"\.android\build-cache")
            || key.ends_with(r"\android\sdk\.temp") { return Some("temp"); }
    }
    None
}

fn leaf_matches(kind: &str, path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    let Some((stem, ext)) = name.rsplit_once('.') else { return false };
    match kind {
        "pyc" => ext == "pyc" && crate::context::python_bytecode(path),
        "firefox" => ext == "png" && stem.len() == 32 && hex(stem, 32),
        "shader" => hex(stem, 8) && matches!(ext, "bin" | "cache" | "shader" | "toc" | "parc" | "dxcache"),
        "dump" => ext == "dmp" && stem.split('-').count() == 3
            && stem.split('-').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
        "wer" => name == "report.wer" || ext == "dmp",
        "conda" => (name.ends_with(".tar.bz2") || ext == "conda")
            && stem.split('-').count() >= 3,
        "media" => ext == "log" || (hex(stem, 12) && matches!(ext, "tmp" | "cache" | "uc")),
        "temp" => matches!(ext, "tmp" | "log" | "dmp"),
        "setup" => catalog::installer(path),
        _ => false,
    }
}

fn old_file(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.modified().ok()
        .filter(|t| *t > std::time::UNIX_EPOCH).and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age >= Duration::from_secs(7 * 86400)))
}

// Each selected object has its own stamp. An unrelated file added after scanning
// can never become a target. Only descend into recognized cache subdirectories.
fn leaves(cfg: &RulesConfig, row: &mut RuleScanItem, kind: &str, root: &Path) {
    let template = row.matched_paths.remove(0);
    let mut stack = vec![(root.to_owned(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if !guard::plain_path(&dir) { continue; }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(ty) = entry.file_type() else { continue };
            if ty.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if depth < 3 && ((kind == "wer" && depth == 0) ||
                    (kind == "shader" && hex(&name, 4)) ||
                    (matches!(kind, "media" | "temp") && matches!(name.as_str(),
                        "temp" | "tmp" | "cache" | "logs" | "log" | "update" | "updater"))) {
                    stack.push((p, depth + 1));
                }
            } else if ty.is_file() && leaf_matches(kind, &p) && old_file(&p)
                && cfg.check_protected(&p).is_none() && guard::plain_path(&p) {
                let Some(path) = p.to_str() else { continue };
                let mut mp = template.clone();
                mp.path = path.into();
                row.matched_paths.push(mp);
            }
        }
    }
    row.matched_paths.sort_by(|a,b| a.path.cmp(&b.path));
    row.id = format!("heur-leaf-{kind}-{}", identity(root));
    row.clean_mode = CleanMode::RemoveDir;
    row.category = if kind == "pyc" { RiskCategory::DevCache } else { RiskCategory::Review };
    row.description = "仅列出至少七天未修改的匹配文件，保留目录及其他内容".into();
    row.impact = "请核对下列文件，关闭相关应用后再清理".into();
}

fn identity(p: &Path) -> String {
    blake3::hash(normalize_path_str(&p.to_string_lossy()).as_bytes()).to_hex().to_string()
}

// Accept a single, complete main revision in the copy-based Windows layout.
// Extra branches, symlinks, locks, training checkpoints or scripts disqualify it.
fn cached_snapshot(repo: &Path) -> Option<()> {
    let name = repo.file_name()?.to_str()?;
    if !name.starts_with("models--") || name.split("--").count() != 3 { return None; }
    let locks = repo.parent()?.join(".locks");
    if locks.try_exists().ok()? && (!guard::plain_path(&locks) || locks.join(name).try_exists().ok()?) {
        return None;
    }
    let mut stack = vec![repo.to_owned()];
    let mut revision = None;
    let (mut config, mut weights) = (false, false);
    while let Some(dir) = stack.pop() {
        if !guard::plain_path(&dir) { return None; }
        for e in fs::read_dir(dir).ok()? {
            let e = e.ok()?;
            let p = e.path();
            let rel = p.strip_prefix(repo).ok()?.to_str()?.replace('\\', "/");
            let parts: Vec<_> = rel.split('/').collect();
            let ty = e.file_type().ok()?;
            if ty.is_dir() {
                match parts.as_slice() {
                    ["refs" | "blobs" | "snapshots"] => (),
                    ["snapshots", rev] if rev.len() == 40 && hex(rev, 40) && revision.is_none() =>
                        revision = Some(rev.to_string()),
                    _ => return None,
                }
                stack.push(p);
            } else if ty.is_file() {
                match parts.as_slice() {
                    ["refs", "main"] => (),
                    ["blobs", hash] if matches!(hash.len(), 40 | 64) && hex(hash, 40) => (),
                    ["snapshots", _, "config.json"] => config = true,
                    ["snapshots", _, "model.safetensors" | "pytorch_model.bin"] => weights = true,
                    ["snapshots", _, "tokenizer.json" | "tokenizer_config.json" |
                        "generation_config.json" | "special_tokens_map.json" | "vocab.json" |
                        "merges.txt" | "tokenizer.model"] => (),
                    _ => return None,
                }
            } else { return None; }
        }
    }
    let main = repo.join("refs/main");
    if !config || !weights || !guard::plain_path(&main) || fs::metadata(&main).ok()?.len() > 42 {
        return None;
    }
    (fs::read_to_string(main).ok()?.trim() == revision?).then_some(())
}

fn managed(id: &str) -> bool {
    ["heur-gpu-", "heur-uwp-", "heur-app-cache-", "heur-ai-", "heur-sys-", "heur-old-",
     "heur-inst-dir-", "heur-ext-"].iter().any(|prefix| id.starts_with(prefix))
}

pub fn prepare(cfg: &RulesConfig, items: &mut Vec<RuleScanItem>) {
    crate::packages::split(cfg, items);
    let owns_root = |id: &str| managed(id) || id.starts_with("heur-sdk-node-") || id == "heur-firefox-thumbnails" || id.starts_with("heur-dev-") ||
        id.starts_with("heur-upd-") || matches!(id, "local-app-updaters" | "lenovo-driver-installers" | "google-updater");
    // Static rules can specify several roots. Give each installer source its own scope.
    let mut split = Vec::new();
    for row in items.iter_mut() {
        if row.matched_paths.len() > 1 && matches!(row.id.as_str(),
            "local-app-updaters" | "lenovo-driver-installers" | "google-updater" | "user-temp" | "windows-temp") {
            for mp in row.matched_paths.split_off(1) {
                let mut other = row.clone();
                other.matched_paths = vec![mp];
                split.push(other);
            }
        }
    }
    items.extend(split);
    let roots: HashSet<_> = items.iter().filter(|r| owns_root(&r.id))
        .flat_map(|r| &r.matched_paths).map(|mp| normalize_path_str(&mp.path)).collect();
    for row in items.iter_mut() {
        // Do not let generic cache discovery reintroduce an excluded subtree.
        row.matched_paths.retain(|mp| {
            let key = normalize_path_str(&mp.path);
            !key.match_indices('\\').any(|(n,_)| roots.contains(&key[..n]))
                && (!roots.contains(&key) || owns_root(&row.id))
        });
        if row.matched_paths.len() != 1 { continue; }
        let path = std::path::PathBuf::from(&row.matched_paths[0].path);
        let p = path.as_path();
        let leaf = p.file_name().unwrap_or_default().to_string_lossy();
        let id = row.id.clone();
        if let Some(kind) = leaf_kind(&id, p) {
            if id == "heur-uwp-temp" || id == "heur-gpu-game-shader" {
                let owner = p.ancestors().nth(if leaf == "TempState" { 1 } else { 2 })
                    .and_then(Path::file_name).unwrap_or_default().to_string_lossy();
                let title = crate::names::compact(owner.split('_').next().unwrap_or(&owner));
                row.name = format!("{title} {}", if kind == "shader" { "着色器缓存" } else { "临时文件" });
            }
            if id.ends_with("-feishu") || (id.ends_with("-dingtalk") && leaf.eq_ignore_ascii_case("updater")) {
                leaves(cfg, row, "setup", p);
            } else {
                leaves(cfg, row, kind, p);
            }
            continue;
        }
        if id == "windows-update-download" || id.starts_with("heur-old-") || id.starts_with("heur-inst-dir-")
            || id == "heur-sys-delivery-opt" || id == "heur-gpu-steam-downloading"
            || id == "heur-dl-partial" || (id.starts_with("heur-dev-") && leaf == "pre-commit") {
            row.description = "可能仍在使用，建议通过原软件或系统管理".into();
            row.name = row.name.replace("旧版本残留", "历史版本").replace("中断下载残包", "下载任务")
                .replace("下载中断残片文件", "未完成下载");
            if id.starts_with("heur-old-ver-") || id == "heur-gpu-steam-downloading" {
                row.name.push_str(&format!(" · {leaf}"));
            }
            inspect_only(row, "无法确认当前版本、回滚或续传状态");
        }
        if id == "heur-ai-huggingface" || id == "heur-ai-modelscope" {
            row.name = format!("{} · {}", row.name.replace("缓存", ""), crate::names::compact(
                leaf.strip_prefix("models--").unwrap_or(&leaf).rsplit("--").next().unwrap_or(&leaf)));
            row.description = "本地模型或数据集，可能包含离线或自行训练的文件".into();
            if id == "heur-ai-huggingface" && leaf.starts_with("models--") {
                row.impact = "仅在已有备份或确认可以重新下载时勾选".into();
            } else {
                inspect_only(row, "保留本地副本，可定位到目录核对");
            }
        }
        if matches!(id.as_str(), "heur-ai-torch" | "heur-ai-whisper") {
            row.description = "可能含有本地训练权重或离线模型".into();
            inspect_only(row, "未验证来源，保留本地副本");
        }
        if id.starts_with("heur-dl-") || id.starts_with("heur-inst-file-") {
            row.name = format!("{} · {}", if id == "heur-dl-partial" { "未完成下载" } else { "安装包" },
                leaf.chars().take(32).collect::<String>());
        }
        if id.starts_with("heur-old-") || id.starts_with("heur-dl-") || id.starts_with("heur-inst-file-")
            || id.starts_with("heur-ai-") || id == "heur-gpu-steam-downloading" {
            row.id.push_str(&format!("-{}", identity(p)));
        }
    }
    items.retain(|r| !r.matched_paths.is_empty());
}

// Re-evaluate mutable evidence at execution time, including metadata outside the stamp.
pub fn check(cfg: &RulesConfig, id: &str, p: &Path, directory: bool, f: &Features, batch: &[String])
    -> Result<Vec<std::fs::File>, &'static str> {
    if id.starts_with("heur-package-") || (id.starts_with("heur-ext-uuid-") && f.sensitive) {
        if !directory || f.shared || f.package_veto { return Err(f.protection_reason()); }
        if f.fresh { return Err("最近一天有改动或时间异常"); }
        return crate::packages::verify(cfg, id, p, f, batch);
    }
    if p.ancestors().any(|root| crate::packages::owns(cfg, root)) {
        return Err("软件包目录仅允许清理已核验的副本");
    }
    match block_reason(cfg, id, p, directory, f) {
        Some(reason) => Err(reason),
        None => Ok(Vec::new()),
    }
}

fn block_reason(cfg: &RulesConfig, id: &str, p: &Path, directory: bool, f: &Features) -> Option<&'static str> {
    if f.shared { return Some(f.protection_reason()); }
    if id.starts_with("heur-sdk-node-") {
        if !directory || !crate::context::node_location(cfg, p) {
            return Some("不在已识别的 node-gyp 版本目录内");
        }
        if f.sensitive { return Some(f.protection_reason()); }
        let Some(sdk) = &f.sdk else { return Some("无法核验版本目录"); };
        return sdk.issue();
    }
    if permitted(cfg, id, p, directory, f) { return None; }
    Some(if id.starts_with("heur-ext-") && !f.sensitive {
        if f.fresh { "插件文件最近一天有改动或时间异常" }
        else { "插件已启用或无法核实当前状态" }
    } else if id.starts_with("heur-ai-") {
        if f.within_month { "模型文件最近 30 天有改动或时间异常" }
        else { "模型可能被占用，或目录不符合完整下载快照结构" }
    } else if f.personal { f.protection_reason() }
    else { "文件用途或当前状态不符合清理条件" })
}

fn permitted(cfg: &RulesConfig, id: &str, p: &Path, directory: bool, f: &Features) -> bool {
    if f.shared { return false; }
    if let Some(rest) = id.strip_prefix("heur-leaf-") {
        let kind = rest.split('-').next().unwrap_or("");
        if directory || !old_file(p) || !leaf_matches(kind, p) { return false; }
        if kind == "firefox" { return crate::context::firefox_thumbnail(cfg, p); }
        return !f.personal;
    }
    if id.starts_with("heur-dl-") {
        return !directory && id.starts_with("heur-dl-installer") && catalog::download_allowed(p,id);
    }
    if id.starts_with("heur-inst-file-") { return !directory && old_file(p) && catalog::installer(p); }
    if id == "heur-sys-file-thumbcache" { return !directory && crate::context::explorer_db(cfg, p); }
    if id == "heur-sys-file-memory-dmp" { return !directory && !f.recent; }
    if id.starts_with("heur-ai-huggingface-") {
        return directory && !f.within_month && cached_snapshot(p).is_some();
    }
    if id.starts_with("heur-ext-") {
        return directory && !f.sensitive && !f.fresh && catalog::extension_inactive(p, id.starts_with("heur-ext-uuid-"));
    }
    if managed(id) || id == "windows-update-download" { return false; }
    if id.starts_with("heur-node-") {
        return !f.sensitive && p.parent().is_some_and(|parent| {
            let manifest = parent.join("package.json");
            manifest.is_file() && guard::plain_path(&manifest)
        });
    }
    if id.starts_with("heur-dev-") {
        // An unpacked dependency can legitimately contain code and icons.
        // Download-only caches such as pip and Cargo do not get that exception.
        let key = normalize_path_str(&p.to_string_lossy());
        if key.ends_with(r"\uv\cache") { return !f.personal || (!f.sensitive && f.verified_uv()); }
        let unpacked = [r"\pnpm\store", r"\yarn\cache", r"\.nuget\packages",
            r"\wrapper\dists"].iter().any(|suffix| key.ends_with(suffix));
        return !f.personal || (unpacked && !f.sensitive);
    }
    !directory || !f.personal
}
