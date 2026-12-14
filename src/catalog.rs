//! Explicit cache leaves only. Never treat a package manager home or agent workspace as a cache.
use crate::rules::{is_subpath_of, normalize_path_str, CleanMode, RiskCategory, RulesConfig};
use crate::scanner::{MatchedPath, RuleScanItem};
use std::{fs, path::{Path, PathBuf}, time::Duration};

const DEV: &[(&str, &str, &str)] = &[
    ("LOCALAPPDATA", r"npm-cache\_cacache", "npm 下载与内容索引"),
    ("APPDATA", r"npm-cache\_cacache", "npm 下载与内容索引"),
    ("LOCALAPPDATA", r"pnpm\store", "pnpm 共享依赖仓库"),
    ("LOCALAPPDATA", r"Yarn\Cache", "Yarn 依赖缓存"),
    ("LOCALAPPDATA", r"pip\Cache", "pip 下载和 wheel 缓存"),
    ("LOCALAPPDATA", r"uv\cache", "uv 包与构建缓存"),
    ("LOCALAPPDATA", r"pypoetry\Cache", "Poetry 下载缓存"),
    ("LOCALAPPDATA", r"NuGet\v3-cache", "NuGet HTTP 缓存"),
    ("USERPROFILE", r".nuget\packages", "NuGet 全局包"),
    ("USERPROFILE", r".gradle\wrapper\dists", "Gradle 发行包"),
    ("USERPROFILE", r".gradle\caches\modules-2\files-2.1", "Gradle 依赖缓存"),
    ("USERPROFILE", r".cargo\registry\cache", "Cargo 下载包"),
    ("CARGO_HOME", r"registry\cache", "Cargo 下载包"),
    ("GRADLE_USER_HOME", r"wrapper\dists", "Gradle 发行包"),
    ("GRADLE_USER_HOME", r"caches\modules-2\files-2.1", "Gradle 依赖缓存"),
    ("USERPROFILE", r"go\pkg\mod\cache\download", "Go 模块下载缓存"),
    ("GOPATH", r"pkg\mod\cache\download", "Go 模块下载缓存"),
    ("LOCALAPPDATA", "go-build", "Go 编译缓存"),
    ("APPDATA", r"Code\CachedExtensionVSIXs", "VS Code 插件安装包"),
    ("USERPROFILE", r".cache\pre-commit", "pre-commit 工具环境"),
    ("USERPROFILE", r"anaconda3\pkgs", "Anaconda 离线包缓存"),
    ("USERPROFILE", r"miniconda3\pkgs", "Miniconda 离线包缓存"),
    ("USERPROFILE", r"miniforge3\pkgs", "Miniforge 离线包缓存"),
    ("USERPROFILE", r".conda\pkgs", "Conda 离线包缓存"),
    ("LOCALAPPDATA", r"conda\conda\pkgs", "Conda 离线包缓存"),
    ("USERPROFILE", r".android\cache", "Android 构建临时缓存"),
    ("USERPROFILE", r".android\build-cache", "Android Build 缓存"),
    ("LOCALAPPDATA", r"Android\Sdk\.temp", "Android SDK 下载临时目录"),
];

const EXT_HOMES: &[(&str, &str)] = &[
    (".vscode", "VS Code"),
    (".vscode-insiders", "VS Code Insiders"),
    (".vscode-oss", "VSCodium"),
    (".cursor", "Cursor"),
    (".windsurf", "Windsurf"),
    (".trae", "Trae"),
    (".trae-cn", "Trae CN"),
    (".antigravity", "Antigravity"),
];

fn is_uuid_36(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn is_dot_uuid_dir(name: &str) -> bool {
    name.strip_prefix('.').is_some_and(is_uuid_36)
}

fn is_plain_single_dir_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0'])
}

pub(crate) fn metadata_json(path: &Path) -> Option<serde_json::Value> {
    if !crate::guard::plain_path(path) || fs::metadata(path).ok()?.len() > 8 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn versioned_extension(name: &str) -> bool {
    let Some((publisher, rest)) = name.split_once('.') else { return false };
    !publisher.is_empty() && rest.match_indices('-').any(|(i, _)|
        i > 0 && parse_version_dir(rest[i+1..].split('-').next().unwrap_or("")).is_some())
}

pub(crate) fn active_extension_dirs(ext_dir: &Path) -> Option<std::collections::HashSet<String>> {
    let mut active = std::collections::HashSet::new();
    let json = metadata_json(&ext_dir.join("extensions.json"))?;
    for entry in json.as_array()? {
        let mut found = false;
        for name in [
            entry.get("relativeLocation").and_then(|v| v.as_str()),
            entry.pointer("/location/fsPath").and_then(|v| v.as_str())
                .and_then(|s| s.rsplit(['/', '\\']).find(|s| !s.is_empty())),
            entry.pointer("/location/path").and_then(|v| v.as_str())
                .and_then(|s| s.rsplit(['/', '\\']).find(|s| !s.is_empty())),
        ].into_iter().flatten() {
            if !is_plain_single_dir_name(name) { return None; }
            active.insert(name.to_lowercase());
            found = true;
        }
        if !found { return None; }
    }
    Some(active)
}

pub fn extension_inactive(dir: &Path, uuid: bool) -> bool {
    let Some(root) = dir.parent() else { return false };
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else { return false };
    let Some(active) = active_extension_dirs(root) else { return false };
    if active.contains(&name.to_lowercase()) { return false; }
    if uuid {
        return is_dot_uuid_dir(name) && fs::metadata(dir)
            .is_ok_and(|m| is_older_than(&m, Duration::from_secs(86400)));
    }
    versioned_extension(name) && metadata_json(&root.join(".obsolete")).is_some_and(|map| map.get(name)
        .and_then(|v| v.as_bool()) == Some(true))
}

fn extension_candidate(
    id: String,
    title: String,
    path: &Path,
    description: &str,
    impact: &str,
) -> Option<RuleScanItem> {
    Some(RuleScanItem {
        id,
        name: title,
        category: RiskCategory::DevCache,
        clean_mode: CleanMode::RemoveDir,
        default_checked: false,
        description: description.into(),
        impact: impact.into(),
        size_bytes: 0,
        file_count: 0,
        matched_paths: vec![MatchedPath {
            path: path.to_str()?.into(),
            stamp: None,
            cache_kind: None,
            size_bytes: 0,
            file_count: 0,
        }],
    })
}

fn discover_vscode_extensions(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let Some(profile) = cfg.layout.paths.get("USERPROFILE") else {
        return;
    };
    let volume = cfg.volume.unwrap_or('C');
    for &(folder, label) in EXT_HOMES {
        let ext_dir = profile.join(folder).join("extensions");
        if !crate::environment::on_volume(&ext_dir, volume)
            || !crate::guard::plain_path(&ext_dir)
            || !ext_dir.is_dir()
        {
            continue;
        }
        let Some(active) = active_extension_dirs(&ext_dir) else { continue };
        let home_key = folder.trim_start_matches('.');

        // 1. Failed/aborted extension install temp directories: .<uuid> older than 24h.
        if let Ok(rd) = fs::read_dir(&ext_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_dot_uuid_dir(name) || active.contains(&name.to_lowercase()) {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_dir()
                    || !crate::guard::plain_path(&p)
                    || cfg.check_protected(&p).is_some()
                {
                    continue;
                }
                let old_enough = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|d| d >= Duration::from_secs(86400));
                if !old_enough {
                    continue;
                }
                let key = normalize_path_str(&p.to_string_lossy());
                if !seen.insert(key) {
                    continue;
                }
                if let Some(it) = extension_candidate(
                    format!("heur-ext-uuid-{home_key}"),
                    format!("{label} 插件安装残留"),
                    &p,
                    "插件安装或升级中断遗留的隐藏 UUID 临时目录（超过 24 小时未变动）",
                    "不影响已安装插件；清理前建议先关闭对应编辑器",
                ) {
                    out.push(it);
                }
            }
        }

        // 2. Obsolete old extension versions listed in .obsolete and absent from active extensions.json.
        let Some(serde_json::Value::Object(map)) = metadata_json(&ext_dir.join(".obsolete"))
            else { continue };
        for (name, val) in map {
            if val.as_bool() != Some(true) || !is_plain_single_dir_name(&name) || !versioned_extension(&name) {
                continue;
            }
            if active.contains(&name.to_lowercase()) {
                continue;
            }
            let p = ext_dir.join(&name);
            if !crate::environment::on_volume(&p, volume)
                || cfg.check_protected(&p).is_some()
                || !crate::guard::plain_path(&p)
                || !p.is_dir()
            {
                continue;
            }
            let key = normalize_path_str(&p.to_string_lossy());
            if !seen.insert(key) {
                continue;
            }
            if let Some(it) = extension_candidate(
                format!("heur-ext-obsolete-{home_key}"),
                format!("{label} 旧版插件"),
                &p,
                "由 .obsolete 标记且已不在 extensions.json 活动列表中的旧版插件目录",
                "不影响当前新版插件；清理前建议先关闭对应编辑器",
            ) {
                out.push(it);
            }
        }
    }
}

fn agents(cfg: &RulesConfig) -> Vec<(&'static str, PathBuf, &'static str)> {
    let mut out = Vec::new();
    for (key, sub, app, logs) in [
        ("USERPROFILE", ".codex", "Codex", "log"),
        ("CODEX_HOME", "", "Codex", "log"),
        ("USERPROFILE", ".claude", "Claude Code", "debug"),
        ("CLAUDE_CONFIG_DIR", "", "Claude Code", "debug"),
        ("USERPROFILE", r".gemini\antigravity", "Antigravity", "logs"),
        ("APPDATA", "Antigravity", "Antigravity", "logs"),
        ("APPDATA", "Codex", "Codex", "logs"),
        ("APPDATA", "Claude", "Claude", "logs"),
    ] {
        if let Some(root) = cfg.layout.paths.get(key) {
            let home = if sub.is_empty() { root.clone() } else { root.join(sub) };
            out.push((app, home, logs));
        }
    }
    out
}

pub fn agent_area(cfg: &RulesConfig, key: &str) -> bool {
    agents(cfg).iter().any(|(_, home, _)| {
        let root = normalize_path_str(&home.to_string_lossy());
        key == root || is_subpath_of(key, &root)
    })
}

fn log_folder(name: &str) -> bool {
    let bytes = name.as_bytes();
    (bytes.len() == 15 && bytes[8].eq_ignore_ascii_case(&b'T') &&
        bytes.iter().enumerate().all(|(i, b)| i == 8 || b.is_ascii_digit()))
        || name.strip_prefix("window").is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        || matches!(name, "exthost" | "renderer" | "main")
}

fn log_file(name: &str, debug: bool) -> bool {
    name.ends_with(".log") || (debug && name.strip_suffix(".txt").is_some_and(|id|
        id.len() == 36 && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
        })))
}

pub fn protected(cfg: &RulesConfig, key: &str) -> bool {
    agents(cfg).iter().any(|(_, home, logs)| {
        let root = normalize_path_str(&home.to_string_lossy());
        if key == root || is_subpath_of(&root, key) { return true; }
        if !is_subpath_of(key, &root) { return false; }
        let tail = &key[root.len()+1..];
        let first = tail.split('\\').next().unwrap_or("");
        if first == *logs {
            let mut parts = tail.split('\\');
            parts.next();
            let Some(file) = parts.next_back() else { return true };
            return !log_file(file, *logs == "debug") || !parts.all(log_folder);
        }
        !matches!(first, "gpucache" | "code cache" | "cache" | "cacheddata" | "dawncache")
    })
}

fn candidate(id: &str, title: &str, path: &Path, file: bool) -> Option<RuleScanItem> {
    Some(RuleScanItem {
        id: id.into(), name: title.into(),
        category: if file { RiskCategory::Review } else { RiskCategory::DevCache },
        clean_mode: if file { CleanMode::RemoveDir } else { CleanMode::EmptyContents },
        default_checked: false,
        description: if file { "仅列出超过 30 天的诊断日志".into() } else { "开发工具缓存目录".into() },
        impact: if file { "可能影响历史问题排查，请确认不再需要".into() }
            else { "可能需要重新下载或构建，离线环境请保留".into() },
        size_bytes: 0, file_count: 0,
        matched_paths: vec![MatchedPath { path: path.to_str()?.into(), stamp: None, cache_kind: None,
            size_bytes: 0, file_count: 0 }],
    })
}

pub fn discover(cfg: &RulesConfig) -> Vec<RuleScanItem> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let permitted = |p: &Path| crate::environment::on_volume(p, cfg.volume.unwrap_or('C'));
    let mut add = |p: PathBuf, name: &str| {
        if !permitted(&p) || cfg.check_protected(&p).is_some() || !p.is_dir() { return; }
        let key = normalize_path_str(&p.to_string_lossy());
        if seen.insert(key.clone()) {
            if let Some(it) = candidate(&format!("heur-dev-{key}"), name, &p, false) { out.push(it); }
        }
    };
    for &(key, sub, label) in DEV {
        if let Some(root) = cfg.layout.paths.get(key) { add(root.join(sub), label); }
    }
    if let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") {
        let base = local.join("JetBrains");
        if permitted(&base) && crate::guard::plain_path(&base) {
            if let Ok(rd) = fs::read_dir(base) {
                for e in rd.flatten() {
                    if !crate::guard::plain_path(&e.path()) { continue; }
                    let ver = e.file_name();
                    let title = crate::names::compact(&format!("JetBrains {}", ver.to_string_lossy()));
                    for leaf in ["caches", "index"] {
                        add(e.path().join(leaf), &format!("{title} 索引缓存"));
                    }
                }
            }
        }
    }
    for (app, home, logs) in agents(cfg) {
        let dir = home.join(logs);
        if !permitted(&dir) || !crate::guard::plain_path(&dir) { continue; }
        let mut stack = vec![(dir, 0)];
        while let Some((root, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&root) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
                let name = name.to_ascii_lowercase();
                let Ok(m) = e.metadata() else { continue };
                if m.is_dir() && depth < 4 && log_folder(&name) && crate::guard::plain_path(&p) {
                    stack.push((p, depth + 1));
                    continue;
                }
                if !m.is_file() || !log_file(&name, app == "Claude Code") ||
                    cfg.check_protected(&p).is_some() || !m.modified().ok().and_then(|t| t.elapsed().ok())
                    .is_some_and(|d| d >= Duration::from_secs(30 * 86400)) { continue; }
                let key = normalize_path_str(&p.to_string_lossy());
                if !seen.insert(key) { continue; }
                let id = format!("heur-agent-file-{app}");
                if let Some(it) = candidate(&id, &format!("{app} 历史诊断日志"), &p, true) { out.push(it); }
            }
        }
    }
    // Each SDK version is an independent target. Never offer the cache root.
    for root in crate::context::node_roots(cfg) {
        if !permitted(&root) || !crate::guard::plain_path(&root) { continue; }
        let Ok(entries) = fs::read_dir(&root) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            if !crate::context::version(&p) || !entry.file_type().is_ok_and(|t| t.is_dir())
                || !crate::guard::plain_path(&p) || cfg.check_protected(&p).is_some() { continue; }
            let key = normalize_path_str(&p.to_string_lossy());
            if !seen.insert(key.clone()) { continue; }
            let title = format!("node-gyp 编译依赖 · {}", entry.file_name().to_string_lossy());
            if let Some(mut row) = candidate(&format!("heur-sdk-node-{key}"), &title, &p, false) {
                row.clean_mode = CleanMode::RemoveDir;
                row.description = "Node.js 原生模块编译依赖".into();
                row.impact = "下次构建可能需要重新下载，请先结束编译，离线使用时请保留".into();
                out.push(row);
            }
        }
    }
    if let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") {
        let profiles = local.join(r"Mozilla\Firefox\Profiles");
        if permitted(&profiles) && crate::guard::plain_path(&profiles) {
            if let Ok(entries) = fs::read_dir(profiles) {
                for entry in entries.flatten() {
                    let p = entry.path().join("thumbnails");
                    if !crate::guard::plain_path(&p) || !p.is_dir() { continue; }
                    if let Some(it) = candidate("heur-firefox-thumbnails", "Firefox 网页缩略图", &p, false) {
                        out.push(it);
                    }
                }
            }
        }
    }
    discover_vscode_extensions(cfg, &mut seen, &mut out);
    discover_old_software_versions(cfg, &mut seen, &mut out);
    discover_downloads_installers(cfg, &mut seen, &mut out);
    discover_leftover_installers(cfg, &mut seen, &mut out);
    discover_system_caches(cfg, &mut seen, &mut out);
    discover_uwp_and_game_gpu_caches(cfg, &mut seen, &mut out);
    discover_ai_model_caches(cfg, &mut seen, &mut out);
    discover_social_and_media_caches(cfg, &mut seen, &mut out);
    out
}

const MIB: u64 = 1024 * 1024;
const SEVEN_DAYS: Duration = Duration::from_secs(7 * 86400);
const FOURTEEN_DAYS: Duration = Duration::from_secs(14 * 86400);

fn is_older_than(meta: &fs::Metadata, min_age: Duration) -> bool {
    meta.modified()
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|d| d >= min_age)
}

fn custom_candidate(
    id: String,
    title: String,
    category: RiskCategory,
    clean_mode: CleanMode,
    path: &Path,
    description: &str,
    impact: &str,
) -> Option<RuleScanItem> {
    Some(RuleScanItem {
        id,
        name: title,
        category,
        clean_mode,
        default_checked: false,
        description: description.into(),
        impact: impact.into(),
        size_bytes: 0,
        file_count: 0,
        matched_paths: vec![MatchedPath {
            path: path.to_str()?.into(),
            stamp: None,
            cache_kind: None,
            size_bytes: 0,
            file_count: 0,
        }],
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VersionStyle {
    SquirrelApp,
    NumericSemver,
}

fn parse_version_dir(name: &str) -> Option<(VersionStyle, Vec<u64>)> {
    let lower = name.to_ascii_lowercase();
    let (style, ver_str) = if let Some(rest) = lower.strip_prefix("app-") {
        (VersionStyle::SquirrelApp, rest)
    } else {
        (VersionStyle::NumericSemver, lower.as_str())
    };
    let mut parts = Vec::new();
    for seg in ver_str.split('.') {
        if seg.is_empty() || seg.len() > 8 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    let min_parts = match style {
        VersionStyle::SquirrelApp => 2,
        VersionStyle::NumericSemver => 3,
    };
    if parts.len() < min_parts || parts.len() > 4 {
        return None;
    }
    Some((style, parts))
}

fn is_multiversion_runtime_exempt(app_name: &str) -> bool {
    let lower = app_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "python"
            | "node"
            | "nodejs"
            | "java"
            | "jdk"
            | "jre"
            | "dotnet"
            | "rust"
            | "go"
            | "ruby"
            | "perl"
            | "php"
            | "android"
            | "microsoft"
            | "windows"
            | "windowsapps"
            | "packages"
            | "programs"
            | "temp"
            | "cache"
            | "google"
            | "mozilla"
            | "jetbrains"
            | "nvidia"
            | "amd"
            | "intel"
            | "llvm"
            | "mingw"
            | "msys64"
            | "conda"
            | "miniconda"
            | "anaconda"
            | "venv"
            | "sdk"
    ) || lower.contains("python")
        || lower.contains("sdk")
        || lower.contains("runtime")
}

fn collect_older_version_dirs(
    cfg: &RulesConfig,
    parent: &Path,
    app_name: &str,
    volume: char,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) -> bool {
    let Ok(rd) = fs::read_dir(parent) else {
        return false;
    };
    let mut squirrel_dirs: Vec<(Vec<u64>, PathBuf, fs::Metadata)> = Vec::new();
    let mut numeric_dirs: Vec<(Vec<u64>, PathBuf, fs::Metadata)> = Vec::new();

    for entry in rd.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some((style, ver)) = parse_version_dir(name) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() || !crate::guard::plain_path(&p) {
            continue;
        }
        match style {
            VersionStyle::SquirrelApp => squirrel_dirs.push((ver, p, meta)),
            VersionStyle::NumericSemver => numeric_dirs.push((ver, p, meta)),
        }
    }

    let has_squirrel = squirrel_dirs.len() >= 2;
    let app_key = app_name.to_ascii_lowercase();
    for mut group in [squirrel_dirs, numeric_dirs] {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| a.0.cmp(&b.0));
        // Always keep the highest numeric version directory untouched.
        let Some((max_ver, _, _)) = group.pop() else {
            continue;
        };
        for (ver, p, meta) in group {
            if ver == max_ver || !is_older_than(&meta, SEVEN_DAYS) {
                continue;
            }
            if !crate::environment::on_volume(&p, volume) || cfg.check_protected(&p).is_some() {
                continue;
            }
            let key = normalize_path_str(&p.to_string_lossy());
            if !seen.insert(key) {
                continue;
            }
            if let Some(it) = custom_candidate(
                format!("heur-old-ver-{app_key}"),
                format!("{app_name} 旧版本残留"),
                RiskCategory::Review,
                CleanMode::RemoveDir,
                &p,
                "检测到同应用存在更高版本号目录，此为超过 7 天未变动的旧版本目录",
                "已自动保留最高版本；清理前建议先关闭该软件并核对版本",
            ) {
                out.push(it);
            }
        }
    }
    has_squirrel
}

fn discover_old_software_versions(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") else {
        return;
    };
    let volume = cfg.volume.unwrap_or('C');
    let scan_roots = [local.clone(), local.join("Programs")];

    for root in scan_roots {
        if !crate::environment::on_volume(&root, volume)
            || !crate::guard::plain_path(&root)
            || !root.is_dir()
        {
            continue;
        }
        let Ok(rd) = fs::read_dir(&root) else {
            continue;
        };
        for entry in rd.flatten() {
            let app_dir = entry.path();
            let Some(app_name) = app_dir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_multiversion_runtime_exempt(app_name) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&app_dir) else {
                continue;
            };
            if !meta.is_dir() || !crate::guard::plain_path(&app_dir) {
                continue;
            }

            let is_squirrel =
                collect_older_version_dirs(cfg, &app_dir, app_name, volume, seen, out);

            // Also inspect <App>\versions\<X.Y.Z> multi-version layouts.
            let versions_dir = app_dir.join("versions");
            if versions_dir.is_dir() && crate::guard::plain_path(&versions_dir) {
                collect_older_version_dirs(cfg, &versions_dir, app_name, volume, seen, out);
            }

            // For Squirrel apps, check sibling packages\*.nupkg old update packages (keep newest 1).
            if is_squirrel {
                let pkg_dir = app_dir.join("packages");
                if pkg_dir.is_dir() && crate::guard::plain_path(&pkg_dir) {
                    if let Ok(prd) = fs::read_dir(&pkg_dir) {
                        let mut nupkgs: Vec<(std::time::SystemTime, PathBuf, fs::Metadata)> =
                            Vec::new();
                        for pe in prd.flatten() {
                            let pp = pe.path();
                            let is_nupkg = pp
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("nupkg"));
                            if !is_nupkg {
                                continue;
                            }
                            let Ok(pm) = fs::symlink_metadata(&pp) else {
                                continue;
                            };
                            if !pm.is_file() || !crate::guard::plain_path(&pp) {
                                continue;
                            }
                            let mtime = pm.modified().unwrap_or(std::time::UNIX_EPOCH);
                            nupkgs.push((mtime, pp, pm));
                        }
                        if nupkgs.len() >= 2 {
                            nupkgs.sort_by_key(|(t, _, _)| *t);
                            nupkgs.pop(); // Keep newest package
                            let app_key = app_name.to_ascii_lowercase();
                            for (_, pp, pm) in nupkgs {
                                if pm.len() < 5 * MIB || !is_older_than(&pm, FOURTEEN_DAYS) {
                                    continue;
                                }
                                if !crate::environment::on_volume(&pp, volume)
                                    || cfg.check_protected(&pp).is_some()
                                {
                                    continue;
                                }
                                let key = normalize_path_str(&pp.to_string_lossy());
                                if !seen.insert(key) {
                                    continue;
                                }
                                if let Some(it) = custom_candidate(
                                    format!("heur-old-pkg-{app_key}"),
                                    format!("{app_name} 升级残留包"),
                                    RiskCategory::DevCache,
                                    CleanMode::RemoveDir,
                                    &pp,
                                    "Squirrel 自动更新遗留的历史 .nupkg 升级包（已保留最新 1 份）",
                                    "不影响当前已安装版本",
                                ) {
                                    out.push(it);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn is_direct_installer_ext(ext: &str) -> bool {
    matches!(
        ext,
        "msi" | "msix" | "msixbundle" | "appx" | "appxbundle" | "msp"
    )
}

pub fn installer(path: &Path) -> bool {
    let ext = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    if is_direct_installer_ext(&ext) { return true; }
    if ext != "exe" { return false; }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    if stem.contains("portable") || stem.contains("uninstall") { return false; }
    stem.split(|c: char| !c.is_ascii_alphanumeric()).any(|part|
        matches!(part, "setup" | "install" | "installer" | "vcredist")
        || part.ends_with("setup") || part.ends_with("installer"))
}

pub fn download_allowed(path: &Path, id: &str) -> bool {
    if !id.starts_with("heur-dl-") { return false; }
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    if !meta.is_file() || !is_older_than(&meta, SEVEN_DAYS) { return false; }
    let ext = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    (id.starts_with("heur-dl-installer") && meta.len() >= 5*MIB && installer(path))
        || (id.starts_with("heur-dl-partial") && meta.len() >= MIB
            && (matches!(ext.as_str(), "crdownload" | "downloading" | "opdownload")
                || (ext == "part" && path.file_stem().is_some_and(|s| Path::new(s).extension().is_some()))))
}

fn discover_downloads_installers(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let Some(dl_dir) = cfg.layout.paths.get("DOWNLOADS") else {
        return;
    };
    let volume = cfg.volume.unwrap_or('C');
    if !crate::environment::on_volume(dl_dir, volume)
        || !crate::guard::plain_path(dl_dir)
        || !dl_dir.is_dir()
    {
        return;
    }
    let Ok(rd) = fs::read_dir(dl_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || !is_older_than(&meta, SEVEN_DAYS) {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let is_partial = matches!(
            ext.as_str(),
            "crdownload" | "part" | "downloading" | "opdownload"
        );
        let rule = if is_partial { "heur-dl-partial" } else { "heur-dl-installer" };
        if !download_allowed(&p, rule) || !crate::guard::plain_path(&p)
            || cfg.check_rule(&p, rule).is_some() { continue; }
        let key = normalize_path_str(&p.to_string_lossy());
        if !seen.insert(key) {
            continue;
        }
        let item = if is_partial {
            custom_candidate(
                "heur-dl-partial".into(),
                "下载中断残片文件".into(),
                RiskCategory::Review,
                CleanMode::RemoveDir,
                &p,
                "下载目录中超过 7 天未完成的浏览器/下载器中断残片（.crdownload / .part / .downloading）",
                "仅清理已中断的残片文件，请确认当前没有正在续传的下载任务",
            )
        } else {
            custom_candidate(
                "heur-dl-installer".into(),
                "下载目录残留安装包".into(),
                RiskCategory::Review,
                CleanMode::RemoveDir,
                &p,
                "下载目录根目录中超过 7 天未动的单个软件安装包（>= 5 MB）",
                "仅列出安装包文件，不影响下载目录内其他个人文档与文件夹，请核对是否已安装完成",
            )
        };
        if let Some(it) = item {
            out.push(it);
        }
    }
}

fn is_installer_dir_name(lower: &str) -> bool {
    matches!(
        lower,
        "update"
            | "updates"
            | "setup"
            | "install"
            | "installer"
            | "installers"
            | "downloader"
            | "pending"
            | "patch"
            | "patches"
    )
}

fn skip_installer_walk_dir(lower: &str) -> bool {
    matches!(
        lower,
        "package cache"
            | "windowsapps"
            | "programs"
            | ".git"
            | ".ssh"
            | "node_modules"
            | "microsoft"
            | "cache"
            | "cache_data"
            | "gpucache"
            | "code cache"
            | "dawncache"
            | "indexeddb"
            | "local storage"
            | "temp"
            | "tmp"
    )
}

fn discover_leftover_installers(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let volume = cfg.volume.unwrap_or('C');

    // 1. Well-known driver extraction, offline installer, and Windows upgrade leftover directories.
    let mut known_dirs: Vec<(PathBuf, &str, &str)> = vec![
        (PathBuf::from(format!(r"{volume}:\NVIDIA")), "NVIDIA 驱动解压安装包", "显卡驱动安装解压后遗留的本地介质"),
        (PathBuf::from(format!(r"{volume}:\AMD")), "AMD 驱动解压安装包", "显卡驱动安装解压后遗留的本地介质"),
        (PathBuf::from(format!(r"{volume}:\SWSetup")), "OEM 驱动安装包残留", "预装/官方驱动解压遗留目录"),
        (PathBuf::from(format!(r"{volume}:\Drivers")), "硬件驱动解压安装包", "驱动解压遗留目录，请确认不再需要重装"),
        (PathBuf::from(format!(r"{volume}:\eSupport")), "主板/OEM 驱动安装包残留", "出厂驱动安装介质，请确认是否保留"),
        (PathBuf::from(format!(r"{volume}:\$WINDOWS.~BT")), "Windows 升级临时目录", "Windows 大版本升级遗留临时文件（需管理员权限）"),
        (PathBuf::from(format!(r"{volume}:\$WINDOWS.~WS")), "Windows 升级介质目录", "Windows 升级助手遗留安装介质（需管理员权限）"),
    ];
    #[cfg(test)]
    known_dirs.clear(); // Unit tests must never inspect drive-root installation folders.
    if let Some(pd) = cfg.layout.paths.get("PROGRAMDATA") {
        known_dirs.push((pd.join(r"NVIDIA Corporation\Downloader"), "NVIDIA 驱动下载残留", "GeForce / NVIDIA App 历史驱动安装包"));
        known_dirs.push((pd.join(r"AMD\PPC"), "AMD 安装包缓存", "AMD 驱动安装缓存"));
        known_dirs.push((pd.join("Downloaded Installations"), "系统下载安装包缓存", "MSI/InstallShield 解压遗留目录"));
    }
    if let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") {
        known_dirs.push((local.join("Downloaded Installations"), "用户下载安装包缓存", "InstallShield 解压遗留目录"));
        known_dirs.push((local.join("SquirrelTemp"), "Squirrel 安装器临时缓存", "桌面应用安装器遗留的临时安装包"));
    }

    for (dir, title, desc) in known_dirs {
        if !crate::environment::on_volume(&dir, volume)
            || cfg.check_protected(&dir).is_some()
            || !crate::guard::plain_path(&dir)
            || !dir.is_dir()
        {
            continue;
        }
        let key = normalize_path_str(&dir.to_string_lossy());
        if !seen.insert(key.clone()) {
            continue;
        }
        if let Some(it) = custom_candidate(
            format!("heur-inst-dir-{key}"),
            title.into(),
            RiskCategory::Review,
            CleanMode::RemoveDir,
            &dir,
            desc,
            "不影响已安装程序或驱动，请确认不再需要离线重装介质",
        ) {
            out.push(it);
        }
    }

    // 2. Individual leftover installer/updater binaries inside AppData/ProgramData update/setup folders.
    let mut roots = Vec::new();
    for key in ["LOCALAPPDATA", "APPDATA", "PROGRAMDATA"] {
        if let Some(r) = cfg.layout.paths.get(key) {
            if crate::environment::on_volume(r, volume) && crate::guard::plain_path(r) {
                roots.push(r.clone());
            }
        }
    }
    for root in roots {
        let mut stack: Vec<(PathBuf, usize, bool)> = vec![(root, 0, false)];
        while let Some((dir, depth, in_inst_dir)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.is_dir() {
                    if depth >= 3 || skip_installer_walk_dir(&lower) || !crate::guard::plain_path(&p) {
                        continue;
                    }
                    let next_flag = in_inst_dir || is_installer_dir_name(&lower);
                    stack.push((p, depth + 1, next_flag));
                    continue;
                }
                if !in_inst_dir || !meta.is_file() || meta.len() < 10 * MIB || !is_older_than(&meta, SEVEN_DAYS) {
                    continue;
                }
                if !installer(&p) {
                    continue;
                }
                if !crate::environment::on_volume(&p, volume)
                    || !crate::guard::plain_path(&p)
                    || cfg.check_protected(&p).is_some()
                {
                    continue;
                }
                let key = normalize_path_str(&p.to_string_lossy());
                if !seen.insert(key) {
                    continue;
                }
                if let Some(it) = custom_candidate(
                    "heur-inst-file-appdata".into(),
                    "应用残留安装包".into(),
                    RiskCategory::Review,
                    CleanMode::RemoveDir,
                    &p,
                    "应用 update/setup/install 目录中超过 7 天未动的单个安装包（>= 10 MB）",
                    "请展开核对路径，确认对应软件已完成升级",
                ) {
                    out.push(it);
                }
            }
        }
    }
}

fn push_dir_if_valid(
    cfg: &RulesConfig,
    volume: char,
    dir: &Path,
    id: &str,
    title: &str,
    category: RiskCategory,
    clean_mode: CleanMode,
    description: &str,
    impact: &str,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    if !crate::environment::on_volume(dir, volume)
        || cfg.check_protected(dir).is_some()
        || !crate::guard::plain_path(dir)
        || !dir.is_dir()
    {
        return;
    }
    let key = normalize_path_str(&dir.to_string_lossy());
    if !seen.insert(key) {
        return;
    }
    if let Some(it) = custom_candidate(
        id.into(),
        title.into(),
        category,
        clean_mode,
        dir,
        description,
        impact,
    ) {
        out.push(it);
    }
}

fn discover_system_caches(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let volume = cfg.volume.unwrap_or('C');

    if let Some(sys_root) = cfg.layout.paths.get("SYSTEMROOT") {
        // 1. Complete kernel crash memory dump (single file, often 1-8 GB)
        let mem_dmp = sys_root.join("MEMORY.DMP");
        if crate::environment::on_volume(&mem_dmp, volume)
            && cfg.check_protected(&mem_dmp).is_none()
            && crate::guard::plain_path(&mem_dmp)
            && fs::symlink_metadata(&mem_dmp).is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            let key = normalize_path_str(&mem_dmp.to_string_lossy());
            if seen.insert(key) {
                if let Some(it) = custom_candidate(
                    "heur-sys-file-memory-dmp".into(),
                    "Windows 蓝屏内存转储 (MEMORY.DMP)".into(),
                    RiskCategory::Review,
                    CleanMode::RemoveDir,
                    &mem_dmp,
                    "系统蓝屏时生成的完整内存镜像文件（需管理员权限）",
                    "不影响系统运行；如近期无需排查蓝屏原因可安全删除",
                ) {
                    out.push(it);
                }
            }
        }

        // 2. Windows Minidump directory
        push_dir_if_valid(
            cfg,
            volume,
            &sys_root.join("Minidump"),
            "heur-sys-minidump",
            "Windows 蓝屏小转储日志 (Minidump)",
            RiskCategory::Review,
            CleanMode::EmptyContents,
            "系统蓝屏诊断小转储目录（需管理员权限）",
            "不影响系统运行；无需排查历史蓝屏时可清空",
            seen,
            out,
        );

        // 3. Windows Delivery Optimization (P2P update cache)
        push_dir_if_valid(
            cfg,
            volume,
            &sys_root.join(r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
            "heur-sys-delivery-opt",
            "Windows 传递优化更新缓存",
            RiskCategory::Review,
            CleanMode::EmptyContents,
            "Windows 更新与商店 P2P 分发缓存（需管理员权限）",
            "清空后不影响已安装更新，被服务占用的文件会自动跳过",
            seen,
            out,
        );
    }

    // 4. Windows Error Reporting (WER) archive & queue
    if let Some(pd) = cfg.layout.paths.get("PROGRAMDATA") {
        for sub in [
            r"Microsoft\Windows\WER\ReportArchive",
            r"Microsoft\Windows\WER\ReportQueue",
        ] {
            push_dir_if_valid(
                cfg,
                volume,
                &pd.join(sub),
                "heur-sys-wer",
                "Windows 错误报告缓存 (WER)",
                RiskCategory::Review,
                CleanMode::EmptyContents,
                "系统与应用程序崩溃错误报告归档",
                "不影响系统稳定性；无需提交或排查历史崩溃报告时可清空",
                seen,
                out,
            );
        }
    }

    // 5. Explorer thumbnail & icon cache files (single files, rebuilt automatically)
    if let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") {
        let explorer = local.join(r"Microsoft\Windows\Explorer");
        if crate::environment::on_volume(&explorer, volume)
            && crate::guard::plain_path(&explorer)
            && explorer.is_dir()
        {
            if let Ok(rd) = fs::read_dir(&explorer) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let is_cache_db = crate::policy::thumbnail(&p);
                    if !is_cache_db {
                        continue;
                    }
                    if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && m.len() > 0)
                        || !crate::environment::on_volume(&p, volume)
                        || !crate::guard::plain_path(&p)
                        || cfg.check_protected(&p).is_some()
                    {
                        continue;
                    }
                    let key = normalize_path_str(&p.to_string_lossy());
                    if !seen.insert(key) {
                        continue;
                    }
                    if let Some(it) = custom_candidate(
                        "heur-sys-file-thumbcache".into(),
                        "Windows 缩略图与图标缓存".into(),
                        RiskCategory::Review,
                        CleanMode::RemoveDir,
                        &p,
                        "资源管理器图片缩略图与图标本地缓存（thumbcache / iconcache）",
                        "清理后系统自动按需重建；资源管理器正在占用的文件会自动跳过",
                    ) {
                        out.push(it);
                    }
                }
            }
        }
    }
}

fn discover_uwp_and_game_gpu_caches(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let volume = cfg.volume.unwrap_or('C');

    if let Some(local) = cfg.layout.paths.get("LOCALAPPDATA") {
        // 1. AMD & Intel GPU shader caches
        for (sub, id, title) in [
            (r"AMD\DxCache", "heur-gpu-amd-dx", "AMD DirectX 着色器缓存"),
            (r"AMD\VkCache", "heur-gpu-amd-vk", "AMD Vulkan 着色器缓存"),
            (r"Intel\ShaderCache", "heur-gpu-intel", "Intel 核显着色器缓存"),
        ] {
            push_dir_if_valid(
                cfg,
                volume,
                &local.join(sub),
                id,
                title,
                RiskCategory::Review,
                CleanMode::EmptyContents,
                "显卡驱动编译生成的图形着色器缓存",
                "不影响驱动与游戏存档，下次启动游戏或图形程序自动重建",
                seen,
                out,
            );
        }

        // 2. Game Unreal Engine / D3DShaderCache under %LOCALAPPDATA%\<Game>\Saved\D3DShaderCache
        if crate::environment::on_volume(local, volume)
            && crate::guard::plain_path(local)
            && local.is_dir()
        {
            if let Ok(rd) = fs::read_dir(local) {
                for entry in rd.flatten() {
                    let game_dir = entry.path();
                    if !fs::symlink_metadata(&game_dir).is_ok_and(|m| m.is_dir())
                        || !crate::guard::plain_path(&game_dir)
                    {
                        continue;
                    }
                    let shader = game_dir.join("Saved").join("D3DShaderCache");
                    if shader.is_dir() {
                        push_dir_if_valid(
                            cfg,
                            volume,
                            &shader,
                            "heur-gpu-game-shader",
                            "游戏着色器缓存 (D3DShaderCache)",
                            RiskCategory::Review,
                            CleanMode::EmptyContents,
                            "游戏引擎生成的 D3D 着色器编译缓存",
                            "不影响游戏本体与存档，下次进游戏会重新编译着色器",
                            seen,
                            out,
                        );
                    }
                }
            }
        }

        // 3. UWP / Microsoft Store app temporary caches
        let pkgs = local.join("Packages");
        if crate::environment::on_volume(&pkgs, volume)
            && crate::guard::plain_path(&pkgs)
            && pkgs.is_dir()
        {
            if let Ok(rd) = fs::read_dir(&pkgs) {
                for entry in rd.flatten() {
                    let pkg = entry.path();
                    if !fs::symlink_metadata(&pkg).is_ok_and(|m| m.is_dir())
                        || !crate::guard::plain_path(&pkg)
                    {
                        continue;
                    }
                    for sub in ["TempState", r"AC\INetCache", r"AC\Temp"] {
                        let target = pkg.join(sub);
                        if target.is_dir() {
                            push_dir_if_valid(
                                cfg,
                                volume,
                                &target,
                                "heur-uwp-temp",
                                "微软商店应用临时缓存",
                                RiskCategory::Review,
                                CleanMode::EmptyContents,
                                "UWP / Microsoft Store 应用的 TempState 与临时网络缓存",
                                "不触碰应用配置与 LocalState 数据，占用中的文件自动跳过",
                                seen,
                                out,
                            );
                        }
                    }
                }
            }
        }
    }

    // 4. Steam stale interrupted downloads under Program Files (x86)\Steam\steamapps\downloading
    if let Some(pf86) = cfg.layout.paths.get("PROGRAMFILES(X86)") {
        let dl_dir = pf86.join(r"Steam\steamapps\downloading");
        if crate::environment::on_volume(&dl_dir, volume)
            && crate::guard::plain_path(&dl_dir)
            && dl_dir.is_dir()
        {
            if let Ok(rd) = fs::read_dir(&dl_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if !meta.is_dir() || !is_older_than(&meta, SEVEN_DAYS) {
                        continue;
                    }
                    push_dir_if_valid(
                        cfg,
                        volume,
                        &p,
                        "heur-gpu-steam-downloading",
                        "Steam 中断下载残包",
                        RiskCategory::Review,
                        CleanMode::RemoveDir,
                        "Steam steamapps\\downloading 中超过 7 天未继续的下载临时目录",
                        "请先关闭 Steam 并确认没有暂停中的游戏更新",
                        seen,
                        out,
                    );
                }
            }
        }
    }
}

fn discover_ai_model_caches(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let Some(profile) = cfg.layout.paths.get("USERPROFILE") else {
        return;
    };
    let volume = cfg.volume.unwrap_or('C');

    // 1. HuggingFace & ModelScope hubs (enumerate per model/dataset subfolder so user sees each model)
    for (rel, id, title, desc) in [
        (
            r".cache\huggingface\hub",
            "heur-ai-huggingface",
            "HuggingFace 本地模型缓存",
            "HuggingFace Hub 下载的本地模型权重与数据集缓存",
        ),
        (
            r".cache\modelscope\hub",
            "heur-ai-modelscope",
            "ModelScope 本地模型缓存",
            "ModelScope 下载的本地模型缓存",
        ),
    ] {
        let hub = profile.join(rel);
        if !crate::environment::on_volume(&hub, volume)
            || !crate::guard::plain_path(&hub)
            || !hub.is_dir()
        {
            continue;
        }
        let Ok(rd) = fs::read_dir(&hub) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if entry.file_name().to_string_lossy().starts_with('.') { continue; }
            if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            push_dir_if_valid(
                cfg,
                volume,
                &p,
                id,
                title,
                RiskCategory::Review,
                CleanMode::RemoveDir,
                desc,
                "模型体积较大且删除后需重新下载，请展开确认不再使用的模型",
                seen,
                out,
            );
        }
    }

    // 2. PyTorch checkpoints & Whisper models
    for (rel, id, title, desc) in [
        (
            r".cache\torch\hub\checkpoints",
            "heur-ai-torch",
            "PyTorch 模型权重缓存",
            "PyTorch Hub 缓存的预训练模型权重文件",
        ),
        (
            r".cache\whisper",
            "heur-ai-whisper",
            "Whisper 语音模型缓存",
            "Whisper 本地语音识别模型权重缓存",
        ),
    ] {
        push_dir_if_valid(
            cfg,
            volume,
            &profile.join(rel),
            id,
            title,
            RiskCategory::Review,
            CleanMode::EmptyContents,
            desc,
            "删除后下次推理会自动重新下载，离线环境请保留",
            seen,
            out,
        );
    }
}

fn discover_social_and_media_caches(
    cfg: &RulesConfig,
    seen: &mut std::collections::HashSet<String>,
    out: &mut Vec<RuleScanItem>,
) {
    let volume = cfg.volume.unwrap_or('C');

    // Pure cache/temp/updater leaves only; never touch chat databases, FileStorage, or xwechat protected roots.
    let entries: &[(&str, &str, &str, &str, &str)] = &[
        (
            "LOCALAPPDATA",
            r"Tencent\WeChat\Temp",
            "heur-app-cache-wechat-temp",
            "微信临时缓存",
            "微信运行临时文件，不涉及聊天记录与个人文件",
        ),
        (
            "APPDATA",
            r"Tencent\QQ\Temp",
            "heur-app-cache-qq-temp",
            "QQ 临时缓存",
            "QQ 运行临时缓存，不涉及聊天记录与接收文件",
        ),
        (
            "APPDATA",
            r"Tencent\WeCom\Temp",
            "heur-app-cache-wecom-temp",
            "企业微信临时缓存",
            "企业微信运行临时缓存，不涉及工作文件与聊天记录",
        ),
        (
            "APPDATA",
            r"DingTalk\updater",
            "heur-app-cache-dingtalk",
            "钉钉更新残留缓存",
            "钉钉升级遗留安装包与临时缓存",
        ),
        (
            "LOCALAPPDATA",
            r"DingTalk\Temp",
            "heur-app-cache-dingtalk",
            "钉钉更新残留缓存",
            "钉钉运行临时缓存，不涉及聊天记录",
        ),
        (
            "LOCALAPPDATA",
            r"Feishu\update",
            "heur-app-cache-feishu",
            "飞书更新残留缓存",
            "飞书客户端升级遗留缓存",
        ),
        (
            "LOCALAPPDATA",
            r"NetEase\CloudMusic\Cache",
            "heur-app-cache-netease",
            "网易云音乐播放缓存",
            "网易云音乐试听音频与封面缓存（不影响已下载歌曲）",
        ),
        (
            "LOCALAPPDATA",
            r"NetEase\CloudMusic\webdata\file",
            "heur-app-cache-netease",
            "网易云音乐播放缓存",
            "网易云音乐前端页面与图片资源缓存",
        ),
        (
            "APPDATA",
            r"Tencent\QQMusic\Cache",
            "heur-app-cache-qqmusic",
            "QQ 音乐播放缓存",
            "QQ 音乐在线试听临时缓存（不影响已下载歌曲）",
        ),
        (
            "LOCALAPPDATA",
            r"bilibili\Cache",
            "heur-app-cache-bilibili",
            "哔哩哔哩桌面端播放缓存",
            "B 站客户端视频流与封面临时缓存",
        ),
        (
            "LOCALAPPDATA",
            r"bilibili\logs",
            "heur-app-cache-bilibili",
            "哔哩哔哩桌面端播放缓存",
            "B 站客户端运行日志",
        ),
    ];

    for &(root_key, sub, id, title, desc) in entries {
        let Some(base) = cfg.layout.paths.get(root_key) else {
            continue;
        };
        push_dir_if_valid(
            cfg,
            volume,
            &base.join(sub),
            id,
            title,
            RiskCategory::Review,
            CleanMode::EmptyContents,
            desc,
            "仅清理纯临时/播放缓存，不影响聊天记录与已下载文件；清理前建议先关闭对应软件",
            seen,
            out,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regression::Fixture;
    use crate::rules::EMBEDDED_RULES_JSON;
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::SystemTime;

    fn set_mtime_days_ago(path: &Path, days: u64, is_dir: bool) {
        let mut opts = fs::OpenOptions::new();
        opts.access_mode(0x0000_0100); // FILE_WRITE_ATTRIBUTES
        if is_dir {
            opts.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
        }
        opts.open(path)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(days * 86400))
            .unwrap();
    }

    #[test]
    fn vscode_extension_junk_respects_age_active_list_and_traversal() {
        let f = Fixture::new();
        let ext = f.0.join(".vscode").join("extensions");
        // Old aborted UUID temp dir -> should be detected
        let old_uuid = ".a1f07b83-1465-469b-9f4a-02c67cce9ad1";
        f.put(&format!(".vscode/extensions/{old_uuid}/bin.dat"), &vec![1u8; 4096]);
        set_mtime_days_ago(&ext.join(old_uuid), 3, true);
        // Fresh UUID temp dir (< 24h) -> must be skipped
        let fresh_uuid = ".96470f64-7a4a-4924-82c3-f86d7fb663d1";
        f.put(&format!(".vscode/extensions/{fresh_uuid}/bin.dat"), &vec![1u8; 4096]);
        // Active extension -> must never be detected even if mistakenly listed in .obsolete
        f.put(".vscode/extensions/ms-dotnettools.csharp-11.10.7/app.dll", &vec![1u8; 4096]);
        // Obsolete old version -> should be detected
        f.put(".vscode/extensions/ms-dotnettools.csharp-2.160.4/app.dll", &vec![1u8; 4096]);
        // Normal active extension not in .obsolete -> must never be detected
        f.put(".vscode/extensions/openai.chatgpt-26.1/app.dll", &vec![1u8; 4096]);

        f.put(
            ".vscode/extensions/extensions.json",
            br#"[{"relativeLocation":"ms-dotnettools.csharp-11.10.7"}]"#,
        );
        f.put(
            ".vscode/extensions/.obsolete",
            br#"{"ms-dotnettools.csharp-2.160.4":true,"ms-dotnettools.csharp-11.10.7":true,"..\\escape":true,"false-entry":false}"#,
        );

        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.volume = f.0.to_str().unwrap().chars().next();
        cfg.layout.paths.insert("USERPROFILE".into(), f.0.clone());

        let items = discover(&cfg);
        let paths: Vec<String> = items
            .iter()
            .flat_map(|it| it.matched_paths.iter().map(|mp| mp.path.clone()))
            .collect();

        assert!(paths.iter().any(|p| p.ends_with(old_uuid)));
        assert!(paths.iter().any(|p| p.ends_with("ms-dotnettools.csharp-2.160.4")));
        assert!(!paths.iter().any(|p| p.ends_with(fresh_uuid)));
        assert!(!paths.iter().any(|p| p.ends_with("ms-dotnettools.csharp-11.10.7")));
        assert!(!paths.iter().any(|p| p.ends_with("openai.chatgpt-26.1")));
        assert!(items.iter().all(|it| !it.default_checked && it.clean_mode == CleanMode::RemoveDir));
    }

    #[test]
    fn old_software_versions_keep_highest_numeric_and_skip_runtimes() {
        let f = Fixture::new();
        let local = f.0.join("local");
        for ver in ["app-3.5.12", "app-3.6.2", "app-3.6.3"] {
            f.put(&format!("local/GitHubDesktop/{ver}/app.exe"), b"bin");
            set_mtime_days_ago(&local.join("GitHubDesktop").join(ver), 15, true);
        }
        // Numeric comparison check: 8.15.0 > 8.5.0 > 7.38.2
        for ver in ["7.38.2", "8.5.0", "8.15.0"] {
            f.put(&format!("local/JxBrowser/{ver}/core.dll"), b"bin");
            set_mtime_days_ago(&local.join("JxBrowser").join(ver), 15, true);
        }
        // Exempt runtime multi-version directory
        for ver in ["3.11.0", "3.12.0"] {
            f.put(&format!("local/Python/{ver}/python.exe"), b"bin");
            set_mtime_days_ago(&local.join("Python").join(ver), 30, true);
        }

        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.volume = f.0.to_str().unwrap().chars().next();
        cfg.layout.paths.insert("LOCALAPPDATA".into(), local);

        let items = discover(&cfg);
        let paths: Vec<String> = items
            .iter()
            .flat_map(|it| it.matched_paths.iter().map(|mp| mp.path.clone()))
            .collect();

        assert!(paths.iter().any(|p| p.ends_with("app-3.5.12")));
        assert!(paths.iter().any(|p| p.ends_with("app-3.6.2")));
        assert!(!paths.iter().any(|p| p.ends_with("app-3.6.3")));
        assert!(paths.iter().any(|p| p.ends_with("7.38.2")));
        assert!(paths.iter().any(|p| p.ends_with("8.5.0")));
        assert!(!paths.iter().any(|p| p.ends_with("8.15.0")));
        assert!(!paths.iter().any(|p| p.contains("Python")));
        assert!(items.iter().all(|it| !it.default_checked));
    }

    #[test]
    fn downloads_and_appdata_installers_protect_personal_files() {
        let f = Fixture::new();
        let dl = f.0.join("Downloads");
        let roaming = f.0.join("Roaming");
        let big = vec![0u8; 6 * MIB as usize];
        let huge = vec![0u8; 11 * MIB as usize];

        let old_msi = f.put("Downloads/node-v22.msi", &big);
        let old_setup = f.put("Downloads/ChromeSetup_x64.exe", &big);
        let fresh_msi = f.put("Downloads/fresh-app.msi", &big);
        let portable = f.put("Downloads/mytool.exe", &big);
        let doc = f.put("Downloads/report.pdf", &big);
        let nested_msi = f.put("Downloads/archive/kept.msi", &big);
        let app_updater = f.put("Roaming/DemoApp/files/setup/demo_1.4_update.exe", &huge);

        for p in [&old_msi, &old_setup, &portable, &doc, &nested_msi, &app_updater] {
            set_mtime_days_ago(p, 14, false);
        }
        let _ = fresh_msi;

        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.volume = f.0.to_str().unwrap().chars().next();
        cfg.layout.paths.insert("DOWNLOADS".into(), dl.clone());
        cfg.layout.paths.insert("APPDATA".into(), roaming);

        // Downloads root, personal docs, and nested subfolders remain hard-protected.
        assert!(cfg.check_protected(&dl).is_some());
        assert!(cfg.check_protected(&doc).is_some());
        assert!(cfg.check_protected(&nested_msi).is_some());
        assert!(cfg.check_protected(&old_msi).is_some());
        assert!(cfg.check_rule(&old_msi, "heur-dl-installer").is_none());

        let items = discover(&cfg);
        let paths: Vec<String> = items
            .iter()
            .flat_map(|it| it.matched_paths.iter().map(|mp| mp.path.clone()))
            .collect();

        assert!(paths.iter().any(|p| p.ends_with("node-v22.msi")));
        assert!(paths.iter().any(|p| p.ends_with("ChromeSetup_x64.exe")));
        assert!(!paths.iter().any(|p| p.ends_with("demo_1.4_update.exe")));
        assert!(!paths.iter().any(|p| p.ends_with("fresh-app.msi")));
        assert!(!paths.iter().any(|p| p.ends_with("mytool.exe")));
        assert!(!paths.iter().any(|p| p.ends_with("report.pdf")));
        assert!(!paths.iter().any(|p| p.ends_with("kept.msi")));
        assert!(items.iter().all(|it| !it.default_checked));
    }

    #[test]
    fn extended_system_uwp_gpu_ai_partial_and_media_caches() {
        let f = Fixture::new();
        let win = f.0.join("Windows");
        let pd = f.0.join("ProgramData");
        let local = f.0.join("Local");
        let roaming = f.0.join("Roaming");
        let dl = f.0.join("Downloads");
        let pf86 = f.0.join("PF86");

        // 1. Download partial fragment (> 1 MiB, > 7d) vs fresh fragment
        let big_part = vec![0u8; 2 * MIB as usize];
        let old_part = f.put("Downloads/movie.mp4.crdownload", &big_part);
        set_mtime_days_ago(&old_part, 10, false);
        let _fresh_part = f.put("Downloads/active.zip.part", &big_part);

        // 2. System caches: MEMORY.DMP, Minidump, WER, DeliveryOptimization, thumbcache
        f.put("Windows/MEMORY.DMP", &vec![1u8; 4096]);
        f.put("Windows/Minidump/010126.dmp", &vec![1u8; 4096]);
        f.put("ProgramData/Microsoft/Windows/WER/ReportArchive/r1/Report.wer", b"wer");
        f.put(
            "Windows/ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache/blob.dat",
            &vec![1u8; 4096],
        );
        f.put("Local/Microsoft/Windows/Explorer/thumbcache_256.db", &vec![1u8; 4096]);

        // 3. UWP TempState, AMD/Intel GPU shaders, Unreal shader cache, Steam downloading
        f.put("Local/Packages/DemoApp_123/TempState/tmp.bin", b"tmp");
        f.put("Local/AMD/DxCache/shader.bin", b"amd");
        f.put("Local/Intel/ShaderCache/shader.bin", b"intel");
        f.put("Local/MyGame/Saved/D3DShaderCache/dx.bin", b"ue");
        f.put("PF86/Steam/steamapps/downloading/730/chunk.bin", b"steam");
        set_mtime_days_ago(&pf86.join("Steam/steamapps/downloading/730"), 14, true);

        // 4. Conda pkgs, HuggingFace & PyTorch model caches, NetEase music cache
        f.put("miniconda3/pkgs/numpy.tar.bz2", b"pkg");
        f.put(".cache/huggingface/hub/models--demo--llm/weights.safetensors", b"ai");
        f.put(".cache/torch/hub/checkpoints/resnet.pth", b"pt");
        f.put("Local/NetEase/CloudMusic/Cache/song.uc", b"music");

        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.volume = f.0.to_str().unwrap().chars().next();
        cfg.layout.paths.insert("USERPROFILE".into(), f.0.clone());
        cfg.layout.paths.insert("SYSTEMROOT".into(), win);
        cfg.layout.paths.insert("PROGRAMDATA".into(), pd);
        cfg.layout.paths.insert("LOCALAPPDATA".into(), local);
        cfg.layout.paths.insert("APPDATA".into(), roaming);
        cfg.layout.paths.insert("DOWNLOADS".into(), dl);
        cfg.layout.paths.insert("PROGRAMFILES(X86)".into(), pf86);

        assert!(cfg.check_protected(&old_part).is_some());
        assert!(cfg.check_rule(&old_part, "heur-dl-partial").is_none());

        let items = discover(&cfg);
        let paths: Vec<String> = items
            .iter()
            .flat_map(|it| it.matched_paths.iter().map(|mp| mp.path.clone()))
            .collect();

        assert!(paths.iter().any(|p| p.ends_with("movie.mp4.crdownload")));
        assert!(!paths.iter().any(|p| p.ends_with("active.zip.part")));
        assert!(paths.iter().any(|p| p.ends_with("MEMORY.DMP")));
        assert!(paths.iter().any(|p| p.ends_with("Minidump")));
        assert!(paths.iter().any(|p| p.ends_with("ReportArchive")));
        assert!(paths.iter().any(|p| p.ends_with(r"DeliveryOptimization\Cache")));
        assert!(paths.iter().any(|p| p.ends_with("thumbcache_256.db")));
        assert!(paths.iter().any(|p| p.ends_with("TempState")));
        assert!(paths.iter().any(|p| p.ends_with(r"AMD\DxCache")));
        assert!(paths.iter().any(|p| p.ends_with(r"Intel\ShaderCache")));
        assert!(paths.iter().any(|p| p.ends_with("D3DShaderCache")));
        assert!(paths.iter().any(|p| p.ends_with(r"downloading\730")));
        assert!(paths.iter().any(|p| p.ends_with(r"miniconda3\pkgs")));
        assert!(paths.iter().any(|p| p.ends_with("models--demo--llm")));
        assert!(paths.iter().any(|p| p.ends_with("checkpoints")));
        assert!(paths.iter().any(|p| p.ends_with(r"CloudMusic\Cache")));
        assert!(items.iter().all(|it| !it.default_checked));
    }
}
