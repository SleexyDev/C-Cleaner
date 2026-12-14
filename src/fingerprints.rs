//! Structural fingerprints describe purpose. They never grant permission to clean.
use crate::{inventory::State, rules::{normalize_path_str, RiskCategory, RulesConfig},
    safety::Features, scanner::RuleScanItem};
use std::{collections::{BTreeSet, HashMap}, path::Path};

fn generic(s: &str) -> bool {
    matches!(s, "default" | "ebwebview" | "webview2" | "webview" | "user data" |
        "profiles" | "profile" | "users" | "data" | "cache" | "localcache" |
        "local" | "roaming" | "packages" | "crashpad" | "service worker" |
        "system profile" | "guest profile" | "browser" | "appdata")
        || s.starts_with("profile ") || s.bytes().all(|c| c.is_ascii_digit())
        || (s.len() >= 20 && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
}

// Display only. Keep original identifiers for inventory matching and grouping.
fn friendly_name(app: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    for word in app.split_whitespace() {
        let (base, packaged) = match word.rsplit_once('_') {
            Some((stem, id)) if !stem.is_empty() && id.len() == 13
                && id.bytes().all(|b| b.is_ascii_alphanumeric()) => (crate::names::package_base(stem), true),
            _ => (word, false),
        };
        let label = match base.to_ascii_lowercase().as_str() {
            "microsoft.microsoftofficehub" | "microsoftofficehub" => "Microsoft 365",
            "microsoft.gamingapp" => "Xbox",
            "microsoftwindows.client.cbs" => "Windows 系统组件",
            "microsoftwindows.client.webexperience" => "Windows 小组件",
            "openai.codex" | "codex" => "Codex",
            "claude-data" | "anthropic.claude" | "claude" => "Claude",
            "localstate" | "roamingstate" | "tempstate" | "ac" | "localcache" => continue,
            _ if packaged => base.rsplit('.').next().unwrap_or(base),
            _ => base,
        };
        if !words.iter().any(|s| s.eq_ignore_ascii_case(label)) {
            words.push(label.to_owned());
        }
    }
    if words.is_empty() { "未识别应用".into() } else { words.join(" ") }
}

fn owner(cfg: &RulesConfig, p: &Path) -> (String, String, String) {
    let raw = p.to_string_lossy().replace('/', "\\");
    let key = normalize_path_str(&raw);
    let base = ["LOCALAPPDATA","LOCALLOW","APPDATA","PROGRAMDATA","USERPROFILE"]
        .iter().filter_map(|k| cfg.layout.paths.get(*k))
        .filter(|r| crate::rules::is_subpath_of(&key, &normalize_path_str(&r.to_string_lossy())))
        .max_by_key(|r| r.components().count());
    let skip = base.map(|p| p.components().count().saturating_sub(1)).unwrap_or(1);
    let mut parts: Vec<_> = raw.split('\\').skip(skip).collect();
    parts.pop();
    let mut account = "";
    let mut names = Vec::new();
    for (i, s) in parts.iter().enumerate() {
        let lower = s.to_lowercase();
        if i > 0 && parts[i-1].eq_ignore_ascii_case("users") && s.len() >= 5 &&
            s.bytes().all(|b| b.is_ascii_digit()) { account = s; }
        if !generic(&lower) { names.push(*s); }
    }
    let first = names.first().copied().unwrap_or("未识别应用");
    let app = if names.len() > 1 && account.is_empty() &&
        !names[1].bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        if first.eq_ignore_ascii_case("Programs") { names[1].into() }
        else { format!("{first} {}", names[1]) }
    } else { first.to_string() };
    let app = app.trim_end_matches(".WebView2").trim_end_matches(".exe").to_string();
    let mut display = friendly_name(&app);
    if !account.is_empty() {
        display.push_str(&format!("（账号尾号 {}）", &account[account.len()-4..]));
    }
    let group = if base.is_none() || names.is_empty() { key }
        else {
            let scope = base.unwrap().to_string_lossy().to_lowercase();
            let identity = blake3::hash(format!("{scope}|{}|{account}", app.to_lowercase()).as_bytes());
            format!("{}|{}", identity.to_hex(), if account.is_empty() { "" } else { "account" })
        };
    (app, display, group)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum CacheKind {
    Web, Graphics, Script, Shader, DirectX, OpenGL, Offline, Unknown,
}

impl CacheKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Web => "网页资源缓存",
            Self::Graphics => "图形渲染缓存",
            Self::Script => "脚本编译缓存",
            Self::Shader => "着色器缓存",
            Self::DirectX => "DirectX 着色器缓存",
            Self::OpenGL => "OpenGL 着色器缓存",
            Self::Offline => "离线站点数据",
            Self::Unknown => "其他缓存",
        }
    }

    fn graphics(self) -> bool {
        matches!(self, Self::Graphics | Self::Shader | Self::DirectX | Self::OpenGL)
    }
}

fn fingerprint(path: &str, f: &Features) -> CacheKind {
    use CacheKind::*;
    match path.rsplit('\\').next().unwrap_or("") {
        "gpucache" | "dawngraphitecache" | "dawnwebgpucache" | "dawncache" => Graphics,
        "shadercache" | "shader_cache" | "grshadercache" => Shader,
        "dxcache" | "d3dscache" => DirectX,
        "glcache" => OpenGL,
        "code cache" => Script,
        "cachestorage" => Offline,
        "cache_data" if path.contains(r"\cache\") => Web,
        _ if f.indexes > 0 && (f.blocks > 0 || f.simple_entries > 0) => Web,
        _ => Unknown,
    }
}

fn cache_title(display: &str, kind: CacheKind) -> &'static str {
    let browser = matches!(display.to_ascii_lowercase().as_str(),
        "google chrome" | "chrome" | "microsoft edge" | "edge" | "brave" |
        "bravesoftware brave-browser" | "vivaldi" | "opera" | "chromium");
    match kind {
        CacheKind::Offline => "离线站点数据",
        CacheKind::Unknown => "应用缓存",
        _ if browser && kind.graphics() => "图形缓存",
        _ if browser => "网页缓存",
        _ => "应用缓存",
    }
}

pub fn describe(cfg: &RulesConfig, item: &mut RuleScanItem, f: &Features) {
    let was_safe = item.category == RiskCategory::Safe;
    let browser = item.id.starts_with("heur-chromium-");
    let logs = item.id.starts_with("heur-log-");
    let updater = item.id.starts_with("heur-upd-");
    if !(browser || logs || updater) { return; }
    let path = Path::new(&item.matched_paths[0].path);
    let key = normalize_path_str(&item.matched_paths[0].path);
    let (app, display, group) = owner(cfg, path);
    let kind = fingerprint(&key, f);
    let (family, purpose) = if browser {
        item.matched_paths[0].cache_kind = Some(kind);
        (cache_title(&display, kind), kind.label())
    }
        else if updater { ("安装更新", "安装或更新文件") }
        else if f.dumps > 0 { ("诊断", "崩溃转储") } else { ("诊断", "运行日志") };
    let agent = crate::catalog::agent_area(cfg, &key);
    let state = cfg.inventory.state(&app);
    let residual = state == State::Missing && !f.within_month && !f.personal && !f.shared
        && !agent && !group.ends_with("|account") && !key.ends_with(r"\cachestorage");
    if residual || agent || app == "未识别应用" || state == State::Missing ||
        key.ends_with(r"\cachestorage") || group.ends_with("|account") {
        item.default_checked = false;
        item.category = RiskCategory::Review;
    }
    let status = match state {
        State::Present => "已登记且安装目录存在",
        State::Missing if residual => "登记目录已不存在，文件至少 30 天未更新，仍需确认软件是否迁移",
        State::Missing => "登记目录缺失，安装状态待核对",
        State::Unknown => "未确认安装状态，可能为便携版或系统组件",
    };
    let suffix = if residual { " · 疑似卸载残留" } else { "" };
    let label = if browser && kind == CacheKind::Offline { "离线数据" }
        else if browser { family }
        else if updater { "更新文件" }
        else if f.logs == f.files { "运行日志" }
        else if f.dumps == f.files { "崩溃记录" }
        else { "诊断文件" };
    item.name = format!("{} {label}{suffix}", crate::names::compact(&display));
    let engine = if key.contains(r"\ebwebview\") || key.contains(r"\webview2\") {
        "WebView2 · "
    } else if browser && f.simple_entries > 0 && f.indexes > 0 {
        "分文件缓存 · "
    } else { "" };
    item.description = format!("{engine}{purpose} · {status}");
    if item.category == RiskCategory::Review && was_safe {
        item.impact = "请先核对所属应用、账号和离线数据".into();
    }
    // Separate storage scopes, accounts, offline content and different risk decisions.
    let offline = key.ends_with(r"\cachestorage");
    let family = if browser && kind == CacheKind::Unknown { "unknown-cache" } else { family };
    item.id = format!("heur-group-{group}-{family}-{offline}-{residual}-{}-{:?}", f.personal || f.shared, item.category);
    if item.default_checked { item.id.push_str("-recommended"); }
}

pub fn merge(items: &mut Vec<RuleScanItem>) {
    let mut rows: Vec<RuleScanItem> = Vec::new();
    let mut groups = HashMap::<String, usize>::new();
    for mut item in items.drain(..) {
        if item.id == "nvidia-shader-cache" {
            let (windows, nvidia): (Vec<_>, Vec<_>) = std::mem::take(&mut item.matched_paths)
                .into_iter().partition(|mp| normalize_path_str(&mp.path).ends_with(r"\d3dscache"));
            for (id, name, paths) in [
                ("nvidia-shader-cache", "NVIDIA 着色器缓存", nvidia),
                ("windows-directx-shaders", "Windows 着色器缓存", windows),
            ] {
                if paths.is_empty() { continue; }
                let mut row = item.clone();
                row.id = id.into();
                row.name = name.into();
                row.matched_paths = paths;
                for mp in &mut row.matched_paths {
                    mp.cache_kind = Some(fingerprint(&normalize_path_str(&mp.path), &Features::default()));
                }
                rows.push(row);
            }
            continue;
        }
        if item.id.starts_with("heur-group-")
            || item.id.starts_with("heur-package-download-")
            || item.id.starts_with("heur-package-plugin-")
            || item.id.starts_with("heur-agent-file-")
            || item.id.starts_with("heur-ext-")
            || item.id.starts_with("heur-old-")
            || item.id.starts_with("heur-dl-installer")
            || item.id.starts_with("heur-dl-partial")
            || item.id.starts_with("heur-inst-file-")
            || item.id.starts_with("heur-sys-")
            || item.id.starts_with("heur-uwp-")
            || item.id.starts_with("heur-gpu-")
            || item.id.starts_with("heur-ai-")
            || item.id.starts_with("heur-app-cache-")
        {
            if let Some(&idx) = groups.get(&item.id) {
                let row = &mut rows[idx];
                if row.clean_mode == item.clean_mode && row.category == item.category &&
                    row.default_checked == item.default_checked {
                    if row.name != item.name && row.id.contains("-诊断-") {
                        let suffix = if row.name.ends_with(" · 疑似卸载残留") { " · 疑似卸载残留" } else { "" };
                        let title = row.name.trim_end_matches(suffix);
                        if let Some((product, _)) = title.rsplit_once(' ') {
                            row.name = format!("{product} 诊断文件{suffix}");
                        }
                    }
                    row.matched_paths.append(&mut item.matched_paths);
                    for (dest, src) in [(&mut row.description, item.description), (&mut row.impact, item.impact)] {
                        let mut parts: BTreeSet<_> = dest.split(" · ").collect();
                        parts.extend(src.split(" · "));
                        *dest = parts.into_iter().collect::<Vec<_>>().join(" · ");
                    }
                    continue;
                }
            }
            groups.insert(item.id.clone(), rows.len());
        }
        rows.push(item);
    }
    // Shortened names can collide. Refine the visible title only after grouping.
    let mut counts = HashMap::new();
    for row in &rows {
        *counts.entry(row.name.clone()).or_insert(0usize) += 1;
    }
    for row in &mut rows {
        if counts[&row.name] > 1 && row.name.ends_with(" 应用缓存") {
            let purpose = |kind: Option<CacheKind>| match kind {
                Some(k) if k.graphics() => "图形缓存",
                Some(CacheKind::Web) => "网页缓存",
                Some(CacheKind::Script) => "脚本缓存",
                _ => "应用缓存",
            };
            if let Some(first) = row.matched_paths.first() {
                let label = purpose(first.cache_kind);
                if row.matched_paths.iter().all(|p| purpose(p.cache_kind) == label) {
                    row.name.truncate(row.name.len() - "应用缓存".len());
                    row.name.push_str(label);
                }
            }
        }
        if row.id.starts_with("heur-group-") {
            row.name = row.name.replace(" 应用缓存", " 缓存");
        }
        row.matched_paths.sort_by(|a,b| (a.cache_kind, &a.path).cmp(&(b.cache_kind, &b.path)));
        row.size_bytes = row.matched_paths.iter().map(|m| m.size_bytes).sum();
        row.file_count = row.matched_paths.iter().map(|m| m.file_count).sum();
    }
    *items = rows;
}
