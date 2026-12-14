use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const EMBEDDED_RULES_JSON: &str = include_str!("../rules.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    Safe,
    DevCache,
    Review,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanMode {
    InspectOnly,
    RemoveDir,
    EmptyContents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanRule {
    pub id: String,
    pub name: String,
    pub category: RiskCategory,
    pub paths: Vec<String>,
    pub clean_mode: CleanMode,
    pub default_checked: bool,
    pub description: String,
    pub impact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub user_protected_paths: Vec<String>,
    pub rules: Vec<CleanRule>,
    #[serde(skip)]
    pub protection_error: Option<String>,
    #[serde(skip)]
    pub volume: Option<char>,
    #[serde(skip)]
    pub layout: crate::environment::Layout,
    #[serde(skip)]
    pub inventory: crate::inventory::Inventory,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UserProtectedFile {
    paths: Vec<String>,
}

pub fn user_protected_config_path() -> PathBuf {
    if let Ok(appdata) = env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join("C-Cleaner");
        return dir.join("user_protected.json");
    }
    PathBuf::from("user_protected.json")
}

fn read_protection() -> Result<Vec<String>, String> {
    read_protection_at(&user_protected_config_path())
}

fn read_protection_at(path: &Path) -> Result<Vec<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<UserProtectedFile>(&text)
            .map(|data| data.paths).map_err(|e| format!("保护名单损坏: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("无法读取保护名单: {e}")),
    }
}

pub fn load_user_protected_paths() -> Vec<String> {
    read_protection().unwrap_or_default()
}

pub fn save_user_protected_paths(paths: &[String]) -> Result<(), String> {
    let path = user_protected_config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建配置目录: {}", e))?;
    }
    let data = UserProtectedFile {
        paths: paths.to_vec(),
    };
    let json = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("保存失败: {}", e))
}

pub fn add_user_protected_path(raw: &str) -> Result<Vec<String>, String> {
    let cleaned = raw.trim().trim_matches('"').trim_end_matches('\\').to_string();
    if cleaned.is_empty() {
        return Err("路径不能为空".to_string());
    }
    let norm_new = normalize_path_str(&expand_env_vars(&cleaned));
    if !valid_local_path(&expand_env_vars(&cleaned)) {
        return Err("需要明确的本地绝对路径".into());
    }
    if norm_new.len() <= 3 {
        return Err("无需添加磁盘根目录（默认已受红线保护）".to_string());
    }
    let mut list = read_protection()?;
    let exists = list
        .iter()
        .any(|p| normalize_path_str(&expand_env_vars(p)) == norm_new);
    if exists {
        return Err("该路径已在保护名单中".to_string());
    }
    list.push(cleaned);
    save_user_protected_paths(&list)?;
    Ok(list)
}

pub fn remove_user_protected_path(target: &str) -> Result<Vec<String>, String> {
    let norm_target = normalize_path_str(&expand_env_vars(target));
    let mut list = read_protection()?;
    list.retain(|p| normalize_path_str(&expand_env_vars(p)) != norm_target);
    save_user_protected_paths(&list)?;
    Ok(list)
}

/// Accept only unambiguous drive-qualified Win32 paths. Reject namespaces,
/// ADS, device names, unexpanded variables and implicit current directories.
pub fn valid_local_path(raw: &str) -> bool {
    let path = raw.replace('/', "\\");
    let b = path.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":\\" {
        return false;
    }
    let tail = path[3..].strip_suffix('\\').unwrap_or(&path[3..]);
    tail.split('\\').all(|name| {
        if name.is_empty() || name.ends_with(['.', ' ']) || name.contains([':', '*', '?', '"', '<', '>', '|', '%'])
            || name.chars().any(char::is_control) {
            return false;
        }
        let base = name.split('.').next().unwrap().trim_end().to_ascii_uppercase();
        !matches!(base.as_str(), "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$")
            && !["COM", "LPT"].iter().any(|prefix| base.strip_prefix(prefix)
                .is_some_and(|n| n.chars().count() == 1 && "123456789¹²³".contains(n)))
    })
}

impl RulesConfig {
    /// Load external rules.json next to executable or current directory if present,
    /// otherwise fall back to the embedded rules.json, then attach user custom protected paths.
    pub fn load() -> (Self, String) {
        let mut candidates = Vec::new();
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("rules.json"));
            }
        }
        candidates.push(PathBuf::from("rules.json"));

        let (mut cfg, src) = 'loaded: {
            for path in candidates {
                if path.is_file() {
                    if let Ok(text) = fs::read_to_string(&path) {
                        if let Ok(cfg) = serde_json::from_str::<RulesConfig>(&text) {
                            break 'loaded (cfg, format!("external: {}", path.display()));
                        }
                    }
                }
            }
            let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON)
                .expect("Embedded rules.json must be valid");
            (cfg, "embedded".to_string())
        };

        cfg.layout = crate::environment::Layout::detect();
        cfg.attach_protection('C', cfg.layout.personal.clone(), read_protection());
        (cfg, src)
    }

    fn attach_protection(&mut self, volume: char, folders: Vec<String>, user: Result<Vec<String>, String>) {
        let cfg = self;
        cfg.volume = Some(volume);
        let mut ids = std::collections::HashSet::new();
        if cfg.rules.iter().any(|r| r.id.trim().is_empty() || !ids.insert(&r.id)
            || r.id.starts_with("heur-") || r.id.starts_with("dup-") || r.id == "large-file") {
            cfg.protection_error = Some("规则标识重复或使用保留名称".into());
        }
        let builtins: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        for p in builtins.protected_paths.into_iter().chain(folders) {
            let resolved = cfg.layout.expand(&p);
            for path in [p, resolved] {
                if !cfg.protected_paths.contains(&path) { cfg.protected_paths.push(path); }
            }
        }
        if let Ok(root) = env::var("SystemRoot") {
            for sub in ["System32", "SysWOW64", "WinSxS", "Installer"] {
                cfg.protected_paths.push(format!(r"{root}\{sub}"));
            }
        }
        cfg.protected_paths.push(user_protected_config_path().to_string_lossy().into_owned());
        match user {
            Ok(paths) => cfg.user_protected_paths.extend(paths),
            Err(e) => cfg.protection_error = Some(e),
        }
        let mut resolved = Vec::new();
        for raw in cfg.protected_paths.iter().chain(&cfg.user_protected_paths) {
            let path = expand_env_vars(raw);
            if valid_local_path(&path) {
                if let Ok(real) = fs::canonicalize(&path) {
                    let normalized = normalize_path_str(&real.to_string_lossy());
                    if normalized != normalize_path_str(&path) { resolved.push(normalized); }
                }
            } else if !path.starts_with(r"\\") || path.starts_with(r"\\?\") || path.starts_with(r"\\.\") {
                cfg.protection_error = Some(format!("保护路径无效: {raw}"));
                break;
            }
        }
        cfg.protected_paths.extend(resolved);
    }

    pub fn protection_keys(&self) -> Vec<String> {
        self.protected_paths.iter().chain(&self.user_protected_paths)
            .map(|p| normalize_path_str(&expand_env_vars(p))).collect()
    }

    /// Returns Some(reason) if the candidate path touches any built-in or user-defined protected path
    /// (either inside a protected path, equal to it, or an ancestor that would wipe it).
    pub fn check_protected(&self, target: &Path) -> Option<String> {
        self.check_rule(target, "")
    }

    pub fn check_rule(&self, target: &Path, id: &str) -> Option<String> {
        if let Some(e) = &self.protection_error { return Some(e.clone()); }
        let raw = target.to_str().unwrap_or_default();
        if !valid_local_path(raw) || self.volume.is_some_and(|v| !raw.as_bytes()[0].eq_ignore_ascii_case(&(v as u8))) {
            return Some("路径不明确或超出目标卷".into());
        }
        let target_norm = normalize_path_str(raw);
        if target_norm.split('\\').any(|s| matches!(s, ".ssh" | ".git" | "localhistory" |
            "codex-runtimes" | "globalstorage" | "workspacestorage" | "archived_sessions")) {
            return Some("版本历史、密钥或应用持久数据受保护".into());
        }
        if crate::catalog::protected(self, &target_norm) {
            return Some("Agent 工作区、配置或会话受保护".into());
        }
        if id.starts_with("heur-dl-") && !self.layout.under(&target_norm, &["DOWNLOADS"]) {
            return Some("下载目录已改变".into());
        }
        if !self.layout.paths.contains_key("DOWNLOADS") && target_norm.split('\\').any(|s| s == "downloads") {
            return Some("无法核实下载目录".into());
        }
        let components: Vec<_> = target_norm.split('\\').collect();
        if components.get(1) == Some(&"users") && (components.len() <= 3 ||
            matches!(components.get(3), Some(&"desktop" | &"documents" | &"pictures" | &"music" | &"videos"))
            || (components.len() == 4 && components[3] == "appdata")) {
            return Some("用户个人目录受保护".into());
        }
        if target_norm.len() <= 3 {
            return Some("禁止操作磁盘根目录".to_string());
        }

        for (key, path) in &self.layout.paths {
            if key == "TEMP" || key == "TMP" { continue; }
            let root = normalize_path_str(&path.to_string_lossy());
            if target_norm == root || is_subpath_of(&root, &target_norm) {
                return Some("系统或用户目录根受保护".into());
            }
            if key == "DOWNLOADS" && is_subpath_of(&target_norm, &root) {
                let tail = &target_norm[root.len() + 1..];
                if tail.contains('\\') || !crate::catalog::download_allowed(target, id) {
                    return Some("下载目录个人文件与子文件夹受保护".into());
                }
            }
        }
        let structural_roots = [
            &normalize_path_str(&expand_env_vars("%SystemRoot%")),
            &normalize_path_str(&expand_env_vars("%ProgramData%")),
            &normalize_path_str(&expand_env_vars("%ProgramFiles%")),
            "c:\\windows",
            "c:\\users",
            "c:\\program files",
            "c:\\program files (x86)",
            "c:\\programdata",
            &normalize_path_str(&expand_env_vars("%USERPROFILE%")),
            &normalize_path_str(&expand_env_vars("%USERPROFILE%\\AppData")),
            &normalize_path_str(&expand_env_vars("%LOCALAPPDATA%")),
            &normalize_path_str(&expand_env_vars("%APPDATA%")),
        ];
        for root in structural_roots {
            if !root.is_empty() && (target_norm == root || is_subpath_of(root, &target_norm)) {
                return Some(format!("命中系统/用户核心目录红线: {}", root));
            }
        }

        let all_protected = self
            .protected_paths
            .iter()
            .chain(self.user_protected_paths.iter());

        for raw in all_protected {
            let prot = normalize_path_str(&expand_env_vars(raw));
            if prot.is_empty() {
                continue;
            }
            if target_norm == prot
                || is_subpath_of(&target_norm, &prot)
                || is_subpath_of(&prot, &target_norm)
            {
                return Some(format!("命中保护名单: {}", raw));
            }
        }
        None
    }
}

pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_offset) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + end_offset;
                let var_name: String = chars[i + 1..end].iter().collect();
                if let Some(val) = lookup_env_case_insensitive(&var_name) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(&var_name);
                    out.push('%');
                }
                i = end + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn lookup_env_case_insensitive(name: &str) -> Option<String> {
    if let Ok(v) = env::var(name) {
        return Some(v);
    }
    let upper = name.to_uppercase();
    for (k, v) in env::vars() {
        if k.to_uppercase() == upper {
            return Some(v);
        }
    }
    None
}

pub fn normalize_path_str(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\").to_lowercase();
    if let Some(stripped) = s.strip_prefix("\\\\?\\") {
        s = stripped.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() == 3 && s.ends_with(":\\") {
        s.pop();
    }
    s
}

pub fn is_subpath_of(child: &str, parent: &str) -> bool {
    if child.len() <= parent.len() {
        return false;
    }
    child.starts_with(parent) && child.as_bytes().get(parent.len()) == Some(&b'\\')
}

pub fn resolve_pattern_paths(pattern: &str) -> Vec<PathBuf> {
    let expanded = expand_env_vars(pattern);
    if !valid_local_path(&expanded.replace(['*', '?'], "x")) { return Vec::new(); }
    if !expanded.contains(['*', '?']) {
        let p = PathBuf::from(&expanded);
        return if p.exists() { vec![p] } else { Vec::new() };
    }

    let path = Path::new(&expanded);
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Some(file_pat) = path.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if !parent.is_dir() {
        return Vec::new();
    }

    let mut matched = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if wildcard_match_ci(file_pat, &name) {
                matched.push(entry.path());
            }
        }
    }
    matched.sort();
    matched
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_rules_cannot_drop_builtins_or_redirected_folders() {
        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.protected_paths.clear();
        cfg.attach_protection('C', vec![r"C:\redirect\工作资料".into()], Ok(vec![]));
        assert!(cfg.protection_error.is_none());
        for path in [r"C:\Windows\System32\drivers", r"C:\redirect", r"C:\redirect\工作资料\doc.pdf"] {
            assert!(cfg.check_protected(Path::new(path)).is_some(), "{path}");
        }
        assert!(cfg.check_protected(Path::new(r"C:\redirect\other")).is_none());
        let duplicate = cfg.rules[0].clone();
        cfg.rules.push(duplicate);
        cfg.attach_protection('C', vec![], Ok(vec![]));
        assert!(cfg.protection_error.is_some());
    }

    #[test]
    fn protection_config_missing_vs_corrupt() {
        let f = crate::regression::Fixture::new();
        assert!(read_protection_at(&f.0.join("absent")).unwrap().is_empty());
        assert!(read_protection_at(&f.put("broken.json", b"{")).is_err());
        assert!(read_protection_at(&f.put("missing-field.json", b"{}")).is_err());
    }

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match_ci("*-updater", "antigravity-updater"));
        assert!(wildcard_match_ci("*-updater", "@deepseek-aidsh-desktop-updater"));
        assert!(!wildcard_match_ci("*-updater", "updater-extra"));
    }

    #[test]
    fn test_protected_paths_block_critical_targets() {
        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.user_protected_paths
            .push("C:\\Users\\TestUser\\STM32Cube".to_string());
        assert!(cfg.check_protected(Path::new("C:\\")).is_some());
        assert!(cfg.check_protected(Path::new("C:\\Windows\\System32")).is_some());
        assert!(cfg
            .check_protected(Path::new("C:\\Windows\\System32\\drivers"))
            .is_some());
        assert!(cfg.check_protected(Path::new("C:\\Windows\\Installer")).is_some());
        assert!(cfg.check_protected(Path::new("C:\\Users")).is_some());
        // Custom user protected path and its children must be blocked
        assert!(cfg
            .check_protected(Path::new("C:\\Users\\TestUser\\STM32Cube"))
            .is_some());
        assert!(cfg
            .check_protected(Path::new("C:\\Users\\TestUser\\STM32Cube\\Repository"))
            .is_some());
        // Allowed cache path
        assert!(cfg
            .check_protected(Path::new("C:\\ProgramData\\Lenovo\\devicecenter\\DriIns"))
            .is_none());
    }
}
