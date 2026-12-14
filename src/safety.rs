#[cfg(test)]
use crate::rules::RulesConfig;
use std::fs;
use std::path::Path;


/// High-value personal/work file extensions that must NEVER be auto-marked as safe cache.
const HIGH_VALUE_EXTS: &[&str] = &[
    // Documents & Office
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "ods", "pages", "numbers",
    "key", "epub", "xmind", "csv",
    // Creative & CAD
    "psd", "ai", "sketch", "fig", "xd", "prproj", "aep", "blend", "c4d", "dwg", "dxf", "max",
    // Personal Photos & Media
    "jpg", "jpeg", "png", "heic", "raw", "cr2", "nef", "mp4", "mov", "mkv", "avi", "flac",
    "wav", "mp3",
    // Databases & Credentials
    "sqlite", "sqlite3", "db", "mdb", "accdb", "db-wal", "db-shm", "sqlite-wal", "sqlite-shm",
    "db-journal", "sqlite-journal", "kdbx", "pfx", "p12", "pem", "crt", "ovpn",
    // Source code & notes
    "rs", "py", "c", "cpp", "h", "hpp", "java", "kt", "go", "ts", "tsx", "js", "jsx", "vue",
    "cs", "swift", "md", "tex", "sql", "sav", "save", "wallet", "pt", "pth", "safetensors", "ckpt", "pkl", "ipynb",
];

#[derive(Default, Debug, Clone)]
pub struct Features {
    pub bytes: u64,
    pub files: u64,
    pub logs: u64,
    pub dumps: u64,
    pub blocks: u64,
    pub indexes: u64,
    pub recent: bool,
    pub fresh: bool,
    pub within_month: bool,
    pub simple_entries: u64,
    pub shared: bool,
    pub personal: bool,
    pub sensitive: bool,
    pub package_veto: bool,
    pub sdk: Option<crate::context::NodeSdk>,
    uv_root: bool,
    uv_archives: std::collections::HashSet<std::path::PathBuf>,
    loose_asset: bool,
    database: bool,
    credential: bool,
    source: bool,
    media: bool,
    private_dir: bool,
    unknown: bool,
    deep: bool,
    invalid_time: bool,
    data_zero: bool,
    nested: bool,
    unexpected_dir: bool,
    // Separate bits for the root, js and wasm. Never combine evidence across branches.
    branches: u8,
    headers: u8,
    real_indexes: u8,
    entries: u8,
}

fn branch(path: &Path, depth: usize) -> u8 {
    if depth == 1 { return 1; }
    if depth != 2 { return 0; }
    match path.parent().and_then(Path::file_name).and_then(|n| n.to_str()) {
        Some(n) if n.eq_ignore_ascii_case("js") => 2,
        Some(n) if n.eq_ignore_ascii_case("wasm") => 4,
        _ => 0,
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Decision { Discourage, Review, Manual, Recommend }

fn decision(score: u8) -> Decision {
    match score {
        95.. => Decision::Recommend,
        80.. => Decision::Manual,
        60.. => Decision::Review,
        _ => Decision::Discourage,
    }
}

impl Features {
    pub fn for_root(path: &Path) -> Self {
        let mut f = Self::default();
        f.uv_root = path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("cache"))
            && path.parent().and_then(Path::file_name).is_some_and(|n| n.eq_ignore_ascii_case("uv"));
        if crate::context::version(path) && path.parent().and_then(Path::file_name)
            .is_some_and(|s| s.eq_ignore_ascii_case("Cache") || s.eq_ignore_ascii_case(".node-gyp")) {
            f.sdk = Some(Default::default());
        }
        f
    }

    pub fn branch_features(&self) -> Self {
        Self { uv_root: self.uv_root, sdk: self.sdk.as_ref().map(|_| Default::default()),
            ..Default::default() }
    }

    pub fn verified_uv(&self) -> bool {
        self.uv_root && !self.loose_asset && !self.uv_archives.is_empty()
            && self.uv_archives.iter().all(|p| crate::context::uv_package(p))
    }

    pub fn protection_reason(&self) -> &'static str {
        if self.shared { "包含硬链接或无法确认文件归属" }
        else if self.credential { "包含密钥或登录凭据" }
        else if self.private_dir { "包含存档、备份或应用持久数据" }
        else if self.database { "包含数据库，无法确认删除后能否重建" }
        else if self.source { "包含源码，未确认属于可重建的开发依赖" }
        else if self.media { "包含图片或音视频，未确认属于可重建的缓存" }
        else { "包含文档、模型或其他需保留的数据" }
    }

    pub fn merge(&mut self, other: Self) {
        self.loose_asset |= other.loose_asset;
        self.uv_archives.extend(other.uv_archives);
        if let (Some(dst), Some(src)) = (&mut self.sdk, other.sdk) { dst.merge(src); }
        self.database |= other.database;
        self.credential |= other.credential;
        self.source |= other.source;
        self.media |= other.media;
        self.private_dir |= other.private_dir;
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.files = self.files.saturating_add(other.files);
        self.logs = self.logs.saturating_add(other.logs);
        self.dumps = self.dumps.saturating_add(other.dumps);
        self.blocks = self.blocks.saturating_add(other.blocks);
        self.indexes = self.indexes.saturating_add(other.indexes);
        self.recent |= other.recent;
        self.fresh |= other.fresh;
        self.within_month |= other.within_month;
        self.simple_entries += other.simple_entries;
        self.shared |= other.shared;
        self.personal |= other.personal;
        self.sensitive |= other.sensitive;
        self.package_veto |= other.package_veto;
        self.unknown |= other.unknown;
        self.deep |= other.deep;
        self.invalid_time |= other.invalid_time;
        self.data_zero |= other.data_zero;
        self.nested |= other.nested;
        self.unexpected_dir |= other.unexpected_dir;
        self.branches |= other.branches;
        self.headers |= other.headers;
        self.real_indexes |= other.real_indexes;
        self.entries |= other.entries;
    }

    pub fn observe(&mut self, path: &Path, depth: usize, meta: &fs::Metadata, links: u32) {
        if let Some(sdk) = &mut self.sdk { sdk.observe(path, depth, meta.is_dir(), meta.len()); }
        if meta.is_dir() {
            self.deep |= depth > 4;
            if depth > 0 {
                let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
                self.nested = true;
                match (depth, name.as_str()) {
                    (1, "js") => self.branches |= 2,
                    (1, "wasm") => self.branches |= 4,
                    (1, "index-dir") => self.branches |= 1,
                    (2, "index-dir") if branch(path, depth) != 0 => (),
                    _ => self.unexpected_dir = true,
                }
                self.private_dir |= matches!(name.as_str(), "backup" | "backups" | "saves" |
                    "saved games" | ".git" | ".ssh" | "documents" | "indexeddb" | "local storage" | "filestorage" | "credentials");
                self.sensitive |= self.private_dir;
                self.package_veto |= self.private_dir;
                self.personal |= self.sensitive;
            }
            return;
        }
        self.files += 1;
        self.bytes = self.bytes.saturating_add(meta.len());
        self.shared |= links != 1;
        let age = meta.modified().ok().filter(|t| *t > std::time::UNIX_EPOCH)
            .and_then(|t| t.elapsed().ok());
        self.invalid_time |= age.is_none();
        self.within_month |= age.is_none_or(|a| a.as_secs() < 30 * 86400);
        self.fresh |= age.is_none_or(|a| a.as_secs() < 86400);
        self.recent |= age.is_none_or(|a| a.as_secs() < 7 * 86400);
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if HIGH_VALUE_EXTS.contains(&ext.as_str()) ||
            name.starts_with(".env.") || matches!(name.as_str(), ".env" | "id_rsa" | "id_ed25519" | "cookies" | "login data" | "credentials.json" | "secrets.json" | "auth.json" | ".npmrc" | ".netrc") {
            self.personal = true;
            if self.uv_root {
                let archive = depth.checked_sub(2).and_then(|n| path.ancestors().nth(n));
                if let Some(base) = archive.filter(|base| depth >= 3 && base.parent()
                    .and_then(Path::file_name).and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix("archive-v"))
                    .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))) {
                    self.uv_archives.insert(base.to_owned());
                } else {
                    self.loose_asset = true;
                }
            }
            self.database |= matches!(ext.as_str(), "sqlite" | "sqlite3" | "db" | "mdb" | "accdb"
                | "db-wal" | "db-shm" | "sqlite-wal" | "sqlite-shm" | "db-journal" | "sqlite-journal");
            self.credential |= !HIGH_VALUE_EXTS.contains(&ext.as_str()) || name.starts_with(".env.")
                || matches!(ext.as_str(), "key" | "kdbx" | "pfx" | "p12" | "pem" | "crt" | "ovpn");
            self.source |= matches!(ext.as_str(), "rs" | "py" | "c" | "cpp" | "h" | "hpp" |
                "java" | "kt" | "go" | "ts" | "tsx" | "js" | "jsx" | "vue" | "cs" | "swift" | "sql");
            self.media |= matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "heic" | "raw" | "cr2" |
                "nef" | "mp4" | "mov" | "mkv" | "avi" | "flac" | "wav" | "mp3");
            self.sensitive |= self.credential;
            // Installed packages normally contain source, documentation and icons.
            let unusual = !matches!(ext.as_str(), "js" | "jsx" | "ts" | "tsx" | "py" |
                "md" | "png" | "jpg" | "jpeg" | "java" | "cpp" | "h" | "rs" | "go" |
                "vue" | "cs" | "swift" | "c" | "hpp" | "kt");
            self.sensitive |= unusual;
            self.package_veto |= self.credential || (unusual && !matches!(ext.as_str(), "ipynb" | "tex"));
        }
        let scope = branch(path, depth);
        match ext.as_str() {
            "log" => self.logs += 1,
            "dmp" => self.dumps += 1,
            _ if scope != 0 && name == "index" => {
                self.headers |= scope;
                self.indexes += 1;
            }
            _ if name == "the-real-index" && depth >= 2 && path.parent().is_some_and(|p|
                p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("index-dir"))) => {
                let b = branch(path.parent().unwrap(), depth - 1);
                self.unknown |= b == 0;
                self.real_indexes |= b;
                self.indexes += 1;
            }
            _ if depth == 1 && (matches!(name.as_str(), "data_0" | "data_1" | "data_2" | "data_3")
                || name.strip_prefix("f_").is_some_and(|s| s.len() == 6
                    && s.bytes().all(|b| b.is_ascii_hexdigit()))) => {
                self.blocks += 1;
                self.data_zero |= name == "data_0";
            }
            _ if scope != 0 && name.split_once('_').is_some_and(|(hash, suffix)|
                hash.len() == 16 && hash.bytes().all(|c| c.is_ascii_hexdigit())
                && matches!(suffix, "0" | "1" | "s")) => {
                self.simple_entries += 1;
                self.entries |= scope;
            }
            _ => self.unknown = true,
        }
    }

    fn content_issue(&self, framework: bool) -> Option<&'static str> {
        if self.personal { Some("包含文档、源码、凭据或数据库") }
        else if self.shared { Some("存在硬链接或文件身份不明确") }
        else if self.invalid_time { Some("文件时间异常") }
        else if self.unknown || (!framework && self.blocks + self.indexes + self.simple_entries != 0) {
            Some("存在用途不明的文件")
        } else { None }
    }

    /// Score only candidates already eligible by policy. A veto cannot be offset by points.
    pub fn assess(&self, path: &Path, framework: bool) -> Result<Decision, &'static str> {
        if let Some(reason) = self.content_issue(framework) { return Err(reason); }
        if self.files == 0 { return Err("目录为空"); }
        let leaf = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
        let (structure, types, location, rebuild) = if framework {
            let flat = !self.nested && self.headers == 1 && self.indexes == 1 && self.data_zero
                && self.indexes + self.blocks == self.files;
            let simple = !self.unexpected_dir && self.entries != 0
                // A sibling can have just its two indexes. Every data branch needs both.
                && self.headers == self.branches && self.real_indexes == self.branches
                && self.entries & !self.branches == 0 && self.indexes + self.simple_entries == self.files
                && (self.branches == 1 || (leaf == "code cache" && self.branches & 1 == 0));
            if !flat && !simple { return Err("缓存结构不完整"); }
            let location = match leaf.as_str() {
                "cache" => 14,
                "cache_data" if !path.parent().and_then(Path::file_name)
                    .is_some_and(|n| n.eq_ignore_ascii_case("cache")) => 14,
                _ => 20,
            };
            (if flat { 34 } else { 29 }, 25, location, 15)
        } else {
            if self.logs + self.dumps != self.files { return Err("包含其他文件"); }
            let location = match leaf.as_str() {
                "logs" | "log" if self.dumps == 0 => 20,
                "crashdumps" | "reports" | "crashpad" if self.logs == 0 => 18,
                _ => 5,
            };
            let structure = if self.nested { 22 } else { 35 };
            let types = if self.dumps == 0 { 25 } else { 20 };
            (structure, types, location, if self.recent { 0 } else { 10 })
        };
        let age = if self.recent { 0 } else { 5 };
        let score = structure + types + location + rebuild + age;
        // Full inspection above 350 files still counts, but keep bulk selection conservative.
        let ceiling = if self.deep || (!framework && self.recent) { 79 }
            else if self.files > 350 { 94 } else { 100 };
        Ok(decision(score.min(ceiling)))
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
    Safe,
    DowngradeToReview(String),
    Reject(String),
}

#[cfg(test)]
pub fn evaluate_directory(config: &RulesConfig, dir: &Path, framework: bool) -> SafetyVerdict {
    if let Some(reason) = config.check_protected(dir) {
        return SafetyVerdict::Reject(reason);
    }
    let Some((_, f)) = crate::guard::inspect(dir) else {
        return SafetyVerdict::Reject("无法完整读取".into());
    };
    match f.content_issue(framework) {
        Some(reason) => SafetyVerdict::DowngradeToReview(reason.into()),
        None => SafetyVerdict::Safe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::EMBEDDED_RULES_JSON;

    #[test]
    fn score_boundaries_and_vetoes() {
        use Decision::*;
        for (points, expected) in [(59, Discourage), (60, Review), (79, Review),
            (80, Manual), (94, Manual), (95, Recommend), (100, Recommend)] {
            assert_eq!(decision(points), expected);
        }
        let mut f = Features { files: 2, indexes: 1, headers: 1, data_zero: true,
            blocks: 1, ..Default::default() };
        let path = Path::new("GPUCache");
        assert_eq!(f.assess(path, true), Ok(Recommend));
        f.shared = true;
        assert!(f.assess(path, true).is_err());
        f.shared = false;
        f.invalid_time = true;
        assert!(f.assess(path, true).is_err());
    }

    #[test]
    fn test_circuit_breaker_downgrades_user_docs() {
        let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        let fixture = crate::regression::Fixture::new();
        let dir = &fixture.0;
        fs::write(dir.join("notes.docx"), b"important").unwrap();

        let verdict = evaluate_directory(&cfg, dir, false);
        assert!(matches!(verdict, SafetyVerdict::DowngradeToReview(_)));
    }

    #[test]
    fn test_circuit_breaker_allows_pure_logs() {
        let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        let fixture = crate::regression::Fixture::new();
        let dir = &fixture.0;
        fs::write(dir.join("app.log"), b"log line").unwrap();
        fs::write(dir.join("crash.dmp"), b"dump").unwrap();

        let verdict = evaluate_directory(&cfg, dir, false);
        assert_eq!(verdict, SafetyVerdict::Safe);
    }
}
