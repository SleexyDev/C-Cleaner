use crate::guard::{stamp, Stamp};
use crate::rules::{is_subpath_of, normalize_path_str, CleanMode, RulesConfig};
use crate::scanner::{dir_size_fast, format_bytes, get_disk_stats, DiskStats};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanStrategy {
    RecycleBin,
    Permanent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyProof {
    pub survivor: String,
    pub digest: Stamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanTarget {
    pub stamp: Option<Stamp>,
    pub directory: bool,
    pub duplicate: Option<CopyProof>,
    pub rule_id: String,
    pub path: String,
    pub clean_mode: CleanMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanRequest {
    pub targets: Vec<CleanTarget>,
    pub strategy: CleanStrategy,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathCleanResult {
    pub rule_id: String,
    pub path: String,
    pub status: String,
    pub freed_bytes: u64,
    pub remaining_bytes: u64,
    pub deleted_files: u64,
    pub skipped_files: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanResponse {
    pub dry_run: bool,
    pub strategy: CleanStrategy,
    pub total_freed_bytes: u64,
    pub results: Vec<PathCleanResult>,
    pub disk_after: DiskStats,
    pub log_file: Option<String>,
}

pub fn execute_clean(config: &RulesConfig, req: &CleanRequest) -> CleanResponse {
    let mut results = Vec::new();
    let mut total_freed = 0u64;

    let paths: Vec<_> = req.targets.iter().map(|t| normalize_path_str(&t.path)).collect();
    // Per-file selection can produce thousands of targets.
    let mut first = std::collections::HashMap::<&str, usize>::new();
    let mut conflicts = vec![false; paths.len()];
    for (i, path) in paths.iter().enumerate() {
        if let Some(&earlier) = first.get(path.as_str()) {
            conflicts[i] = true;
            if !req.dry_run { conflicts[earlier] = true; }
        } else {
            first.insert(path.as_str(), i);
        }
    }
    for (i, path) in paths.iter().enumerate() {
        for (end, _) in path.match_indices('\\') {
            if let Some(&parent) = first.get(&path[..end]) {
                conflicts[i] = true;
                if !req.dry_run { conflicts[parent] = true; }
            }
        }
    }
    for (i, target) in req.targets.iter().enumerate() {
        let overlap = conflicts[i];
        let res = if overlap {
            blocked(target, "清理范围重叠，请重新选择")
        } else {
            clean_single_path(config, target, &req.strategy, req.dry_run, &paths)
        };
        total_freed = total_freed.saturating_add(res.freed_bytes);
        results.push(res);
    }

    let log_file = if !cfg!(test) && !req.dry_run && !results.is_empty() {
        write_audit_log(&req.strategy, total_freed, &results)
    } else {
        None
    };

    CleanResponse {
        dry_run: req.dry_run,
        strategy: req.strategy.clone(),
        total_freed_bytes: total_freed,
        results,
        disk_after: get_disk_stats("C:\\"),
        log_file,
    }
}

fn blocked(t: &CleanTarget, reason: &str) -> PathCleanResult {
    PathCleanResult {
        rule_id: t.rule_id.clone(), path: t.path.clone(), status: "blocked".into(),
        freed_bytes: 0, remaining_bytes: 0, deleted_files: 0, skipped_files: 0,
        message: format!("已拦截：{reason}"),
    }
}

fn clean_single_path(
    config: &RulesConfig, t: &CleanTarget, strategy: &CleanStrategy,
    dry_run: bool, batch: &[String],
) -> PathCleanResult {
    let target = Path::new(&t.path);
    let path_str = t.path.clone();
    let rule_id = &t.rule_id;
    let mode = &t.clean_mode;
    if *mode == CleanMode::InspectOnly {
        return blocked(t, "仅供查看，不能清理");
    }
    if let Some(reason) = config.check_rule(target, rule_id) {
        return blocked(t, &reason);
    }
    if t.stamp.is_none() || (!t.directory && *mode != CleanMode::RemoveDir)
        || (t.rule_id.starts_with("dup-") && t.duplicate.is_none())
        || !crate::guard::plain_path(target)
    {
        return blocked(t, "缺少有效扫描信息或路径不明确");
    }
    let (before_bytes, before_files) = dir_size_fast(target, &[]);
    let _survivor = if let Some(proof) = &t.duplicate {
        let keep = Path::new(&proof.survivor);
        let normalized = normalize_path_str(&proof.survivor);
        if t.directory || batch.iter().any(|p| *p == normalized || is_subpath_of(&normalized, p)) {
            return blocked(t, "保留副本处于清理范围内");
        }
        let Some(file) = crate::guard::lock_copy(keep, proof.digest) else {
            return blocked(t, "保留副本已改变或无法锁定");
        };
        let ids = (crate::radar::get_windows_file_id(keep), crate::radar::get_windows_file_id(target));
        if !matches!(ids, (Some(a), Some(b)) if a != b)
            || crate::radar::hash_full_blake3(target).ok() != Some(proof.digest)
        {
            return blocked(t, "重复文件已改变或不是独立副本");
        }
        Some(file)
    } else { None };
    let Some((plan, features)) = crate::guard::checked_plan(target, t.directory, t.stamp.unwrap()) else {
        return blocked(t, "扫描后对象已变化或无法完整核验，请重新扫描");
    };
    let _package_copies = match crate::policy::check(config, rule_id, target, t.directory, &features, batch) {
        Ok(locks) => locks,
        Err(reason) => return blocked(t, reason),
    };
    for entry in &plan {
        if entry.path != target {
            if let Some(reason) = config.check_protected(&entry.path) {
                return blocked(t, &reason);
            }
        }
    }
    if dry_run {
        return PathCleanResult {
            rule_id: rule_id.to_string(),
            path: path_str,
            status: "dry_run".to_string(),
            freed_bytes: before_bytes,
            remaining_bytes: 0,
            deleted_files: before_files,
            skipped_files: 0,
            message: format!(
                "预演：将清理 {}（{} 个文件）",
                format_bytes(before_bytes),
                before_files
            ),
        };
    }

    if cfg!(test) {
        return blocked(t, "测试构建禁止真实清理");
    }
    let (deleted_files, skipped_files) = apply_plan(target, mode, strategy, &plan);

    let (after_bytes, _) = if target.exists() {
        dir_size_fast(target, &[])
    } else {
        (0, 0)
    };
    let freed = before_bytes.saturating_sub(after_bytes);

    let (status, message) = if after_bytes == 0 && skipped_files == 0 {
        (
            "cleaned".to_string(),
            format!("已清理 {}", format_bytes(freed)),
        )
    } else if freed > 0 {
        (
            "partial".to_string(),
            format!(
                "已清理 {}，剩余 {}（部分文件被占用或需管理员权限）",
                format_bytes(freed),
                format_bytes(after_bytes)
            ),
        )
    } else {
        (
            "skipped".to_string(),
            "对象已变化、被占用或权限不足，已自动跳过".to_string(),
        )
    };

    PathCleanResult {
        rule_id: rule_id.to_string(),
        path: path_str,
        status,
        freed_bytes: freed,
        remaining_bytes: after_bytes,
        deleted_files,
        skipped_files,
        message,
    }
}

#[repr(C)]
#[allow(non_snake_case)]
struct SHFILEOPSTRUCTW {
    hwnd: *mut std::ffi::c_void,
    wFunc: u32,
    pFrom: *const u16,
    pTo: *const u16,
    fFlags: u16,
    fAnyOperationsAborted: i32,
    hNameMappings: *mut std::ffi::c_void,
    lpszProgressTitle: *const u16,
}

#[link(name = "shell32")]
extern "system" {
    fn SHFileOperationW(lpFileOp: *mut SHFILEOPSTRUCTW) -> i32;
}

fn move_to_recycle_bin(path: &Path) -> Result<(), String> {
    const FO_DELETE: u32 = 0x0003;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;

    let mut wide: Vec<u16> = path
        .to_string_lossy()
        .replace('/', "\\")
        .encode_utf16()
        .collect();
    // Double null-terminated as required by SHFileOperationW
    wide.push(0);
    wide.push(0);

    let mut op = SHFILEOPSTRUCTW {
        hwnd: std::ptr::null_mut(),
        wFunc: FO_DELETE,
        pFrom: wide.as_ptr(),
        pTo: std::ptr::null(),
        fFlags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT,
        fAnyOperationsAborted: 0,
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: std::ptr::null(),
    };

    let code = unsafe { SHFileOperationW(&mut op as *mut SHFILEOPSTRUCTW) };
    if code == 0 && op.fAnyOperationsAborted == 0 {
        Ok(())
    } else {
        Err(format!("SHFileOperationW 返回错误码 0x{:X}", code))
    }
}

fn apply_plan(
    target: &Path, mode: &CleanMode, strategy: &CleanStrategy, entries: &[crate::guard::Entry],
) -> (u64, u64) {
    if *mode == CleanMode::InspectOnly { return (0, 1); }
    let (mut deleted, mut skipped) = (0, 0);
    for entry in entries {
        let path = &entry.path;
        if path == target && *mode == CleanMode::EmptyContents { continue; }
        let ok = match strategy {
            CleanStrategy::RecycleBin => {
                // Shell moves a whole tree. Revalidate each immediate subtree
                // immediately before handing it to the shell.
                let move_this = match mode {
                    CleanMode::InspectOnly => false,
                    CleanMode::RemoveDir => path == target,
                    CleanMode::EmptyContents => path.parent() == Some(target),
                };
                if !move_this { continue; }
                stamp(path, entry.directory) == Some(entry.digest)
                    && move_to_recycle_bin(path).is_ok()
            }
            CleanStrategy::Permanent if entry.directory => {
                // Only remove empty directories. New children must survive.
                crate::guard::plain_path(path) && fs::remove_dir(path).is_ok()
            }
            CleanStrategy::Permanent => {
                stamp(path, false) == Some(entry.digest) && fs::remove_file(path).is_ok()
            }
        };
        if ok { deleted += 1; } else { skipped += 1; }
    }
    (deleted, skipped)
}

fn write_audit_log(
    strategy: &CleanStrategy,
    total_freed: u64,
    results: &[PathCleanResult],
) -> Option<String> {
    let log_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("clean-history.log")))
        .unwrap_or_else(|| PathBuf::from("clean-history.log"));

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok()?;

    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
    let _ = writeln!(
        file,
        "=== [{}] strategy={:?} total_freed={} ===",
        now,
        strategy,
        format_bytes(total_freed)
    );
    for r in results {
        let _ = writeln!(
            file,
            "  [{}] ({}) {} -> {}",
            r.status, r.rule_id, r.path, r.message
        );
    }
    Some(log_path.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::EMBEDDED_RULES_JSON;

    #[test]
    fn test_protected_path_blocked_in_cleaner() {
        let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        let t = CleanTarget {
            rule_id: "test".into(), path: r"C:\Windows\System32".into(),
            clean_mode: CleanMode::RemoveDir, directory: true, stamp: None, duplicate: None,
        };
        let res = clean_single_path(&cfg, &t, &CleanStrategy::Permanent, true, &[]);
        assert_eq!(res.status, "blocked");
        assert!(res.message.contains("保护名单"));
    }

    #[test]
    fn real_actions_are_disabled_in_tests() {
        let f = crate::regression::Fixture::new();
        let path = f.put("fixture.bin", b"abc");
        let t = CleanTarget {
            rule_id: "test".into(), path: path.to_str().unwrap().into(),
            clean_mode: CleanMode::RemoveDir, directory: false,
            stamp: stamp(&path, false), duplicate: None,
        };
        let cfg = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        for strategy in [CleanStrategy::Permanent, CleanStrategy::RecycleBin] {
            let result = clean_single_path(&cfg, &t, &strategy, false, &[]);
            assert_eq!(result.status, "blocked");
            assert_eq!(fs::read(&path).unwrap(), b"abc");
        }
    }
}
