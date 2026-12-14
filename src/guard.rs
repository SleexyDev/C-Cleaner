//! Scan-time evidence and fail-closed checks shared by both deletion strategies.
use crate::rules::{normalize_path_str, valid_local_path};
use rayon::prelude::*;
use std::fs::{self, File, OpenOptions};
use std::os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

pub type Stamp = [u8; 32];

pub fn plain_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else { return false };
    if !valid_local_path(raw) { return false; }
    for part in path.ancestors() {
        let Ok(meta) = fs::symlink_metadata(part) else { return false };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return false; }
    }
    // Reject aliases (including short names) instead of checking a different
    // spelling against the protected list than the one Windows resolves.
    fs::canonicalize(path).ok().and_then(|p| p.to_str().map(normalize_path_str))
        .is_some_and(|p| p == normalize_path_str(raw))
}

pub struct Entry {
    pub path: PathBuf,
    pub directory: bool,
    pub digest: Stamp,
}

pub fn stamp(path: &Path, directory: bool) -> Option<Stamp> {
    if !plain_path(path) { return None; }
    record(path, directory, 0, &mut None, &mut None)
}

/// Use the same open handles for the evidence and the snapshot.
pub fn inspect(path: &Path) -> Option<(Stamp, crate::safety::Features)> {
    inspect_object(path, true)
}

pub fn inspect_object(path: &Path, directory: bool) -> Option<(Stamp, crate::safety::Features)> {
    if !plain_path(path) { return None; }
    let mut features = Some(crate::safety::Features::for_root(path));
    let digest = record(path, directory, 0, &mut None, &mut features)?;
    Some((digest, features?))
}

/// Post-order plan. Never rediscover new children while removing a tree.
#[cfg(test)]
pub fn plan(path: &Path, directory: bool, expected: Stamp) -> Option<Vec<Entry>> {
    checked_plan(path, directory, expected).map(|v| v.0)
}

pub fn checked_plan(path: &Path, directory: bool, expected: Stamp)
    -> Option<(Vec<Entry>, crate::safety::Features)> {
    if !plain_path(path) { return None; }
    let mut features = Some(crate::safety::Features::for_root(path));
    let mut entries = Some(Vec::new());
    let current = record(path, directory, 0, &mut entries, &mut features)?;
    if current != expected { return None; }
    Some((entries?, features?))
}

fn record(path: &Path, directory: bool, depth: usize, plan: &mut Option<Vec<Entry>>,
    features: &mut Option<crate::safety::Features>) -> Option<Stamp> {
    let mut hash = blake3::Hasher::new();
    if depth > 128 || !valid_local_path(path.to_str()?) { return None; }
    let handle = OpenOptions::new().access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path).ok()?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let meta = handle.metadata().ok()?;
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle() as _, &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.is_dir() != directory
    {
        return None;
    }
    if let Some(f) = features {
        f.observe(path, depth, &meta, info.nNumberOfLinks);
    }
    // Mixed separators are equivalent on local Win32 paths. Keep case and
    // object identity intact, including on case-sensitive directories.
    let raw = path.to_str()?;
    if raw.contains('/') {
        hash.update(raw.replace('/', "\\").as_bytes());
    } else {
        hash.update(raw.as_bytes());
    }
    hash.update(&[0]);
    for field in [info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime, info.ftCreationTime.dwLowDateTime,
        info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime,
        info.nFileSizeHigh, info.nFileSizeLow, info.dwFileAttributes, info.nNumberOfLinks] {
        hash.update(&field.to_le_bytes());
    }
    if directory {
        let mut entries = fs::read_dir(path).ok()?.collect::<Result<Vec<_>, _>>().ok()?;
        entries.sort_by_key(|e| e.file_name());

        // Parallelize top-level subtrees during scan-time inspect (plan is None) while preserving
        // exact deterministic sorted-order BLAKE3 hashing and exact Features aggregation!
        if plan.is_none() && depth <= 2 && entries.len() >= 4 {
            let template = features.as_ref().map(crate::safety::Features::branch_features);
            let results: Option<Vec<(Stamp, Option<crate::safety::Features>)>> = entries
                .par_iter()
                .map(|entry| {
                    let is_dir = entry.file_type().ok()?.is_dir();
                    let mut sub_f = template.clone();
                    let child = record(&entry.path(), is_dir, depth + 1, &mut None, &mut sub_f)?;
                    Some((child, sub_f))
                })
                .collect();
            for (child, sub_f) in results? {
                hash.update(&child);
                if let (Some(dst), Some(src)) = (features.as_mut(), sub_f) {
                    dst.merge(src);
                }
            }
        } else {
            for entry in entries {
                let child = record(&entry.path(), entry.file_type().ok()?.is_dir(), depth + 1, plan, features)?;
                hash.update(&child);
            }
        }
    }
    let digest = *hash.finalize().as_bytes();
    if let Some(entries) = plan {
        entries.push(Entry { path: path.into(), directory, digest });
    }
    Some(digest)
}

/// Prevent the surviving copy from being written or deleted while cleaning.
pub fn lock_copy(path: &Path, expected: Stamp) -> Option<File> {
    if !plain_path(path) { return None; }
    let mut file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path).ok()?;
    let mut hash = blake3::Hasher::new();
    std::io::copy(&mut file, &mut hash).ok()?;
    (*hash.finalize().as_bytes() == expected).then_some(file)
}
