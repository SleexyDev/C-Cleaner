use crate::mft::MftIndex;
use crate::rules::expand_env_vars;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    pub stamp: crate::guard::Stamp,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFilesReport {
    pub engine: String,
    pub scan_duration_ms: u128,
    pub total_bytes: u64,
    pub entries: Vec<LargeFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub digest: crate::guard::Stamp,
    pub stamps: HashMap<String, crate::guard::Stamp>,
    pub hash_short: String,
    pub file_size: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicatesReport {
    pub scan_duration_ms: u128,
    pub scanned_files: usize,
    pub total_wasted_bytes: u64,
    pub groups: Vec<DuplicateGroup>,
}

/// Large File Radar: uses NTFS $MFT index in milliseconds if available,
/// otherwise falls back to parallel user-space scan.
pub fn scan_large_files(
    mft: Option<&MftIndex>,
    limit: usize,
    min_bytes: u64,
) -> LargeFilesReport {
    let start = Instant::now();

    if let Some(index) = mft {
        let raw = index.top_large_files(limit, min_bytes);
        let entries: Vec<LargeFileEntry> = raw
            .into_iter()
            .filter_map(|(path, size_bytes)| {
                let name = Path::new(&path)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.clone());
                let kind = classify_file_kind(&name);
                Some(LargeFileEntry {
                    stamp: crate::guard::stamp(Path::new(&path), false)?,
                    path, name, size_bytes, kind,
                })
            })
            .collect();
        let total_bytes = entries.iter().map(|e| e.size_bytes).sum();
        return LargeFilesReport {
            engine: "NTFS $MFT".to_string(),
            scan_duration_ms: start.elapsed().as_millis(),
            total_bytes,
            entries,
        };
    }

    // Fallback: parallel scan over user profile + common non-OS data roots
    let roots = vec![
        PathBuf::from(expand_env_vars("%USERPROFILE%")),
        PathBuf::from("C:\\ProgramData"),
        PathBuf::from("C:\\XboxGames"),
    ];

    let mut all_hits: Vec<(String, u64)> = roots
        .par_iter()
        .flat_map(|r| collect_large_files_in_dir(r, min_bytes))
        .collect();

    all_hits.sort_by(|a, b| b.1.cmp(&a.1));
    all_hits.truncate(limit);

    let entries: Vec<LargeFileEntry> = all_hits
        .into_iter()
        .filter_map(|(path, size_bytes)| {
            let name = Path::new(&path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| path.clone());
            let kind = classify_file_kind(&name);
            Some(LargeFileEntry {
                stamp: crate::guard::stamp(Path::new(&path), false)?,
                path, name, size_bytes, kind,
            })
        })
        .collect();
    let total_bytes = entries.iter().map(|e| e.size_bytes).sum();

    LargeFilesReport {
        engine: "并发遍历".to_string(),
        scan_duration_ms: start.elapsed().as_millis(),
        total_bytes,
        entries,
    }
}

fn collect_large_files_in_dir(root: &Path, min_bytes: u64) -> Vec<(String, u64)> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
            if meta.is_file() {
                if meta.len() >= min_bytes {
                    hits.push((entry.path().to_string_lossy().to_string(), meta.len()));
                }
            } else if meta.is_dir() {
                let lower = entry.file_name().to_string_lossy().to_lowercase();
                if lower == "packages" || lower == "winsxs" || lower == "package cache" {
                    continue;
                }
                stack.push(entry.path());
            }
        }
    }
    hits
}

fn classify_file_kind(name: &str) -> String {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "exe" | "msi" | "msix" | "cab" => "安装包",
        "zip" | "rar" | "7z" | "tar" | "gz" | "xz" => "压缩包",
        "iso" | "img" | "vhdx" | "vhd" | "vmdk" => "磁盘镜像",
        "mp4" | "mkv" | "mov" | "avi" | "flv" => "视频",
        "gguf" | "safetensors" | "bin" | "pt" | "onnx" => "模型/数据",
        "log" | "dmp" => "日志/转储",
        _ => "大文件",
    }
    .to_string()
}

/// 3-Stage BLAKE3 Duplicate File Detector over user data folders:
/// Stage 1: Group by exact byte size (>= min_bytes), eliminating ~95% unique files & NTFS hardlinks.
/// Stage 2: Parallel partial hash (first 4KB + last 4KB) using BLAKE3.
/// Stage 3: Full streaming BLAKE3 verification on remaining collisions.
pub fn scan_user_duplicates(min_bytes: u64) -> DuplicatesReport {
    let user_folders = [
        "%USERPROFILE%\\Desktop",
        "%USERPROFILE%\\Documents",
        "%USERPROFILE%\\Downloads",
        "%USERPROFILE%\\Pictures",
        "%USERPROFILE%\\Videos",
        "%USERPROFILE%\\Music",
    ];
    let roots: Vec<PathBuf> = user_folders
        .iter()
        .map(|p| PathBuf::from(expand_env_vars(p)))
        .filter(|p| p.is_dir())
        .collect();

    scan_duplicates_in_roots(&roots, min_bytes)
}

pub fn scan_duplicates_in_roots(roots: &[PathBuf], min_bytes: u64) -> DuplicatesReport {
    let start = Instant::now();

    // Stage 1: Walk files and group by exact size
    let mut size_buckets: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut scanned_files = 0usize;

    for root in roots {
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    continue;
                }
                if meta.is_file() {
                    scanned_files += 1;
                    let sz = meta.len();
                    if sz >= min_bytes {
                        size_buckets.entry(sz).or_default().push(entry.path());
                    }
                } else if meta.is_dir() {
                    stack.push(entry.path());
                }
            }
        }
    }

    // Filter out singletons & deduplicate NTFS hardlinks pointing to the same physical file ID
    let candidate_buckets: Vec<(u64, Vec<PathBuf>)> = size_buckets
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .filter_map(|(sz, paths)| {
            let mut seen_ids: HashSet<(u32, u32, u32)> = HashSet::new();
            let mut unique_paths = Vec::with_capacity(paths.len());
            for p in paths {
                if let Some(fid) = get_windows_file_id(&p) {
                    if seen_ids.insert(fid) {
                        unique_paths.push(p);
                    }
                }
            }
            if unique_paths.len() >= 2 {
                Some((sz, unique_paths))
            } else {
                None
            }
        })
        .collect();

    // Stage 2: Parallel head-4KB + tail-4KB partial BLAKE3 hash
    let partial_collisions: Vec<(u64, Vec<PathBuf>)> = candidate_buckets
        .into_par_iter()
        .flat_map(|(sz, paths)| {
            let mut partial_map: HashMap<[u8; 32], Vec<PathBuf>> = HashMap::new();
            for p in paths {
                if let Ok(h) = hash_partial_blake3(&p, sz) {
                    partial_map.entry(h).or_default().push(p);
                }
            }
            partial_map
                .into_values()
                .filter(|g| g.len() >= 2)
                .map(|g| (sz, g))
                .collect::<Vec<_>>()
        })
        .collect();

    // Stage 3: Full streaming BLAKE3 verification
    let mut groups: Vec<DuplicateGroup> = partial_collisions
        .into_par_iter()
        .flat_map(|(sz, paths)| {
            let mut full_map: HashMap<[u8; 32], Vec<(String, crate::guard::Stamp)>> = HashMap::new();
            for p in paths {
                let Some(stamp) = crate::guard::stamp(&p, false) else { continue };
                if let Ok(h) = hash_full_blake3(&p) {
                    full_map
                        .entry(h)
                        .or_default()
                        .push((p.to_string_lossy().to_string(), stamp));
                }
            }
            full_map
                .into_iter()
                .filter(|(_, ps)| ps.len() >= 2)
                .map(|(h, mut ps)| {
                    ps.sort();
                    let wasted = sz.saturating_mul((ps.len() - 1) as u64);
                    let hash_short = format!(
                        "{:02x}{:02x}{:02x}{:02x}",
                        h[0], h[1], h[2], h[3]
                    );
                    DuplicateGroup {
                        digest: h,
                        stamps: ps.iter().cloned().collect(),
                        hash_short,
                        file_size: sz,
                        wasted_bytes: wasted,
                        paths: ps.into_iter().map(|(p, _)| p).collect(),
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));
    let total_wasted_bytes = groups.iter().map(|g| g.wasted_bytes).sum();

    DuplicatesReport {
        scan_duration_ms: start.elapsed().as_millis(),
        scanned_files,
        total_wasted_bytes,
        groups,
    }
}

pub(crate) fn get_windows_file_id(path: &Path) -> Option<(u32, u32, u32)> {
    let f = File::open(path).ok()?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) };
    if ok != 0 {
        Some((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    } else {
        None
    }
}

fn hash_partial_blake3(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    const SAMPLE: usize = 4096;
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; SAMPLE];

    let n1 = f.read(&mut buf)?;
    hasher.update(&buf[..n1]);

    if size > (SAMPLE as u64) {
        let tail_off = size.saturating_sub(SAMPLE as u64);
        f.seek(SeekFrom::Start(tail_off))?;
        let n2 = f.read(&mut buf)?;
        hasher.update(&buf[..n2]);
    }
    Ok(*hasher.finalize().as_bytes())
}

pub(crate) fn hash_full_blake3(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_three_stage_blake3_dedup_distinguishes_middle_diff() {
        let fixture = crate::regression::Fixture::new();
        let dir = &fixture.0;

        let mut data_a = vec![0x42u8; 32 * 1024];
        let mut data_b = data_a.clone();
        // Same size, same head 4KB & tail 4KB, different middle byte -> must NOT match!
        data_b[16 * 1024] = 0x99;

        fs::write(dir.join("dup1.bin"), &data_a).unwrap();
        fs::write(dir.join("dup2.bin"), &data_a).unwrap();
        fs::write(dir.join("fake_dup.bin"), &data_b).unwrap();
        data_a.push(1);
        fs::write(dir.join("unique.bin"), &data_a).unwrap();

        let report = scan_duplicates_in_roots(std::slice::from_ref(dir), 1024);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].paths.len(), 2);
        assert_eq!(report.groups[0].wasted_bytes, 32 * 1024);
    }
}
