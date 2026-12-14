use rayon::prelude::*;
use std::env;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, NTFS_FILE_RECORD_INPUT_BUFFER,
    NTFS_VOLUME_DATA_BUFFER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::DeviceIoControl;

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
const SW_SHOWNORMAL: i32 = 1;

#[derive(Debug, Clone)]
pub struct MftSlot {
    pub used: bool,
    pub is_dir: bool,
    pub parent_ref: u32,
    pub own_size: u64,
    pub total_size: u64,
    pub file_count: u32,
    pub name: Box<str>,
}

impl Default for MftSlot {
    fn default() -> Self {
        Self {
            used: false,
            is_dir: false,
            parent_ref: 0,
            own_size: 0,
            total_size: 0,
            file_count: 0,
            name: Box::from(""),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MftIndex {
    pub drive_letter: char,
    pub scan_duration_ms: u128,
    pub total_records: usize,
    pub slots: Vec<MftSlot>,
}

impl MftIndex {
    /// Reconstruct full Windows path via O(depth) direct flat array indexing.
    pub fn build_path(&self, record_num: usize) -> Option<String> {
        let mut parts: Vec<&str> = Vec::with_capacity(8);
        let mut cur = record_num;
        let mut guard = 0usize;

        while cur != 5 {
            if guard >= 128 { return None; }
            guard += 1;
            let slot = self.slots.get(cur)?;
            if !slot.used || (guard > 1 && !slot.is_dir) || slot.name.is_empty()
                || matches!(&*slot.name, "." | "..") || slot.name.contains(['\\', '/', ':', '\0'])
            {
                return None;
            }
            parts.push(&slot.name);
            let next = slot.parent_ref as usize;
            if next == cur || next == 0 {
                return None;
            }
            cur = next;
        }
        if parts.is_empty() {
            return Some(format!("{}:\\", self.drive_letter));
        }
        parts.reverse();
        let total_len: usize = parts.iter().map(|s| s.len() + 1).sum::<usize>() + 3;
        let mut full = String::with_capacity(total_len);
        full.push(self.drive_letter);
        full.push_str(":\\");
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                full.push('\\');
            }
            full.push_str(p);
        }
        Some(full)
    }

    /// Return top directories under C:\ (depth 2..=4) in milliseconds.
    pub fn top_directories(&self, limit: usize, min_bytes: u64) -> Vec<(String, u64, u64, String)> {
        let mut dir_indices: Vec<(usize, u64, u32)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(idx, s)| *idx != 5 && s.used && s.is_dir && s.total_size >= min_bytes)
            .map(|(idx, s)| (idx, s.total_size, s.file_count))
            .collect();
        dir_indices.sort_unstable_by(|a, b| b.1.cmp(&a.1));

        if limit == 0 { return Vec::new(); }
        let mut out = Vec::with_capacity(limit.min(self.slots.len()));
        for (idx, total_size, file_count) in dir_indices {
            if let Some(path) = self.build_path(idx) {
                let depth = path.matches('\\').count();
                if depth < 2 || depth > 4 {
                    continue;
                }
                let lower = path.to_lowercase();
                if lower.starts_with("c:\\$extend")
                    || lower.starts_with("c:\\system volume information")
                {
                    continue;
                }
                let group = classify_group(&lower);
                out.push((path, total_size, file_count as u64, group));
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Return largest individual non-system files across the NTFS volume in milliseconds.
    pub fn top_large_files(&self, limit: usize, min_bytes: u64) -> Vec<(String, u64)> {
        let mut file_indices: Vec<(usize, u64)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.used && !s.is_dir && s.own_size >= min_bytes)
            .map(|(idx, s)| (idx, s.own_size))
            .collect();
        file_indices.sort_unstable_by(|a, b| b.1.cmp(&a.1));

        if limit == 0 { return Vec::new(); }
        let mut out = Vec::with_capacity(limit.min(self.slots.len()));
        for (idx, own_size) in file_indices {
            if self.slots[idx].name.starts_with('$') {
                continue;
            }
            if let Some(path) = self.build_path(idx) {
                let lower = path.to_lowercase();
                if lower.starts_with("c:\\windows\\")
                    || lower.starts_with("c:\\program files\\")
                    || lower.starts_with("c:\\program files (x86)\\")
                    || lower.starts_with("c:\\system volume information\\")
                    || lower.starts_with("c:\\$winreagent\\")
                    || lower == "c:\\pagefile.sys"
                    || lower == "c:\\hiberfil.sys"
                    || lower == "c:\\swapfile.sys"
                {
                    continue;
                }
                out.push((path, own_size));
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

fn classify_group(lower_path: &str) -> String {
    if lower_path.contains("\\appdata\\local\\") {
        "AppData\\Local".to_string()
    } else if lower_path.contains("\\appdata\\roaming\\") {
        "AppData\\Roaming".to_string()
    } else if lower_path.starts_with("c:\\users\\") {
        "用户目录".to_string()
    } else if lower_path.starts_with("c:\\programdata\\") {
        "ProgramData".to_string()
    } else if lower_path.starts_with("c:\\program files") {
        "Program Files".to_string()
    } else if lower_path.starts_with("c:\\windows\\") {
        "Windows".to_string()
    } else {
        "系统盘".to_string()
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe: PathBuf = env::current_exe().map_err(|e| format!("无法获取程序路径: {}", e))?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = format!("{}\0", exe.to_string_lossy()).encode_utf16().collect();
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if res > 32 {
        Ok(())
    } else {
        Err("管理员授权被取消或失败".to_string())
    }
}

/// High-speed flat-Vec + Rayon parallel NTFS $MFT reader.
pub fn scan_ntfs_mft(drive_letter: char) -> Result<MftIndex, String> {
    let start = Instant::now();
    let vol_path: Vec<u16> = format!("\\\\.\\{}:\0", drive_letter)
        .encode_utf16()
        .collect();

    let handle = unsafe {
        CreateFileW(
            vol_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err("需要管理员权限才能直读 NTFS $MFT".to_string());
    }

    let result = read_mft_with_handle(handle, drive_letter, start);
    unsafe {
        CloseHandle(handle);
    }
    result
}

fn read_mft_with_handle(
    handle: HANDLE,
    drive_letter: char,
    start: Instant,
) -> Result<MftIndex, String> {
    let mut vol_data: NTFS_VOLUME_DATA_BUFFER = unsafe { zeroed() };
    let mut bytes_ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_NTFS_VOLUME_DATA,
            null(),
            0,
            &mut vol_data as *mut NTFS_VOLUME_DATA_BUFFER as *mut c_void,
            size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err("无法获取 NTFS 卷信息".to_string());
    }

    let bytes_per_sector = vol_data.BytesPerSector.max(512) as usize;
    let bytes_per_cluster = vol_data.BytesPerCluster as u64;
    let record_size = vol_data.BytesPerFileRecordSegment as usize;
    if record_size < 512 || record_size > 8192 || bytes_per_cluster == 0 {
        return Err("不支持的 NTFS MFT 记录尺寸".to_string());
    }

    let mut in_buf: NTFS_FILE_RECORD_INPUT_BUFFER = unsafe { zeroed() };
    in_buf.FileReferenceNumber = 0;
    let mut out_buf = vec![0u8; 12 + record_size];
    let ok0 = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_NTFS_FILE_RECORD,
            &in_buf as *const NTFS_FILE_RECORD_INPUT_BUFFER as *const c_void,
            size_of::<NTFS_FILE_RECORD_INPUT_BUFFER>() as u32,
            out_buf.as_mut_ptr() as *mut c_void,
            out_buf.len() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok0 == 0 || (bytes_ret as usize) < 12 + record_size {
        return Err("读取 $MFT 0 号记录失败".to_string());
    }

    let mut mft0 = out_buf[12..12 + record_size].to_vec();
    apply_usa_fixup(&mut mft0, bytes_per_sector);
    let data_runs = extract_mft0_data_runs(&mft0)?;
    if data_runs.is_empty() {
        return Err("未解析到 $MFT 数据运行列表".to_string());
    }

    // Compute exact total MFT record capacity up front for zero-rehash flat Vec indexing
    let volume = u64::try_from(vol_data.TotalClusters).map_err(|_| "卷大小无效")?;
    let mut total_clusters = 0u64;
    for &(start, count) in &data_runs {
        total_clusters = total_clusters.checked_add(count).ok_or("簇数溢出")?;
        if total_clusters > volume || (start >= 0 && (start as u64).saturating_add(count) > volume)
            || volume > i64::MAX as u64 / bytes_per_cluster
            || count * bytes_per_cluster % record_size as u64 != 0
        {
            return Err("MFT 数据段超出卷范围或未对齐".into());
        }
    }
    let slots_needed = total_clusters * bytes_per_cluster / record_size as u64;
    if slots_needed > 6_000_000 {
        return Err("MFT 超出内存预算，改用目录扫描".into());
    }
    let total_slots = slots_needed as usize;
    let mut slots: Vec<MftSlot> = vec![MftSlot::default(); total_slots];

    // 16 MB sequential read chunks + Rayon parallel stack-buffered record parsing
    const CHUNK_SIZE: usize = 16 * 1024 * 1024;
    let chunk_aligned = (CHUNK_SIZE / record_size) * record_size;
    let mut buf = vec![0u8; chunk_aligned];
    let mut current_rec = 0usize;
    let mut active_count = 0usize;

    for (lcn, cluster_count) in data_runs {
        if lcn < 0 {
            let skip = ((cluster_count * bytes_per_cluster) / (record_size as u64)) as usize;
            current_rec = current_rec.saturating_add(skip);
            continue;
        }
        let mut remaining_bytes = cluster_count * bytes_per_cluster;
        let mut disk_offset = (lcn as u64) * bytes_per_cluster;

        while remaining_bytes > 0 && current_rec < total_slots {
            let to_read = remaining_bytes.min(chunk_aligned as u64) as usize;
            let aligned_read = (to_read / record_size) * record_size;
            if aligned_read == 0 {
                break;
            }
            let mut new_pos = 0i64;
            let seek_ok = unsafe {
                SetFilePointerEx(handle, disk_offset as i64, &mut new_pos, FILE_BEGIN)
            };
            if seek_ok == 0 {
                return Err("MFT 定位失败".into());
            }
            let mut got = 0u32;
            let read_ok = unsafe {
                ReadFile(
                    handle,
                    buf.as_mut_ptr(),
                    aligned_read as u32,
                    &mut got,
                    null_mut(),
                )
            };
            if read_ok == 0 || got as usize != aligned_read {
                return Err("MFT 读取不完整".into());
            }

            let count = ((got as usize) / record_size).min(total_slots - current_rec);
            let valid_bytes = count * record_size;
            let dst_slice = &mut slots[current_rec..current_rec + count];

            // Parse all MFT records in this 8 MB chunk across all CPU cores simultaneously
            let parsed_in_chunk: usize = buf[..valid_bytes]
                .par_chunks_mut(record_size)
                .zip(dst_slice.par_iter_mut())
                .map(|(rec_bytes, slot)| {
                    if let Some(parsed) = parse_mft_record(rec_bytes, bytes_per_sector) {
                        *slot = parsed;
                        1usize
                    } else {
                        0usize
                    }
                })
                .sum();

            active_count += parsed_in_chunk;
            current_rec += count;
            disk_offset += got as u64;
            remaining_bytes = remaining_bytes.saturating_sub(got as u64);
        }
    }

    // Fast O(1)-indexed bottom-up directory size aggregation (zero HashMap lookups!)
    let len = slots.len();
    for i in 0..len {
        if !slots[i].used || slots[i].is_dir {
            continue;
        }
        let size = slots[i].own_size;
        if size == 0 {
            continue;
        }
        let mut parent = slots[i].parent_ref as usize;
        let mut depth = 0usize;
        while depth < 128 && parent < len {
            depth += 1;
            let p_slot = &mut slots[parent];
            if !p_slot.used {
                break;
            }
            p_slot.total_size = p_slot.total_size.saturating_add(size);
            p_slot.file_count = p_slot.file_count.saturating_add(1);
            if parent == 5 {
                break;
            }
            let next = p_slot.parent_ref as usize;
            if next == parent || next == 0 {
                break;
            }
            parent = next;
        }
    }

    Ok(MftIndex {
        drive_letter,
        scan_duration_ms: start.elapsed().as_millis(),
        total_records: active_count,
        slots,
    })
}

pub fn apply_usa_fixup(rec: &mut [u8], bytes_per_sector: usize) {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return;
    }
    let usa_offset = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    if usa_count < 2 || usa_offset + usa_count * 2 > rec.len() {
        return;
    }
    let usn = [rec[usa_offset], rec[usa_offset + 1]];
    for i in 1..usa_count {
        let Some(sector_end) = i.checked_mul(bytes_per_sector) else { return };
        if sector_end > rec.len() || sector_end < 2 {
            break;
        }
        if rec[sector_end - 2] == usn[0] && rec[sector_end - 1] == usn[1] {
            let fix_pos = usa_offset + i * 2;
            rec[sector_end - 2] = rec[fix_pos];
            rec[sector_end - 1] = rec[fix_pos + 1];
        }
    }
}

fn extract_mft0_data_runs(rec: &[u8]) -> Result<Vec<(i64, u64)>, String> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return Err("无效的 $MFT 0 号记录魔数".to_string());
    }
    let mut attr_off = u16::from_le_bytes([rec[20], rec[21]]) as usize;
    while attr_off + 16 <= rec.len() {
        let attr_type = u32::from_le_bytes([
            rec[attr_off],
            rec[attr_off + 1],
            rec[attr_off + 2],
            rec[attr_off + 3],
        ]);
        if attr_type == 0xFFFF_FFFF || attr_type == 0 {
            break;
        }
        let attr_len = u32::from_le_bytes([
            rec[attr_off + 4],
            rec[attr_off + 5],
            rec[attr_off + 6],
            rec[attr_off + 7],
        ]) as usize;
        if attr_len < 16 || attr_off + attr_len > rec.len() {
            break;
        }
        let non_resident = rec[attr_off + 8];
        let name_len = rec[attr_off + 9];
        if attr_type == 0x80 && non_resident == 1 && name_len == 0 && attr_off + 64 <= rec.len() {
            let run_off = u16::from_le_bytes([rec[attr_off + 32], rec[attr_off + 33]]) as usize;
            if run_off >= 64 && run_off < attr_len {
                return Ok(decode_data_runs(&rec[attr_off + run_off..attr_off + attr_len]));
            }
        }
        attr_off += attr_len;
    }
    Err("未在 $MFT 0 号记录中找到非驻留 $DATA 属性".to_string())
}

pub fn decode_data_runs(data: &[u8]) -> Vec<(i64, u64)> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    let mut prev_lcn = 0i64;

    while i < data.len() {
        let header = data[i];
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        i += 1;
        if len_size == 0 || len_size > 8 || off_size > 8 || i + len_size + off_size > data.len() {
            return Vec::new();
        }

        let mut cluster_count = 0u64;
        for b in 0..len_size {
            cluster_count |= (data[i + b] as u64) << (b * 8);
        }
        i += len_size;
        if cluster_count == 0 { return Vec::new(); }

        if off_size == 0 {
            runs.push((-1, cluster_count));
        } else {
            let mut rel_lcn = 0i64;
            for b in 0..off_size {
                rel_lcn |= (data[i + b] as i64) << (b * 8);
            }
            let sign_bit = 1i64 << (off_size * 8 - 1);
            if (rel_lcn & sign_bit) != 0 && off_size < 8 {
                rel_lcn |= !((1i64 << (off_size * 8)) - 1);
            }
            i += off_size;
            let Some(next) = prev_lcn.checked_add(rel_lcn).filter(|&n| n >= 0) else {
                return Vec::new();
            };
            prev_lcn = next;
            runs.push((prev_lcn, cluster_count));
        }
    }
    runs
}

fn parse_mft_record(rec: &mut [u8], bytes_per_sector: usize) -> Option<MftSlot> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[22], rec[23]]);
    if (flags & 0x01) == 0 {
        return None;
    }
    let base_ref = u64::from_le_bytes([
        rec[32], rec[33], rec[34], rec[35], rec[36], rec[37], rec[38], rec[39],
    ]) & 0x0000_FFFF_FFFF_FFFF;
    if base_ref != 0 {
        return None;
    }

    apply_usa_fixup(rec, bytes_per_sector);

    let is_dir = (flags & 0x02) != 0;
    // Zero heap allocations during scanning: keep best UTF-16 slice bounds on stack!
    let mut best_name_span: Option<(usize, usize)> = None;
    let mut best_ns: u8 = 2;
    let mut parent_ref = 5u32;
    let mut own_size = 0u64;

    let mut attr_off = u16::from_le_bytes([rec[20], rec[21]]) as usize;
    while attr_off + 16 <= rec.len() {
        let attr_type = u32::from_le_bytes([
            rec[attr_off],
            rec[attr_off + 1],
            rec[attr_off + 2],
            rec[attr_off + 3],
        ]);
        if attr_type == 0xFFFF_FFFF || attr_type == 0 {
            break;
        }
        let attr_len = u32::from_le_bytes([
            rec[attr_off + 4],
            rec[attr_off + 5],
            rec[attr_off + 6],
            rec[attr_off + 7],
        ]) as usize;
        if attr_len < 16 || attr_off + attr_len > rec.len() {
            break;
        }
        let non_resident = rec[attr_off + 8];
        let name_len = rec[attr_off + 9];

        if attr_type == 0x30 && non_resident == 0 && attr_len >= 24 {
            let val_off = u16::from_le_bytes([rec[attr_off + 20], rec[attr_off + 21]]) as usize;
            let base = attr_off + val_off;
            if val_off >= 24 && base + 66 <= attr_off + attr_len {
                let p_ref = u32::try_from(
                    u64::from_le_bytes([
                        rec[base],
                        rec[base + 1],
                        rec[base + 2],
                        rec[base + 3],
                        rec[base + 4],
                        rec[base + 5],
                        rec[base + 6],
                        rec[base + 7],
                    ]) & 0x0000_FFFF_FFFF_FFFF,
                )
                .ok()?;
                let fn_len = rec[base + 64] as usize;
                let ns = rec[base + 65];
                let name_start = base + 66;
                let name_end = name_start + fn_len * 2;
                if name_end <= attr_off + attr_len && fn_len <= 255 {
                    if best_name_span.is_none() || (best_ns == 2 && ns != 2) {
                        best_name_span = Some((name_start, name_end));
                        best_ns = ns;
                        parent_ref = p_ref;
                    }
                }
            }
        } else if attr_type == 0x80 && name_len == 0 && !is_dir {
            if non_resident == 0 && attr_len >= 24 {
                own_size = u32::from_le_bytes([
                    rec[attr_off + 16],
                    rec[attr_off + 17],
                    rec[attr_off + 18],
                    rec[attr_off + 19],
                ]) as u64;
            } else if non_resident == 1 && attr_len >= 64 {
                own_size = u64::from_le_bytes([
                    rec[attr_off + 48],
                    rec[attr_off + 49],
                    rec[attr_off + 50],
                    rec[attr_off + 51],
                    rec[attr_off + 52],
                    rec[attr_off + 53],
                    rec[attr_off + 54],
                    rec[attr_off + 55],
                ]);
            }
        }

        attr_off += attr_len;
    }

    let (ns_start, ns_end) = best_name_span?;
    let name_bytes = &rec[ns_start..ns_end];
    // Decode UTF-16LE into stack buffer (zero intermediate Vec<u16>/String allocations!)
    let mut utf8_buf = [0u8; 768];
    let mut utf8_len = 0usize;
    let mut all_ascii = true;
    for pair in name_bytes.chunks_exact(2) {
        if pair[1] == 0 && pair[0] < 0x80 {
            if utf8_len < utf8_buf.len() {
                utf8_buf[utf8_len] = pair[0];
                utf8_len += 1;
            }
        } else {
            all_ascii = false;
            break;
        }
    }

    let name: Box<str> = if all_ascii {
        let s = std::str::from_utf8(&utf8_buf[..utf8_len]).ok()?;
        Box::from(s)
    } else {
        let mut u16_stack = [0u16; 256];
        let count = name_bytes.len() / 2;
        for (idx, pair) in name_bytes.chunks_exact(2).enumerate() {
            u16_stack[idx] = u16::from_le_bytes([pair[0], pair[1]]);
        }
        utf8_len = 0;
        for res in std::char::decode_utf16(u16_stack[..count].iter().copied()) {
            let ch = res.ok()?;
            let mut tmp = [0u8; 4];
            let enc = ch.encode_utf8(&mut tmp).as_bytes();
            if utf8_len + enc.len() > utf8_buf.len() {
                return None;
            }
            utf8_buf[utf8_len..utf8_len + enc.len()].copy_from_slice(enc);
            utf8_len += enc.len();
        }
        let s = std::str::from_utf8(&utf8_buf[..utf8_len]).ok()?;
        Box::from(s)
    };

    Some(MftSlot {
        used: true,
        is_dir,
        parent_ref,
        own_size,
        total_size: if is_dir { 0 } else { own_size },
        file_count: if is_dir { 0 } else { 1 },
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_ntfs_data_runs_signed_delta() {
        let raw = [0x21u8, 0x20, 0x00, 0x01, 0x11, 0x10, 0xB0, 0x00];
        let runs = decode_data_runs(&raw);
        assert_eq!(runs, vec![(0x100, 0x20), (0xB0, 0x10)]);
    }

    #[test]
    fn test_usa_fixup_restores_sector_end() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[48] = 0x34;
        rec[49] = 0x12;
        rec[50] = 0xAA;
        rec[51] = 0xBB;
        rec[52] = 0xCC;
        rec[53] = 0xDD;
        rec[510] = 0x34;
        rec[511] = 0x12;
        rec[1022] = 0x34;
        rec[1023] = 0x12;

        apply_usa_fixup(&mut rec, 512);
        assert_eq!((rec[510], rec[511]), (0xAA, 0xBB));
        assert_eq!((rec[1022], rec[1023]), (0xCC, 0xDD));
    }
}
