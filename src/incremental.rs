//! In-memory, bounded, per-candidate cache. Never reuse evidence for automatic selection.
use crate::{guard::{self, Stamp}, safety::Features};
use std::{collections::HashMap, fs, os::windows::fs::MetadataExt, path::{Path, PathBuf},
    sync::{Mutex, OnceLock}, time::{Duration, Instant}};

type Evidence = (Stamp, Features);
struct Cached {
    signature: Stamp,
    evidence: Evidence,
    created: Instant,
}

#[derive(Default)]
pub struct Cache(Mutex<HashMap<PathBuf, Cached>>);

pub fn session() -> &'static Cache {
    static INSTANCE: OnceLock<Cache> = OnceLock::new();
    INSTANCE.get_or_init(Cache::default)
}

// Never rely on a directory timestamp: edits to existing grandchildren need not change it.
fn signature(path: &Path, depth: usize, hash: &mut blake3::Hasher) -> Option<()> {
    if depth > 128 { return None; }
    let mut entries = fs::read_dir(path).ok()?.collect::<Result<Vec<_>,_>>().ok()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let meta = e.metadata().ok()?;
        if meta.file_attributes() & 0x400 != 0 { return None; }
        let name = e.file_name();
        hash.update(name.to_str()?.as_bytes());
        hash.update(&[0]);
        hash.update(&meta.file_attributes().to_le_bytes());
        for n in [meta.file_size(), meta.creation_time(), meta.last_write_time()] {
            hash.update(&n.to_le_bytes());
        }
        if meta.is_dir() { signature(&e.path(), depth + 1, hash)?; }
    }
    hash.update(&[0xff]);
    Some(())
}

impl Cache {
    pub fn inspect(&self, path: &Path, manual: bool) -> Option<(Evidence, bool)> {
        if !manual { return guard::inspect(path).map(|e| (e, false)); }
        if !guard::plain_path(path) { return None; }
        let mut hash = blake3::Hasher::new();
        signature(path, 0, &mut hash)?;
        let key = *hash.finalize().as_bytes();
        if let Some(hit) = self.0.lock().ok()?.get(path) {
            if hit.signature == key && hit.created.elapsed() < Duration::from_secs(120) {
                return Some((hit.evidence.clone(), true));
            }
        }
        let evidence = guard::inspect(path)?;
        let mut map = self.0.lock().ok()?;
        if map.len() >= 512 {
            map.retain(|_, v| v.created.elapsed() < Duration::from_secs(120));
            if map.len() >= 512 { map.clear(); }
        }
        map.insert(path.to_owned(), Cached {
            signature: key, evidence: evidence.clone(), created: Instant::now(),
        });
        Some((evidence, false))
    }
}
