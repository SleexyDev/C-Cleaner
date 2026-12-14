//! Synthetic Windows paths, in-memory NTFS records and private test files only.
use crate::{
    cleaner::{execute_clean, CleanRequest, CleanStrategy, CleanTarget},
    mft::{decode_data_runs, MftIndex, MftSlot},
    radar::scan_duplicates_in_roots,
    rules::{resolve_pattern_paths, CleanMode, RiskCategory, RulesConfig, EMBEDDED_RULES_JSON},
    safety::{evaluate_directory, SafetyVerdict},
    scanner::dir_size_fast,
};
use std::{collections::HashSet, fs, path::{Path,PathBuf}, sync::atomic::{AtomicUsize,Ordering}};

fn config() -> RulesConfig {
    let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
    cfg.user_protected_paths.push(r"Q:\工作 空间\Vault".into());
    cfg
}

fn candidate(path: &Path, directory: bool) -> CleanTarget {
    let stamp = crate::guard::stamp(path, directory).unwrap();
    CleanTarget {
        rule_id: "fixture".into(),
        path: path.to_str().unwrap().into(),
        clean_mode: CleanMode::RemoveDir,
        stamp: Some(stamp),
        directory,
        duplicate: None,
    }
}

fn verify(cfg: &RulesConfig, targets: Vec<CleanTarget>) -> Vec<String> {
    let req = CleanRequest { targets, strategy: CleanStrategy::Permanent, dry_run: true };
    let report = execute_clean(cfg, &req);
    assert!(report.dry_run && report.log_file.is_none());
    report.results.into_iter().map(|r| r.status).collect()
}

#[test]
fn parent_cannot_override_nested_protection() {
    let f = Fixture::new();
    f.put("cache/.ssh/ordinary.log", b"keep");
    f.put("cache/old.log", b"log");
    let dir = candidate(&f.0.join("cache"), true);
    assert_eq!(verify(&config(), vec![dir.clone()]), ["blocked"]);
    let req = CleanRequest { dry_run: true, strategy: CleanStrategy::RecycleBin, targets: vec![dir] };
    assert_eq!(execute_clean(&config(), &req).results[0].status, "blocked");
    f.put("other/contract.pdf", b"keep");
    assert_eq!(verify(&config(), vec![candidate(&f.0.join("other"), true)]), ["blocked"]);
}

#[test]
fn changed_tree_and_stale_identity() {
    let f = Fixture::new();
    let p = f.put("cache/app.log", b"log");
    let dir = candidate(p.parent().unwrap(), true);
    let file = candidate(&p, false);
    let plan = crate::guard::plan(p.parent().unwrap(), true, dir.stamp.unwrap()).unwrap();
    let new = f.put("cache/new.docx", b"keep");
    assert!(plan.iter().all(|e| e.path != new));
    assert_eq!(verify(&config(), vec![dir]), ["blocked"]);
    fs::rename(&p, f.0.join("old.log")).unwrap();
    f.put("cache/app.log", b"log");
    assert_eq!(verify(&config(), vec![file]), ["blocked"]);
}

#[test]
fn changed_protection_and_missing_evidence() {
    let f = Fixture::new();
    let p = f.put("cache/a.log", b"x");
    let mut cfg = config();
    let mut t = candidate(&f.0, true);
    assert_eq!(verify(&cfg, vec![t.clone()]), ["dry_run"]);
    cfg.user_protected_paths.push(p.to_str().unwrap().into());
    assert_eq!(verify(&cfg, vec![t.clone()]), ["blocked"]);
    cfg = config();
    cfg.protection_error = Some("corrupt".into());
    assert_eq!(verify(&cfg, vec![t.clone()]), ["blocked"]);
    t.stamp = None;
    assert_eq!(verify(&config(), vec![t]), ["blocked"]);
}

#[test]
fn duplicate_must_keep_an_independent_verified_copy() {
    let f = Fixture::new();
    let a = f.put("a", b"same");
    let b = f.put("b", b"same");
    let report = scan_duplicates_in_roots(std::slice::from_ref(&f.0), 1);
    let group = &report.groups[0];
    let mut t = candidate(&a, false);
    t.rule_id = "dup-test".into();
    t.stamp = group.stamps.get(&t.path).copied();
    t.duplicate = Some(crate::cleaner::CopyProof {
        survivor: b.to_str().unwrap().into(), digest: group.digest,
    });
    let check = |t: &CleanTarget| verify(&config(), vec![t.clone()]);
    assert_eq!(check(&t), ["dry_run"]);
    let mut other = candidate(&b, false);
    other.duplicate = Some(crate::cleaner::CopyProof {
        survivor: t.path.clone(), digest: group.digest,
    });
    assert_eq!(verify(&config(), vec![t.clone(), other]), ["blocked", "blocked"]);
    fs::write(&b, b"diff").unwrap();
    assert_eq!(check(&t), ["blocked"]);
    fs::rename(&b, f.0.join("moved")).unwrap();
    assert_eq!(check(&t), ["blocked"]);
    fs::hard_link(&a, &b).unwrap();
    assert_eq!(check(&t), ["blocked"]);
}

#[test]
fn ambiguous_windows_names_and_volume_policy() {
    let mut cfg = config();
    cfg.volume = Some('Q');
    for raw in [r"Q:relative", r"Q:\dir\aux.txt", r"Q:\dir\file:stream", r"Q:\name.",
        r"Q:\dir \x", r"Q:\*", r"\\.\Q:\cache", r"\\?\Q:\cache", r"R:\cache",
        r"Q:\Users\Other\Documents\a", r"Q:\%MISSING%\cache", "Q:\\a\0b"] {
        assert!(cfg.check_protected(Path::new(raw)).is_some(), "{raw}");
    }
    assert!(cfg.check_protected(Path::new(r"q:\普通 目录\cache")).is_none());
}

fn scan_item(id: &str, dir: &Path) -> crate::scanner::RuleScanItem {
    let (size_bytes, file_count) = dir_size_fast(dir, &[]);
    crate::scanner::RuleScanItem {
        id: id.into(), name: id.into(), category: RiskCategory::Safe,
        clean_mode: CleanMode::EmptyContents, default_checked: true,
        description: String::new(), impact: String::new(), size_bytes, file_count,
        matched_paths: vec![crate::scanner::MatchedPath {
            cache_kind: None,
            path: dir.to_str().unwrap().into(), stamp: None, size_bytes, file_count,
        }],
    }
}

#[test]
fn nested_scopes_keep_only_independently_checked_targets() {
    let f = Fixture::new();
    f.put("cache/a/file", b"abc");
    f.put("cache/private", b"private");
    f.put("cache-more/file", b"xyz");
    let mut root = scan_item("heur-group-app", &f.0.join("cache"));
    crate::policy::inspect_only(&mut root, "包含个人文件");
    let child = scan_item("child", &f.0.join("cache/a"));
    let neighbor = scan_item("neighbor", &f.0.join("cache-more"));
    let mut rows = vec![child.clone(), neighbor, root.clone()];
    crate::scanner::resolve_scopes(&mut rows);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "child");
    assert_eq!(rows[0].size_bytes, 3);
    assert_eq!(rows[0].category, RiskCategory::Review);
    assert!(!rows[0].default_checked && rows[1].default_checked);
    root.id = "heur-old-ver-test".into();
    let mut rows = vec![root.clone(), child];
    crate::scanner::resolve_scopes(&mut rows);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].clean_mode, CleanMode::InspectOnly);
    let mut duplicate = scan_item("duplicate", &f.0.join("cache"));
    duplicate.matched_paths[0].path = duplicate.matched_paths[0].path.to_uppercase().replace('\\', "/");
    let mut rows = vec![duplicate, root];
    crate::scanner::resolve_scopes(&mut rows);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].clean_mode, CleanMode::InspectOnly);
}

#[test]
fn same_name_independent_selection_and_overlap() {
    let f = Fixture::new();
    let size = 10 * 1024 * 1024;
    for name in ["local/demo/logs/a.log", "roaming/demo/logs/b.pdf"] {
        let p = f.put(name, b"");
        let file = fs::OpenOptions::new().write(true).open(p).unwrap();
        file.set_len(size).unwrap();
        file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(8 * 86400)).unwrap();
    }
    let local = f.0.join("local/demo/logs");
    let mut items = vec![
        scan_item("heur-log-demo", &local),
        scan_item("heur-log-demo", &f.0.join("roaming/demo/logs")),
    ];
    crate::scanner::finalize_items(&config(), &mut items);
    assert_eq!(items.len(), 2);
    assert_ne!(items[0].id, items[1].id);
    assert!(items[0].default_checked && !items[1].default_checked);
    items.push(scan_item("other", &f.0.join("local")));
    crate::scanner::finalize_items(&config(), &mut items);
    assert_eq!(items.iter().map(|i| i.size_bytes).sum::<u64>(), 2 * size);
    assert!(items.iter().all(|i| !i.default_checked));
}

#[test]
fn static_rules_share_content_checks() {
    let f = Fixture::new();
    f.put("temp/private.sqlite", b"data");
    f.put("demo-updater/a.log", b"1");
    let mut items = vec![
        scan_item("user-temp", &f.0.join("temp")),
        scan_item("local-app-updaters", &f.0.join("demo-updater")),
    ];
    crate::scanner::finalize_items(&config(), &mut items);
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|it| !it.default_checked && it.category == RiskCategory::Review));
}

#[test]
fn complete_inspection_continues_beyond_350_files() {
    let f = Fixture::new();
    for i in 0..350 { f.put(&format!("{i}.log"), b"x"); }
    assert_eq!(evaluate_directory(&config(), &f.0, false), SafetyVerdict::Safe);
    f.put("extra.log", b"x");
    assert_eq!(evaluate_directory(&config(), &f.0, false), SafetyVerdict::Safe);
    f.put("last.pdf", b"x");
    assert!(matches!(evaluate_directory(&config(), &f.0, false), SafetyVerdict::DowngradeToReview(_)));
}

pub(crate) struct Fixture(pub(crate) PathBuf);
impl Fixture {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!(
            "logic-{}-{}-{}",std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1,Ordering::Relaxed)));
        // Refuse to adopt any existing directory.
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub(crate) fn put(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p=self.0.join(name);
        assert!(p.starts_with(&self.0) && !name.contains(".."));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        use std::io::Write;
        fs::File::create_new(&p).unwrap().write_all(bytes).unwrap();
        p
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn rule_ids_and_defaults() {
    let mut ids=HashSet::new();
    for rule in config().rules {
        assert!(!rule.id.is_empty() && ids.insert(rule.id));
        assert!(!rule.default_checked || rule.category==RiskCategory::Safe);
    }
}

#[test]
fn protection_boundaries() {
    let cfg=config();
    for p in [r"Q:\", r"Q:\工作 空间",r"q:/工作 空间/VAULT/",r"\\?\Q:\工作 空间\Vault\源.rs"] {
        assert!(cfg.check_protected(Path::new(p)).is_some(),"{p}");
    }
    for p in [r"Q:\工作 空间\Vault2",r"Q:\工作 空间\Vault-old\x"] {
        assert!(cfg.check_protected(Path::new(p)).is_none(),"{p}");
    }
}

#[test]
fn nested_stats_and_case_insensitive_glob() {
    let f=Fixture::new();
    let a=f.put("示例-UPDATER/empty",&[]);
    f.put("示例-UPDATER/a.log",b"ab");
    f.put("x-updater-old/data",b"123");
    assert_eq!(dir_size_fast(&f.0,&[]),(5,3));
    assert_eq!(dir_size_fast(&f.0,&["示例-updater"]),(3,1));
    assert_eq!(resolve_pattern_paths(&f.0.join("*-updater").to_string_lossy()),[a.parent().unwrap()]);
}

#[test]
fn dedup_thresholds_and_hardlinks() {
    for size in [4095,4096,4097,8192,8193] {
        let f=Fixture::new();
        let data=vec![7;size];
        let a=f.put("a",&data);
        fs::hard_link(a,f.0.join("link")).unwrap();
        f.put("b",&data);
        f.put("small",&data[1..]);
        let report=scan_duplicates_in_roots(std::slice::from_ref(&f.0),size as u64);
        assert_eq!(report.groups.len(),1);
        assert_eq!(report.groups[0].paths.len(),2);
        assert_eq!(report.total_wasted_bytes,size as u64);
    }
}

fn preview(paths:&[&Path])->u64 {
    let req=CleanRequest{
        dry_run:true, strategy:CleanStrategy::RecycleBin,
        targets:paths.iter().map(|p|CleanTarget{
            stamp: crate::guard::stamp(p, true), directory: true, duplicate: None,
            rule_id:"fixture".into(),path:p.to_str().unwrap().into(),clean_mode:CleanMode::RemoveDir
        }).collect()
    };
    let r=execute_clean(&config(),&req);
    assert!(r.dry_run && r.log_file.is_none());
    r.total_freed_bytes
}

#[test]
fn preview_keeps_content() {
    let f=Fixture::new();
    let p=f.put("cache/data",b"abc");
    assert_eq!(preview(&[&f.0]),3);
    assert_eq!(fs::read(p).unwrap(),b"abc");
}

#[test]
fn depth_four_detects_document() {
    let f=Fixture::new();
    f.put("a/b/c/d/work.PDF",b"x");
    assert!(matches!(evaluate_directory(&config(),&f.0,false),SafetyVerdict::DowngradeToReview(_)));
}

fn index()->MftIndex {
    let mut slots=vec![MftSlot::default();9];
    for (i,parent,name) in [(6,5,"工程"),(7,6,"output"),(8,7,"data.bin")] {
        slots[i]=MftSlot{used:true,is_dir:i!=8,name:name.into(),parent_ref:parent,own_size:if i==8{10}else{0},total_size:10,file_count:1};
    }
    MftIndex{slots,drive_letter:'Q',total_records:9,scan_duration_ms:0}
}

#[test]
fn mft_valid_tree_and_threshold() {
    let m=index();
    assert_eq!(m.top_large_files(1,10),[(r"Q:\工程\output\data.bin".into(),10)]);
    assert!(m.top_large_files(1,11).is_empty());
    assert_eq!(m.top_directories(1,10).len(),1);
    assert!(m.build_path(9).is_none());
}

#[test]
fn sparse_and_truncated_runs() {
    assert_eq!(decode_data_runs(&[0x11,2,9,1,3,0x11,1,0xff,0]),[(9,2),(-1,3),(8,1)]);
    for header in 1..=255u8 {
        assert!(decode_data_runs(&[header]).is_empty());
    }
}

mod boundaries {
    use super::*;

    #[test]
    fn sample_limit() {
        let f = Fixture::new();
        for i in 0..351 {
            f.put(&format!("group-{i:03}/app.log"), b"x");
        }
        // Select the last subtree in actual enumeration order, independent of sorting.
        let last = || fs::read_dir(&f.0).unwrap().last().unwrap().unwrap().path();
        let dir = last();
        fs::File::create_new(dir.join("work.pdf")).unwrap();
        assert_eq!(last(), dir, "unstable fixture enumeration");
        assert_ne!(evaluate_directory(&config(), &f.0, false), SafetyVerdict::Safe);
    }

    #[test]
    fn path_aliases() {
        let cfg=config();
        let missed:Vec<_>=[r"Q:\工作 空间\.\Vault",r"Q:\工作 空间\\Vault",r"Q:\工作 空间\cache\..\Vault"]
            .into_iter().filter(|p|cfg.check_protected(Path::new(p)).is_none()).collect();
        assert!(missed.is_empty(),"{missed:?}");
    }

    #[test]
    fn unc_root() {
        assert!(config().check_protected(Path::new(r"\\server\share\")).is_some());
    }

    #[test]
    fn relative_path() {
        assert!(config().check_protected(Path::new(r"..\Documents")).is_some());
    }

    #[test]
    fn depth_five() {
        let f=Fixture::new();
        f.put("a/b/c/d/e/work.PDF",b"x");
        assert_ne!(evaluate_directory(&config(),&f.0,false),SafetyVerdict::Safe);
    }

    #[test]
    fn missing_directory() {
        let f=Fixture::new();
        assert_ne!(evaluate_directory(&config(),&f.0.join("missing"),false),SafetyVerdict::Safe);
    }

    #[test]
    fn reports_with_document() {
        let f=Fixture::new();
        let p=f.put("reports/work.docx",b"x");
        assert_ne!(evaluate_directory(&config(),p.parent().unwrap(),false),SafetyVerdict::Safe);
    }

    #[test]
    fn framework_database() {
        let f=Fixture::new();
        let p=f.put("CacheStorage/notes.sqlite",b"x");
        assert_ne!(evaluate_directory(&config(),p.parent().unwrap(),true),SafetyVerdict::Safe);
    }

    #[test]
    fn overlapping_targets() {
        let f=Fixture::new();
        let p=f.put("cache/data",b"abc");
        assert_eq!(preview(&[&f.0,p.parent().unwrap()]),3);
    }

    #[test]
    fn missing_parent() {
        let mut m=index();
        m.slots[7].used=false;
        assert_eq!(m.build_path(8),None);
    }

    #[test]
    fn parent_cycle() {
        let mut m=index();
        m.slots[6].parent_ref=7;
        assert!(m.build_path(8).is_none());
    }

    #[test]
    fn zero_limit() {
        let m=index();
        assert_eq!((m.top_large_files(0,1).len(),m.top_directories(0,1).len()),(0,0));
    }

    #[test]
    fn run_overflow() {
        let mut data=vec![0x81,1];
        data.extend(i64::MAX.to_le_bytes());
        data.extend([0x11,1,1,0]);
        assert!(decode_data_runs(&data).iter().all(|&(lcn,_)|lcn>=0));
    }
}
