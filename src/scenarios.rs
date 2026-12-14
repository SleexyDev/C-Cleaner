//! Only temporary fixtures are indexed. No volume handles, profile scans or clean requests.
use crate::mft::{MftIndex, MftSlot};
use crate::regression::Fixture;
use crate::rules::{RiskCategory, RulesConfig, EMBEDDED_RULES_JSON};
use crate::scanner::{collect_items, RuleScanItem};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

const MIB: u64 = 1 << 20;

struct Machine {
    f: Fixture,
    cfg: RulesConfig,
}

fn old_payload(m: &Machine, path: &str, bytes: &[u8]) -> PathBuf {
    let p = m.f.put(path, bytes);
    fs::OpenOptions::new().write(true).open(&p).unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(8*86400)).unwrap();
    p
}

#[test]
fn nested_browser_markers_cannot_bypass_package_checks() {
    let m = Machine::new();
    let root = "应用 数据/electron-builder/Cache";
    m.old(&format!("{root}/Cache_Data/index"), 12);
    m.old(&format!("{root}/Cache_Data/data_0"), 3*MIB);
    let rows = m.both();
    assert_eq!(rows.len(),1);
    assert_eq!(rows[0].clean_mode,crate::rules::CleanMode::InspectOnly);
    let dir = m.f.0.join(root).join("Cache_Data");
    let (_,f) = crate::guard::inspect(&dir).unwrap();
    assert!(crate::policy::check(&m.cfg,"heur-group-web",&dir,true,&f,&[]).is_err());
}

#[test]
fn builder_only_cleans_independent_archives() {
    for root in ["应用 数据/electron-builder/Cache",
        "应用 数据/Packages/Other.Builder_1234/LocalCache/Local/electron-builder/Cache"] {
        let mut m = Machine::new();
        m.cfg.layout.paths.insert("DOWNLOADS".into(),m.f.0.join("dl"));
        let bucket = format!("{root}/downloads/{}", "a".repeat(64));
        let sibling = format!("{root}/downloads/{}", "b".repeat(64));
        let tool = format!("{root}/icons@2.3.1");
        m.old(&format!("{tool}/icons-bundle-abc/icon-tool.js"), 2*MIB);
        m.old(&format!("{tool}/icons-bundle-abc.state"), 2);
        let copy = old_payload(&m,&format!("{tool}/icons-bundle.tar.gz"),b"archive");
        old_payload(&m,&format!("{bucket}/icons-bundle.tar.gz"),b"archive");
        old_payload(&m,&format!("{sibling}/icons-bundle.tar.gz"),b"archive");
        m.old(&format!("{sibling}/work.pdf"),5);
        let rows = m.both();
        assert!(crate::scanner::all_safe_ids(&rows).is_empty());
        let good = rows.iter().find(|r|r.category==RiskCategory::DevCache).unwrap();
        assert_eq!(good.size_bytes,7);
        assert!(!good.default_checked);
        assert_eq!(preview_item(&m,good),"dry_run");
        assert_eq!(rows.len(),2);
        let target = Path::new(&good.matched_paths[0].path);
        let (_,features) = crate::guard::inspect(target).unwrap();
        assert!(crate::policy::check(&m.cfg,&good.id,target,true,&features,
            &[crate::rules::normalize_path_str(copy.to_str().unwrap())]).is_err());
        fs::write(copy,b"changed").unwrap();
        assert_eq!(preview_item(&m,good),"blocked");
        assert!(m.both().iter().all(|r|r.clean_mode==crate::rules::CleanMode::InspectOnly));
    }
}

#[test]
fn extension_examples_need_a_live_matching_package() {
    use std::os::windows::fs::OpenOptionsExt;
    let m = Machine::new();
    let root = "home/.vscode/extensions";
    let temp = ".12345678-abcd-4321-1234-123456789abc";
    let installed = "pub.editor-1.2.3-win32-x64";
    let list = m.f.put(&format!("{root}/extensions.json"),
        format!(r#"[{{"relativeLocation":"{installed}"}}]"#).as_bytes());
    for d in [temp,installed] {
        old_payload(&m,&format!("{root}/{d}/package.json"),br#"{"publisher":"pub","name":"editor","version":"1.2.3"}"#);
        old_payload(&m,&format!("{root}/{d}/examples/demo.ipynb"),b"sample");
    }
    fs::OpenOptions::new().write(true).custom_flags(0x0200_0000)
        .open(m.f.0.join(root).join(temp)).unwrap()
        .set_modified(SystemTime::now()-Duration::from_secs(8*86400)).unwrap();
    let rows = m.both();
    assert_eq!(rows.len(),1);
    assert_eq!(preview_item(&m,&rows[0]),"dry_run");
    let notebook = m.f.0.join(root).join(installed).join("examples/demo.ipynb");
    fs::write(&notebook,b"edited").unwrap();
    assert_eq!(preview_item(&m,&rows[0]),"blocked");
    fs::write(&notebook,b"sample").unwrap();
    fs::write(list,format!(r#"[{{"relativeLocation":"{installed}"}},{{"relativeLocation":"{temp}"}}]"#)).unwrap();
    assert_eq!(preview_item(&m,&rows[0]),"blocked");
}

#[test]
fn plugin_cache_needs_newer_install_and_original_payload() {
    let m = Machine::new();
    let base="home/.zcode/cli/plugins";
    let root=format!("{base}/cache/store/documents");
    let copy=format!("{base}/marketplaces/store/plugins/documents");
    for path in [format!("{root}/1.0.0"),copy.clone()] {
        old_payload(&m,&format!("{path}/package.json"),br#"{"name":"documents","version":"1.0.0"}"#);
        m.old(&format!("{path}/skills/example.tex"),2*MIB);
    }
    old_payload(&m,&format!("{root}/2.0.0/package.json"),br#"{"name":"documents","version":"2.0.0"}"#);
    let rows=m.both();
    assert_eq!(rows.len(),1);
    assert_eq!(rows[0].clean_mode,crate::rules::CleanMode::InspectOnly);
    let inventory=serde_json::json!({"plugins":{"documents@store":[{"installPath":m.f.0.join(&root).join("2.0.0")}]}});
    let list=m.f.put(&format!("{base}/installed_plugins.json"),inventory.to_string().as_bytes());
    let rows=m.both();
    assert_eq!(rows.len(),1);
    assert_eq!(preview_item(&m,&rows[0]),"dry_run");
    fs::write(&list,b"{}").unwrap();
    assert_eq!(preview_item(&m,&rows[0]),"blocked");
    fs::write(list,inventory.to_string()).unwrap();
    for d in [format!("{root}/1.0.0"),copy] { m.old(&format!("{d}/secret.key"),12); }
    assert_eq!(m.both()[0].clean_mode,crate::rules::CleanMode::InspectOnly);
}

fn sdk_fixture(m: &Machine, base: &str, arch: &str) {
    for file in ["installVersion", "include/node/node.h", "include/node/node_version.h",
        "include/node/config.gypi", "include/node/openssl/archs/arm64/opensslconf.h",
        "include/node/uv.h", "include/node/v8-array-buffer.h"] {
        m.old(&format!("{base}/{file}"), 8);
    }
    m.old(&format!("{base}/{arch}/node.lib"), 100);
}

#[test]
fn offline_buckets_are_one_store_in_both_scan_modes() {
    let m = Machine::new();
    let base = "应用 数据/Microsoft/Olk/EBWebView/Default/Service Worker/CacheStorage";
    for n in 0..8 {
        m.old(&format!("{base}/bucket{n}/index"), 1);
        m.old(&format!("{base}/bucket{n}/data_0"), 2*MIB);
    }
    let rows = m.both();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert!(row.name.contains("离线数据"), "{}", row.name);
    assert_eq!(row.matched_paths.len(), 1);
    assert_eq!(row.size_bytes, 8*(2*MIB+1));
    assert_eq!(row.category, RiskCategory::Review);
    assert!(!row.default_checked && !row.impact.contains("重叠"));
    m.old(&format!("{base}/bucket0/private.sqlite"), 100);
    assert!(m.both().iter().all(|r| r.clean_mode == crate::rules::CleanMode::InspectOnly));
}

#[test]
fn sdk_versions_are_independent_and_rechecked() {
    use crate::rules::CleanMode;
    let m = Machine::new();
    let root = "应用 数据/node-gyp/Cache";
    for (ver, arch) in [("18.4.0", "ia32"), ("22.11.1", "x64"), ("23.8.0", "arm64")] {
        sdk_fixture(&m, &format!("{root}/{ver}"), arch);
    }
    m.old(&format!("{root}/22.11.1/include/node/my_work.h"), 42);
    m.old(&format!("{root}/23.8.0/backup.sqlite"), 21);
    m.old(&format!("{root}/24.0.0/include/node/node.h"), 21);
    m.old(&format!("{root}/personal/project.h"), 3*MIB);
    sdk_fixture(&m, "home/.node-gyp/16.5.1", "x64");
    let rows = m.both();
    assert_eq!(rows.len(), 5);
    assert!(crate::scanner::all_safe_ids(&rows).is_empty());
    for r in &rows {
        assert_eq!(r.matched_paths.len(), 1);
        assert!(!r.default_checked);
        if r.name.contains("18.4.0") || r.name.contains("16.5.1") {
            assert_eq!(r.category, RiskCategory::DevCache);
            assert_eq!(preview_item(&m, r), "dry_run");
        } else {
            assert_eq!(r.clean_mode, CleanMode::InspectOnly);
            assert_eq!(preview_item(&m, r), "blocked");
        }
    }
    let good = rows.iter().find(|r| r.name.contains("18.4.0")).unwrap();
    m.f.put(&format!("{root}/18.4.0/notes.pdf"), b"keep");
    assert_eq!(preview_item(&m, good), "blocked");
}

#[test]
fn sdk_names_do_not_authorize_other_locations_or_shared_files() {
    let m = Machine::new();
    let base = "应用 数据/node-gyp/Cache/20.0.1";
    sdk_fixture(&m, base, "x64");
    fs::hard_link(m.f.0.join(base).join("x64/node.lib"), m.f.0.join("outside")).unwrap();
    sdk_fixture(&m, "roaming/Other/Cache/20.0.1", "x64");
    m.old("roaming/Other/Cache/project.h", 2*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| preview_item(&m, r) == "blocked"));
    assert!(rows.iter().any(|r| r.impact.contains("硬链接")));
    assert!(rows.iter().any(|r| r.impact.contains("源码")));
}

#[test]
fn source_and_login_files_follow_their_context() {
    let m = Machine::new();
    m.old("应用 数据/pip/Cache/personal.py", 100);
    m.old("应用 数据/uv/cache/archive-v0/demo/module.py", 100);
    assert!(m.both().iter().all(|r| preview_item(&m, r) == "blocked"));
    for name in ["METADATA", "RECORD"] {
        m.old(&format!("应用 数据/uv/cache/archive-v0/demo/example-1.dist-info/{name}"), 10);
    }
    m.old("roaming/Notes/Cache/history.db-wal", 2*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 3);
    let package = rows.iter().find(|r| r.name.starts_with("uv ")).unwrap();
    assert_eq!(preview_item(&m, package), "dry_run");
    assert!(rows.iter().any(|r| r.impact.contains("源码") && preview_item(&m, r) == "blocked"));
    assert!(rows.iter().any(|r| r.impact.contains("数据库") && preview_item(&m, r) == "blocked"));
    m.f.put("应用 数据/uv/cache/archive-v0/demo/.env.local", b"protect");
    assert!(m.both().iter().any(|r| r.impact.contains("凭据") && preview_item(&m, r) == "blocked"));
}

#[test]
fn contextual_databases_and_images() {
    let m = Machine::new();
    let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    m.old("shared/Vendor/App/cache/service.db", 3*MIB);
    m.old("应用 数据/Microsoft/Windows/Explorer/thumbcache_256.db", 100);
    m.old("roaming/App/Cache/thumbcache_256.db", 3*MIB);
    let thumbs = "应用 数据/Mozilla/Firefox/Profiles/example/thumbnails";
    m.old(&format!("{thumbs}/{hash}.png"), 100);
    m.old(&format!("{thumbs}/family.png"), 100);
    m.old(&format!("roaming/Editor/Cache/{hash}.png"), 3*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows.iter().filter(|r| r.impact.contains("数据库")).count(), 2);
    assert_eq!(rows.iter().filter(|r| r.impact.contains("图片")).count(), 1);
    for r in rows {
        assert_eq!(preview_item(&m, &r), if r.size_bytes == 100 { "dry_run" } else { "blocked" });
    }
}

#[test]
fn bytecode_requires_companion_source_even_after_scan() {
    let m = Machine::new();
    m.f.put("home/work/pyproject.toml", b"project");
    let src = m.f.put("home/work/demo.py", b"source");
    m.old("home/work/__pycache__/demo.cpython-312.opt-1.pyc", 120);
    m.old("home/work/__pycache__/missing.cpython-312.pyc", 40);
    m.old("home/work/__pycache__/manual.py", 55);
    m.f.put("home/work/__pycache__/demo.cpython-311.pyc", b"new");
    let rows = m.both();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].size_bytes, 120);
    assert_eq!(rows[0].category, RiskCategory::DevCache);
    assert_eq!(preview_item(&m, &rows[0]), "dry_run");
    fs::rename(src, m.f.0.join("home/work/renamed.py")).unwrap();
    assert_eq!(preview_item(&m, &rows[0]), "blocked");
}

#[test]
fn stale_temp_and_conda_archives_leave_other_content_untouched() {
    let mut m = Machine::new();
    let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
    m.cfg.rules = cfg.rules.into_iter().filter(|r| r.id == "windows-temp").collect();
    for path in ["os/Temp/old.tmp", "os/Temp/private.pdf", "os/Temp/.ssh/token.log",
        "home/miniconda3/pkgs/demo-1.0-build1.conda", "home/miniconda3/pkgs/demo/data.py",
        "应用 数据/AMD/DxCache/12345678.bin", "应用 数据/AMD/DxCache/game.sav",
        "应用 数据/Microsoft/Windows/Explorer/thumbcache_custom.db",
        "应用 数据/Microsoft/Windows/Explorer/iconcache_32.db"] {
        m.old(path, 60);
    }
    let rows = m.both();
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert_eq!(row.size_bytes, 60);
        assert!(["old.tmp", "demo-1.0-build1.conda", "12345678.bin", "iconcache_32.db"]
            .iter().any(|name| row.matched_paths[0].path.ends_with(name)));
        assert_eq!(preview_item(&m, &row), "dry_run");
    }
}

#[test]
fn repeated_file_targets_revalidate_identity_and_new_protection() {
    let mut m = Machine::new();
    let path = m.old("roaming/Tencent/QQ/Temp/stale.log", 1024);
    let row = m.both().pop().unwrap();
    assert_eq!(preview_item(&m, &row), "dry_run");
    m.cfg.user_protected_paths.push(path.to_str().unwrap().into());
    assert_eq!(preview_item(&m, &row), "blocked");
    m.cfg.user_protected_paths.clear();
    fs::write(&path, b"new content").unwrap();
    assert_eq!(preview_item(&m, &row), "blocked");
    assert!(m.both().is_empty());
}

#[test]
fn mixed_cache_lists_only_stale_recognized_files() {
    let m = Machine::new();
    for path in ["应用 数据/Tencent/WeChat/Temp/contract.pdf", "应用 数据/Tencent/WeChat/Temp/.ssh/id_rsa",
        "应用 数据/Tencent/WeChat/Temp/old.tmp", "应用 数据/Game/Saved/D3DShaderCache/save.sav",
        "应用 数据/Game/Saved/D3DShaderCache/0123456789abcdef.bin",
        "应用 数据/Packages/Mock/TempState/draft.docx", "应用 数据/Packages/Mock/TempState/eligible.log",
        "os/Minidump/010126-123-01.dmp", "os/Minidump/private.pdf"] {
        m.old(path, 50);
    }
    m.f.put("应用 数据/Tencent/WeChat/Temp/current.tmp", b"keep");
    let rows = m.both();
    assert_eq!(rows.len(), 4);
    assert!(crate::scanner::all_safe_ids(&rows).is_empty());
    for row in rows {
        assert_eq!(row.size_bytes, 50);
        assert_eq!(row.matched_paths.len(), 1);
        let path = &row.matched_paths[0].path;
        assert!(["old.tmp", "0123456789abcdef.bin", "eligible.log", "010126-123-01.dmp"]
            .iter().any(|name| path.ends_with(name)));
        assert_eq!(preview_item(&m, &row), "dry_run");
    }
}

fn preview_item(m: &Machine, row: &RuleScanItem) -> String {
    use crate::cleaner::*;
    let mp = &row.matched_paths[0];
    let target = CleanTarget { path: mp.path.clone(), stamp: mp.stamp, duplicate: None,
        rule_id: row.id.clone(), clean_mode: row.clean_mode.clone(),
        directory: !crate::scanner::is_single_file_rule(&row.id) };
    execute_clean(&m.cfg, &CleanRequest { dry_run: true, strategy: CleanStrategy::RecycleBin,
        targets: vec![target] }).results[0].status.clone()
}

#[test]
fn scoped_installers_and_portable_binaries() {
    let mut m = Machine::new();
    m.cfg.layout.paths.insert("DOWNLOADS".into(), m.f.0.join("dl"));
    for path in ["dl/PortableEditor-x64.exe", "dl/Backup-v1.2.exe", "dl/records.part",
        "roaming/App/update/editor.exe", "dl/data.pdf", "dl/sub/setup.exe", "dl/setup.exe",
        "dl/demo.msi", "dl/movie.mp4.crdownload", "roaming/App/update/ClientSetup.exe"] {
        m.old(path, 11*MIB);
    }
    let rows = m.both();
    assert_eq!(rows.len(), 4);
    for row in &rows {
        assert_eq!(row.matched_paths.len(), 1);
        let path = &row.matched_paths[0].path;
        if path.ends_with(".crdownload") {
            assert_eq!(preview_item(&m, row), "blocked");
        } else {
            assert!(["setup.exe","demo.msi","ClientSetup.exe"].iter().any(|s| path.ends_with(s)));
            assert_eq!(preview_item(&m, row), "dry_run");
        }
    }
    assert!(m.cfg.check_rule(&m.f.0.join("dl/demo.msi"), "large-file").is_some());
}

#[test]
fn extension_inventory_rechecked_before_cleanup() {
    let m = Machine::new();
    m.old("home/.vscode/extensions/pub.editor-1.0.0/main.js", 100);
    m.f.put("home/.vscode/extensions/.obsolete", br#"{"pub.editor-1.0.0":true}"#);
    let list = m.f.put("home/.vscode/extensions/extensions.json", b"broken");
    assert!(m.both().is_empty());
    fs::write(&list, b"[]").unwrap();
    let rows = m.both();
    assert_eq!(rows.len(), 1);
    assert_eq!(preview_item(&m, &rows[0]), "dry_run");
    fs::write(&list, br#"[{"relativeLocation":"pub.editor-1.0.0"}]"#).unwrap();
    assert_eq!(preview_item(&m, &rows[0]), "blocked");
    assert!(m.both().is_empty());
}

#[test]
fn model_repositories_are_independent_and_locks_override_selection() {
    let m = Machine::new();
    let base = "home/.cache/huggingface/hub";
    let hash = "0123456789abcdef0123456789abcdef01234567";
    let repo = format!("{base}/models--demo--small");
    for file in ["model.safetensors", "config.json"] {
        aged(&m, &format!("{repo}/snapshots/{hash}/{file}"), 10);
    }
    let main = m.f.put(&format!("{repo}/refs/main"), hash.as_bytes());
    fs::OpenOptions::new().write(true).open(main).unwrap()
        .set_modified(SystemTime::now()-Duration::from_secs(31*86400)).unwrap();
    aged(&m, &format!("{base}/mywork/training.py"), 10);
    aged(&m, "home/.cache/torch/hub/checkpoints/local-only.pt", 12);
    let rows = m.both();
    assert_eq!(rows.len(), 3);
    let found = rows.iter().find(|r| r.name.contains("small")).unwrap();
    assert_eq!(found.matched_paths.len(), 1);
    assert_eq!(preview_item(&m, found), "dry_run");
    for other in rows.iter().filter(|r| r.id != found.id) {
        assert_eq!(preview_item(&m, other), "blocked");
    }
    m.f.put(&format!("{base}/.locks/models--demo--small/chunk.lock"), b"active");
    assert_eq!(preview_item(&m, found), "blocked");
}

#[test]
fn versions_and_downloads_are_inspectable_not_removable() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut m = Machine::new();
    m.cfg.layout.paths.insert("PROGRAMFILES(X86)".into(), m.f.0.join("pf"));
    m.f.put("应用 数据/Editor/1.2.3/user.db", b"active");
    m.f.put("应用 数据/Editor/2.0.0/app.exe", b"exe");
    m.f.put("pf/Steam/steamapps/downloading/12345/active.chunk", b"active");
    for path in ["应用 数据/Editor/1.2.3", "pf/Steam/steamapps/downloading/12345"] {
        fs::OpenOptions::new().access_mode(0x100).custom_flags(0x02000000)
            .open(m.f.0.join(path)).unwrap().set_modified(SystemTime::now()-Duration::from_secs(10*86400)).unwrap();
    }
    let rows = m.both();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| preview_item(&m, r) == "blocked"));
}

#[test]
fn explicit_safe_selection_includes_non_default_safe_only() {
    let m = Machine::new();
    m.old("shared/App/GPUCache/index", 1);
    m.old("shared/App/GPUCache/data_0", 2*MIB);
    m.old("shared/App/ShaderCache/data_0", 2*MIB);
    m.f.put("shared/App/ShaderCache/index", b"new");
    m.old("shared/Editor/Cache/notes.pdf", 2*MIB);
    m.f.put("home/work/demo/Cargo.toml", b"[package]");
    m.old("home/work/demo/target/debug/app", 50*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.iter().filter(|r| r.default_checked).count(), 1);
    let ids = crate::scanner::all_safe_ids(&rows);
    assert_eq!(ids.len(), 2);
    for row in &rows {
        assert_eq!(ids.contains(&row.id), row.category == RiskCategory::Safe);
    }
    assert!(crate::scanner::all_safe_ids(&[]).is_empty());
}

#[test]
fn confidence_keeps_active_and_recommended_caches_separate() {
    let m = Machine::new();
    for leaf in ["GPUCache", "ShaderCache", "Cache"] {
        m.old(&format!("roaming/Studio/{leaf}/index"), 1);
        m.old(&format!("roaming/Studio/{leaf}/data_0"), 2*MIB);
    }
    m.f.put("roaming/Studio/GPUCache/data_1", b"active");
    let rows = m.both();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].id, rows[1].id);
    assert!(rows.iter().all(|r| r.category == RiskCategory::Safe));
    let recommended = rows.iter().find(|r| r.default_checked).unwrap();
    assert_eq!(recommended.matched_paths.len(), 1);
    assert!(recommended.matched_paths[0].path.ends_with("ShaderCache"));
    assert_eq!(rows.iter().find(|r| !r.default_checked).unwrap().matched_paths.len(), 2);
}

#[test]
fn confidence_script_indexes_must_match_each_branch() {
    let m = Machine::new();
    m.old("roaming/Editor/Code Cache/js/index", 1);
    m.old("roaming/Editor/Code Cache/js/index-dir/the-real-index", 1);
    m.old("roaming/Editor/Code Cache/wasm/0123456789abcdef_0", 2*MIB);
    assert_eq!(m.both()[0].category, RiskCategory::Review);
    m.old("roaming/Editor/Code Cache/js/0123456789abcdef_1", 1);
    m.old("roaming/Editor/Code Cache/wasm/index", 1);
    m.f.put("roaming/Editor/Code Cache/wasm/index-dir/the-real-index", b"x");
    let rows = m.both();
    assert_eq!(rows[0].category, RiskCategory::Safe);
    assert!(!rows[0].default_checked);
    m.old("roaming/Editor/Code Cache/js/settings.json", 1);
    assert_eq!(m.both()[0].category, RiskCategory::Review);
}

#[test]
fn confidence_empty_sibling_requires_its_own_indexes() {
    let m = Machine::new();
    m.old("roaming/Editor/Code Cache/js/index", 1);
    m.old("roaming/Editor/Code Cache/js/index-dir/the-real-index", 1);
    m.old("roaming/Editor/Code Cache/js/0123456789abcdef_0", 2*MIB);
    m.old("roaming/Editor/Code Cache/wasm/index", 1);
    assert_eq!(m.both()[0].category, RiskCategory::Review);
    m.old("roaming/Editor/Code Cache/wasm/index-dir/the-real-index", 1);
    let rows = m.both();
    assert_eq!(rows[0].category, RiskCategory::Safe);
    assert!(!rows[0].default_checked);
}

#[test]
fn confidence_large_cache_and_last_file_veto() {
    let m = Machine::new();
    m.old("shared/App/GPUCache/index", 1);
    m.old("shared/App/GPUCache/data_0", 2*MIB);
    for n in 0..348 {
        m.old(&format!("shared/App/GPUCache/f_{n:06x}"), 1);
    }
    assert!(m.both()[0].default_checked);
    m.old("shared/App/GPUCache/f_abcdef", 1);
    let rows = m.both();
    assert_eq!(rows[0].category, RiskCategory::Safe);
    assert!(!rows[0].default_checked);
    m.old("shared/App/GPUCache/zz.pdf", 1);
    assert_eq!(m.both()[0].category, RiskCategory::Review);
}

#[test]
fn confidence_rejects_lookalikes_and_active_logs() {
    let m = Machine::new();
    for (i, name) in ["data_f", "data_4", "f_abc", "f_1234567", "data_1"].iter().enumerate() {
        m.old(&format!("shared/Studio{i}/GPUCache/index"), 1);
        m.old(&format!("shared/Studio{i}/GPUCache/{name}"), 2*MIB);
    }
    m.old("shared/Editor/logs/app.log", 10*MIB);
    m.f.put("shared/Editor/logs/current.log", b"active");
    let rows = m.both();
    assert_eq!(rows.len(), 6);
    assert!(rows.iter().all(|r| r.category == RiskCategory::Review && !r.default_checked));
}

impl Machine {
    fn new() -> Self {
        let f = Fixture::new();
        let mut cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
        cfg.rules.clear();
        cfg.protected_paths.clear();
        cfg.volume = f.0.to_str().unwrap().chars().next();
        for (key, sub) in [("USERPROFILE", "home"), ("LOCALAPPDATA", "应用 数据"),
            ("APPDATA", "roaming"), ("PROGRAMDATA", "shared"), ("SYSTEMROOT", "os"),
            ("TEMP", "应用 数据/Scratch Space")] {
            cfg.layout.paths.insert(key.into(), f.0.join(sub));
        }
        cfg.protected_paths.push(f.0.join("home/重定向文档").to_str().unwrap().into());
        Self { f, cfg }
    }

    fn old(&self, name: &str, size: u64) -> PathBuf {
        let p = self.f.put(name, b"");
        let file = fs::OpenOptions::new().write(true).open(&p).unwrap();
        file.set_len(size).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(8 * 86400)).unwrap();
        p
    }

    fn index(&self) -> MftIndex {
        let mut slots = vec![MftSlot::default(); 6];
        slots[5].used = true;
        slots[5].is_dir = true;
        let mut parent = 5;
        for component in self.f.0.components() {
            if let Component::Normal(name) = component {
                slots.push(MftSlot { used: true, is_dir: true, parent_ref: parent,
                    name: name.to_str().unwrap().into(), ..Default::default() });
                parent = (slots.len() - 1) as u32;
            }
        }
        fn add(path: &Path, parent: u32, slots: &mut Vec<MftSlot>) {
            for entry in fs::read_dir(path).unwrap() {
                let e = entry.unwrap();
                let id = slots.len() as u32;
                let dir = e.file_type().unwrap().is_dir();
                slots.push(MftSlot { used: true, is_dir: dir, parent_ref: parent,
                    name: e.file_name().to_str().unwrap().into(),
                    // Deliberately stale statistics must not affect live totals.
                    total_size: 999, file_count: 99, ..Default::default() });
                if dir { add(&e.path(), id, slots); }
            }
        }
        add(&self.f.0, parent, &mut slots);
        MftIndex { drive_letter: self.cfg.volume.unwrap(), total_records: slots.len(),
            scan_duration_ms: 0, slots }
    }

    fn both(&self) -> Vec<RuleScanItem> {
        let index = self.index();
        let indexed = collect_items(&self.cfg, Some(&index));
        let walked = collect_items(&self.cfg, None);
        let summary = |items: &[RuleScanItem]| {
            let mut result: Vec<_> = items.iter().map(|it|
                (it.id.clone(), format!("{:?}", it.category), it.default_checked,
                    it.size_bytes, it.file_count, it.matched_paths[0].stamp)).collect();
            result.sort();
            result
        };
        assert_eq!(summary(&indexed), summary(&walked));
        indexed
    }
}

#[test]
fn refreshed_selection_drops_changed_targets_and_downgrades() {
    use crate::scanner::reconcile_selection;
    let m = Machine::new();
    m.old("roaming/App/Logs/app.log", 10 * MIB);
    let before = m.both();
    let selected = std::collections::HashSet::from([before[0].id.clone()]);
    assert_eq!(reconcile_selection(&before, &before, &selected), selected);
    let mut regrouped = before.clone();
    regrouped[0].id.push_str("-regrouped");
    assert!(reconcile_selection(&before, &regrouped, &Default::default()).is_empty());
    let mut downgraded = before.clone();
    downgraded[0].category = RiskCategory::Review;
    downgraded[0].default_checked = false;
    assert!(reconcile_selection(&before, &downgraded, &selected).is_empty());
    m.old("roaming/App/Logs/another.log", 200);
    let changed = m.both();
    assert!(changed[0].default_checked);
    assert!(reconcile_selection(&before, &changed, &selected).is_empty());
}

#[test]
fn parallel_inspection_matches_sequential_plan() {
    let m = Machine::new();
    for n in 0..20 {
        m.old(&format!("roaming/App/Logs/{n}/item.log"), MIB);
    }
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].size_bytes, 20 * MIB);
    assert_eq!(items[0].file_count, 20);
    let dir = m.f.0.join("roaming/App/Logs");
    let plan = crate::guard::plan(&dir, true, items[0].matched_paths[0].stamp.unwrap()).unwrap();
    assert_eq!(plan.len(), 41);
    m.old("roaming/App/Logs/18/credentials.pem", 1);
    assert!(!m.both()[0].default_checked);
}


fn aged(m: &Machine, name: &str, size: u64) -> PathBuf {
    let p = m.old(name, size);
    fs::OpenOptions::new().write(true).open(&p).unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(31 * 86400)).unwrap();
    p
}

#[test]
fn p1_webview_merges_only_same_application_and_risk() {
    let m = Machine::new();
    for app in ["Mail", "Notes"] {
        for leaf in ["GPUCache", "Code Cache", "DawnCache"] {
            m.old(&format!("roaming/{app}/EBWebView/Default/{leaf}/unknown"), 2 * MIB);
        }
    }
    m.old("roaming/Mail/EBWebView/Default/ShaderCache/index", 1);
    m.old("roaming/Mail/EBWebView/Default/ShaderCache/data_0", 2 * MIB);
    let items = m.both();
    assert_eq!(items.len(), 3);
    assert_eq!(items.iter().filter(|x| x.default_checked).count(), 1);
    for row in items.iter().filter(|x| !x.default_checked) {
        assert!(matches!(row.name.as_str(), "Mail 缓存" | "Notes 缓存"));
        assert!(row.description.contains("WebView2"));
        assert_eq!(row.matched_paths.len(), 3);
        assert_eq!(row.size_bytes, 6 * MIB);
        assert!(row.description.contains("脚本编译"));
    }
}

#[test]
fn short_names_cover_packages_logs_and_accounts() {
    let m = Machine::new();
    for (folder, file) in [
        ("ai.opencode.desktop/Crashpad", "error.dmp"),
        ("JetBrains/IntelliJIdea2025.2/logs", "app.log"),
        ("kingsoft/office6/logs", "app.log"),
        ("Steam/htmlcache/Cache", "blob"),
        ("Microsoft/Olk/CacheStorage", "blob"),
        ("@deepseek-ai/dsh-desktop/GPUCache", "blob"),
        ("Code/CachedData/Cache", "blob"),
        ("Packages/Vendor.Editor_123456789abcd/LocalState/Cache", "blob"),
        ("Packages/Vendor.Editor_1.2.3.4_x64__abcdefg123456/LocalState/Cache", "blob"),
    ] {
        m.old(&format!("roaming/{folder}/{file}"), 11*MIB);
    }
    let rows = m.both();
    for expected in ["OpenCode 崩溃记录", "IntelliJ IDEA 运行日志", "WPS 运行日志",
        "Steam 缓存", "Outlook 离线数据", "DeepSeek 缓存", "VS Code 缓存"] {
        assert!(rows.iter().any(|r| r.name == expected), "{expected}");
    }
    let editors: Vec<_> = rows.iter().filter(|r| r.name == "Editor 缓存").collect();
    assert_eq!(editors.len(), 2);
    assert_ne!(editors[0].id, editors[1].id);
    assert!(editors.iter().all(|r| !r.default_checked && r.matched_paths.len() == 1));
}

#[test]
fn package_fallbacks_preserve_meaningful_product_names() {
    use crate::names::compact;
    for (raw, short) in [
        ("cn.example.Reader.desktop GPUPersistentCache", "Reader"),
        ("org.vendor.Writer.electron.win32", "Writer"),
        ("studio.vendor.Notes.desktop", "Notes"),
        ("Office.Design.365", "Office.Design.365"),
        ("com.example.DevTool.tauri v1.2.3", "DevTool"),
        ("@vendor data-reader", "data-reader"),
        ("Google AndroidStudio2024.1", "Android Studio"),
        ("JetBrains PyCharm2025.2", "PyCharm"),
        (".stm32cubeide .jxbrowser-7.38.2", "STM32CubeIDE"),
        ("Tencent WeMeet", "腾讯会议"),
        ("flutter_webview_windows AweSun", "AweSun"),
        ("Studio 365", "Studio 365"),
        ("QQEX（账号尾号 1234）", "QQ（账号尾号 1234）"),
        ("Unknown 0123456789abcdef", "Unknown"),
        ("b1234567890abcdef12345678", "其他应用"),
    ] {
        assert_eq!(compact(raw), short, "{raw}");
    }
    assert!(compact(&"界".repeat(60)).chars().count() <= 24);
    assert_eq!(crate::names::package_base("Vendor.Product_2.4.9.0_arm64_zh"), "Vendor.Product");
    assert_eq!(crate::names::package_base("Vendor_Product_2025_x64"), "Vendor_Product_2025_x64");
}

#[test]
fn compact_titles_keep_original_paths_and_review_boundaries() {
    let m = Machine::new();
    for (folder, leaf) in [
        ("Codex/web", "Cache/Cache_Data"),
        ("Codex/GPUPersistentCache", "DawnGraphiteCache"),
        ("Antigravity/Partitions", "Code Cache"),
        ("com.example.reader.desktop", "GPUCache"),
        ("Packages/Microsoft.GamingApp_123456789abcd/LocalState", "GPUCache"),
        ("Tencent/WeGame", "Cache"),
    ] {
        m.old(&format!("应用 数据/{folder}/{leaf}/blob"), 2*MIB);
    }
    // The same names inside protected agent homes must not become candidates.
    m.old("roaming/Codex/web/Cache/Cache_Data/blob", 2*MIB);
    m.old("roaming/Codex/GPUPersistentCache/DawnGraphiteCache/blob", 2*MIB);
    m.old("roaming/Antigravity/Partitions/Code Cache/blob", 2*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 6, "{:?}", rows.iter().map(|r| (&r.name, r.matched_paths.len())).collect::<Vec<_>>());
    for name in ["Codex 网页缓存", "Codex 图形缓存", "Antigravity 缓存",
        "reader 缓存", "Xbox 缓存", "WeGame 缓存"] {
        let row = rows.iter().find(|r| r.name == name).expect(name);
        assert_eq!(row.category, RiskCategory::Review);
        assert!(!row.default_checked);
        assert_eq!(row.matched_paths.len(), 1);
    }
    assert!(rows.iter().any(|r| r.matched_paths[0].path.contains("GPUPersistentCache")));
}

#[test]
fn simple_cache_titles_hide_package_ids_and_counts() {
    let m = Machine::new();
    for (folder, expected, count) in [
        ("Packages/Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe/LocalState/EBWebView", "Microsoft 365 缓存", 2),
        ("Claude-Data/claude_pzs8sxrjxfjjc", "Claude 缓存", 4),
        ("Packages/OpenAI.Codex_2p2nqsd0c76g0/Codex", "Codex 缓存", 5),
        ("Packages/Vendor.Reader_123456789abcd/LocalState", "Reader 缓存", 1),
    ] {
        for i in 0..count {
            m.old(&format!("应用 数据/{folder}/Profile {i}/GPUCache/item"), 2*MIB);
        }
        let items = m.both();
        let row = items.iter().find(|row| row.name == expected).unwrap();
        assert_eq!(row.matched_paths.len(), count);
        assert_eq!(row.size_bytes, count as u64 * 2 * MIB);
    }
}

#[test]
fn cache_details_merge_apps_and_split_browser_graphics() {
    use crate::fingerprints::CacheKind::*;
    let m = Machine::new();
    for root in ["roaming/Codex", "应用 数据/Google/Chrome/User Data/Default"] {
        for leaf in ["GPUCache", "Code Cache", "Cache/Cache_Data", "DawnCache"] {
            m.old(&format!("{root}/{leaf}/blob"), 2 * MIB);
        }
    }
    let rows = m.both();
    assert_eq!(rows.len(), 3);
    let app = rows.iter().find(|r| r.name == "Codex 缓存").unwrap();
    assert_eq!(app.size_bytes, 8 * MIB);
    let groups: Vec<_> = app.matched_paths.chunk_by(|a,b| a.cache_kind == b.cache_kind)
        .map(|g| (g[0].cache_kind.unwrap(), g.iter().map(|p| p.size_bytes).sum::<u64>())).collect();
    assert_eq!(groups, [(Web, 2*MIB), (Graphics, 4*MIB), (Script, 2*MIB)]);
    for title in ["Google Chrome 网页缓存", "Google Chrome 图形缓存"] {
        assert_eq!(rows.iter().find(|r| r.name == title).unwrap().size_bytes, 4*MIB);
    }
}

#[test]
fn distinct_shader_owners_and_uncertain_cache() {
    use crate::fingerprints::CacheKind::*;
    let mut m = Machine::new();
    let builtin: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
    m.cfg.rules = builtin.rules.into_iter().filter(|r| r.id == "nvidia-shader-cache").collect();
    for leaf in ["NVIDIA/DXCache", "NVIDIA/GLCache", "D3DSCache", "Demo/Cache"] {
        m.old(&format!("应用 数据/{leaf}/blob"), 2 * MIB);
    }
    let rows = m.both();
    let find = |name: &str| rows.iter().find(|r| r.name == name).unwrap();
    let driver = find("NVIDIA 着色器缓存");
    assert_eq!(driver.size_bytes, 4*MIB);
    assert_eq!(driver.matched_paths[0].cache_kind, Some(DirectX));
    assert_eq!(driver.matched_paths[1].cache_kind, Some(OpenGL));
    assert_eq!(find("Windows 着色器缓存").size_bytes, 2*MIB);
    assert!(!find("Demo 缓存").default_checked);
}

#[test]
fn p1_vendor_products_and_local_history_stay_separate() {
    let m = Machine::new();
    for app in ["Editor", "Viewer"] {
        m.old(&format!("应用 数据/Vendor/{app}/EBWebView/Default/Cache/item"), 3 * MIB);
    }
    m.old("应用 数据/JetBrains/Editor/LocalHistory/logs/traces.log", 10 * MIB);
    let items = m.both();
    assert_eq!(items.len(), 2);
    assert!(items.iter().any(|it| it.name.contains("Vendor Editor")));
    assert!(items.iter().any(|it| it.name.contains("Vendor Viewer")));
}

#[test]
fn p1_profiles_and_numeric_accounts() {
    let m = Machine::new();
    for profile in ["Default", "Profile 2"] {
        m.old(&format!("应用 数据/Google/Chrome/User Data/{profile}/Cache/Cache_Data/content"), 2 * MIB);
    }
    for id in ["100001234", "200005678"] {
        m.old(&format!("roaming/QQEX/users/{id}/Cache/blob"), 2 * MIB);
    }
    let rows = m.both();
    assert_eq!(rows.len(), 3);
    let chrome = rows.iter().find(|i| i.name.starts_with("Google Chrome")).unwrap();
    assert_eq!(chrome.matched_paths.len(), 2);
    assert!(chrome.description.contains("网页资源"));
    for suffix in ["1234", "5678"] {
        assert!(rows.iter().any(|i| i.name.starts_with("QQ（账号尾号 ") && i.name.contains(suffix)
            && !i.name.contains("0000") && !i.default_checked));
    }
}

#[test]
fn p1_registration_conflicts_and_portable_apps() {
    use crate::inventory::State;
    let mut m = Machine::new();
    aged(&m, "shared/Studio/logs/old.log", 10*MIB);
    m.old("shared/StudioX/logs/current.log", 10*MIB);
    m.cfg.inventory.add("Studio", State::Missing);
    let rows = m.both();
    assert_eq!(rows.iter().filter(|r| r.name.contains("疑似卸载")).count(), 1);
    assert!(rows.iter().any(|r| !r.default_checked && r.name.starts_with("Studio ")));
    m.cfg.inventory.incomplete = true;
    assert!(m.both().iter().all(|r| !r.name.contains("疑似卸载")));
    m.cfg.inventory.incomplete = false;
    m.cfg.inventory.add("STUDIO", State::Present);
    assert_eq!(m.cfg.inventory.state("Studio"), State::Present);
    assert!(m.both().iter().all(|r| !r.name.contains("疑似卸载")));
}

#[test]
fn p1_agent_logs_are_files_not_workspaces() {
    let m = Machine::new();
    for p in ["home/.codex/log/codex-tui.log", "home/.codex/log/other.log",
        "home/.claude/debug/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.txt",
        "home/.gemini/antigravity/logs/runtime.log", "roaming/Antigravity/logs/app.log"] {
        aged(&m, p, 80);
    }
    for p in ["home/.codex/sessions/Logs/session.log", "home/.codex/auth.json",
        "home/.codex/worktrees/app/target/data", "home/.claude/projects/demo/Logs/chat.log",
        "home/.claude/debug/my-notes.txt", "home/.gemini/antigravity/brain/id/Cache/work.md",
        "roaming/Antigravity/User/globalStorage/Cache/state.db"] {
        aged(&m, p, 11*MIB);
    }
    m.old("home/.codex/log/recent.log", 11*MIB);
    let rows = m.both();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows.iter().map(|i| i.file_count).sum::<u64>(), 5);
    assert_eq!(rows.iter().map(|i| i.size_bytes).sum::<u64>(), 400);
    assert!(rows.iter().all(|i| !i.default_checked && i.id.starts_with("heur-agent-file-")
        && i.matched_paths.iter().all(|p| Path::new(&p.path).is_file())));
}

#[test]
fn p1_agent_nested_logs_and_state_boundaries() {
    let m = Machine::new();
    aged(&m, "roaming/Antigravity/logs/20260429T092201/window1/exthost/extension.log", 88);
    aged(&m, "roaming/Antigravity/logs/projects/app.log", 77);
    aged(&m, "roaming/Antigravity/Cache/notes.sqlite", 4*MIB);
    aged(&m, "home/.claude/debug/------------------------------------.txt", 99);
    let rows = m.both();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].size_bytes, 88);
    assert!(!rows[0].default_checked);
}

#[test]
fn p1_custom_agent_home_and_protection() {
    let mut m = Machine::new();
    m.cfg.layout.paths.insert("CODEX_HOME".into(), m.f.0.join("custom"));
    let p = aged(&m, "custom/log/app.log", 70);
    let link = m.f.0.join("keep.log");
    fs::hard_link(&p, link).unwrap();
    let other = aged(&m, "custom/log/b.log", 80);
    assert_eq!(m.both()[0].size_bytes, 80);
    m.cfg.user_protected_paths.push(other.to_str().unwrap().into());
    assert!(m.both().is_empty());
    assert!(m.cfg.check_protected(&m.f.0.join("custom/sessions/history.jsonl")).is_some());
}

#[test]
fn p1_dev_cache_leaves_do_not_include_settings() {
    let m = Machine::new();
    for p in ["home/.cargo/registry/cache/a.crate", "home/.gradle/wrapper/dists/pkg.zip",
        "home/.nuget/packages/a/lib.dll", "应用 数据/JetBrains/IDE2026/caches/item",
        "应用 数据/pnpm/store/v3/item", "应用 数据/pip/Cache/http-v2/data",
        "应用 数据/npm-cache/_cacache/index-v5/item", "应用 数据/go-build/xx/item"] {
        m.old(p, 100);
    }
    for p in ["home/.cargo/credentials.toml", "home/.nuget/NuGet.Config",
        "应用 数据/JetBrains/IDE2026/LocalHistory/item", "应用 数据/pnpm/pnpm.exe",
        "应用 数据/pip/pip.ini", "home/demo/.pytest_cache/item"] {
        m.old(p, 700);
    }
    let rows = m.both();
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|it| it.size_bytes == 100 && !it.default_checked));
    m.f.put("home/demo/pyproject.toml", b"");
    assert_eq!(m.both().len(), 9);
}

#[test]
fn p1_incremental_reuse_invalidates_nested_edits() {
    let m = Machine::new();
    let path = m.old("home/.cargo/registry/cache/sub/item", 3);
    let root = m.f.0.join("home/.cargo/registry/cache");
    let cache = crate::incremental::Cache::default();
    let ((before, _), hit) = cache.inspect(&root, true).unwrap();
    assert!(!hit);
    assert!(cache.inspect(&root, true).unwrap().1);
    assert!(!cache.inspect(&root, false).unwrap().1);
    fs::write(path, b"changed").unwrap();
    let ((after, f), hit) = cache.inspect(&root, true).unwrap();
    assert!(!hit && before != after);
    assert_eq!(f.bytes, 7);
    assert!(crate::guard::plan(&root, true, before).is_none());
    m.f.put("home/.cargo/registry/cache/sub/extra", b"x");
    assert!(!cache.inspect(&root, true).unwrap().1);
}

#[test]
fn p1_incremental_never_overrides_protection() {
    let mut m = Machine::new();
    let path = m.old("应用 数据/pip/Cache/dir/item", 3);
    let first = collect_items(&m.cfg, None);
    assert_eq!(first.len(), 1);
    assert!(collect_items(&m.cfg, None)[0].description.contains("增量复用"));
    m.cfg.user_protected_paths.push(path.to_str().unwrap().into());
    assert!(collect_items(&m.cfg, None).is_empty());
}

#[test]
fn p1_simple_cache_structure_and_offline_content() {
    let m = Machine::new();
    m.old("roaming/A/Unknown/index", 1);
    m.old("roaming/A/Unknown/index-dir/the-real-index", 1);
    m.old("roaming/A/Unknown/0123456789abcdef_0", 2*MIB);
    m.old("roaming/A/Default/CacheStorage/data", 2*MIB);
    let items = m.both();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| !i.default_checked));
    assert!(items.iter().any(|i| i.description.contains("分文件缓存")));
    assert!(items.iter().any(|i| i.name.contains("离线数据")));
}

#[test]
fn office_redirect_and_cross_volume() {
    let mut m = Machine::new();
    m.old("home/重定向文档/A/logs/meeting.log", 10 * MIB);
    m.old("应用 数据/Editor/logs/old.log", 10 * MIB);
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert!(items[0].default_checked);
    assert_eq!(items[0].size_bytes, 10 * MIB);
    m.cfg.volume = Some(if m.cfg.volume == Some('X') { 'Y' } else { 'X' });
    assert!(m.both().is_empty());
}

#[test]
fn gaming_cache_requires_index_blocks_and_inactivity() {
    let m = Machine::new();
    m.old("shared/Game/GPUCache/index", 1);
    let block = m.old("shared/Game/GPUCache/data_0", 2 * MIB - 1);
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert!(items[0].default_checked);
    fs::OpenOptions::new().write(true).open(block).unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(600)).unwrap();
    assert!(!m.both()[0].default_checked);
    m.old("shared/Game/Saves/logs/saved.log", 11 * MIB);
    assert_eq!(m.both().len(), 1);
}

#[test]
fn unrelated_cache_markers_and_nested_saves_are_not_evidence() {
    let m = Machine::new();
    m.old("shared/Game/GPUCache/index", 1);
    m.old("shared/Game/GPUCache/Other/data_0", 2 * MIB);
    m.old("roaming/App/logs/Saves/progress.log", 10 * MIB);
    let items = m.both();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|item| !item.default_checked));
}

#[test]
fn developer_build_requires_manifest_and_manual_selection() {
    let m = Machine::new();
    m.old("home/work/demo/target/debug/app", 50 * MIB);
    assert!(m.both().is_empty());
    m.f.put("home/work/demo/Cargo.toml", b"[package]");
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].category, RiskCategory::DevCache);
    assert!(!items[0].default_checked);
}

#[test]
fn design_project_never_auto_selects_mixed_cache() {
    let m = Machine::new();
    m.old("roaming/3D Suite/Cache/index", 1);
    m.old("roaming/3D Suite/Cache/data_0", 3 * MIB);
    m.old("roaming/3D Suite/Cache/work.blend", 1);
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].category, RiskCategory::Review);
    assert!(!items[0].default_checked);
}

#[test]
fn home_unknown_app_structure_and_unrecognized_file() {
    let m = Machine::new();
    m.old("应用 数据/新软件/新目录/index", 1);
    m.old("应用 数据/新软件/新目录/data_0", 2 * MIB);
    m.old("应用 数据/新软件/Logs/key.unknown", 10 * MIB);
    let items = m.both();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i.category == RiskCategory::Review && !i.default_checked));
}

#[test]
fn dynamic_system_and_custom_temp() {
    let mut m = Machine::new();
    let cfg: RulesConfig = serde_json::from_str(EMBEDDED_RULES_JSON).unwrap();
    m.cfg.rules = cfg.rules.into_iter().filter(|r| r.id == "windows-temp").collect();
    m.old("os/Temp/a.tmp", 42);
    m.old("应用 数据/Scratch Space/app.tmp", 17);
    let items = m.both();
    assert_eq!(items.len(), 2);
    assert_eq!(items.iter().map(|it| it.size_bytes).sum::<u64>(), 59);
    assert!(items.iter().all(|i| !i.default_checked));
}

#[test]
fn stale_index_and_invalid_root_fallback() {
    let m = Machine::new();
    m.old("roaming/A/Logs/app.log", 10 * MIB - 1);
    let mut index = m.index();
    assert!(m.both().is_empty());
    m.old("roaming/A/Logs/personal.db", 1);
    let items = collect_items(&m.cfg, Some(&index));
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].file_count, 2);
    assert!(!items[0].default_checked);
    m.old("roaming/B/Logs/app.log", 10 * MIB);
    assert_eq!(collect_items(&m.cfg, Some(&index)).len(), 1);
    index.slots[5].used = false;
    assert_eq!(collect_items(&m.cfg, Some(&index)).len(), 2);
    index.slots[5].used = true;
    index.drive_letter = if index.drive_letter == 'Z' { 'Q' } else { 'Z' };
    assert_eq!(collect_items(&m.cfg, Some(&index)).len(), 2);
}

#[test]
fn hardlink_and_corrupt_protection_never_auto_select() {
    let mut m = Machine::new();
    let p = m.old("shared/A/logs/a.log", 10 * MIB);
    fs::hard_link(p, m.f.0.join("keep")).unwrap();
    let items = m.both();
    assert_eq!(items.len(), 1);
    assert!(!items[0].default_checked);
    m.cfg.protection_error = Some("unreadable".into());
    assert!(m.both().is_empty());
}

#[test]
fn indexed_discovery_outside_default_roots_requires_review() {
    let m = Machine::new();
    m.old("custom-install/app/logs/x.log", 10 * MIB);
    assert!(collect_items(&m.cfg, None).is_empty());
    let items = collect_items(&m.cfg, Some(&m.index()));
    assert_eq!(items.len(), 1);
    assert!(!items[0].default_checked);
}
