//! Housekeeping unit tests (SPEC "Unit tests": housekeeping), with fixture
//! folders in a temp dir only.

use super::approvals::{Approval, State};
use super::scan::*;
use super::*;
use std::os::unix::fs::MetadataExt;

fn tmp(tag: &str) -> String {
    let d = std::env::temp_dir().join(format!("celador-hk-{tag}-{}-{}", std::process::id(), crate::ffi::sys::uptime_ns()));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::canonicalize(&d).unwrap().to_string_lossy().into_owned()
}

fn app(dir: &str, name: &str, id: &str) -> String {
    let p = format!("{dir}/{name}.app");
    std::fs::create_dir_all(format!("{p}/Contents/MacOS")).unwrap();
    std::fs::write(format!("{p}/Contents/Info.plist"), format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string><key>CFBundleName</key><string>{name}</string></dict></plist>")).unwrap();
    p
}

fn fill(path: &str, bytes: usize) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::write(format!("{path}/data.bin"), vec![7u8; bytes]).unwrap();
}

fn known_with(ids: &[&str], names: &[&str]) -> Known {
    let mut k = Known::default();
    for i in ids {
        k.add_id(i, &format!("/Applications/{i}.app"));
    }
    for n in names {
        k.add_name(n, "x");
    }
    k
}

fn spot_none() -> Spot {
    Spot::Found(HashMap::new())
}

#[test]
fn library_entries_parse_into_ids_teams_and_groups() {
    let c = candidate("Preferences", "com.todesktop.230313mzl4w4u92.plist", false).unwrap();
    assert_eq!(c.id.as_deref(), Some("com.todesktop.230313mzl4w4u92"));
    assert!(candidate("Preferences", "ByHost", true).is_none(), "a folder in Preferences is not a leftover");
    assert_eq!(candidate("Saved Application State", "com.x.y.savedState", true).unwrap().id.as_deref(), Some("com.x.y"));
    assert_eq!(candidate("HTTPStorages", "com.x.y.binarycookies", false).unwrap().id.as_deref(), Some("com.x.y"));
    let g = candidate("Group Containers", "UBF8T346G9.Office", true).unwrap();
    assert_eq!((g.team.as_deref(), g.id.as_deref(), g.group), (Some("UBF8T346G9"), None, true));
    let g = candidate("Group Containers", "group.com.amazon.Lassen", true).unwrap();
    assert_eq!((g.id.as_deref(), g.group), (Some("com.amazon.Lassen"), true));
    let c = candidate("Containers", "2BUA8C4S2C.com.1password.browser-helper", true).unwrap();
    assert_eq!((c.team.as_deref(), c.id.as_deref()), (Some("2BUA8C4S2C"), Some("com.1password.browser-helper")));
    assert!(candidate("Caches", ".DS_Store", false).is_none());
    assert!(candidate("Caches", "com.apple.nsservicescache.plist", false).is_none(), "only folders count in Caches");
    assert_eq!(candidate("Application Support", "Cursor", true).unwrap().id, None, "a plain name is no bundle id");
    assert_eq!(candidate("Logs", "CouchDB2.log", true).unwrap().id, None, "a file name is no bundle id");
    assert!(is_apple(&candidate("Caches", "com.apple.Safari", true).unwrap()));
    assert!(is_apple(&candidate("Group Containers", "243LU875E5.groups.com.apple.podcasts", true).unwrap()));
    assert!(is_apple(&candidate("Application Support", "CloudDocs", true).unwrap()));
}

#[test]
fn a_bundle_id_match_is_confirmed_and_a_name_only_match_uncertain() {
    let k = known_with(&["com.figma.Desktop", "com.adobe.Reader"], &["Figma"]);
    let c = |f: &str, n: &str| candidate(f, n, true).unwrap();
    // Installed: the id itself, a helper under it, a vendor folder above it.
    assert!(matches!(classify(&c("Caches", "com.figma.Desktop"), &k, &spot_none()), Own::InUse(_)));
    assert!(matches!(classify(&c("HTTPStorages", "com.figma.Desktop.dua"), &k, &spot_none()), Own::InUse(_)));
    assert!(matches!(classify(&c("Caches", "com.adobe"), &k, &spot_none()), Own::InUse(_)));
    // A bundle id nothing has: confirmed (Spotlight found none elsewhere).
    let gone = c("Caches", "com.todesktop.230313mzl4w4u92");
    assert!(matches!(classify(&gone, &k, &spot_none()), Own::Removed(_)));
    // Spotlight finds an app with it elsewhere: in use.
    let mut m = HashMap::new();
    m.insert("com.todesktop.230313mzl4w4u92".to_string(), "/Users/alice/Downloads/Cursor.app".to_string());
    assert!(matches!(classify(&gone, &k, &Spot::Found(m)), Own::InUse(_)));
    // Spotlight couldn't be asked: not confirmed.
    assert!(matches!(classify(&gone, &k, &Spot::Unavailable("timed out".into())), Own::Unsure(_)));
    // A name only: uncertain when it holds an app's data, else untied
    // (left out); a name an installed program has: in use.
    let mut cursor = c("Application Support", "Cursor");
    assert!(matches!(classify(&cursor, &k, &spot_none()), Own::Untied(_)));
    cursor.app_data = true;
    assert!(matches!(classify(&cursor, &k, &spot_none()), Own::Unsure(_)));
    assert!(matches!(classify(&c("Application Support", "Figma"), &k, &spot_none()), Own::InUse(_)));
    // A vendor name an installed id has ("Adobe" from com.adobe.Reader... the label "adobe").
    assert!(matches!(classify(&c("Application Support", "Reader"), &k, &spot_none()), Own::InUse(_)));
    // Homebrew and launchd jobs count as here.
    let mut k2 = k.clone();
    k2.brew.insert("colima".into());
    k2.labels.push("com.example.agent".into());
    assert!(matches!(classify(&c("Caches", "colima"), &k2, &spot_none()), Own::InUse(_)));
    assert!(matches!(classify(&c("Caches", "com.example.agent"), &k2, &spot_none()), Own::InUse(_)));
    // A Path verdict is applied in the scan (see the scan test).
}

#[test]
fn a_group_container_with_a_remaining_app_is_not_a_leftover() {
    let mut k = known_with(&["com.1password.1password"], &[]);
    k.add_team("2BUA8C4S2C", "/Applications/1Password.app");
    let c = |n: &str| candidate("Group Containers", n, true).unwrap();
    // Same team as an installed app: in use.
    assert!(matches!(classify(&c("2BUA8C4S2C.com.agilebits"), &k, &spot_none()), Own::InUse(_)));
    // Another app of the same vendor is installed: uncertain, never confirmed.
    assert!(matches!(classify(&c("group.com.1password.shared"), &k, &spot_none()), Own::Unsure(_)));
    // Every possible owner gone (no team, no vendor): confirmed.
    assert!(matches!(classify(&c("group.com.gone.app"), &k, &spot_none()), Own::Removed(_)));
    // A team prefix with only a name: uncertain.
    assert!(matches!(classify(&c("UBF8T346G9.Office"), &k, &spot_none()), Own::Unsure(_)));
}

#[test]
fn a_missing_last_opened_date_is_unknown_not_unused() {
    let now = 1_800_000_000_000u64;
    let day = 86_400_000u64;
    let mk = |p: &str, lu: Option<Option<u64>>| AppRec { path: p.into(), id: format!("com.x.{}", crate::util::basename(p)), last_used: lu, size: Some(5 << 20), root: "/Applications".into(), ..Default::default() };
    let apps = vec![
        mk("/Applications/Old.app", Some(Some(now - 400 * day))),
        mk("/Applications/NoDate.app", Some(None)),
        mk("/Applications/Recent.app", Some(Some(now - 10 * day))),
        mk("/Applications/Running.app", Some(Some(now - 400 * day))),
        AppRec { path: "/Applications/Safari.app".into(), id: "com.apple.Safari".into(), last_used: Some(Some(now - 900 * day)), ..Default::default() },
    ];
    let running = vec!["/Applications/Running.app/Contents/MacOS/Running".to_string()];
    let (s, unknown) = unused_apps(&apps, now, 180, &running, &|_| None);
    assert_eq!(s.len(), 1, "{s:?}");
    assert!(s[0].title.starts_with("Old not opened in 400 days"), "{}", s[0].title);
    assert_eq!(s[0].uid, u32::MAX, "an app in /Applications is shared");
    assert_eq!(unknown, vec!["/Applications/NoDate.app".to_string()], "no date: listed as last use unknown, not suggested");
}

#[test]
fn leftovers_group_by_app_and_need_every_folder_confirmed() {
    let t = |p: &str, size: u64| Target { path: p.into(), size: Some(size), dir: true, root: p.rsplit_once('/').unwrap().0.into(), ..Default::default() };
    let f = |folder: &str, name: &str, size: u64, own: Own| Found { uid: 501, folder: folder.into(), cand: candidate(folder, name, true).unwrap(), target: t(&format!("/Users/j/Library/{folder}/{name}"), size), own };
    let mb = 1 << 20;
    let found = vec![
        f("Caches", "com.gone.app", 40 * mb, Own::Removed("x".into())),
        f("Application Support", "com.gone.app.helper", 20 * mb, Own::Removed("x".into())),
        f("Caches", "com.small.app", 2 * mb, Own::Removed("x".into())),
        f("Caches", "com.mixed.app", 60 * mb, Own::Removed("x".into())),
        f("Application Support", "com.mixed.app", mb, Own::Unsure("shared".into())),
        f("Caches", "com.used.app", 900 * mb, Own::InUse("y".into())),
    ];
    let s = group_leftovers(found, 50 * mb, &|_| "alice".into());
    assert_eq!(s.len(), 2, "{s:#?}");
    let gone = s.iter().find(|x| x.key == "com.gone.app").unwrap();
    assert_eq!(gone.targets.len(), 2, "the helper's folder groups under its app");
    assert_eq!(gone.sure, Sure::Confirmed);
    assert_eq!(gone.observation("alice").actions, vec!["approve", "dismiss"]);
    let mixed = s.iter().find(|x| x.key == "com.mixed.app").unwrap();
    assert_eq!(mixed.sure, Sure::Uncertain, "one uncertain folder makes the group uncertain");
    assert_eq!(mixed.observation("alice").actions, vec!["dismiss"], "uncertain: Ask Claude and Dismiss, no Approve");
    assert!(mixed.title.starts_with("Possibly left over"));
    assert!(!s.iter().any(|x| x.key == "com.small.app"), "under 50 MB is not shown");
    assert!(!s.iter().any(|x| x.key == "com.used.app"));
}

#[test]
fn the_scan_finds_leftovers_and_unused_apps_in_fixture_folders() {
    let root = tmp("scan");
    let apps_dir = format!("{root}/Applications");
    std::fs::create_dir_all(&apps_dir).unwrap();
    app(&apps_dir, "Kept", "com.example.kept");
    let old = app(&apps_dir, "Dusty", "com.example.dusty");
    app(&apps_dir, "NoDate", "com.example.nodate");
    let lib = format!("{root}/home/Library");
    for f in LIB_FOLDERS {
        std::fs::create_dir_all(format!("{lib}/{f}")).unwrap();
    }
    fill(&format!("{lib}/Caches/com.example.kept"), 300_000);
    fill(&format!("{lib}/Caches/org.gonevendor.removed"), 300_000);
    fill(&format!("{lib}/Application Support/org.gonevendor.removed"), 300_000);
    // A name only, laid out like an app's data: uncertain.
    fill(&format!("{lib}/Application Support/Some Removed Tool/Local Storage"), 600_000);
    // A name only and nothing app-like in it (a CLI tool's cache): left out.
    fill(&format!("{lib}/Caches/plain-tool-cache"), 900_000);
    // A removed vendor's id ties the vendor's name-only folder.
    fill(&format!("{lib}/Caches/org.oldco.thing"), 10);
    fill(&format!("{lib}/Application Support/Oldco"), 700_000);
    // An id of an installed app's vendor (com.docker.install with Docker.app): uncertain.
    fill(&format!("{lib}/Application Support/com.example.install"), 600_000);
    // A developer toolchain's cache: never a leftover.
    fill(&format!("{lib}/Caches/org.swift.swiftpm"), 900_000);
    fill(&format!("{lib}/Group Containers/group.com.example.shared"), 600_000);
    fill(&format!("{lib}/Caches/com.example.verdict"), 600_000);
    std::fs::write(format!("{lib}/Preferences/org.gonevendor.removed.plist"), b"<plist/>").unwrap();
    let dev_use = format!("{root}/dev-app-use.json");
    let now = crate::ffi::sys::now_ms();
    std::fs::write(&dev_use, format!("{{\"{old}\": {}}}", now - 400 * 86_400_000)).unwrap();
    let inp = ScanInput {
        now_ms: now,
        app_dirs: vec![apps_dir.clone()],
        libraries: vec![(501, lib.clone())],
        min_bytes: 500_000,
        unused_days: 180,
        dev_use: Some(dev_use),
        spot_fixture: Some(HashMap::new()),
        deadline_s: 30,
        path_verdicts: vec![(format!("{lib}/Caches/com.example.verdict"), crate::verdict::Value::Normal, "owner".into())],
        ..Default::default()
    };
    let out = scan(&inp, &|_| "alice".into());
    let keys: Vec<(&str, Sure)> = out.leftovers.iter().map(|s| (s.key.as_str(), s.sure)).collect();
    assert!(keys.contains(&("org.gonevendor.removed", Sure::Confirmed)), "{keys:?}");
    let rem = out.leftovers.iter().find(|s| s.key == "org.gonevendor.removed").unwrap();
    assert_eq!(rem.targets.len(), 3, "Caches, Application Support and the preferences file");
    assert!(keys.contains(&("Some Removed Tool", Sure::Uncertain)), "a name only is uncertain: {keys:?}");
    assert!(keys.contains(&("com.example.shared", Sure::Uncertain)), "a group container of an installed vendor: {keys:?}");
    assert!(keys.contains(&("com.example.install", Sure::Uncertain)), "an installed app of the same vendor may use it: {keys:?}");
    assert!(keys.contains(&("Oldco", Sure::Uncertain)), "tied by a removed vendor's id: {keys:?}");
    assert!(!keys.iter().any(|(k, _)| *k == "plain-tool-cache"), "nothing ties a bare name to an app: {keys:?}");
    assert!(!keys.iter().any(|(k, _)| *k == "org.swift.swiftpm"), "a toolchain's cache: {keys:?}");
    assert!(!keys.iter().any(|(k, _)| *k == "com.example.kept"), "in use");
    assert!(!keys.iter().any(|(k, _)| *k == "com.example.verdict"), "your verdict: it belongs here");
    assert_eq!(out.unused.len(), 1);
    assert_eq!(out.unused[0].app_id, "com.example.dusty");
    assert!(out.unused[0].size.is_some());
    assert!(out.last_use_unknown.iter().any(|p| p.ends_with("NoDate.app")) && out.last_use_unknown.iter().any(|p| p.ends_with("Kept.app")));
    assert!(out.stats.wall_ms < 30_000);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_target_that_changed_before_the_action_is_refused() {
    let root = tmp("recheck");
    let lib = format!("{root}/Library/Caches");
    let p = format!("{lib}/com.example.gone");
    fill(&p, 10);
    let m = std::fs::symlink_metadata(&p).unwrap();
    let t = Target { path: p.clone(), dev: m.dev(), ino: m.ino(), dir: true, size: Some(10), root: lib.clone() };
    assert!(recheck_target(&t).is_ok());
    // Replaced by another folder of the same name.
    std::fs::remove_dir_all(&p).unwrap();
    fill(&p, 10);
    assert!(recheck_target(&t).unwrap_err().contains("replaced"));
    // A symlink in its place.
    std::fs::remove_dir_all(&p).unwrap();
    std::fs::create_dir_all(format!("{root}/elsewhere")).unwrap();
    std::os::unix::fs::symlink(format!("{root}/elsewhere"), &p).unwrap();
    assert!(recheck_target(&t).unwrap_err().contains("symlink"));
    // Moved out of its folder.
    let t2 = Target { root: format!("{root}/Library/Logs"), ..t.clone() };
    std::fs::remove_file(&p).unwrap();
    fill(&p, 10);
    let m = std::fs::symlink_metadata(&p).unwrap();
    let t2 = Target { dev: m.dev(), ino: m.ino(), ..t2 };
    assert!(recheck_target(&t2).unwrap_err().contains("no longer in"));
    // Gone.
    std::fs::remove_dir_all(&p).unwrap();
    assert!(recheck_target(&t).unwrap_err().contains("gone"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_leftover_whose_app_came_back_is_refused() {
    let root = tmp("back");
    let apps_dir = format!("{root}/Applications");
    std::fs::create_dir_all(&apps_dir).unwrap();
    let caches = format!("{root}/Library/Caches");
    let p = format!("{caches}/com.example.back");
    fill(&p, 10);
    let m = std::fs::symlink_metadata(&p).unwrap();
    let s = Suggestion {
        kind: Kind::Leftover,
        key: "com.example.back".into(),
        label: String::new(),
        uid: 501,
        title: String::new(),
        reason: String::new(),
        sure: Sure::Confirmed,
        why_sure: String::new(),
        size: Some(10),
        size_partial: false,
        targets: vec![Target { path: p.clone(), dev: m.dev(), ino: m.ino(), dir: true, size: Some(10), root: caches.clone() }],
        app_id: "com.example.back".into(),
        app: String::new(),
        plist: String::new(),
        domain: String::new(),
        mem: None,
    };
    let inp = ScanInput { app_dirs: vec![apps_dir.clone()], ..Default::default() };
    assert!(recheck_leftover(&s, &inp).is_ok());
    app(&apps_dir, "Back", "com.example.back");
    assert!(recheck_leftover(&s, &inp).unwrap_err().contains("in use"), "the app is installed again");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unused_app_goes_to_the_trash_only_after_a_recheck() {
    let root = tmp("trash");
    let apps_dir = format!("{root}/Applications");
    let trash = format!("{root}/Trash");
    std::fs::create_dir_all(&apps_dir).unwrap();
    std::fs::create_dir_all(&trash).unwrap();
    let a = app(&apps_dir, "Dusty", "com.example.dusty");
    let rec = read_app(&a, &apps_dir);
    let mk = |rec: &AppRec| unused_apps(&[AppRec { last_used: Some(Some(0)), ..rec.clone() }], 400 * 86_400_000, 180, &[], &|_| None).0.remove(0);
    let s = mk(&rec);
    // Not one of the app folders Celador may change.
    assert!(trash_app(&s, &[format!("{root}/Other")], &trash).is_err());
    // Its bundle id changed since.
    std::fs::write(format!("{a}/Contents/Info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>com.example.other</string></dict></plist>").unwrap();
    assert!(trash_app(&s, std::slice::from_ref(&apps_dir), &trash).unwrap_err().contains("bundle id"));
    std::fs::write(format!("{a}/Contents/Info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>com.example.dusty</string></dict></plist>").unwrap();
    let to = trash_app(&s, std::slice::from_ref(&apps_dir), &trash).unwrap();
    assert_eq!(to, format!("{trash}/Dusty.app"));
    assert!(!std::path::Path::new(&a).exists() && std::path::Path::new(&to).is_dir());
    // Once moved, a second approval finds it gone.
    assert!(trash_app(&s, std::slice::from_ref(&apps_dir), &trash).unwrap_err().contains("gone"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_approval_goes_only_to_the_owning_accounts_celador() {
    let mut a = Approval::new("leftover|com.x|502|", "f9", 502, "bob", 501, 1, vec!["/Users/bob/Library/Caches/com.x".into()], "Celador: left over".into()).unwrap();
    // alice approved from her own menu: bob's app isn't connected.
    let clients = vec![(10, 501, true), (11, 501, false)];
    assert_eq!(a.route(&clients, Some(11)), None, "never handed to another account's client");
    assert_eq!(a.state, State::Pending);
    assert_eq!(a.why, "approved, waiting for bob");
    // bob's app connects: handed to it, and only to it.
    let clients = vec![(10, 501, true), (12, 502, true)];
    assert_eq!(a.route(&clients, None), Some(12));
    a.handed(12, 5);
    assert_eq!(a.route(&clients, None), None, "handed once");
    // Only bob may report.
    assert!(a.report(501, true, "").is_err());
    a.client_gone(12);
    assert_eq!(a.state, State::Pending, "its app went away before Tidy answered");
    a.handed(12, 6);
    a.report(502, false, "Refused: ~/Library/Caches itself").unwrap();
    assert_eq!(a.state, State::Failed);
    assert!(a.why.contains("tidy refused"));
    assert_eq!(a.route(&clients, None), Some(12), "a failed approval can be handed again");
    a.handed(12, 7);
    a.report(502, true, "").unwrap();
    assert_eq!(a.state, State::Done);
    // Never root, never no account.
    assert!(Approval::new("x", "f1", 0, "root", 501, 1, vec!["/x".into()], String::new()).is_err());
    assert!(Approval::new("x", "f1", u32::MAX, "-", 501, 1, vec!["/x".into()], String::new()).is_err());
    // The exact call.
    assert_eq!(approvals::tidy_args("/p", "why"), vec!["paths", "add", "/p", "--mode", "once", "--reason", "why", "--source", "celador"]);
    // A handed approval read back after a restart is pending again.
    let mut h = a.clone();
    h.state = State::Handed;
    let back = Approval::from_json(&h.to_json()).unwrap();
    assert_eq!(back.state, State::Pending);
}

#[test]
fn startup_items_to_remove() {
    use crate::tier::{AppUse, FileInfo, Item};
    let now = 1_800_000_000_000u64;
    let base = |label: &str| Item { label: label.into(), plist: format!("/Users/j/Library/LaunchAgents/{label}.plist"), domain: "gui/501".into(), ..Default::default() };
    let gone = Item { path: "/Applications/Grammarly Desktop.app/Contents/Library/LaunchAgents/Shepherd".into(), file: Some(FileInfo { exists: false, app: Some("/Applications/Grammarly Desktop.app".into()), app_exists: false, ..Default::default() }), ..base("com.grammarly.ProjectLlama.Shepherd") };
    let failing = Item { path: "/opt/x/bin/tool".into(), file: Some(FileInfo { exists: true, ..Default::default() }), last_exit: Some(256), ..base("com.x.failing") };
    let running_failing = Item { running: true, ..failing.clone() };
    let running_failing = Item { label: "com.x.running".into(), ..running_failing };
    let old_app = Item { path: "/Applications/Old.app/Contents/Library/LoginItems/Up.app/Contents/MacOS/Up".into(), app: "/Applications/Old.app".into(), app_use: Some(AppUse::Last(now - 100 * 86_400_000)), file: Some(FileInfo { exists: true, ..Default::default() }), ..base("com.old.updater") };
    let orphan = Item { path: "/Users/j/Library/Application Support/Grammarly/Uninstaller".into(), app: "/Applications/Grammarly Desktop.app".into(), app_exists: Some(false), file: Some(FileInfo { exists: true, ..Default::default() }), ..base("com.grammarly.uninstaller") };
    let system = Item { plist: "/System/Library/LaunchDaemons/x.plist".into(), file: Some(FileInfo::default()), path: "/x".into(), ..base("com.sys.x") };
    let s = startup_items(&[gone, failing, running_failing, old_app, orphan, system], now, 90);
    let labels: Vec<&str> = s.iter().map(|x| x.label.as_str()).collect();
    assert_eq!(labels, vec!["com.grammarly.ProjectLlama.Shepherd", "com.x.failing", "com.old.updater", "com.grammarly.uninstaller"], "{s:#?}");
    assert!(s[3].reason.contains("belongs to Grammarly Desktop.app, which is no longer installed"), "{}", s[3].reason);
    assert!(s[0].reason.contains("no longer exists") && s[0].reason.contains("Grammarly Desktop.app is no longer installed"));
    assert!(s[1].reason.contains("exit 1"), "{}", s[1].reason);
    assert!(s[2].reason.contains("last opened 100 days ago"));
    assert_eq!(s[0].uid, 501);
    assert_eq!(s[0].observation("alice").actions, vec!["approve", "dismiss"]);
}

#[test]
fn helpers_never_block_on_a_full_pipe_and_time_out() {
    let (r, to) = run_capped("/bin/sh", &["-c".into(), "head -c 300000 /dev/zero | tr '\\0' x".into()], Duration::from_secs(10), 1 << 20);
    assert!(!to);
    assert_eq!(r.unwrap().len(), 300_000, "more than a pipe buffer comes back whole");
    let (r, _) = run_capped("/bin/sh", &["-c".into(), "head -c 300000 /dev/zero | tr '\\0' x".into()], Duration::from_secs(10), 1000);
    assert_eq!(r.unwrap().len(), 1000, "capped");
    let t0 = Instant::now();
    let (r, to) = run_capped("/bin/sleep", &["5".into()], Duration::from_millis(300), 1000);
    assert!(to && r.is_err() && t0.elapsed() < Duration::from_secs(3));
}

#[test]
fn macho_team_of_an_unsigned_fixture_is_none() {
    assert_eq!(crate::macho::team_id("/nonexistent"), None);
}

use std::time::{Duration, Instant};

#[test]
fn a_handoff_reaches_the_owning_account_and_no_other() {
    use super::approvals::handoff_is_for;
    let a = Approval::new("leftover|com.x|501|", "f59", 501, "alice", 502, 1, vec!["/Users/alice/Library/Containers/com.x".into()], "Celador: left over".into()).unwrap();
    let h = a.handoff_json();
    // What the daemon sends names the account as docs/protocol.md says.
    assert_eq!(crate::json::get_str(&h, "account"), Some("alice"));
    assert!(handoff_is_for(&h, 501, "alice"), "the owner's own Celador takes it");
    assert!(!handoff_is_for(&h, 502, "bob"), "never another account's");
    assert!(!handoff_is_for(&h, 502, "alice"), "the uid decides, not the name");
    // A real case: the daemon sent only `owner`, and every handoff was refused.
    let old = crate::json::parse(r#"{"finding":"f59","owner":501,"calls":[]}"#).unwrap();
    assert!(handoff_is_for(&old, 501, "alice"));
    // Name-only handoffs still route by name; no finding is never taken.
    assert!(handoff_is_for(&crate::json::parse(r#"{"finding":"f1","account":"alice"}"#).unwrap(), 501, "alice"));
    assert!(!handoff_is_for(&crate::json::parse(r#"{"account":"alice","owner":501}"#).unwrap(), 501, "alice"));
}
