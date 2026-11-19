use super::*;
use crate::ffi::cs::Signing;
use crate::verdict::{ProgRef, Verdict};

struct NoCtx;
impl Context for NoCtx {
    fn running(&self, _: &ProgRef) -> bool {
        false
    }
    fn ancestor(&self, _: i32, _: &ProgRef) -> bool {
        false
    }
    fn launchd(&self, _: i32, _: &str) -> bool {
        false
    }
    fn account(&self, uid: u32) -> Option<String> {
        Some(if uid == 501 { "alice".into() } else { "root".into() })
    }
}

const NOW: u64 = 1_794_926_214_000;
const DAY: u64 = 86_400_000;

fn homes() -> Vec<String> {
    vec!["/Users/alice".into()]
}
fn env(h: &[String]) -> Env<'_> {
    Env { now_ms: NOW, homes: h, unused_days: 90, verdict_factor: 2.0 }
}
fn cat() -> Catalog {
    Catalog::parse(
        r#"{"system_names":["WindowServer","trustd","launchd"],
           "entries":[
             {"id":"onepassword","what":"1Password","tier":"probably_okay","match":{"team":"2BUA8C4S2C"},"app":"/Applications/1Password.app"},
             {"id":"ollama","what":"Ollama","tier":"probably_okay","match":{"team":"3MU9H2V9Y9"},"iffy_when":["listens_all"]},
             {"id":"grammarly","what":"Grammarly Desktop","tier":"probably_okay","match":{"label":"com.grammarly.*"},"app":"/Applications/Grammarly Desktop.app","wtf_when":["app_missing"]},
             {"id":"jump","what":"Jump Desktop Connect","tier":"probably_okay","match":{"team":"2HCKV38EEC"},"always_used":true},
             {"id":"apple","what":"part of macOS","tier":"typical","match":{"apple":true,"path":["/System/*","/usr/*"]}}]}"#,
        &homes(),
    )
    .unwrap()
}
fn signed(team: &str, ident: &str) -> Option<Signing> {
    Some(Signing { valid: true, adhoc: false, platform: false, team: team.into(), ident: ident.into(), cdhash: "aa".repeat(20) })
}
fn adhoc(cd: &str) -> Option<Signing> {
    Some(Signing { valid: true, adhoc: true, platform: false, team: String::new(), ident: "a.out".into(), cdhash: cd.into() })
}
fn apple() -> Option<Signing> {
    Some(Signing { valid: true, adhoc: false, platform: true, team: String::new(), ident: "com.apple.WindowServer".into(), cdhash: "bb".repeat(20) })
}
fn file(exists: bool) -> Option<FileInfo> {
    Some(FileInfo { exists, owner: 0, ..Default::default() })
}
fn proc_item(path: &str, uid: u32, s: Option<Signing>) -> Item {
    Item {
        key: format!("p|{path}|{uid}|"),
        path: path.into(),
        name: crate::util::basename(path).into(),
        uid: Some(uid),
        user: if uid == 501 { "alice".into() } else { "root".into() },
        running: true,
        pids: vec![(4242, 1)],
        count: 1,
        mem: 50 << 20,
        signing: s,
        listens: Some(vec![]),
        file: file(true),
        ..Default::default()
    }
}
fn job_item(label: &str, program: &str, exists: bool) -> Item {
    Item {
        key: format!("l|gui/501|{label}"),
        path: program.into(),
        name: crate::util::basename(program).into(),
        uid: Some(501),
        user: "alice".into(),
        label: label.into(),
        plist: format!("/Users/alice/Library/LaunchAgents/{label}.plist"),
        plist_hash: "h1".into(),
        domain: "gui/501".into(),
        at_load: true,
        file: Some(FileInfo { exists, app: files::outer_app(program), app_exists: exists, ..Default::default() }),
        ..Default::default()
    }
}
fn j(it: &Item) -> Judgement {
    judge(it, &cat(), &Store::default(), &NoCtx, &env(&homes()))
}

#[test]
fn live_test_13_fixtures_land_in_the_right_tier() {
    // An Apple system service.
    let ws = j(&proc_item("/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer", 88, apple()));
    assert_eq!(ws.tier, Tier::Typical, "{}", ws.why);
    assert!(!ws.unknown);
    // A signed app's helper.
    let mut h = proc_item("/Applications/1Password.app/Contents/Frameworks/1Password Helper.app/Contents/MacOS/1Password Helper", 501, signed("2BUA8C4S2C", "com.1password.1password.helper"));
    h.app = "/Applications/1Password.app".into();
    h.app_use = Some(AppUse::Last(NOW - DAY));
    let r = j(&h);
    assert_eq!(r.tier, Tier::ProbablyOkay, "{}", r.why);
    // An unknown signed helper is probably okay too (signals alone).
    let mut u = proc_item("/Applications/Foo.app/Contents/MacOS/Foo Helper", 501, signed("ZZZ", "com.foo.helper"));
    u.file = Some(FileInfo { exists: true, app: Some("/Applications/Foo.app".into()), app_exists: true, ..Default::default() });
    let r = j(&u);
    assert_eq!(r.tier, Tier::ProbablyOkay, "{}", r.why);
    assert!(r.unknown && r.why.contains("Unknown to Celador"));
    // An updater for an app nobody opens (last opened 200 days ago).
    let mut up = job_item("com.foo.updater", "/Applications/Foo.app/Contents/Library/LaunchAgents/FooUpdater.app/Contents/MacOS/FooUpdater", true);
    up.app = "/Applications/Foo.app".into();
    up.app_use = Some(AppUse::Last(NOW - 200 * DAY));
    let r = j(&up);
    assert_eq!(r.tier, Tier::Iffy, "{}", r.why);
    assert!(r.why.contains("last opened 200 days ago"), "{}", r.why);
    // ...but an unknown last-opened date is unknown, never "unused".
    up.app_use = Some(AppUse::Unknown);
    let r = j(&up);
    assert!(r.tier < Tier::Iffy || !r.why.contains("last opened"), "{}", r.why);
    // A login item with no program.
    let g = j(&job_item("com.grammarly.ProjectLlama.Shepherd", "/Applications/Grammarly Desktop.app/Contents/MacOS/Grammarly Desktop Helper", false));
    assert_eq!(g.tier, Tier::Wtf, "{}", g.why);
    assert!(g.why.contains("isn't there") && g.why.contains("Grammarly Desktop.app is no longer installed"), "{}", g.why);
    assert!(g.actions.contains(&"disable"));
    // A system-named process outside the system folders.
    let m = j(&proc_item("/Users/alice/.cache/x/trustd", 501, adhoc("cc")));
    assert_eq!(m.tier, Tier::Wtf, "{}", m.why);
    assert!(m.why.contains("named like the macOS service"));
    // An unsigned program run from a temp folder (started from a shell).
    let t = j(&proc_item("/private/tmp/celador-t13/tool", 501, adhoc("dd")));
    assert_eq!(t.tier, Tier::Iffy, "{}", t.why);
    // ...the same as a launchd job or as root: WTF.
    let mut t2 = proc_item("/private/tmp/celador-t13/tool", 0, adhoc("dd"));
    t2.file = Some(FileInfo { exists: true, owner: 501, user_writable: Some("/private/tmp/celador-t13 is owned by alice".into()), ..Default::default() });
    assert_eq!(j(&t2).tier, Tier::Wtf);
}

#[test]
fn levels_never_red() {
    assert_eq!(Tier::Wtf.level(), Some(Level::Warning));
    assert_eq!(Tier::Iffy.level(), Some(Level::Info));
    assert_eq!(Tier::ProbablyOkay.level(), None);
    assert_eq!(Tier::Typical.level(), None);
    for t in TIERS {
        assert_ne!(t.level(), Some(Level::Error), "no tier turns the icon red");
    }
}

#[test]
fn milder_when_signals_disagree() {
    // A known service listening everywhere: noted, not raised, unless the
    // catalog says that's what makes it iffy.
    let mut jd = proc_item("/Applications/Jump Desktop Connect.app/Contents/MacOS/JumpConnect", 0, signed("2HCKV38EEC", "com.p5sys.jump.connect"));
    jd.listens = Some(vec![Listener { port: 3389, all: true, loopback: false, addr: "0.0.0.0".into() }]);
    let r = j(&jd);
    assert_eq!(r.tier, Tier::ProbablyOkay, "{}", r.why);
    assert!(r.why.contains("expected for it"));
    // Old last-opened date, but a service used without opening its app.
    jd.app = "/Applications/Jump Desktop Connect.app".into();
    jd.app_use = Some(AppUse::Last(NOW - 400 * DAY));
    jd.path = "/Applications/Jump Desktop Connect.app/Contents/Helpers/x".into();
    assert_eq!(j(&jd).tier, Tier::ProbablyOkay);
    let mut ol = proc_item("/Applications/Ollama.app/Contents/Resources/ollama", 501, signed("3MU9H2V9Y9", "ai.ollama.ollama"));
    ol.listens = Some(vec![Listener { port: 11434, all: true, loopback: false, addr: "0.0.0.0".into() }]);
    let r = j(&ol);
    assert_eq!(r.tier, Tier::Iffy, "{}", r.why);
    assert!(r.why.contains("*:11434"));
    // Root from a user-writable place, but signed and known: iffy, not WTF.
    let mut rt = proc_item("/opt/homebrew/Cellar/dnsmasq/2.90/sbin/dnsmasq", 0, adhoc("ee"));
    rt.file = Some(FileInfo { exists: true, owner: 501, user_writable: Some("/opt/homebrew is owned by alice".into()), ..Default::default() });
    let r = j(&rt);
    assert_eq!(r.tier, Tier::Iffy, "{}", r.why);
    // An unsigned program in the home folder run by hand: probably okay.
    let r = j(&proc_item("/Users/alice/code/x/target/release/x", 501, adhoc("ff")));
    assert_eq!(r.tier, Tier::ProbablyOkay, "{}", r.why);
    // A deleted-after-start program (an update): iffy, with the reason.
    let mut d = proc_item("/opt/homebrew/Cellar/cloudflared/1/bin/cloudflared", 501, adhoc("11"));
    d.file = file(false);
    let r = j(&d);
    assert_eq!(r.tier, Tier::Iffy, "{}", r.why);
    assert!(r.why.contains("deleted or replaced"));
    // A job whose last run failed: iffy.
    let mut f = job_item("ai.elier.x", "/bin/sh", true);
    f.last_exit = Some(256);
    assert_eq!(j(&f).tier, Tier::Iffy);
    // ...killed by a signal (launchd stopping it) is not a failure.
    f.last_exit = Some(15);
    assert!(j(&f).tier < Tier::Iffy);
    // The Trash is always WTF.
    let r = j(&proc_item("/Users/alice/.Trash/Old.app/Contents/MacOS/Old", 501, signed("Q", "q")));
    assert_eq!(r.tier, Tier::Wtf);
}

fn tier_verdict(by: &str, value: &str, subject: &str) -> Verdict {
    Verdict::from_json(&json::parse(&format!(r#"{{"by":"{by}","value":"{value}","subject":{subject},"scope":{{"checks":["tier"]}},"evidence":{{"reasoning":"r"}}}}"#)).unwrap()).unwrap()
}

#[test]
fn verdicts_on_top_owner_beats_claude_and_stale_ones_dont_apply() {
    let h = homes();
    let c = cat();
    let tool = proc_item("/private/tmp/celador-t13/tool", 501, adhoc("dd"));
    let subj = r#"{"kind":"program","path":"/private/tmp/celador-t13/tool","uid":501,"cdhash":"dd"}"#;
    let mut s = Store::default();
    s.save(tier_verdict("claude", "normal", subj), 1).unwrap();
    let r = judge(&tool, &c, &s, &NoCtx, &env(&h));
    assert_eq!(r.tier, Tier::ProbablyOkay, "a Claude verdict overrides the default: {}", r.why);
    assert_eq!(r.base, Tier::Iffy);
    assert_eq!(r.verdict.as_ref().unwrap().by, "claude");
    s.save(tier_verdict("owner", "not-normal", subj), 2).unwrap();
    let r = judge(&tool, &c, &s, &NoCtx, &env(&h));
    assert_eq!(r.tier, Tier::Wtf, "the owner beats Claude: {}", r.why);
    // A rebuilt unsigned program (new code hash): the verdicts go stale
    // and the item is judged by the catalog and signals again.
    let mut rebuilt = tool.clone();
    rebuilt.signing = adhoc("99");
    let r = judge(&rebuilt, &c, &s, &NoCtx, &env(&h));
    assert_eq!(r.tier, Tier::Iffy, "{}", r.why);
    assert!(r.verdict.as_ref().unwrap().stale.is_some());
    // A verdict about another check doesn't change the tier.
    let mut s2 = Store::default();
    let v = Verdict::from_json(&json::parse(&format!(r#"{{"by":"owner","value":"normal","subject":{subj},"scope":{{"checks":["hog"]}}}}"#)).unwrap()).unwrap();
    s2.save(v, 1).unwrap();
    assert_eq!(judge(&tool, &c, &s2, &NoCtx, &env(&h)).tier, Tier::Iffy);
    // A launchd verdict on the missing-program job: the owner's normal holds
    // until the plist changes.
    let g = job_item("com.grammarly.ProjectLlama.Shepherd", "/Applications/Grammarly Desktop.app/Contents/MacOS/G", false);
    let mut s3 = Store::default();
    s3.save(tier_verdict("owner", "normal", r#"{"kind":"launchd","label":"com.grammarly.ProjectLlama.Shepherd","plist_hash":"h1"}"#), 1).unwrap();
    assert_eq!(judge(&g, &c, &s3, &NoCtx, &env(&h)).tier, Tier::ProbablyOkay);
    let mut g2 = g.clone();
    g2.plist_hash = "h2".into();
    assert_eq!(judge(&g2, &c, &s3, &NoCtx, &env(&h)).tier, Tier::Wtf, "a changed plist invalidates it");
}

#[test]
fn editing_the_catalog_changes_the_tier() {
    let h = homes();
    let tool = proc_item("/private/tmp/celador-t13/tool", 501, adhoc("dd"));
    let before = judge(&tool, &cat(), &Store::default(), &NoCtx, &env(&h));
    assert!(before.unknown);
    let c2 = Catalog::parse(r#"{"entries":[{"id":"t13","what":"the test tool","tier":"typical","match":{"path":"/private/tmp/celador-t13/*"}}]}"#, &h).unwrap();
    let after = judge(&tool, &c2, &Store::default(), &NoCtx, &env(&h));
    assert!(!after.unknown && after.what == "the test tool");
    // The temp-folder signal still applies on top of a catalog entry.
    assert_eq!(after.tier, Tier::Iffy, "{}", after.why);
    let c3 = Catalog::parse(r#"{"entries":[{"id":"t13","what":"the test tool","tier":"wtf","match":{"path":"/private/tmp/celador-t13/*"}}]}"#, &h).unwrap();
    assert_eq!(judge(&tool, &c3, &Store::default(), &NoCtx, &env(&h)).tier, Tier::Wtf);
}

#[test]
fn places() {
    let h = homes();
    assert_eq!(place_of("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", &h), Place::System);
    assert_eq!(place_of("/usr/libexec/trustd", &h), Place::System);
    assert_eq!(place_of("/usr/local/bin/x", &h), Place::UsrLocal);
    assert_eq!(place_of("/opt/homebrew/Cellar/colima/0.10.3/bin/colima", &h), Place::Homebrew);
    assert_eq!(place_of("/private/var/folders/h7/abc/T/AppTranslocation/x/d/A.app/Contents/MacOS/A", &h), Place::Temp);
    assert_eq!(place_of("/private/tmp/x", &h), Place::Temp);
    assert_eq!(place_of("/Users/alice/Downloads/x", &h), Place::Downloads);
    assert_eq!(place_of("/Users/alice/.Trash/x", &h), Place::Trash);
    assert_eq!(place_of("/Users/alice/.hermes/node/bin/node", &h), Place::Home);
    assert_eq!(place_of("/Users/bob/bin/x", &h), Place::Home);
    assert_eq!(place_of("/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon", &h), Place::PrivilegedHelper);
    assert_eq!(homebrew_formula("/opt/homebrew/Cellar/python@3.14/3.14.2/Frameworks/x").as_deref(), Some("python@3.14"));
}

#[test]
fn item_ids_are_stable_and_short() {
    let a = proc_item("/x", 501, None);
    assert_eq!(a.id(), a.clone().id());
    assert_eq!(a.id().len(), 9);
    assert_ne!(a.id(), proc_item("/y", 501, None).id());
}
