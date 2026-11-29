use super::*;

const CALM: &str = include_str!("../../../fixtures/panel-calm.json");
const WARNING: &str = include_str!("../../../fixtures/panel-warning.json");
const ERROR: &str = include_str!("../../../fixtures/panel-error.json");

struct Fx {
    st: J,
    top: J,
    now: u64,
}

fn fx(t: &str) -> Fx {
    let v = json::parse(t).unwrap();
    Fx { st: json::get(&v, "state").cloned().unwrap(), top: json::get(&v, "top").cloned().unwrap(), now: json::get_u64(&v, "now_ms").unwrap() }
}

fn view<'a>(st: &'a J, claude: &'a Claude, runs: &'a HashMap<String, Run>) -> View<'a> {
    View { state: Some(st), connected: true, conn_error: None, inventory: None, chronic: None, claude, level: Level::Warning, runs, notice: None, checkup_running: false }
}

fn panel(f: &Fx, claude: &Claude, selected: Option<Metric>, top: bool) -> Panel {
    let runs = HashMap::new();
    let v = view(&f.st, claude, &runs);
    build_panel(&PanelIn { view: &v, top: if top { Some(&f.top) } else { None }, selected, uid: 501, now_ms: f.now, hero_note: None })
}

fn titles(b: &[Button]) -> Vec<&str> {
    b.iter().map(|x| x.title.as_str()).collect()
}

#[test]
fn calm_says_nothing_needs_attention_and_shows_the_processor() {
    let f = fx(CALM);
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.tone, Tone::Calm, "no badge when the icon is plain");
    assert_eq!(p.headline, "Nothing needs attention");
    assert_eq!(p.hero.metric, Some(Metric::Cpu));
    assert_eq!(p.hero.tone, Tone::Calm);
    assert_eq!(p.hero.label, "Processor");
    assert_eq!(p.hero.big, "12%");
    assert!(p.hero.finding.is_none());
    assert!(p.buttons.is_empty(), "no finding, no buttons: {:?}", titles(&p.buttons));
    // The last hour from the record: the 100% guide and Vitals' labels.
    let g = p.hero.graph.as_ref().expect("a graph");
    assert_eq!(g.points.len(), 120);
    assert_eq!(g.guide.as_ref().map(|x| x.1.as_str()), Some("100%"));
    assert_eq!((g.left.as_str(), g.right.as_str()), ("1 hour ago", "Now"));
    assert!(g.middle.starts_with("Highest "), "{}", g.middle);
    assert!(g.points.iter().all(|(x, _)| (0.0..=1.0).contains(x)));
    // Who uses it: on a calm 18-core Mac everyone is under 1%.
    assert_eq!(p.share.title, "Share of the processor");
    assert!(p.share.rows.iter().any(|r| r.name == "WindowServer"));
    assert!(p.share.small.iter().any(|r| r.name == "Notes"));
    let ws = p.share.rows.iter().chain(&p.share.small).find(|r| r.name == "WindowServer").unwrap();
    assert_eq!(ws.account.as_deref(), Some("system"), "macOS's role accounts are \"system\"");
    let hermes_acct = p.share.rows.iter().chain(&p.share.small).find(|r| r.name.starts_with("hermes")).unwrap();
    assert_eq!(hermes_acct.account.as_deref(), Some("bob"), "the owner's other account is named");
    let safari = p.share.rows.iter().chain(&p.share.small).find(|r| r.name == "Safari").unwrap();
    assert_eq!(safari.app.as_deref(), Some("/Applications/Safari.app"));
    assert_eq!(safari.account, None, "this app's own account isn't");
    let hermes = p.share.rows.iter().chain(&p.share.small).find(|r| r.name.starts_with("hermes")).unwrap();
    assert_eq!((hermes.name.as_str(), hermes.app.as_deref(), hermes.letter.as_str()), ("hermes x3", None, "H"));
    // Suggestions and iffy items are counted, not shown as rows.
    assert!(p.others.is_empty());
    assert_eq!(p.others_note.as_deref(), Some("1 suggestion, 1 worth a look: All readings"));
    assert_eq!(p.tiles.iter().map(|t| t.label.as_str()).collect::<Vec<_>>(), ["CPU", "Memory", "Swap", "Disk", "Power"]);
    assert!(p.tiles[0].selected);
    assert_eq!(p.tiles[1].value, "31.2 GB");
    assert_eq!(p.tiles[3].value, "212 GB");
    assert_eq!(p.tiles[4].value, "AC");
}

#[test]
fn one_warning_opens_its_resource_with_the_cause_in_the_headline() {
    let f = fx(WARNING);
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.tone, Tone::Warning, "yellow, as the status icon");
    assert_eq!(p.headline, "Load 41 on 18 cores for 6m; top: Xcode, cargo x5, node");
    assert_eq!(p.hero.metric, Some(Metric::Cpu));
    assert_eq!(p.hero.tone, Tone::Warning);
    assert_eq!(p.hero.finding.as_deref(), Some("f12"));
    assert_eq!(p.hero.big, "78%");
    // One plain sentence naming the top group, from the live groups.
    assert_eq!(p.hero.sentence[0], "Xcode uses 51% of the processor.");
    assert!(p.hero.sentence[1].starts_with("Open since "), "{:?}", p.hero.sentence);
    let g = p.hero.graph.as_ref().unwrap();
    let hi = g.points.iter().map(|p| p.1).fold(0.0, f64::max);
    assert_eq!(g.middle, format!("Highest {hi:.0}%"));
    // A machine-level finding has no fix of its own: its top contributor's
    // force quit, then Show, Ask Claude, More.
    assert_eq!(titles(&p.buttons), ["Force quit Xcode…", "Show", "Ask Claude", "More"]);
    assert_eq!(p.buttons[1].press, Some(Press::Do(Action::OpenRecord)));
    assert_eq!(p.buttons[2].press, Some(Press::Do(Action::AskClaude("f12".into()))));
    match &p.buttons[3].press {
        Some(Press::Menu(m)) => {
            let t: Vec<&str> = m.iter().map(|n| n.title()).collect();
            assert!(t.contains(&"Ignore") && t.contains(&"Snooze 1h") && t.contains(&"Copy details"), "{t:?}");
        }
        x => panic!("More is a menu: {x:?}"),
    }
    assert!(p.claude_note.is_none());
    // Share rows: at least 1% each, largest first; the rest under 1%.
    let names: Vec<&str> = p.share.rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(&names[..3], ["Xcode", "cargo x5", "node"]);
    assert_eq!(p.share.rows[0].text, "51%");
    assert_eq!(p.share.rows[0].app.as_deref(), Some("/Applications/Xcode.app"));
    assert!(p.share.rows.iter().all(|r| r.pct.unwrap() >= 1.0));
    assert!(p.share.small.iter().all(|r| r.pct.unwrap() < 1.0));
    assert!(p.share.small.iter().any(|r| r.name == "kernel_task" && r.account.as_deref() == Some("root")), "root's processes are covered");
    assert!(p.share.small.iter().any(|r| r.name == "hermes x3" && r.account.as_deref() == Some("bob")), "and the other account's");
    assert_eq!(p.tiles[0].tone, Tone::Warning);
    assert!(p.tiles[0].selected);
}

#[test]
fn an_error_beats_warnings_and_the_warnings_are_rows_with_their_fix() {
    let f = fx(ERROR);
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.tone, Tone::Error);
    assert_eq!(p.headline, "Memory pressure is critical; top: llama-server x2, iOS Simulator x11, colima");
    assert_eq!(p.hero.metric, Some(Metric::Memory));
    assert_eq!(p.hero.tone, Tone::Error);
    assert_eq!(p.hero.label, "Memory");
    assert_eq!(p.hero.big, "61.8 GB");
    assert_eq!(p.hero.sentence[0], "llama-server x2 (bob) holds 46.6 GB, 73% of memory.");
    assert_eq!(p.share.title, "Share of memory");
    assert_eq!(p.share.rows[0].text, "46.6 GB");
    assert_eq!(p.share.rows[0].pct.map(|x| x.round()), Some(73.0));
    // The warnings: one row each, newest first, with their fix.
    assert_eq!(p.others.len(), 2);
    assert_eq!(p.others[0].title, "node using 182% CPU for 10m");
    assert_eq!(p.others[0].tone, Tone::Warning);
    let fix = p.others[0].fix.as_ref().unwrap();
    assert_eq!(fix.title, "Force quit…");
    match &fix.press {
        Some(Press::Menu(m)) => {
            assert_eq!(m.len(), 1, "force quit asks to confirm, as in the menu");
            assert_eq!(m[0].title(), "Force quit node (pid 4242) now");
            assert_eq!(m[0].item().unwrap().action, Some(Action::Act { finding: "f21".into(), action: "force-quit".into(), arg: String::new() }));
        }
        x => panic!("{x:?}"),
    }
    assert!(p.others[1].title.starts_with("WTF: cloudflared"));
    assert!(!p.others[1].details.is_empty(), "a row expands to the finding's details and actions");
    // Tiles: memory is the hero; the processor tile has no open finding.
    assert!(p.tiles[1].selected);
    assert_eq!(p.tiles[1].tone, Tone::Error);
    assert_eq!(p.tiles[0].tone, Tone::Warning, "the runaway node is about the processor");
    assert_eq!(p.tiles[4].value, "Battery");
    assert_eq!(p.tiles[4].sub.as_deref(), Some("Low Power Mode"));
    // A tile click on the processor makes the runaway node the hero, in plain words.
    let q = panel(&f, &Claude::Available, Some(Metric::Cpu), true);
    assert_eq!(q.hero.finding, None, "the worst finding (memory) isn't about the processor");
    let mut st = f.st.clone();
    if let J::Object(m) = &mut st {
        if let Some(J::Array(open)) = m.get_mut("open") {
            open.retain(|x| json::get_str(x, "id") != Some("f20"));
            if let Some(J::Object(node)) = open.iter_mut().find(|x| json::get_str(x, "id") == Some("f21")) {
                node.insert("metric".into(), json::n(182.0));
            }
        }
    }
    let runs = HashMap::new();
    let v = view(&st, &Claude::Available, &runs);
    let q = build_panel(&PanelIn { view: &v, top: Some(&f.top), selected: None, uid: 501, now_ms: f.now, hero_note: None });
    assert_eq!(q.headline, "node using 182% CPU for 10m");
    assert_eq!(q.hero.sentence[0], "node uses 10% of the processor (182% of one core).");
    assert_eq!(q.buttons[0].title, "Force quit node…");
    assert!(q.buttons[0].primary);
}

#[test]
fn clicking_a_tile_makes_it_the_hero_and_keeps_the_finding_as_a_row() {
    let f = fx(ERROR);
    let p = panel(&f, &Claude::Available, Some(Metric::Disk), true);
    assert_eq!(p.hero.metric, Some(Metric::Disk));
    assert_eq!(p.hero.finding, None);
    assert_eq!(p.hero.tone, Tone::Calm);
    assert_eq!(p.hero.big, "212 GB");
    assert!(p.hero.graph.as_ref().unwrap().middle.starts_with("Lowest 28% free"));
    assert!(p.buttons.is_empty());
    assert_eq!(p.others[0].id, "f20", "the error stays on the panel");
    assert!(p.tiles[3].selected && !p.tiles[1].selected);
    // Power has no graph: Celador records the source, not watts.
    let p = panel(&f, &Claude::Available, Some(Metric::Power), true);
    assert!(p.hero.graph.is_none());
    assert_eq!(p.hero.big, "Battery");
}

#[test]
fn a_finding_about_no_resource_is_the_hero_itself() {
    let mut f = fx(WARNING);
    let crash = json::parse(
        r#"{"id":"f40","check":"crash_loop","program":"CeladorTestApp","level":"error","title":"CeladorTestApp keeps crashing (4 times in 15m)",
        "detail":"pid 77 · 4 crash reports since 06:45 · last: ~/Library/Logs/DiagnosticReports/CeladorTestApp-2026-11-25-065812.ips",
        "actions":["ignore","snooze"],"opened_ms":1795612000000,"age_s":800,"count":4,"area":"Crash and hang reports",
        "notes":[{"by":"claude","text":"A test app; safe to ignore."}]}"#,
    )
    .unwrap();
    if let J::Object(m) = &mut f.st {
        if let Some(J::Array(open)) = m.get_mut("open") {
            open.insert(0, crash);
        }
        m.insert("icon".into(), json::s("red"));
    }
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.tone, Tone::Error);
    assert_eq!(p.headline, "CeladorTestApp keeps crashing (4 times in 15m)");
    assert_eq!(p.hero.metric, None);
    assert_eq!(p.hero.label, "Crash and hang reports");
    assert!(p.hero.graph.is_none(), "no graph for a crash loop");
    assert_eq!(p.hero.big, "4×");
    assert_eq!(p.hero.body[0], "4 crash reports since 06:45", "the bare pid is left out");
    assert!(p.hero.body.iter().any(|b| b == "Claude: A test app; safe to ignore."));
    assert_eq!(titles(&p.buttons), ["Show", "Ask Claude", "More"]);
    // The share list still shows the processor; the load warning is a row.
    assert_eq!(p.share.title, "Share of the processor");
    assert_eq!(p.others[0].id, "f12");
    assert_eq!(p.others[0].fix, None, "a load warning has no fix button");
}

#[test]
fn a_value_celador_cant_read_says_not_readable() {
    let mut f = fx(CALM);
    if let Some(J::Object(sys)) = match &mut f.st {
        J::Object(m) => m.get_mut("system"),
        _ => None,
    } {
        sys.insert("cpu_pct".into(), J::Null);
        sys.insert("mem_used".into(), J::Null);
        sys.insert("power".into(), J::Null);
        sys.insert("low_power".into(), J::Null);
        sys.remove("disk_free");
        sys.insert("disk_free_pct".into(), J::Null);
        sys.insert("swap_used".into(), J::Null);
    }
    let p = panel(&f, &Claude::Available, None, true);
    for t in &p.tiles {
        assert_eq!(t.value, "not readable", "{t:?}");
    }
    assert_eq!(p.tiles[1].sub.as_deref(), Some("of 64.0 GB, pressure normal"));
    assert_eq!(p.tiles[4].sub.as_deref(), Some("Low Power Mode not readable"));
    assert_eq!(p.hero.big, "not readable");
    // No `top` reply yet: the graph and the share list say they are reading.
    let p = panel(&f, &Claude::Available, None, false);
    assert!(p.hero.graph.is_none());
    assert_eq!(p.hero.body, ["Reading the last hour from the record…"]);
    assert_eq!(p.share.notes, ["Reading who uses it…"]);
    // An older daemon without the groups: said so, never an empty share.
    let old = json::parse(r#"{"samples":0,"by_cpu":[],"by_mem":[]}"#).unwrap();
    let runs = HashMap::new();
    let v = view(&f.st, &Claude::Available, &runs);
    let p = build_panel(&PanelIn { view: &v, top: Some(&old), selected: None, uid: 501, now_ms: f.now, hero_note: None });
    assert_eq!(p.share.notes, ["This daemon doesn't send its groups; update Celador"]);
    assert_eq!(p.hero.body, ["This daemon doesn't send the last hour; update Celador"]);
}

#[test]
fn ask_claude_shows_unavailable_with_the_reason() {
    let f = fx(ERROR);
    let c = Claude::Unavailable("no claude for user alice".into());
    let p = panel(&f, &c, None, true);
    let ask = p.buttons.iter().find(|b| b.title == "Ask Claude").unwrap();
    assert_eq!(ask.press, None, "shown, not clickable");
    assert_eq!(ask.tip.as_deref(), Some("unavailable: no claude for user alice"));
    assert_eq!(p.claude_note.as_deref(), Some("Ask Claude unavailable: no claude for user alice"));
    let p = panel(&f, &Claude::Checking, None, true);
    assert_eq!(p.buttons.iter().find(|b| b.title == "Ask Claude").unwrap().press, None);
}

#[test]
fn not_connected_and_paused() {
    let f = fx(CALM);
    let runs = HashMap::new();
    let c = Claude::Available;
    let mut v = view(&f.st, &c, &runs);
    v.connected = false;
    v.conn_error = Some("no daemon at /var/run/celador.sock");
    let p = build_panel(&PanelIn { view: &v, top: None, selected: None, uid: 501, now_ms: f.now, hero_note: None });
    assert_eq!((p.tone, p.headline.as_str()), (Tone::Off, "Celador can't reach its daemon"));
    assert!(p.lines[0].starts_with("No daemon at /var/run/celador.sock."));
    assert!(p.tiles.iter().all(|t| t.value == "not readable"));
    let mut st = f.st.clone();
    if let J::Object(m) = &mut st {
        m.insert("paused".into(), J::Boolean(true));
        m.insert("icon".into(), json::s("paused"));
        m.insert("paused_until_ms".into(), json::s("until-resumed"));
    }
    let v = view(&st, &c, &runs);
    let p = build_panel(&PanelIn { view: &v, top: None, selected: None, uid: 501, now_ms: f.now, hero_note: None });
    assert_eq!((p.tone, p.headline.as_str()), (Tone::Paused, "Celador is paused"));
    assert!(p.lines.iter().any(|l| l.starts_with("Paused until you resume")));
}

#[test]
fn the_header_menus_keep_everything_the_menu_has() {
    let f = fx(ERROR);
    let runs = HashMap::new();
    let c = Claude::Available;
    let v = view(&f.st, &c, &runs);
    let (readings, settings) = header_menus(&v);
    let r: Vec<&str> = readings.iter().map(|n| n.title()).collect();
    let s: Vec<&str> = settings.iter().map(|n| n.title()).collect();
    for want in ["Needs attention", "Suggestions", "Worth a look", "Top CPU", "Recent events", "Run checkup now", "Open record, last 30 minutes", "Last postmortem", "This Mac's profile", "Inventory"] {
        assert!(r.iter().any(|t| t.starts_with(want)), "{want} missing from All readings: {r:?}");
    }
    for want in ["Emergency response: observe", "Level filter: warning", "Pause", "Quit Celador"] {
        assert!(s.iter().any(|t| t.starts_with(want)), "{want} missing from settings: {s:?}");
    }
    // Every top-level item of the whole menu is in one of the two.
    for n in build(&v) {
        if let Node::Item(i) = n {
            assert!(r.contains(&i.title.as_str()) || s.contains(&i.title.as_str()), "{} is in neither", i.title);
        }
    }
}

#[test]
fn bundles_and_metrics() {
    assert_eq!(bundle_of("/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator").as_deref(), Some("/Applications/Xcode.app"));
    assert_eq!(bundle_of("/opt/homebrew/bin/node"), None);
    assert_eq!(bundle_of("node"), None);
    assert_eq!(metric_of("swap_growth"), Some(Metric::Swap));
    assert_eq!(metric_of("crash_loop"), None);
    assert_eq!(metric_of("gateway"), None);
}

/// The `top` reply's groups for `resource`, to change in a test.
fn groups_mut<'a>(top: &'a mut J, resource: &str) -> &'a mut Vec<J> {
    match top {
        J::Object(m) => match m.get_mut("groups") {
            Some(J::Object(g)) => match g.get_mut(resource) {
                Some(J::Array(a)) => a,
                _ => panic!("no {resource} groups"),
            },
            _ => panic!("no groups"),
        },
        _ => panic!("top is not an object"),
    }
}

fn set(g: &mut J, k: &str, v: J) {
    if let J::Object(m) = g {
        m.insert(k.into(), v);
    }
}

fn rows_of(b: &Button) -> &[Node] {
    match &b.press {
        Some(Press::Menu(rows)) => rows,
        x => panic!("not a confirm menu: {x:?}"),
    }
}

#[test]
fn memory_pressure_offers_to_force_quit_its_top_group_one_process_at_a_time() {
    let f = fx(ERROR);
    let p = panel(&f, &Claude::Available, None, true);
    // The hero is the memory pressure error, which has no fix of its own:
    // its top contributor's force quit comes first.
    assert_eq!(p.hero.finding.as_deref(), Some("f20"));
    assert_eq!(titles(&p.buttons), ["Force quit llama-server…", "Show", "Ask Claude", "More"]);
    let b = &p.buttons[0];
    assert!(b.primary);
    assert_eq!(b.tip.as_deref(), Some("The top contributor, llama-server x2 (account bob): asks to confirm, one process at a time"));
    // One confirm row per process, biggest first, each the existing
    // `force_quit` with its pid and start time; the other account says so.
    let rows = rows_of(b);
    assert_eq!(rows.iter().map(|n| n.title()).collect::<Vec<_>>(), ["Force quit llama-server (pid 2200, 26.6 GB, account bob)", "Force quit llama-server (pid 2310, 20.0 GB, account bob)"]);
    assert_eq!(rows[0].item().unwrap().action, Some(Action::ForceQuit { pid: 2200, start_us: 1795600002200000, finding: "f20".into(), what: "llama-server (pid 2200)".into() }));
    // Nothing until the groups are read.
    let p = panel(&f, &Claude::Available, None, false);
    assert_eq!(titles(&p.buttons), ["Show", "Ask Claude", "More"]);
    // A share-list row never gets one, nor does a picked tile's hero.
    let p = panel(&f, &Claude::Available, Some(Metric::Cpu), true);
    assert!(p.buttons.is_empty(), "{:?}", titles(&p.buttons));
}

#[test]
fn a_big_group_lists_eight_processes_and_counts_the_rest() {
    let mut f = fx(ERROR);
    groups_mut(&mut f.top, "memory").remove(0); // llama-server is gone
    let p = panel(&f, &Claude::Available, None, true);
    let b = &p.buttons[0];
    assert_eq!(b.title, "Force quit iOS Simulator…");
    assert_eq!(b.tip.as_deref(), Some("The top contributor, iOS Simulator x11: asks to confirm, one process at a time"), "this account's own group names no account");
    let rows = rows_of(b);
    assert_eq!(rows.len(), QUIT_ROWS + 1);
    assert_eq!(rows[0].title(), "Force quit MobileSafari (pid 3004, 3.1 GB)");
    assert_eq!(rows[1].title(), "Force quit SpringBoard (pid 3001, 1.9 GB)");
    assert_eq!(rows[QUIT_ROWS].title(), "…and 3 more");
    assert_eq!(rows[QUIT_ROWS].item().unwrap().action, None, "a line, not a command");
}

#[test]
fn a_protected_top_group_is_skipped_for_the_next_one() {
    let mut f = fx(ERROR);
    {
        let mem = groups_mut(&mut f.top, "memory");
        // The daemon lists no process it may force quit for llama-server
        // (protected): the next group is offered.
        set(&mut mem[0], "procs", json::arr(vec![]));
        set(&mut mem[0], "procs_n", json::u(0));
    }
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.buttons[0].title, "Force quit iOS Simulator…");
    // A system group is never offered, even if a daemon listed processes.
    let mut f = fx(ERROR);
    {
        let mem = groups_mut(&mut f.top, "memory");
        let mut ws = mem.iter().find(|g| json::get_str(g, "name") == Some("WindowServer")).cloned().unwrap();
        set(&mut ws, "procs", json::parse(r#"[{"pid":436,"start_us":1,"name":"WindowServer","uid":88,"cpu":41.0,"mem":1503238553}]"#).unwrap());
        mem.insert(0, ws);
        let mut kt = ws_like("kernel_task", 0);
        set(&mut kt, "procs", json::parse(r#"[{"pid":0,"start_us":1,"name":"kernel_task","uid":0,"cpu":1.0,"mem":1}]"#).unwrap());
        mem.insert(0, kt);
    }
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(p.buttons[0].title, "Force quit llama-server…");
    // The load warning: its processor groups, Xcode first.
    let w = fx(WARNING);
    let p = panel(&w, &Claude::Available, None, true);
    assert_eq!(p.buttons[0].title, "Force quit Xcode…");
    assert_eq!(rows_of(&p.buttons[0])[0].title(), "Force quit Xcode (pid 1200, 918% CPU)");
}

fn ws_like(name: &str, uid: u64) -> J {
    json::obj(vec![("name", json::s(name)), ("uid", json::u(uid)), ("account", json::s("root")), ("n", json::u(1)), ("cpu", json::n(1.0)), ("mem", json::u(1)), ("path", json::s(""))])
}

#[test]
fn no_eligible_group_means_no_button() {
    let mut f = fx(ERROR);
    for g in groups_mut(&mut f.top, "memory").iter_mut() {
        set(g, "procs", json::arr(vec![]));
    }
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(titles(&p.buttons), ["Show", "Ask Claude", "More"]);
    // An older daemon sends no processes at all: no button either.
    let mut f = fx(ERROR);
    for g in groups_mut(&mut f.top, "memory").iter_mut() {
        if let J::Object(m) = g {
            m.remove("procs");
            m.remove("procs_n");
        }
    }
    let p = panel(&f, &Claude::Available, None, true);
    assert_eq!(titles(&p.buttons), ["Show", "Ask Claude", "More"]);
}

#[test]
fn a_process_finding_keeps_its_own_fix() {
    let f = fx(ERROR);
    let mut st = f.st.clone();
    if let J::Object(m) = &mut st {
        if let Some(J::Array(open)) = m.get_mut("open") {
            open.retain(|x| json::get_str(x, "id") != Some("f20"));
        }
    }
    let runs = HashMap::new();
    let v = view(&st, &Claude::Available, &runs);
    let p = build_panel(&PanelIn { view: &v, top: Some(&f.top), selected: None, uid: 501, now_ms: f.now, hero_note: None });
    assert_eq!(p.hero.finding.as_deref(), Some("f21"));
    assert_eq!(titles(&p.buttons), ["Force quit node…", "Show", "Ask Claude", "More"]);
    let rows = rows_of(&p.buttons[0]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].item().unwrap().action, Some(Action::Act { finding: "f21".into(), action: "force-quit".into(), arg: String::new() }), "the finding's own act force-quit, not a group's process");
}

#[test]
fn the_result_shows_in_the_hero_then_as_a_line() {
    let f = fx(ERROR);
    let runs = HashMap::new();
    let v = view(&f.st, &Claude::Available, &runs);
    let note = "Force quit llama-server (pid 2200): killed (SIGKILL)";
    let p = build_panel(&PanelIn { view: &v, top: Some(&f.top), selected: None, uid: 501, now_ms: f.now, hero_note: Some(("f20", note)) });
    assert_eq!(p.hero.body.last().map(String::as_str), Some(note));
    assert!(!p.lines.iter().any(|l| l == note));
    // The finding closed (pressure fell): the result stays, as a line.
    let p = build_panel(&PanelIn { view: &v, top: Some(&f.top), selected: None, uid: 501, now_ms: f.now, hero_note: Some(("f99", note)) });
    assert!(!p.hero.body.iter().any(|l| l == note));
    assert_eq!(p.lines.first().map(String::as_str), Some(note));
}
