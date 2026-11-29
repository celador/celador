use super::*;

const STATE: &str = r#"{
 "icon":"red","paused":false,"paused_until_ms":null,
 "status_line":"load 5.2 · memory normal · swap unknown · disk 28% free",
 "celador":{"state":"degraded","why":["menu bar app main thread late (user 501: 2500 ms)"]},
 "emergency":{"mode":"observe","state":"suspected","signals":["screen: 2 missed pings"],"unavailable":[],"top":"Top memory: llama-server x2 (bob) 46.6 GB, colima (bob) 16.4 GB, mago x5 (bob) 17.0 GB","summary":null,"injected":true},
 "suspended":[{"group":"Xcode build","key":"coalition:42","since_ms":1794950000000,"processes":[{"pid":11,"name":"xcodebuild","uid":501},{"pid":12,"name":"swift-frontend","uid":501}]}],
 "open":[
  {"id":"f1","check":"hog","program":"python3.14","level":"warning","title":"python3.14 (mlx_lm.server) holds 18.7 GB of memory","detail":"pid 4242 · user 501","pid":4242,"actions":["force-quit","not-normal","normal","ignore","snooze"],"opened_ms":1794950000000,"age_s":620,"fingerprint":"hog|python3.14|501|","notes":[{"by":"claude","text":"The MLX server; normal for it."}],"verdict":{"id":"v2","by":"claude","value":"normal","holds":true,"line":"normal: the MLX server, idle"}},
  {"id":"f2","check":"hang","program":"CeladorTestApp","level":"error","title":"CeladorTestApp hung","detail":"2026-11-18 · /x.hang","actions":["ignore","snooze"],"opened_ms":1794950100000,"age_s":30},
  {"id":"f3","check":"celador_health","program":"celador","level":"warning","title":"Celador degraded: x","actions":[],"opened_ms":1,"age_s":1},
  {"id":"f4","check":"runaway_cpu","program":"node","level":"warning","title":"node using 99% CPU","snoozed":true,"actions":["force-quit"],"opened_ms":2,"age_s":2},
  {"id":"f5","check":"tier","program":"ollama","level":"info","title":"Worth a look: Ollama — listens on every interface","actions":["disable","not-normal","normal","ignore","snooze"],"opened_ms":3,"age_s":3},
  {"id":"f6","check":"app_leftover","level":"info","title":"Leftovers of org.gone.app","actions":["approve","dismiss"],"opened_ms":4,"age_s":4,"suggestion":{"kind":"app_leftover","sure":"confirmed","why_sure":"its bundle id matches no installed app","targets":[{"path":"/Users/alice/Library/Caches/org.gone.app","size":73400320}],"size":73400320,"account":"alice"}},
  {"id":"f7","check":"app_leftover","level":"info","title":"Possibly left over: Reflect","actions":["dismiss"],"opened_ms":5,"age_s":5,"suggestion":{"kind":"app_leftover","sure":"uncertain","why_sure":"a name match only","targets":[{"path":"/Users/alice/Library/Application Support/Reflect","size":60000000}],"size":60000000,"account":"alice"}},
  {"id":"f8","check":"app_leftover","level":"info","title":"Leftovers of org.other.app","actions":["approve","dismiss"],"opened_ms":6,"age_s":6,"suggestion":{"kind":"app_leftover","sure":"confirmed","why_sure":"bundle id","targets":[],"size":52428800,"account":"bob","pending":"approved, waiting for bob (its Celador isn't connected)"}},
  {"id":"f9","check":"unused_app","level":"info","title":"Unused app: Old.app (last opened 400 days ago)","actions":["approve","dismiss"],"opened_ms":7,"age_s":7,"suggestion":{"kind":"unused_app","sure":"confirmed","why_sure":"Spotlight's last-used date","app":"Old.app","size":104857600,"account":"alice"}},
  {"id":"f10","check":"suspended","level":"warning","title":"Celador suspended Xcode build","actions":["resume","force-quit"],"opened_ms":8,"age_s":8}
 ],
 "top_cpu":[{"pid":1,"name":"WindowServer","uid":88,"cpu_pct":12.5,"mem_mb":300}],
 "top_mem":[{"pid":2,"name":"python3.14","uid":501,"cpu_pct":0.1,"mem_mb":19148}],
 "recent_events":[{"t":1794950000000,"level":"warning","msg":"opened f1"},{"t":1794950100000,"level":"error","msg":"opened f2"}],
 "last_emergency":null,
 "profile":{"days":3,"learning_day":4,"hours":71.5},
 "inventory":{"total":811,"counts":{"typical":727,"probably_okay":76,"iffy":6,"wtf":2}}
}"#;

fn view<'a>(st: &'a J, claude: &'a Claude, runs: &'a HashMap<String, Run>, inv: Option<&'a J>) -> View<'a> {
    View { state: Some(st), connected: true, conn_error: None, inventory: inv, chronic: None, claude, level: Level::Warning, runs, notice: None, checkup_running: false }
}

fn titles(n: &[Node]) -> Vec<String> {
    n.iter().map(|x| x.title().to_string()).collect()
}

fn find<'a>(n: &'a [Node], prefix: &str) -> &'a Item {
    n.iter().filter_map(Node::item).find(|i| i.title.starts_with(prefix)).unwrap_or_else(|| panic!("no item starting with {prefix:?} in {:?}", titles(n)))
}

fn has(n: &[Node], prefix: &str) -> bool {
    n.iter().any(|x| x.title().starts_with(prefix))
}

#[test]
fn the_menu_is_in_the_specs_order() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, None));
    let t = titles(&m);
    let pos = |p: &str| t.iter().position(|x| x.starts_with(p)).unwrap_or_else(|| panic!("{p:?} missing from {t:?}"));
    let order = [
        "load 5.2",
        "Celador degraded",
        "Emergency response: observe",
        "Possible hang",
        "Suspended by Celador",
        "Needs attention",
        "Suggestions",
        "Worth a look",
        "Top CPU",
        "Top memory",
        "Recent events",
        "Run checkup now",
        "Open record, last 30 minutes",
        "Last postmortem",
        "This Mac's profile",
        "Inventory",
        "Level filter",
        "Pause",
        "Quit Celador",
    ];
    for w in order.windows(2) {
        assert!(pos(w[0]) < pos(w[1]), "{} must come before {}: {t:?}", w[0], w[1]);
    }
    assert_eq!(t.last().unwrap(), "Quit Celador");
    // "unknown" values come through as the daemon wrote them.
    assert!(t[0].contains("swap unknown"));
}

#[test]
fn a_possible_hang_names_who_holds_the_pressured_resource() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, None));
    let h = find(&m, "Possible hang");
    let kids = titles(&h.children);
    let top = kids.iter().position(|x| x.starts_with("Top memory: llama-server x2 (bob) 46.6 GB")).unwrap_or_else(|| panic!("{kids:?}"));
    assert!(top < kids.iter().position(|x| x == "Nothing is stopped while it is only suspected").unwrap());
    // Clipped in the menu, whole in its tooltip.
    let item = h.children.iter().filter_map(Node::item).find(|i| i.title.starts_with("Top memory")).unwrap();
    assert!(item.tip.as_deref().unwrap_or(&item.title).ends_with("mago x5 (bob) 17.0 GB"), "{item:?}");
}

#[test]
fn needs_attention_is_errors_then_warnings_and_leaves_out_what_has_its_own_place() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, None));
    let t = titles(&m);
    let a = t.iter().position(|x| x == "Needs attention").unwrap();
    let s = t.iter().position(|x| x == "Suggestions").unwrap();
    let att = &t[a + 1..s];
    assert_eq!(att.len(), 2, "{att:?}");
    assert!(att[0].starts_with("Error: CeladorTestApp hung"), "{att:?}");
    assert!(att[1].starts_with("python3.14 (mlx_lm.server) holds 18.7 GB"), "{att:?}");
    // Celador's own health, the suspended group's finding, snoozed findings,
    // suggestions and iffy items are not in Needs attention.
    assert!(!att.iter().any(|x| x.contains("Celador degraded") || x.contains("node using") || x.contains("suspended")));
    // An info filter adds nothing here that has its own section.
    let mut v = view(&st, &Claude::Available, &runs, None);
    v.level = Level::Error;
    let t2 = titles(&build(&v));
    let a = t2.iter().position(|x| x == "Needs attention").unwrap();
    assert!(t2[a + 1].starts_with("Error: "));
    assert!(!t2[a + 2].starts_with("python"), "the error filter hides warnings");
}

#[test]
fn a_finding_offers_its_actions_in_order_with_verdict_and_notes() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let v = view(&st, &Claude::Available, &runs, None);
    let open = json::get_arr(&st, "open").unwrap();
    let Node::Item(f) = finding_node(&open[0], &v) else { panic!() };
    let t = titles(&f.children);
    let acts: Vec<&String> = t.iter().skip_while(|x| *x != "-").skip(1).collect();
    assert_eq!(
        acts,
        ["Force quit python3.14…", "This is normal", "Not normal", "Ignore", "Snooze 1h", "Snooze 24h", "Ask Claude", "Fix with Claude", "Copy details"].iter().map(|s| s.to_string()).collect::<Vec<_>>().iter().collect::<Vec<_>>()
    );
    assert!(has(&f.children, "Verdict (Claude): normal: the MLX server, idle"));
    assert!(has(&f.children, "Claude: The MLX server; normal for it."));
    // Force quit asks to confirm: a submenu with the pid.
    let fq = find(&f.children, "Force quit python3.14…");
    assert_eq!(fq.children.len(), 1);
    assert_eq!(fq.children[0].item().unwrap().action, Some(Action::Act { finding: "f1".into(), action: "force-quit".into(), arg: String::new() }));
    assert!(fq.children[0].title().contains("pid 4242"));
    // Fix with Claude appears only after an assessment exists.
    let Node::Item(f2) = finding_node(&open[1], &v) else { panic!() };
    assert!(has(&f2.children, "Ask Claude"));
    assert!(!has(&f2.children, "Fix with Claude"));
}

#[test]
fn ask_claude_shows_why_it_is_unavailable() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let c = Claude::Unavailable("no usable `claude` for alice: /Users/alice/.local/bin/claude: not found".into());
    let v = view(&st, &c, &runs, None);
    let open = json::get_arr(&st, "open").unwrap();
    let Node::Item(f) = finding_node(&open[0], &v) else { panic!() };
    let a = find(&f.children, "Ask Claude");
    assert!(!a.enabled && a.action.is_none());
    assert!(a.title.contains("unavailable: no usable `claude`"), "{}", a.title);
    // And Review with Claude on the inventory.
    let m = build(&v);
    let inv = find(&m, "Inventory");
    let r = find(&inv.children, "Review with Claude");
    assert!(!r.enabled && r.title.contains("unavailable"));
    // While a run is going, it says so instead.
    let mut runs = HashMap::new();
    runs.insert("f1".to_string(), Run { fix: false, started_ms: 1794950000000, done: None });
    let v = view(&st, &Claude::Available, &runs, None);
    let Node::Item(f) = finding_node(&open[0], &v) else { panic!() };
    assert!(has(&f.children, "Asking Claude since"));
}

#[test]
fn suggestions_confirmed_approve_uncertain_ask_pending_names_the_account() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let v = view(&st, &Claude::Available, &runs, None);
    let open = json::get_arr(&st, "open").unwrap();
    let Node::Item(c) = suggestion_node(&open[5], &v) else { panic!() };
    assert!(c.title.contains("70.0 MB") || c.title.contains("MB"), "{}", c.title);
    assert!(has(&c.children, "Approve"));
    assert!(has(&c.children, "Dismiss"));
    assert!(!has(&c.children, "Ask Claude"));
    let Node::Item(u) = suggestion_node(&open[6], &v) else { panic!() };
    assert!(u.title.starts_with("Possibly left over: Reflect") && !u.title.contains("(possibly)"), "{}", u.title);
    assert!(!has(&u.children, "Approve"), "uncertain: no Approve");
    assert!(has(&u.children, "Ask Claude") && has(&u.children, "Dismiss"));
    assert!(has(&u.children, "Possibly left over: a name match only"));
    let Node::Item(p) = suggestion_node(&open[7], &v) else { panic!() };
    assert!(has(&p.children, "approved, waiting for bob"));
    assert!(!has(&p.children, "Approve"), "already approved");
    // An unused app asks to confirm before the Trash.
    let Node::Item(a) = suggestion_node(&open[8], &v) else { panic!() };
    let ap = find(&a.children, "Approve: move to the Trash…");
    assert!(ap.children[0].title().contains("Move Old.app to the Trash now"));
}

#[test]
fn suspended_groups_have_resume_and_force_quit() {
    let st = json::parse(STATE).unwrap();
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, None));
    let g = find(&m, "Xcode build — 2 processes");
    assert_eq!(find(&g.children, "Resume").action, Some(Action::ResumeGroup("coalition:42".into())));
    let fq = find(&g.children, "Force quit…");
    assert_eq!(fq.children[0].item().unwrap().action, Some(Action::ForceQuitGroup("coalition:42".into())));
}

#[test]
fn pause_shows_resume_while_paused_and_the_learning_day() {
    let mut st = json::parse(STATE).unwrap();
    json::set(&mut st, "paused", json::b(true));
    json::set(&mut st, "paused_until_ms", json::s("until-resumed"));
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, None));
    assert!(has(&m, "Resume (paused until you resume)"));
    assert!(!m.iter().any(|n| n.title() == "Pause"));
    assert!(has(&m, "This Mac's profile: learning, day 4 of 28 (3 days of data"));
    let st2 = json::parse(STATE).unwrap();
    let m = build(&view(&st2, &Claude::Available, &runs, None));
    let p = find(&m, "Pause");
    assert_eq!(titles(&p.children), vec!["For 1 hour", "Until tomorrow", "Until I resume"]);
}

#[test]
fn inventory_by_tier_with_this_is_normal_on_items() {
    let st = json::parse(STATE).unwrap();
    let inv = json::parse(
        r#"{"total":3,"counts":{"wtf":1,"iffy":1,"probably_okay":0,"typical":1},"unknown":1,"notes":["listeners not readable for 3 processes"],"items":[
      {"id":"i00000001","tier":"wtf","what":"Grammarly agent","why":"its app is gone","name":"Shepherd","user":"alice","mem":null,"actions":["disable","not-normal","normal"],"finding":"f20","unknown":false},
      {"id":"i00000002","tier":"iffy","what":"Ollama","why":"listens on every interface","name":"ollama","user":"alice","mem":104857600,"actions":["force-quit","not-normal","normal"],"unknown":true},
      {"id":"i00000003","tier":"typical","what":"WindowServer","why":"Apple","name":"WindowServer","user":"_windowserver","mem":300000000,"actions":[]}]}"#,
    )
    .unwrap();
    let runs = HashMap::new();
    let m = build(&view(&st, &Claude::Available, &runs, Some(&inv)));
    let i = find(&m, "Inventory (811");
    let t = titles(&i.children);
    assert!(t[0].starts_with("Review with Claude"));
    let wtf = find(&i.children, "WTF (1)");
    let g = find(&wtf.children, "Shepherd (Grammarly agent) — memory not readable");
    assert_eq!(find(&g.children, "Disable startup item").action, Some(Action::Act { finding: "f20".into(), action: "disable".into(), arg: String::new() }));
    assert_eq!(find(&g.children, "This is normal").action, Some(Action::Act { finding: "i00000001".into(), action: "normal".into(), arg: String::new() }));
    let iffy = find(&i.children, "Iffy (1)");
    let o = find(&iffy.children, "Ollama — 100 MB");
    // No open finding: no force quit from the inventory row (the daemon
    // force quits only findings), but This is normal / Not normal work.
    assert!(!has(&o.children, "Force quit"));
    assert!(has(&o.children, "Unknown to Celador"));
    assert!(has(&i.children, "Probably okay (0)"));
    assert!(has(&i.children, "Typical (1)"));
    assert!(has(&i.children, "listeners not readable"));
    // Not loaded yet: a loading line.
    let m = build(&view(&st, &Claude::Available, &runs, None));
    assert!(has(&find(&m, "Inventory").children, "Loading the inventory"));
}

#[test]
fn chronic_entries_and_disconnected_menu() {
    let st = json::parse(STATE).unwrap();
    let chronic = json::parse(r#"{"chronic":[{"id":"c1","title":"ReportCrash crashes 15 times a day","days":5,"of_days":6,"typical":"15 a day","source":"crash reports"}]}"#).unwrap();
    let runs = HashMap::new();
    let mut v = view(&st, &Claude::Available, &runs, None);
    v.chronic = Some(&chronic);
    let m = build(&v);
    let t = titles(&m);
    let c = t.iter().position(|x| x == "Chronic").unwrap();
    assert!(t[c + 1].starts_with("ReportCrash crashes 15 times a day — 5 of 6 days"));
    assert!(t.iter().position(|x| x == "Worth a look").unwrap() < c);
    let ce = find(&m, "ReportCrash");
    assert!(has(&ce.children, "Not normal"));
    assert!(has(&ce.children, "Ignore (I know"));
    v.connected = false;
    v.conn_error = Some("no daemon at /var/run/celador.sock");
    let m = build(&v);
    assert!(m[0].title().contains("can't reach the daemon (no daemon at"));
    assert_eq!(m.last().unwrap().title(), "Quit Celador");
    assert_eq!(icon_of(Some(&st), false), "off");
    assert_eq!(icon_of(Some(&st), true), "red");
}

#[test]
fn long_titles_are_clipped_with_the_full_text_as_tooltip() {
    let long = "x".repeat(200);
    let Node::Item(i) = line(&long) else { panic!() };
    assert_eq!(i.title.chars().count(), MAX_TITLE);
    assert!(i.title.ends_with('…'));
    assert_eq!(i.tip.as_deref(), Some(long.as_str()));
}
