//! The app's main-thread state and logic: what the daemon pushed, what the
//! menu shows, and what each click does. Everything here runs on the main
//! thread; the socket, the WindowServer query, Claude and Tidy run on their
//! own threads and come back through `ffi::on_main`.

use crate::client::{self, Conn, Incoming};
use crate::ffi;
use crate::model::panel::{self as pm, Metric, Panel, PanelIn, Press};
use crate::model::{self, Action, Claude, Node, Run, View};
use crate::panel_ui::{self, PanelWindow};
use crate::ping::{Outcome, Pinger};
use crate::ui::{self, Target};
use crate::Opts;
use celador_core::findings::Level;
use celador_core::json::{self, J};
use celador_core::protocol;
use objc2::rc::Retained;
use objc2::MainThreadMarker;
use objc2_app_kit::{NSButton, NSEventModifierFlags, NSEventType, NSImage, NSMenu, NSPasteboard, NSPasteboardTypeString, NSStatusItem, NSWorkspace};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString, NSURL};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

type Reply = Box<dyn FnOnce(&mut App, Result<J, (String, bool)>)>;

pub struct App {
    mtm: MainThreadMarker,
    o: Opts,
    item: Option<Retained<NSStatusItem>>,
    menu: Retained<NSMenu>,
    target: Retained<Target>,
    actions: Vec<Action>,
    built: Vec<Node>,
    st: Option<J>,
    connected: bool,
    conn_error: Option<String>,
    inventory: Option<J>,
    inv_at: Option<Instant>,
    chronic: Option<J>,
    claude: Claude,
    claude_at: Option<Instant>,
    level: Level,
    runs: HashMap<String, Run>,
    notice: Option<(String, Instant)>,
    checkup_running: bool,
    pending: HashMap<u64, Reply>,
    next_id: u64,
    menu_open: bool,
    icon: String,
    conn: Arc<Conn>,
    pinger: Option<Pinger>,
    pub account: String,
    pub uid: u32,
    pub home: String,
    started: bool,
    last_seq: u64,
    // The panel (SPEC "Menu bar app"): built while it is open, dropped when
    // it closes. Its graph data (`top`) is fetched only while it is open.
    panel_win: Option<Retained<PanelWindow>>,
    panel_open: bool,
    built_panel: Option<Panel>,
    presses: Vec<Press>,
    popup_actions: Vec<Action>,
    top: Option<J>,
    top_at: Option<Instant>,
    selected: Option<Metric>,
    icons: HashMap<String, Option<Retained<NSImage>>>,
    /// When the panel last closed (a click on the status item that made it
    /// lose key must not open it again at once).
    closed_at: Option<Instant>,
    /// Snapshot mode: the fixture's clock.
    pub now_override: Option<u64>,
    /// The last force quit from the hero: (its finding, the line, when).
    hero_note: Option<(String, String, Instant)>,
    /// Dev only (`--test-hero-quit`): the hero's first confirm row was
    /// performed (once).
    test_quit_done: bool,
    /// The menu or the panel closed: on the next ping (main thread, every
    /// 10 s; never a timer of its own), release what they held.
    release_due: bool,
}

/// How often the panel asks for the last hour again while it stays open
/// (on a state push; never on a timer).
const TOP_EVERY: Duration = Duration::from_secs(15);

thread_local! {
    /// A menu opened from the panel is tracking: the panel stays open.
    static POPUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Run `f` with the app (main thread only).
pub fn with(f: impl FnOnce(&mut App)) {
    APP.with(|a| {
        if let Ok(mut g) = a.try_borrow_mut() {
            if let Some(app) = g.as_mut() {
                f(app);
            }
        }
    });
}

pub fn on_action(tag: isize) {
    with(|a| {
        if let Some(act) = a.actions.get(tag as usize).cloned() {
            a.perform(act);
        }
    });
}

/// Like `with`, returning what `f` returns (None while the app is busy).
fn with_ret<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

pub fn on_popup_action(tag: isize) {
    with(|a| {
        if let Some(act) = a.popup_actions.get(tag as usize).cloned() {
            a.perform(act);
        }
    });
}

/// A click on the status item: the panel; the whole menu on a right-click
/// or control-click. Menus are opened outside the app's borrow, so their
/// clicks (and pushes that arrive while they track) reach it.
pub fn on_status_click() {
    let ev = NSApplicationMtm::current_event();
    let right = ev.is_some_and(|(t, m)| t == NSEventType::RightMouseUp || m.contains(NSEventModifierFlags::Control));
    if right {
        if let Some((mtm, item, menu)) = with_ret(|a| {
            a.close_panel();
            a.item.clone().map(|i| (a.mtm, i, a.menu.clone()))
        })
        .flatten()
        {
            ui::pop_status_menu(mtm, &item, &menu);
        }
        return;
    }
    with(|a| a.toggle_panel());
}

/// A button, tile or row in the panel. -1: "All readings", -2: settings.
pub fn on_panel_press(tag: isize, sender: &NSButton) {
    let menu = with_ret(|a| a.panel_press(tag)).flatten();
    if let Some(m) = menu {
        let h = sender.frame().size.height;
        POPUP.with(|p| p.set(true));
        m.popUpMenuPositioningItem_atLocation_inView(None, NSPoint::new(0.0, h + 3.0), Some(sender));
        POPUP.with(|p| p.set(false));
    }
}

/// The panel lost key (a click elsewhere) or the owner pressed Escape.
pub fn on_panel_resign() {
    if POPUP.with(|p| p.get()) {
        return;
    }
    with(|a| a.close_panel());
}

struct NSApplicationMtm;
impl NSApplicationMtm {
    /// The event being handled: its type and modifier flags.
    fn current_event() -> Option<(NSEventType, NSEventModifierFlags)> {
        let mtm = MainThreadMarker::new()?;
        let e = objc2_app_kit::NSApplication::sharedApplication(mtm).currentEvent()?;
        Some((e.r#type(), e.modifierFlags()))
    }
}

pub fn on_menu_needs_update() {
    with(|a| a.rebuild(true));
}

pub fn on_menu_open(open: bool) {
    with(|a| {
        a.menu_open = open;
        if open {
            a.refresh_on_open();
        } else {
            // Not now: the chosen item's action is sent after the menu
            // closes, and its tag indexes `actions`.
            a.release_due = true;
        }
    });
}

fn now_ms() -> u64 {
    celador_core::ffi::sys::now_ms()
}

impl App {
    pub fn new(mtm: MainThreadMarker, o: Opts, status: bool) -> App {
        let target = Target::new(mtm);
        let menu = ui::new_menu(mtm, "Celador");
        let item = if status { Some(ui::status_item(mtm, &menu, &target)) } else { None };
        let uid = ffi::uid();
        let account = celador_core::ffi::sys::user_name(uid).unwrap_or_else(|| uid.to_string());
        let home = celador_core::ffi::sys::home_of(uid).unwrap_or_else(|| "/".into());
        let level = load_level(&o, &home);
        App {
            mtm,
            o,
            item,
            menu,
            target,
            actions: Vec::new(),
            built: Vec::new(),
            st: None,
            connected: false,
            conn_error: None,
            inventory: None,
            inv_at: None,
            chronic: None,
            claude: Claude::Checking,
            claude_at: None,
            level,
            runs: HashMap::new(),
            notice: None,
            checkup_running: false,
            pending: HashMap::new(),
            next_id: 1,
            menu_open: false,
            icon: String::new(),
            conn: Arc::new(Conn::default()),
            pinger: None,
            account,
            uid,
            home,
            started: false,
            last_seq: 0,
            panel_win: None,
            panel_open: false,
            built_panel: None,
            presses: Vec::new(),
            popup_actions: Vec::new(),
            top: None,
            top_at: None,
            selected: None,
            icons: HashMap::new(),
            closed_at: None,
            now_override: None,
            hero_note: None,
            test_quit_done: false,
            release_due: false,
        }
    }

    pub fn install(app: App) {
        APP.with(|a| *a.borrow_mut() = Some(app));
    }

    /// Start the socket client and the pinger (the live app).
    pub fn start(&mut self) {
        let conn = self.conn.clone();
        let send: crate::ping::SendFn = Arc::new(move |l| {
            conn.send(l);
        });
        let stub = self.o.test_ws_stub.clone();
        let query: crate::ping::QueryFn = Box::new(move |w| {
            if let Some(f) = &stub {
                // Test-only stand-in (dev mode): stops answering while the
                // file exists, like a WindowServer that doesn't reply.
                while std::path::Path::new(f).exists() {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            ffi::windowserver_query(w)
        });
        let p = Pinger::new(query, send, crate::ping::QUERY_TIMEOUT);
        if let Some(it) = &self.item {
            p.window.store(ui::window_number(self.mtm, it), std::sync::atomic::Ordering::Relaxed);
        }
        self.pinger = Some(p);
        self.set_icon();
        let deliver: client::Deliver = Arc::new(|m: Incoming| ffi::on_main(move || with(|a| a.incoming(m))));
        let off = self.o.off_flag();
        let keep_going: Arc<dyn Fn() -> bool + Send + Sync> = {
            let first = std::sync::Mutex::new(!self.o.login);
            Arc::new(move || {
                // Opened by the user: the first connection sends `start`, off or not.
                if std::mem::replace(&mut *first.lock().unwrap(), false) {
                    return true;
                }
                if std::path::Path::new(&off).exists() {
                    // Celador is off: don't wake the daemon; exit cleanly so
                    // launchd leaves the app stopped.
                    ffi::on_main(|| std::process::exit(0));
                    return false;
                }
                true
            })
        };
        client::spawn(self.o.sock.clone(), self.conn.clone(), deliver, keep_going);
        if self.o.test_cycle > 0 {
            // Dev only: open and close the panel and the menu offscreen, as
            // clicks would (every 6 s, after the first state).
            let n = self.o.test_cycle;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(8));
                for _ in 0..n {
                    ffi::on_main(|| with(|a| a.test_open()));
                    std::thread::sleep(Duration::from_secs(3));
                    ffi::on_main(|| with(|a| a.test_close()));
                    std::thread::sleep(Duration::from_secs(3));
                }
            });
        }
    }

    /// Dev only (`--test-cycle`): what a click on the icon and a right-click
    /// do, offscreen: the panel's data and views (drawn into a bitmap, never
    /// a window on screen) and the whole menu, filled.
    fn test_open(&mut self) {
        let parts = std::env::var("CELADOR_TEST_CYCLE_PARTS").unwrap_or_else(|_| "panel,render,menu".into());
        self.panel_open = true;
        self.selected = None;
        self.built_panel = None;
        self.refresh_on_open();
        if parts.contains("panel") {
            self.fetch_top();
        }
        if parts.contains("menu") {
            self.menu_open = true;
            self.rebuild(true);
        }
        if parts.contains("window") {
            // The real panel window, drawn by AppKit, but placed far off
            // every screen: never visible, never key, the app never active.
            let win = self.panel_win.get_or_insert_with(|| PanelWindow::new(self.mtm)).clone();
            win.setFrameOrigin(NSPoint::new(-30000.0, -30000.0));
            self.rebuild_panel();
            win.orderFrontRegardless();
        }
    }

    fn test_close(&mut self) {
        let parts = std::env::var("CELADOR_TEST_CYCLE_PARTS").unwrap_or_else(|_| "panel,render,menu".into());
        if parts.contains("panel") {
            let p = self.panel_model();
            let v = self.panel_view(&p);
            if parts.contains("render") {
                let _ = crate::render::view_png(self.mtm, &v, 2.0);
            }
            drop(v);
        }
        self.menu_open = false;
        // "keepwin": keep the closed window, as builds before
        // card 6b did (to measure what that held).
        let keep = parts.contains("keepwin").then(|| self.panel_win.clone()).flatten();
        self.close_panel();
        if keep.is_some() {
            self.panel_win = keep;
        }
    }

    // ------------------------------------------------------------ socket

    pub fn request(&mut self, cmd: &str, fields: Vec<(&str, J)>, cb: impl FnOnce(&mut App, Result<J, (String, bool)>) + 'static) {
        let id = self.next_id;
        self.next_id += 1;
        if self.conn.send(protocol::request(id, cmd, fields)) {
            self.pending.insert(id, Box::new(cb));
        } else {
            cb(self, Err(("Celador isn't connected".into(), false)));
        }
    }

    fn incoming(&mut self, m: Incoming) {
        match m {
            Incoming::Connected => {
                self.connected = true;
                self.conn_error = None;
                if !self.o.login && !self.started {
                    self.started = true;
                    self.request("start", vec![], |_, _| {});
                }
                self.request("hello", vec![("role", json::s("app"))], |a, r| {
                    if let Err((e, off)) = r {
                        if off {
                            // Celador is off (quit elsewhere): exit 0.
                            std::process::exit(0);
                        }
                        a.conn_error = Some(e);
                    }
                });
                self.request("subscribe", vec![], |a, r| {
                    if let Ok(st) = r {
                        a.set_state(st);
                    }
                });
                if self.claude_at.is_none() {
                    self.check_claude();
                }
            }
            Incoming::Disconnected(why) => {
                let was = self.connected;
                self.connected = false;
                self.conn_error = Some(why);
                for (_, cb) in std::mem::take(&mut self.pending) {
                    cb(self, Err(("the connection to the daemon was lost".into(), false)));
                }
                self.checkup_running = false;
                if was || self.icon != "off" {
                    self.set_icon();
                    self.changed();
                }
            }
            Incoming::Line(v, t) => self.line(v, t),
        }
    }

    fn line(&mut self, v: J, t: Instant) {
        match json::get_str(&v, "type") {
            Some("state") => self.set_state(v),
            Some("ping") => {
                let seq = json::get_u64(&v, "seq").unwrap_or(0);
                let late = t.elapsed().as_millis() as u64;
                // The status item's window (its number is known once it is
                // on screen), for the WindowServer query.
                if let (Some(p), Some(it)) = (&self.pinger, &self.item) {
                    p.window.store(ui::window_number(self.mtm, it), std::sync::atomic::Ordering::Relaxed);
                }
                let out = self.pinger.as_ref().map(|p| p.on_main(seq, late));
                self.last_seq = seq;
                self.test_status(seq, late, out);
                self.release_closed();
            }
            Some("handoff") => self.handoff(v),
            Some("quit") => std::process::exit(0),
            Some(_) => {}
            None => {
                let Some(id) = json::get_u64(&v, "id") else { return };
                let Some(cb) = self.pending.remove(&id) else { return };
                if json::get_bool(&v, "ok") == Some(true) {
                    cb(self, Ok(json::get(&v, "data").cloned().unwrap_or(J::Null)));
                } else {
                    let off = json::get_bool(&v, "off") == Some(true);
                    cb(self, Err((json::get_str(&v, "error").unwrap_or("error").to_string(), off)));
                }
            }
        }
    }

    fn set_state(&mut self, mut st: J) {
        if let J::Object(m) = &mut st {
            m.remove("type");
        }
        let chronic_changed = self.st.as_ref().and_then(|o| json::get(o, "profile")).and_then(|p| json::get_u64(p, "chronic")) != json::get(&st, "profile").and_then(|p| json::get_u64(p, "chronic"));
        self.st = Some(st);
        if chronic_changed && self.chronic.is_some() {
            self.chronic = None;
        }
        self.set_icon();
        self.changed();
        if self.o.test_status.is_some() {
            self.test_status(self.last_seq, 0, None);
        }
        if self.o.test_hero_quit.is_some() && !self.test_quit_done && self.top_at.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            self.fetch_top();
        }
    }

    fn set_icon(&mut self) {
        let icon = model::icon_of(self.st.as_ref(), self.connected).to_string();
        if icon == self.icon {
            return;
        }
        self.icon = icon;
        if let Some(it) = &self.item {
            let tip = match self.icon.as_str() {
                "red" => "Celador: an error is open",
                "yellow" => "Celador: a warning is open",
                "paused" => "Celador is paused",
                "off" => "Celador: the daemon isn't reachable",
                _ => "Celador",
            };
            ui::set_icon(self.mtm, it, &self.icon, tip);
        }
    }

    /// Something the menu shows changed: rebuild now if it is open, else
    /// when it next opens.
    fn changed(&mut self) {
        if self.menu_open {
            self.rebuild(false);
        }
        if self.panel_open {
            if self.top_at.is_none_or(|t| t.elapsed() > TOP_EVERY) {
                self.fetch_top();
            }
            self.rebuild_panel();
        }
    }

    // ------------------------------------------------------------ panel

    fn now(&self) -> u64 {
        self.now_override.unwrap_or_else(now_ms)
    }

    pub fn panel_model(&self) -> Panel {
        let notice = self.notice.as_ref().filter(|(_, t)| t.elapsed() < Duration::from_secs(300)).map(|(n, _)| n.as_str());
        let v = self.view(notice);
        let hero_note = self.hero_note.as_ref().filter(|(_, _, t)| t.elapsed() < Duration::from_secs(300)).map(|(f, n, _)| (f.as_str(), n.as_str()));
        pm::build_panel(&PanelIn { view: &v, top: self.top.as_ref(), selected: self.selected, uid: self.uid, now_ms: self.now(), hero_note })
    }

    fn view<'a>(&'a self, notice: Option<&'a str>) -> View<'a> {
        View {
            state: self.st.as_ref(),
            connected: self.connected,
            conn_error: self.conn_error.as_deref(),
            inventory: self.inventory.as_ref(),
            chronic: self.chronic.as_ref(),
            claude: &self.claude,
            level: self.level,
            runs: &self.runs,
            notice,
            checkup_running: self.checkup_running,
        }
    }

    /// The panel's root view for `p` (its clickable things go to `presses`).
    pub fn panel_view(&mut self, p: &Panel) -> Retained<panel_ui::Canvas> {
        self.presses.clear();
        let icons = &mut self.icons;
        let mut icon = |path: &str| -> Option<Retained<NSImage>> {
            icons
                .entry(path.to_string())
                .or_insert_with(|| std::path::Path::new(path).exists().then(|| crate::render::loaded_icon(&NSWorkspace::sharedWorkspace().iconForFile(&NSString::from_str(path)))))
                .clone()
        };
        panel_ui::build(self.mtm, p, &self.target, &mut self.presses, &mut icon)
    }

    fn toggle_panel(&mut self) {
        if self.panel_open {
            self.close_panel();
        } else if self.closed_at.is_none_or(|t| t.elapsed() > Duration::from_millis(300)) {
            self.open_panel();
        }
    }

    /// Opened by the owner's click: fetch the state, the last hour and the
    /// groups, then show the panel under the status item. It doesn't
    /// activate the app.
    fn open_panel(&mut self) {
        let Some(item) = self.item.clone() else { return };
        self.panel_open = true;
        self.selected = None;
        self.built_panel = None;
        self.refresh_on_open();
        self.fetch_top();
        let win = self.panel_win.get_or_insert_with(|| PanelWindow::new(self.mtm)).clone();
        self.rebuild_panel();
        // Under the status item, inside the screen.
        if let Some(sw) = item.button(self.mtm).and_then(|b| b.window()) {
            let f = sw.frame();
            let h = win.frame().size.height;
            let mut x = f.origin.x + f.size.width / 2.0 - panel_ui::W / 2.0;
            if let Some(vf) = sw.screen().map(|s| s.visibleFrame()) {
                x = x.clamp(vf.origin.x + 6.0, (vf.origin.x + vf.size.width - panel_ui::W - 6.0).max(vf.origin.x + 6.0));
            }
            win.setFrame_display(NSRect::new(NSPoint::new(x, f.origin.y - 4.0 - h), NSSize::new(panel_ui::W, h)), true);
        }
        win.orderFrontRegardless();
        win.makeKeyWindow();
    }

    fn close_panel(&mut self) {
        if !self.panel_open {
            return;
        }
        self.panel_open = false;
        self.closed_at = Some(Instant::now());
        // Nothing of the panel stays while it is closed: not its window
        // (and its backing store), no graph data, no icons, no views. The
        // window is made again at the next open.
        if let Some(w) = self.panel_win.take() {
            w.orderOut(None);
            w.setContentView(None);
        }
        self.built_panel = None;
        self.presses.clear();
        self.top = None;
        self.top_at = None;
        self.selected = None;
        self.icons = HashMap::new();
        // The confirm menus' actions go on the next ping (an item's action
        // is sent after its menu closes).
        self.release_due = true;
    }

    /// The menu and the panel are closed: drop what only they show (the
    /// menu's items, the inventory, the Chronic list, the panel's menus'
    /// actions) and give the freed memory back. Fetched again when either
    /// opens (the inventory answers after a fresh tier pass, ~1 s).
    fn release_closed(&mut self) {
        if !self.release_due || self.menu_open || self.panel_open || POPUP.with(|p| p.get()) {
            return;
        }
        self.release_due = false;
        self.menu.removeAllItems();
        self.actions = Vec::new();
        self.built = Vec::new();
        self.popup_actions = Vec::new();
        self.inventory = None;
        self.inv_at = None;
        self.chronic = None;
        let freed = ffi::release_free_memory();
        if self.o.dev_dir.is_some() {
            eprintln!("Celador: released the closed menu and panel; malloc gave back {} KB", freed / 1024);
        }
    }

    fn rebuild_panel(&mut self) {
        if !self.panel_open {
            return;
        }
        let p = self.panel_model();
        if self.built_panel.as_ref() == Some(&p) {
            return;
        }
        let root = self.panel_view(&p);
        self.built_panel = Some(p);
        let Some(win) = self.panel_win.clone() else { return };
        let h = root.frame().size.height;
        let f = win.frame();
        let top = f.origin.y + f.size.height;
        win.setContentView(Some(&root));
        // Grow or shrink downwards: the top stays under the status item.
        win.setFrame_display(NSRect::new(NSPoint::new(f.origin.x, top - h), NSSize::new(panel_ui::W, h)), true);
    }

    /// The last hour and the live groups (`top`), while the panel is open.
    fn fetch_top(&mut self) {
        if !self.connected {
            return;
        }
        self.top_at = Some(Instant::now());
        self.request("top", vec![("since_s", json::u(3600))], |a, r| {
            if !a.panel_open && a.o.test_hero_quit.is_none() {
                return;
            }
            match r {
                Ok(t) => a.top = Some(t),
                Err((e, _)) => a.note(format!("Couldn't read the last hour: {e}")),
            }
            a.rebuild_panel();
            a.test_hero_quit_try();
        });
    }

    /// What a press in the panel does; a menu to open is returned (opened
    /// by the caller, outside the app's borrow).
    fn panel_press(&mut self, tag: isize) -> Option<Retained<NSMenu>> {
        let nodes = match tag {
            -1 | -2 => {
                let (readings, settings) = pm::header_menus(&self.view(None));
                if tag == -1 {
                    readings
                } else {
                    settings
                }
            }
            t => match self.presses.get(t as usize).cloned()? {
                Press::Do(a) => {
                    self.perform(a);
                    return None;
                }
                Press::Select(m) => {
                    self.selected = Some(m);
                    self.rebuild_panel();
                    return None;
                }
                Press::Menu(n) => n,
            },
        };
        if tag == -1 {
            // The menu's lazy parts, as when the menu opens.
            self.refresh_on_open();
        }
        let m = ui::new_menu(self.mtm, "Celador");
        self.popup_actions.clear();
        ui::fill_with(self.mtm, &m, &nodes, &self.target, &mut self.popup_actions, objc2::sel!(popupAction:));
        Some(m)
    }

    pub fn set_top_for_snapshot(&mut self, top: Option<J>) {
        self.top = top;
    }

    /// A menu filled from `nodes` (snapshot mode).
    pub fn menu_of(&mut self, nodes: &[Node]) -> Retained<NSMenu> {
        let m = ui::new_menu(self.mtm, "Celador");
        ui::fill_with(self.mtm, &m, nodes, &self.target, &mut self.popup_actions, objc2::sel!(popupAction:));
        m
    }

    pub fn header_menus(&self) -> (Vec<Node>, Vec<Node>) {
        pm::header_menus(&self.view(None))
    }

    pub fn view_nodes(&self) -> Vec<Node> {
        let notice = self.notice.as_ref().filter(|(_, t)| t.elapsed() < Duration::from_secs(300)).map(|(n, _)| n.as_str());
        model::build(&self.view(notice))
    }

    pub fn rebuild(&mut self, force: bool) {
        let nodes = self.view_nodes();
        if !force && nodes == self.built {
            return;
        }
        self.actions.clear();
        ui::fill(self.mtm, &self.menu, &nodes, &self.target, &mut self.actions);
        self.built = nodes;
    }

    pub fn menu(&self) -> &NSMenu {
        &self.menu
    }

    /// The menu was opened: fetch the current state, the Chronic list and
    /// (at most every 5 minutes) the inventory. Asked for by the user's click,
    /// never on a timer.
    fn refresh_on_open(&mut self) {
        if !self.connected {
            return;
        }
        self.request("status", vec![], |a, r| {
            if let Ok(st) = r {
                a.set_state(st);
            }
        });
        self.request("chronic", vec![], |a, r| {
            if let Ok(c) = r {
                a.chronic = Some(c);
                a.changed();
            }
        });
        if self.inv_at.is_none_or(|t| t.elapsed() > Duration::from_secs(300)) {
            self.inv_at = Some(Instant::now());
            // Only the rows the menu shows (25 per tier; the counts are
            // whole): the full inventory is ~0.5 MB of JSON on a real Mac.
            self.request("inventory", vec![("per_tier", json::u(model::INVENTORY_ROWS as u64))], |a, r| {
                if let Ok(i) = r {
                    a.inventory = Some(i);
                    a.changed();
                }
            });
        }
        if matches!(self.claude, Claude::Unavailable(_)) && self.claude_at.is_some_and(|t| t.elapsed() > Duration::from_secs(60)) {
            self.check_claude();
        }
    }

    pub fn set_claude(&mut self, c: Claude) {
        self.claude = c;
        self.claude_at = Some(Instant::now());
    }

    pub fn set_extra(&mut self, chronic: Option<J>, inventory: Option<J>) {
        self.chronic = chronic;
        self.inventory = inventory;
    }

    pub fn icon_name(&self) -> String {
        model::icon_of(self.st.as_ref(), self.connected).to_string()
    }

    pub fn set_state_for_snapshot(&mut self, st: J) {
        self.connected = true;
        self.set_state(st);
    }

    // ------------------------------------------------------------ actions

    fn note(&mut self, t: String) {
        self.notice = Some((t, Instant::now()));
        self.changed();
    }

    fn perform(&mut self, a: Action) {
        match a {
            Action::Act { finding, action, arg } => {
                let what = action.clone();
                self.request("act", vec![("finding", json::s(&finding)), ("action", json::s(&action)), ("arg", json::s(&arg))], move |a, r| match r {
                    Ok(d) => {
                        if let Some(h) = json::get(&d, "handoff").filter(|h| !matches!(h, J::Null)).cloned() {
                            a.handoff(h);
                        }
                        let res = json::get_str(&d, "result").or_else(|| json::get_str(&d, "summary")).unwrap_or("done").to_string();
                        a.note(format!("{what}: {res}"));
                    }
                    Err((e, _)) => a.note(format!("Couldn't {what}: {e}")),
                });
            }
            Action::ResumeGroup(g) => self.request("resume_group", vec![("group", json::s(&g))], |a, r| a.result_note("Resume", r)),
            Action::ForceQuitGroup(g) => self.request("force_quit_group", vec![("group", json::s(&g))], |a, r| a.result_note("Force quit", r)),
            Action::ForceQuit { pid, start_us, finding, what } => {
                // The hero's top contributor, one process: the existing
                // `force_quit` (the daemon re-reads it before SIGKILL). The
                // result shows in the hero; then the groups are read again.
                self.hero_note = Some((finding.clone(), format!("Force quitting {what}…"), Instant::now()));
                self.changed();
                self.request("force_quit", vec![("pid", json::i(pid)), ("start_us", json::u(start_us))], move |a, r| {
                    let line = match r {
                        Ok(d) => format!("Force quit {what}: {}", json::get_str(&d, "result").unwrap_or("done")),
                        Err((e, _)) => format!("Couldn't force quit {what}: {e}"),
                    };
                    a.hero_note = Some((finding, line, Instant::now()));
                    if a.panel_open || a.o.test_hero_quit.is_some() {
                        a.fetch_top();
                    }
                    a.changed();
                    a.test_hero_quit_report();
                });
            }
            Action::AskClaude(id) => self.claude_run(&id, &["ask", &id], false),
            Action::FixClaude(id) => self.claude_run(&id, &["ask", &id, "--fix"], true),
            Action::ReviewClaude => self.claude_run("review", &["review"], false),
            Action::Copy(t) => {
                let pb = NSPasteboard::generalPasteboard();
                pb.clearContents();
                // SAFETY: AppKit's string pasteboard type constant.
                pb.setString_forType(&NSString::from_str(&t), unsafe { NSPasteboardTypeString });
                self.note("Copied the details".into());
            }
            Action::Checkup => {
                self.checkup_running = true;
                self.changed();
                self.request("checkup", vec![], |a, r| {
                    a.checkup_running = false;
                    match r {
                        Ok(d) => {
                            let n = json::get_arr(&d, "suggestions").map(|s| s.len()).unwrap_or(0);
                            a.note(format!("Checkup: {} errors, {} warnings, {n} suggestions", json::get_u64(&d, "errors").unwrap_or(0), json::get_u64(&d, "warnings").unwrap_or(0)));
                        }
                        Err((e, _)) => a.note(format!("Checkup failed: {e}")),
                    }
                });
            }
            Action::OpenRecord => self.request("record", vec![("since_s", json::u(1800)), ("format", json::s("md"))], |a, r| a.open_report("record", r)),
            Action::OpenPostmortem => self.request("postmortem", vec![("last", json::b(true))], |a, r| a.open_report("postmortem", r)),
            Action::OpenProfile => self.request("profile", vec![("format", json::s("md"))], |a, r| a.open_report("profile", r)),
            Action::SetLevel(l) => {
                self.level = l;
                save_level(&self.o, &self.home, l);
                self.changed();
            }
            Action::Pause(u) => self.request("pause", vec![("until", json::s(&u))], |a, r| match r {
                Ok(d) => a.note(format!("Paused {}", json::get_str(&d, "label").unwrap_or(""))),
                Err((e, _)) => a.note(format!("Couldn't pause: {e}")),
            }),
            Action::Resume => self.request("resume", vec![], |a, r| a.result_note("Resume", r)),
            Action::Quit => {
                if !self.connected {
                    std::process::exit(0);
                }
                // The daemon resumes what it suspended, writes the off flag,
                // tells every app to exit and exits 0.
                self.request("quit", vec![], |_, _| std::process::exit(0));
            }
        }
    }

    fn result_note(&mut self, what: &str, r: Result<J, (String, bool)>) {
        match r {
            Ok(d) => {
                let res = json::get_str(&d, "result").map(String::from).or_else(|| json::str_list(&d, "results").map(|l| l.join("; "))).unwrap_or_else(|| "done".into());
                self.note(format!("{what}: {res}"));
            }
            Err((e, _)) => self.note(format!("Couldn't {}: {e}", what.to_lowercase())),
        }
    }

    fn reports_dir(&self) -> String {
        match &self.o.dev_dir {
            Some(d) => format!("{d}/reports-{}", self.uid),
            None => format!("{}/Library/Application Support/Celador/reports", self.home),
        }
    }

    fn open_report(&mut self, what: &str, r: Result<J, (String, bool)>) {
        let md = match r {
            Ok(d) => match json::get_str(&d, "markdown") {
                Some(m) => m.to_string(),
                None => return self.note(format!("No {what} yet")),
            },
            Err((e, _)) => return self.note(format!("Couldn't read the {what}: {e}")),
        };
        let dir = self.reports_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = format!("{dir}/{what}-{}.md", celador_core::util::fmt_file_stamp(now_ms()));
        if let Err(e) = std::fs::write(&path, md) {
            return self.note(format!("Couldn't write {path}: {e}"));
        }
        // Opened only on the user's click, in their default app for .md files.
        let url = NSURL::fileURLWithPath(&NSString::from_str(&path));
        if !NSWorkspace::sharedWorkspace().openURL(&url) {
            let _ = std::process::Command::new("/usr/bin/open").arg("-t").arg(&path).spawn();
        }
        self.note(format!("Opened {path}"));
    }

    fn cli(&self) -> std::process::Command {
        let mut c = std::process::Command::new(&self.o.cli);
        if let Some(d) = &self.o.dev_dir {
            c.arg("--dev-dir").arg(d);
        } else if self.o.sock != crate::DEFAULT_SOCK {
            c.arg("--socket").arg(&self.o.sock);
        }
        c
    }

    /// Does this account have a usable `claude`? (`celador ask --available`,
    /// at most 10 s, off the main thread.)
    fn check_claude(&mut self) {
        self.claude_at = Some(Instant::now());
        let mut c = self.cli();
        c.args(["ask", "--available"]).stdin(std::process::Stdio::null());
        std::thread::spawn(move || {
            let r = c.output();
            let res = match r {
                Ok(o) if o.status.success() => Claude::Available,
                Ok(o) => {
                    let e = String::from_utf8_lossy(&o.stderr).to_string();
                    let why = e.lines().last().unwrap_or("").split("unavailable: ").nth(1).unwrap_or(e.trim()).trim().to_string();
                    Claude::Unavailable(if why.is_empty() { format!("celador ask --available exited {}", o.status) } else { why })
                }
                Err(e) => Claude::Unavailable(format!("can't run celador: {e}")),
            };
            ffi::on_main(move || {
                with(|a| {
                    a.claude = res;
                    a.changed();
                })
            });
        });
    }

    /// Ask, Fix or Review with Claude: the CLI runs it as this account
    /// (bundle, read-only tools for Ask, the verdict and note handed to the
    /// daemon). The result shows on the finding.
    fn claude_run(&mut self, key: &str, args: &[&str], fix: bool) {
        if self.runs.get(key).is_some_and(|r| r.done.is_none()) {
            return;
        }
        self.runs.insert(key.to_string(), Run { fix, started_ms: now_ms(), done: None });
        self.changed();
        let mut c = self.cli();
        c.args(args).stdin(std::process::Stdio::null());
        let key = key.to_string();
        std::thread::spawn(move || {
            let r = c.output();
            let (done, unavailable) = match r {
                Ok(o) if o.status.success() => {
                    let out = String::from_utf8_lossy(&o.stdout);
                    let first = out.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("done").to_string();
                    (Ok(first), None)
                }
                Ok(o) => {
                    let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    let last = e.lines().last().unwrap_or("").trim_start_matches("celador: ").to_string();
                    let code = o.status.code().unwrap_or(-1);
                    let why = match code {
                        6 => format!("Celador's check still fires ({last})"),
                        _ if last.is_empty() => format!("exit {code}"),
                        _ => last.clone(),
                    };
                    (Err(why), if code == 5 { Some(last) } else { None })
                }
                Err(e) => (Err(format!("can't run celador: {e}")), None),
            };
            ffi::on_main(move || {
                with(|a| {
                    if let Some(u) = unavailable {
                        a.claude = Claude::Unavailable(u.split("unavailable: ").nth(1).unwrap_or(&u).to_string());
                    }
                    if let Some(r) = a.runs.get_mut(&key) {
                        r.done = Some(done);
                    }
                    a.changed();
                })
            });
        });
    }

    /// An approved leftover handed to this account: run `tidy paths add` as
    /// this user (never anything else), then report with `handoff_done`.
    fn handoff(&mut self, h: J) {
        let fid = json::get_str(&h, "finding").unwrap_or("").to_string();
        if !celador_core::housekeeping::approvals::handoff_is_for(&h, self.uid, &self.account) {
            let to = json::get_str(&h, "account").map(str::to_string).or_else(|| json::get_u64(&h, "owner").map(|u| format!("uid {u}"))).unwrap_or_else(|| "an unnamed account".into());
            self.note(format!("Refused a Tidy handoff for {to} (this is {})", self.account));
            return;
        }
        let calls = celador_core::housekeeping::tidy::calls_of(&h);
        let (uid, home) = (self.uid, self.home.clone());
        std::thread::spawn(move || {
            use celador_core::housekeeping::tidy;
            let path = std::env::var("PATH").unwrap_or_default();
            let (ok, text) = tidy::run_calls(tidy::find_tidy(uid, Some(&home), &path), &calls);
            ffi::on_main(move || {
                with(|a| {
                    a.request("handoff_done", vec![("finding", json::s(&fid)), ("ok", json::b(ok)), ("output", json::s(&text))], move |a, r| {
                        let res = match r {
                            Ok(d) => json::get_str(&d, "result").unwrap_or("reported").to_string(),
                            Err((e, _)) => format!("the daemon didn't take the report: {e}"),
                        };
                        a.note(format!("Tidy: {}; {res}", if ok { "added" } else { "failed" }));
                    });
                })
            });
        });
    }

    /// Dev only (`--test-hero-quit FILE`): once the panel's model (built as
    /// when it opens, never shown) offers the hero's "Force quit <group>…",
    /// perform its first confirm row through `perform`, as a click on it
    /// would. The report follows in FILE.
    fn test_hero_quit_try(&mut self) {
        if self.o.test_hero_quit.is_none() || self.test_quit_done {
            return;
        }
        let p = self.panel_model();
        let row = p.buttons.first().filter(|b| b.title.starts_with("Force quit")).and_then(|b| match &b.press {
            Some(Press::Menu(rows)) => rows.iter().find_map(|n| n.item().and_then(|i| i.action.clone())),
            _ => None,
        });
        self.test_hero_quit_report();
        if let Some(a @ Action::ForceQuit { .. }) = row {
            self.test_quit_done = true;
            self.perform(a);
            self.test_hero_quit_report();
        }
    }

    /// Dev only: the hero's buttons, the first one's confirm rows, the hero
    /// body and the small lines, as JSON in the `--test-hero-quit` file.
    fn test_hero_quit_report(&self) {
        let Some(f) = &self.o.test_hero_quit else { return };
        let p = self.panel_model();
        let strs = |v: &[String]| json::arr(v.iter().map(|x| json::s(x)).collect());
        let rows: Vec<J> = match p.buttons.first().and_then(|b| b.press.as_ref()) {
            Some(Press::Menu(rows)) => rows
                .iter()
                .map(|n| {
                    let fq = match n.item().and_then(|i| i.action.as_ref()) {
                        Some(Action::ForceQuit { pid, start_us, .. }) => json::obj(vec![("pid", json::i(*pid)), ("start_us", json::u(*start_us))]),
                        _ => J::Null,
                    };
                    json::obj(vec![("title", json::s(n.title())), ("force_quit", fq)])
                })
                .collect(),
            _ => vec![],
        };
        let j = json::obj(vec![
            ("t_ms", json::u(now_ms())),
            ("headline", json::s(&p.headline)),
            ("hero_finding", p.hero.finding.as_deref().map(json::s).unwrap_or(J::Null)),
            ("buttons", strs(&p.buttons.iter().map(|b| b.title.clone()).collect::<Vec<_>>())),
            ("rows", json::arr(rows)),
            ("performed", json::b(self.test_quit_done)),
            ("hero_body", strs(&p.hero.body)),
            ("lines", strs(&p.lines)),
        ]);
        let _ = std::fs::write(f, format!("{}\n", json::to_string(&j)));
    }

    /// Dev only: what the main thread did with each ping (live test 15).
    fn test_status(&self, seq: u64, late: u64, out: Option<Outcome>) {
        let Some(f) = &self.o.test_status else { return };
        let Some(p) = &self.pinger else { return };
        let st = p.stats();
        let (outcome, stuck) = match out {
            Some(Outcome::Started) => ("query started", 0),
            Some(Outcome::Stuck(ms)) => ("not answered: the WindowServer query is still out", ms),
            None => ("state push", 0),
        };
        let j = json::obj(vec![
            ("t_ms", json::u(now_ms())),
            ("seq", json::u(seq)),
            ("main_late_ms", json::u(late)),
            ("outcome", json::s(outcome)),
            ("stuck_ms", json::u(stuck)),
            ("pings", json::u(st.pings)),
            ("pongs", json::u(st.pongs)),
            ("skipped_stuck", json::u(st.skipped_stuck)),
            ("late_answers", json::u(st.late_answers)),
            ("queries_started", json::u(p.queries_started())),
            ("last_query_us", json::u(st.last_query_us)),
            ("max_query_us", json::u(st.max_query_us)),
            ("appkit_window", json::i(p.window.load(std::sync::atomic::Ordering::Relaxed))),
            ("window", json::u(ffi::OWN_WINDOW.load(std::sync::atomic::Ordering::Relaxed) as u64)),
            ("last_count", json::i(ffi::LAST_COUNT.load(std::sync::atomic::Ordering::Relaxed))),
            ("icon", json::s(&self.icon)),
            ("connected", json::b(self.connected)),
            ("open_findings", json::u(self.st.as_ref().and_then(|s| json::get_arr(s, "open")).map(|a| a.len() as u64).unwrap_or(0))),
            ("pid", json::u(std::process::id() as u64)),
        ]);
        let _ = std::fs::write(f, format!("{}\n", json::to_string(&j)));
    }
}

fn level_file(o: &Opts, home: &str) -> String {
    match &o.dev_dir {
        Some(d) => format!("{d}/app-{}.json", ffi::uid()),
        None => format!("{home}/Library/Application Support/Celador/app.json"),
    }
}

fn load_level(o: &Opts, home: &str) -> Level {
    std::fs::read_to_string(level_file(o, home)).ok().and_then(|t| json::parse(&t).ok()).and_then(|v| json::get_str(&v, "level").and_then(Level::parse)).unwrap_or(Level::Warning)
}

fn save_level(o: &Opts, home: &str, l: Level) {
    let f = level_file(o, home);
    if let Some(d) = std::path::Path::new(&f).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&f, json::to_string(&json::obj(vec![("level", json::s(l.name()))])));
}
