//! Celador.app, the menu bar app (SPEC "Menu bar app").
//!
//!   Celador [--login] [--dev-dir DIR | --socket PATH] [--cli PATH]
//!   Celador --snapshot OUTDIR [--prefix NAME] [--dev-dir DIR | --state FILE]
//!   Celador --render-icon OUT.png [--size PX]
//!   Celador --dev-dir DIR --test-hero-quit OUT.json   (dev test: no status item)
//!
//! `--login` is how the LaunchAgent starts it: if Celador is off (the off
//! flag in the data folder), it exits 0 without touching the socket, so it
//! doesn't wake the daemon. Opened by the user (no `--login`), it sends `start`.
//! `--snapshot` renders the icon, the menu, the panel and the panel's two
//! header menus offscreen to PNGs and exits (no status item, nothing on
//! screen, no focus). With `--state FIXTURE` it renders a fixture
//! (crates/app/fixtures/panel-*.json) instead of the daemon's state.
mod app;
mod client;
mod ffi;
mod model;
mod panel_ui;
mod ping;
mod render;
mod ui;

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

pub const DEFAULT_SOCK: &str = "/var/run/celador.sock";
pub const INSTALLED_DIR: &str = "/Library/Application Support/Celador";
pub const INSTALLED_CLI: &str = "/usr/local/bin/celador";

#[derive(Clone, Default)]
pub struct Opts {
    pub login: bool,
    pub dev_dir: Option<String>,
    pub sock: String,
    pub data_dir: String,
    pub cli: String,
    pub snapshot: Option<String>,
    pub prefix: String,
    pub state_file: Option<String>,
    pub render_icon: Option<String>,
    pub size: f64,
    pub test_ws_stub: Option<String>,
    pub test_status: Option<String>,
    pub test_hero_quit: Option<String>,
    /// Dev only: open and close the panel and the menu offscreen this many
    /// times (the memory budget measurement; nothing is shown).
    pub test_cycle: u32,
}

impl Opts {
    pub fn off_flag(&self) -> String {
        format!("{}/off", self.data_dir)
    }
}

fn die(m: &str) -> ! {
    eprintln!("Celador: {m}");
    std::process::exit(2)
}

fn parse() -> Opts {
    let mut o = Opts { sock: std::env::var("CELADOR_SOCK").unwrap_or_else(|_| DEFAULT_SOCK.into()), data_dir: INSTALLED_DIR.into(), size: 1024.0, ..Default::default() };
    let mut cli = None;
    let mut it = std::env::args().skip(1);
    let need = |it: &mut std::iter::Skip<std::env::Args>, what: &str| it.next().unwrap_or_else(|| die(&format!("{what} needs a value")));
    while let Some(a) = it.next() {
        match a.as_str() {
            "--login" => o.login = true,
            "--dev-dir" => {
                let d = need(&mut it, "--dev-dir");
                o.sock = format!("{d}/celador.sock");
                o.data_dir = d.clone();
                o.dev_dir = Some(d);
            }
            "--socket" => o.sock = need(&mut it, "--socket"),
            "--cli" => cli = Some(need(&mut it, "--cli")),
            "--snapshot" => o.snapshot = Some(need(&mut it, "--snapshot")),
            "--prefix" => o.prefix = need(&mut it, "--prefix"),
            "--state" => o.state_file = Some(need(&mut it, "--state")),
            "--render-icon" => o.render_icon = Some(need(&mut it, "--render-icon")),
            "--size" => o.size = need(&mut it, "--size").parse().unwrap_or_else(|_| die("--size: a number")),
            "--test-ws-stub" => o.test_ws_stub = Some(need(&mut it, "--test-ws-stub")),
            "--test-status" => o.test_status = Some(need(&mut it, "--test-status")),
            "--test-hero-quit" => o.test_hero_quit = Some(need(&mut it, "--test-hero-quit")),
            "--test-cycle" => o.test_cycle = need(&mut it, "--test-cycle").parse().unwrap_or_else(|_| die("--test-cycle: a number")),
            "--version" => {
                println!("Celador.app {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0)
            }
            "-psn_0" => {}
            x if x.starts_with("-psn_") => {} // LaunchServices' process serial number
            x => die(&format!("unknown argument {x}")),
        }
    }
    if (o.test_ws_stub.is_some() || o.test_status.is_some() || o.test_hero_quit.is_some() || o.test_cycle > 0) && o.dev_dir.is_none() {
        die("--test-ws-stub, --test-status, --test-hero-quit and --test-cycle are for dev mode (--dev-dir) only");
    }
    // The CLI that runs Ask/Fix/Review with Claude: --cli, else a `celador`
    // next to this binary (target/release in dev), else the installed one.
    o.cli = cli.unwrap_or_else(|| {
        let exe = std::env::current_exe().ok();
        let sib = exe.as_ref().and_then(|e| sibling_cli(e));
        sib.map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| INSTALLED_CLI.into())
    });
    o
}

/// A `celador` CLI next to this binary (target/release in dev), unless that
/// is this binary itself: on a case-insensitive volume the bundle's
/// `Contents/MacOS/Celador` answers to `celador` too, and the app would run
/// itself ("unknown argument ask").
fn sibling_cli(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let sib = exe.parent()?.join("celador");
    let (a, b) = (std::fs::metadata(&sib).ok()?, std::fs::metadata(exe).ok()?);
    (a.is_file() && (a.dev(), a.ino()) != (b.dev(), b.ino())).then_some(sib)
}

fn lock_path(o: &Opts) -> String {
    let uid = ffi::uid();
    match &o.dev_dir {
        Some(d) => format!("{d}/app-{uid}.lock"),
        None => {
            let home = celador_core::ffi::sys::home_of(uid).unwrap_or_else(|| "/tmp".into());
            let d = format!("{home}/Library/Application Support/Celador");
            let _ = std::fs::create_dir_all(&d);
            format!("{d}/app.lock")
        }
    }
}

/// One request and its reply, synchronously (snapshot mode and the second
/// instance's `start`).
fn call(sock: &str, cmd: &str, fields: Vec<(&str, celador_core::json::J)>) -> Result<celador_core::json::J, String> {
    use celador_core::json;
    use std::io::{BufRead, BufReader, Write};
    let mut s = std::os::unix::net::UnixStream::connect(sock).map_err(|e| format!("no daemon at {sock}: {e}"))?;
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(60)));
    writeln!(s, "{}", celador_core::protocol::request(1, cmd, fields)).map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).map_err(|e| e.to_string())? == 0 {
            return Err("the daemon closed the connection".into());
        }
        let Ok(v) = json::parse(l.trim()) else { continue };
        if json::get_str(&v, "type").is_some() {
            continue;
        }
        return if json::get_bool(&v, "ok") == Some(true) { Ok(json::get(&v, "data").cloned().unwrap_or(json::J::Null)) } else { Err(json::get_str(&v, "error").unwrap_or("error").into()) };
    }
}

fn write(path: &str, bytes: &[u8]) {
    if bytes.is_empty() {
        die(&format!("rendering {path} produced nothing"));
    }
    std::fs::write(path, bytes).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    println!("{path}");
}

/// Render the icon for the current state and the menu (top level, and with
/// every submenu expanded) to PNGs.
fn snapshot(mtm: MainThreadMarker, o: Opts) {
    use celador_core::json;
    let out = o.snapshot.clone().unwrap();
    std::fs::create_dir_all(&out).unwrap_or_else(|e| die(&format!("{out}: {e}")));
    let mut a = app::App::new(mtm, o.clone(), false);
    if let Some(f) = &o.state_file {
        // A fixture: {"state", "top", "now_ms", "claude"} (crates/app/fixtures),
        // or a bare state object.
        let t = std::fs::read_to_string(f).unwrap_or_else(|e| die(&format!("{f}: {e}")));
        let v = json::parse(&t).unwrap_or_else(|e| die(&format!("{f}: {e}")));
        let st = json::get(&v, "state").cloned().unwrap_or_else(|| v.clone());
        a.set_state_for_snapshot(st);
        a.set_top_for_snapshot(json::get(&v, "top").cloned());
        a.now_override = json::get_u64(&v, "now_ms");
        a.set_claude(match json::get_str(&v, "claude") {
            Some(c) if c.starts_with("unavailable: ") => model::Claude::Unavailable(c["unavailable: ".len()..].to_string()),
            _ => model::Claude::Available,
        });
    } else {
        let st = call(&o.sock, "status", vec![]).unwrap_or_else(|e| die(&e));
        a.set_state_for_snapshot(st);
        // Chronic and the inventory, as the menu fetches them when it opens.
        let chronic = call(&o.sock, "chronic", vec![]).ok();
        let inv = call(&o.sock, "inventory", vec![("per_tier", json::u(model::INVENTORY_ROWS as u64))]).ok();
        a.set_extra(chronic, inv);
        // The last hour and the live groups, as the panel fetches them when
        // it opens.
        a.set_top_for_snapshot(call(&o.sock, "top", vec![("since_s", json::u(3600))]).ok());
        let mut c = std::process::Command::new(&o.cli);
        if let Some(d) = &o.dev_dir {
            c.arg("--dev-dir").arg(d);
        }
        let r = c.args(["ask", "--available"]).output();
        a.set_claude(match r {
            Ok(x) if x.status.success() => model::Claude::Available,
            Ok(x) => {
                let e = String::from_utf8_lossy(&x.stderr).to_string();
                model::Claude::Unavailable(e.lines().last().unwrap_or("").split("unavailable: ").nth(1).unwrap_or(e.trim()).trim().to_string())
            }
            Err(e) => model::Claude::Unavailable(format!("can't run celador: {e}")),
        });
    }
    a.rebuild(true);
    let icon = a.icon_name();
    let p = &o.prefix;
    write(&format!("{out}/{p}icon-{icon}.png"), &render::icon_png(&icon));
    write(&format!("{out}/{p}menu.png"), &render::menu_png(a.menu(), false, 2.0));
    write(&format!("{out}/{p}menu-full.png"), &render::menu_png(a.menu(), true, 1.0));
    // The panel, as it opens (light appearance), and the two menus behind
    // its header.
    let model = a.panel_model();
    let view = a.panel_view(&model);
    write(&format!("{out}/{p}panel.png"), &render::view_png(mtm, &view, 2.0));
    // The hero's first button's confirmation (Force quit …), when it has one.
    if let Some(model::panel::Press::Menu(rows)) = model.buttons.first().and_then(|b| b.press.as_ref()) {
        let m = a.menu_of(rows);
        write(&format!("{out}/{p}panel-confirm.png"), &render::menu_png(&m, false, 2.0));
    }
    let (readings, settings) = a.header_menus();
    let m = a.menu_of(&readings);
    write(&format!("{out}/{p}panel-readings.png"), &render::menu_png(&m, false, 2.0));
    let m = a.menu_of(&settings);
    write(&format!("{out}/{p}panel-settings.png"), &render::menu_png(&m, true, 2.0));
}

fn main() {
    let o = parse();
    let Some(mtm) = MainThreadMarker::new() else { die("must start on the main thread") };
    if let Some(out) = &o.render_icon {
        let _ = NSApplication::sharedApplication(mtm);
        write(out, &render::app_icon_png(o.size));
        return;
    }
    if o.snapshot.is_some() {
        // No Dock icon, no menu bar, never active.
        let ns = NSApplication::sharedApplication(mtm);
        ns.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
        snapshot(mtm, o);
        return;
    }
    // At login, a Celador that is off stays off: exit 0 before the socket.
    if o.login && std::path::Path::new(&o.off_flag()).exists() {
        std::process::exit(0);
    }
    // One app per account. A second one opened by the user just sends `start`.
    if !ffi::lock_file(&lock_path(&o)) {
        if !o.login {
            let _ = call(&o.sock, "start", vec![]);
        }
        std::process::exit(0);
    }
    let ns = NSApplication::sharedApplication(mtm);
    // An accessory: no Dock icon and never the active app (LSUIElement in the
    // bundle says the same). Nothing here ever calls activate.
    ns.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    // The hero force-quit test runs headless: no status item on screen.
    let status = o.test_hero_quit.is_none();
    let mut a = app::App::new(mtm, o, status);
    a.rebuild(true);
    app::App::install(a);
    app::with(|a| a.start());
    ns.run();
}

#[cfg(test)]
mod cli_tests {
    #[test]
    fn the_app_never_takes_itself_for_the_cli() {
        let d = std::env::temp_dir().join(format!("celador-cli-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let app = d.join("Celador");
        std::fs::write(&app, b"app").unwrap();
        let sib = super::sibling_cli(&app);
        // Case-insensitive (the default on macOS): "celador" is the app itself.
        // Case-sensitive: there is no "celador" at all. Neither is a CLI.
        assert!(sib.is_none(), "{sib:?}");
        // A separate file named celador next to it is.
        let dev = d.join("sub");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("celador-app"), b"app").unwrap();
        std::fs::write(dev.join("celador"), b"cli").unwrap();
        assert_eq!(super::sibling_cli(&dev.join("celador-app")), Some(dev.join("celador")));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
