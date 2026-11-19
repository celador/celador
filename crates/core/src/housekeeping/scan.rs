//! The housekeeping pass's reads, run on the daemon's helper thread at
//! background QoS with a deadline: installed apps (and their nested
//! helpers and extensions), Homebrew packages, each account's ~/Library
//! folders, sizes of the candidates only, Spotlight's last-opened dates and
//! a Spotlight search for candidate bundle ids anywhere on disk. Every
//! subprocess is a fixed program with fixed arguments and a timeout. Also
//! the re-checks made right before an approved action.

use super::*;
use crate::ffi::sys;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run a fixed program with fixed arguments and a timeout, reading its
/// output while it runs (a child writing more than a pipe buffer would
/// otherwise block until the timeout). Output past `cap` is read and
/// dropped. (result, timed out)
pub fn run_capped(program: &str, args: &[String], timeout: Duration, cap: usize) -> (Result<String, String>, bool) {
    let mut child = match Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => return (Err(format!("{program}: {e}")), false),
    };
    let reader = |mut r: Box<dyn Read + Send>, cap: usize| {
        std::thread::Builder::new().stack_size(64 * 1024).spawn(move || {
            let mut keep = Vec::new();
            let mut b = [0u8; 16384];
            loop {
                match r.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if keep.len() < cap {
                            let take = n.min(cap - keep.len());
                            keep.extend_from_slice(&b[..take]);
                        }
                    }
                }
            }
            keep
        })
    };
    let ho = child.stdout.take().and_then(|o| reader(Box::new(o), cap).ok());
    let he = child.stderr.take().and_then(|e| reader(Box::new(e), 64 * 1024).ok());
    let t0 = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if t0.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break None;
            }
            Err(_) => break None,
        }
    };
    let out = ho.and_then(|h| h.join().ok()).unwrap_or_default();
    let err = he.and_then(|h| h.join().ok()).unwrap_or_default();
    match status {
        _ if timed_out => (Err(format!("{program} timed out after {} s", timeout.as_secs())), true),
        Some(st) if st.success() => (Ok(String::from_utf8_lossy(&out).into_owned()), false),
        Some(st) => (Err(format!("{} {}: {} ({st})", program, args.join(" ").chars().take(200).collect::<String>(), String::from_utf8_lossy(&err).trim())), false),
        None => (Err(format!("{program}: couldn't wait for it")), false),
    }
}

// ---------------------------------------------------------------- inputs and outputs

#[derive(Clone, Debug, Default)]
pub struct ScanInput {
    pub now_ms: u64,
    /// Where apps are installed (each, and one level of folders inside).
    pub app_dirs: Vec<String>,
    /// (owning account, its ~/Library)
    pub libraries: Vec<(u32, String)>,
    pub running_paths: Vec<String>,
    pub running_names: Vec<String>,
    pub running_teams: Vec<String>,
    pub labels: Vec<String>,
    pub brew_dirs: Vec<String>,
    pub min_bytes: u64,
    pub unused_days: u64,
    /// Dev: last-used dates from a fixture instead of Spotlight.
    pub dev_use: Option<String>,
    /// Read last-opened dates with mdls (off in unit tests).
    pub mdls: bool,
    /// Search the disk for candidate ids with mdfind (off: uncertain).
    pub spotlight: bool,
    /// Tests: Spotlight's answer, instead of running mdfind.
    pub spot_fixture: Option<HashMap<String, String>>,
    pub deadline_s: u64,
    /// Verdicts on paths: (path, value, who).
    pub path_verdicts: Vec<(String, crate::verdict::Value, String)>,
    /// Folder names (e.g. "MyTool") that a system program has: macOS's.
    pub system_names: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub wall_ms: u64,
    pub cpu_ms: u64,
    pub child_cpu_ms: u64,
    pub entries: u64,
    pub folders: u32,
    pub candidates: u32,
    pub capped: bool,
    pub spotlight: String,
    pub apps: u32,
    pub known_ids: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ScanOut {
    pub apps: Vec<AppRec>,
    pub leftovers: Vec<Suggestion>,
    pub unused: Vec<Suggestion>,
    pub last_use_unknown: Vec<String>,
    pub not_readable: Vec<String>,
    pub stats: Stats,
}

/// Walk limits for one pass.
pub struct Budget {
    pub entries: u64,
    pub until: Instant,
    pub capped: bool,
}

impl Budget {
    fn spend(&mut self) -> bool {
        if self.entries == 0 || Instant::now() >= self.until {
            self.capped = true;
            return false;
        }
        self.entries -= 1;
        true
    }
}

/// Bytes on disk under `path` (st_blocks), never following symlinks or
/// crossing to another volume. (size, complete)
pub fn tree_size(path: &str, b: &mut Budget) -> (Option<u64>, bool) {
    let Ok(m) = std::fs::symlink_metadata(path) else { return (None, false) };
    let dev = m.dev();
    let mut total = m.blocks() * 512;
    if !m.is_dir() {
        return (Some(total), true);
    }
    let mut complete = true;
    let mut stack = vec![path.to_string()];
    let mut readable_root = true;
    let mut first = true;
    while let Some(d) = stack.pop() {
        let rd = match std::fs::read_dir(&d) {
            Ok(r) => r,
            Err(_) => {
                if first {
                    readable_root = false;
                }
                complete = false;
                first = false;
                continue;
            }
        };
        first = false;
        for e in rd.flatten() {
            if !b.spend() {
                return (Some(total), false);
            }
            let Ok(em) = e.metadata() else {
                complete = false;
                continue;
            };
            total += em.blocks() * 512;
            if em.is_dir() && !em.file_type().is_symlink() && em.dev() == dev {
                stack.push(e.path().to_string_lossy().into_owned());
            }
        }
    }
    if !readable_root {
        return (None, false);
    }
    (Some(total), complete)
}

// ---------------------------------------------------------------- apps

fn info(app: &str) -> Option<crate::plist::PV> {
    crate::plist::read(&format!("{app}/Contents/Info.plist")).or_else(|| crate::plist::read(&format!("{app}/Info.plist")))
}

fn pv_str(pv: &crate::plist::PV, k: &str) -> Option<String> {
    pv.get(k).and_then(|v| v.as_str()).map(String::from).filter(|s| !s.is_empty())
}

/// Nested bundles an app carries: helpers, login items, extensions, XPC
/// services, system extensions (bounded).
fn nested_ids(app: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs: Vec<String> = ["Contents/Library/LoginItems", "Contents/PlugIns", "Contents/XPCServices", "Contents/Frameworks", "Contents/Helpers", "Contents/MacOS", "Contents/Library/LaunchServices", "Contents/Library/SystemExtensions", "Contents/Library/Spotlight", "Contents/Library/QuickLook", "Contents/Extensions"]
        .iter()
        .map(|d| format!("{app}/{d}"))
        .collect();
    let mut seen = 0;
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > 400 || out.len() > 120 {
                return out;
            }
            let n = e.file_name().to_string_lossy().into_owned();
            let bundle = [".app", ".appex", ".xpc", ".systemextension", ".bundle", ".mdimporter", ".qlgenerator", ".framework"].iter().any(|x| n.ends_with(x));
            if !bundle {
                continue;
            }
            let p = format!("{d}/{n}");
            if let Some(pv) = info(&p).or_else(|| crate::plist::read(&format!("{p}/Resources/Info.plist"))) {
                if let Some(id) = pv_str(&pv, "CFBundleIdentifier") {
                    out.push(id);
                }
            }
            if !n.ends_with(".framework") && dirs.len() < 64 {
                for sub in ["Contents/PlugIns", "Contents/XPCServices", "Contents/Library/LoginItems"] {
                    dirs.push(format!("{p}/{sub}"));
                }
            }
        }
    }
    out
}

/// Every .app in the app folders (and one level of folders inside them).
pub fn list_apps(dirs: &[String]) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with('.') {
                continue;
            }
            let p = format!("{d}/{n}");
            let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
            if !m.is_dir() {
                continue;
            }
            if n.ends_with(".app") {
                v.push((p, d.clone()));
            } else if let Ok(rd2) = std::fs::read_dir(&p) {
                for e2 in rd2.flatten() {
                    let n2 = e2.file_name().to_string_lossy().into_owned();
                    if n2.ends_with(".app") {
                        v.push((format!("{p}/{n2}"), d.clone()));
                    }
                }
            }
            if v.len() > 1500 {
                return v;
            }
        }
    }
    v
}

/// Read one installed app.
pub fn read_app(path: &str, root: &str) -> AppRec {
    let mut a = AppRec { path: path.to_string(), root: root.to_string(), ..Default::default() };
    if let Ok(m) = std::fs::symlink_metadata(path) {
        a.owner = m.uid();
        a.dev = m.dev();
        a.ino = m.ino();
    }
    if let Some(pv) = info(path) {
        a.id = pv_str(&pv, "CFBundleIdentifier").unwrap_or_default();
        a.name = pv_str(&pv, "CFBundleDisplayName").or_else(|| pv_str(&pv, "CFBundleName")).unwrap_or_default();
        if let Some(exe) = pv_str(&pv, "CFBundleExecutable") {
            a.team = crate::macho::team_id(&format!("{path}/Contents/MacOS/{exe}")).unwrap_or_default();
            if a.name.is_empty() {
                a.name = exe;
            }
        }
    }
    a.nested = nested_ids(path);
    a
}

pub fn scan_apps(dirs: &[String]) -> Vec<AppRec> {
    list_apps(dirs).into_iter().map(|(p, root)| read_app(&p, &root)).collect()
}

/// Homebrew formulae and casks, by folder name.
pub fn brew_names(dirs: &[String]) -> HashSet<String> {
    let mut s = HashSet::new();
    for d in dirs {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let n = norm(&e.file_name().to_string_lossy());
                if n.len() >= 2 {
                    s.insert(n);
                }
            }
        }
    }
    s
}

pub const BREW_DIRS: &[&str] = &["/opt/homebrew/Cellar", "/opt/homebrew/Caskroom", "/usr/local/Cellar", "/usr/local/Caskroom"];

/// Everything still here: installed apps, running programs, launchd jobs,
/// Homebrew.
pub fn known(apps: &[AppRec], inp: &ScanInput) -> Known {
    let mut k = Known::default();
    for a in apps {
        let what = a.path.clone();
        k.add_id(&a.id, &what);
        for n in &a.nested {
            k.add_id(n, &what);
        }
        k.add_name(&a.name, &what);
        k.add_name(crate::util::basename(&a.path).trim_end_matches(".app"), &what);
        k.add_team(&a.team, &what);
    }
    let mut seen = HashSet::new();
    for p in &inp.running_paths {
        if let Some(app) = crate::tier::files::outer_app(p) {
            if seen.insert(app.clone()) {
                if let Some(pv) = info(&app) {
                    let what = format!("running: {app}");
                    if let Some(id) = pv_str(&pv, "CFBundleIdentifier") {
                        k.add_id(&id, &what);
                    }
                    if let Some(n) = pv_str(&pv, "CFBundleName") {
                        k.add_name(&n, &what);
                    }
                }
            }
        }
        k.add_name(crate::util::basename(p), &format!("running: {p}"));
    }
    for n in &inp.running_names {
        k.add_name(n, &format!("running: {n}"));
    }
    for t in &inp.running_teams {
        k.add_team(t, "a running program");
    }
    k.labels = inp.labels.iter().map(|l| l.to_ascii_lowercase()).collect();
    for l in &inp.labels {
        k.add_id(l, &format!("launchd job {l}"));
    }
    k.brew = brew_names(&inp.brew_dirs);
    k
}

/// The bundle id a container's metadata names (UUID-named containers).
fn container_id(path: &str) -> Option<String> {
    let pv = crate::plist::read(&format!("{path}/.com.apple.containermanagerd.metadata.plist"))?;
    pv_str(&pv, "MCMMetadataIdentifier")
}

/// mdfind for app bundles with these ids, anywhere Spotlight indexes
/// (Trash and the ~/Library folders being judged left out). id → path.
pub fn spotlight_find(ids: &[String], skip_prefixes: &[String], timeout: Duration) -> Result<HashMap<String, String>, String> {
    let mut found = HashMap::new();
    for chunk in ids.chunks(40) {
        let q = chunk.iter().map(|id| format!("kMDItemCFBundleIdentifier == \"{}\"c", id.replace(['"', '\\'], ""))).collect::<Vec<_>>().join(" || ");
        let (r, _) = run_capped("/usr/bin/mdfind", &["-0".into(), q], timeout, 1 << 20);
        let out = r?;
        for p in out.split('\0').filter(|p| !p.is_empty()) {
            if p.contains("/.Trash/") || p.contains("/.Trashes/") || skip_prefixes.iter().any(|s| p.starts_with(s.as_str())) {
                continue;
            }
            if let Some(id) = info(p).and_then(|pv| pv_str(&pv, "CFBundleIdentifier")) {
                found.entry(id.to_ascii_lowercase()).or_insert_with(|| p.to_string());
            }
        }
    }
    Ok(found)
}

/// mdls last-used dates for these apps (None: unknown).
pub fn last_used(apps: &[String], timeout: Duration) -> Result<Vec<Option<u64>>, String> {
    let mut out = Vec::with_capacity(apps.len());
    for chunk in apps.chunks(200) {
        let mut args: Vec<String> = ["-raw", "-nullMarker", "(null)", "-name", "kMDItemLastUsedDate"].iter().map(|s| s.to_string()).collect();
        args.extend(chunk.iter().cloned());
        let (r, _) = run_capped("/usr/bin/mdls", &args, timeout, 1 << 20);
        let text = r?;
        out.extend(crate::tier::files::parse_last_used(chunk, &text).into_iter().map(|x| x.1));
    }
    Ok(out)
}

fn dev_dates(path: &str) -> HashMap<String, u64> {
    let Ok(t) = std::fs::read_to_string(path) else { return HashMap::new() };
    match crate::json::parse(&t) {
        Ok(J::Object(m)) => m.into_iter().filter_map(|(k, v)| json::as_f64(&v).map(|x| (k, x as u64))).collect(),
        _ => HashMap::new(),
    }
}

/// The whole pass.
pub fn scan(inp: &ScanInput, account: &dyn Fn(u32) -> String) -> ScanOut {
    let t0 = Instant::now();
    let cpu0 = sys::thread_cpu_ns();
    let child0 = sys::children_cpu_ns();
    let mut out = ScanOut::default();
    let mut budget = Budget { entries: 2_000_000, until: t0 + Duration::from_secs(inp.deadline_s.max(5)), capped: false };
    // 1. What is still here.
    let mut apps = scan_apps(&inp.app_dirs);
    let k = known(&apps, inp);
    out.stats.apps = apps.len() as u32;
    out.stats.known_ids = k.ids.len() as u32;
    // 2. ~/Library candidates.
    let sysn = if inp.system_names.is_empty() { system_names() } else { inp.system_names.clone() };
    let mut found: Vec<Found> = Vec::new();
    for (uid, lib) in &inp.libraries {
        for folder in LIB_FOLDERS {
            let dir = format!("{lib}/{folder}");
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        out.not_readable.push(format!("{dir}: {e}"));
                    }
                    continue;
                }
            };
            out.stats.folders += 1;
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let path = format!("{dir}/{name}");
                let Ok(m) = std::fs::symlink_metadata(&path) else { continue };
                if m.file_type().is_symlink() {
                    continue;
                }
                let Some(mut c) = candidate(folder, &name, m.is_dir()) else { continue };
                if *folder == "Containers" && c.id.is_none() {
                    // UUID-named: the container's metadata says whose it is.
                    match container_id(&path) {
                        Some(id) => {
                            c.id = looks_like_id(&id).then_some(id.clone());
                            c.stem = id;
                        }
                        None => continue,
                    }
                }
                if c.id.is_none() && sysn.iter().any(|s| s.eq_ignore_ascii_case(&c.stem)) {
                    continue;
                }
                if c.id.is_none() && m.is_dir() {
                    c.app_data = APP_DATA_MARKERS.iter().any(|x| std::fs::symlink_metadata(format!("{path}/{x}")).is_ok());
                }
                let own = classify(&c, &k, &Spot::Found(HashMap::new()));
                if matches!(own, Own::Apple | Own::InUse(_)) {
                    continue;
                }
                found.push(Found { uid: *uid, folder: folder.to_string(), cand: c, target: Target { path, dev: m.dev(), ino: m.ino(), dir: m.is_dir(), size: None, root: dir.clone() }, own });
            }
        }
    }
    out.stats.candidates = found.len() as u32;
    // 3. Spotlight: is an app with a candidate id anywhere else on disk?
    let ids: Vec<String> = found.iter().filter(|f| matches!(f.own, Own::Removed(_))).filter_map(|f| f.cand.id.clone()).collect::<HashSet<_>>().into_iter().collect();
    let skip: Vec<String> = inp.libraries.iter().map(|(_, l)| format!("{l}/")).collect();
    let spot = if let Some(m) = &inp.spot_fixture {
        Spot::Found(m.clone())
    } else if !inp.spotlight {
        Spot::Unavailable("not asked".into())
    } else if ids.is_empty() {
        Spot::Found(HashMap::new())
    } else {
        match spotlight_find(&ids, &skip, Duration::from_secs(20)) {
            Ok(m) => Spot::Found(m),
            Err(e) => Spot::Unavailable(e),
        }
    };
    out.stats.spotlight = match &spot {
        Spot::Found(m) => format!("searched {} ids, {} found elsewhere", ids.len(), m.len()),
        Spot::Unavailable(w) => format!("unavailable: {w}"),
    };
    for f in found.iter_mut() {
        if matches!(f.own, Own::Removed(_)) {
            f.own = classify(&f.cand, &k, &spot);
        }
        // A verdict on the path: "safe to remove" confirms, "normal" keeps it.
        if let Some((_, v, by)) = inp.path_verdicts.iter().find(|(p, _, _)| *p == f.target.path) {
            let whose = if crate::verdict::is_owner(by) { "Your" } else { "Claude's" };
            match v {
                crate::verdict::Value::SafeToRemove => f.own = Own::Removed(format!("{whose} verdict: safe to remove")),
                crate::verdict::Value::Normal => f.own = Own::InUse(format!("{whose} verdict: it belongs here")),
                _ => {}
            }
        }
    }
    tie_names(&mut found);
    found.retain(|f| matches!(f.own, Own::Removed(_) | Own::Unsure(_)));
    // 4. Sizes of the candidates only.
    for f in found.iter_mut() {
        let (s, complete) = tree_size(&f.target.path, &mut budget);
        f.target.size = s;
        if s.is_none() {
            out.not_readable.push(format!("{}: size not readable", f.target.path));
        }
        if !complete && s.is_some() {
            budget.capped = true;
        }
    }
    out.leftovers = group_leftovers(found, inp.min_bytes, account);
    // 5. Unused apps: last-opened dates, then sizes of the candidates.
    let dev = inp.dev_use.as_deref().map(dev_dates);
    if let Some(d) = &dev {
        for a in apps.iter_mut() {
            a.last_used = Some(d.get(&a.path).copied());
        }
    } else if inp.mdls && !apps.is_empty() {
        let paths: Vec<String> = apps.iter().map(|a| a.path.clone()).collect();
        match last_used(&paths, Duration::from_secs(20)) {
            Ok(v) => {
                for (a, t) in apps.iter_mut().zip(v) {
                    a.last_used = Some(t);
                }
            }
            Err(e) => out.not_readable.push(format!("app last-opened dates (mdls): {e}")),
        }
    }
    let cutoff = inp.now_ms.saturating_sub(inp.unused_days * 86_400_000);
    for a in apps.iter_mut() {
        if matches!(a.last_used, Some(Some(t)) if t < cutoff) && !a.apple() {
            let (s, complete) = tree_size(&a.path, &mut budget);
            a.size = s;
            a.size_partial = !complete;
        }
    }
    let homes: Vec<(u32, String)> = inp.libraries.iter().map(|(u, l)| (*u, l.trim_end_matches("/Library").to_string())).collect();
    let home_uid = |p: &str| homes.iter().find(|(_, h)| p.starts_with(&format!("{h}/"))).map(|x| x.0);
    let (unused, unknown) = unused_apps(&apps, inp.now_ms, inp.unused_days, &inp.running_paths, &home_uid);
    out.unused = unused;
    out.last_use_unknown = unknown;
    out.apps = apps;
    out.stats.entries = 2_000_000 - budget.entries;
    out.stats.capped = budget.capped;
    out.stats.wall_ms = t0.elapsed().as_millis() as u64;
    out.stats.cpu_ms = sys::thread_cpu_ns().saturating_sub(cpu0) / 1_000_000;
    out.stats.child_cpu_ms = sys::children_cpu_ns().saturating_sub(child0) / 1_000_000;
    out
}

// ---------------------------------------------------------------- right before an action

/// The target is still the file or folder Celador saw: it exists, it is not
/// a symlink, it has the same device and inode, and it is still directly
/// inside `root` with no symlink on the way.
pub fn recheck_target(t: &Target) -> Result<(), String> {
    if t.path.contains("/../") || t.path.contains("/./") || t.path.ends_with("/..") {
        return Err(format!("{} is not a plain path", t.path));
    }
    let m = std::fs::symlink_metadata(&t.path).map_err(|e| format!("{} is gone ({e})", t.path))?;
    if m.file_type().is_symlink() {
        return Err(format!("{} is now a symlink", t.path));
    }
    if (m.dev(), m.ino()) != (t.dev, t.ino) {
        return Err(format!("{} is not the same file or folder any more (it was replaced)", t.path));
    }
    let parent = t.path.rsplit_once('/').map(|x| x.0).unwrap_or("");
    if t.root.is_empty() || parent != t.root.trim_end_matches('/') {
        return Err(format!("{} is no longer in {}", t.path, t.root));
    }
    let real = std::fs::canonicalize(parent).map_err(|e| format!("{parent}: {e}"))?;
    if real.to_string_lossy() != parent {
        return Err(format!("{parent} goes through a symlink ({})", real.display()));
    }
    Ok(())
}

/// Re-check a leftover right before handing it to Tidy: each target is
/// unchanged, and its app is still not installed or running.
pub fn recheck_leftover(s: &Suggestion, inp: &ScanInput) -> Result<(), String> {
    for t in &s.targets {
        recheck_target(t)?;
    }
    let apps = scan_apps(&inp.app_dirs);
    let k = known(&apps, inp);
    for t in &s.targets {
        let folder = t.root.rsplit('/').next().unwrap_or("");
        let name = crate::util::basename(&t.path);
        let Some(mut c) = candidate(folder, name, t.dir) else { return Err(format!("{} is not a leftover folder", t.path)) };
        if folder == "Containers" && c.id.is_none() {
            if let Some(id) = container_id(&t.path) {
                c.id = looks_like_id(&id).then_some(id.clone());
                c.stem = id;
            }
        }
        if c.id.is_none() && t.dir {
            c.app_data = APP_DATA_MARKERS.iter().any(|x| std::fs::symlink_metadata(format!("{}/{x}", t.path)).is_ok());
        }
        let verdict = inp.path_verdicts.iter().any(|(p, v, _)| *p == t.path && *v == crate::verdict::Value::SafeToRemove);
        match classify(&c, &k, &Spot::Found(HashMap::new())) {
            Own::Removed(_) => {}
            Own::Unsure(_) | Own::Untied(_) if verdict => {}
            Own::Unsure(w) => return Err(format!("{} is no longer certain to be left over: {w}", t.path)),
            Own::InUse(w) => return Err(format!("{} is in use now: {w}", t.path)),
            Own::Untied(w) => return Err(format!("{} is no longer tied to a removed app: {w}", t.path)),
            Own::Apple => return Err(format!("{} is macOS's", t.path)),
        }
    }
    Ok(())
}

/// Move an unused app to `trash` (the approving account's Trash) after
/// checking it again: same folder, still in an app folder, still the same
/// bundle id. The caller has checked it isn't running. Returns where it went.
pub fn trash_app(s: &Suggestion, app_dirs: &[String], trash: &str) -> Result<String, String> {
    let t = s.targets.first().ok_or("no app to move")?;
    if !app_dirs.iter().any(|d| t.root.trim_end_matches('/') == d.trim_end_matches('/')) {
        return Err(format!("{} is not in one of the app folders Celador may change", t.path));
    }
    if !t.path.starts_with(&format!("{}/", t.root.trim_end_matches('/'))) || !t.path.ends_with(".app") {
        return Err(format!("{} is not an app in {}", t.path, t.root));
    }
    let m = std::fs::symlink_metadata(&t.path).map_err(|e| format!("{} is gone ({e})", t.path))?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(format!("{} is not an app folder any more", t.path));
    }
    if (m.dev(), m.ino()) != (t.dev, t.ino) {
        return Err(format!("{} is not the same app any more (it was replaced)", t.path));
    }
    let real_parent = std::fs::canonicalize(t.path.rsplit_once('/').map(|x| x.0).unwrap_or("/")).map_err(|e| e.to_string())?;
    if !app_dirs.iter().any(|d| real_parent.to_string_lossy().starts_with(d.trim_end_matches('/'))) {
        return Err(format!("{} goes through a symlink out of the app folders", t.path));
    }
    let id = info(&t.path).and_then(|pv| pv_str(&pv, "CFBundleIdentifier")).unwrap_or_default();
    if id != s.app_id {
        return Err(format!("{} has bundle id {id} now, not {}", t.path, s.app_id));
    }
    let tm = std::fs::symlink_metadata(trash).map_err(|e| format!("{trash}: {e}"))?;
    if tm.file_type().is_symlink() || !tm.is_dir() {
        return Err(format!("{trash} is not a folder"));
    }
    let base = crate::util::basename(&t.path);
    let mut dst = format!("{}/{base}", trash.trim_end_matches('/'));
    if std::fs::symlink_metadata(&dst).is_ok() {
        dst = format!("{}/{} {}.app", trash.trim_end_matches('/'), base.trim_end_matches(".app"), crate::util::fmt_file_stamp(sys::now_ms()));
        if std::fs::symlink_metadata(&dst).is_ok() {
            return Err(format!("{dst} already exists"));
        }
    }
    std::fs::rename(&t.path, &dst).map_err(|e| format!("moving {} to {dst}: {e}", t.path))?;
    Ok(dst)
}

/// Names macOS's own programs have (a folder named like one is macOS's).
pub fn system_names() -> Vec<String> {
    let mut v = Vec::new();
    for d in ["/usr/libexec", "/usr/sbin", "/System/Library/CoreServices", "/System/Library/PrivateFrameworks", "/System/Library/Frameworks", "/System/Applications", "/System/Applications/Utilities"] {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let n = n.trim_end_matches(".app").trim_end_matches(".framework").to_string();
                if !n.is_empty() && !n.starts_with('.') {
                    v.push(n);
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}
