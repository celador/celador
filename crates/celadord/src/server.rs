//! The socket: accept, the caller check, request lines, replies and pushes,
//! and every command. Bounded: a capped number of clients, a maximum
//! inbound line, a finite outbound buffer per client (a client that stops
//! reading is dropped when it fills; it reconnects and gets a full state).

use crate::daemon::{tag, up_ms, Client, Daemon, Pending, PendingKind, K_CLIENT};
use crate::io::{HelperJob, IoJob, Query};
use celador_core::ffi::{kq, sock, sys};
use celador_core::findings::{Event, Finding, IgnoreRule, Level};
use celador_core::json::{self, J};
use celador_core::protocol::{self, Cmd};
use celador_core::util::{fmt_bytes, fmt_duration};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn finding_brief(f: &Finding, now: u64, paused_since: Option<u64>) -> J {
    let mut j = f.to_json();
    json::set(&mut j, "age_s", json::u(now.saturating_sub(f.opened_ms) / 1000));
    json::set(&mut j, "snoozed", json::b(f.snoozed(now)));
    json::set(&mut j, "area", json::s(celador_core::checks::area_of(&f.check)));
    if let Some(p) = paused_since {
        json::set(&mut j, "paused_since_ms", json::u(p));
    }
    j
}

impl Daemon {
    pub fn on_accept(&mut self, li: usize) {
        // Bounded: at most 16 accepts per wake.
        for _ in 0..16 {
            let Some(l) = self.listeners.get(li) else { return };
            let (stream, _) = match l.accept() {
                Ok(x) => x,
                Err(_) => return,
            };
            let fd = stream.as_raw_fd();
            let uid = sock::peer_uid(fd).unwrap_or(u32::MAX);
            let pid = sock::peer_pid(fd).unwrap_or(0);
            let _ = stream.set_nonblocking(true);
            if !protocol::caller_allowed(uid, &self.cfg) {
                let mut s = stream;
                let _ = s.write_all(format!("{}\n", protocol::err(&J::Null, &format!("user {uid} may not use Celador"))).as_bytes());
                let e = Event::new(sys::now_ms(), Level::Info, "action", format!("refused a connection from user {uid} (pid {pid}): not on the allowed list"));
                self.emit(vec![e]);
                continue;
            }
            if self.clients.len() as u64 >= self.cfg.max_clients {
                let mut s = stream;
                let _ = s.write_all(format!("{}\n", protocol::err(&J::Null, "too many clients")).as_bytes());
                self.health.mark("client refused (too many clients)", sys::now_ms(), format!("user {uid} pid {pid}"));
                continue;
            }
            self.kq.add_read(fd, tag(K_CLIENT, fd as usize));
            self.clients.insert(fd, Client { stream, uid, pid, rbuf: Vec::new(), wbuf: Vec::new(), app: false, subscribed: false, ping: None, misses: 0, main_late_ms: 0 });
        }
    }

    pub fn on_client(&mut self, fd: i32, filter: i16) {
        if filter == kq::FILT_WRITE {
            self.flush_client(fd);
            return;
        }
        let max_line = self.cfg.max_line_bytes as usize;
        let mut lines = Vec::new();
        let mut close = None;
        if let Some(c) = self.clients.get_mut(&fd) {
            let mut b = [0u8; 8192];
            let mut got = 0usize;
            // Per-wake cap; the rest is read on the next wake.
            while got < 4 * max_line {
                match c.stream.read(&mut b) {
                    Ok(0) => {
                        close = Some("closed");
                        break;
                    }
                    Ok(n) => {
                        got += n;
                        c.rbuf.extend_from_slice(&b[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        close = Some("read error");
                        break;
                    }
                }
            }
            while let Some(i) = c.rbuf.iter().position(|&x| x == b'\n') {
                let line: Vec<u8> = c.rbuf.drain(..=i).collect();
                if line.len() > max_line {
                    close = Some("line too long");
                    break;
                }
                lines.push(String::from_utf8_lossy(&line[..line.len() - 1]).to_string());
            }
            if c.rbuf.len() > max_line {
                close = Some("line too long");
            }
        }
        for l in lines {
            if l.trim().is_empty() {
                continue;
            }
            if let Some(r) = self.handle_line(fd, &l) {
                self.send(fd, &r);
            }
            if self.exit_code.is_some() {
                return;
            }
        }
        if let Some(why) = close {
            if why == "line too long" {
                let e = protocol::err(&J::Null, &format!("line longer than {max_line} bytes; closing"));
                self.send(fd, &e);
                self.health.mark("oversized request refused", sys::now_ms(), format!("fd {fd}"));
            }
            self.drop_client(fd);
        }
    }

    pub fn drop_client(&mut self, fd: i32) {
        if let Some(c) = self.clients.remove(&fd) {
            self.kq.del_read(fd);
            self.kq.del_write(fd);
            drop(c);
            self.hk_client_gone(fd);
        }
    }

    pub fn send(&mut self, fd: i32, line: &str) {
        let cap = self.cfg.client_outbuf_bytes as usize;
        let mut drop_it = false;
        if let Some(c) = self.clients.get_mut(&fd) {
            if c.wbuf.len() + line.len() + 1 > cap {
                drop_it = true;
            } else {
                c.wbuf.extend_from_slice(line.as_bytes());
                c.wbuf.push(b'\n');
            }
        }
        if drop_it {
            let (uid, pid) = self.clients.get(&fd).map(|c| (c.uid, c.pid)).unwrap_or((0, 0));
            self.health.mark("slow client dropped", sys::now_ms(), format!("user {uid} pid {pid}: outbound buffer full"));
            self.drop_client(fd);
            return;
        }
        self.flush_client(fd);
    }

    fn flush_client(&mut self, fd: i32) {
        let mut want_write = false;
        let mut dead = false;
        if let Some(c) = self.clients.get_mut(&fd) {
            while !c.wbuf.is_empty() {
                match c.stream.write(&c.wbuf) {
                    Ok(0) => break,
                    Ok(n) => {
                        c.wbuf.drain(..n);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        want_write = true;
                        break;
                    }
                    Err(_) => {
                        dead = true;
                        break;
                    }
                }
            }
        }
        if dead {
            self.drop_client(fd);
        } else if want_write {
            self.kq.add_write_oneshot(fd, tag(K_CLIENT, fd as usize));
        }
    }

    pub fn broadcast(&mut self, line: &str) {
        let fds: Vec<i32> = self.clients.iter().filter(|(_, c)| c.subscribed).map(|(fd, _)| *fd).collect();
        for fd in fds {
            self.send(fd, line);
        }
    }

    pub fn push_state(&mut self) {
        if !self.clients.values().any(|c| c.subscribed) {
            return;
        }
        let st = self.status_json();
        let line = protocol::push("state", st);
        self.broadcast(&line);
    }

    fn handle_line(&mut self, fd: i32, line: &str) -> Option<String> {
        let (id, cmd) = protocol::parse_request(line, self.cfg.dev);
        let cmd = match cmd {
            Ok(c) => c,
            Err(e) => return Some(protocol::err(&id, &e)),
        };
        let uid = self.clients.get(&fd).map(|c| c.uid).unwrap_or(u32::MAX);
        match self.handle(fd, uid, &id, cmd) {
            Ok(Some(data)) => Some(protocol::ok(&id, data)),
            Ok(None) => None,
            Err(e) => Some(protocol::err(&id, &e)),
        }
    }

    /// Hand a read of the record or the logs to the I/O thread; the reply
    /// is sent when it is done.
    fn query(&mut self, fd: i32, id: &J, q: Query) -> Result<Option<J>, String> {
        let token = self.token();
        if !self.w.io(IoJob::Query { token, q }) {
            self.health.mark("I/O queue full", sys::now_ms(), "a client query was refused".into());
            return Err("Celador is busy; try again".into());
        }
        self.pending.insert(token, Pending { fd, id: id.clone(), what: PendingKind::Reply });
        Ok(None)
    }

    fn paused_since(&self, now: u64) -> Option<u64> {
        if self.paused(now) {
            Some(self.state.paused_at_ms)
        } else {
            None
        }
    }

    /// Run one command. Ok(None): no reply now (pong, or a worker replies).
    pub fn handle(&mut self, fd: i32, uid: u32, id: &J, cmd: Cmd) -> Result<Option<J>, String> {
        let now = sys::now_ms();
        Ok(Some(match cmd {
            Cmd::Hello { role } => {
                let mut app = false;
                if let Some(c) = self.clients.get_mut(&fd) {
                    if role == "app" {
                        c.app = true;
                        c.subscribed = true;
                        app = true;
                    }
                }
                let hello = json::obj(vec![
                    ("version", json::s(VERSION)),
                    ("protocol", json::u(1)),
                    ("dev", json::b(self.cfg.dev)),
                    ("root", json::b(self.euid == 0)),
                    ("commands", json::arr(protocol::COMMANDS.iter().map(|s| json::s(s)).collect())),
                    ("ping_s", json::u(self.cfg.app_ping_s)),
                ]);
                if app {
                    // The reply first, then any Tidy handoffs waiting for
                    // this account.
                    self.send(fd, &protocol::ok(id, hello));
                    self.hk_on_app(fd, uid);
                    return Ok(None);
                }
                hello
            }
            Cmd::Subscribe => {
                if let Some(c) = self.clients.get_mut(&fd) {
                    c.subscribed = true;
                }
                self.status_json()
            }
            Cmd::Pong { seq, main_late_ms } => {
                let mut late = None;
                if let Some(c) = self.clients.get_mut(&fd) {
                    if c.ping.map(|p| p.0) == Some(seq) {
                        c.ping = None;
                        c.misses = 0;
                    }
                    c.main_late_ms = main_late_ms;
                    if main_late_ms > 2000 {
                        late = Some((c.uid, main_late_ms));
                    }
                }
                // A late main thread with WindowServer answering is Celador
                // degraded, not the screen signal.
                if let Some((u, ms)) = late {
                    self.health.mark("menu bar app main thread late", now, format!("user {u}: {ms} ms"));
                }
                return Ok(None);
            }
            Cmd::Status => self.status_json(),
            Cmd::Findings { min, closed } => {
                let min = Level::parse(&min).ok_or("level: debug, info, warning or error")?;
                let ps = self.paused_since(now);
                let mut v: Vec<J> = self
                    .store
                    .sorted_open()
                    .into_iter()
                    .filter(|f| f.level >= min)
                    .map(|f| {
                        let mut j = finding_brief(f, now, ps);
                        self.decorate(f, &mut j);
                        j
                    })
                    .collect();
                if closed {
                    v.extend(self.store.closed.iter().filter(|f| f.level >= min).take(50).map(|f| {
                        let mut j = finding_brief(f, now, None);
                        self.decorate(f, &mut j);
                        j
                    }));
                }
                json::arr(v)
            }
            Cmd::Events { since_s, min, limit } => {
                let min = Level::parse(&min).ok_or("level: debug, info, warning or error")?;
                return self.query(fd, id, Query::Events { since_s, min, limit });
            }
            Cmd::Top { since_s } => {
                let groups = self.share_groups(now);
                return self.query(fd, id, Query::Top { since_s, groups });
            }
            Cmd::Record { since_s, md } => {
                let open = self.store.sorted_open().into_iter().cloned().collect();
                return self.query(fd, id, Query::Record { since_s, md, open });
            }
            Cmd::Postmortem { last } => return self.query(fd, id, Query::Postmortem { last }),
            Cmd::Checkup => {
                // A fresh tier pass and housekeeping pass; the reply waits
                // for the pass (SPEC "First checkup").
                self.tier_start(None);
                self.hk_checkup(fd, id);
                return Ok(None);
            }
            Cmd::Act { id: fid, action, arg } => return self.act(fd, uid, id, &fid, &action, &arg),
            Cmd::ForceQuit { pid, start_us } => json::obj(vec![("result", json::s(&self.force_quit(uid, pid, start_us)?))]),
            Cmd::ResumeGroup { group } => self.group_cmd(uid, &group, false)?,
            Cmd::ForceQuitGroup { group } => self.group_cmd(uid, &group, true)?,
            Cmd::DisableItem { label } => return self.disable_item(fd, id, uid, &label).map(|_| None),
            Cmd::EnableItem { label } => return self.enable_item(fd, id, uid, &label).map(|_| None),
            Cmd::Ignore { fingerprint } => {
                let rule = IgnoreRule::parse(&fingerprint).ok_or("fingerprint looks like check|program|user|label")?;
                let evs = self.store.add_ignore(rule.clone(), now);
                let closed = evs.len();
                self.emit(evs);
                self.action_event(uid, format!("ignore {}", rule.text()));
                json::obj(vec![("rule", json::s(&rule.text())), ("closed", json::u(closed as u64))])
            }
            Cmd::Ignores => json::obj(vec![
                ("default", json::arr(self.store.base_ignores.iter().map(|r| json::s(&r.text())).collect())),
                ("user", json::arr(self.store.user_ignores.iter().map(|r| json::s(&r.text())).collect())),
            ]),
            Cmd::Snooze { id: fid, secs } => {
                if !self.store.snooze(&fid, now + secs * 1000) {
                    return Err(format!("no open finding {fid}"));
                }
                self.action_event(uid, format!("snoozed {fid} for {}", fmt_duration(secs)));
                self.push_state();
                json::obj(vec![("until_ms", json::u(now + secs * 1000))])
            }
            Cmd::Approve { id: fid } => return self.hk_approve(fd, uid, id, &fid),
            Cmd::Dismiss { id: fid } => self.hk_dismiss(uid, &fid)?,
            Cmd::HandoffDone { id: fid, ok, output } => self.hk_handoff_done(uid, &fid, ok, &output)?,
            Cmd::Note { id: fid, by, text } => self.note_cmd(uid, &fid, &by, &text)?,
            Cmd::AskBundle { id: fid } => self.ask_bundle(&fid)?,
            Cmd::SaveVerdict { verdict } => self.save_verdict_cmd(uid, &verdict)?,
            Cmd::RevokeVerdict { id: vid } => self.revoke_verdict_cmd(uid, &vid)?,
            Cmd::Verdicts { stale } => self.verdicts_json(stale),
            Cmd::Profile { md, program } => {
                let q = self.profile_query(md, program);
                return self.query(fd, id, q);
            }
            Cmd::Chronic => self.chronic_json(),
            Cmd::Inventory { tier, per_tier } => {
                self.tier_start(Some((fd, id.clone(), (tier.as_deref().and_then(celador_core::tier::Tier::parse), per_tier.map(|n| n as usize)))));
                return Ok(None);
            }
            Cmd::Recheck { id: fid } => self.recheck(uid, &fid)?,
            Cmd::Pause { until } => {
                let until_ms = until.until_ms(now);
                let label = match until {
                    protocol::PauseUntil::UntilResumed => "until resumed".to_string(),
                    _ => format!("until {}", celador_core::util::fmt_time(until_ms)),
                };
                self.state.paused_at_ms = now;
                self.pause(until_ms, &label, uid);
                json::obj(vec![("paused_until_ms", if until_ms == u64::MAX { J::Null } else { json::u(until_ms) }), ("label", json::s(&label))])
            }
            Cmd::Resume => {
                if !self.paused(now) {
                    json::obj(vec![("result", json::s("not paused"))])
                } else {
                    self.resume(&format!("by user {uid}"));
                    json::obj(vec![("result", json::s("resumed"))])
                }
            }
            Cmd::Quit => {
                self.resume_all_suspended("quit");
                self.set_session_state("off");
                self.clean_stop("quit");
                let flag = format!("quit by user {uid} at {}\n", celador_core::util::fmt_time(now));
                // The off flag is written at once: the next start reads it.
                let _ = std::fs::write(&self.paths.off, flag);
                let _ = std::fs::set_permissions(&self.paths.off, std::os::unix::fs::PermissionsExt::from_mode(0o640));
                self.action_event(uid, "Quit. Celador stays off until `celador start` or Celador.app.".into());
                let q = protocol::push("quit", json::obj(vec![]));
                self.broadcast(&q);
                self.exit_code = Some(0);
                json::obj(vec![("result", json::s("quitting"))])
            }
            Cmd::Start => json::obj(vec![("result", json::s("already running"))]),
            Cmd::DevRegister { pids } => {
                let mut done = Vec::new();
                for pid in pids {
                    if let Some(k) = celador_core::ffi::proc::kinfo_of(pid) {
                        self.policy.registered.insert((pid, k.start_us));
                        done.push(json::i(pid as i64));
                    }
                }
                json::obj(vec![("registered", json::arr(done))])
            }
            Cmd::DevInject { signal, on } => {
                if signal == "record" {
                    self.w.fail_record.store(on, std::sync::atomic::Ordering::Relaxed);
                } else if signal == "all" {
                    self.emergency.injected = Default::default();
                    self.w.fail_record.store(false, std::sync::atomic::Ordering::Relaxed);
                } else {
                    self.emergency.injected.set(&signal, on);
                }
                self.next_sys = up_ms();
                self.info("info", format!("dev: injected {signal} signal {}", if on { "on" } else { "off" }));
                json::obj(vec![("signal", json::s(&signal)), ("on", json::b(on))])
            }
        }))
    }

    fn group_cmd(&mut self, uid: u32, group: &str, kill: bool) -> Result<J, String> {
        let key = self.suspended.find_group(group).ok_or_else(|| format!("no group `{group}` suspended by Celador"))?;
        let r = self.release_group(&key, kill, uid);
        Ok(json::obj(vec![("group", json::s(group)), ("results", json::strs(&r))]))
    }

    fn act(&mut self, fd: i32, uid: u32, id: &J, fid: &str, action: &str, arg: &str) -> Result<Option<J>, String> {
        let now = sys::now_ms();
        if action == "normal" || action == "not-normal" {
            return self.act_verdict(uid, fid, action == "normal", arg).map(Some);
        }
        if action == "ignore" {
            // A Chronic entry (c…): ignore its fingerprint, which takes it off
            // the Chronic list and quiets the findings it would open.
            if let Some(c) = self.prof.judged.chronic.iter().find(|c| c.id() == fid).cloned() {
                let rule = IgnoreRule::parse(&c.fp).ok_or("bad fingerprint")?;
                let evs = self.store.add_ignore(rule.clone(), now);
                self.emit(evs);
                self.action_event(uid, format!("ignore {} (chronic: {})", rule.text(), c.title));
                return Ok(Some(json::obj(vec![("rule", json::s(&rule.text())), ("result", json::s(&format!("{} is off the Chronic list", c.title)))])));
            }
        }
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        let one = |s: String| Ok(Some(json::obj(vec![("result", json::s(&s))])));
        match action {
            "resume" | "force-quit" if f.check == "suspended" || !arg.is_empty() => {
                let g = if arg.is_empty() { f.label.clone() } else { arg.to_string() };
                Ok(Some(self.group_cmd(uid, &g, action == "force-quit")?))
            }
            "resume" => Err(format!("{fid} is not about a group Celador suspended")),
            "force-quit" => {
                if f.pid <= 0 {
                    return Err(format!("{fid} is not about a process"));
                }
                if !f.is_open() {
                    return Err(format!("{fid} is closed"));
                }
                one(self.force_quit(uid, f.pid, f.start_us)?)
            }
            "disable" => {
                if f.label.is_empty() {
                    return Err(format!("{fid} has no launchd label"));
                }
                self.disable_item(fd, id, uid, &f.label.clone())?;
                Ok(None)
            }
            "re-enable" => {
                let label = if arg.is_empty() { f.label.clone() } else { arg.to_string() };
                self.enable_item(fd, id, uid, &label)?;
                Ok(None)
            }
            "ignore" => {
                let rule = IgnoreRule::parse(&f.fp).ok_or("bad fingerprint")?;
                let evs = self.store.add_ignore(rule.clone(), now);
                self.emit(evs);
                self.action_event(uid, format!("ignore {}", rule.text()));
                Ok(Some(json::obj(vec![("rule", json::s(&rule.text()))])))
            }
            "snooze" => {
                let secs = if arg.is_empty() { 3600 } else { celador_core::util::parse_duration(arg).ok_or("snooze for 1h or 24h")? };
                if !self.store.snooze(fid, now + secs * 1000) {
                    return Err(format!("{fid} is not open"));
                }
                self.action_event(uid, format!("snoozed {fid} for {}", fmt_duration(secs)));
                self.push_state();
                Ok(Some(json::obj(vec![("until_ms", json::u(now + secs * 1000))])))
            }
            "recheck" => Ok(Some(self.recheck(uid, fid)?)),
            "approve" => self.hk_approve(fd, uid, id, fid),
            "dismiss" => Ok(Some(self.hk_dismiss(uid, fid)?)),
            _ => Err(format!("unknown action {action}")),
        }
    }

    fn recheck(&mut self, uid: u32, fid: &str) -> Result<J, String> {
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        let up = up_ms();
        self.next_sys = up;
        self.next_proc = up;
        // Checks that run less often: the tier pass, and the housekeeping
        // pass for a suggestion.
        self.tiers.next_up = self.tiers.next_up.min(up);
        if celador_core::housekeeping::is_suggestion(&f.check) {
            self.hk.forced = true;
            self.hk.next_up = 0;
        }
        self.action_event(uid, format!("recheck {fid} ({})", f.title));
        Ok(json::obj(vec![("result", json::s(if f.is_open() { "rechecking now; the finding closes when its check passes" } else { "already closed" }))]))
    }

    /// Force quit a pid that is in the current process table, named by pid
    /// and start time, after re-reading it (start time, path, user).
    pub fn force_quit(&mut self, uid: u32, pid: i32, start_us: u64) -> Result<String, String> {
        let p = match self.sampler.table().binary_search_by_key(&pid, |p| p.pid) {
            Ok(i) if self.sampler.table()[i].start_us == start_us => self.sampler.table()[i].clone(),
            _ => {
                self.action_event(uid, format!("force quit of pid {pid} refused: not in the current process table"));
                return Err(format!("pid {pid} (started {start_us}) is not in Celador's current process table"));
            }
        };
        let r = self.signal_checked(pid, start_us, &p.path, p.uid, libc::SIGKILL);
        if !r.starts_with("killed") {
            self.action_event(uid, format!("force quit of {} (pid {pid}) not done: {r}", p.name));
            return Err(r);
        }
        let now = sys::now_ms();
        let ids: Vec<String> = self.store.open.iter().filter(|f| f.pid == pid && f.start_us == start_us).map(|f| f.id.clone()).collect();
        let mut evs = Vec::new();
        for id in ids {
            evs.extend(self.store.close(&id, now, "force quit"));
        }
        self.emit(evs);
        self.action_event(uid, format!("force quit {} (pid {pid}, user {}): {r}", p.name, p.uid));
        Ok(r)
    }

    fn homes(&self) -> Vec<(u32, String)> {
        self.cfg.watched_uids.iter().filter_map(|&u| sys::home_of(u).map(|h| (u, h))).collect()
    }

    pub fn disable_item(&mut self, fd: i32, id: &J, uid: u32, label: &str) -> Result<(), String> {
        if self.cfg.dev && !label.starts_with(&self.cfg.dev_label_prefix) {
            return Err(format!("dev mode: only labels starting with {} may be disabled", self.cfg.dev_label_prefix));
        }
        let item = self.items.iter().find(|i| i.label == label).cloned().ok_or_else(|| format!("{label} is not in Celador's inventory of launchd jobs"))?;
        let extra: Vec<String> = if self.cfg.dev { self.cfg.launchd_dirs.clone() } else { vec![] };
        celador_core::guard::allowed_place(&item.plist, &item.domain, &self.homes(), &extra)?;
        let seen = self.plist_ids.get(&item.plist).cloned().ok_or_else(|| format!("{} could not be identified at the last scan", item.plist))?;
        let owner = item.domain.strip_prefix("gui/").and_then(|u| u.parse().ok());
        let d = match celador_core::guard::disable(&seen, label, &item.domain, owner, &self.paths.disabled, sys::now_ms(), uid) {
            Ok(d) => d,
            Err(e) => {
                self.rescan();
                self.action_event(uid, format!("disable {label} refused: {e}"));
                return Err(format!("refused: {e} (rescanning)"));
            }
        };
        self.state.disabled.retain(|x| x.label != label);
        self.state.disabled.push(d.clone());
        self.state_dirty = true;
        let now = sys::now_ms();
        let ids: Vec<String> = self.store.open.iter().filter(|f| f.label == label).map(|f| f.id.clone()).collect();
        for fid in ids {
            let ev = self.store.close(&fid, now, "disabled");
            self.emit(ev);
        }
        let token = self.token();
        let msg = format!("disabled {label}: plist moved to {}; unloaded from {}", d.moved_to, item.domain);
        self.w.helper(HelperJob { token, program: "/bin/launchctl", args: vec!["bootout".into(), format!("{}/{label}", item.domain)], timeout: std::time::Duration::from_secs(10) });
        self.pending.insert(token, Pending { fd, id: id.clone(), what: PendingKind::Launchctl { msg, uid } });
        Ok(())
    }

    pub fn enable_item(&mut self, fd: i32, id: &J, uid: u32, label: &str) -> Result<(), String> {
        let d = self.state.disabled.iter().find(|d| d.label == label).cloned().ok_or_else(|| format!("{label} was not disabled by Celador"))?;
        if let Err(e) = celador_core::guard::reenable(&d) {
            self.action_event(uid, format!("re-enable {label} refused: {e}"));
            return Err(format!("refused: {e}"));
        }
        self.state.disabled.retain(|x| x.label != label);
        self.state_dirty = true;
        let token = self.token();
        let msg = format!("re-enabled {label}: plist back at {}; loaded into {}", d.original.path, d.domain);
        self.w.helper(HelperJob { token, program: "/bin/launchctl", args: vec!["bootstrap".into(), d.domain.clone(), d.original.path.clone()], timeout: std::time::Duration::from_secs(10) });
        self.pending.insert(token, Pending { fd, id: id.clone(), what: PendingKind::Launchctl { msg, uid } });
        Ok(())
    }

    // ---------------- status and checkup ----------------

    pub fn status_json(&self) -> J {
        let now = sys::now_ms();
        let s = &self.last_sys;
        let paused = self.paused(now);
        let ps = self.paused_since(now);
        let open: Vec<J> = self
            .store
            .sorted_open()
            .into_iter()
            .map(|f| {
                let mut j = finding_brief(f, now, ps);
                self.decorate(f, &mut j);
                j
            })
            .collect();
        let count = |l: Level| self.store.open.iter().filter(|f| f.level == l && !f.snoozed(now) && f.check != "celador_health").count() as u64;
        let table = self.sampler.table();
        let mut by_cpu: Vec<&celador_core::sample::Proc> = table.iter().filter(|p| !p.restricted).collect();
        by_cpu.sort_by(|a, b| b.cpu_pct.partial_cmp(&a.cpu_pct).unwrap_or(std::cmp::Ordering::Equal));
        let mut by_mem = by_cpu.clone();
        by_mem.sort_by_key(|a| std::cmp::Reverse(a.footprint));
        let pj = |p: &&celador_core::sample::Proc| {
            json::obj(vec![
                ("pid", json::i(p.pid as i64)),
                ("name", json::s(&p.name)),
                ("uid", json::u(p.uid as u64)),
                ("cpu_pct", json::n((p.cpu_pct * 10.0).round() / 10.0)),
                ("mem_mb", json::u(p.footprint >> 20)),
            ])
        };
        let opt_u = |v: Option<u64>| v.map(json::u).unwrap_or(J::Null);
        let measured: Vec<f64> = table.iter().filter(|p| p.rates && !p.restricted).map(|p| p.cpu_pct).collect();
        let cpu_pct = (!measured.is_empty() && s.ncpu > 0).then(|| measured.iter().sum::<f64>() / s.ncpu as f64);
        let me = celador_core::ffi::proc::rusage(self.self_pid, sys::timebase()).unwrap_or_default();
        let health = self.health.reasons(now, &self.cfg);
        let worst = self.store.open.iter().filter(|f| !f.snoozed(now) && f.check != "celador_health").map(|f| f.level).max();
        let icon = if paused {
            "paused"
        } else {
            match worst {
                Some(Level::Error) => "red",
                Some(Level::Warning) => "yellow",
                _ if self.emergency.phase != celador_core::emergency::Phase::Normal && self.emergency.last_signals.distress() => "yellow",
                _ => "plain",
            }
        };
        let sig = &self.emergency.last_signals;
        let suspended: Vec<J> = self
            .suspended
            .groups()
            .into_iter()
            .map(|(name, key, m)| {
                json::obj(vec![
                    ("group", json::s(&name)),
                    ("key", json::s(&key)),
                    ("since_ms", json::u(m[0].t_ms)),
                    ("processes", json::arr(m.iter().map(|s| json::obj(vec![("pid", json::i(s.pid as i64)), ("name", json::s(&s.name)), ("uid", json::u(s.uid as u64))])).collect())),
                ])
            })
            .collect();
        let observe_days = if self.cfg.emergency_mode_name() == "observe" && self.state.observe_since_ms > 0 { (now.saturating_sub(self.state.observe_since_ms)) as f64 / 86_400_000.0 } else { 0.0 };
        json::obj(vec![
            ("version", json::s(VERSION)),
            ("dev", json::b(self.cfg.dev)),
            ("root", json::b(self.euid == 0)),
            ("icon", json::s(icon)),
            ("health", json::s(worst.map(|l| l.name()).unwrap_or("ok"))),
            ("paused", json::b(paused)),
            ("paused_until_ms", if !paused { J::Null } else if self.state.pause_until_ms == u64::MAX { json::s("until-resumed") } else { json::u(self.state.pause_until_ms) }),
            ("status_line", json::s(&if paused { "Celador is paused".to_string() } else { s.status_line(self.sysc.swap_trend(now)) })),
            (
                "system",
                json::obj(vec![
                    ("t_ms", json::u(s.t_ms)),
                    ("load", s.load.map(|l| json::arr(l.iter().map(|x| json::n((x * 100.0).round() / 100.0)).collect())).unwrap_or(J::Null)),
                    ("ncpu", json::u(s.ncpu as u64)),
                    ("pressure", json::s(s.pressure_name())),
                    ("thermal", json::s(s.thermal_name())),
                    ("swap_used", opt_u(s.swap_used)),
                    ("swap_trend", json::s(self.sysc.swap_trend(now))),
                    ("disk_free_pct", s.disk_free_pct().map(|d| json::n((d * 10.0).round() / 10.0)).unwrap_or(J::Null)),
                    ("mem_used", opt_u(s.mem_used)),
                    ("mem_total", json::u(s.mem_total)),
                    // For the panel's tiles: CPU in use now (every readable
                    // process with a measured rate, as a percent of all
                    // cores), free disk in bytes, power source, Low Power Mode.
                    ("cpu_pct", cpu_pct.map(|c| json::n((c * 10.0).round() / 10.0)).unwrap_or(J::Null)),
                    ("disk_free", opt_u(s.disk_free)),
                    ("power", match s.power {
                        Some(_) => json::s(celador_core::ffi::power::source_name(s.power)),
                        None => J::Null,
                    }),
                    ("low_power", s.low_power.map(json::b).unwrap_or(J::Null)),
                ]),
            ),
            ("counts", json::obj(vec![("error", json::u(count(Level::Error))), ("warning", json::u(count(Level::Warning))), ("info", json::u(count(Level::Info)))])),
            ("open", json::arr(open)),
            (
                "celador",
                json::obj(vec![
                    ("state", json::s(if health.is_empty() { "ok" } else { "degraded" })),
                    ("why", json::strs(&health)),
                ]),
            ),
            (
                "emergency",
                json::obj(vec![
                    ("mode", json::s(self.cfg.emergency_mode_name())),
                    ("state", json::s(self.emergency.phase.name())),
                    ("signals", json::strs(&sig.text)),
                    ("unavailable", json::strs(&sig.unavailable)),
                    // While a hang is suspected or confirmed: who holds the
                    // pressured resource ("Top memory: …").
                    ("top", self.emergency_top.as_ref().filter(|x| !x.1.is_empty()).map(|(r, w)| json::s(&celador_core::who::detail(w, *r))).unwrap_or(J::Null)),
                    ("summary", if self.emergency.incident.is_some() { json::s(&self.emergency.summary()) } else { J::Null }),
                    ("injected", json::b(self.emergency.injected.any())),
                ]),
            ),
            ("suspended", json::arr(suspended)),
            ("profile", self.profile_status()),
            ("inventory", self.tier_status()),
            (
                "act_gate",
                json::obj(vec![
                    ("days_in_observe", json::n((observe_days * 10.0).round() / 10.0)),
                    ("days_needed", json::u(7)),
                    ("observe_since_ms", json::u(self.state.observe_since_ms)),
                    ("emergencies_in_observe", json::u(self.state.observe_emergencies)),
                    ("emergency_rev", json::u(celador_core::emergency::EMERGENCY_REV)),
                ]),
            ),
            ("last_emergency", self.state.last_emergency.clone().unwrap_or(J::Null)),
            ("top_cpu", json::arr(by_cpu.iter().take(3).map(pj).collect())),
            ("top_mem", json::arr(by_mem.iter().take(3).map(pj).collect())),
            ("recent_events", json::arr(self.recent.iter().rev().map(celador_core::events::event_to_json).collect())),
            ("processes", json::u(table.len() as u64)),
            ("restricted", json::u(self.sampler.restricted as u64)),
            ("not_readable", json::strs(&self.unreadable)),
            (
                "self",
                json::obj(vec![
                    ("pid", json::i(self.self_pid as i64)),
                    ("cpu_ms", json::u(me.cpu_ns / 1_000_000)),
                    ("footprint", json::u(me.footprint)),
                    ("footprint_peak", json::u(me.footprint_peak)),
                    ("uptime_s", json::u(now.saturating_sub(self.started_ms) / 1000)),
                    ("last_sample_us", json::u(self.sample_us_last)),
                    ("max_sample_us", json::u(self.sample_us_max)),
                    ("p95_sample_ms", json::u(self.health.p95() as u64)),
                    ("sys_sample_us", json::u(self.sys_us_last)),
                    (
                        "latency",
                        json::obj(vec![
                            ("system", self.lat_sys.to_json()),
                            ("process_tick", self.lat_proc.to_json()),
                            ("process_sample", self.lat_proc_sample.to_json()),
                        ]),
                    ),
                    // Per-part times of the last process tick and of the
                    // slowest one since start (a stall names its cause).
                    ("last_tick", self.tick_last.to_json()),
                    ("slowest_tick", self.tick_max.to_json()),
                    ("sample_allocs", json::u(self.sample_allocs)),
                    ("heap_bytes", json::u(celador_core::ffi::alloc::stats().0 as u64)),
                    ("io_queue", json::u(self.w.depth() as u64)),
                    ("io_dropped", json::u(self.w.dropped)),
                    ("events_waiting", json::u(self.w.event_backlog.load(std::sync::atomic::Ordering::Relaxed) as u64)),
                    ("clients", json::u(self.clients.len() as u64)),
                    ("log_stream", json::b(self.logstream.is_some())),
                    ("log_stream_cpu_ms", json::u(self.logstream_cpu_ns / 1_000_000)),
                    ("log_files", json::u(self.log_files as u64)),
                    // SPEC "Sampling": fast (2 s) only for a live resource
                    // warning or a suspected emergency.
                    ("sampling", {
                        let fast = self.alert(now);
                        json::obj(vec![
                            ("fast", json::b(fast)),
                            ("system_ms", json::u(crate::daemon::sample_interval_ms(fast, self.cfg.sys_interval_s, self.cfg.alert_interval_s))),
                            ("process_ms", json::u(crate::daemon::sample_interval_ms(fast, self.cfg.proc_interval_s, self.cfg.alert_interval_s))),
                        ])
                    }),
                ]),
            ),
        ])
    }

    pub fn checkup_json(&mut self) -> J {
        let now = sys::now_ms();
        let s = self.last_sys;
        let c = self.cfg.clone();
        let mut areas: Vec<(&str, Vec<(String, String)>)> = Vec::new();
        let st = |err: bool, warn: bool| -> String {
            if err {
                "error".into()
            } else if warn {
                "warning".into()
            } else {
                "ok".into()
            }
        };
        let unk = |what: &str| ("unknown".to_string(), format!("{what}: not readable or not sampled yet"));
        let mut sys_items = Vec::new();
        match s.load {
            Some(l) => sys_items.push(("ok".into(), format!("Load {:.1} / {:.1} / {:.1} on {} cores (high load alone is info; a warning above {:.0} with memory pressure)", l[0], l[1], l[2], s.ncpu, c.load_warn_factor * s.ncpu as f64))),
            None => sys_items.push(unk("Load")),
        }
        match s.pressure {
            Some(p) => sys_items.push((st(p == 4, p == 2), format!("Memory pressure {}; {} of {} in use", s.pressure_name(), s.mem_used.map(fmt_bytes).unwrap_or_else(|| "unknown".into()), fmt_bytes(s.mem_total)))),
            None => sys_items.push(unk("Memory pressure")),
        }
        match s.swap_used {
            Some(u) => sys_items.push(("ok".into(), format!("Swap used {} ({}); swap is judged by pressure, growth and swap-outs, never a percentage", fmt_bytes(u), self.sysc.swap_trend(now)))),
            None => sys_items.push(unk("Swap")),
        }
        match s.disk_free_pct() {
            Some(d) => sys_items.push((st(d < c.disk_error_pct, d < c.disk_warn_pct), format!("Free disk {:.1}% ({})", d, s.disk_free.map(fmt_bytes).unwrap_or_default()))),
            None => sys_items.push(unk("Free disk")),
        }
        match s.thermal {
            Some(t) => sys_items.push((st(t >= 3, t == 2), format!("Thermal pressure {}", s.thermal_name()))),
            None => sys_items.push(("unknown".into(), "Thermal pressure: the notify key is not readable".into())),
        }
        areas.push(("System", sys_items));
        let mut procs = vec![("ok".to_string(), format!("{} processes", self.sampler.table().len()))];
        if self.sampler.restricted > 0 {
            procs.push(("unknown".into(), format!("{} processes of other users: CPU and memory not readable unless Celador runs as root (skipped quietly)", self.sampler.restricted)));
        }
        areas.push(("Processes", procs));
        areas.push(("launchd jobs", vec![("ok".into(), format!("{} jobs visible, {} job files in the launchd folders", self.jobs_seen, self.items.len()))]));
        {
            // The day-1 inventory (SPEC "First checkup"): the last tier pass;
            // a checkup also starts a new one.
            let l = &self.tiers.last;
            let mut inv = Vec::new();
            if l.t_ms == 0 {
                inv.push(("unknown".to_string(), "the first inventory is still being taken".to_string()));
            } else {
                let c = l.counts;
                inv.push(("ok".into(), format!("{} running programs and launchd jobs: {} typical, {} probably okay, {} iffy, {} WTF; {} unknown to Celador (celador inventory)", l.total, c[0], c[1], c[2], c[3], l.unknown)));
                if c[3] > 0 {
                    inv.push(("warning".into(), format!("{} WTF item(s): see the warnings, or celador inventory --tier wtf", c[3])));
                }
            }
            if let Some(e) = &self.tiers.catalog_error {
                inv.push(("warning".into(), format!("catalog.json not applied: {e}")));
            }
            areas.push(("Inventory", inv));
        }
        let mut rep: Vec<(String, String)> = self.report_dirs.iter().map(|d| (if d.fd.is_some() { "ok".into() } else { "unknown".into() }, format!("{} {}", d.path, if d.fd.is_some() { "watched" } else { "not readable" }))).collect();
        for u in &self.unreadable {
            rep.push(("unknown".into(), format!("not readable: {u}")));
        }
        areas.push(("Crash and hang reports", rep));
        areas.push((
            "Logs",
            vec![
                ("ok".into(), format!("Following {} log files", self.log_files)),
                (
                    if c.log_stream && self.logstream.is_none() && !self.paused(now) { "warning".into() } else { "ok".into() },
                    format!("System log fault stream {}", if self.logstream.is_some() { "running" } else if c.log_stream { "not running" } else { "turned off in the config" }),
                ),
            ],
        ));
        let gw = if !c.gateway_enabled {
            ("ok".to_string(), "Gateway check turned off".to_string())
        } else if self.gwc.fails >= c.gateway_failures {
            ("error".into(), format!("Not answering: {}", self.gwc.last_error))
        } else if self.gwc.last_ok_ms > 0 {
            ("ok".into(), format!("Answering (last checked {})", celador_core::util::fmt_time(self.gwc.last_ok_ms)))
        } else if self.gwc.fails > 0 {
            ("warning".into(), format!("Last check failed: {}", self.gwc.last_error))
        } else {
            ("unknown".into(), "Not checked yet".into())
        };
        areas.push(("Hermes gateway", vec![gw]));
        let mode = if c.dev { "dev mode (only test processes may be force quit or suspended)" } else if self.euid == 0 { "root" } else { "unprivileged" };
        let mut cel = vec![
            ("ok".to_string(), format!("Running as {mode}, version {VERSION}")),
            ("ok".into(), format!("Data in {}", self.paths.dir)),
            ("ok".into(), format!("Emergency response mode: {}", c.emergency_mode_name())),
        ];
        let reasons = self.health.reasons(now, &c);
        if reasons.is_empty() {
            cel.push(("ok".into(), "Celador's own health: ok".into()));
        } else {
            cel.push(("warning".into(), format!("Celador degraded: {}", reasons.join("; "))));
        }
        if self.paused(now) {
            cel.push(("warning".into(), "Paused".into()));
        }
        areas.push(("Celador", cel));
        let open: Vec<Finding> = self.store.sorted_open().into_iter().cloned().collect();
        let mut out_areas = Vec::new();
        for (name, mut items) in areas {
            for f in open.iter().filter(|f| celador_core::checks::area_of(&f.check) == name) {
                items.push((f.level.name().to_string(), format!("[{}] {}", f.id, f.title)));
            }
            out_areas.push(json::obj(vec![
                ("area", json::s(name)),
                ("items", json::arr(items.into_iter().map(|(s, t)| json::obj(vec![("status", json::s(&s)), ("text", json::s(&t))])).collect())),
            ]));
        }
        let others: Vec<J> = open
            .iter()
            .filter(|f| celador_core::checks::area_of(&f.check) == "Other")
            .map(|f| json::obj(vec![("status", json::s(f.level.name())), ("text", json::s(&format!("[{}] {}", f.id, f.title)))]))
            .collect();
        if !others.is_empty() {
            out_areas.push(json::obj(vec![("area", json::s("Other")), ("items", json::arr(others))]));
        }
        let hkj = self.hk_checkup_json();
        json::obj(vec![
            ("t_ms", json::u(now)),
            ("areas", json::arr(out_areas)),
            ("suggestions", json::get(&hkj, "suggestions").cloned().unwrap_or(J::Array(vec![]))),
            ("housekeeping", hkj),
            ("errors", json::u(open.iter().filter(|f| f.level == Level::Error).count() as u64)),
            ("warnings", json::u(open.iter().filter(|f| f.level == Level::Warning).count() as u64)),
        ])
    }
}
