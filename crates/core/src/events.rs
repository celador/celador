//! events.log: one JSON object per line. Every finding opening, changing
//! level and closing, every action Celador takes, and debug notes. Capped at
//! `max_bytes`, rotated to events.log.1.

use crate::findings::{Event, Level};
use crate::json::{self, J};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};

pub struct EventLog {
    path: String,
    file: Option<File>,
    size: u64,
    max_bytes: u64,
    /// Lines not written yet (a write failed): kept in memory, bounded,
    /// and written in order once writing works again.
    pending: std::collections::VecDeque<String>,
    /// Lines dropped because `pending` was full.
    pub lost: u64,
    /// Test hook (dev mode): behave as if every write failed.
    pub fail: bool,
}

const PENDING_MAX: usize = 4096;

pub fn event_to_json(e: &Event) -> J {
    json::obj(vec![
        ("t", json::u(e.t_ms)),
        ("level", json::s(e.level.name())),
        ("kind", json::s(e.kind)),
        ("id", json::s(&e.id)),
        ("fingerprint", json::s(&e.fp)),
        ("msg", json::s(&e.msg)),
    ])
}

fn intern_kind(k: &str) -> &'static str {
    match k {
        "open" => "open",
        "level" => "level",
        "close" => "close",
        "action" => "action",
        "emergency" => "emergency",
        "debug" => "debug",
        _ => "info",
    }
}

pub fn event_from_json(v: &J) -> Option<Event> {
    Some(Event {
        t_ms: json::get_u64(v, "t")?,
        level: Level::parse(json::get_str(v, "level")?)?,
        kind: intern_kind(json::get_str(v, "kind").unwrap_or("info")),
        id: json::get_str(v, "id").unwrap_or("").to_string(),
        fp: json::get_str(v, "fingerprint").unwrap_or("").to_string(),
        msg: json::get_str(v, "msg").unwrap_or("").to_string(),
    })
}

impl EventLog {
    pub fn open(path: &str, max_bytes: u64) -> EventLog {
        let file = OpenOptions::new().create(true).append(true).open(path).ok();
        let size = file.as_ref().and_then(|f| f.metadata().ok()).map(|m| m.len()).unwrap_or(0);
        EventLog { path: path.to_string(), file, size, max_bytes, pending: Default::default(), lost: 0, fail: false }
    }

    pub fn append(&mut self, e: &Event) {
        let mut line = json::to_string(&event_to_json(e));
        line.push('\n');
        if self.pending.len() >= PENDING_MAX {
            self.pending.pop_front();
            self.lost += 1;
        }
        self.pending.push_back(line);
        self.retry();
    }

    /// Lines waiting in memory.
    pub fn backlog(&self) -> usize {
        self.pending.len()
    }

    /// Write what is pending. False if something is still waiting.
    pub fn retry(&mut self) -> bool {
        if self.fail {
            return self.pending.is_empty();
        }
        while let Some(len) = self.pending.front().map(|l| l.len() as u64) {
            if self.size + len > self.max_bytes {
                self.rotate();
            }
            if self.file.is_none() {
                self.file = OpenOptions::new().create(true).append(true).open(&self.path).ok();
                self.size = self.file.as_ref().and_then(|f| f.metadata().ok()).map(|m| m.len()).unwrap_or(0);
            }
            let (Some(f), Some(line)) = (self.file.as_mut(), self.pending.front()) else { return false };
            if f.write_all(line.as_bytes()).is_err() {
                self.file = None;
                return false;
            }
            self.size += len;
            self.pending.pop_front();
        }
        true
    }

    fn rotate(&mut self) {
        self.file = None;
        let _ = std::fs::rename(&self.path, format!("{}.1", self.path));
        self.file = OpenOptions::new().create(true).append(true).open(&self.path).ok();
        self.size = 0;
    }

    /// Events with t >= since and level >= min, oldest first, at most `limit`
    /// (the newest ones are kept).
    pub fn read(&self, since_ms: u64, min: Level, limit: usize) -> Vec<Event> {
        read_events(&self.path, since_ms, min, limit)
    }
}

pub fn read_events(path: &str, since_ms: u64, min: Level, limit: usize) -> Vec<Event> {
    let mut out = Vec::new();
    for p in [format!("{path}.1"), path.to_string()] {
        let Ok(f) = File::open(&p) else { continue };
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            if let Ok(v) = json::parse(&line) {
                if let Some(e) = event_from_json(&v) {
                    if e.t_ms >= since_ms && e.level >= min {
                        out.push(e);
                    }
                }
            }
        }
    }
    if out.len() > limit {
        out.drain(..out.len() - limit);
    }
    out
}

#[cfg(test)]
mod pending_tests {
    use super::*;
    #[test]
    fn failed_writes_are_kept_and_written_in_order_later() {
        let dir = std::env::temp_dir().join(format!("celador-ev-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("events.log").to_string_lossy().to_string();
        let _ = std::fs::remove_file(&p);
        let mut l = EventLog::open(&p, 1 << 20);
        let ev = |m: &str| Event::new(1, Level::Info, "action", m.to_string());
        l.append(&ev("one"));
        l.fail = true;
        l.append(&ev("two"));
        l.append(&ev("three"));
        assert_eq!(l.backlog(), 2);
        assert_eq!(read_events(&p, 0, Level::Debug, 10).len(), 1);
        l.fail = false;
        assert!(l.retry());
        let got: Vec<String> = read_events(&p, 0, Level::Debug, 10).into_iter().map(|e| e.msg).collect();
        assert_eq!(got, vec!["one", "two", "three"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn append_read_rotate() {
        let p = std::env::temp_dir().join(format!("celador-ev-{}.log", std::process::id()));
        let p = p.to_string_lossy().into_owned();
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{p}.1"));
        let mut l = EventLog::open(&p, 600);
        for i in 0..10 {
            l.append(&Event::new(i * 1000, if i % 2 == 0 { Level::Debug } else { Level::Warning }, "info", format!("event {i}")));
        }
        let all = l.read(0, Level::Debug, 1000);
        assert!(std::path::Path::new(&format!("{p}.1")).exists(), "rotated");
        assert!(!all.is_empty() && all.len() <= 10);
        assert_eq!(all.last().unwrap().msg, "event 9");
        let warn = l.read(0, Level::Warning, 1000);
        assert!(warn.iter().all(|e| e.level == Level::Warning));
        let recent = l.read(8000, Level::Debug, 1000);
        assert_eq!(recent.len(), 2);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{p}.1"));
    }
}
