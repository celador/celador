//! Day-1 seeds: what macOS already knows about this Mac, read once at the
//! first start so the profile is useful at once. Every seed says where it
//! came from, and none is mixed into the percentiles (SPEC: "No waiting
//! period"). Sources: crash and memory-kill reports on disk (names and
//! dates only, plus the Jetsam kill reasons), launchd job states, app
//! last-used dates (Spotlight, through `mdls` on the helper thread), and
//! how long each process has been running.

use super::model::Chronic;
use crate::json::{self, J};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seed {
    /// Program name, app bundle path or launchd label.
    pub subject: String,
    pub uid: Option<u32>,
    pub source: String,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct Seeds {
    pub taken_ms: u64,
    pub items: Vec<Seed>,
    pub chronic: Vec<Chronic>,
    /// What couldn't be read, and why.
    pub notes: Vec<String>,
    pub apps_known: u32,
    pub apps_unknown: u32,
    /// How the crash part was read (`CRASH_REV`). Older seeds are re-read
    /// once at start: their counts include reports that weren't crashes.
    pub crash_rev: u32,
}

/// 2: crash reports where launchd stopped the service
/// (`reports::sigterm_timeout`) are left out.
pub const CRASH_REV: u32 = 2;

pub const SRC_CRASH: &str = "macOS crash reports";
pub const SRC_JETSAM: &str = "macOS memory-kill (JetsamEvent) reports";
pub const SRC_LAUNCHD: &str = "launchd job state";
pub const SRC_APPS: &str = "Spotlight last-used date";
pub const SRC_AGE: &str = "process age";

/// Crash reports per program from report file names and dates (no
/// contents read), within the last `days`. `files`: (name, mtime ms, uid
/// of the folder's account or None for /Library).
pub fn crash_seeds(files: &[(String, u64, Option<u32>)], now: u64, days: u64, min_days: u32, per_day: f64) -> (Vec<Seed>, Vec<Chronic>) {
    use crate::checks::reports::{classify, Kind};
    use std::collections::{BTreeMap, BTreeSet};
    let from = now.saturating_sub(days * 86_400_000);
    let mut by: BTreeMap<(String, Option<u32>), (u32, BTreeSet<u32>, u64)> = BTreeMap::new();
    for (name, mtime, uid) in files {
        if *mtime < from {
            continue;
        }
        let Some((kind, program)) = classify(name, "") else { continue };
        if kind != Kind::Crash {
            continue;
        }
        let e = by.entry((program, *uid)).or_default();
        e.0 += 1;
        e.1.insert(super::day::local_date(*mtime));
        e.2 = e.2.max(*mtime);
    }
    let mut seeds = Vec::new();
    let mut chronic = Vec::new();
    for ((program, uid), (n, dates, last)) in by {
        let k = dates.len() as u32;
        seeds.push(Seed {
            subject: program.clone(),
            uid,
            source: SRC_CRASH.into(),
            text: format!("{n} crash report{} in the last {days} days, on {k} day{} (last {})", if n == 1 { "" } else { "s" }, if k == 1 { "" } else { "s" }, crate::util::fmt_time(last)),
        });
        if k >= min_days && n as f64 / k as f64 >= per_day {
            chronic.push(Chronic {
                fp: format!("crash_loop|{program}|{}|", uid.map(|u| u.to_string()).unwrap_or_else(|| "-".into())),
                check: "crash_loop".into(),
                program: program.clone(),
                uid: uid.unwrap_or(u32::MAX),
                title: format!("{program} crashed {n} times on {k} of the last {days} days"),
                level: 2,
                days: k as u16,
                of_days: days as u16,
                typical: n as f32 / k as f32,
                source: SRC_CRASH.into(),
                ..Default::default()
            });
        }
    }
    seeds.sort_by(|a, b| a.subject.cmp(&b.subject));
    (seeds, chronic)
}

/// Parse `mdls -raw -nullMarker (null) -name kMDItemCFBundleIdentifier
/// -name kMDItemLastUsedDate <apps...>`: NUL-separated (bundle id, date)
/// pairs, in the order of the apps. A missing date is unknown, not never.
pub fn parse_mdls(apps: &[String], out: &str) -> (Vec<Seed>, u32, u32) {
    let vals: Vec<&str> = out.split('\0').collect();
    let mut seeds = Vec::new();
    let (mut known, mut unknown) = (0, 0);
    for (i, app) in apps.iter().enumerate() {
        let date = vals.get(i * 2 + 1).map(|s| s.trim()).unwrap_or("(null)");
        let text = if date.is_empty() || date == "(null)" {
            unknown += 1;
            "last use unknown (Spotlight has no date)".to_string()
        } else {
            known += 1;
            format!("last opened {}", date.split(' ').next().unwrap_or(date))
        };
        seeds.push(Seed { subject: app.clone(), uid: None, source: SRC_APPS.into(), text });
    }
    (seeds, known, unknown)
}

impl Seeds {
    /// Put a fresh read of the crash and memory-kill reports in place of
    /// the old one (the rest of the seeds stays as it was taken).
    pub fn replace_reports(&mut self, items: Vec<Seed>, chronic: Vec<Chronic>, notes: Vec<String>) {
        self.items.retain(|s| s.source != SRC_CRASH && s.source != SRC_JETSAM);
        self.items.extend(items);
        self.chronic.retain(|c| c.source != SRC_CRASH);
        self.chronic.extend(chronic);
        self.notes.retain(|n| !n.starts_with("reports: "));
        self.notes.extend(notes);
        self.crash_rev = CRASH_REV;
    }

    pub fn to_json(&self) -> J {
        let chronic = |c: &Chronic| {
            json::obj(vec![
                ("fp", json::s(&c.fp)),
                ("check", json::s(&c.check)),
                ("program", json::s(&c.program)),
                ("uid", json::u(c.uid as u64)),
                ("title", json::s(&c.title)),
                ("days", json::u(c.days as u64)),
                ("of_days", json::u(c.of_days as u64)),
                ("typical", json::n(c.typical)),
                ("source", json::s(&c.source)),
            ])
        };
        json::obj(vec![
            ("version", json::u(1)),
            ("taken_ms", json::u(self.taken_ms)),
            ("crash_rev", json::u(self.crash_rev as u64)),
            (
                "items",
                json::arr(
                    self.items
                        .iter()
                        .map(|s| json::obj(vec![("subject", json::s(&s.subject)), ("uid", s.uid.map(|u| json::u(u as u64)).unwrap_or(J::Null)), ("source", json::s(&s.source)), ("text", json::s(&s.text))]))
                        .collect(),
                ),
            ),
            ("chronic", json::arr(self.chronic.iter().map(chronic).collect())),
            ("notes", json::strs(&self.notes)),
            ("apps_known", json::u(self.apps_known as u64)),
            ("apps_unknown", json::u(self.apps_unknown as u64)),
        ])
    }

    pub fn from_json(v: &J) -> Seeds {
        let mut s = Seeds { taken_ms: json::get_u64(v, "taken_ms").unwrap_or(0), crash_rev: json::get_u64(v, "crash_rev").unwrap_or(1) as u32, ..Default::default() };
        for x in json::get_arr(v, "items").cloned().unwrap_or_default() {
            s.items.push(Seed {
                subject: json::get_str(&x, "subject").unwrap_or("").into(),
                uid: json::get_u64(&x, "uid").map(|u| u as u32),
                source: json::get_str(&x, "source").unwrap_or("").into(),
                text: json::get_str(&x, "text").unwrap_or("").into(),
            });
        }
        for x in json::get_arr(v, "chronic").cloned().unwrap_or_default() {
            s.chronic.push(Chronic {
                fp: json::get_str(&x, "fp").unwrap_or("").into(),
                check: json::get_str(&x, "check").unwrap_or("").into(),
                program: json::get_str(&x, "program").unwrap_or("").into(),
                uid: json::get_u64(&x, "uid").unwrap_or(u32::MAX as u64) as u32,
                title: json::get_str(&x, "title").unwrap_or("").into(),
                level: 2,
                days: json::get_u64(&x, "days").unwrap_or(0) as u16,
                of_days: json::get_u64(&x, "of_days").unwrap_or(0) as u16,
                typical: json::get_f64(&x, "typical").unwrap_or(0.0) as f32,
                source: json::get_str(&x, "source").unwrap_or("").into(),
                ..Default::default()
            });
        }
        s.notes = json::str_list(v, "notes").unwrap_or_default();
        s.apps_known = json::get_u64(v, "apps_known").unwrap_or(0) as u32;
        s.apps_unknown = json::get_u64(v, "apps_unknown").unwrap_or(0) as u32;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_795_000_000_000;

    #[test]
    fn crash_history_counts_by_program_and_day_and_seeds_chronic() {
        let mut files = Vec::new();
        for d in 0..5u64 {
            for k in 0..4u64 {
                files.push((format!("flakyd-2026-11-1{d}-10{k}000.ips"), NOW - d * 86_400_000 - k * 1000, None));
            }
        }
        files.push(("Safari-2026-11-17-100000.ips".into(), NOW, Some(501)));
        files.push(("JetsamEvent-2026-11-17-100000.ips".into(), NOW, None));
        files.push(("old-2025-01-01-100000.ips".into(), NOW - 400 * 86_400_000, None));
        let (seeds, chronic) = crash_seeds(&files, NOW, 28, 3, 3.0);
        assert_eq!(seeds.len(), 2, "{seeds:?}");
        let f = seeds.iter().find(|s| s.subject == "flakyd").unwrap();
        assert!(f.text.starts_with("20 crash reports") && f.text.contains("on 5 days"), "{}", f.text);
        assert_eq!(f.source, SRC_CRASH);
        assert_eq!(chronic.len(), 1);
        assert_eq!(chronic[0].fp, "crash_loop|flakyd|-|");
        assert_eq!(chronic[0].source, SRC_CRASH, "labelled with where it came from");
    }

    #[test]
    fn a_missing_last_used_date_is_unknown_not_never() {
        let apps = vec!["/Applications/A.app".to_string(), "/Applications/B.app".to_string()];
        let out = "com.a\u{0}2026-11-17 19:22:51 +0000\u{0}com.b\u{0}(null)";
        let (s, known, unknown) = parse_mdls(&apps, out);
        assert_eq!((known, unknown), (1, 1));
        assert!(s[0].text.contains("2026-11-17"));
        assert!(s[1].text.contains("unknown"));
    }

    #[test]
    fn seeds_roundtrip() {
        let s = Seeds { taken_ms: 5, items: vec![Seed { subject: "x".into(), uid: Some(501), source: SRC_AGE.into(), text: "running since".into() }], notes: vec!["n".into()], ..Default::default() };
        let t = Seeds::from_json(&json::parse(&json::to_string(&s.to_json())).unwrap());
        assert_eq!(t.items, s.items);
        assert_eq!(t.notes, s.notes);
        // Seeds written before crash_rev existed read as revision 1.
        assert_eq!(t.crash_rev, 0);
        assert_eq!(Seeds::from_json(&json::parse(r#"{"version":1,"taken_ms":5}"#).unwrap()).crash_rev, 1);
    }

    #[test]
    fn a_fresh_crash_read_replaces_only_the_report_seeds() {
        let crash = |subject: &str| Seed { subject: subject.into(), uid: Some(501), source: SRC_CRASH.into(), text: "n crash reports".into() };
        let mut s = Seeds {
            items: vec![crash("tccd"), Seed { subject: "Xcode".into(), uid: Some(501), source: SRC_APPS.into(), text: "last used".into() }],
            chronic: vec![Chronic { fp: "crash_loop|tccd|501|".into(), source: SRC_CRASH.into(), ..Default::default() }],
            notes: vec!["reports: /x: denied".into(), "app last-used dates: ok".into()],
            crash_rev: 1,
            ..Default::default()
        };
        s.replace_reports(vec![crash("intelligencetasksd")], vec![Chronic { fp: "crash_loop|intelligencetasksd|501|".into(), source: SRC_CRASH.into(), ..Default::default() }], vec![]);
        let subjects: Vec<&str> = s.items.iter().map(|x| x.subject.as_str()).collect();
        assert_eq!(subjects, ["Xcode", "intelligencetasksd"]);
        assert_eq!(s.chronic.len(), 1);
        assert_eq!(s.chronic[0].fp, "crash_loop|intelligencetasksd|501|");
        assert_eq!(s.notes, ["app last-used dates: ok"]);
        assert_eq!(s.crash_rev, CRASH_REV);
    }
}
