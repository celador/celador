//! The profile report: `celador profile [--md] [program]` and the menu's
//! "This Mac's profile". Built on the I/O thread from the kept digests plus
//! today so far, so it is never empty on day 1 and says how many days and
//! hours of data it rests on.

use super::day::*;
use super::model::{Chronic, Normal, ProgNormal, Profile};
use super::seed::Seeds;
use crate::findings::IgnoreRule;
use crate::json::{self, J};
use crate::util::{fmt_bytes, fmt_duration, fmt_time};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct KnownItem {
    pub label: String,
    pub plist: String,
    pub first_seen_ms: u64,
    /// Seen at the first scan (what existed when Celador started).
    pub seeded: bool,
}

pub struct ReportIn<'a> {
    /// Kept days plus today so far.
    pub view: &'a Profile,
    /// The profile the checks judge by (complete days only).
    pub judged: &'a Profile,
    pub seeds: &'a Seeds,
    pub items: &'a [KnownItem],
    /// Open findings marked chronic now: (id, title).
    pub chronic_open: &'a [(String, String)],
    /// Ignore rules (the config's and the owner's): a Chronic entry one covers
    /// is not listed.
    pub ignores: &'a [IgnoreRule],
    pub today_hours: f32,
    pub now: u64,
    pub program: Option<&'a str>,
}

pub fn fmt_metric(m: usize, v: f32) -> String {
    let v = v as f64;
    match m {
        0 => {
            if v < 1.0 {
                format!("{v:.1}%")
            } else {
                format!("{v:.0}%")
            }
        }
        1 => fmt_bytes((v * 1_048_576.0) as u64),
        2 | 3 | 5 => format!("{v:.0}"),
        4 => {
            if v < 0.1 {
                format!("{:.0} KB/s", v * 1024.0)
            } else {
                format!("{v:.1} MB/s")
            }
        }
        _ => fmt_duration(v as u64),
    }
}

pub fn fmt_machine(m: usize, v: f32) -> String {
    let v = v as f64;
    match m {
        0 => format!("{v:.1}"),
        1 => crate::sample::pressure_name(if v < 1.5 { 1 } else if v < 3.0 { 2 } else { 4 }).to_string(),
        2 => fmt_bytes((v * 1_048_576.0) as u64),
        3 => format!("{v:.0}/s"),
        4 => format!("{v:.0}"),
        _ => format!("{v:.0}%"),
    }
}

fn pair(n: &Normal, f: &dyn Fn(f32) -> String) -> String {
    match (n.p50, n.p95) {
        (Some(a), Some(b)) => format!("{} / {}", f(a), f(b)),
        _ => "unknown".into(),
    }
}

fn who(uid: u32) -> String {
    if uid == u32::MAX {
        "-".into()
    } else {
        crate::ffi::sys::user_name(uid).unwrap_or_else(|| uid.to_string())
    }
}

fn usually_runs(p: &ProgNormal, now: u64) -> String {
    if p.long_running() {
        let up = if p.oldest_start_us != u64::MAX && p.oldest_start_us > 0 { format!(", up {}", fmt_duration((now * 1000).saturating_sub(p.oldest_start_us) / 1_000_000)) } else { String::new() };
        return format!("continuously{up}");
    }
    match p.life.p50 {
        Some(l) => format!("{} a run, {:.0}% of the time", fmt_duration(l as u64), p.presence * 100.0),
        None => format!("{:.0}% of the time", p.presence * 100.0),
    }
}

fn status(p: &ProgNormal, judged: &Profile) -> &'static str {
    match judged.find(&p.path, p.uid).and_then(|i| judged.get(i)) {
        Some(j) if !j.provisional => "judged",
        _ => "provisional",
    }
}

fn matches(p: &ProgNormal, q: &str) -> bool {
    p.path.contains(q) || p.name.eq_ignore_ascii_case(q)
}

/// All chronic entries: the profile's and the day-1 seeds', less those an
/// unconditional ignore rule covers (`celador ignore`, `celador act c… ignore`,
/// the menu's "Ignore"): the owner said they know about them.
pub fn chronic_list<'a>(judged: &'a Profile, seeds: &'a Seeds, ignores: &[IgnoreRule]) -> Vec<&'a Chronic> {
    let mut v: Vec<&Chronic> = Vec::new();
    for c in judged.chronic.iter().chain(seeds.chronic.iter()) {
        if !v.iter().any(|x| x.fp == c.fp) && !ignores.iter().any(|r| r.matches_fingerprint(&c.fp)) {
            v.push(c);
        }
    }
    v
}

pub fn chronic_json(c: &Chronic) -> J {
    json::obj(vec![
        ("id", json::s(&c.id())),
        ("fingerprint", json::s(&c.fp)),
        ("check", json::s(&c.check)),
        ("program", json::s(&c.program)),
        ("uid", if c.uid == u32::MAX { J::Null } else { json::u(c.uid as u64) }),
        ("title", json::s(&c.title)),
        ("days", json::u(c.days as u64)),
        ("of_days", json::u(c.of_days as u64)),
        ("typical", json::n(c.typical)),
        ("source", json::s(&c.source)),
        ("machine", json::b(c.machine)),
    ])
}

fn normal_json(n: &Normal) -> J {
    let o = |x: Option<f32>| x.map(json::n).unwrap_or(J::Null);
    json::obj(vec![("p50", o(n.p50)), ("p95", o(n.p95)), ("hours", json::n(n.hours)), ("max", json::n(n.max)), ("mean", o(n.mean))])
}

pub fn prog_json(p: &ProgNormal, judged: &Profile) -> J {
    let mut m = Vec::new();
    for (i, n) in p.m.iter().enumerate() {
        m.push((METRIC_NAMES[i], normal_json(n)));
    }
    let uf: Vec<J> = p
        .uf
        .iter()
        .enumerate()
        .filter(|(_, (h, _))| *h > 0.0)
        .map(|(i, (h, mx))| json::obj(vec![("metric", json::s(METRIC_NAMES[i])), ("hours", json::n(*h)), ("max", json::n(*mx))]))
        .collect();
    json::obj(vec![
        ("id", json::s(&p.id())),
        ("path", json::s(&p.path)),
        ("name", json::s(&p.name)),
        ("uid", json::u(p.uid as u64)),
        ("hours", json::n(p.hours)),
        ("days_seen", json::u(p.days_seen as u64)),
        ("first_date", json::s(&fmt_date(p.first_date))),
        ("last_date", json::s(&fmt_date(p.last_date))),
        ("status", json::s(status(p, judged))),
        ("metrics", json::obj(m)),
        ("copies", normal_json(&p.copies)),
        ("lifetime_s", normal_json(&p.life)),
        ("exits", json::u(p.exits as u64)),
        ("presence", json::n(p.presence)),
        ("long_running", json::b(p.long_running())),
        ("unknown_hours", json::n(p.unknown_hours)),
        ("restarts_per_day", json::n(p.restarts_per_day)),
        ("crashes_per_day", json::n(p.crashes_per_day)),
        ("under_finding", json::arr(uf)),
    ])
}

pub fn report_json(r: &ReportIn) -> J {
    let v = r.view;
    let progs: Vec<J> = v.progs.iter().filter(|p| r.program.is_none_or(|q| matches(p, q))).take(if r.program.is_some() { 50 } else { 512 }).map(|p| prog_json(p, r.judged)).collect();
    let mut machine = Vec::new();
    for (pi, part) in v.machine.iter().enumerate() {
        let mut ms = Vec::new();
        for (m, n) in part.iter().enumerate() {
            ms.push((MACHINE_NAMES[m], normal_json(n)));
        }
        machine.push((PARTS[pi], json::obj(ms)));
    }
    json::obj(vec![
        ("days", json::u(v.days.len() as u64)),
        ("judged_days", json::u(r.judged.days.len() as u64)),
        ("dates", json::arr(v.days.iter().map(|d| json::s(&fmt_date(*d))).collect())),
        ("today_hours", json::n(r.today_hours)),
        ("hours", json::n(v.machine_hours)),
        ("learning_day", json::u(learning_day(r.judged))),
        ("programs", json::arr(progs)),
        ("machine", json::obj(machine)),
        ("disk_trend_pct_per_day", v.disk_trend.map(json::n).unwrap_or(J::Null)),
        ("chronic", json::arr(chronic_list(r.judged, r.seeds, r.ignores).into_iter().map(chronic_json).collect())),
        ("chronic_open", json::arr(r.chronic_open.iter().map(|(id, t)| json::obj(vec![("id", json::s(id)), ("title", json::s(t))])).collect())),
        ("seeds", r.seeds.to_json()),
        ("items", json::u(r.items.len() as u64)),
        ("evicted", json::u(v.evicted as u64)),
        ("dropped_days", json::u(v.dropped.len() as u64)),
        ("computed_ms", json::u(r.judged.computed_ms)),
    ])
}

/// Day N of the 28-day learning window (complete days so far + today).
pub fn learning_day(judged: &Profile) -> u64 {
    (judged.days.len() as u64 + 1).min(28)
}

pub fn report_md(r: &ReportIn) -> String {
    let v = r.view;
    let mut o = String::new();
    let days = v.days.len();
    o.push_str("# What is normal on this Mac\n\n");
    let complete = r.judged.days.len();
    o.push_str(&format!(
        "Based on {complete} complete day{} of data plus today so far: {days} day{} and {:.1} hours of samples in all ({:.1} h today). Learning day {} of 28. Generated {}.\n\n",
        if complete == 1 { "" } else { "s" },
        if days == 1 { "" } else { "s" },
        v.machine_hours,
        r.today_hours,
        learning_day(r.judged),
        fmt_time(r.now)
    ));
    o.push_str("Typical / high end are the 50th / 95th percentiles of time-weighted samples: estimates accurate to about one bin (±5%). A program is judged against its own normal once it has 24 hours of samples; until then it is provisional and only the fixed limits apply.\n\n");
    if let Some(q) = r.program {
        let hits: Vec<&ProgNormal> = v.progs.iter().filter(|p| matches(p, q)).collect();
        if hits.is_empty() {
            o.push_str(&format!("No program matching `{q}` in the profile.\n"));
        }
        for p in hits.iter().take(10) {
            o.push_str(&format!("## {} ({}, user {})\n\n", p.name, p.path, who(p.uid)));
            o.push_str(&format!("- Status: {} · {:.1} hours of samples over {} day(s), {} to {} · id {}\n", status(p, r.judged), p.hours, p.days_seen, fmt_date(p.first_date), fmt_date(p.last_date), p.id()));
            o.push_str(&format!("- Usually runs: {}; copies typical / high {}\n", usually_runs(p, r.now), pair(&p.copies, &|x| format!("{x:.0}"))));
            for m in 0..NI {
                let n = &p.m[m];
                let mean = n.mean.map(|x| fmt_metric(m, x)).unwrap_or_else(|| "unknown".into());
                o.push_str(&format!("- {}: typical / high {} · mean {} · max {} · {:.1} h of samples\n", METRIC_NAMES[m], pair(n, &|x| fmt_metric(m, x)), mean, fmt_metric(m, n.max), n.hours));
            }
            if p.unknown_hours > 0.0 {
                o.push_str(&format!("- Not readable for {:.1} h (another user's process while Celador runs unprivileged): those values are unknown, not zero\n", p.unknown_hours));
            }
            o.push_str(&format!("- Restarts a day {:.1} · crash reports a day {:.1} · exits seen {}\n", p.restarts_per_day, p.crashes_per_day, p.exits));
            for (m, (h, mx)) in p.uf.iter().enumerate() {
                if *h > 0.0 {
                    o.push_str(&format!("- Under a finding (kept out of its normal): {} for {:.1} h, up to {}\n", METRIC_NAMES[m], h, fmt_metric(m, *mx)));
                }
            }
            o.push('\n');
        }
        return o;
    }
    // Machine
    o.push_str("## The machine, by part of day\n\n| typical / high | night | morning | afternoon | evening |\n|---|---|---|---|---|\n");
    for m in 0..NMM {
        o.push_str(&format!("| {} |", MACHINE_NAMES[m]));
        for part in &v.machine {
            let n = &part[m];
            o.push_str(&format!(" {} |", if n.hours > 0.0 { pair(n, &|x| fmt_machine(m, x)) } else { "no data".into() }));
        }
        o.push('\n');
    }
    match v.disk_trend {
        Some(t) => o.push_str(&format!("\nFree disk trend: {t:+.2} percentage points a day.\n\n")),
        None => o.push_str("\nFree disk trend: needs 2 days of data.\n\n"),
    }
    // Programs
    let total = v.progs.len();
    let provisional = v.progs.iter().filter(|p| status(p, r.judged) == "provisional").count();
    o.push_str(&format!("## Programs ({total}; {provisional} provisional; the 40 with the most hours)\n\n"));
    o.push_str("| program | user | hours | copies | CPU | memory | threads | open files | disk I/O | usually runs | status |\n|---|---|---|---|---|---|---|---|---|---|---|\n");
    for p in v.progs.iter().take(40) {
        let cell = |m: usize| if p.m[m].hours > 0.0 { pair(&p.m[m], &|x| fmt_metric(m, x)) } else { "unknown".into() };
        o.push_str(&format!(
            "| {} | {} | {:.1} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            p.name,
            who(p.uid),
            p.hours,
            pair(&p.copies, &|x| format!("{x:.0}")),
            cell(0),
            cell(1),
            cell(2),
            cell(3),
            cell(4),
            usually_runs(p, r.now),
            status(p, r.judged)
        ));
    }
    let unknown: Vec<&ProgNormal> = v.progs.iter().filter(|p| p.unknown_hours > 0.0 && p.m[1].hours == 0.0).collect();
    if !unknown.is_empty() {
        o.push_str(&format!(
            "\n{} programs ran only as processes Celador couldn't measure (other users' while it runs unprivileged): their CPU and memory are unknown, not zero. For example: {}.\n",
            unknown.len(),
            unknown.iter().take(8).map(|p| format!("{} ({})", p.name, who(p.uid))).collect::<Vec<_>>().join(", ")
        ));
    }
    // Chronic
    o.push_str("\n## Chronic: usual here, but unhealthy\n\n");
    let chronic = chronic_list(r.judged, r.seeds, r.ignores);
    if chronic.is_empty() && r.chronic_open.is_empty() {
        o.push_str("None yet.\n");
    }
    for c in chronic {
        let days = if c.title.contains(" days") { String::new() } else { format!(" — {} of {} days", c.days, c.of_days) };
        o.push_str(&format!("- {}{days} · from {} · id {}\n", c.title, c.source, c.id()));
    }
    for (id, t) in r.chronic_open {
        o.push_str(&format!("- now: {t} [{id}]\n"));
    }
    // What normally exists
    let long: Vec<&ProgNormal> = v.progs.iter().filter(|p| p.long_running()).collect();
    o.push_str(&format!(
        "\n## What normally exists\n\n- {} programs seen; {} long-running services (running {}% of the time or more), for example: {}\n- {} launchd jobs and startup items known ({} present at the first scan)\n",
        total,
        long.len(),
        90,
        long.iter().take(12).map(|p| p.name.to_string()).collect::<Vec<_>>().join(", "),
        r.items.len(),
        r.items.iter().filter(|i| i.seeded).count()
    ));
    // What changed this week
    let today = local_date(r.now);
    let week = date_days(today) - 7;
    let new_progs: Vec<&ProgNormal> = v.progs.iter().filter(|p| date_days(p.first_date) > week && v.days.first().is_some_and(|d| date_days(*d) <= week)).collect();
    let gone: Vec<&ProgNormal> = v.progs.iter().filter(|p| date_days(p.last_date) <= week).collect();
    let new_items: Vec<&KnownItem> = r.items.iter().filter(|i| !i.seeded && r.now.saturating_sub(i.first_seen_ms) < 7 * 86_400_000).collect();
    o.push_str("\n## What changed this week\n\n");
    if v.days.first().is_none_or(|d| date_days(*d) > week) {
        o.push_str("- Less than a week of data: everything is new to Celador.\n");
    } else {
        o.push_str(&format!("- New programs: {}\n", if new_progs.is_empty() { "none".into() } else { new_progs.iter().take(20).map(|p| p.name.to_string()).collect::<Vec<_>>().join(", ") }));
        o.push_str(&format!("- Not seen this week: {}\n", if gone.is_empty() { "none".into() } else { gone.iter().take(20).map(|p| p.name.to_string()).collect::<Vec<_>>().join(", ") }));
    }
    o.push_str(&format!("- New startup items and launchd jobs: {}\n", if new_items.is_empty() { "none".into() } else { new_items.iter().map(|i| i.label.clone()).collect::<Vec<_>>().join(", ") }));
    // Seeds
    o.push_str(&format!("\n## From macOS history (read at the first start, {})\n\nKept apart from the percentiles.\n\n", if r.seeds.taken_ms > 0 { fmt_time(r.seeds.taken_ms) } else { "not read yet".into() }));
    let mut by_src: Vec<(&str, Vec<&super::seed::Seed>)> = Vec::new();
    for s in &r.seeds.items {
        match by_src.iter_mut().find(|x| x.0 == s.source) {
            Some(x) => x.1.push(s),
            None => by_src.push((&s.source, vec![s])),
        }
    }
    for (src, items) in &by_src {
        o.push_str(&format!("- {src}: {} item(s)", items.len()));
        let show: Vec<String> = items.iter().take(8).map(|s| format!("{}: {}", crate::util::basename(&s.subject), s.text)).collect();
        if !show.is_empty() {
            o.push_str(&format!(" — {}", show.join("; ")));
        }
        o.push('\n');
    }
    if r.seeds.apps_known + r.seeds.apps_unknown > 0 {
        o.push_str(&format!("- Apps: {} with a last-used date, {} with none (unknown, not unused)\n", r.seeds.apps_known, r.seeds.apps_unknown));
    }
    for n in &r.seeds.notes {
        o.push_str(&format!("- Not read: {n}\n"));
    }
    // Left out
    o.push_str("\n## Left out\n\n");
    o.push_str(&format!("- Outlier days left out (a day's 95th percentile above 3x the program's usual): {}\n", v.dropped.len()));
    for d in v.dropped.iter().take(10) {
        o.push_str(&format!("  - {} {} on {}: {} vs usual {}\n", d.program, METRIC_NAMES[d.metric as usize], fmt_date(d.date), fmt_metric(d.metric as usize, d.p95), fmt_metric(d.metric as usize, d.median_p95)));
    }
    o.push_str(&format!("- Programs dropped at the 512-program cap: {}\n", v.evicted));
    let ufh: f32 = v.progs.iter().map(|p| p.uf.iter().map(|x| x.0).sum::<f32>()).sum();
    o.push_str(&format!("- Samples kept out while a finding was open (kept as evidence, not as normal): {ufh:.1} program-hours\n"));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(fp: &str) -> Chronic {
        let mut it = fp.split('|');
        Chronic { fp: fp.into(), check: it.next().unwrap().into(), program: it.next().unwrap().into(), ..Default::default() }
    }

    #[test]
    fn chronic_list_merges_seeds_and_hides_what_an_ignore_rule_covers() {
        let mut judged = Profile::default();
        judged.chronic = vec![c("crash_loop|tccd|501|"), c("hog|Xcode|501|")];
        let seeds = Seeds { chronic: vec![c("crash_loop|tccd|501|"), c("crash_loop|routined|501|")], ..Default::default() };
        let fps = |v: Vec<&Chronic>| v.into_iter().map(|x| x.fp.clone()).collect::<Vec<_>>();
        // No rules: both lists, each fingerprint once.
        assert_eq!(fps(chronic_list(&judged, &seeds, &[])), ["crash_loop|tccd|501|", "hog|Xcode|501|", "crash_loop|routined|501|"]);
        // An unconditional rule hides the entry, from the profile and the seeds alike.
        let rules: Vec<IgnoreRule> = ["crash_loop|tccd|*|*", "crash_loop|routined|*|*"].iter().filter_map(|s| IgnoreRule::parse(s)).collect();
        assert_eq!(fps(chronic_list(&judged, &seeds, &rules)), ["hog|Xcode|501|"]);
        // A conditional rule describes a moment and hides nothing here.
        let cond: Vec<IgnoreRule> = IgnoreRule::parse("*|tccd|*|*|uptime_lt_min:45").into_iter().collect();
        assert_eq!(chronic_list(&judged, &seeds, &cond).len(), 3);
    }
}
