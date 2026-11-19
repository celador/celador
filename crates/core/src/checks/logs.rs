//! Log error spikes. A source with a profile (a day of minutes followed)
//! spikes at more than `log_profile_factor` (10x) its usual rate, and above
//! `log_profile_floor_per_min`, every minute for `log_spike_s`. Until a
//! source has a profile a fixed rate applies: more than `log_spike_per_min`
//! (30) matching lines a minute, every minute for `log_spike_s` (5 minutes). Sources are each configured
//! account's ~/.hermes/logs/*.log, every launchd job's stdout/stderr, and
//! processes in the system log's fault stream. A source that fell so far
//! behind that Celador skipped ahead counts as above the limit for that
//! minute (a log storm). The daemon feeds lines in; this counts per minute.

use crate::config::Config;
use crate::findings::{Level, Observation};
use std::collections::HashMap;

pub const CHECKS: &[&str] = &["log_spike"];

#[derive(Clone, Debug, Default)]
struct Source {
    display: String,
    label: String,
    uid: Option<u32>,
    count: u64,
    skipped: u64,
    first: String,
    /// Consecutive minutes above the limit.
    hot_minutes: u32,
    hot_total: u64,
    skipped_total: u64,
}

#[derive(Default)]
pub struct LogChecks {
    src: HashMap<String, Source>,
}

pub fn line_matches(line: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| line.contains(p.as_str()))
}

fn clip(line: &str) -> String {
    let mut l = line.trim().to_string();
    if l.len() > 300 {
        let mut cut = 300;
        while !l.is_char_boundary(cut) {
            cut -= 1;
        }
        l.truncate(cut);
    }
    l
}

impl LogChecks {
    /// Register a file source (its owner's uid goes into the fingerprint).
    pub fn register(&mut self, key: &str, display: &str, label: &str, uid: Option<u32>) {
        let s = self.src.entry(key.to_string()).or_default();
        s.display = display.to_string();
        s.label = label.to_string();
        s.uid = uid;
    }

    pub fn unregister_missing(&mut self, keep: &dyn Fn(&str) -> bool) {
        self.src.retain(|k, _| k.starts_with("fault:") || keep(k));
    }

    /// Count one matching line.
    pub fn hit(&mut self, key: &str, display: &str, line: &str) {
        let s = self.src.entry(key.to_string()).or_insert_with(|| Source { display: display.to_string(), ..Default::default() });
        s.count += 1;
        if s.first.is_empty() {
            s.first = clip(line);
        }
    }

    /// The source fell too far behind and Celador skipped `bytes`.
    pub fn skipped(&mut self, key: &str, display: &str, bytes: u64) {
        let s = self.src.entry(key.to_string()).or_insert_with(|| Source { display: display.to_string(), ..Default::default() });
        s.skipped += bytes;
    }

    pub fn sources(&self) -> usize {
        self.src.len()
    }

    /// This minute's matching lines per source so far: (key, display,
    /// label, uid, count, hot). For the profile's log error rates.
    pub fn minute_counts(&self) -> Vec<(String, String, String, Option<u32>, u64, bool)> {
        self.src.iter().map(|(k, s)| (k.clone(), s.display.clone(), s.label.clone(), s.uid, s.count, s.hot_minutes > 0)).collect()
    }

    /// Close the minute. `minutes` is how long it actually was (timers are
    /// on the uptime clock). `notes` gets per-source counts (debug level).
    /// `usual`: a source's usual error lines a minute, when it has a profile.
    pub fn eval_minute(&mut self, minutes: f64, cfg: &Config, notes: &mut Vec<String>, usual: &dyn Fn(&str) -> Option<f64>) -> Vec<Observation> {
        let mut out = Vec::new();
        let minutes = minutes.max(1.0 / 60.0);
        let need = (cfg.log_spike_s / 60).max(1) as u32;
        self.src.retain(|k, s| !(k.starts_with("fault:") && s.count == 0 && s.skipped == 0 && s.hot_minutes == 0));
        for (key, s) in self.src.iter_mut() {
            let per_min = s.count as f64 / minutes;
            if s.count > 0 {
                notes.push(format!("{}: {} error lines", s.display, s.count));
            }
            let u = usual(key);
            let limit = match u {
                Some(u) => (u * cfg.log_profile_factor).max(cfg.log_profile_floor_per_min),
                None => cfg.log_spike_per_min as f64,
            };
            let hot = per_min > limit || s.skipped > 0;
            if hot {
                s.hot_minutes += 1;
                s.hot_total += s.count;
                s.skipped_total += s.skipped;
            } else {
                s.hot_minutes = 0;
                s.hot_total = 0;
                s.skipped_total = 0;
            }
            if s.hot_minutes >= need {
                let avg = s.hot_total as f64 / s.hot_minutes as f64;
                let storm = if s.skipped_total > 0 { format!("; fell behind and skipped {}", crate::util::fmt_bytes(s.skipped_total)) } else { String::new() };
                let mut o = Observation::new(
                    "log_spike",
                    &s.display,
                    Level::Warning,
                    format!("{}: {:.0} error lines a minute for {}{storm}", s.display, avg, if s.hot_minutes == 1 { "1 minute".to_string() } else { format!("{} minutes", s.hot_minutes) }),
                )
                .metric(avg)
                .lasting(s.hot_minutes as u64 * 60)
                .detail(match u {
                    Some(u) => format!("limit {limit:.0} a minute for {need} minute(s): {}x its usual {u:.1} a minute (from the profile); first: {}", cfg.log_profile_factor, s.first),
                    None => format!("limit {} a minute for {} minute(s) (fixed until this source has a profile); first: {}", cfg.log_spike_per_min, need, s.first),
                });
                if let Some(u) = s.uid {
                    o.uid = u;
                }
                if !s.label.is_empty() {
                    o = o.label(&s.label);
                }
                out.push(o);
            } else if s.count > 0 {
                // keep the first line of the current hot streak as evidence
            }
            if !hot {
                s.first.clear();
            }
            s.count = 0;
            s.skipped = 0;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p = Config::default().log_patterns;
        assert!(line_matches("2026 ERROR boom", &p));
        assert!(line_matches("Traceback (most recent call last):", &p));
        assert!(!line_matches("all good", &p));
    }

    fn minute(l: &mut LogChecks, n: usize) -> Vec<Observation> {
        for _ in 0..n {
            l.hit("file:/tmp/a.log", "a.log", "ERROR x");
        }
        l.eval_minute(1.0, &Config::default(), &mut vec![], &|_| None)
    }

    #[test]
    fn fixed_rate_from_the_first_minute_sustained_for_five() {
        let mut l = LogChecks::default();
        l.register("file:/tmp/a.log", "a.log", "", Some(501));
        for _ in 0..4 {
            assert!(minute(&mut l, 40).is_empty(), "under 5 minutes");
        }
        let o = minute(&mut l, 40);
        assert_eq!(o.len(), 1, "5 minutes above 30/min: no baseline needed");
        assert_eq!(o[0].check, "log_spike");
        assert_eq!(o[0].uid, 501);
        assert!(o[0].detail.contains("ERROR x"));
        // A quiet minute resets the streak.
        assert!(minute(&mut l, 5).is_empty());
        for _ in 0..4 {
            assert!(minute(&mut l, 40).is_empty());
        }
    }

    #[test]
    fn thirty_a_minute_is_not_more_than_thirty() {
        let mut l = LogChecks::default();
        for _ in 0..10 {
            assert!(minute(&mut l, 30).is_empty());
        }
    }

    #[test]
    fn with_a_profile_the_limit_is_ten_times_the_usual_rate() {
        let c = Config::default();
        // A noisy log that usually logs 20 errors a minute: 40 is not a spike
        // (the fixed 30 would fire); 250 is.
        let mut l = LogChecks::default();
        let usual = |k: &str| (k == "file:/tmp/a.log").then_some(20.0);
        let mut o = vec![];
        for _ in 0..5 {
            for _ in 0..40 {
                l.hit("file:/tmp/a.log", "a.log", "ERROR x");
            }
            o = l.eval_minute(1.0, &c, &mut vec![], &usual);
        }
        assert!(o.is_empty(), "40/min is usual-ish for this source");
        for _ in 0..5 {
            for _ in 0..250 {
                l.hit("file:/tmp/a.log", "a.log", "ERROR x");
            }
            o = l.eval_minute(1.0, &c, &mut vec![], &usual);
        }
        assert_eq!(o.len(), 1);
        assert!(o[0].detail.contains("10x its usual 20.0"), "{}", o[0].detail);
        // A quiet source (0.1/min usual): the floor (10/min) applies.
        let mut l = LogChecks::default();
        let quiet = |_: &str| Some(0.1);
        for _ in 0..5 {
            for _ in 0..8 {
                l.hit("file:/tmp/q.log", "q.log", "ERROR");
            }
            o = l.eval_minute(1.0, &c, &mut vec![], &quiet);
        }
        assert!(o.is_empty(), "8/min is under the floor");
    }

    #[test]
    fn skipping_ahead_counts_as_a_storm() {
        let mut l = LogChecks::default();
        l.register("file:/tmp/s.log", "s.log", "ai.x", None);
        let mut o = vec![];
        for _ in 0..5 {
            l.skipped("file:/tmp/s.log", "s.log", 32 << 20);
            o = l.eval_minute(1.0, &Config::default(), &mut vec![], &|_| None);
        }
        assert_eq!(o.len(), 1);
        assert!(o[0].title.contains("skipped"), "{}", o[0].title);
        assert_eq!(o[0].label, "ai.x");
    }
}
