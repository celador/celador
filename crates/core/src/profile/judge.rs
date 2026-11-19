//! Precedence, applied to what the checks observed (SPEC "Who decides what
//! is normal"): the emergency safety rules sit outside this (nothing here
//! touches them); then the owner's and Claude's verdicts; then the catalog
//! (card 1c); then the learned profile (chronic conditions); then the fixed
//! thresholds the checks already applied. Verdicts and chronic conditions
//! never hide a machine-level observation.

use super::model::{is_machine_check, Profile};
use crate::findings::{Level, Observation};
use crate::verdict::{Context, Identity, Store, Value};

#[derive(Default, Debug)]
pub struct Judged {
    pub obs: Vec<Observation>,
    /// Verdicts that no longer fit what they were about: (id, why).
    pub stale: Vec<(String, String)>,
    /// Observations a "This is normal" verdict covered: (fingerprint, id).
    pub covered: Vec<(String, String)>,
}

/// Checks whose metric shares a unit, so one verdict covers them together
/// (a memory verdict covers the fixed hog limit and the profile's check).
pub fn family(check: &str) -> &'static [&'static str] {
    match check {
        "hog" | "unusual_memory" => &["hog", "unusual_memory"],
        "runaway_cpu" | "unusual_cpu" => &["runaway_cpu", "unusual_cpu"],
        "io" | "unusual_io" => &["io", "unusual_io"],
        "leak" => &["leak"],
        "thread_growth" => &["thread_growth"],
        "fd_growth" => &["fd_growth"],
        "restart_loop" => &["restart_loop"],
        "crash_loop" | "crash" => &["crash_loop", "crash"],
        "wakeups" => &["wakeups"],
        "log_spike" => &["log_spike"],
        "launchd_loop" => &["launchd_loop"],
        "leftover" => &["leftover"],
        "long_running" => &["long_running"],
        "idle_holder" => &["idle_holder"],
        "new_program" => &["new_program"],
        "new_item" => &["new_item"],
        _ => &[],
    }
}

pub fn judge(
    obs: Vec<Observation>,
    store: &Store,
    profile: Option<&Profile>,
    ident: &dyn Fn(&Observation) -> Option<Identity>,
    ctx: &dyn Context,
    verdict_factor: f64,
    chronic_worse: f64,
) -> Judged {
    let mut out = Judged { obs: Vec::with_capacity(obs.len()), ..Default::default() };
    for mut o in obs {
        if is_machine_check(o.check) {
            out.obs.push(o);
            continue;
        }
        if !store.verdicts.is_empty() {
            if let Some(id) = ident(&o) {
                if let Some((v, stale)) = store.decide(o.check, &id, Some(o.metric), verdict_factor, ctx) {
                    match stale {
                        Some(why) => {
                            out.stale.push((v.id.clone(), why.clone()));
                            o.detail = format!("{} · verdict {} no longer holds: {why}", o.detail, v.id);
                        }
                        None => match v.value {
                            Value::Normal => {
                                out.covered.push((o.fingerprint(), v.id.clone()));
                                continue;
                            }
                            Value::Chronic => {
                                o.chronic = Some(o.level.max(Level::Warning));
                                o.level = Level::Info;
                                o.detail = format!("{} · usual here but unhealthy ({} by {})", o.detail, v.id, v.by);
                                out.obs.push(o);
                                continue;
                            }
                            Value::NotNormal | Value::NeedsOwner | Value::SafeToRemove => {
                                o.detail = format!("{} · {} by {}: {}", o.detail, v.value.name(), v.by, v.id);
                                out.obs.push(o);
                                continue;
                            }
                        },
                    }
                }
            }
        }
        // The learned profile: a chronic condition is shown once, under
        // Chronic, at info; it is a warning again when clearly worse.
        // Tier findings are about whether a thing belongs here, not how it
        // behaves: a WTF that lasts for days stays a warning until fixed.
        let fp = o.fingerprint();
        if let Some(c) = profile.filter(|_| o.check != crate::tier::CHECK).and_then(|p| p.chronic_for(&fp)).filter(|_| !store.not_chronic(&fp)) {
            if o.level >= Level::Warning && !c.machine {
                if c.typical <= 0.0 || o.metric <= c.typical as f64 * chronic_worse {
                    o.chronic = Some(o.level);
                    o.level = Level::Info;
                    o.detail = format!("{} · chronic: usual here on {} of {} days", o.detail, c.days, c.of_days);
                } else {
                    o.detail = format!("{} · clearly worse than its usual (chronic) level of {:.0}", o.detail, c.typical);
                }
            }
        }
        out.obs.push(o);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use crate::profile::model::Chronic;
    use crate::verdict::{ProgRef, Verdict};

    struct NoCtx;
    impl Context for NoCtx {
        fn running(&self, _: &ProgRef) -> bool {
            false
        }
        fn ancestor(&self, _: i32, _: &ProgRef) -> bool {
            false
        }
        fn launchd(&self, _: i32, _: &str) -> bool {
            false
        }
        fn account(&self, _: u32) -> Option<String> {
            None
        }
    }

    fn hog(mb: f64) -> Observation {
        let mut o = Observation::new("hog", "mlx", Level::Warning, format!("mlx holds {mb} MB")).metric(mb);
        o.uid = 501;
        o.pid = 9;
        o.path = "/opt/mlx/python3".into();
        o
    }
    fn ident(o: &Observation) -> Option<Identity> {
        Some(Identity { path: o.path.clone(), uid: o.uid, pid: o.pid, ..Default::default() })
    }
    fn normal(by: &str, bound: f64) -> Verdict {
        Verdict::from_json(
            &json::parse(&format!(r#"{{"by":"{by}","value":"normal","subject":{{"kind":"program","path":"/opt/mlx/python3","uid":501}},"scope":{{"checks":["hog","unusual_memory"],"bound":{bound}}}}}"#)).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn this_is_normal_covers_until_two_x_past_its_level() {
        let mut s = Store::default();
        s.save(normal("owner", 18_000.0), 1).unwrap();
        let j = judge(vec![hog(18_000.0)], &s, None, &ident, &NoCtx, 2.0, 2.0);
        assert!(j.obs.is_empty() && j.covered.len() == 1);
        let j = judge(vec![hog(36_500.0)], &s, None, &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs.len(), 1, "2x past: judged again");
        assert_eq!(j.stale.len(), 1);
    }

    #[test]
    fn a_verdict_changes_the_program_not_a_machine_level_finding() {
        let mut s = Store::default();
        let mut v = normal("owner", 1.0);
        v.checks = vec![];
        s.save(v, 1).unwrap();
        let mut m = Observation::new("memory_pressure", "memory", Level::Error, "Memory pressure critical".into());
        m.path = "/opt/mlx/python3".into();
        m.uid = 501;
        let j = judge(vec![m, hog(0.5)], &s, None, &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs.len(), 1);
        assert_eq!(j.obs[0].check, "memory_pressure");
        assert_eq!(j.obs[0].level, Level::Error);
    }

    #[test]
    fn chronic_is_info_once_and_a_warning_again_when_clearly_worse() {
        let mut p = Profile::default();
        p.chronic.push(Chronic { fp: "hog|mlx|501|".into(), check: "hog".into(), program: "mlx".into(), uid: 501, level: 2, days: 7, of_days: 7, typical: 18_000.0, ..Default::default() });
        let s = Store::default();
        let j = judge(vec![hog(18_500.0)], &s, Some(&p), &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs[0].level, Level::Info);
        assert_eq!(j.obs[0].chronic, Some(Level::Warning));
        let j = judge(vec![hog(40_000.0)], &s, Some(&p), &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs[0].level, Level::Warning);
        assert!(j.obs[0].chronic.is_none());
        // The owner's "Not normal" keeps it a warning.
        let mut s = Store::default();
        let mut v = normal("owner", 18_000.0);
        v.value = crate::verdict::Value::NotNormal;
        s.save(v, 1).unwrap();
        let j = judge(vec![hog(18_500.0)], &s, Some(&p), &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs[0].level, Level::Warning);
    }

    #[test]
    fn owners_verdict_beats_claudes() {
        let mut s = Store::default();
        let mut c = normal("claude", 18_000.0);
        c.at_ms = 50;
        s.save(c, 50).unwrap();
        let mut jn = normal("owner", 18_000.0);
        jn.value = crate::verdict::Value::NotNormal;
        jn.at_ms = 10; // older, but the owner's
        s.save(jn, 10).unwrap();
        let j = judge(vec![hog(18_000.0)], &s, None, &ident, &NoCtx, 2.0, 2.0);
        assert_eq!(j.obs.len(), 1, "Claude said normal, the owner said not normal: the owner wins");
    }
}
