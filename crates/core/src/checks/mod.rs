//! The check catalog (card 1 part). Each area keeps its own state between
//! evaluations and returns Observations; the FindingStore turns those into
//! findings. Housekeeping suggestions are in `crate::housekeeping`.

pub mod gateway;
pub mod jobs;
pub mod logs;
pub mod overlap;
pub mod process;
// A test builds its fixture days with vec! (clippy::useless_vec).
#[allow(clippy::useless_vec)]
pub mod profile;
pub mod reports;
pub mod system;

/// Every check name, by area, for `celador doctor` and the docs.
pub const CATALOG: &[(&str, &[&str])] = &[
    ("System", system::CHECKS),
    ("Processes", process::CHECKS),
    ("Machine profile", &["unusual_cpu", "unusual_memory", "unusual_io", "thread_growth", "fd_growth", "new_program", "not_normal", "new_item"]),
    ("Contributor groups", &["idle_holder"]),
    ("launchd jobs", jobs::CHECKS),
    ("Crash and hang reports", reports::CHECKS),
    ("Logs", logs::CHECKS),
    ("Hermes gateway", &["gateway", "workers_lost"]),
    ("Inventory", &["tier", "listens_all", "duplicate_server"]),
    ("Suggestions", crate::housekeeping::CHECKS),
    ("Celador", &["unclean_end", "celador_restart", "emergency", "possible_hang", "screen_hang", "suspended", "respawn", "celador_health"]),
];

/// The profile checks that judge a live metric (against the program's own
/// normal, or the owner's "not normal" bound). `new_program` is about what runs,
/// not about load.
pub const PROFILE_METRICS: &[&str] = &["unusual_cpu", "unusual_memory", "unusual_io", "thread_growth", "fd_growth", "not_normal"];

/// Live resource checks (SPEC "Sampling"): an open warning or error from one
/// of these (or a suspected emergency) switches both samples to 2 s. Every
/// other finding (tier, startup-item, new-item, crash and other report
/// findings, launchd jobs, inventory, suggestions, Celador's own) is about
/// what is on the Mac or what already happened; sampling faster can't change
/// it, and some stay open for weeks (PM decision 2026-11-18: three WTF
/// startup-item warnings held the installed daemon at 2 s all day).
pub const LIVE: &[&[&str]] = &[system::CHECKS, process::CHECKS, PROFILE_METRICS, gateway::CHECKS, logs::CHECKS];

pub fn is_live(check: &str) -> bool {
    LIVE.iter().any(|c| c.contains(&check))
}

pub fn area_of(check: &str) -> &'static str {
    for (area, checks) in CATALOG {
        if checks.contains(&check) {
            return area;
        }
    }
    "Other"
}
