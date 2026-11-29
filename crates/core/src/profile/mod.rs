//! The machine profile: what is normal for this Mac (SPEC "Machine profile").
//!
//! - `day`: today's accumulator, folded from every process on every process
//!   sample (not from the record), time-weighted; saved as the day's digest.
//! - `model`: the profile recomputed once a day from the last 28 digests.
//! - `report`: `celador profile [--md] [program]` and the menu's report.
//! - `seed`: day-1 seeds from the history macOS already holds.
//! - `judge`: verdicts and chronic conditions applied to observations.

pub mod codec;
// As checks::profile: a test builds its process table with vec!.
#[allow(clippy::useless_vec)]
pub mod day;
pub mod hist;
pub mod judge;
pub mod model;
pub mod report;
pub mod seed;

pub use day::{DayAcc, Exclusions};
pub use model::{Opts, Profile};
