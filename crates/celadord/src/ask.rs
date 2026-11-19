//! `ask_bundle`: what Celador knows about one finding, for Claude's bundle
//! (SPEC "Assessment"): the finding and its evidence, the process, its
//! inventory item (catalog entry and tier signals), the verdicts about it,
//! the suggestion's targets, the verdict subject a Claude answer is saved
//! under, and the effective config. Read only. The CLI adds the record for
//! the window, the events and the profile entry from their own commands.

use crate::daemon::Daemon;
use celador_core::ffi::sys;
use celador_core::json::{self, J};

impl Daemon {
    pub fn ask_bundle(&mut self, fid: &str) -> Result<J, String> {
        let now = sys::now_ms();
        let f = self.store.get(fid).cloned().ok_or_else(|| format!("no finding {fid}"))?;
        let mut fj = crate::server::finding_brief(&f, now, None);
        self.decorate(&f, &mut fj);
        // The process, with its ancestry, when it is still the same one.
        let mut process = J::Null;
        if f.pid > 0 {
            let t = self.sampler.table_mut();
            if let Ok(i) = t.binary_search_by_key(&f.pid, |p| p.pid) {
                if t[i].start_us == f.start_us {
                    let args = t[i].args().to_string();
                    let p = t[i].clone();
                    let mut chain = Vec::new();
                    let mut cur = p.ppid;
                    for _ in 0..12 {
                        if cur <= 1 {
                            break;
                        }
                        match t.binary_search_by_key(&cur, |q| q.pid) {
                            Ok(j) => {
                                chain.push(json::obj(vec![("pid", json::i(t[j].pid as i64)), ("name", json::s(&t[j].name)), ("path", json::s(&t[j].path)), ("uid", json::u(t[j].uid as u64))]));
                                cur = t[j].ppid;
                            }
                            Err(_) => break,
                        }
                    }
                    process = json::obj(vec![
                        ("pid", json::i(p.pid as i64)),
                        ("ppid", json::i(p.ppid as i64)),
                        ("name", json::s(&p.name)),
                        ("path", json::s(&p.path)),
                        ("args", json::s(&args)),
                        ("uid", json::u(p.uid as u64)),
                        ("user", json::s(&sys::user_name(p.uid).unwrap_or_default())),
                        ("started", json::s(&celador_core::util::fmt_time(p.start_us / 1000))),
                        ("cpu_pct", if p.rates { json::n((p.cpu_pct * 10.0).round() / 10.0) } else { J::Null }),
                        ("footprint", if p.restricted { J::Null } else { json::u(p.footprint) }),
                        ("threads", json::u(p.threads as u64)),
                        ("open_files", json::u(p.fds as u64)),
                        ("launchd_job", self.job_labels.get(&p.pid).map(|l| json::s(l)).unwrap_or(J::Null)),
                        ("ancestors", json::arr(chain)),
                    ]);
                }
            }
        }
        // The inventory item it is about (program and user, or label).
        let (items, judged) = self.tier_pass(now);
        let item = items
            .iter()
            .zip(&judged)
            .find(|(it, _)| (!f.label.is_empty() && it.label == f.label) || (!f.path.is_empty() && it.path == f.path && it.uid == Some(f.uid)) || (f.pid > 0 && it.pids.iter().any(|x| x.0 == f.pid)))
            .map(|(it, j)| {
                let mut v = j.to_json(it, None);
                json::set(&mut v, "app", json::s(&it.app));
                json::set(&mut v, "app_installed", it.app_exists.map(json::b).unwrap_or(J::Null));
                json::set(&mut v, "app_last_opened", match it.app_use {
                    Some(celador_core::tier::AppUse::Last(t)) => json::s(&celador_core::util::fmt_time(t)),
                    Some(celador_core::tier::AppUse::Unknown) => json::s("unknown (Spotlight has no date)"),
                    _ => J::Null,
                });
                if let Some(e) = self.tiers.catalog.entries.iter().find(|e| e.id == j.entry) {
                    json::set(&mut v, "catalog_entry", json::obj(vec![("id", json::s(&e.id)), ("what", json::s(&e.what)), ("why", json::s(&e.why)), ("tier", json::s(e.tier.key())), ("app", e.app.as_deref().map(json::s).unwrap_or(J::Null))]));
                }
                v
            })
            .unwrap_or(J::Null);
        // The subject a verdict on it is saved under, and the checks.
        let suggestion = self.hk.by_fp(&f.fp).cloned();
        let (subject, checks) = if let Some(s) = &suggestion {
            let p = s.targets.first().map(|t| t.path.clone()).unwrap_or_else(|| s.plist.clone());
            (if s.kind == celador_core::housekeeping::Kind::Startup && !s.label.is_empty() { self.subject_for(&f).ok() } else { Some(celador_core::verdict::Subject::Path { path: p }) }, vec![f.check.clone()])
        } else if crate::prof::program_level(&f) {
            let fam = celador_core::profile::judge::family(&f.check);
            (self.subject_for(&f).ok(), if fam.is_empty() { vec![f.check.clone()] } else { fam.iter().map(|s| s.to_string()).collect() })
        } else {
            (None, vec![])
        };
        let subject_j = subject.as_ref().map(celador_core::verdict::subject_json).unwrap_or(J::Null);
        let about: Vec<J> = self
            .prof
            .verdicts
            .verdicts
            .iter()
            .filter(|v| {
                v.finding == f.id
                    || match (&v.subject, &subject) {
                        (a, Some(b)) => match (a, b) {
                            (celador_core::verdict::Subject::Program { path: p1, uid: u1, .. }, celador_core::verdict::Subject::Program { path: p2, uid: u2, .. }) => p1 == p2 && u1 == u2,
                            (celador_core::verdict::Subject::Launchd { label: l1, .. }, celador_core::verdict::Subject::Launchd { label: l2, .. }) => l1 == l2,
                            (celador_core::verdict::Subject::Path { path: p1 }, celador_core::verdict::Subject::Path { path: p2 }) => p1 == p2,
                            _ => false,
                        },
                        _ => false,
                    }
            })
            .map(|v| {
                let mut j = v.to_json();
                json::set(&mut j, "summary", json::s(&v.summary()));
                json::set(&mut j, "holds", json::b(v.active()));
                j
            })
            .collect();
        Ok(json::obj(vec![
            ("finding", fj),
            ("machine_level", json::b(!crate::prof::program_level(&f))),
            ("process", process),
            ("inventory_item", item),
            ("suggestion", suggestion.map(|s| s.to_json()).unwrap_or(J::Null)),
            ("verdict_subject", subject_j),
            ("verdict_checks", json::strs(&checks)),
            ("verdicts", json::arr(about)),
            ("system", self.status_json().get_system()),
            ("config", self.cfg.to_json()),
            ("dev", json::b(self.cfg.dev)),
        ]))
    }
}

trait SystemPart {
    fn get_system(&self) -> J;
}

impl SystemPart for J {
    fn get_system(&self) -> J {
        json::get(self, "system").cloned().unwrap_or(J::Null)
    }
}
