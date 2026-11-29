//! catalog.json: what Celador knows about the software on this Mac. A data
//! file shipped with Celador, read at start and whenever it changes, so
//! adding knowledge never needs a rebuild (SPEC "The catalog").
//!
//! ```json
//! {"version": 1,
//!  "system_names": ["WindowServer", ...],
//!  "entries": [
//!    {"id": "ollama", "what": "Ollama, a local LLM server", "tier": "probably_okay",
//!     "match": [{"team": "3MU9H2V9Y9"}, {"path": "/Applications/Ollama.app/*"}],
//!     "app": "/Applications/Ollama.app", "iffy_when": ["listens_all"]}]}
//! ```
//!
//! An entry matches when any of its matchers does; a matcher matches when
//! all of its fields do. Fields: `team`, `ident` (signing identifier),
//! `bundle` (the app's CFBundleIdentifier), `path`, `label`, `name` (globs,
//! `*` matches anything; a leading `~/` is any watched account's home),
//! `user`, `apple` (signed by Apple), `job` (a launchd job from the scanned
//! folders, or not). The first matching entry wins, so
//! specific entries go before broad rules. Unknown keys are refused, so a
//! typo never silently does nothing.
//!
//! `group` (optional) names a set of processes that are one thing to the
//! owner (`"iOS Simulator (Xcode)"`): every process whose path matches one
//! of the entry's `path` patterns belongs to it. A grouped process gets no
//! per-process new-program or long-running info; the idle-holder rule
//! judges the group as one. Entries with the same `group` share it.
//!
//! `model_server` (optional) names a local language-model server
//! (`"Ollama"`, `"MLX LM"`): a running process whose path matches one of
//! the entry's `path` patterns is that server, and so is an interpreter
//! whose command (the interpreter as started, or the script it runs) does. While memory pressure is normal it opens no hog
//! and no leak finding (a loaded model holds its memory by design).

use super::{Item, Tier};
use crate::json::{self, J};
use crate::util::glob_match;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    /// Listens on every network interface.
    ListensAll,
    /// Starts at every login (a launchd job at load or kept alive).
    AtLogin,
    /// The app named in `app` is no longer installed.
    AppMissing,
}

impl Cond {
    fn parse(s: &str) -> Option<Cond> {
        Some(match s {
            "listens_all" => Cond::ListensAll,
            "login" | "at_login" => Cond::AtLogin,
            "app_missing" => Cond::AppMissing,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Matcher {
    pub team: Vec<String>,
    pub ident: Vec<String>,
    pub bundle: Vec<String>,
    pub path: Vec<String>,
    pub label: Vec<String>,
    pub name: Vec<String>,
    pub user: Vec<String>,
    pub apple: Option<bool>,
    /// true: a launchd job from the scanned folders (it has a label);
    /// false: anything else. So "Apple-signed or in a system folder" never
    /// covers a third-party job that merely runs /bin/sh.
    pub job: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    pub what: String,
    pub why: String,
    pub tier: Tier,
    pub matchers: Vec<Matcher>,
    /// The app whose last-opened date counts for its helpers and updaters.
    pub app: Option<String>,
    /// A service used without opening its app (a VPN, remote access, a
    /// file system): never "unused".
    pub always_used: bool,
    pub iffy_when: Vec<Cond>,
    pub wtf_when: Vec<Cond>,
    /// The process group this entry's paths belong to (`group`).
    pub group: Option<String>,
    /// The local model server this entry's paths are (`model_server`).
    pub model_server: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Catalog {
    pub entries: Vec<Entry>,
    pub system_names: Vec<String>,
    pub version: u64,
}

fn strs(v: &J, what: &str) -> Result<Vec<String>, String> {
    match v {
        J::String(s) => Ok(vec![s.clone()]),
        J::Array(a) => a.iter().map(|x| json::as_str(x).map(String::from).ok_or(format!("{what}: a string or a list of strings"))).collect(),
        _ => Err(format!("{what}: a string or a list of strings")),
    }
}

fn expand(pats: Vec<String>, homes: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in pats {
        if let Some(rest) = p.strip_prefix("~/") {
            for h in homes {
                out.push(format!("{h}/{rest}"));
            }
            out.push(format!("/Users/*/{rest}"));
        } else {
            out.push(p);
        }
    }
    out
}

fn matcher(v: &J, id: &str, homes: &[String]) -> Result<Matcher, String> {
    let J::Object(m) = v else { return Err(format!("entry `{id}`: a matcher is an object")) };
    let mut out = Matcher::default();
    for (k, val) in m {
        let w = format!("entry `{id}` match.{k}");
        match k.as_str() {
            "team" => out.team = strs(val, &w)?,
            "ident" => out.ident = strs(val, &w)?,
            "bundle" => out.bundle = strs(val, &w)?,
            "path" => out.path = expand(strs(val, &w)?, homes),
            "label" => out.label = strs(val, &w)?,
            "name" => out.name = strs(val, &w)?,
            "user" => out.user = strs(val, &w)?,
            "apple" | "job" => {
                let b = match val {
                    J::Boolean(b) => *b,
                    _ => return Err(format!("{w}: true or false")),
                };
                if k == "apple" {
                    out.apple = Some(b)
                } else {
                    out.job = Some(b)
                }
            }
            _ => return Err(format!("{w}: unknown field (team, ident, bundle, path, label, name, user, apple, job)")),
        }
    }
    if out == Matcher::default() {
        return Err(format!("entry `{id}`: an empty matcher would match everything"));
    }
    Ok(out)
}

fn conds(v: Option<&J>, w: &str) -> Result<Vec<Cond>, String> {
    let Some(v) = v else { return Ok(vec![]) };
    strs(v, w)?.iter().map(|s| Cond::parse(s).ok_or(format!("{w}: `{s}` is not one of listens_all, login, app_missing"))).collect()
}

impl Catalog {
    /// Parse and check catalog.json. `homes` expand `~/` patterns.
    pub fn parse(text: &str, homes: &[String]) -> Result<Catalog, String> {
        let v = json::parse(text).map_err(|e| format!("not valid JSON ({e})"))?;
        let J::Object(top) = &v else { return Err("catalog.json must be a JSON object".into()) };
        for k in top.keys() {
            if !matches!(k.as_str(), "version" | "comment" | "system_names" | "entries") {
                return Err(format!("unknown top-level key `{k}`"));
            }
        }
        let mut cat = Catalog { version: json::get_u64(&v, "version").unwrap_or(1), ..Default::default() };
        if let Some(s) = json::get(&v, "system_names") {
            cat.system_names = strs(s, "system_names")?;
        }
        let entries = json::get_arr(&v, "entries").ok_or("missing `entries` (a list)")?;
        for (i, e) in entries.iter().enumerate() {
            let J::Object(m) = e else { return Err(format!("entries[{i}] is not an object")) };
            let id = json::get_str(e, "id").filter(|s| !s.is_empty()).ok_or(format!("entries[{i}]: missing `id`"))?.to_string();
            for k in m.keys() {
                if !matches!(k.as_str(), "id" | "what" | "why" | "tier" | "match" | "app" | "always_used" | "iffy_when" | "wtf_when" | "group" | "model_server" | "comment") {
                    return Err(format!("entry `{id}`: unknown key `{k}`"));
                }
            }
            if cat.entries.iter().any(|x| x.id == id) {
                return Err(format!("entry `{id}` appears twice"));
            }
            let what = json::get_str(e, "what").filter(|s| !s.is_empty()).ok_or(format!("entry `{id}`: missing `what`"))?.to_string();
            let ts = json::get_str(e, "tier").ok_or(format!("entry `{id}`: missing `tier`"))?;
            let tier = Tier::parse(ts).ok_or(format!("entry `{id}`: tier `{ts}` is not typical, probably_okay, iffy or wtf"))?;
            let matchers = match json::get(e, "match") {
                Some(J::Array(a)) if !a.is_empty() => a.iter().map(|x| matcher(x, &id, homes)).collect::<Result<Vec<_>, _>>()?,
                Some(o @ J::Object(_)) => vec![matcher(o, &id, homes)?],
                _ => return Err(format!("entry `{id}`: `match` is an object or a non-empty list of objects")),
            };
            let always_used = match json::get(e, "always_used") {
                None => false,
                Some(J::Boolean(b)) => *b,
                Some(_) => return Err(format!("entry `{id}`: always_used is true or false")),
            };
            let app = json::get_str(e, "app").map(String::from);
            let group = match json::get(e, "group") {
                None => None,
                Some(J::String(g)) if !g.trim().is_empty() => Some(g.trim().to_string()),
                Some(_) => return Err(format!("entry `{id}`: group is a non-empty string")),
            };
            if group.is_some() && matchers.iter().all(|m| m.path.is_empty()) {
                return Err(format!("entry `{id}`: a group is matched by path; give the entry a `path` matcher"));
            }
            let model_server = match json::get(e, "model_server") {
                None => None,
                Some(J::String(g)) if !g.trim().is_empty() => Some(g.trim().to_string()),
                Some(_) => return Err(format!("entry `{id}`: model_server is a non-empty string (the server's name)")),
            };
            if model_server.is_some() && matchers.iter().all(|m| m.path.is_empty()) {
                return Err(format!("entry `{id}`: a model server is matched by path; give the entry a `path` matcher"));
            }
            if app.as_deref().is_some_and(|a| !a.starts_with('/') && !a.starts_with("~/")) {
                return Err(format!("entry `{id}`: `app` is an absolute path"));
            }
            cat.entries.push(Entry {
                why: json::get_str(e, "why").unwrap_or("").to_string(),
                iffy_when: conds(json::get(e, "iffy_when"), &format!("entry `{id}` iffy_when"))?,
                wtf_when: conds(json::get(e, "wtf_when"), &format!("entry `{id}` wtf_when"))?,
                id,
                what,
                tier,
                matchers,
                app,
                always_used,
                group,
                model_server,
            });
        }
        Ok(cat)
    }

    pub fn system_name(&self, name: &str) -> bool {
        self.system_names.iter().any(|n| n == name)
    }

    /// The first entry that matches the item.
    pub fn find(&self, it: &Item, _homes: &[String]) -> Option<&Entry> {
        self.entries.iter().find(|e| e.matchers.iter().any(|m| m.matches(it)))
    }

    /// The group a running program belongs to, by its path alone (the
    /// first entry with a `group` one of whose `path` patterns matches).
    pub fn group_of(&self, path: &str) -> Option<&str> {
        if path.is_empty() {
            return None;
        }
        self.entries.iter().filter(|e| e.group.is_some()).find(|e| e.matchers.iter().any(|m| any(&m.path, path))).and_then(|e| e.group.as_deref())
    }

    /// The local model server a running program is (`model_server`), by
    /// its path or, for an interpreter, `words` from its command (as
    /// started: uv's `…/tools/mlx-lm/bin/python`, and the script it runs).
    pub fn model_server_of(&self, path: &str, words: &[&str]) -> Option<&str> {
        let hit = |e: &&Entry| e.matchers.iter().any(|m| std::iter::once(path).chain(words.iter().copied()).any(|w| !w.is_empty() && any(&m.path, w)));
        self.entries.iter().filter(|e| e.model_server.is_some()).find(hit).and_then(|e| e.model_server.as_deref())
    }

    pub fn index_of(&self, it: &Item) -> Option<usize> {
        self.entries.iter().position(|e| e.matchers.iter().any(|m| m.matches(it)))
    }
}

fn any(pats: &[String], text: &str) -> bool {
    pats.iter().any(|p| glob_match(p, text))
}

impl Matcher {
    pub fn matches(&self, it: &Item) -> bool {
        let sign = it.signing.as_ref();
        if !self.team.is_empty() && !sign.is_some_and(|s| !s.team.is_empty() && self.team.contains(&s.team)) {
            return false;
        }
        if !self.ident.is_empty() && !sign.is_some_and(|s| !s.ident.is_empty() && any(&self.ident, &s.ident)) {
            return false;
        }
        if !self.bundle.is_empty() && !it.file.as_ref().and_then(|f| f.bundle_id.as_deref()).is_some_and(|b| any(&self.bundle, b)) {
            return false;
        }
        if !self.path.is_empty() && (it.path.is_empty() || !any(&self.path, &it.path)) {
            return false;
        }
        if !self.label.is_empty() && (it.label.is_empty() || !any(&self.label, &it.label)) {
            return false;
        }
        if !self.name.is_empty() && !any(&self.name, &it.name) {
            return false;
        }
        if !self.user.is_empty() && !self.user.contains(&it.user) {
            return false;
        }
        if let Some(a) = self.apple {
            if it.apple() != a {
                return false;
            }
        }
        if let Some(j) = self.job {
            if it.label.is_empty() == j {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_catalog_parses_and_knows_the_spec_examples() {
        let h = vec!["/Users/alice".to_string(), "/Users/bob".to_string()];
        let c = Catalog::parse(include_str!("../../../../catalog/catalog.json"), &h).expect("catalog/catalog.json");
        assert!(c.entries.len() > 60, "{}", c.entries.len());
        let it = |label: &str, path: &str| Item { label: label.into(), path: path.into(), name: crate::util::basename(path).into(), ..Default::default() };
        assert_eq!(c.find(&it("ai.hermes.gateway", "/usr/bin/osascript"), &h).unwrap().id, "hermes");
        assert_eq!(c.find(&it("", "/Users/alice/.hermes/hermes-agent/venv/bin/python"), &h).unwrap().id, "hermes");
        assert_eq!(c.find(&it("", "/Users/alice/.local/share/uv/tools/mlx-lm/bin/python"), &h).unwrap().id, "mlx-lm");
        assert_eq!(c.find(&it("ai.elier.example", "/opt/x/bin/server"), &h).unwrap().id, "elier-services");
        assert_eq!(c.find(&it("com.grammarly.ProjectLlama.Shepherd", "/Applications/Grammarly Desktop.app/Contents/MacOS/x"), &h).unwrap().id, "grammarly");
        assert_eq!(c.find(&it("com.nable.mspanywhere.MSPAViewerLoaderNC", "/Applications/Take Control Viewer for N-central.app/Contents/Resources/MSPAViewerLoaderNC.app/Contents/MacOS/MSPAViewerLoaderNC"), &h).unwrap().tier, Tier::Iffy);
        assert_eq!(c.find(&it("", "/opt/homebrew/Cellar/cloudflared/2025.11.1/bin/cloudflared"), &h).unwrap().id, "cloudflared");
        // A third-party job that runs /bin/sh isn't "part of macOS".
        assert!(c.find(&it("com.example.job", "/bin/sh"), &h).is_none());
        assert_eq!(c.find(&it("", "/bin/sh"), &h).unwrap().id, "system-folders");
    }

    #[test]
    fn no_shipped_what_claims_a_signature_its_matchers_dont_check() {
        // A real case: "one of the owner's own apps, signed by their team —
        // Not signed by an identified developer": the entry also
        // matched by bundle id and path, so its "what" asserted a signature
        // the signals denied. A "what" may name a signer only when every
        // way the entry matches checks it.
        let h = vec!["/Users/alice".to_string()];
        let c = Catalog::parse(include_str!("../../../../catalog/catalog.json"), &h).unwrap();
        for e in &c.entries {
            let w = e.what.to_lowercase();
            if w.contains("signed") || w.contains("signature") {
                assert!(e.matchers.iter().all(|m| !m.team.is_empty() || m.apple == Some(true)), "entry `{}`: \"{}\" names a signer that not every matcher checks", e.id, e.what);
            }
        }
    }

    #[test]
    fn refuses_typos_and_bad_values() {
        let h = vec!["/Users/alice".to_string()];
        assert!(Catalog::parse(r#"{"entries":[]}"#, &h).is_ok());
        for bad in [
            r#"{"entries":[{"id":"a","what":"x","tier":"meh","match":{"name":"a"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"iffy","match":{"nmae":"a"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"iffy","match":{}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"iffy","match":{"name":"a"},"iffy_when":["sometimes"]}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"iffy","match":{"name":"a"}},{"id":"a","what":"y","tier":"iffy","match":{"name":"b"}}]}"#,
            r#"{"entries":[{"id":"a","tier":"iffy","match":{"name":"a"}}]}"#,
            r#"{"entrys":[]}"#,
            r#"[1]"#,
        ] {
            assert!(Catalog::parse(bad, &h).is_err(), "{bad}");
        }
    }

    #[test]
    fn first_match_wins_and_home_patterns_expand() {
        let h = vec!["/Users/alice".to_string(), "/Users/bob".to_string()];
        let c = Catalog::parse(
            r#"{"entries":[
              {"id":"hermes","what":"Hermes","tier":"probably_okay","match":{"path":"~/.hermes/*"}},
              {"id":"elier","what":"the owner's job","tier":"probably_okay","match":{"label":"ai.elier.*"}},
              {"id":"py","what":"Python","tier":"probably_okay","match":[{"name":"python3*"},{"team":"BMM5U3QVKW"}]}]}"#,
            &h,
        )
        .unwrap();
        let mut it = Item { path: "/Users/bob/.hermes/node/bin/node".into(), name: "node".into(), ..Default::default() };
        assert_eq!(c.find(&it, &h).unwrap().id, "hermes");
        it.path = "/opt/homebrew/bin/python3.14".into();
        it.name = "python3.14".into();
        it.label = "ai.elier.relay".into();
        assert_eq!(c.find(&it, &h).unwrap().id, "elier", "first match wins");
        it.label.clear();
        assert_eq!(c.find(&it, &h).unwrap().id, "py");
        it.name = "x".into();
        assert!(c.find(&it, &h).is_none());
        // A team matcher never matches an item whose signature is unknown.
        let c2 = Catalog::parse(r#"{"entries":[{"id":"t","what":"t","tier":"iffy","match":{"team":"ABC"}}]}"#, &h).unwrap();
        assert!(c2.find(&it, &h).is_none());
    }

    #[test]
    fn the_ios_simulator_is_one_group_by_path() {
        let h = vec!["/Users/alice".to_string()];
        let c = Catalog::parse(include_str!("../../../../catalog/catalog.json"), &h).unwrap();
        let sim = Some("iOS Simulator (Xcode)");
        // Paths seen on this Mac (celador status, 2026-11-20).
        for path in [
            "/private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24.1.434.0.VRNUx4/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 27.0.simruntime/Contents/Resources/RuntimeRoot/usr/libexec/diagnosticd",
            "/Library/Developer/CoreSimulator/Volumes/iOS_23F77/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 26.5.simruntime/Contents/Resources/RuntimeRoot/System/Library/Frameworks/StoreKit.framework/Support/storekitd",
            "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/SimRenderingServices.simdeviceio/Contents/XPCServices/SimMetalHost.xpc/Contents/MacOS/SimMetalHost",
            "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/XPCServices/com.apple.CoreSimulator.CoreSimulatorService.xpc/Contents/MacOS/com.apple.CoreSimulator.CoreSimulatorService",
            "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Resources/Platforms/iphoneos/usr/libexec/dtdeviceinfod",
            "/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A/XPCServices/CoreDeviceService.xpc/Contents/MacOS/CoreDeviceService",
            "/Users/alice/Library/Developer/XCTestDevices/B8989BE1/data/Containers/Bundle/Application/1C90A421/Ficha.app/Ficha",
            "/Users/bob/Library/Developer/CoreSimulator/Devices/0A1B/data/Containers/Bundle/Application/2C3D/Ficha.app/Ficha",
            "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator",
        ] {
            assert_eq!(c.group_of(path), sim, "{path}");
        }
        for path in ["/Applications/Xcode.app/Contents/MacOS/Xcode", "/Users/alice/.local/share/claude/versions/2.1.328", "/usr/libexec/diagnosticd", ""] {
            assert_eq!(c.group_of(path), None, "{path}");
        }
        // Tiers are unchanged where Apple's own entries come first.
        let it = Item { path: "/Users/alice/Library/Developer/XCTestDevices/B/data/Ficha.app/Ficha".into(), name: "Ficha".into(), ..Default::default() };
        assert_eq!(c.find(&it, &h).unwrap().id, "simulator-apps");
        // A group needs a path matcher and is a string.
        for bad in [
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","group":"G","match":{"name":"a"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","group":true,"match":{"path":"/a/*"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","group":" ","match":{"path":"/a/*"}}]}"#,
        ] {
            assert!(Catalog::parse(bad, &h).is_err(), "{bad}");
        }
    }

    #[test]
    fn local_model_servers_are_named_by_their_catalog_entry() {
        let h = vec!["/Users/alice".to_string()];
        let c = Catalog::parse(include_str!("../../../../catalog/catalog.json"), &h).unwrap();
        // Paths seen on this Mac (events.log, 2026-11-20).
        assert_eq!(c.model_server_of("/Applications/Ollama.app/Contents/Resources/llama-server", &[]), Some("Ollama"));
        assert_eq!(c.model_server_of("/Applications/Ollama.app/Contents/Resources/ollama", &[]), Some("Ollama"));
        assert_eq!(c.model_server_of("/opt/homebrew/Cellar/ollama/0.13.0/bin/ollama", &[]), Some("Ollama"));
        // mlx_lm.server runs in uv's Python: matched by its command.
        let py = "/Users/alice/.local/share/uv/python/cpython-3.14.0-macos-aarch64-none/bin/python3.14";
        assert_eq!(c.model_server_of(py, &[]), None);
        assert_eq!(c.model_server_of(py, &["/Users/alice/.local/share/uv/tools/mlx-lm/bin/python", "/Users/alice/.local/bin/mlx_lm.server"]), Some("MLX LM"));
        assert_eq!(c.model_server_of("/opt/homebrew/bin/node", &["node", "/opt/app/server.js"]), None);
        assert_eq!(c.model_server_of("", &[]), None);
        // A model server needs a path matcher and is a non-empty string.
        for bad in [
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","model_server":"M","match":{"team":"ABC"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","model_server":true,"match":{"path":"/a/*"}}]}"#,
            r#"{"entries":[{"id":"a","what":"x","tier":"typical","model_server":" ","match":{"path":"/a/*"}}]}"#,
        ] {
            assert!(Catalog::parse(bad, &h).is_err(), "{bad}");
        }
    }
}
