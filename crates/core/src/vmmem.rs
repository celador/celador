//! The guest memory a virtual machine is configured with (SPEC "Warning",
//! Memory hog): a VM's process (the Virtualization helper, qemu, vfkit) is
//! judged against that size plus `vm_margin_mb`, not the plain `hog_mb`.
//!
//! Sources, in the VM owner's home:
//! - colima: `.colima/<profile>/colima.yaml`, `memory:` in GiB (falls back
//!   to the Lima instance colima keeps in `.colima/_lima/<instance>/`).
//! - Lima: `.lima/<instance>/lima.yaml`, `memory:` like `"4GiB"`.
//! - Docker Desktop: `Library/Group Containers/group.com.docker/`
//!   `settings-store.json` (`MemoryMiB`), else `settings.json` (`memoryMiB`).
//!
//! A VM process is mapped to its VM through the processes it shares a
//! coalition with (limactl's hostagent names its instance folder, colima its
//! profile, Docker's processes live in Docker.app). When it can't be mapped
//! to exactly one VM, the largest configured memory among the owner's
//! running VMs is used. Files are read only if they are regular files (not
//! symlinks) owned by the VM's owner, at most `MAX_FILE` bytes, and cached:
//! re-read when their mtime or size changes, else at most every 5 minutes.
//! Anything unreadable or missing gives None: the plain rule applies.

use crate::sample::Proc;
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Largest config file read.
pub const MAX_FILE: u64 = 256 * 1024;
/// A cached value is re-read at least this often (ms).
pub const REREAD_MS: u64 = 5 * 60 * 1000;
/// Cached files, at most (cleared when exceeded).
const MAX_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Vm {
    /// colima profile ("default" for the `colima` Lima instance).
    Colima(String),
    Lima(String),
    Docker,
}

/// `memory:` of a colima.yaml: GiB (a number, possibly fractional), in MiB.
pub fn parse_colima(text: &str) -> Option<u64> {
    let v = top_level(text, "memory")?;
    let g: f64 = v.parse().ok()?;
    (g > 0.0 && g < 1e6).then(|| (g * 1024.0).round() as u64)
}

/// `memory:` of a lima.yaml: a size like "4GiB", "4G", "4096MiB" (binary
/// units, as Lima reads them; no unit = bytes), in MiB.
pub fn parse_lima(text: &str) -> Option<u64> {
    parse_size_mib(&top_level(text, "memory")?)
}

pub fn parse_size_mib(v: &str) -> Option<u64> {
    let v = v.trim();
    let split = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let n: f64 = v[..split].parse().ok()?;
    let unit = v[split..].trim().to_ascii_lowercase();
    let mib = match unit.as_str() {
        "" | "b" => n / (1024.0 * 1024.0),
        "k" | "kb" | "kib" => n / 1024.0,
        "m" | "mb" | "mib" => n,
        "g" | "gb" | "gib" => n * 1024.0,
        "t" | "tb" | "tib" => n * 1024.0 * 1024.0,
        _ => return None,
    };
    (1.0..1e9).contains(&mib).then(|| mib.round() as u64)
}

/// Docker Desktop's memory, MiB: `MemoryMiB` (settings-store.json) or
/// `memoryMiB` (settings.json).
pub fn parse_docker(text: &str) -> Option<u64> {
    let v = crate::json::parse(text).ok()?;
    let m = crate::json::get_f64(&v, "MemoryMiB").or_else(|| crate::json::get_f64(&v, "memoryMiB"))?;
    (1.0..1e9).contains(&m).then(|| m.round() as u64)
}

/// The value of an unindented `key:` line, unquoted, comment stripped.
fn top_level(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix(key) else { continue };
        let Some(rest) = rest.strip_prefix(':') else { continue };
        let rest = match rest.find(" #") {
            Some(i) => &rest[..i],
            None => rest,
        };
        let v = rest.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        return (!v.is_empty()).then(|| v.to_string());
    }
    None
}

/// The VMs a process's command line names.
pub fn vms_in(p: &Proc, args: &str) -> Vec<Vm> {
    let mut out = Vec::new();
    if p.path.contains("/Docker.app/") || p.name.starts_with("com.docker.") {
        out.push(Vm::Docker);
    }
    for (marker, colima) in [("/.colima/_lima/", true), ("/.lima/", false)] {
        let mut s = args;
        while let Some(i) = s.find(marker) {
            s = &s[i + marker.len()..];
            let inst: String = s.chars().take_while(|&c| c != '/' && !c.is_whitespace()).collect();
            if inst.is_empty() || inst.starts_with('_') || inst.len() > 64 {
                continue;
            }
            let vm = if colima {
                // colima's Lima instance for profile P is `colima-P`; the
                // default profile's is `colima`.
                Vm::Colima(match inst.strip_prefix("colima-") {
                    Some(prof) => prof.to_string(),
                    None => "default".to_string(),
                })
            } else {
                Vm::Lima(inst)
            };
            if !out.contains(&vm) {
                out.push(vm);
            }
        }
    }
    if &*p.name == "colima" {
        let words: Vec<&str> = args.split_whitespace().collect();
        let mut prof = None;
        let mut start = false;
        let mut k = 1;
        while k < words.len() {
            match words[k] {
                "-p" | "--profile" => {
                    prof = words.get(k + 1).map(|s| s.to_string());
                    k += 1;
                }
                w if w.starts_with("--profile=") => prof = Some(w["--profile=".len()..].to_string()),
                "start" | "restart" => start = true,
                w if start && !w.starts_with('-') && prof.is_none() => prof = Some(w.to_string()),
                _ => {}
            }
            k += 1;
        }
        let prof = prof.filter(|p| !p.is_empty() && p.len() <= 64 && !p.contains('/')).unwrap_or_else(|| "default".into());
        let vm = Vm::Colima(prof);
        if !out.contains(&vm) {
            out.push(vm);
        }
    }
    out
}

/// Names of the processes that run a VM (their command lines are read).
fn vm_runner(p: &Proc) -> bool {
    matches!(&*p.name, "colima" | "limactl" | "vfkit") || p.name.starts_with("qemu-system-") || p.name.starts_with("com.docker.") || p.path.contains("/Docker.app/")
}

struct Entry {
    mtime: Option<SystemTime>,
    len: u64,
    read_at: u64,
    mib: Option<u64>,
}

/// Cached reader of VM memory settings.
#[derive(Default)]
pub struct VmMemory {
    files: HashMap<PathBuf, Entry>,
    /// Home folders by uid (tests); else the user database.
    pub homes: Option<HashMap<u32, PathBuf>>,
    /// Files actually read (tests).
    pub reads: u64,
}

impl VmMemory {
    fn home(&self, uid: u32) -> Option<PathBuf> {
        match &self.homes {
            Some(h) => h.get(&uid).cloned(),
            None => crate::ffi::sys::home_of(uid).map(PathBuf::from),
        }
    }

    /// A config file's memory in MiB, via the cache.
    pub fn file(&mut self, path: &Path, owner: u32, now: u64, parse: fn(&str) -> Option<u64>) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_file() && m.uid() == owner && m.len() <= MAX_FILE);
        let Some(md) = md else {
            self.files.remove(path);
            return None;
        };
        let mtime = md.modified().ok();
        if let Some(e) = self.files.get(path) {
            if e.mtime == mtime && e.len == md.len() && now.saturating_sub(e.read_at) < REREAD_MS {
                return e.mib;
            }
        }
        if self.files.len() >= MAX_ENTRIES {
            self.files.clear();
        }
        self.reads += 1;
        let mib = read_bounded(path).and_then(|t| parse(&t));
        self.files.insert(path.to_path_buf(), Entry { mtime, len: md.len(), read_at: now, mib });
        mib
    }

    /// The configured guest memory of `vm` owned by `uid`, MiB.
    pub fn configured(&mut self, vm: &Vm, uid: u32, now: u64) -> Option<u64> {
        let home = self.home(uid)?;
        match vm {
            Vm::Colima(prof) => {
                let inst = if prof == "default" { "colima".to_string() } else { format!("colima-{prof}") };
                self.file(&home.join(".colima").join(prof).join("colima.yaml"), uid, now, parse_colima)
                    .or_else(|| self.file(&home.join(".colima/_lima").join(&inst).join("lima.yaml"), uid, now, parse_lima))
            }
            Vm::Lima(inst) => self.file(&home.join(".lima").join(inst).join("lima.yaml"), uid, now, parse_lima),
            Vm::Docker => {
                let d = home.join("Library/Group Containers/group.com.docker");
                self.file(&d.join("settings-store.json"), uid, now, parse_docker).or_else(|| self.file(&d.join("settings.json"), uid, now, parse_docker))
            }
        }
    }

    /// The configured guest memory (MiB) of the VM `table[i]` runs, if it
    /// can be read. `table` is sorted by pid.
    pub fn for_proc(&mut self, table: &mut [Proc], i: usize, now: u64) -> Option<u64> {
        let uid = table[i].uid;
        let coal = table[i].coalition;
        let me = table[i].pid;
        let resp = table[i].responsible;
        let mut mine: BTreeSet<Vm> = BTreeSet::new();
        let mut owners: BTreeSet<Vm> = BTreeSet::new();
        for (k, q) in table.iter_mut().enumerate() {
            if q.uid != uid || !(k == i || vm_runner(q)) {
                continue;
            }
            let related = k == i || coal.is_some() && q.coalition == coal || resp == Some(q.pid) || q.responsible == Some(me);
            let args = q.args();
            for vm in vms_in(q, &args) {
                if related {
                    mine.insert(vm.clone());
                }
                owners.insert(vm);
            }
        }
        if mine.len() == 1 {
            let vm = mine.into_iter().next().unwrap();
            return self.configured(&vm, uid, now);
        }
        let set = if mine.is_empty() { owners } else { mine };
        set.iter().filter_map(|vm| self.configured(vm, uid, now)).max()
    }
}

fn read_bounded(path: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_FILE).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// "6 GB" for a whole number of GiB, else "6.5 GB" / "512 MB".
pub fn fmt_mib(mib: u64) -> String {
    if mib >= 1024 && mib.is_multiple_of(1024) {
        format!("{} GB", mib / 1024)
    } else {
        crate::util::fmt_bytes(mib << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    pub fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("celador-vmmem-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_colima_lima_and_docker() {
        assert_eq!(parse_colima("cpu: 4\n# memory: 2\nmemory: 6\nk3s:\n  memory: 99\n"), Some(6144));
        assert_eq!(parse_colima("memory: 2.5 # GiB\n"), Some(2560));
        assert_eq!(parse_colima("memory: 0\n"), None);
        assert_eq!(parse_colima("cpu: 4\n"), None);
        assert_eq!(parse_lima("cpus: 4\nmemory: \"4GiB\"\n"), Some(4096));
        assert_eq!(parse_lima("memory: 4GiB\n"), Some(4096));
        assert_eq!(parse_lima("memory: '512MiB'\n"), Some(512));
        assert_eq!(parse_lima("memory: 8G\n"), Some(8192));
        assert_eq!(parse_lima("memory: null\n"), None);
        assert_eq!(parse_lima("memory: 4 parsecs\n"), None);
        // This Mac's Docker Desktop files (2026-11-18).
        assert_eq!(parse_docker(r#"{"diskSizeMiB":61035,"memoryMiB":2048,"swapMiB":1024}"#), Some(2048));
        assert_eq!(parse_docker(r#"{"DiskSizeMiB":61035,"EngineTypeMac":"apple-virtualization-framework","MemoryMiB":8192,"SwapMiB":1024}"#), Some(8192));
        assert_eq!(parse_docker("{not json"), None);
        assert_eq!(parse_docker(r#"{"cpus":4}"#), None);
        assert_eq!(fmt_mib(6144), "6 GB");
        assert_eq!(fmt_mib(2560), "2.5 GB");
    }

    #[test]
    fn maps_command_lines_to_vms() {
        let mut ha = Proc::fake(2118, "limactl");
        ha.path = Arc::from("/opt/homebrew/bin/limactl");
        let a = "/opt/homebrew/bin/limactl hostagent --pidfile /Users/alice/.colima/_lima/colima/ha.pid --socket /Users/alice/.colima/_lima/colima/ha.sock colima";
        assert_eq!(vms_in(&ha, a), vec![Vm::Colima("default".into())]);
        let net = "/opt/homebrew/bin/limactl usernet -p /Users/alice/.colima/_lima/_networks/user-v2/usernet_user-v2.pid";
        assert!(vms_in(&ha, net).is_empty(), "the network daemon is no VM");
        assert_eq!(vms_in(&ha, "limactl hostagent --pidfile /Users/x/.colima/_lima/colima-work/ha.pid colima-work"), vec![Vm::Colima("work".into())]);
        assert_eq!(vms_in(&ha, "limactl hostagent --pidfile /Users/x/.lima/default/ha.pid default"), vec![Vm::Lima("default".into())]);
        let c = Proc::fake(998, "colima");
        assert_eq!(vms_in(&c, "/opt/homebrew/opt/colima/bin/colima start -f"), vec![Vm::Colima("default".into())]);
        assert_eq!(vms_in(&c, "colima start --profile dev -f"), vec![Vm::Colima("dev".into())]);
        assert_eq!(vms_in(&c, "colima start dev"), vec![Vm::Colima("dev".into())]);
        let mut d = Proc::fake(5, "com.docker.backend");
        d.path = Arc::from("/Applications/Docker.app/Contents/MacOS/com.docker.backend");
        assert_eq!(vms_in(&d, ""), vec![Vm::Docker]);
    }

    #[test]
    fn config_cache_honors_mtime() {
        let d = tmp("cache");
        let f = d.join("colima.yaml");
        std::fs::write(&f, "memory: 6\n").unwrap();
        let uid = crate::ffi::sys::geteuid();
        let mut m = VmMemory::default();
        assert_eq!(m.file(&f, uid, 1_000, parse_colima), Some(6144));
        assert_eq!(m.file(&f, uid, 2_000, parse_colima), Some(6144));
        assert_eq!(m.reads, 1, "unchanged file: cached");
        std::fs::write(&f, "memory: 8\n").unwrap();
        let t = SystemTime::now() + std::time::Duration::from_secs(10);
        std::fs::File::options().write(true).open(&f).unwrap().set_modified(t).unwrap();
        assert_eq!(m.file(&f, uid, 3_000, parse_colima), Some(8192), "new mtime: re-read");
        assert_eq!(m.reads, 2);
        // Same mtime and size, content changed: re-read only after 5 minutes.
        std::fs::write(&f, "memory: 9\n").unwrap();
        std::fs::File::options().write(true).open(&f).unwrap().set_modified(t).unwrap();
        assert_eq!(m.file(&f, uid, 4_000, parse_colima), Some(8192));
        assert_eq!(m.file(&f, uid, 3_000 + REREAD_MS, parse_colima), Some(9216));
        assert_eq!(m.reads, 3);
        // Another owner's file, a symlink, a missing file: not read.
        assert_eq!(m.file(&f, uid + 1, 5_000, parse_colima), None);
        let l = d.join("link.yaml");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert_eq!(m.file(&l, uid, 5_000, parse_colima), None);
        assert_eq!(m.file(&d.join("gone.yaml"), uid, 5_000, parse_colima), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn helper_maps_through_its_coalition_else_largest_running() {
        let d = tmp("map");
        std::fs::create_dir_all(d.join(".colima/default")).unwrap();
        std::fs::write(d.join(".colima/default/colima.yaml"), "memory: 6\n").unwrap();
        std::fs::create_dir_all(d.join(".lima/big")).unwrap();
        std::fs::write(d.join(".lima/big/lima.yaml"), "memory: \"12GiB\"\n").unwrap();
        let uid = crate::ffi::sys::geteuid();
        let mut m = VmMemory { homes: Some([(uid, d.clone())].into_iter().collect()), ..Default::default() };
        let mk = |pid: i32, name: &str, coal: u64, args: &str| {
            let mut p = Proc::fake(pid, name);
            p.uid = uid;
            p.coalition = Some(coal);
            p.st.args = Some(Arc::from(args));
            p
        };
        let helper = "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine";
        let mut t = vec![
            mk(998, "colima", 1109, "/opt/homebrew/opt/colima/bin/colima start -f"),
            mk(2118, "limactl", 1109, "limactl hostagent --pidfile /Users/alice/.colima/_lima/colima/ha.pid colima"),
            mk(2366, "com.apple.Virtualization.VirtualMachine", 1109, helper),
            mk(3000, "limactl", 2000, "limactl hostagent --pidfile /Users/alice/.lima/big/ha.pid big"),
        ];
        assert_eq!(m.for_proc(&mut t, 2, 0), Some(6144), "colima's helper: colima's 6 GiB, not Lima's 12");
        // No coalition to go by: the largest among the owner's running VMs.
        t[2].coalition = None;
        assert_eq!(m.for_proc(&mut t, 2, 0), Some(12288));
        // Nothing readable: None.
        let mut t2 = vec![mk(2366, "com.apple.Virtualization.VirtualMachine", 1, helper)];
        assert_eq!(m.for_proc(&mut t2, 0, 0), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
