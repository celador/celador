//! Minimal property list reader (XML and binary `bplist00`), enough for
//! launchd job files. Never panics on bad input; returns None instead.

#[derive(Clone, Debug, PartialEq)]
pub enum PV {
    Str(String),
    Int(i64),
    Real(f64),
    Bool(bool),
    Arr(Vec<PV>),
    Dict(Vec<(String, PV)>),
    Other,
}

impl PV {
    pub fn get(&self, key: &str) -> Option<&PV> {
        match self {
            PV::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PV::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PV::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<PV>> {
        match self {
            PV::Arr(a) => Some(a),
            _ => None,
        }
    }
}

pub fn parse(data: &[u8]) -> Option<PV> {
    if data.starts_with(b"bplist00") {
        parse_binary(data)
    } else {
        parse_xml(std::str::from_utf8(data).ok()?)
    }
}

pub fn read(path: &str) -> Option<PV> {
    let data = std::fs::read(path).ok()?;
    if data.len() > 4 << 20 {
        return None;
    }
    parse(&data)
}

// ---------- XML ----------

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

struct X<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> X<'a> {
    /// Next tag: (name, is_close, is_selfclose). Skips text, comments, <? ?>, <! >.
    fn tag(&mut self) -> Option<(&'a str, bool, bool)> {
        loop {
            let rest = &self.s[self.i..];
            let lt = rest.find('<')?;
            self.i += lt;
            let rest = &self.s[self.i..];
            if rest.starts_with("<!--") {
                let e = rest.find("-->")?;
                self.i += e + 3;
                continue;
            }
            if rest.starts_with("<?") || rest.starts_with("<!") {
                let e = rest.find('>')?;
                self.i += e + 1;
                continue;
            }
            let gt = rest.find('>')?;
            let inner = &rest[1..gt];
            self.i += gt + 1;
            let close = inner.starts_with('/');
            let selfc = inner.ends_with('/');
            let name = inner.trim_start_matches('/').trim_end_matches('/');
            let name = name.split_whitespace().next().unwrap_or("");
            return Some((name, close, selfc));
        }
    }
    fn text_until_close(&mut self, name: &str) -> Option<String> {
        let close = format!("</{name}>");
        let rest = &self.s[self.i..];
        let e = rest.find(&close)?;
        let t = unescape(&rest[..e]);
        self.i += e + close.len();
        Some(t)
    }
    fn value(&mut self, depth: u32) -> Option<PV> {
        if depth > 64 {
            return None;
        }
        loop {
            let (name, close, selfc) = self.tag()?;
            if close {
                return None;
            }
            return match name {
                "plist" => continue,
                "string" if selfc => Some(PV::Str(String::new())),
                "string" => Some(PV::Str(self.text_until_close("string")?)),
                "integer" => Some(PV::Int(self.text_until_close("integer")?.trim().parse().unwrap_or(0))),
                "real" => Some(PV::Real(self.text_until_close("real")?.trim().parse().unwrap_or(0.0))),
                "true" => Some(PV::Bool(true)),
                "false" => Some(PV::Bool(false)),
                "data" | "date" if !selfc => {
                    self.text_until_close(name)?;
                    Some(PV::Other)
                }
                "array" if selfc => Some(PV::Arr(vec![])),
                "array" => {
                    let mut a = Vec::new();
                    loop {
                        let save = self.i;
                        let (n, c, _) = self.tag()?;
                        if c && n == "array" {
                            break;
                        }
                        self.i = save;
                        a.push(self.value(depth + 1)?);
                    }
                    Some(PV::Arr(a))
                }
                "dict" if selfc => Some(PV::Dict(vec![])),
                "dict" => {
                    let mut d = Vec::new();
                    loop {
                        let (n, c, _) = self.tag()?;
                        if c && n == "dict" {
                            break;
                        }
                        if n != "key" {
                            return None;
                        }
                        let k = self.text_until_close("key")?;
                        let v = self.value(depth + 1)?;
                        d.push((k, v));
                    }
                    Some(PV::Dict(d))
                }
                _ => Some(PV::Other),
            };
        }
    }
}

fn parse_xml(s: &str) -> Option<PV> {
    X { s, i: 0 }.value(0)
}

// ---------- binary ----------

struct B<'a> {
    d: &'a [u8],
    offs: Vec<usize>,
    refsz: usize,
    /// Object visits left; stops shared-reference blowups in hostile files.
    budget: std::cell::Cell<usize>,
}

fn be(d: &[u8], o: usize, n: usize) -> Option<u64> {
    if n == 0 || n > 8 || o + n > d.len() {
        return None;
    }
    let mut v = 0u64;
    for k in 0..n {
        v = (v << 8) | d[o + k] as u64;
    }
    Some(v)
}

impl<'a> B<'a> {
    fn count(&self, o: usize, low: u8) -> Option<(usize, usize)> {
        if low != 0xF {
            return Some((low as usize, o + 1));
        }
        let m = *self.d.get(o + 1)?;
        if m >> 4 != 1 {
            return None;
        }
        let n = 1usize << (m & 0xF);
        Some((be(self.d, o + 2, n)? as usize, o + 2 + n))
    }
    fn obj(&self, idx: usize, depth: u32) -> Option<PV> {
        if depth > 64 || self.budget.get() == 0 {
            return None;
        }
        self.budget.set(self.budget.get() - 1);
        let o = *self.offs.get(idx)?;
        let m = *self.d.get(o)?;
        let (hi, lo) = (m >> 4, m & 0xF);
        Some(match hi {
            0 => match lo {
                8 => PV::Bool(false),
                9 => PV::Bool(true),
                _ => PV::Other,
            },
            1 => PV::Int(be(self.d, o + 1, 1 << lo)? as i64),
            2 => {
                let n = 1usize << lo;
                let v = be(self.d, o + 1, n)?;
                PV::Real(if n == 4 { f32::from_bits(v as u32) as f64 } else { f64::from_bits(v) })
            }
            5 => {
                let (n, s) = self.count(o, lo)?;
                PV::Str(String::from_utf8_lossy(self.d.get(s..s + n)?).into_owned())
            }
            6 => {
                let (n, s) = self.count(o, lo)?;
                let b = self.d.get(s..s + 2 * n)?;
                let u: Vec<u16> = b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                PV::Str(String::from_utf16_lossy(&u))
            }
            0xA => {
                let (n, s) = self.count(o, lo)?;
                let mut a = Vec::with_capacity(n.min(4096));
                for k in 0..n {
                    let r = be(self.d, s + k * self.refsz, self.refsz)? as usize;
                    a.push(self.obj(r, depth + 1)?);
                }
                PV::Arr(a)
            }
            0xD => {
                let (n, s) = self.count(o, lo)?;
                let mut d = Vec::with_capacity(n.min(4096));
                for k in 0..n {
                    let kr = be(self.d, s + k * self.refsz, self.refsz)? as usize;
                    let vr = be(self.d, s + (n + k) * self.refsz, self.refsz)? as usize;
                    let key = match self.obj(kr, depth + 1)? {
                        PV::Str(s) => s,
                        _ => return None,
                    };
                    d.push((key, self.obj(vr, depth + 1)?));
                }
                PV::Dict(d)
            }
            _ => PV::Other,
        })
    }
}

fn parse_binary(d: &[u8]) -> Option<PV> {
    if d.len() < 40 {
        return None;
    }
    let t = d.len() - 32;
    let offsz = d[t + 6] as usize;
    let refsz = d[t + 7] as usize;
    let nobj = be(d, t + 8, 8)? as usize;
    let top = be(d, t + 16, 8)? as usize;
    let table = be(d, t + 24, 8)? as usize;
    if nobj > 1_000_000 {
        return None;
    }
    let mut offs = Vec::with_capacity(nobj);
    for k in 0..nobj {
        offs.push(be(d, table + k * offsz, offsz)? as usize);
    }
    B { d, offs, refsz, budget: std::cell::Cell::new(100_000) }.obj(top, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.elier.test &amp; co</string>
  <!-- comment -->
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>-c</string><string>exit 1</string></array>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>RunAtLoad</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>Empty</key><string/>
</dict>
</plist>"#;

    #[test]
    fn xml() {
        let p = parse(XML.as_bytes()).unwrap();
        assert_eq!(p.get("Label").unwrap().as_str(), Some("ai.elier.test & co"));
        assert_eq!(p.get("ProgramArguments").unwrap().as_arr().unwrap().len(), 3);
        assert_eq!(p.get("KeepAlive").unwrap().get("SuccessfulExit"), Some(&PV::Bool(false)));
        assert_eq!(p.get("RunAtLoad"), Some(&PV::Bool(true)));
        assert_eq!(p.get("ThrottleInterval"), Some(&PV::Int(10)));
        assert_eq!(p.get("Empty"), Some(&PV::Str(String::new())));
    }

    #[test]
    fn binary_matches_xml() {
        // Convert with plutil (a read-only tool) into a temp file.
        let dir = std::env::temp_dir();
        let x = dir.join(format!("celador-pl-{}.plist", std::process::id()));
        std::fs::write(&x, XML).unwrap();
        let b = dir.join(format!("celador-pl-{}.bin", std::process::id()));
        let ok = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1", "-o"])
            .arg(&b)
            .arg(&x)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok);
        let data = std::fs::read(&b).unwrap();
        assert!(data.starts_with(b"bplist00"));
        fn norm(v: PV) -> PV {
            match v {
                PV::Dict(mut d) => {
                    d.sort_by(|a, b| a.0.cmp(&b.0));
                    PV::Dict(d.into_iter().map(|(k, v)| (k, norm(v))).collect())
                }
                PV::Arr(a) => PV::Arr(a.into_iter().map(norm).collect()),
                x => x,
            }
        }
        assert_eq!(norm(parse(&data).unwrap()), norm(parse(XML.as_bytes()).unwrap()));
        let _ = std::fs::remove_file(x);
        let _ = std::fs::remove_file(b);
    }

    #[test]
    fn garbage_is_none_not_panic() {
        assert!(parse(b"bplist00\xff\xff").is_none());
        assert!(parse(b"<dict><key>a</key>").is_none());
        let mut v = b"bplist00".to_vec();
        v.extend(std::iter::repeat_n(0xffu8, 64));
        let _ = parse(&v);
    }
}
