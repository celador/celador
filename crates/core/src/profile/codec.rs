//! A tiny little-endian binary codec for the profile's files (digests,
//! today's accumulator, profile.bin). Every file starts with a magic and a
//! version; a reader that meets anything unexpected returns None and the
//! file is treated as missing (never as healthy data).

pub struct W {
    pub b: Vec<u8>,
}

impl W {
    pub fn new(magic: &[u8; 8], version: u32) -> W {
        let mut w = W { b: Vec::with_capacity(64 * 1024) };
        w.b.extend_from_slice(magic);
        w.u32(version);
        w
    }
    pub fn u8(&mut self, v: u8) {
        self.b.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn f32(&mut self, v: f32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn f64(&mut self, v: f64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    pub fn str(&mut self, s: &str) {
        let s = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
        self.u16(s.len() as u16);
        self.b.extend_from_slice(s);
    }
    /// Optional f32: NaN stands for unknown.
    pub fn of32(&mut self, v: Option<f32>) {
        self.f32(v.unwrap_or(f32::NAN));
    }
}

pub struct R<'a> {
    b: &'a [u8],
    pub i: usize,
}

impl<'a> R<'a> {
    /// Check the magic; returns the reader and the version.
    pub fn new(b: &'a [u8], magic: &[u8; 8]) -> Option<(R<'a>, u32)> {
        if b.len() < 12 || &b[..8] != magic {
            return None;
        }
        let mut r = R { b, i: 8 };
        let v = r.u32()?;
        Some((r, v))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.i + n > self.b.len() {
            return None;
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Some(s)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn f32(&mut self) -> Option<f32> {
        self.take(4).map(|s| f32::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn f64(&mut self) -> Option<f64> {
        self.take(8).map(|s| f64::from_le_bytes(s.try_into().unwrap()))
    }
    pub fn str(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        self.take(n).map(|s| String::from_utf8_lossy(s).into_owned())
    }
    pub fn of32(&mut self) -> Option<Option<f32>> {
        self.f32().map(|v| if v.is_nan() { None } else { Some(v) })
    }
    /// Nothing left to read (an older file without a later section).
    pub fn at_end(&self) -> bool {
        self.i >= self.b.len()
    }
    /// A count, refused when larger than `max` (a damaged file).
    pub fn count(&mut self, max: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        if n > max {
            None
        } else {
            Some(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_refusals() {
        let mut w = W::new(b"CELTEST1", 3);
        w.u8(7);
        w.u16(300);
        w.u32(70_000);
        w.u64(1 << 40);
        w.f32(1.5);
        w.f64(-2.25);
        w.str("héllo");
        w.of32(None);
        w.of32(Some(4.0));
        let (mut r, v) = R::new(&w.b, b"CELTEST1").unwrap();
        assert_eq!(v, 3);
        assert_eq!(r.u8(), Some(7));
        assert_eq!(r.u16(), Some(300));
        assert_eq!(r.u32(), Some(70_000));
        assert_eq!(r.u64(), Some(1 << 40));
        assert_eq!(r.f32(), Some(1.5));
        assert_eq!(r.f64(), Some(-2.25));
        assert_eq!(r.str().as_deref(), Some("héllo"));
        assert_eq!(r.of32(), Some(None));
        assert_eq!(r.of32(), Some(Some(4.0)));
        assert_eq!(r.u8(), None, "past the end");
        assert!(R::new(&w.b, b"CELOTHER").is_none());
        assert!(R::new(&w.b[..5], b"CELTEST1").is_none());
    }
}
