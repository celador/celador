//! Log-spaced histograms with bins about 10% apart, kept sparse: only the
//! bins a program actually used are stored, as (key, weight) pairs where the
//! key packs a metric id and a bin index. Weights are time in 1/16 s, so a
//! 2 s sample counts 32 and a 15 s sample 240: the faster sampling while a
//! finding is open doesn't count extra.
//!
//! Percentiles read from a histogram are estimates accurate to about one
//! bin (the true value is within about 5% of the bin's middle).

/// Bin edges grow by this factor.
pub const RATIO: f64 = 1.1;
/// ln(RATIO), precomputed.
const LN_RATIO: f64 = 0.095_310_179_804_324_86;
/// Bin 0 holds zero (and anything below the metric's minimum); bins 1..=255
/// cover [min * 1.1^(k-1), min * 1.1^k). 255 bins span 3e10 x the minimum.
pub const MAX_BIN: u32 = 255;
/// Weight units per second.
pub const W_PER_S: f64 = 16.0;

/// The bin of `v` for a metric whose smallest non-zero bin starts at `min`.
pub fn bin_of(v: f64, min: f64) -> u8 {
    if !(v >= min) {
        return 0; // zero, negative, NaN, or below the minimum
    }
    let k = ((v / min).ln() / LN_RATIO).floor() as i64 + 1;
    k.clamp(1, MAX_BIN as i64) as u8
}

/// The value a bin stands for: its geometric middle (0 for bin 0).
pub fn bin_value(bin: u8, min: f64) -> f64 {
    if bin == 0 {
        0.0
    } else {
        min * RATIO.powf(bin as f64 - 0.5)
    }
}

/// Sparse histogram over several metrics: `keys[i]` = metric << 8 | bin,
/// sorted; `w[i]` its weight. Two parallel vectors, 6 bytes a bin.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sparse {
    pub keys: Vec<u16>,
    pub w: Vec<u32>,
}

impl Sparse {
    pub fn key(metric: u8, bin: u8) -> u16 {
        (metric as u16) << 8 | bin as u16
    }

    /// Add weight to (metric, bin). Allocates only when a bin is used for
    /// the first time.
    pub fn add(&mut self, metric: u8, bin: u8, w: u32) {
        let k = Self::key(metric, bin);
        match self.keys.binary_search(&k) {
            Ok(i) => self.w[i] = self.w[i].saturating_add(w),
            Err(i) => {
                self.keys.insert(i, k);
                self.w.insert(i, w);
            }
        }
    }

    /// The (bin, weight) pairs of one metric, in bin order.
    pub fn metric(&self, metric: u8) -> impl Iterator<Item = (u8, u32)> + Clone + '_ {
        let lo = self.keys.partition_point(|&k| (k >> 8) < metric as u16);
        let hi = self.keys.partition_point(|&k| (k >> 8) <= metric as u16);
        (lo..hi).map(move |i| ((self.keys[i] & 0xff) as u8, self.w[i]))
    }

    pub fn total(&self, metric: u8) -> u64 {
        self.metric(metric).map(|(_, w)| w as u64).sum()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// A dense histogram of one metric, for pooling days (recompute only).
#[derive(Clone, Debug)]
pub struct Dense {
    pub w: Vec<f64>,
}

impl Default for Dense {
    fn default() -> Self {
        Dense { w: vec![0.0; MAX_BIN as usize + 1] }
    }
}

impl Dense {
    pub fn add_sparse(&mut self, s: &Sparse, metric: u8) {
        for (b, w) in s.metric(metric) {
            self.w[b as usize] += w as f64;
        }
    }
    pub fn total(&self) -> f64 {
        self.w.iter().sum()
    }
    /// The q-quantile (0..1) as a bin, or None when empty.
    pub fn quantile_bin(&self, q: f64) -> Option<u8> {
        quantile(self.w.iter().enumerate().map(|(b, &w)| (b as u8, w)), q)
    }
}

/// The q-quantile bin of (bin, weight) pairs in bin order.
pub fn quantile<I: Iterator<Item = (u8, f64)> + Clone>(it: I, q: f64) -> Option<u8> {
    let total: f64 = it.clone().map(|(_, w)| w).sum();
    if total <= 0.0 {
        return None;
    }
    let want = q.clamp(0.0, 1.0) * total;
    let mut cum = 0.0;
    let mut last = None;
    for (b, w) in it {
        if w <= 0.0 {
            continue;
        }
        cum += w;
        last = Some(b);
        if cum >= want - 1e-9 {
            return Some(b);
        }
    }
    last
}

/// Quantile of one metric of a sparse histogram.
pub fn sparse_quantile(s: &Sparse, metric: u8, q: f64) -> Option<u8> {
    quantile(s.metric(metric).map(|(b, w)| (b, w as f64)), q)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bins_are_about_ten_percent_apart() {
        assert_eq!(bin_of(0.0, 1.0), 0);
        assert_eq!(bin_of(0.5, 1.0), 0);
        assert_eq!(bin_of(f64::NAN, 1.0), 0);
        assert_eq!(bin_of(1.0, 1.0), 1);
        assert_eq!(bin_of(1.09, 1.0), 1);
        assert_eq!(bin_of(1.11, 1.0), 2);
        for v in [1.0, 3.3, 17.0, 250.0, 4096.0, 1e9] {
            let b = bin_of(v, 1.0);
            let mid = bin_value(b, 1.0);
            assert!((mid / v - 1.0).abs() < 0.06, "{v} -> bin {b} -> {mid}");
        }
        assert_eq!(bin_of(1e300, 1.0), 255);
    }

    #[test]
    fn sparse_add_and_metric_slices() {
        let mut s = Sparse::default();
        s.add(2, 10, 5);
        s.add(0, 3, 1);
        s.add(2, 4, 7);
        s.add(2, 10, 5);
        s.add(1, 200, 9);
        assert_eq!(s.metric(2).collect::<Vec<_>>(), vec![(4, 7), (10, 10)]);
        assert_eq!(s.metric(0).collect::<Vec<_>>(), vec![(3, 1)]);
        assert_eq!(s.metric(3).count(), 0);
        assert_eq!(s.total(2), 17);
        s.add(2, 4, u32::MAX);
        assert_eq!(s.metric(2).next().unwrap().1, u32::MAX, "saturates");
    }

    #[test]
    fn histogram_percentiles_are_within_one_bin_of_the_exact_value() {
        // Fixture: 1000 values spread log-uniformly plus a heavy cluster,
        // with mixed weights (2 s and 15 s samples).
        let mut vals: Vec<(f64, f64)> = Vec::new();
        let mut x: u64 = 12345;
        for i in 0..1000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let u = (x >> 11) as f64 / (1u64 << 53) as f64;
            let v = if i % 3 == 0 { 40.0 + u * 10.0 } else { (u * 9.0).exp() };
            let w = if i % 2 == 0 { 2.0 } else { 15.0 };
            vals.push((v, w));
        }
        let mut s = Sparse::default();
        for &(v, w) in &vals {
            s.add(0, bin_of(v, 0.01), (w * W_PER_S) as u32);
        }
        let mut sorted = vals.clone();
        sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        let total: f64 = sorted.iter().map(|x| x.1).sum();
        for q in [0.5, 0.95] {
            let mut cum = 0.0;
            let exact = sorted.iter().find(|(_, w)| {
                cum += w;
                cum >= q * total
            });
            let exact = exact.unwrap().0;
            let est = bin_value(sparse_quantile(&s, 0, q).unwrap(), 0.01);
            let bins_apart = (est / exact).ln().abs() / LN_RATIO;
            assert!(bins_apart <= 1.0, "q{q}: exact {exact}, estimate {est} ({bins_apart:.2} bins)");
        }
    }

    #[test]
    fn dense_pooling() {
        let mut a = Sparse::default();
        a.add(1, 5, 10);
        let mut b = Sparse::default();
        b.add(1, 50, 30);
        let mut d = Dense::default();
        d.add_sparse(&a, 1);
        d.add_sparse(&b, 1);
        assert_eq!(d.total(), 40.0);
        assert_eq!(d.quantile_bin(0.2), Some(5));
        assert_eq!(d.quantile_bin(0.5), Some(50));
        assert_eq!(Dense::default().quantile_bin(0.5), None);
    }
}
