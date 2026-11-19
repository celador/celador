//! JSON helpers over `tinyjson` (the one JSON crate Celador uses).

use std::collections::HashMap;
pub use tinyjson::JsonValue as J;

pub fn obj(pairs: Vec<(&str, J)>) -> J {
    let mut m = HashMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    J::Object(m)
}

pub fn s(v: &str) -> J {
    J::String(v.to_string())
}

pub fn n<T: Into<f64>>(v: T) -> J {
    J::Number(v.into())
}

pub fn u(v: u64) -> J {
    J::Number(v as f64)
}

pub fn i(v: i64) -> J {
    J::Number(v as f64)
}

pub fn b(v: bool) -> J {
    J::Boolean(v)
}

pub fn arr(v: Vec<J>) -> J {
    J::Array(v)
}

pub fn null() -> J {
    J::Null
}

pub fn strs(v: &[String]) -> J {
    J::Array(v.iter().map(|x| s(x)).collect())
}

pub fn parse(text: &str) -> Result<J, String> {
    text.parse::<J>().map_err(|e| e.to_string())
}

pub fn to_string(v: &J) -> String {
    v.stringify().unwrap_or_else(|_| "null".into())
}

pub fn get<'a>(v: &'a J, key: &str) -> Option<&'a J> {
    match v {
        J::Object(m) => m.get(key),
        _ => None,
    }
}

pub fn get_str<'a>(v: &'a J, key: &str) -> Option<&'a str> {
    match get(v, key) {
        Some(J::String(x)) => Some(x.as_str()),
        _ => None,
    }
}

pub fn get_f64(v: &J, key: &str) -> Option<f64> {
    match get(v, key) {
        Some(J::Number(x)) => Some(*x),
        Some(J::String(x)) => x.parse().ok(),
        _ => None,
    }
}

pub fn get_u64(v: &J, key: &str) -> Option<u64> {
    get_f64(v, key).filter(|x| *x >= 0.0).map(|x| x as u64)
}

pub fn get_i64(v: &J, key: &str) -> Option<i64> {
    get_f64(v, key).map(|x| x as i64)
}

pub fn get_bool(v: &J, key: &str) -> Option<bool> {
    match get(v, key) {
        Some(J::Boolean(x)) => Some(*x),
        _ => None,
    }
}

pub fn get_arr<'a>(v: &'a J, key: &str) -> Option<&'a Vec<J>> {
    match get(v, key) {
        Some(J::Array(x)) => Some(x),
        _ => None,
    }
}

pub fn as_str(v: &J) -> Option<&str> {
    match v {
        J::String(x) => Some(x),
        _ => None,
    }
}

pub fn as_f64(v: &J) -> Option<f64> {
    match v {
        J::Number(x) => Some(*x),
        _ => None,
    }
}

pub fn str_list(v: &J, key: &str) -> Option<Vec<String>> {
    get_arr(v, key).map(|a| a.iter().filter_map(|x| as_str(x).map(String::from)).collect())
}

/// Insert or replace a key in an object value.
pub fn set(v: &mut J, key: &str, val: J) {
    if let J::Object(m) = v {
        m.insert(key.to_string(), val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let v = obj(vec![("a", n(1.5)), ("b", s("x\"y\n")), ("c", arr(vec![b(true), null()]))]);
        let t = to_string(&v);
        let w = parse(&t).unwrap();
        assert_eq!(get_f64(&w, "a"), Some(1.5));
        assert_eq!(get_str(&w, "b"), Some("x\"y\n"));
        assert_eq!(get_arr(&w, "c").unwrap().len(), 2);
    }
}
