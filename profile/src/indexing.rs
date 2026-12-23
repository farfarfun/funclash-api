use serde_json::{json, Value};
use std::collections::HashSet;

const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const SMALLEST: &str = "A00000000000000000000000000";

pub fn order(mut index: usize) -> String {
    let digits = DIGITS;
    let mut size = 1;
    let mut limit = digits.len();
    while index >= limit {
        index -= limit;
        size += 1;
        limit = limit.saturating_mul(digits.len());
    }
    let mut key = vec![b'a' + size as u8 - 1];
    let mut suffix = vec![b'0'; size];
    for ch in suffix.iter_mut().rev() {
        *ch = digits[index % digits.len()];
        index /= digits.len();
    }
    key.extend(suffix);
    String::from_utf8(key).unwrap()
}

fn parts(key: &str) -> Option<(&str, &str)> {
    let len = match *key.as_bytes().first()? {
        h @ b'a'..=b'z' => h - b'a' + 2,
        h @ b'A'..=b'Z' => b'Z' - h + 2,
        _ => return None,
    };
    if key.len() < len as usize
        || key == SMALLEST
        || !key.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    let (a, b) = key.split_at(len as usize);
    (!b.ends_with('0')).then_some((a, b))
}

fn step(integer: &str, forward: bool) -> Option<String> {
    let mut bytes = integer.as_bytes().to_vec();
    for digit in bytes[1..].iter_mut().rev() {
        let idx = DIGITS.iter().position(|x| *x == *digit)?;
        let shift = if forward { 1 } else { DIGITS.len() - 1 };
        *digit = DIGITS[(idx + shift) % DIGITS.len()];
        if *digit != if forward { b'0' } else { b'z' } {
            return String::from_utf8(bytes).ok();
        }
    }
    match (bytes[0], forward) {
        (b'Z', true) => Some("a0".into()),
        (b'a', false) => Some("Zz".into()),
        (b'z', true) | (b'A', false) => None,
        (head, increasing) => {
            bytes[0] = if increasing { head + 1 } else { head - 1 };
            if increasing == head.is_ascii_lowercase() {
                bytes.push(if increasing { b'0' } else { b'z' })
            } else {
                bytes.pop();
            }
            String::from_utf8(bytes).ok()
        }
    }
}

fn middle(mut left: &str, mut right: Option<&str>) -> Option<String> {
    let mut result = String::new();
    loop {
        let lo = left.as_bytes().first().copied().unwrap_or(b'0');
        let hi = right.and_then(|s| s.as_bytes().first()).copied();
        if hi == Some(lo) {
            result.push(lo as char);
            left = left.get(1..).unwrap_or_default();
            right = right.and_then(|x| x.get(1..));
            continue;
        }
        let a = DIGITS.iter().position(|c| *c == lo)?;
        let b = if let Some(hi) = hi {
            DIGITS.iter().position(|c| *c == hi)?
        } else {
            DIGITS.len()
        };
        if b > a + 1 {
            result.push(DIGITS[(a + b).div_ceil(2)] as char);
            return Some(result);
        }
        if right.is_some_and(|s| s.len() > 1) {
            result.push(hi? as char);
            return Some(result);
        }
        result.push(lo as char);
        left = left.get(1..).unwrap_or_default();
        right = None;
    }
}

fn between(left: Option<&str>, right: Option<&str>) -> Option<String> {
    let Some(left) = left else {
        let Some(right) = right else {
            return Some("a0".into());
        };
        let (base, fraction) = parts(right)?;
        if base == SMALLEST {
            return Some(base.to_owned() + &middle("", Some(fraction))?);
        }
        if !fraction.is_empty() {
            return Some(base.into());
        }
        return step(base, false).filter(|s| s != SMALLEST);
    };
    let (base, fraction) = parts(left)?;
    if let Some(right) = right {
        if left >= right {
            return None;
        }
        let (other, tail) = parts(right)?;
        if base == other {
            return Some(base.to_owned() + &middle(fraction, Some(tail))?);
        }
    }
    if let Some(next) = step(base, true).filter(|s| right.is_none_or(|r| s.as_str() < r)) {
        return Some(next);
    }
    Some(base.to_owned() + &middle(fraction, None)?)
}

fn fill(out: &mut [String], a: Option<&str>, b: Option<&str>) -> Option<()> {
    if out.is_empty() {
        return Some(());
    }
    if a.is_none() && b.is_none() {
        for (index, item) in out.iter_mut().enumerate() {
            *item = order(index)
        }
    } else if b.is_none() {
        let mut last = a?.to_string();
        for item in out {
            last = between(Some(&last), None)?;
            item.clone_from(&last)
        }
    } else if a.is_none() {
        let mut last = b?.to_string();
        for item in out.iter_mut().rev() {
            last = between(None, Some(&last))?;
            item.clone_from(&last)
        }
    } else {
        let (before, rest) = out.split_at_mut(out.len() / 2);
        let (mid, after) = rest.split_first_mut()?;
        *mid = between(a, b)?;
        fill(before, a, Some(mid))?;
        fill(after, Some(mid), b)?;
    }
    Some(())
}

pub(crate) fn keys(request: &Value) -> Option<Value> {
    let count = request["count"].as_u64()?;
    if count > 1_000_000 {
        return None;
    }
    let mut keys = vec![String::new(); count as usize];
    fill(&mut keys, request["a"].as_str(), request["b"].as_str())?;
    Some(json!(keys))
}

fn prefix(s: &str, max: usize) -> &str {
    let mut count = 0;
    for (offset, c) in s.char_indices() {
        count += c.len_utf16();
        if count > max {
            return &s[..offset];
        }
    }
    s
}

pub(crate) fn label(input: &Value) -> Option<Value> {
    let max = input["limit"].as_u64()? as usize;
    let taken: HashSet<_> = input["taken"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let name = input["name"].as_str()?.trim();
    let label = prefix(
        if name.is_empty() {
            input["fallback"].as_str()?.trim()
        } else {
            name
        },
        max,
    )
    .trim();
    if !taken.contains(label) {
        return Some(json!(label));
    }
    let (base, num) = label
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once('('))
        .filter(|(_, n)| n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(stem, n)| Some((stem, n.parse::<u64>().ok()?)))
        .unwrap_or((label, 0));
    for n in (num + 1).. {
        let suffix = format!("({n})");
        let candidate = format!("{}{suffix}", prefix(base, max.checked_sub(suffix.len())?));
        if !taken.contains(candidate.as_str()) {
            return Some(candidate.into());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fractional_keys_keep_legacy_collation_and_reject_invalid_bounds() {
        assert_eq!(order(62), "b00");
        assert_eq!(between(None, Some("a0")).unwrap(), "Zz");
        assert_eq!(between(Some("Zz"), None).unwrap(), "a0");
        assert_eq!(between(Some("a0"), Some("a1")).unwrap(), "a0V");
        assert_eq!(between(Some("a0V"), Some("a0W")).unwrap(), "a0VV");
        let mut rows = vec![String::new(); 10000];
        fill(&mut rows, Some("a0"), Some("a0V")).unwrap();
        assert!(rows.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rows[0].as_str() > "a0" && rows[9999].as_str() < "a0V");
        for key in ["", "a", "a0V0", "!0", "a💡"] {
            assert!(between(Some(key), None).is_none())
        }
    }
    #[test]
    fn labels_preserve_unicode_and_existing_numbers() {
        assert_eq!(
            label(&json!({"name":" x(99) ","limit":30,"taken":["x(99)","x(100)"]})),
            Some(json!("x(101)"))
        );
        assert_eq!(
            label(&json!({"name":"💡💡💡","limit":5,"taken":["💡💡"]})),
            Some(json!("💡(1)"))
        );
    }
}
