use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

type Range = (u128, u128);

pub(crate) fn parse(text: &str) -> Option<(u32, Range)> {
    let (ip, len) = text.split_once('/')?;
    let (ip, bits) = match ip.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => (u32::from(ip) as u128, 32u32),
        IpAddr::V6(ip) => (u128::from(ip), 128u32),
    };
    let len = len.trim();
    if len.len() > 1 && len.starts_with('0') || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host = bits.checked_sub(len.parse().ok()?)?;
    let mask = 1u128.checked_shl(host).unwrap_or_default().wrapping_sub(1);
    Some((bits, (ip & !mask, ip | mask)))
}

fn merge(entries: &Value, bits: u32) -> Vec<Range> {
    let mut ranges: Vec<_> = entries
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| parse(s.as_str()?))
        .filter_map(|(family, range)| (family == bits).then_some(range))
        .collect();
    ranges.sort_unstable();
    let mut merged = Vec::<Range>::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn append(out: &mut Vec<String>, bits: u32, mut start: u128, end: u128) {
    while start <= end {
        let fits = (end - start).checked_add(1).map_or(128, u128::ilog2);
        let host = start.trailing_zeros().min(fits);
        let prefix = bits - host;
        if bits == 32 {
            out.push(format!("{}/{prefix}", Ipv4Addr::from(start as u32)));
        } else {
            let ip = Ipv6Addr::from(start);
            if ip.to_ipv4_mapped().is_some() {
                out.push(format!(
                    "::ffff:{:x}:{:x}/{prefix}",
                    ip.segments()[6],
                    ip.segments()[7]
                ));
            } else {
                out.push(format!("{ip}/{prefix}"));
            }
        }
        let Some(next) = 1u128.checked_shl(host).and_then(|n| start.checked_add(n)) else {
            break;
        };
        start = next;
    }
}

pub fn subtract(input: &Value) -> Value {
    if input["whole"] == true && ["include", "exclude"].iter().any(|&key| {
        input[key].as_array().into_iter().flatten().any(|v| v.as_str().and_then(parse).is_none())
    }) {
        return json!([]);
    }
    let mut out = Vec::new();
    for bits in [32, 128] {
        let mut include = merge(&input["include"], bits);
        let exclude = merge(&input["exclude"], bits);
        if include.is_empty() && input["whole"] == true {
            include.push((0, u128::MAX >> (128 - bits)));
        }
        'block: for (mut start, end) in include {
            let first = exclude.partition_point(|&(_, right)| right < start);
            for &(left, right) in &exclude[first..] {
                if left > end {
                    break;
                }
                if left > start {
                    append(&mut out, bits, start, left - 1);
                }
                if right >= end {
                    continue 'block;
                }
                start = right + 1;
            }
            append(&mut out, bits, start, end);
        }
    }
    json!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn covers_both_address_spaces_without_wrapping() {
        assert_eq!(subtract(&json!({"whole":true,"include":["bad"]})), json!([]));
        assert_eq!(
            subtract(&json!({"whole":true})),
            json!(["0.0.0.0/0", "::/0"])
        );
        assert_eq!(
            subtract(&json!({"whole":true,"exclude":["0.0.0.0/0","::/1","8000::/1"]})),
            json!([])
        );
        let data = json!({"include":["192.0.2.3/30","::ffff:1.2.3.4/128","ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"],
            "exclude":["192.0.2.2/31","192.0.2.0/+1","192.0.2.0/01","192.0.2.01/31"]});
        assert_eq!(
            subtract(&data),
            json!([
                "192.0.2.0/31",
                "::ffff:102:304/128",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            ])
        );
    }
}
