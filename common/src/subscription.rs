use crate::routing::{normalize_proxy, read_mapping};
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

pub fn quota(header: &str) -> Value {
    let mut values = Map::new();
    for field in header.split(';') {
        let Some((key, raw)) = field.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let limit = match key.as_str() {
            "upload" | "download" | "total" => 9_007_199_254_740_991.0,
            "expire" => 8_640_000_000_000.0,
            _ => continue,
        };
        if let Ok(value) = raw.trim().parse::<f64>()
            && (0.0..=limit).contains(&value)
        {
            values.insert(key, json!(value as u64));
        }
    }
    Value::Object(values)
}

pub fn decode(
    text: &str,
    links: impl FnOnce(&str) -> Result<Vec<Map<String, Value>>>,
) -> Result<(Value, Value)> {
    let text = text.trim_start_matches('\u{feff}');
    let mut config = match read_mapping(text) {
        Ok(mapping) => mapping,
        Err(_) => json!({"proxies":links(text)?}),
    };
    let mut nodes = config.as_object_mut().context("expected mapping")?
        .remove("proxies").unwrap_or_else(|| json!([]));
    for node in nodes.as_array_mut().context("invalid proxies")? {
        normalize_proxy(node);
    }
    Ok((nodes, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_uses_last_valid_value_and_portable_limits() {
        assert_eq!(
            quota("Upload =1.5;download=2.4e3; total=3; TOTAL=1.073741824E10;expire=200;other=1"),
            json!({"upload":1,"download":2400,"total":10737418240_u64,"expire":200})
        );
        assert_eq!(
            quota("upload=7;upload=-1;download=NaN;total=9007199254740992;expire=8640000000001"),
            json!({"upload":7})
        );
        assert_eq!(
            quota("bad;upload=Infinity;total=9007199254740991;expire=8640000000000"),
            json!({"total":9007199254740991_u64,"expire":8640000000000_u64})
        );
    }

    #[test]
    fn normalize_nodes_without_losing_routing() -> Result<()> {
        let (nodes, config) = decode(
            "\u{feff}proxies: [{type: hysteria2, mport: '1-2'}]\nrules: ['MATCH,DIRECT']",
            |_| unreachable!(),
        )?;
        assert_eq!(nodes, json!([{"type":"hysteria2","ports":"1-2"}]));
        assert_eq!(config, json!({"rules":["MATCH,DIRECT"]}));
        assert!(decode("proxies: 42", |_| unreachable!()).is_err());
        let (nodes, _) = decode("link://fixture", |text| {
            assert_eq!(text, "link://fixture");
            Ok(vec![Map::new()])
        })?;
        assert_eq!(nodes, json!([{}]));
        Ok(())
    }
}
