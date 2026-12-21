use crate::routing::{normalize_proxy, read_mapping};
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};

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
