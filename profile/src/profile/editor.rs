use super::import::{normalize_positions, normalize_text};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

type Fields = Map<String, Value>;

fn yaml(value: &Value) -> Value {
    String::from_utf8(crate::yaml::encode(value))
        .expect("UTF-8 YAML")
        .into()
}

pub(crate) fn definition(group: &Value) -> Value {
    let mut result = Fields::new();
    for key in [
        "name",
        "type",
        "proxies",
        "use",
        "use-position",
        "url",
        "interval",
        "timeout",
        "max-failed-times",
        "empty-fallback",
        "lazy",
        "disable-udp",
        "filter",
        "exclude-filter",
        "exclude-type",
        "expected-status",
        "include-all",
        "include-all-proxies",
        "include-all-providers",
        "hidden",
        "icon",
        "tolerance",
        "default-selected",
        "strategy",
        "hash-key",
    ] {
        let value = &group[key];
        let include = match key {
            "tolerance" => matches!(group["type"].as_str(), Some("url-test" | "smart")),
            "default-selected" => group["type"] == "select",
            "strategy" => group["type"] == "load-balance",
            "hash-key" => group["type"] == "load-balance" && group["strategy"] != "round-robin",
            _ => true,
        };
        if include
            && !value.is_null()
            && (key == "name" || value != "")
            && !value.as_array().is_some_and(Vec::is_empty)
        {
            result.insert(key.into(), value.clone());
        }
    }
    normalize_positions(&mut result, &Default::default());
    result.into()
}

fn group(input: &Value) -> Result<Value, &'static str> {
    let original = &input["value"];
    let visible = definition(original);
    let Some(text) = input["text"].as_str() else {
        return Ok(if input["yaml"] == true {
            yaml(&visible)
        } else {
            visible
        });
    };
    let mut doc = crate::read_mapping(text)?;
    if !(doc["name"].is_string() || doc["name"].is_number()) || !doc["type"].is_string() {
        return Err("Not a proxy group mapping");
    }
    let fields = doc.as_object_mut().unwrap();
    normalize_text(fields, &Default::default());
    for key in ["proxies", "use"] {
        if let Some(items) = fields.get_mut(key).and_then(Value::as_array_mut) {
            for item in items {
                if !item.is_string() {
                    *item = item.to_string().into();
                }
            }
        }
    }
    let mut result = original.as_object().ok_or("invalid group")?.clone();
    result.retain(|key, _| visible.get(key).is_none() && key != "use-position");
    fields.retain(|key, _| !matches!(key.as_str(), "id" | "profileId" | "order" | "memberLayout"));
    result.append(fields);
    normalize_positions(&mut result, &Default::default());
    Ok(result.into())
}

const POLICIES: [&str; 2] = ["nameserver-policy", "proxy-server-nameserver-policy"];

fn overrides(input: &Value) -> Result<Value, &'static str> {
    let mut value = input["value"].clone();
    let Some(text) = input["text"].as_str() else {
        let mut keys = input["keys"].clone();
        if let Some(order) = input["order"].as_array() {
            let active: HashSet<_> = keys.as_array().ok_or("invalid keys")?.iter().collect();
            keys = Value::Array(
                order
                    .iter()
                    .filter(|k| active.contains(k))
                    .cloned()
                    .collect(),
            );
        }
        let mut selected = crate::runtime::selected(
            &json!({"edit":value,"edit-override-keys":keys}),
            "edit",
            input["keepEmpty"] == true,
        );
        for name in POLICIES {
            if let Some(map) = selected.get_mut(name).and_then(Value::as_object_mut) {
                map.values_mut().for_each(crate::runtime::split_servers);
            }
        }
        return Ok(Value::Object(selected));
    };
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    let document: Value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_saphyr::from_str_with_options(text, options).map_err(|_| "invalid YAML")?
    };
    if document.is_null() {
        return Ok(Value::Null);
    }
    let valid: HashSet<_> = input["order"]
        .as_array()
        .ok_or("invalid keys")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut keys = vec![];
    for (key, item) in document.as_object().ok_or("expected a YAML mapping")? {
        if valid.contains(key.as_str()) {
            if let Some((parent, child)) = key.split_once('.') {
                value[parent][child] = item.clone();
            } else {
                value[key] = item.clone();
            }
            keys.push(key.clone());
        } else if valid
            .iter()
            .any(|k| k.split_once('.').is_some_and(|(parent, _)| parent == key))
        {
            for (field, child) in item.as_object().ok_or("expected a nested mapping")? {
                let field = if key == "sniff" {
                    field.to_uppercase()
                } else {
                    field.clone()
                };
                let path = format!("{key}.{field}");
                if !valid.contains(path.as_str()) {
                    return Err("unknown nested key");
                }
                value[key][&field] = child.clone();
                keys.push(path);
            }
        } else {
            return Err("unknown override key");
        }
    }
    for policy in POLICIES {
        if let Some(map) = value.get_mut(policy).and_then(Value::as_object_mut) {
            for server in map.values_mut() {
                if let Some(items) = server.as_array() {
                    *server = items
                        .iter()
                        .map(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| v.to_string())
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                        .into();
                } else if !server.is_string() {
                    *server = server.to_string().into();
                }
            }
        }
    }
    Ok(json!({"value":value,"keys":keys}))
}

pub(crate) fn edit(input: &Value) -> Value {
    let result = match input["action"].as_str() {
        Some("group") => group(input),
        Some("relax") => super::relaxed::relax(input),
        Some("proxyTypes") => Ok(json!(super::proxy::TYPES)),
        Some("proxy") => super::proxy::edit(input).ok_or("invalid proxy field"),
        Some("yaml") => Ok(yaml(&input["value"])),
        Some("overrides") => overrides(input),
        _ => Err("unknown editor operation"),
    };
    match result {
        Ok(data) => json!({"data":data}),
        Err(error) => json!({"error":error}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_does_not_replace_identity_or_hidden_options() {
        let input = json!({"action":"group","value":{"id":5,"name":"G","type":"select","interval":500,"tolerance":20},
            "text":"id: 0\nname: 2025\ntype: select\nproxies: [1, B]\nuse: [A, C]\nuse-position: {A: -1, C: 2}"});
        assert_eq!(
            edit(&input)["data"],
            json!({"id":5,"name":"2025","type":"select","tolerance":20,
            "proxies":["1","B"],"use":["A","C"],"use-position":{"A":0}})
        );
    }

    #[test]
    fn override_edits_keep_neighbors_and_normalize_protocol_names() {
        let mut input = json!({"action":"overrides","order":["sniff.HTTP","sniff.TLS"],
            "value":{"sniff":{"TLS":{"ports":[443]}}},"text":"sniff: {http: {ports: [80]}}"});
        assert_eq!(
            edit(&input)["data"],
            json!({"keys":["sniff.HTTP"],"value":{"sniff":{"HTTP":{"ports":[80]},"TLS":{"ports":[443]}}}})
        );
        input["text"] = json!("sniff: {ftp: {}}");
        assert!(edit(&input)["error"].is_string());
        input["text"] = json!("sniff: []");
        assert!(edit(&input)["error"].is_string());
    }
}
