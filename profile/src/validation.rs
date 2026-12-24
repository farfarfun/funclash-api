use serde_json::{Map, Value};

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Object(_) => "mapping",
        Value::Array(_) => "list",
        Value::String(_) => "string",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::Null => "null",
    }
}

#[derive(Default)]
struct Errors {
    lines: Vec<String>,
    count: usize,
}

impl Errors {
    fn check(&mut self, path: &str, value: &Value, expected: &str) -> bool {
        let actual = kind(value);
        if expected == actual {
            return true;
        }
        self.count += 1;
        if self.lines.len() < 64 {
            self.lines
                .push(format!("{path}: expected {expected}, got {actual}"));
        }
        false
    }

    fn fields(&mut self, map: &Map<String, Value>, base: &str, keys: &[&str], expected: &str) {
        for key in keys {
            if let Some(value) = map.get(*key).filter(|v| !v.is_null()) {
                let path = format!("{base}{key}");
                if let Some(item_type) = expected.strip_suffix("[]") {
                    if self.check(&path, value, "list") {
                        for (index, item) in value.as_array().unwrap().iter().enumerate() {
                            if kind(item) != item_type {
                                self.check(&format!("{path}[{index}]"), item, item_type);
                            }
                        }
                    }
                } else {
                    self.check(&path, value, expected);
                }
            }
        }
    }
}

pub fn validate_fields(map: &Map<String, Value>) -> Result<(), String> {
    let mut errors = Errors::default();
    errors.fields(map, "", &["rules"], "string[]");
    errors.fields(map, "", &["proxies", "proxy-groups"], "mapping[]");
    errors.fields(
        map,
        "",
        &[
            "dns",
            "hosts",
            "tun",
            "ntp",
            "sniffer",
            "profile",
            "proxy-providers",
            "rule-providers",
            "sub-rules",
        ],
        "mapping",
    );
    if let Some(dns) = map.get("dns").and_then(Value::as_object) {
        errors.fields(
            dns,
            "dns.",
            &[
                "enable",
                "ipv6",
                "use-hosts",
                "use-system-hosts",
                "respect-rules",
            ],
            "boolean",
        );
        errors.fields(
            dns,
            "dns.",
            &[
                "nameserver",
                "fallback",
                "default-nameserver",
                "proxy-server-nameserver",
                "direct-nameserver",
                "fake-ip-filter",
            ],
            "string[]",
        );
        errors.fields(
            dns,
            "dns.",
            &[
                "nameserver-policy",
                "proxy-server-nameserver-policy",
                "fallback-filter",
            ],
            "mapping",
        );
        errors.fields(
            dns,
            "dns.",
            &["enhanced-mode", "fake-ip-range", "fake-ip-range6"],
            "string",
        );
    }
    for field in ["proxies", "proxy-groups"] {
        for (index, item) in map
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            if let Some(entry) = item.as_object() {
                let path = format!("{field}[{index}].");
                errors.fields(entry, &path, &["name", "type"], "string");
                if field == "proxy-groups" {
                    errors.fields(entry, &path, &["proxies", "use"], "string[]");
                    errors.fields(
                        entry,
                        &path,
                        &[
                            "include-all",
                            "include-all-proxies",
                            "include-all-providers",
                            "lazy",
                            "hidden",
                        ],
                        "boolean",
                    );
                }
            }
        }
    }
    if errors.count == 0 {
        return Ok(());
    }
    if errors.count > errors.lines.len() {
        errors.lines.push(format!("{} errors total", errors.count));
    }
    Err(errors.lines.join("\n"))
}

pub fn validate_policy(map: &Map<String, Value>) -> Result<(), String> {
    let mut names = std::collections::HashSet::from([
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
    ]);
    for key in ["proxies", "proxy-groups"] {
        for (i, row) in map
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let Some(name) = row["name"].as_str() else {
                return Err(format!("{key}[{i}].name: missing name"));
            };
            if name.trim() != name || name.is_empty() || name.contains(',') || !names.insert(name) {
                return Err(format!(
                    "{key}[{i}].name: invalid, duplicate or reserved name"
                ));
            }
        }
    }
    names.insert("GLOBAL");
    let branches = map.get("sub-rules").and_then(Value::as_object);
    let check = |lines: &Value, path: &str| -> Result<(), String> {
        let lines = lines
            .as_array()
            .ok_or_else(|| format!("{path}: expected list"))?;
        for (index, line) in lines.iter().enumerate() {
            let line = line.as_str().unwrap_or_default();
            let valid = if line
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("SUB-RULE")
            {
                line.rsplit_once(',').is_some_and(|(_, name)| {
                    branches.is_some_and(|items| items.contains_key(name.trim()))
                })
            } else {
                crate::profile::policy_field(line)
                    .is_some_and(|(target, _)| names.contains(target.trim()))
            };
            if !valid {
                return Err(format!("{path}[{index}]: missing or unknown rule target"));
            }
        }
        Ok(())
    };
    if let Some(rules) = map.get("rules").filter(|v| !v.is_null()) {
        check(rules, "rules")?;
    }
    for (i, lines) in branches
        .into_iter()
        .flat_map(|items| items.values())
        .enumerate()
    {
        check(lines, &format!("sub-rules[{i}]"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn collects_multiple_errors_without_values_or_dynamic_keys() {
        let config = json!({"dns":{"enable":"private","nameserver":[42]}, "rules":[{"private":1}],
            "proxy-groups":[{"proxies":"private"}],"proxies":[{"type":false,"password":"private"}]});
        let message = validate_fields(config.as_object().unwrap()).unwrap_err();
        for path in [
            "rules[0]",
            "dns.enable",
            "dns.nameserver[0]",
            "proxy-groups[0].proxies",
            "proxies[0].type",
        ] {
            assert!(message.contains(path));
        }
        assert!(!message.contains("private"));
        assert!(message.contains("expected boolean, got string"));
        let huge = json!({"rules":vec![42; 10000]});
        let limited = validate_fields(huge.as_object().unwrap()).unwrap_err();
        assert_eq!(limited.lines().count(), 65);
        assert!(limited.contains("10000 errors total"));
    }
}
