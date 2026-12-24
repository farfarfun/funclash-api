use serde_json::Value;

fn trim(text: &str) -> &str {
    text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
}

pub fn match_target(line: &str) -> Option<&str> {
    let mut parts = line.split(',');
    if !trim(parts.next()?).eq_ignore_ascii_case("MATCH") {
        return None;
    }
    Some(trim(parts.next()?)).filter(|s| !s.is_empty())
}

pub(crate) fn policy_field(line: &str) -> Option<(&str, usize)> {
    let (kind, rest) = line.split_once(',')?;
    let policy = match trim(kind).to_ascii_uppercase().as_str() {
        "SUB-RULE" => return None,
        "MATCH" => rest,
        "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            rest.rsplit_once(',')?.1
        }
        _ => rest.split_once(',')?.1,
    };
    Some((policy.split(',').next()?, line.len() - policy.len()))
}

pub fn placeholder_range(line: &str) -> Option<std::ops::Range<usize>> {
    let (field, start) = policy_field(line)?;
    trim(field)
        .eq_ignore_ascii_case("MATCH")
        .then_some(start..start + field.len())
}

pub fn prepend_rules(
    original: &mut Vec<Value>,
    added: &[String],
    explicit: Option<&str>,
    require_target: bool,
) -> Result<(), &'static str> {
    if added.is_empty() {
        return Ok(());
    }
    let mut target = explicit.map(trim).filter(|name| !name.is_empty());
    let mut original_lines = original.iter().rev().filter_map(Value::as_str);
    let mut lines = Vec::with_capacity(added.len());
    for rule in added {
        let mut line = rule.clone();
        if let Some(range) = placeholder_range(rule) {
            target = target.or_else(|| original_lines.find_map(match_target));
            if let Some(name) = target {
                line.replace_range(range, name);
            } else if require_target {
                return Err("no MATCH rule");
            }
        }
        lines.push(Value::String(line));
    }
    original.splice(..0, lines);
    Ok(())
}

pub fn checked_rule(line: &str) -> Option<Value> {
    let item = parse(line, true)?;
    save_error(&item).is_none().then_some(item)
}

pub fn stored_rule(line: &str) -> Value {
    parse(line, false).unwrap()
}

fn parse(line: &str, strict: bool) -> Option<Value> {
    let kind = line.split(',').next()?.trim().to_uppercase();
    let mut item = super::import::parse_rule(line);
    if !matches!(
        kind.as_str(),
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "GEOSITE"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "IP-SUFFIX"
            | "IP-ASN"
            | "GEOIP"
            | "SRC-GEOIP"
            | "SRC-IP-ASN"
            | "SRC-IP-CIDR"
            | "SRC-IP-SUFFIX"
            | "DST-PORT"
            | "SRC-PORT"
            | "IN-PORT"
            | "IN-TYPE"
            | "IN-USER"
            | "IN-NAME"
            | "REMATCH-NAME"
            | "PROCESS-PATH"
            | "PROCESS-PATH-REGEX"
            | "PROCESS-PATH-WILDCARD"
            | "PROCESS-NAME"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-NAME-WILDCARD"
            | "UID"
            | "NETWORK"
            | "DSCP"
            | "RULE-SET"
            | "AND"
            | "OR"
            | "NOT"
            | "SUB-RULE"
            | "MATCH"
    ) {
        if strict {
            return None;
        }
        item["ruleAction"] = Value::from("DOMAIN");
        if kind.is_empty() {
            return Some(serde_json::json!({"ruleAction":"DOMAIN","ruleTarget":"DIRECT"}));
        }
    }
    item.as_object_mut()?.shift_remove("id");
    Some(item)
}

pub(crate) fn render(item: &Value) -> Option<String> {
    let kind = item["ruleAction"].as_str()?;
    let mut line = kind.replace('_', "-");
    let mut append = |s: &str| {
        if !s.is_empty() {
            line.push(',');
            line.push_str(s);
        }
    };
    if kind != "MATCH" {
        let content = if kind == "RULE_SET" {
            "ruleProvider"
        } else {
            "content"
        };
        append(item[content].as_str().unwrap_or_default());
    }
    let target = if kind == "SUB_RULE" {
        "subRule"
    } else {
        "ruleTarget"
    };
    append(item[target].as_str().unwrap_or_default());
    if matches!(
        kind,
        "GEOIP" | "IP_ASN" | "IP_CIDR" | "IP_CIDR6" | "IP_SUFFIX" | "RULE_SET"
    ) {
        if item["src"] == true {
            append("src");
        }
        if item["noResolve"] == true {
            append("no-resolve");
        }
    }
    Some(line)
}

pub(super) fn payload_error(item: &Value) -> Option<&'static str> {
    let value = item["content"].as_str()?.trim();
    if value.is_empty() {
        return None;
    }
    let kind = item["ruleAction"].as_str()?;
    match kind {
        "NETWORK" => {
            return (!value.eq_ignore_ascii_case("tcp") && !value.eq_ignore_ascii_case("udp"))
                .then_some("network")
        }
        "DST_PORT" | "SRC_PORT" | "IN_PORT" | "UID" | "DSCP" => {}
        _ => return None,
    }
    let mut maximum = None;
    for (index, segment) in value.split([',', '/']).enumerate() {
        if index >= 28 {
            return Some("numberRange");
        }
        if segment.trim().is_empty() {
            continue;
        }
        for (n, part) in segment.trim().split('-').enumerate() {
            if n > 1 {
                return Some("numberRange");
            }
            let token = part.replace(['[', ']', ' '], "");
            let number = match token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
            {
                Some(hex) => i64::from_str_radix(hex, 16),
                None => token.parse::<i64>(),
            };
            let Ok(bound) = number else {
                return Some("numberRange");
            };
            maximum = Some(maximum.unwrap_or(0).max(bound));
        }
    }
    match maximum {
        None => Some("numberRange"),
        Some(n) if kind == "DSCP" && n > 63 => Some("dscpRange"),
        _ => None,
    }
}

fn save_error(item: &Value) -> Option<&'static str> {
    if let Some(error) = payload_error(item) {
        return Some(error);
    }
    let empty = |key: &str| item[key].as_str().unwrap_or_default().is_empty();
    let kind = item["ruleAction"].as_str()?;
    match kind {
        "RULE_SET" if empty("ruleProvider") => return Some("provider"),
        "MATCH" | "RULE_SET" => {}
        _ if empty("content") => return Some("content"),
        _ => {}
    }
    if kind == "SUB_RULE" {
        empty("subRule").then_some("subRule")
    } else {
        empty("ruleTarget").then_some("target")
    }
}

fn editor_text(input: &str) -> Option<String> {
    let line = trim(input);
    if line.is_empty()
        || line.starts_with('#')
        || line
            .strip_suffix([':', '：'])
            .is_some_and(|s| s.trim_end().eq_ignore_ascii_case("rules"))
    {
        return None;
    }
    let value = line.strip_prefix('-').unwrap_or(line).trim_start();
    if value.starts_with(['\'', '"']) {
        return Some(serde_saphyr::from_str::<String>(value).unwrap_or_else(|_| value.to_owned()));
    }
    Some(
        value
            .split_once(" #")
            .map_or(value, |(before, _)| before.trim_end())
            .to_owned(),
    )
}

pub(crate) fn edit(request: &Value) -> Option<Value> {
    use serde_json::json;
    use std::collections::{HashMap, VecDeque};

    match request["action"].as_str()? {
        "parse" => {
            let items = request["lines"]
                .as_array()?
                .iter()
                .map(|s| parse(s.as_str()?, false))
                .collect::<Option<Vec<_>>>()?;
            Some(Value::Array(items))
        }
        "saveError" => Some(json!(save_error(&request["rule"]))),
        "validate" => Some(json!(payload_error(&request["rule"]))),
        "render" => {
            let items = request["rules"]
                .as_array()?
                .iter()
                .map(render)
                .collect::<Option<Vec<_>>>()?;
            if request["editor"] != true {
                return Some(json!(items));
            }
            let mut text = String::new();
            for line in items {
                text.push_str("- ");
                if line.contains(": ") || line.contains(" #") || line.ends_with(':') {
                    text.push('\'');
                    text.push_str(&line.replace('\'', "''"));
                    text.push('\'');
                } else {
                    text.push_str(&line);
                }
                text.push('\n');
            }
            Some(text.into())
        }
        "decode" => {
            let mut ids: HashMap<String, VecDeque<i64>> = HashMap::new();
            for item in request["previous"].as_array()? {
                ids.entry(render(item)?)
                    .or_default()
                    .push_back(item["id"].as_i64()?);
            }
            let mut rules = Vec::new();
            for (index, input) in request["text"].as_str()?.lines().enumerate() {
                let Some(value) = editor_text(input) else {
                    continue;
                };
                let Some(mut item) = parse(&value, true) else {
                    return Some(json!({"error":index+1}));
                };
                if let Some(id) = ids.get_mut(&render(&item)?).and_then(VecDeque::pop_front) {
                    item["id"] = id.into();
                }
                rules.push(json!({"line":index+1,"rule":item}));
            }
            Some(json!({"rules":rules}))
        }
        _ => None,
    }
}

#[cfg(test)]
mod editor_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn editor_keeps_duplicate_ids_and_original_line_numbers() {
        let mut request = json!({
            "action":"decode",
            "previous":[{"id":4,"ruleAction":"MATCH","ruleTarget":"A"},{"id":9,"ruleAction":"MATCH","ruleTarget":"A"}],
            "text":"rules:\n- MATCH,A\n# comment\n- 'DOMAIN,it''s #1,B'\n- match,A"
        });
        let result = edit(&request).unwrap();
        let rules = &result["rules"];
        assert_eq!(save_error(&rules[0]["rule"]), None);
        assert_eq!(
            save_error(&json!({"ruleAction":"RULE_SET"})),
            Some("provider")
        );
        assert_eq!(
            save_error(&json!({"ruleAction":"SUB_RULE","content":"x"})),
            Some("subRule")
        );
        assert_eq!(rules[0]["rule"]["id"], 4);
        assert_eq!(rules[2]["rule"]["id"], 9);
        assert_eq!(rules[1]["line"], 4);
        assert_eq!(rules[1]["rule"]["content"], "it's #1");
        request["text"] = json!("rules：\n- INVALID,1");
        assert_eq!(edit(&request).unwrap()["error"], 2);
        assert_eq!(
            payload_error(&json!({"ruleAction":"DSCP","content":"1-64"})),
            Some("dscpRange")
        );
        assert_eq!(
            payload_error(&json!({"ruleAction":"NETWORK","content":"TcP"})),
            None
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_nonempty_match_only_replaces_policy_fields() {
        let mut rules = [
            "MATCH,first",
            " match , last ,extra",
            "MATCH, ",
            "DOMAIN,x,DIRECT",
        ]
        .map(Value::from)
        .to_vec();
        prepend_rules(
            &mut rules,
            &[
                "IP-CIDR,MATCH,match,src,no-resolve".into(),
                "DOMAIN,MATCH,DIRECT".into(),
                "SUB-RULE,(AND,((NETWORK,TCP),(DST-PORT,443))),MATCH".into(),
                "DOMAIN-REGEX,^a{1,3}$,MATCH".into(),
                "AND,((NETWORK,TCP),(DOMAIN,MATCH)),MATCH".into(),
            ],
            None,
            true,
        )
        .unwrap();
        assert_eq!(rules[0], "IP-CIDR,MATCH,last,src,no-resolve");
        assert_eq!(rules[1], "DOMAIN,MATCH,DIRECT");
        assert_eq!(
            rules[2],
            "SUB-RULE,(AND,((NETWORK,TCP),(DST-PORT,443))),MATCH"
        );
        assert_eq!(rules[3], "DOMAIN-REGEX,^a{1,3}$,last");
        assert_eq!(rules[4], "AND,((NETWORK,TCP),(DOMAIN,MATCH)),last");
        assert_eq!(rules[5], "MATCH,first");
        assert_eq!(rules[8], "DOMAIN,x,DIRECT");
    }

    #[test]
    fn missing_match_is_atomic_for_remote_edits_and_preserved_in_local_previews() {
        let mut rules = vec![Value::from("MATCH, ")];
        let extra = ["DOMAIN,test,DIRECT".into(), "MATCH,MATCH".into()];
        assert!(prepend_rules(&mut rules, &extra, Some("  "), true).is_err());
        assert_eq!(rules.len(), 1);
        prepend_rules(&mut rules, &extra, None, false).unwrap();
        assert_eq!(rules[1], "MATCH,MATCH");
        prepend_rules(&mut rules, &extra, Some(" 香港 "), true).unwrap();
        assert_eq!(rules[1], "MATCH,香港");
    }
}
