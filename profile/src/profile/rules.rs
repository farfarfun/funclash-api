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

pub fn placeholder_range(line: &str) -> Option<std::ops::Range<usize>> {
    let (kind, rest) = line.split_once(',')?;
    let policy = match trim(kind).to_ascii_uppercase().as_str() {
        "SUB-RULE" => return None,
        "MATCH" => rest,
        "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            rest.rsplit_once(',')?.1
        }
        _ => rest.split_once(',')?.1,
    };
    let field = policy.split(',').next()?;
    let start = line.len() - policy.len();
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
