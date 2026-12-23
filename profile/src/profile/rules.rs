use super::subscription::quoted;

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

pub fn assemble(
    mut yaml: Vec<u8>,
    rules: &[u8],
    rule_count: u32,
    after: &[u8],
    added: Vec<(String, bool)>,
    target: Option<&str>,
) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(rules).ok()?;
    if rule_count == 0 && !text.is_empty() {
        return None;
    }
    let target = target.map(trim).filter(|s| !s.is_empty()).or_else(|| {
        if !added.iter().any(|(_, placeholder)| *placeholder) {
            return None;
        }
        text.rsplit('\n').find_map(match_target)
    });
    yaml.reserve(rules.len() + rules.len() / 4 + after.len());
    if rule_count == 0 && added.is_empty() {
        yaml.extend_from_slice(b"rules: []\n");
    } else {
        yaml.extend_from_slice(b"rules:\n");
    }
    for (mut line, placeholder) in added {
        if let (true, Some(target)) = (placeholder, target) {
            line.replace_range(placeholder_range(&line)?, target);
        }
        write_rule(&mut yaml, &line)?;
    }
    // An embedded LF needs the Dart writer's literal block scalar.
    if rule_count != 0 {
        let mut count = 0;
        for line in text.split('\n') {
            write_rule(&mut yaml, line)?;
            count += 1;
        }
        if count != rule_count {
            return None;
        }
    }
    yaml.extend_from_slice(after);
    Some(yaml)
}

fn write_rule(out: &mut Vec<u8>, line: &str) -> Option<()> {
    out.extend_from_slice(b"  - ");
    if line
        .bytes()
        .all(|b| (32..127).contains(&b) && !matches!(b, b'"' | b'\\'))
    {
        out.push(b'"');
        out.extend_from_slice(line.as_bytes());
        out.push(b'"');
    } else {
        out.extend_from_slice(quoted(line)?.as_bytes());
    }
    out.push(b'\n');
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_nonempty_match_only_replaces_the_placeholder_target() {
        let lines = b"MATCH,first\n match , last ,extra\nMATCH, \nDOMAIN,x,DIRECT";
        let yaml = assemble(
            vec![],
            lines,
            4,
            b"dns: {}\n",
            vec![
                ("IP-CIDR,MATCH,match,src,no-resolve".into(), true),
                ("DOMAIN,MATCH,DIRECT".into(), false),
            ],
            None,
        )
        .unwrap();
        let text = String::from_utf8(yaml).unwrap();
        assert!(text.starts_with(
            "rules:\n  - \"IP-CIDR,MATCH,last,src,no-resolve\"\n  - \"DOMAIN,MATCH,DIRECT\"\n"
        ));
        assert!(text.ends_with("  - \"DOMAIN,x,DIRECT\"\ndns: {}\n"));
    }

    #[test]
    fn explicit_target_overrides_only_marked_rules() {
        let yaml = assemble(
            vec![],
            b"MATCH,Original",
            1,
            &[],
            vec![
                ("DOMAIN-REGEX,^a{1,3}$, match ".into(), true),
                ("SUB-RULE,(NETWORK,TCP),MATCH".into(), false),
            ],
            Some(" Work "),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(yaml).unwrap(),
            "rules:\n  - \"DOMAIN-REGEX,^a{1,3}$,Work\"\n  - \"SUB-RULE,(NETWORK,TCP),MATCH\"\n  - \"MATCH,Original\"\n"
        );
    }

    #[test]
    fn refuse_inconsistent_rule_metadata_instead_of_replacing_a_payload() {
        assert!(assemble(vec![], b"MATCH,Proxy", 0, &[], vec![], None).is_none());
        for rule in ["SUB-RULE,(NETWORK,TCP),MATCH", "DOMAIN,MATCH,DIRECT,MATCH"] {
            assert!(assemble(
                vec![],
                b"MATCH,Proxy",
                1,
                &[],
                vec![(rule.into(), true)],
                None
            )
            .is_none());
        }
        let mut nested = "AND,((NETWORK,TCP),(DOMAIN,MATCH)),MATCH".to_string();
        nested.replace_range(placeholder_range(&nested).unwrap(), "Work");
        assert_eq!(nested, "AND,((NETWORK,TCP),(DOMAIN,MATCH)),Work");
    }

    #[test]
    fn embedded_lf_or_controls_require_the_full_yaml_writer() {
        assert!(assemble(vec![], b"first\nsecond", 1, &[], vec![], None).is_none());
        assert!(assemble(vec![], b"a\tb", 1, &[], vec![], None).is_none());
    }
}
