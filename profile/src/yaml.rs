use serde_json::Value;
use std::fmt::Write;

pub fn encode(config: &Value) -> Vec<u8> {
    let mut out = String::new();
    node(&mut out, config, 0, false);
    out.into_bytes()
}

fn node(out: &mut String, value: &Value, depth: usize, inline: bool) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (index, (key, item)) in map.iter().enumerate() {
                if !inline || index > 0 {
                    indent(out, depth);
                }
                if plain_key(key) {
                    out.push_str(key);
                } else {
                    quoted(out, key);
                }
                out.push(':');
                let block = item.as_object().is_some_and(|m| !m.is_empty())
                    || item.as_array().is_some_and(|a| !a.is_empty());
                out.push(if block { '\n' } else { ' ' });
                node(out, item, depth + 2, false);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                if !inline || index > 0 {
                    indent(out, depth);
                }
                out.push_str("- ");
                node(out, item, depth + 2, true);
            }
        }
        Value::String(text) => {
            if text.contains('\n')
                && !text.starts_with(['\n', ' ', '\t'])
                && !text.ends_with("\n\n")
                && !text.chars().any(escape)
            {
                out.push_str(if text.ends_with('\n') { "|" } else { "|-" });
                for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
                    out.push('\n');
                    if !line.is_empty() {
                        indent(out, depth);
                        out.push_str(line);
                    }
                }
            } else {
                quoted(out, text);
            }
            out.push('\n');
        }
        _ => writeln!(out, "{value}").unwrap(),
    }
}

fn indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n(' ', depth));
}

fn escape(ch: char) -> bool {
    (ch.is_control() && ch != '\n' && ch != '\t')
        || matches!(
            ch,
            '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
        )
}

fn plain_key(key: &str) -> bool {
    let Some(first) = key.chars().next() else {
        return false;
    };
    let numeric = key.strip_prefix('+').unwrap_or(key);
    let numeric = numeric.strip_prefix('.').unwrap_or(numeric);
    !"-?:,[]{}#&*!|>'\"%@\u{60}".contains(first)
        && !numeric.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && key.trim() == key
        && !key.contains(['\t', '\n'])
        && !key.contains(": ")
        && !key.contains(" #")
        && !key.ends_with(':')
        && !key.chars().any(escape)
        && !matches!(
            key,
            "~" | "null"
                | "Null"
                | "NULL"
                | "y"
                | "Y"
                | "yes"
                | "Yes"
                | "YES"
                | "n"
                | "N"
                | "no"
                | "No"
                | "NO"
                | "true"
                | "True"
                | "TRUE"
                | "false"
                | "False"
                | "FALSE"
                | "on"
                | "On"
                | "ON"
                | "off"
                | "Off"
                | "OFF"
                | "="
                | ".inf"
                | ".Inf"
                | ".INF"
                | "+.inf"
                | "+.Inf"
                | "+.INF"
                | ".nan"
                | ".NaN"
                | ".NAN"
                | "<<"
        )
}

fn quoted(out: &mut String, text: &str) {
    out.push('"');
    let mut start = 0;
    for (i, ch) in text.char_indices() {
        if !matches!(ch, '"' | '\\' | '\t' | '\n') && !escape(ch) {
            continue;
        }
        out.push_str(&text[start..i]);
        start = i + ch.len_utf8();
        out.push('\\');
        match ch {
            '"' | '\\' => out.push(ch),
            '\0' => out.push('0'),
            '\x07' => out.push('a'),
            '\x08' => out.push('b'),
            '\t' => out.push('t'),
            '\n' => out.push('n'),
            '\x0b' => out.push('v'),
            '\x0c' => out.push('f'),
            '\r' => out.push('r'),
            '\x1b' => out.push('e'),
            '\u{85}' => out.push('N'),
            '\u{2028}' => out.push('L'),
            '\u{2029}' => out.push('P'),
            _ if ch <= '\u{ff}' => write!(out, "x{:02x}", ch as u32).unwrap(),
            _ => write!(out, "u{:04x}", ch as u32).unwrap(),
        }
    }
    out.push_str(&text[start..]);
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diagnostics_keep_locations_but_not_yaml_snippets() {
        let error = read_mapping_detailed("password: secret\nbad: [a, }").unwrap_err();
        assert!(error.contains("line 2"));
        assert!(!error.contains("secret"));
    }

    #[test]
    fn preserves_layout_for_preview_and_digest() {
        let data = json!({
            "proxies": [{"name":"01", "type":"ss", "port":443, "udp":true}],
            "dns":{"nameserver":[], "fallback-filter":{}},
            "certificate":"a\nb\n",
            "rules":["DOMAIN,one\nline,DIRECT", "MATCH,Proxy"],
            "matrix":[[1,2],[3]],
        });
        let text = String::from_utf8(encode(&data)).unwrap();
        assert_eq!(text, concat!("proxies:\n  - name: \"01\"\n    type: \"ss\"\n    port: 443\n    udp: true\n",
            "dns:\n  nameserver: []\n  fallback-filter: {}\ncertificate: |\n  a\n  b\n",
            "rules:\n  - |-\n    DOMAIN,one\n    line,DIRECT\n  - \"MATCH,Proxy\"\nmatrix:\n  - - 1\n    - 2\n  - - 3\n"));
        assert_eq!(serde_saphyr::from_str::<Value>(&text).unwrap(), data);
    }

    #[test]
    fn keeps_ambiguous_keys_and_control_characters_as_strings() {
        let data = json!({"No":"0123", "1e3":"true", "*.lan":"a\\b", "01":"\t\r\n\u{85}\u{2028}",
            "a: b": "香港 \"🚀\"", "yes": "\u{1b}\u{7f}", "space": " x\n\n"});
        let text = String::from_utf8(encode(&data)).unwrap();
        assert!(text.contains("\"No\": \"0123\""));
        assert_eq!(serde_saphyr::from_str::<Value>(&text).unwrap(), data);
    }
}

pub fn read_mapping(text: &str) -> Result<serde_json::Value, &'static str> {
    read_mapping_detailed(text).map_err(|e| {
        if e == "expected a YAML mapping" {
            "expected a YAML mapping"
        } else {
            "invalid YAML"
        }
    })
}

pub fn read_mapping_detailed(text: &str) -> Result<serde_json::Value, String> {
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    let value: serde_json::Value =
        serde_saphyr::from_str_with_options(text, options).map_err(|error| {
            match error.location() {
                Some(pos) => format!(
                    "invalid YAML at line {}, column {}",
                    pos.line(),
                    pos.column()
                ),
                None => "invalid YAML".into(),
            }
        })?;
    if !value.is_object() {
        return Err("expected a YAML mapping".into());
    }
    Ok(value)
}
