use serde_json::Value;

struct Frame<'a> {
    schema: &'a Value,
    owner: Option<usize>,
    indent: Option<usize>,
}

fn parent(frames: &[Frame], indent: usize, name: Option<&str>) -> Option<usize> {
    let mut first = None;
    let mut inside = None;
    for (i, frame) in frames.iter().enumerate().rev() {
        if let Some(name) = name {
            if !frame
                .schema
                .as_object()
                .is_some_and(|fields| fields.keys().any(|k| k.eq_ignore_ascii_case(name)))
            {
                continue;
            }
        }
        if frame.indent == Some(indent) {
            return Some(i);
        }
        if inside.is_none()
            && frame
                .indent
                .map_or_else(|| frame.owner.is_none_or(|o| indent > o), |n| n <= indent)
        {
            inside = Some(i);
        }
        first = Some(i);
    }
    inside.or(first)
}

fn known<'a>(
    frames: &[Frame<'a>],
    indent: usize,
    text: &'a str,
) -> Option<(usize, &'a str, &'a Value, &'a str)> {
    let (name, value) = text.split_once([':', '：'])?;
    let name = name.trim_end();
    if name.is_empty() || (!value.starts_with(char::is_whitespace) && value.contains(':')) {
        return None;
    }
    let index = parent(frames, indent, Some(name))?;
    let fields = frames[index].schema.as_object()?;
    let (key, schema) = fields
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))?;
    Some((index, key, schema, value.trim_start()))
}

fn free_key(text: &str) -> Option<(&str, &str)> {
    if text.starts_with(['#', '{', '[', '-']) {
        return None;
    }
    if let Some(quote @ ('\'' | '"')) = text.chars().next() {
        let end = text[1..].find(quote)? + 2;
        let rest = text[end..].trim_start().strip_prefix(':')?;
        return (rest.is_empty() || rest.starts_with(char::is_whitespace))
            .then(|| (&text[..end], rest.trim_start()));
    }
    for (i, c) in text.char_indices() {
        if c == '#' {
            break;
        }
        if c != ':' || i == 0 {
            continue;
        }
        let rest = &text[i + 1..];
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            return Some((text[..i].trim_end(), rest.trim_start()));
        }
    }
    None
}

fn uncomment(text: &str) -> &str {
    if text.starts_with('#') {
        return "";
    }
    let start = match text.chars().next() {
        Some(quote @ ('\'' | '"')) => text[1..].find(quote).map_or(0, |i| i + 1),
        _ => 0,
    };
    text[start..]
        .find(" #")
        .map_or(text, |i| text[..start + i].trim_end())
}

fn entry(out: &mut String, pad: usize, text: &str) {
    out.push_str(&" ".repeat(pad));
    out.push('-');
    if let Some(c) = text.chars().next() {
        out.push(' ');
        let quoted = matches!(c, '\'' | '"') && text.len() > 1 && text.ends_with(c);
        if !quoted
            && ("-?:,[]{}#&*!|>%@`'\"".contains(c)
                || text.contains(": ")
                || text.contains(" #")
                || text.ends_with(':'))
        {
            out.push('\'');
            out.push_str(&text.replace('\'', "''"));
            out.push('\'');
        } else {
            out.push_str(text);
        }
    }
    out.push('\n');
}

fn entries(out: &mut String, pad: usize, text: &str) {
    for part in text
        .split([',', '，'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        entry(out, pad, part);
    }
}

pub(super) fn relax(input: &Value) -> Result<Value, &'static str> {
    let schema = &input["schema"];
    if !schema.is_object() {
        return Ok(Value::Null);
    }
    let mut frames = vec![Frame {
        schema,
        owner: None,
        indent: None,
    }];
    let mut out = String::new();
    let mut base = None;
    let mut list = false;
    let mut block = 0;
    let opaque = Value::Object(Default::default());
    for raw in input["text"].as_str().ok_or("missing text")?.lines() {
        let mut indent = 0;
        let text = raw
            .trim_start_matches(|c| match c {
                ' ' | '\u{00a0}' => {
                    indent += 1;
                    true
                }
                '\t' | '\u{3000}' => {
                    indent += 2;
                    true
                }
                _ => false,
            })
            .trim_end();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let first = frames[0].indent.is_none();
        if first
            && text
                .strip_suffix([':', '：'])
                .zip(input["section"].as_str())
                .is_some_and(|(name, key)| name.trim_end().eq_ignore_ascii_case(key))
        {
            continue;
        }
        let mut field = None;
        if first && text.starts_with('-') && text[1..].starts_with(char::is_whitespace) {
            let rest = text[1..].trim_start();
            let extra = text[..text.len() - rest.len()].encode_utf16().count();
            field = known(&frames, indent + extra, rest);
            if field.is_some() {
                indent += extra;
            }
        }
        let field = field.or_else(|| known(&frames, indent, text)).or_else(|| {
            let (key, value) = free_key(text)?;
            let i = parent(&frames, indent, None)?;
            Some((i, key, frames[i].schema.get("").unwrap_or(&opaque), value))
        });
        if let Some((i, key, schema, value)) = field {
            frames.truncate(i + 1);
            frames[i].indent.get_or_insert(indent);
            base = None;
            block = (i + 1) * 2;
            out.push_str(&" ".repeat(i * 2));
            out.push_str(key);
            out.push(':');
            let inline = uncomment(value);
            list = schema == true && !inline.starts_with(['[', '{', '|', '>']);
            if !inline.is_empty() && !list {
                out.push(' ');
                out.push_str(value);
            }
            out.push('\n');
            if inline.is_empty() && schema.is_object() {
                if frames.len() >= 128 {
                    return Ok(Value::Null);
                }
                frames.push(Frame {
                    schema,
                    owner: Some(indent),
                    indent: None,
                });
            } else if list {
                entries(&mut out, block, inline);
            }
            continue;
        }
        if list {
            if let Some(item) = text.strip_prefix('-').filter(|s| !s.starts_with('-')) {
                entry(&mut out, block, uncomment(item.trim_start()));
                continue;
            }
            if !text.starts_with(['[', '{', '|', '>']) {
                entries(&mut out, block, uncomment(text));
                continue;
            }
        }
        let pad = if block == 0 {
            indent
        } else {
            block + indent.saturating_sub(*base.get_or_insert(indent))
        };
        out.push_str(&" ".repeat(pad));
        out.push_str(text);
        out.push('\n');
    }
    if out.is_empty() {
        out.push('\n');
    }
    Ok(Value::String(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_policy_keys_urls_and_quoted_comments() {
        let data = json!({"schema":{"policy":{"":true},"enable":false},"section":"dns",
            "text":"DNS：\n  policy:\n   'geosite:cn': tls://[::1]:853，*.local # note\n   other:\n    - 'a # b' # note\nENABLE:true"});
        assert_eq!(relax(&data).unwrap(), "policy:\n  'geosite:cn':\n    - tls://[::1]:853\n    - '*.local'\n  other:\n    - 'a # b'\nenable: true\n");
    }
}
