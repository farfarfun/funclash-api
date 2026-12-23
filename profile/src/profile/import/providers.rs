use super::*;

#[derive(Default, Deserialize)]
pub(super) struct Directory {
    labels: HashSet<String>,
    sources: Vec<(String, String, String)>,
}

#[derive(Default)]
pub(super) struct Providers {
    pub names: Names,
    pub added: Vec<Value>,
    pub options: Fields,
}

fn shorten(text: &str, length: usize) -> String {
    let mut units = 0;
    text.chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= length
        })
        .collect()
}

fn unique_label(key: &str, labels: &mut HashSet<String>) -> String {
    let label = shorten(key.trim(), 64).trim().to_owned();
    if labels.insert(label.clone()) {
        return label;
    }
    let (stem, counter) = label
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once('('))
        .filter(|(_, n)| n.len() <= 9 && n.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|(stem, n)| n.parse::<u64>().ok().map(|n| (stem, n)))
        .unwrap_or((&label, 0));
    let mut counter = counter;
    loop {
        counter += 1;
        let suffix = format!("({counter})");
        let candidate = shorten(stem, 64 - suffix.len()) + &suffix;
        if labels.insert(candidate.clone()) {
            return candidate;
        }
    }
}

fn options(provider: &Value) -> Fields {
    let mut out = Fields::new();
    for key in ["filter", "exclude-filter"] {
        if !provider[key].is_null() {
            out.insert(key.into(), text(&provider[key]).into());
        }
    }
    for (name, fields, strings) in [
        (
            "health-check",
            &["url", "expected-status", "interval", "timeout", "lazy"][..],
            2,
        ),
        (
            "override",
            &[
                "additional-prefix",
                "additional-suffix",
                "ip-version",
                "udp",
                "skip-cert-verify",
            ][..],
            3,
        ),
    ] {
        if name == "health-check" && provider[name]["enable"] != true {
            continue;
        }
        let mut selected = Fields::new();
        for (i, &key) in fields.iter().enumerate() {
            let value = &provider[name][key];
            if !value.is_null() {
                selected.insert(
                    key.into(),
                    if i < strings {
                        text(value).into()
                    } else {
                        value.clone()
                    },
                );
            }
        }
        if !selected.is_empty() {
            out.insert(name.into(), selected.into());
        }
    }
    out
}

pub(super) fn collect(section: &Value, mut directory: Directory, proxies: bool) -> Providers {
    let mut result = Providers::default();
    let Some(entries) = section.as_object() else {
        return result;
    };
    let mut by_url = Names::new();
    let mut keyed = HashMap::new();
    for (url, secret, label) in directory.sources {
        by_url.entry(url.clone()).or_insert_with(|| label.clone());
        keyed.insert((url, secret), label);
    }
    for (key, item) in entries {
        if !item.is_object() || key.trim().is_empty() {
            continue;
        }
        let url = if item["type"] == "http" {
            text(&item["url"]).trim().to_owned()
        } else {
            String::new()
        };
        let secret = if proxies && !url.is_empty() {
            text(&item["age-secret-key"]).trim().to_owned()
        } else {
            String::new()
        };
        let existing = if url.is_empty() {
            None
        } else if secret.is_empty() {
            by_url.get(&url)
        } else {
            keyed.get(&(url.clone(), secret.clone()))
        };
        let label = match existing {
            Some(label) => label.clone(),
            None => {
                let label = unique_label(key, &mut directory.labels);
                if !url.is_empty() {
                    by_url.entry(url.clone()).or_insert_with(|| label.clone());
                    keyed.insert((url.clone(), secret.clone()), label.clone());
                }
                let content = if item["type"] == "inline" && item["payload"].is_array() {
                    let field = if proxies { "proxies" } else { "payload" };
                    String::from_utf8(crate::yaml::encode(&json!({(field):item["payload"]})))
                        .unwrap()
                } else {
                    String::new()
                };
                result
                    .added
                    .push(json!({"label":label,"url":url,"ageSecretKey":secret,"content":content}));
                label
            }
        };
        if proxies {
            let options = options(item);
            if !options.is_empty() {
                result.options.insert(label.clone(), options.into());
            }
        }
        result.names.insert(key.clone(), label);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_sources_only_reuse_the_matching_secret_and_keep_first_url_alias() {
        let dir = Directory {
            labels: HashSet::from(["HQ".into(), "HQ(1)".into()]),
            sources: vec![("https://example.com".into(), "a".into(), "HQ".into())],
        };
        let result = collect(
            &json!({
                "HQ": {"type":"http", "url":"https://example.com", "age-secret-key":"b"},
                "alias": {"type":"http", "url":"https://example.com", "age-secret-key":"b"},
                "public": {"type":"http", "url":"https://example.com"},
                "inline": {"type":"inline","payload":[{"name":"yes"}]}
            }),
            dir,
            true,
        );
        assert_eq!(result.names["HQ"], "HQ(2)");
        assert_eq!(result.names["alias"], "HQ(2)");
        assert_eq!(result.names["public"], "HQ");
        assert_eq!(result.added.len(), 2);
        assert_eq!(result.added[1]["content"], "proxies:\n  - name: \"yes\"\n");
    }
}
