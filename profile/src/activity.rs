use serde_json::{json, Value};

pub fn connection(item: &Value) -> Value {
    let meta = &item["metadata"];
    let host = meta["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| text(&meta["destinationIP"]));
    json!({"start":item["start"],"rule":item["rule"],"rulePayload":item["rulePayload"],
        "host":host,"port":meta["destinationPort"],"type":meta["network"],"route":item["chains"][0],"up":item["upload"],"down":item["download"]})
}

pub fn dns(item: &Value) -> Value {
    json!({"host":item["domain"], "type":item["type"], "delay":item["delay"], "route":item["rcode"]})
}

pub(crate) fn page(input: &Value) -> Option<Value> {
    let kind = input["view"].as_str()?;
    let rows = input["rows"].as_array()?;
    let limit = match kind {
        "live" => 200,
        "requests" | "dns" => 100,
        _ => return None,
    };
    Some(Value::Array(
        rows.iter()
            .take(limit)
            .map(|item| {
                if kind == "dns" {
                    return dns(item);
                }
                let mut row = connection(item);
                if kind == "live" {
                    for key in ["id", "uploadSpeed", "downloadSpeed"] {
                        row[key] = item[key].clone();
                    }
                }
                row
            })
            .collect(),
    ))
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

pub(crate) fn filter(request: &Value) -> Option<String> {
    let kind = request["kind"].as_str()?;
    let keywords: Vec<_> = strings(&request["keywords"]).collect();
    let query = text(&request["query"]).to_lowercase();
    let terms: Vec<_> = query
        .split(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
        .filter(|term| !term.is_empty())
        .collect();
    let mut indices = Vec::new();
    let mut fields = Vec::new();
    for (index, row) in request["rows"].as_array()?.iter().enumerate() {
        fields.clear();
        match kind {
            "logs" => {
                let level = row["LogLevel"].as_str()?;
                if !keywords.is_empty() && !keywords.contains(&level) {
                    continue;
                }
                fields.extend([level, text(&row["Payload"])]);
            }
            "connections" => {
                let meta = &row["metadata"];
                fields.push(text(&meta["process"]));
                fields.extend(strings(&row["chains"]));
                if !keywords.iter().all(|key| fields.contains(key)) {
                    continue;
                }
                for key in [
                    "network",
                    "host",
                    "destinationIP",
                    "destinationPort",
                    "sourceIP",
                    "sourcePort",
                    "processPath",
                    "remoteDestination",
                    "destinationIPASN",
                    "specialProxy",
                    "specialRules",
                ] {
                    fields.push(text(&meta[key]));
                }
                fields.extend(strings(&meta["destinationGeoIP"]));
                fields.extend([text(&row["rule"]), text(&row["rulePayload"])]);
            }
            "dns" => {
                fields.push(text(&row["type"]));
                if let Some(key) = row["initiator"].as_str() {
                    fields.push(request["labels"][key].as_str()?);
                }
                if row["cached"] == true {
                    fields.push(request["labels"]["cache"].as_str()?);
                }
                let code = text(&row["rcode"]);
                if !matches!(code, "" | "NOERROR") {
                    fields.push(code);
                }
                if !keywords.iter().all(|key| fields.contains(key)) {
                    continue;
                }
                fields.extend([
                    code,
                    text(&row["domain"]),
                    text(&row["upstream"]),
                    text(&row["error"]),
                ]);
                fields.extend(strings(&row["answers"]));
            }
            _ => return None,
        }
        if !terms.is_empty() {
            let haystack = fields.join("\n").to_lowercase();
            if !terms.iter().all(|term| haystack.contains(term)) {
                continue;
            }
        }
        indices.push(index);
    }
    serde_json::to_string(&indices).ok()
}

pub(crate) fn summary(request: &Value) -> Option<String> {
    let entries = serde_json::from_value(request["rows"].clone()).ok()?;
    let mut summary = crate::LogSummary::default();
    summary.append(entries);
    Some(summary.csv())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_activity_does_not_forward_private_metadata() {
        let item = json!({"metadata":{"destinationIP":"10.0.0.1","processPath":"secret"},
            "chains":["route","secret"],"id":"a","upstream":"secret","domain":"example.org"});
        for view in ["live", "requests", "dns"] {
            let page = page(&json!({"view":view,"rows":vec![item.clone();201]})).unwrap();
            assert!(!page.to_string().contains("secret"));
            assert_eq!(
                page.as_array().unwrap().len(),
                if view == "live" { 200 } else { 100 }
            );
            assert_eq!(
                page[0]["host"],
                if view == "dns" {
                    "example.org"
                } else {
                    "10.0.0.1"
                }
            );
            assert_eq!(page[0].get("id").is_some(), view == "live");
        }
    }

    #[test]
    fn levels_are_alternatives_but_connection_and_dns_chips_are_cumulative() {
        let rows = json!([{"LogLevel":"info","Payload":"timeout"},
            {"LogLevel":"warning","Payload":"timeout dial"},{"LogLevel":"error","Payload":"dial timeout"}]);
        assert_eq!(
            filter(&json!({"kind":"logs","rows":rows,"query":"TIMEOUT dial",
            "keywords":["warning","error"]}))
            .unwrap(),
            "[1,2]"
        );
        let rows = json!([{"metadata":{"host":"Example.org","process":"browser"},"chains":["a","b"]},
            {"metadata":{"host":"example.org","process":"browser"},"chains":["a"]}]);
        assert_eq!(
            filter(
                &json!({"kind":"connections","rows":rows,"query":"example\u{feff}a",
            "keywords":["browser","b"]})
            )
            .unwrap(),
            "[0]"
        );
        let rows = json!([{"type":"AAAA","initiator":"app","rcode":"NOERROR","cached":true,"answers":["2001:db8::1"]}]);
        let mut dns = json!({"kind":"dns","rows":rows,"query":"aaaa 2001:DB8",
            "keywords":["应用","缓存"],"labels":{"app":"应用","cache":"缓存"}});
        assert_eq!(filter(&dns).unwrap(), "[0]");
        dns["keywords"] = json!(["NOERROR"]);
        assert_eq!(filter(&dns).unwrap(), "[]");
    }

    #[test]
    fn summary_rejects_untrusted_dimensions_and_never_copies_payloads() {
        assert_eq!(
            summary(&json!({"rows":[["=SUM(1,2)","error"],["-","secret"]]})).unwrap(),
            "minute,level,count\n-,error,1"
        );
        assert!(summary(&json!({"rows":[["-","error","secret"]]})).is_none());
    }
}
