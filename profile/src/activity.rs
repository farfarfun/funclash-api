use serde_json::{json, Value};

const STAGES: [&str; 4] = ["dns", "tcp", "tls", "firstByte"];

pub fn attach_timeline(item: &Value, row: &mut Value) {
    if let Some(timings) = item.get("timings") {
        for key in STAGES {
            if let Some(us) = timings[key].as_u64().filter(|v| *v <= 9_007_199_254_740_991) {
                row["timings"][key] = us.into();
            }
        }
    }
    if let Some(stage @ ("dns" | "tcp" | "tls" | "dial")) = item["failureStage"].as_str() {
        row["failureStage"] = stage.into();
    }
}

pub fn connection(item: &Value) -> Value {
    let meta = &item["metadata"];
    let host = meta["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| text(&meta["destinationIP"]));
    let mut row = json!({"start":item["start"],"rule":item["rule"],"rulePayload":item["rulePayload"],
        "host":host,"port":meta["destinationPort"],"type":meta["network"],"route":item["chains"][0],"up":item["upload"],"down":item["download"]});
    attach_timeline(item, &mut row);
    row
}

pub fn dns(item: &Value) -> Value {
    json!({"host":item["domain"], "type":item["type"], "delay":item["delay"], "route":item["rcode"]})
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
                if let Some(stage) = row["failureStage"].as_str() {
                    fields.extend(["failed", stage]);
                }
                fields.extend(STAGES.into_iter().filter(|key| row["timings"][*key].is_u64()));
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
    let mut summary = LogSummary::default();
    summary.append(entries);
    Some(summary.csv())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_filter_observed_stages_and_strip_untrusted_fields() {
        let item = json!({"timings":{"dns":10,"tcp":"secret","tls":-1,"private":123},"failureStage":"tcp"});
        let projected = connection(&item);
        assert_eq!(projected["timings"], json!({"dns":10}));
        assert_eq!(projected["failureStage"], "tcp");
        assert!(!projected.to_string().contains("secret"));
        let rows = json!([item, {"failureStage":"private"}]);
        assert!(connection(&rows[1]).get("failureStage").is_none());
        assert_eq!(filter(&json!({"kind":"connections","rows":rows,"query":"failed tcp dns"})).unwrap(), "[0]");
    }

    #[test]
    fn public_activity_does_not_forward_private_metadata() {
        let item = json!({"metadata":{"destinationIP":"10.0.0.1","processPath":"secret"},
            "chains":["route","secret"],"id":"a","upstream":"secret","domain":"example.org"});
        let row = connection(&item);
        assert_eq!(row["host"], "10.0.0.1");
        assert!(row.get("id").is_none());
        assert_eq!(dns(&item)["host"], "example.org");
        assert!(!json!([row, dns(&item)]).to_string().contains("secret"));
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

#[derive(Default)]
pub struct LogSummary {
    positions: std::collections::HashMap<(String, String), usize>,
    counts: Vec<u64>,
}

impl LogSummary {
    pub fn append(&mut self, entries: Vec<(String, String)>) {
        for (minute, level) in entries {
            if !matches!(
                level.as_str(),
                "debug" | "info" | "warning" | "error" | "silent"
            ) {
                continue;
            }
            let minute = if minute.len() == 16
                && minute.bytes().enumerate().all(|(i, byte)| match i {
                    4 | 7 => byte == b'-',
                    10 => byte == b'T',
                    13 => byte == b':',
                    _ => byte.is_ascii_digit(),
                }) {
                minute
            } else {
                "-".into()
            };
            let index = self.positions.entry((minute, level)).or_insert_with(|| {
                self.counts.push(0);
                self.counts.len() - 1
            });
            self.counts[*index] += 1;
        }
    }

    pub fn csv(&self) -> String {
        let mut rows = vec![String::new(); self.counts.len() + 1];
        rows[0] = "minute,level,count".into();
        for ((minute, level), &index) in &self.positions {
            rows[index + 1] = format!("{minute},{level},{}", self.counts[index]);
        }
        rows.join("\n")
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn summary_preserves_order_across_batches_and_excludes_untrusted_text() {
        let mut summary = LogSummary::default();
        let row = ("2026-12-22T11:00".to_string(), "info".to_string());
        summary.append(vec![row.clone(), ("secret".into(), "error".into())]);
        summary.append(vec![("private".into(), "token".into()), row]);
        assert_eq!(
            summary.csv(),
            "minute,level,count\n2026-12-22T11:00,info,2\n-,error,1"
        );
        assert_eq!(LogSummary::default().csv(), "minute,level,count");
    }
}
