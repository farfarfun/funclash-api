use md5::{Digest, Md5};

pub mod activity;
mod cidr;
pub mod indexing;
pub mod lifecycle;
pub mod panel;
pub mod picks;
pub mod profile;
mod quality;
mod release;
mod resources;
pub mod route;
mod runtime;
mod system_dns;
pub mod updates;
pub use runtime::merge_dns;
#[cfg(feature = "script")]
pub mod script;
#[cfg(target_arch = "wasm32")]
mod wasm;
mod yaml;

pub fn process_request(request: &str) -> Option<String> {
    let request: serde_json::Value = serde_json::from_str(request).ok()?;
    match request["op"].as_str()? {
        "keys" => Some(indexing::keys(&request).unwrap_or_default().to_string()),
        "label" => Some(indexing::label(&request)?.to_string()),
        "links" => Some(profile::links::edit(&request)?.to_string()),
        "panel" => Some(panel::plan(&request)?.to_string()),
        "cidr" => Some(cidr::subtract(&request).to_string()),
        "release" => Some(release::plan(&request).to_string()),
        "quota" => Some(quota(request["header"].as_str()?).to_string()),
        "lifecycle" => Some(lifecycle::plan(&request)?.to_string()),
        "editor" => Some(profile::editor::edit(&request).to_string()),
        "graph" => Some(profile::graph::check(&request)?.to_string()),
        "rules" => Some(profile::edit(&request)?.to_string()),
        "references" => Some(profile::resolve(&request)?.to_string()),
        "resource" => Some(resources::plan(&request)?.to_string()),
        "update" => updates::plan(&request),
        "activityPage" => Some(activity::page(&request)?.to_string()),
        "activity" => activity::filter(&request),
        "logSummary" => activity::summary(&request),
        "groups" => profile::group_order(&request),
        "selection" => Some(profile::selection(&request)?.to_string()),
        "systemDns" => system_dns::plan(&request),
        "quality" => Some(quality::advance(&request)?.to_string()),
        _ => None,
    }
}

pub fn quota(header: &str) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut values = Map::new();
    for field in header.split(';') {
        let Some((key, raw)) = field.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let limit = match key.as_str() {
            "upload" | "download" | "total" => 9_007_199_254_740_991.0,
            "expire" => 8_640_000_000_000.0,
            _ => continue,
        };
        if let Ok(value) = raw.trim().parse::<f64>() {
            if (0.0..=limit).contains(&value) {
                values.insert(key, json!(value as u64));
            }
        }
    }
    Value::Object(values)
}

pub fn digest(yaml: &[u8]) -> String {
    format!("{:x}", Md5::digest(yaml))
}

pub fn read_mapping(text: &str) -> Result<serde_json::Value, &'static str> {
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    let value: serde_json::Value =
        serde_saphyr::from_str_with_options(text, options).map_err(|_| "invalid YAML")?;
    if !value.is_object() {
        return Err("expected a YAML mapping");
    }
    Ok(value)
}

pub fn prepare_profile(request: &str) -> Result<(PreparedProfile, String), String> {
    let config = runtime::prepare(request).map_err(String::from)?;
    let yaml = yaml::encode(&config);
    let digest = digest(&yaml);
    Ok((PreparedProfile { yaml }, digest))
}

pub struct PreparedProfile {
    yaml: Vec<u8>,
}

impl PreparedProfile {
    pub fn preview(&self) -> Result<String, String> {
        String::from_utf8(self.yaml.clone()).map_err(|e| e.to_string())
    }

    pub fn write_to(&self, path: String) -> Result<(), String> {
        use std::io::Write;
        let mut file = std::fs::File::create(path).map_err(|e| e.to_string())?;
        file.write_all(&self.yaml)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())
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
mod tests {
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
