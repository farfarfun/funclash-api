use anyhow::{Context, Result};
use serde_json::{Value, json};

pub fn snapshot(mut value: Value) -> Result<Value> {
    let map = value
        .as_object_mut()
        .context("invalid connection snapshot")?;
    map.retain(|key, _| {
        matches!(
            key.as_str(),
            "memory" | "uploadTotal" | "downloadTotal" | "connections"
        )
    });
    map.insert("activityVersion".into(), json!(1));
    let rows = value["connections"]
        .as_array_mut()
        .context("invalid connection snapshot")?;
    rows.retain_mut(connection);
    Ok(value)
}

fn connection(row: &mut Value) -> bool {
    if !["id", "start", "rule", "rulePayload"]
        .iter()
        .all(|k| row[*k].is_string())
        || !row["chains"]
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    {
        return false;
    }
    let Some(meta) = row["metadata"].as_object_mut() else {
        return false;
    };
    meta.retain(|key, value| match key.as_str() {
        "uid" => value.is_number(),
        "sourceGeoIP" | "destinationGeoIP" => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string)),
        "dnsMode" => matches!(
            value.as_str(),
            Some("normal" | "redir-host" | "hosts" | "fake-ip")
        ),
        "host" | "network" | "sourceIP" | "sourcePort" | "destinationIP" | "destinationPort"
        | "process" | "processPath" | "remoteDestination" | "sourceIPASN" | "destinationIPASN"
        | "specialRules" | "specialProxy" => value.is_string(),
        _ => false,
    });
    let mut timeline = Value::Null;
    funclash_common::activity::attach_timeline(row, &mut timeline);
    row.as_object_mut()
        .unwrap()
        .retain(|key, value| match key.as_str() {
            "id" | "start" | "rule" | "rulePayload" | "metadata" | "chains" => true,
            "upload" | "download" => value.is_u64(),
            _ => false,
        });
    if let Value::Object(fields) = timeline {
        row.as_object_mut().unwrap().extend(fields);
    }
    true
}

pub fn request(mut row: Value) -> Option<Value> {
    if !connection(&mut row) {
        return None;
    }
    row["activityVersion"] = json!(1);
    Some(row)
}

pub fn dns(mut row: Value) -> Option<Value> {
    if !["domain", "type", "time"]
        .iter()
        .all(|k| row[*k].is_string())
    {
        return None;
    }
    row.as_object_mut()?.retain(|key, v| match key.as_str() {
        "domain" | "type" | "time" | "upstream" | "initiator" | "rcode" | "error" => v.is_string(),
        "cached" => v.is_boolean(),
        "delay" => v.is_u64(),
        "answers" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
        _ => false,
    });
    row["activityVersion"] = json!(1);
    Some(row)
}

#[test]
fn stable_fields_survive_new_private_engine_properties() {
    let row = json!({"id":"1","start":"2026-12-23T00:00:00Z","metadata":{"sourceIP":"127.0.0.1","inboundUser":"private","dnsMode":"future"},"chains":["G"],"rule":"","rulePayload":"","providerChains":["private"],"timings":{"tcp":123,"private":2},"failureStage":"private"});
    let result =
        snapshot(json!({"connections":[row,{},false],"internal":"private","uploadTotal":42}))
            .unwrap();
    assert_eq!(result["connections"].as_array().unwrap().len(), 1);
    assert_eq!(result["uploadTotal"], 42);
    assert_eq!(result["connections"][0]["timings"], json!({"tcp":123}));
    assert_eq!(
        result["connections"][0]["metadata"],
        json!({"sourceIP":"127.0.0.1"})
    );
    assert_eq!(request(row).unwrap()["activityVersion"], 1);
    assert!(!result.to_string().contains("private"));
    assert!(dns(json!({})).is_none());
    let query = dns(
        json!({"domain":"example.org","type":"A","time":"2026-12-23T00:00:00Z","extra":"private"}),
    )
    .unwrap();
    assert_eq!(query["activityVersion"], 1);
    assert!(query.get("extra").is_none());
}
