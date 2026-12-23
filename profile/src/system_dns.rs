use serde_json::{json, Value};

pub(crate) fn plan(input: &Value) -> Option<String> {
    let fallback = input["fallback"].as_str()?;
    let current = input["current"].as_array()?;
    let prior = input["applied"].as_object();
    let desired = input["service"].as_str();
    let action = if let Some(record) =
        prior.filter(|record| record.get("service").and_then(Value::as_str) != desired)
    {
        let original = record.get("servers")?.as_array()?;
        let owned = !original.iter().any(|s| s == fallback)
            && current
                .split_last()
                .is_some_and(|(last, rest)| last == fallback && rest == original);
        json!({"release":true, "write":owned.then_some(original), "again":desired.is_some()})
    } else if desired.is_none() {
        return None;
    } else if current.iter().any(|s| s == fallback) {
        json!({"save":prior.is_none()})
    } else {
        let mut servers = current.clone();
        servers.push(fallback.into());
        json!({"save":true, "write":servers})
    };
    Some(action.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_restore_exact_owned_records_before_switching_interfaces() {
        let mut input = json!({"fallback":"f","service":"eth","current":["f"],
            "applied":{"service":"wifi","servers":[]}});
        let action = |input: &Value| serde_json::from_str::<Value>(&plan(input).unwrap()).unwrap();
        assert_eq!(
            action(&input),
            json!({"release":true, "again":true,"write":[]})
        );
        input["current"] = json!(["external", "f"]);
        assert_eq!(action(&input)["write"], Value::Null);
        input["service"] = json!("wifi");
        assert_eq!(action(&input), json!({"save":false}));
        input["current"] = json!(["external"]);
        assert_eq!(
            action(&input),
            json!({"save":true,"write":["external","f"]})
        );
        input["applied"]["servers"] = json!(["f"]);
        input["service"] = Value::Null;
        input["current"] = json!(["f", "f"]);
        assert_eq!(
            action(&input),
            json!({"release":true,"again":false,"write":null})
        );
    }
}
