use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const SOURCES: [&str; 6] = [
    "identMe",
    "ipApiCom",
    "ipQuery",
    "ipLocate",
    "proxyCheck",
    "ipApiIs",
];
const WAVES: [&[usize]; 4] = [&[0, 1, 2], &[3], &[5], &[4]];

fn url(source: usize, ip: &str) -> String {
    match source {
        0 => "https://ident.me/json".into(),
        1 => format!("http://ip-api.com/json/{ip}?fields=status,isp,org,as,mobile,proxy,hosting"),
        2 => format!("https://api.ipquery.io/{ip}?format=json"),
        3 => format!("https://iplocate.io/api/lookup/{ip}"),
        4 => format!("https://proxycheck.io/v3/{ip}"),
        5 => format!("https://api.ipapi.is/?q={ip}"),
        _ => unreachable!(),
    }
}

fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.is_empty())
}

fn asn(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| {
            value
                .as_str()?
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())?
                .parse()
                .ok()
        })
        .filter(|&n| n != 0)
}

fn declared(value: &Value) -> Option<&'static str> {
    match value.as_str()? {
        "isp" => Some("residential"),
        "business" | "education" | "government" | "banking" => Some("business"),
        "hosting" => Some("hosting"),
        _ => None,
    }
}

#[derive(Default)]
struct Record<'a> {
    declared: Option<&'static str>,
    organization: Option<&'a str>,
    number: Option<i64>,
    mobile: bool,
    hosting: bool,
    proxy: bool,
    vpn: bool,
    tor: bool,
    abuser: bool,
}

impl Record<'_> {
    fn privacy(&mut self, fields: &Value) {
        self.proxy = fields["is_proxy"] == true;
        self.vpn = fields["is_vpn"] == true;
        self.tor = fields["is_tor"] == true;
    }
}

fn parse(ip: &str, source: &str, reply: &Value) -> Result<(Value, bool), &'static str> {
    match reply["status"].as_i64() {
        Some(200) => (),
        Some(429) => return Err("rateLimited"),
        _ if reply["timeout"] == true => return Err("timeout"),
        _ => return Err("failed"),
    }
    let body: Value =
        serde_json::from_str(reply["body"].as_str().ok_or("failed")?).map_err(|_| "failed")?;
    if !body.is_object() {
        return Err("failed");
    }
    let mut record = Record::default();
    match source {
        "identMe" => {
            if body["ip"] != ip {
                return Err("ipMismatch");
            }
            record.declared = declared(&body["type"]);
            record.organization = text(&body["aso"]);
            record.number = asn(&body["asn"]);
        }
        "ipApiCom" => {
            if body["status"] != "success" {
                return Err("failed");
            }
            record.hosting = body["hosting"] == true;
            record.mobile = body["mobile"] == true;
            record.proxy = body["proxy"] == true;
            record.organization = text(&body["org"]).or_else(|| text(&body["isp"]));
            record.number = asn(&body["as"]);
        }
        "ipQuery" => {
            let (isp, risk) = (&body["isp"], &body["risk"]);
            record.privacy(risk);
            record.hosting = risk["is_datacenter"] == true;
            record.mobile = risk["is_mobile"] == true;
            record.organization = text(&isp["org"]).or_else(|| text(&isp["isp"]));
            record.number = asn(&isp["asn"]);
        }
        "ipLocate" | "ipApiIs" => {
            let (company, network) = (&body["company"], &body["asn"]);
            let (risk, org) = if source == "ipLocate" {
                record.hosting = body["privacy"]["is_hosting"] == true;
                (&body["privacy"], "name")
            } else {
                record.hosting = body["is_datacenter"] == true;
                record.mobile = body["is_mobile"] == true;
                (&body, "org")
            };
            record.privacy(risk);
            record.abuser = risk["is_abuser"] == true;
            record.declared = declared(&company["type"]).or_else(|| declared(&network["type"]));
            record.organization = text(&company["name"]).or_else(|| text(&network[org]));
            record.number = asn(&network["asn"]);
        }
        "proxyCheck" => {
            match body["status"].as_str() {
                Some("ok" | "warning") => (),
                Some("denied") => return Err("rateLimited"),
                _ => return Err("failed"),
            }
            let (network, risk) = (&body[ip]["network"], &body[ip]["detections"]);
            let kind = network["type"].as_str();
            record.declared = match kind {
                Some("Residential") => Some("residential"),
                Some("Business") => Some("business"),
                _ => None,
            };
            record.hosting = risk["hosting"] == true || kind == Some("Hosting");
            record.mobile = kind == Some("Wireless");
            record.organization = text(&network["organisation"]);
            record.number = asn(&network["asn"]);
            record.proxy = risk["proxy"] == true;
            record.vpn = risk["vpn"] == true;
            record.tor = risk["tor"] == true;
        }
        _ => return Err("failed"),
    }
    let kind = if record.hosting || record.declared == Some("hosting") {
        Some("hosting")
    } else if record.mobile {
        Some("mobile")
    } else {
        record.declared
    };
    let inferred = kind.is_none() && matches!(source, "ipApiCom" | "ipQuery");
    let kind = if inferred {
        "residential"
    } else {
        kind.ok_or("noType")?
    };
    let level = if record.tor || record.abuser {
        "risky"
    } else if kind == "hosting" {
        "normal"
    } else {
        "good"
    };
    Ok((
        json!({
            "ip":ip, "source":source, "type":kind, "level":level,
            "organization":record.organization,"asn":record.number,"isProxy":record.proxy,
            "isVpn":record.vpn, "isTor":record.tor, "isAbuser":record.abuser,
        }),
        inferred,
    ))
}

#[derive(Default, Serialize, Deserialize)]
struct Lookup {
    wave: usize,
    pending: [bool; 6],
    failures: [Option<String>; 6],
    fallback: Option<Value>,
}

pub fn advance(request: &Value) -> Option<Value> {
    let ip = request["ip"].as_str()?;
    ip.parse::<std::net::IpAddr>().ok()?;
    let mut state: Lookup = match request.get("state") {
        Some(previous) => serde_json::from_value(previous.clone()).ok()?,
        None => Lookup::default(),
    };
    let event = &request["event"];
    let hedge = event["hedge"].as_u64() == Some(state.wave as u64);
    if let Some(source) = event["source"].as_str() {
        let index = SOURCES.iter().position(|&name| name == source)?;
        if !std::mem::take(&mut state.pending[index]) {
            return None;
        }
        match parse(ip, source, event) {
            Ok((quality, false)) => return Some(json!({"quality":quality})),
            Ok((quality, true)) => {
                state.fallback.get_or_insert(quality);
            }
            Err(reason) => state.failures[index] = Some(reason.into()),
        }
    }
    let pending = state.pending.contains(&true);
    if !pending || hedge {
        if let Some(wave) = WAVES.get(state.wave) {
            state.wave += 1;
            let mut start = Vec::new();
            for &index in *wave {
                state.pending[index] = true;
                start.push(json!({"source":SOURCES[index], "url":url(index,ip)}));
            }
            return Some(json!({"state":state,"start":start,
                "hedge":(state.wave < WAVES.len()).then_some(state.wave)}));
        }
        if !pending {
            if let Some(quality) = state.fallback {
                return Some(json!({"quality":quality}));
            }
            let failures: Vec<_> = SOURCES
                .iter()
                .zip(state.failures)
                .map(|(name, status)| json!({"source":name,"status":status}))
                .collect();
            return Some(json!({"failures":failures,"retryAfterSeconds":300}));
        }
    }
    Some(json!({"state":state}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_consider_an_inference_when_all_explicit_sources_failed() {
        let ip = "192.0.2.1";
        let first = advance(&json!({"ip":ip})).unwrap();
        assert_eq!(first["start"].as_array().unwrap().len(), 3);
        let next = advance(&json!({"ip":ip, "state":first["state"],
            "event":{"source":"ipApiCom","status":200,"body":r#"{"status":"success"}"#}}))
        .unwrap();
        assert!(next.get("quality").is_none());
        let later = advance(&json!({"ip":ip,"state":next["state"],"event":{"hedge":1}})).unwrap();
        assert_eq!(later["start"][0]["source"], "ipLocate");
        let stale = advance(&json!({"ip":ip,"state":later["state"],"event":{"hedge":1}})).unwrap();
        assert_eq!(stale["state"], later["state"]);
        let winner = advance(&json!({"ip":ip,"state":later["state"],"event":{
            "source":"ipLocate","status":200,"body":r#"{"privacy":{"is_hosting":true,"is_tor":true}}"#
        }})).unwrap();
        assert_eq!(winner["quality"]["level"], "risky");
        assert_eq!(winner["quality"]["source"], "ipLocate");
    }

    #[test]
    fn reject_bad_input_and_mismatched_addresses() {
        assert!(advance(&json!({"ip":"invalid/path"})).is_none());
        let event = json!({"status":200,"body":r#"{"ip":"::1","type":"isp"}"#});
        assert_eq!(parse("::2", "identMe", &event), Err("ipMismatch"));
        assert_eq!(parse("::1", "identMe", &event).unwrap().0["level"], "good");
        assert_eq!(asn(&json!("AS64501 ISP")), Some(64501));
        assert_eq!(asn(&json!("AS0")), None);
    }
}
