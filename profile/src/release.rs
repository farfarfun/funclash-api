use serde_json::{json, Value};

fn version(text: &str, tag: bool) -> Option<[u32; 3]> {
    let mut parts = text.split('.');
    let mut result = [0; 3];
    for part in &mut result {
        let Some(value) = parts.next() else {
            return (!tag).then_some(result);
        };
        if value.len() > 9 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *part = value.parse().ok()?;
    }
    (parts.next().is_none() || !tag).then_some(result)
}

fn stable(release: &Value) -> Option<(&str, [u32; 3])> {
    for flag in ["draft", "prerelease"] {
        if release.get(flag).is_some_and(|v| v != false) {
            return None;
        }
    }
    let tag = release["tag_name"].as_str()?;
    Some((tag, version(tag.strip_prefix('v')?, true)?))
}

fn asset(release: &Value, tag: &str, abi: &str) -> Option<Value> {
    let suffix = match abi {
        "android_arm" => "android-native-arm.apk",
        "android_arm64" => "android-native-arm64.apk",
        "android_x64" => "android-native-x64.apk",
        "windows_x64" => "windows-native-x64.zip",
        "macos_arm64" => "macos-native-arm64.dmg",
        "macos_x64" => "macos-native-x64.dmg",
        "linux_arm64" => "linux-native-arm64.tar.gz",
        "linux_x64" => "linux-native-x64.tar.gz",
        _ => return None,
    };
    let name = format!("FunClash-{}-{suffix}", &tag[1..]);
    let url = format!("https://github.com/farfarfun/funclash/releases/download/{tag}/{name}");
    let item = release["assets"].as_array()?.iter().find(|item| {
        item["name"] == name
            && item["browser_download_url"] == url
            && item["state"] == "uploaded"
            && item["size"]
                .as_u64()
                .is_some_and(|n| (1..=256 * 1024 * 1024).contains(&n))
            && item["digest"]
                .as_str()
                .and_then(|s| s.strip_prefix("sha256:"))
                .is_some_and(|d| {
                    d.len() == 64
                        && d.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                })
    })?;
    Some(json!({"name":name,"url":url,"digest":item["digest"],"size":item["size"]}))
}

pub fn plan(request: &Value) -> Value {
    let release = &request["release"];
    let stable = stable(release);
    if let Some(abi) = request["abi"].as_str() {
        let download = stable
            .filter(|(_, v)| *v > [0; 3])
            .and_then(|(tag, _)| asset(release, tag, abi));
        let notice = (download.is_none() && release["assets"].is_array()).then_some(match abi {
            "android_arm" | "android_x64" | "macos_x64" => "onDemand",
            _ => "pending",
        });
        return json!({"asset":download,"notice":notice});
    }
    let current = request["current"]
        .as_str()
        .and_then(|s| version(s.split('+').next()?, false));
    json!(stable
        .zip(current)
        .is_some_and(|((_, next), installed)| next > installed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_asset_distinguishes_on_demand_targets_and_redirects() {
        for (abi, notice) in [("android_arm", "onDemand"), ("linux_arm64", "pending")] {
            let mut request = json!({"release":{"tag_name":"v3.0.19"}, "abi":abi});
            assert!(plan(&request)["notice"].is_null());
            request["release"]["assets"] = json!([]);
            assert_eq!(plan(&request)["notice"], notice);
        }
    }

    #[test]
    fn only_newer_stable_tags_trigger_an_update() {
        for (tag, current, expected) in [
            ("v2.0.0", "1.9.9", true),
            ("v1.2.0", "1.1.9", true),
            ("v1.0.2", "1.0.1+77", true),
            ("v1.0.0", "1", false),
            ("v1.0.0", "1.0.0+2", false),
            ("v1.0.0", "2.0.0", false),
            ("v3.0.1-rc", "1", false),
            ("v3.0", "1", false),
            ("v3.0.0.1", "1", false),
            ("v3.0.0", "unknown", false),
        ] {
            assert_eq!(
                plan(&json!({"release":{"tag_name":tag},"current":current})),
                expected
            );
        }
    }
}
