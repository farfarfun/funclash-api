use md5::{Digest, Md5};

pub mod activity;
mod changes;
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
pub use activity::LogSummary;
pub use profile::quota;
pub use runtime::{merge_dns, prepare_profile, PreparedProfile};
pub use validation::{validate_fields, validate_policy};
pub use yaml::{read_mapping, read_mapping_detailed};
#[cfg(feature = "script")]
pub mod script;
#[cfg(target_arch = "wasm32")]
mod wasm;
mod validation;
pub mod vpn;
mod yaml;

pub fn process_request(request: &str) -> Option<String> {
    let request: serde_json::Value = serde_json::from_str(request).ok()?;
    match request["op"].as_str()? {
        #[cfg(not(target_arch = "wasm32"))]
        "preview" => Some(runtime::preview(request).to_string()),
        "compare" => Some(changes::compare(&request).unwrap_or_default().to_string()),
        "keys" => Some(indexing::keys(&request).unwrap_or_default().to_string()),
        "label" => Some(indexing::label(&request)?.to_string()),
        "links" => Some(profile::links::edit(&request)?.to_string()),
        "panel" => Some(panel::plan(&request)?.to_string()),
        "vpnAddresses" => Some(vpn::plan(&request).to_string()),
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
        "activity" => activity::filter(&request),
        "logSummary" => activity::summary(&request),
        "groups" => profile::group_order(&request),
        "selection" => Some(profile::selection(&request)?.to_string()),
        "systemDns" => system_dns::plan(&request),
        "quality" => Some(quality::advance(&request)?.to_string()),
        _ => None,
    }
}

pub fn digest(yaml: &[u8]) -> String {
    format!("{:x}", Md5::digest(yaml))
}
