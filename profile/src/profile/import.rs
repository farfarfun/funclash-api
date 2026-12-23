use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

type Proxy = (String, Value, Option<Value>, String);
type Request = (
    Vec<Proxy>,
    Vec<Proxy>,
    Vec<String>,
    HashSet<String>,
    HashSet<String>,
    Vec<Vec<String>>,
    Vec<Option<String>>,
);

pub fn plan_import(request: &str) -> Option<String> {
    let (existing, proxies, groups, group_names, reserved, mut members, mut targets): Request =
        serde_json::from_str(request).ok()?;
    let mut held = HashMap::new();
    let mut identities = HashSet::new();
    let mut existing_names = HashSet::new();
    for (name, definition, identity, _) in existing {
        if !name.is_empty() {
            held.entry(definition).or_insert_with(|| name.clone());
            identities.extend(identity);
        }
        existing_names.insert(name);
    }
    let kept: HashSet<_> = proxies
        .iter()
        .map(|p| &p.0)
        .filter(|name| !group_names.contains(*name))
        .chain(groups.iter())
        .filter(|name| !existing_names.contains(*name))
        .collect();
    let taken = existing_names
        .into_iter()
        .chain(group_names)
        .chain(reserved.iter().cloned())
        .chain(kept.iter().copied().cloned())
        .collect();
    let mut allocate = super::name_allocator(taken);
    let mut used = HashSet::new();
    let mut assign = |name: &String, proxy: bool| {
        if (!proxy || !reserved.contains(name)) && kept.contains(name) && used.insert(name.clone())
        {
            name.clone()
        } else {
            allocate(name.clone())
        }
    };
    let mut names = HashMap::new();
    let mut added = Vec::new();
    let mut dialers = HashMap::new();
    for (index, (name, definition, identity, dialer)) in proxies.iter().enumerate() {
        let assigned = if let Some(original) = held.get(definition) {
            original.clone()
        } else if identity
            .as_ref()
            .is_some_and(|key| identities.contains(key))
        {
            name.clone()
        } else {
            let new = assign(name, true);
            added.push((index, new.clone()));
            new
        };
        names.entry(name).or_insert_with(|| assigned.clone());
        if !dialer.is_empty() {
            dialers.insert(assigned, dialer);
        }
    }
    let mut imported = Vec::new();
    for name in &groups {
        let assigned = assign(name, false);
        names.entry(name).or_insert_with(|| assigned.clone());
        imported.push(assigned);
    }
    for target in dialers.values_mut() {
        if let Some(new) = names.get(*target) {
            *target = new;
        }
    }
    for group in &mut members {
        let mut seen = HashSet::new();
        group.retain_mut(|member| {
            if let Some(new) = names.get(member) {
                member.clone_from(new);
            }
            seen.insert(member.clone())
        });
    }
    for target in targets.iter_mut().flatten() {
        if let Some(new) = names.get(target) {
            target.clone_from(new);
        }
    }
    Some(
        json!({
            "names": names, "groups": imported, "added": added, "dialers": dialers,
            "members": members, "targets": targets
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_first_references_and_distinct_credentials() {
        let request = json!([
            [["A", {"port":"443","password":"p"}, ["A","p"], ""]],
            [
                ["B", {"password":"p","port":"443"}, null, "G"],
                ["A", {"changed":true}, ["A","p"], ""],
                ["A", {"password":"q"}, ["A","q"], "B"],
                ["DIRECT", {}, null, ""]
            ],
            ["G","G","A-01"], ["G"], ["DIRECT"],
            [["B","A","DIRECT"],[],[]], ["B",null,"DIRECT"]
        ]);
        let result: Value =
            serde_json::from_str(&plan_import(&request.to_string()).unwrap()).unwrap();
        assert_eq!(result["members"], json!([["A", "DIRECT-01"], [], []]));
        assert_eq!(result["targets"], json!(["A", null, "DIRECT-01"]));
        assert_eq!(result["added"], json!([[2, "A-02"], [3, "DIRECT-01"]]));
        assert_eq!(result["groups"], json!(["G", "G-01", "A-01"]));
        assert_eq!(result["dialers"], json!({"A":"G","A-02":"A"}));
        assert_eq!(result["names"]["A"], "A");
        assert_eq!(result["names"]["G"], "G");
        assert!(plan_import("[]").is_none());
    }
}
