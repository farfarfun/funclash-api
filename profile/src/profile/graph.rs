use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn name(value: &Value) -> &str {
    value["name"].as_str().unwrap_or_default()
}

fn all(group: &Value) -> bool {
    (group["include-all"] == true || group["include-all-proxies"] == true)
        && ["filter", "exclude-filter", "exclude-type"]
            .iter()
            .all(|key| group[*key].as_str().unwrap_or_default().is_empty())
}

struct Graph<'a> {
    ids: HashMap<&'a str, usize>,
    names: Vec<&'a str>,
    edges: Vec<Vec<usize>>,
    back: Vec<Vec<usize>>,
    components: Vec<usize>,
    groups: HashSet<&'a str>,
    declared: HashSet<&'a str>,
}

impl<'a> Graph<'a> {
    fn new(groups: &[&'a Value], dialers: &'a Value, probe: Option<&'a str>) -> Self {
        // Node zero represents all unfiltered members without expanding each include-all group.
        let mut graph = Self {
            names: vec![""],
            ids: HashMap::new(),
            edges: vec![vec![]],
            back: vec![],
            components: vec![],
            groups: HashSet::new(),
            declared: HashSet::new(),
        };
        for group in groups {
            graph.groups.insert(name(group));
            graph.declared.extend(strings(&group["proxies"]));
        }
        for (proxy, target) in dialers.as_object().into_iter().flatten() {
            if !graph.declared.contains(proxy.as_str()) {
                continue;
            }
            let id = graph.node(proxy);
            graph.edges[0].push(id);
            if let Some(target) = target.as_str() {
                let next = graph.node(target);
                graph.edges[id].push(next);
            }
        }
        if let Some(proxy) = probe.filter(|s| graph.declared.contains(*s)) {
            let id = graph.node(proxy);
            if !dialers[proxy].is_string() {
                graph.edges[0].push(id);
            }
        }
        for group in groups {
            let id = graph.node(name(group));
            let mut next: Vec<_> = strings(&group["proxies"]).map(|s| graph.node(s)).collect();
            if !dialers.is_null() && all(group) {
                next.push(0);
            }
            graph.edges[id] = next;
        }
        graph.back = vec![vec![]; graph.edges.len()];
        for (id, next) in graph.edges.iter().enumerate() {
            for &child in next {
                graph.back[child].push(id);
            }
        }
        graph.components = graph.components();
        graph
    }

    fn node(&mut self, name: &'a str) -> usize {
        *self.ids.entry(name).or_insert_with(|| {
            self.names.push(name);
            self.edges.push(Vec::new());
            self.names.len() - 1
        })
    }

    // Iterative Kosaraju keeps long user-supplied chains off the call stack.
    fn components(&self) -> Vec<usize> {
        let mut seen = vec![false; self.edges.len()];
        let mut order = Vec::new();
        for i in 0..seen.len() {
            if seen[i] {
                continue;
            }
            seen[i] = true;
            let mut path = vec![(i, self.edges[i].iter())];
            while let Some((node, next)) = path.last_mut() {
                if let Some(&child) = next.next() {
                    if !seen[child] {
                        seen[child] = true;
                        path.push((child, self.edges[child].iter()));
                    }
                } else {
                    order.push(*node);
                    path.pop();
                }
            }
        }
        let mut ids = vec![usize::MAX; seen.len()];
        for root in order.into_iter().rev() {
            if ids[root] != usize::MAX {
                continue;
            }
            ids[root] = root;
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                for &parent in &self.back[node] {
                    if ids[parent] == usize::MAX {
                        ids[parent] = root;
                        pending.push(parent);
                    }
                }
            }
        }
        ids
    }

    fn cycle(&self, group: &str) -> Option<Vec<&str>> {
        let start = self.ids[group];
        let mut seen = HashSet::from([start]);
        let mut path = vec![(start, self.edges[start].iter())];
        while let Some((_, next)) = path.last_mut() {
            let Some(&node) = next.next() else {
                path.pop();
                continue;
            };
            if node == start {
                return Some(
                    path.iter()
                        .map(|(i, _)| self.names[*i])
                        .chain([self.names[start]])
                        .collect(),
                );
            }
            if self.components[node] == self.components[start] && seen.insert(node) {
                path.push((node, self.edges[node].iter()));
            }
        }
        None
    }

    fn reaches(&self, proxy: &str, target: Option<&str>) -> Vec<&str> {
        if !self.declared.contains(proxy) {
            return vec![];
        }
        let start = self.ids[proxy];
        let mut seen = HashSet::new();
        let mut pending = self.back[start].clone();
        while let Some(node) = pending.pop() {
            if (node != start || self.groups.contains(proxy)) && seen.insert(node) {
                pending.extend(&self.back[node]);
            }
        }
        if let Some(target) = target {
            if target == proxy {
                return vec![self.names[start]];
            }
            let mut through = HashSet::new();
            pending.extend(self.ids.get(target));
            while let Some(node) = pending.pop() {
                if seen.contains(&node) && through.insert(node) {
                    pending.extend(&self.edges[node]);
                }
            }
            seen = through;
        } else {
            seen.insert(start);
        }
        seen.remove(&0);
        seen.into_iter().map(|i| self.names[i]).collect()
    }

    fn loops(&self, proxy: &str, target: &str) -> bool {
        if !self.declared.contains(proxy) {
            return false;
        }
        if self.groups.contains(proxy) {
            return !self.reaches(proxy, Some(target)).is_empty();
        }
        self.components[self.ids[proxy]] == self.components[self.ids[target]]
    }
}

pub fn acyclic(groups: &[Value], dialers: &Value) -> bool {
    let groups: Vec<_> = groups.iter().collect();
    let graph = Graph::new(&groups, dialers, None);
    graph.edges.iter().enumerate().all(|(src, edges)| {
        edges
            .iter()
            .all(|&to| graph.components[src] != graph.components[to])
    })
}

fn payload(graph: &Graph, input: &Value) -> Option<Value> {
    let mut proxies = vec![];
    for item in input["definitions"].as_array()? {
        let proxy = name(item);
        if !graph.declared.contains(proxy) {
            continue;
        }
        let mut fields = item.as_object()?.clone();
        fields.shift_remove("dialer-proxy");
        if let Some(target) = input["dialers"][proxy]
            .as_str()
            .filter(|s| !graph.loops(proxy, s))
        {
            fields.insert("dialer-proxy".into(), target.into());
        }
        proxies.push(Value::Object(fields));
    }
    Some(Value::Array(proxies))
}

fn group_issues(input: &Value, groups: &[&Value], dialers: &Graph, checks: &[&Value]) -> Value {
    let direct = Graph::new(groups, &Value::Null, None);
    let reserved: HashSet<_> = strings(&input["reserved"]).collect();
    let targets: HashSet<_> = strings(&input["targets"]).collect();
    let proxies: HashSet<_> = strings(&input["proxies"]).collect();
    let providers: HashSet<_> = strings(&input["providers"]).collect();
    let mut totals = HashMap::new();
    for group in groups {
        *totals.entry(name(group)).or_insert(0usize) += 1;
    }
    let mut through = HashMap::<_, Vec<Value>>::new();
    let mut components = HashMap::<_, Vec<_>>::new();
    for &group in &dialers.groups {
        components
            .entry(dialers.components[dialers.ids[group]])
            .or_default()
            .push(group);
    }
    for (proxy, value) in input["dialers"].as_object().into_iter().flatten() {
        let Some(target) = value.as_str() else {
            continue;
        };
        if !dialers.loops(proxy, target) {
            continue;
        }
        let issue = json!(["dialerLoop", proxy, target]);
        if dialers.groups.contains(proxy.as_str()) {
            for group in dialers.reaches(proxy, Some(target)) {
                if dialers.groups.contains(group) {
                    through.entry(group).or_default().push(issue.clone());
                }
            }
        } else if let Some(names) = components.get(&dialers.components[dialers.ids[proxy.as_str()]])
        {
            for &group in names {
                through.entry(group).or_default().push(issue.clone());
            }
        }
    }
    let mut result = Map::new();
    for &group in checks {
        let key = name(group);
        let mut issues = vec![];
        if key.is_empty() {
            issues.push(json!(["emptyName"]));
        } else if reserved.contains(key) {
            issues.push(json!(["reservedName", key]));
        } else if proxies.contains(key) || totals[key] > 1 {
            issues.push(json!(["duplicateName", key]));
        }
        if ["proxies", "use"]
            .iter()
            .all(|k| strings(&group[*k]).next().is_none())
            && [
                "include-all",
                "include-all-proxies",
                "include-all-providers",
            ]
            .iter()
            .all(|k| group[*k] != true)
        {
            issues.push(json!(["noProxySource"]));
        }
        let missing: Vec<_> = strings(&group["proxies"])
            .filter(|s| !targets.contains(s) && !proxies.contains(s))
            .collect();
        if !missing.is_empty() {
            issues.push(json!(["missingProxies", missing]));
        }
        let missing: Vec<_> = strings(&group["use"])
            .filter(|s| !providers.contains(s))
            .collect();
        if !missing.is_empty() {
            issues.push(json!(["missingProviders", missing]));
        }
        if let Some(path) = direct.cycle(key) {
            issues.push(json!(["groupLoop", path]));
        }
        if let Some(paths) = through.get(key) {
            issues.extend_from_slice(paths);
        }
        if let Some(s) = group["empty-fallback"]
            .as_str()
            .filter(|s| !s.is_empty() && !reserved.contains(s))
        {
            issues.push(json!(["invalidEmptyFallback", s]));
        }
        if !issues.is_empty() {
            result.insert(group["id"].to_string(), Value::Array(issues));
        }
    }
    Value::Object(result)
}

fn rule_issue(item: &Value, targets: &HashSet<&str>, providers: &HashSet<&str>) -> Option<Value> {
    if let Some(error) = super::rules::payload_error(item) {
        return Some(json!(["invalidPayload", error]));
    }
    let mut sets = Vec::new();
    super::import::push_rule_sets(&mut sets, item);
    if item["ruleAction"] == "RULE_SET" && sets.is_empty() {
        sets.push(String::new());
    }
    if let Some(missing) = sets.into_iter().find(|s| !providers.contains(s.as_str())) {
        return Some(json!(["missingRuleSet", missing]));
    }
    if item["ruleAction"] == "SUB_RULE" {
        return Some(json!([
            "missingSubRule",
            item["subRule"].as_str().unwrap_or_default()
        ]));
    }
    let target = item["ruleTarget"].as_str().unwrap_or_default();
    (!targets.contains(target) || target.contains(',')).then(|| json!(["missingTarget", target]))
}

pub(crate) fn check(input: &Value) -> Option<Value> {
    let mut groups: Vec<_> = input["groups"].as_array()?.iter().collect();
    let probe = input["proxy"].as_str();
    let target = input["target"].as_str();
    let dialers = &input["dialers"];
    let edited = input["group"].is_object().then_some(&input["group"]);
    if let Some(group) = edited {
        groups.retain(|g| g["id"] != group["id"]);
        groups.push(group);
    }
    let graph = Graph::new(&groups, dialers, probe);
    if input["definitions"].is_array() {
        return payload(&graph, input);
    }
    if let Some(proxy) = probe.filter(|_| input["probe"] == true) {
        return Some(json!(graph.reaches(proxy, target)));
    }
    let proxies: HashSet<_> = strings(&input["proxies"]).collect();
    let named: Vec<_> = graph.declared.intersection(&proxies).copied().collect();
    let mut targets: HashSet<_> = strings(&input["targets"]).collect();
    targets.insert("GLOBAL");
    targets.extend(named.iter().copied());
    if input["directory"] == true {
        targets.retain(|s| !s.contains(','));
        return Some(json!({"named":named,"targets":targets}));
    }
    let mut problems = Map::new();
    for (proxy, value) in dialers.as_object().into_iter().flatten() {
        let dial = value.as_str()?;
        if !graph.declared.contains(proxy.as_str()) {
            continue;
        }
        let issue = if !targets.contains(dial) {
            json!(["missingDialer", dial])
        } else if graph.loops(proxy, dial) {
            json!(["dialerLoop", proxy, dial])
        } else {
            continue;
        };
        problems.insert(proxy.to_owned(), json!([issue]));
    }
    if let (Some(proxy), Some(target)) = (probe, target) {
        return Some(if !targets.contains(target) {
            json!([["missingDialer", target]])
        } else if !graph.reaches(proxy, Some(target)).is_empty() {
            json!([["dialerLoop", proxy, target]])
        } else {
            json!([])
        });
    }
    let providers: HashSet<_> = strings(&input["ruleProviders"]).collect();
    let mut rules = Map::new();
    for item in input["rules"].as_array().into_iter().flatten() {
        if let Some(error) = rule_issue(item, &targets, &providers) {
            rules.insert(item["id"].to_string(), json!([error]));
        }
    }
    let mut result = json!({"dialers":problems,"rules":rules});
    if input["rulesOnly"] == true {
        return Some(result);
    }
    result["groups"] = if let Some(group) = edited {
        group_issues(input, &groups, &graph, &[group])
    } else {
        let mut issues = group_issues(input, &groups, &graph, &groups);
        if graph.groups.len() < groups.len() {
            let mut seen = HashSet::new();
            let mut duplicates = HashSet::new();
            for group in &groups {
                if !seen.insert(name(group)) {
                    duplicates.insert(name(group));
                }
            }
            for group in groups.iter().filter(|g| duplicates.contains(name(g))) {
                let mut ordered: Vec<_> = groups
                    .iter()
                    .copied()
                    .filter(|g| g["id"] != group["id"])
                    .collect();
                ordered.push(*group);
                let own = Graph::new(&ordered, dialers, None);
                issues.as_object_mut()?.extend(
                    group_issues(input, &ordered, &own, &[*group])
                        .as_object()?
                        .clone(),
                );
            }
        }
        issues
    };
    let missing: Vec<_> = strings(&input["dns"])
        .filter(|s| !targets.contains(*s))
        .collect();
    result["dns"] = if missing.is_empty() {
        json!([])
    } else {
        json!([["missingProxies", missing]])
    };
    result["ntp"] = match input["ntp"].as_str() {
        Some(s) if !targets.contains(s) => json!([["missingDialer", s]]),
        _ => json!([]),
    };
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_cycles_and_unreferenced_proxies_from_runtime_dials() {
        let mut input = json!({
            "groups":[{"id":1,"name":"All","include-all":true},{"id":2,"name":"G","proxies":["a","b","c"]}],
            "dialers":{"a":"b","b":"All","c":"DIRECT"},
            "definitions":[{"name":"a","dialer-proxy":"old"},{"name":"b"},{"name":"c"},{"name":"unused"}]
        });
        assert_eq!(
            check(&input).unwrap(),
            json!([{"name":"a"},{"name":"b"},{"name":"c","dialer-proxy":"DIRECT"}])
        );
        input["groups"][0]["filter"] = json!("HK");
        assert_eq!(check(&input).unwrap()[0]["dialer-proxy"], "b");
        input["probe"] = json!(true);
        input["proxy"] = json!("a");
        input["definitions"] = Value::Null;
        assert_eq!(check(&input).unwrap().as_array().unwrap().len(), 2);
    }

    #[test]
    fn invalid_edges_and_duplicate_group_edits_keep_their_own_paths() {
        let input = json!({
            "groups":[{"id":1,"name":"G","proxies":["a"]},{"id":2,"name":"G","proxies":["DIRECT"]}],
            "proxies":["a"],"targets":["DIRECT","G"],"dialers":{"a":"G"},
            "rules":[{"id":7,"ruleAction":"AND","content":"((RULE-SET,Ads),(NETWORK,tcp))"}]
        });
        let result = check(&input).unwrap();
        assert_eq!(result["groups"]["1"][1], json!(["dialerLoop", "a", "G"]));
        assert_eq!(result["groups"]["2"], json!([["duplicateName", "G"]]));
        assert_eq!(result["rules"]["7"][0], json!(["missingRuleSet", "Ads"]));
    }

    #[test]
    fn long_chains_do_not_recurse() {
        let groups: Vec<_> = (0..20_000)
            .map(|i| json!({"name":i.to_string(),"proxies":[(i+1).to_string()]}))
            .collect();
        let result =
            check(&json!({"groups":groups,"dialers":{},"proxy":"20000","probe":true})).unwrap();
        assert_eq!(result.as_array().unwrap().len(), 20_001);
    }
}
