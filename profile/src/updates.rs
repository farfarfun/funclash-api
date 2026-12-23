use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{Read, Write},
    sync::{Arc, Mutex},
};

const MAX_SNAPSHOT: u64 = 2 << 20;
const HISTORY: usize = 8;

pub struct Transition<T> {
    pub active: Option<T>,
    pub stop: bool,
}

pub fn transition<T: Eq>(
    active: Option<T>,
    ids: impl Iterator<Item = T>,
    target: T,
    remove: bool,
) -> Option<Transition<T>> {
    let mut first = None;
    let mut found = false;
    for id in ids {
        if id == target {
            found = true;
        } else if first.is_none() {
            first = Some(id);
        }
    }
    if !found {
        return None;
    }
    let change = active.as_ref() == Some(&target);
    let stop = remove && change && first.is_none();
    let active = if !remove {
        Some(target)
    } else if change {
        first
    } else {
        active
    };
    Some(Transition { active, stop })
}

pub fn due(enabled: bool, updated: Option<i64>, interval: i64, now: i64) -> bool {
    enabled && updated.is_none_or(|at| now >= at.saturating_add(interval))
}

pub(crate) fn plan(input: &Value) -> Option<String> {
    let answer = match input["action"].as_str()? {
        "notice" => {
            const SOON: i64 = 3 * 86_400_000;
            let now = input["now"].as_i64()?;
            let end = input["expires"].as_i64();
            let low = input["usage"].as_f64().is_some_and(|ratio| ratio > 0.9);
            let (notice, next) = match end {
                Some(at) if at <= now => ("expired", None),
                Some(at) if at.saturating_sub(now) <= SOON => ("soon", end),
                _ => (
                    if low { "low" } else { "normal" },
                    end.map(|at| at.saturating_sub(SOON)),
                ),
            };
            json!({"notice":notice,"next":next})
        }
        "due" => {
            let enabled = input["enabled"].as_bool()? && input["remote"].as_bool()?;
            let last = &input["updated"];
            let updated = if last.is_null() {
                None
            } else {
                Some(last.as_i64()?)
            };
            json!(due(
                enabled,
                updated,
                input["interval"].as_i64()?,
                input["now"].as_i64()?
            ))
        }
        "apply" => json!(if !input["apply"].as_bool()? {
            "skip"
        } else if input["active"] == input["id"].as_i64()? {
            "reload"
        } else {
            "references"
        }),
        _ => return None,
    };
    Some(answer.to_string())
}

#[derive(Deserialize, PartialEq)]
struct Revision {
    id: i64,
    url: String,
    key: String,
    kind: String,
    updated: Option<i64>,
}

#[derive(Deserialize)]
struct Profile {
    #[serde(flatten)]
    revision: Revision,
    label: String,
    quota: Value,
}

struct Pending {
    ticket: u32,
    original: Profile,
    bytes: Option<Arc<Vec<u8>>>,
}

struct Undo {
    current: Revision,
    previous: Value,
    bytes: Arc<Vec<u8>>,
    stat: Value,
}

#[derive(Default)]
struct State {
    next: u32,
    pending: HashMap<i64, Pending>,
    history: VecDeque<Undo>,
}

impl State {
    fn forget(&mut self, id: i64) {
        self.history.retain(|undo| undo.current.id != id);
    }

    fn undo(&self, rev: &Revision) -> Option<&Undo> {
        if self.pending.contains_key(&rev.id) {
            return None;
        }
        self.history.iter().find(|undo| undo.current == *rev)
    }

    fn step(&mut self, input: &Value) -> Option<Value> {
        let id = input["id"].as_i64()?;
        let profile = || {
            serde_json::from_value::<Profile>(input["profile"].clone())
                .ok()
                .filter(|p| p.revision.id == id)
        };
        match input["action"].as_str()? {
            "begin" => {
                let original = profile()?;
                self.next = self.next.wrapping_add(1).max(1);
                self.pending.insert(
                    id,
                    Pending {
                        ticket: self.next,
                        original,
                        bytes: None,
                    },
                );
                Some(json!(self.next))
            }
            "delete" => {
                self.pending.remove(&id);
                self.forget(id);
                Some(Value::Null)
            }
            "undo" | "restored" => {
                let Some(current) = profile() else {
                    return Some(Value::Null);
                };
                let Some(undo) = self.undo(&current.revision) else {
                    return Some(Value::Null);
                };
                if input.get("stat").is_some_and(|s| s != &undo.stat) {
                    return Some(Value::Null);
                }
                let previous = undo.previous.clone();
                if input["action"] == "restored" {
                    self.forget(id);
                }
                Some(previous)
            }
            action => {
                let Some(pending) = self
                    .pending
                    .get(&id)
                    .filter(|p| input["ticket"] == p.ticket)
                else {
                    return Some(Value::Null);
                };
                if action == "end" {
                    self.pending.remove(&id);
                    return Some(Value::Null);
                }
                let Some(mut now) = profile().filter(|p| p.revision == pending.original.revision)
                else {
                    return Some(Value::Null);
                };
                if action == "check" {
                    return Some(Value::Bool(true));
                }
                if action != "commit" {
                    return None;
                }
                let updated = input["updated"].as_i64()?;
                now.revision.updated = Some(updated);
                let label = if now.label == pending.original.label {
                    input["label"].as_str()?
                } else {
                    &now.label
                };
                let result = json!({"label": label, "updated":updated, "quota":input["quota"]});
                let bytes = self.pending.remove(&id)?.bytes;
                self.forget(id);
                if let Some(bytes) = bytes
                    .filter(|_| now.revision.kind == "url" && input["stat"]["modified"].is_i64())
                {
                    if self.history.len() >= HISTORY {
                        self.history.pop_front();
                    }
                    self.history.push_back(Undo {
                        previous: json!({"updated":input["profile"]["updated"],"quota":now.quota}),
                        current: now.revision,
                        bytes,
                        stat: input["stat"].clone(),
                    });
                }
                Some(result)
            }
        }
    }
}

#[derive(Default)]
pub struct Updates(Mutex<State>);

impl Updates {
    pub fn step(&self, request: &str) -> Result<String, String> {
        let input = serde_json::from_str(request).map_err(|_| "invalid subscription request")?;
        self.0
            .lock()
            .map_err(|_| "subscription state unavailable")?
            .step(&input)
            .map(|v| v.to_string())
            .ok_or_else(|| "invalid subscription action".into())
    }

    pub fn capture(&self, ticket: u32, path: &str) -> Result<(), String> {
        let mut bytes = Vec::new();
        match File::open(path) {
            Ok(file) => file
                .take(MAX_SNAPSHOT + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        if !bytes.is_empty() && bytes.len() as u64 <= MAX_SNAPSHOT {
            let mut state = self
                .0
                .lock()
                .map_err(|_| "subscription state unavailable")?;
            if let Some(entry) = state.pending.values_mut().find(|p| p.ticket == ticket) {
                entry.bytes = Some(Arc::new(bytes));
            }
        }
        Ok(())
    }

    pub fn stage_previous(&self, request: &str, path: &str) -> Result<(), String> {
        let rev = serde_json::from_str(request).map_err(|_| "invalid profile revision")?;
        let bytes = self
            .0
            .lock()
            .map_err(|_| "subscription state unavailable")?
            .undo(&rev)
            .ok_or("subscription changed")?
            .bytes
            .clone();
        let mut file = File::create(path).map_err(|e| e.to_string())?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_precedes_quota_and_schedules_the_next_change() {
        let notice = |expires: Option<i64>, usage: Option<f64>| {
            let input = json!({"action":"notice","now":100,"expires":expires,"usage":usage});
            serde_json::from_str::<Value>(&plan(&input).unwrap()).unwrap()
        };
        assert_eq!(
            notice(Some(100), Some(1.0)),
            json!({"notice":"expired","next":null})
        );
        assert_eq!(
            notice(Some(259200100), Some(1.0)),
            json!({"notice":"soon","next":259200100})
        );
        assert_eq!(
            notice(Some(259200101), Some(0.91)),
            json!({"notice":"low","next":101})
        );
        assert_eq!(notice(None, Some(0.9))["notice"], "normal");
        assert_eq!(notice(None, None)["notice"], "normal");
    }

    #[test]
    fn refresh_guards_edits_and_only_restores_the_committed_revision_once() {
        let mut state = State::default();
        let profile = json!({"id":9,"url":"a","kind":"url","key":"k","label":"l","quota":23});
        let mut req = json!({"action":"begin","profile":profile,"id":9});
        req["ticket"] = state.step(&req).unwrap();
        let next = state.step(&req).unwrap();
        req["action"] = json!("check");
        assert_eq!(state.step(&req), Some(Value::Null));
        req["ticket"] = next;
        req["profile"]["key"] = json!("other");
        assert_eq!(state.step(&req), Some(Value::Null));
        req["profile"] = profile;
        req["profile"]["label"] = json!("edited");
        req["action"] = json!("commit");
        req["label"] = json!("downloaded");
        req["stat"] = json!({"modified":42});
        req["updated"] = json!(77);
        state.pending.get_mut(&9).unwrap().bytes = Some(Arc::new(vec![1]));
        assert_eq!(state.step(&req).unwrap()["label"], "edited");
        req["action"] = json!("end");
        state.step(&req).unwrap();
        req["action"] = json!("undo");
        assert_eq!(state.step(&req), Some(Value::Null));
        req["profile"]["updated"] = json!(77);
        req["stat"]["modified"] = json!(43);
        assert_eq!(state.step(&req), Some(Value::Null));
        req["stat"]["modified"] = json!(42);
        req["action"] = json!("restored");
        assert_eq!(state.step(&req).unwrap()["quota"], 23);
        assert_eq!(state.step(&req), Some(Value::Null));
    }

    #[test]
    fn profile_selection_and_apply_respect_the_active_id() {
        let run = |v| serde_json::from_str::<Value>(&plan(&v).unwrap()).unwrap();
        let mut req = json!({"action":"apply","id":3,"active":3,"apply":true});
        assert_eq!(run(req.clone()), "reload");
        req["active"] = json!(2);
        assert_eq!(run(req.clone()), "references");
        req["apply"] = json!(false);
        assert_eq!(run(req), "skip");
        let transition = |id, remove| transition(Some(2), [3, 2, 1].into_iter(), id, remove);
        assert_eq!(transition(1, false).unwrap().active, Some(1));
        assert_eq!(transition(1, true).unwrap().active, Some(2));
        assert_eq!(transition(2, true).unwrap().active, Some(3));
        assert!(transition(4, false).is_none());
        assert!(
            super::transition(Some(1), [1].into_iter(), 1, true)
                .unwrap()
                .stop
        );
    }

    #[test]
    fn refresh_due_at_deadline_only_for_enabled_subscriptions() {
        assert!(due(true, None, 30, 0));
        assert!(!due(false, None, 30, 0));
        assert!(!due(true, Some(20), 30, 49));
        assert!(due(true, Some(20), 30, 50));
        assert!(!due(true, Some(i64::MAX), 30, 50));
    }
}
