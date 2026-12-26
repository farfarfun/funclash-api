use serde_json::{json, Value};

pub const INTERVAL_MINUTES: std::ops::RangeInclusive<i64> = 1..=9_999_999_999;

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

pub fn observe_quota(quota: &mut Value, earlier: &Value, previous_at: u64, now: u64) {
    let Some(report) = quota.as_object_mut() else {
        return;
    };
    report.remove("sample");
    let total = quota["total"].as_u64().unwrap_or_default();
    if total == 0 || quota["upload"].as_u64().is_none() || quota["download"].as_u64().is_none() {
        return;
    }
    let usage = |q: &Value| {
        q["upload"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(q["download"].as_u64().unwrap_or(0))
    };
    let used = usage(quota);
    let previous = usage(earlier);
    let expires = quota["expire"].as_u64().unwrap_or_default();
    let mut sample = json!({"at":now,"baseAt":now,"baseUsed":used});
    let last = &earlier["sample"];
    let previous_at = last["at"].as_u64().unwrap_or(previous_at);
    let base = last["baseAt"].as_u64().unwrap_or(previous_at);
    let base_used = last["baseUsed"].as_u64().unwrap_or(previous);
    let same = earlier["total"] == total
        && earlier["expire"] == quota["expire"]
        && expires > now
        && ["upload", "download"].iter().all(|key| {
            earlier[*key]
                .as_u64()
                .is_some_and(|n| quota[*key].as_u64().is_some_and(|v| v >= n))
        })
        && previous <= used
        && base_used <= previous
        && previous_at > 0
        && base > 0
        && base <= previous_at
        && previous_at < now
        && now - previous_at <= 3 * 86_400;
    if same {
        let (at, initial) = if now - base > 7 * 86_400 {
            (previous_at, previous)
        } else {
            (base, base_used)
        };
        let span = now - at;
        sample["baseAt"] = at.into();
        sample["baseUsed"] = initial.into();
        if span >= 3600 && used > initial && used < total {
            let remaining =
                u128::from(total - used) * u128::from(span) / u128::from(used - initial);
            if remaining > 0 && remaining < u128::from(expires - now) {
                let estimate = now + remaining as u64;
                sample["estimate"] = estimate.into();
                sample["until"] = estimate.min(now.saturating_add(3 * 86_400)).into();
            }
        }
    }
    quota["sample"] = sample;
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
        _ => return None,
    };
    Some(answer.to_string())
}

pub fn apply(id: i64, active: Option<i64>, enabled: bool) -> &'static str {
    if !enabled {
        "skip"
    } else if active == Some(id) {
        "reload"
    } else {
        "references"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forecast_requires_fresh_monotone_same_period_provider_reports() {
        let old = json!({"total":1000,"upload":50,"download":50,"expire":90000});
        let new = json!({"total":1000,"upload":50,"download":150,"expire":90000});
        let sample = |mut current: Value, t| {
            observe_quota(&mut current, &old, 1000, t);
            current["sample"].clone()
        };
        assert_eq!(sample(new.clone(), 4600)["estimate"], 33400);
        assert!(sample(new.clone(), 1100)["estimate"].is_null());
        assert!(sample(old.clone(), 4600)["estimate"].is_null());
        for key in ["total", "expire", "download", "upload"] {
            let mut changed = new.clone();
            changed[key] = 1.into();
            assert!(sample(changed, 4600)["estimate"].is_null());
        }
        let mut partial = new.clone();
        partial.as_object_mut().unwrap().remove("upload");
        assert!(sample(partial, 4600).is_null());
        let mut stale = new;
        stale["expire"] = 9_000_000.into();
        let mut before = old;
        before["expire"] = stale["expire"].clone();
        observe_quota(&mut stale, &before, 1000, 4 * 86_400);
        assert!(stale["sample"]["estimate"].is_null());
        before["sample"] = json!({"at":1000,"baseAt":1000,"baseUsed":0});
        observe_quota(&mut stale, &before, 8 * 86_400, 9 * 86_400);
        assert!(stale["sample"]["estimate"].is_null());
        assert_eq!(stale["sample"]["baseAt"], 9 * 86_400);
    }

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
    fn profile_selection_and_apply_respect_the_active_id() {
        assert_eq!(apply(3, Some(3), true), "reload");
        assert_eq!(apply(3, Some(2), true), "references");
        assert_eq!(apply(3, Some(2), false), "skip");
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
