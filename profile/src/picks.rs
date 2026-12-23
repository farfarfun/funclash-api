use std::{
    collections::{BTreeMap, HashMap},
    future::{poll_fn, Future},
    sync::Mutex,
    task::{Poll, Waker},
};

pub async fn select<F: Future<Output = bool>>(
    active: Option<&str>,
    profile: &str,
    group: &str,
    current: &str,
    next: &str,
    mut port: impl FnMut(&str, &str) -> F,
) -> &'static str {
    if active != Some(profile)
        || profile.is_empty()
        || group.is_empty()
        || group.len() > 4096
        || next.len() > 4096
    {
        return "invalid";
    }
    if !port("select", next).await {
        return "rejected";
    }
    if port("persist", next).await {
        return "saved";
    }
    if port("restore", current).await || port("reload", "").await {
        "restored"
    } else {
        "recoveryFailed"
    }
}

#[derive(Default)]
struct Pending {
    confirmed: String,
    requests: BTreeMap<u32, Option<Waker>>,
}

#[derive(Default)]
struct State {
    sequence: u32,
    groups: HashMap<String, Pending>,
}

#[derive(Default)]
pub struct Picks(Mutex<State>);

struct Ticket<'a> {
    picks: &'a Picks,
    name: &'a str,
    token: u32,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut state = self.picks.0.lock().unwrap();
        let Some(group) = state.groups.get_mut(self.name) else {
            return;
        };
        group.requests.remove(&self.token);
        if let Some(mut first) = group.requests.first_entry() {
            let waker = first.get_mut().take();
            drop(state);
            if let Some(waker) = waker {
                waker.wake();
            }
        } else {
            state.groups.remove(self.name);
        }
    }
}

impl Picks {
    pub fn choose(&self, group: String, current: String) -> u32 {
        let mut state = self.0.lock().unwrap();
        state.sequence += 1;
        let token = state.sequence;
        state
            .groups
            .entry(group)
            .or_insert_with(|| Pending {
                confirmed: current,
                ..Default::default()
            })
            .requests
            .insert(token, None);
        token
    }

    pub async fn run<F: Future<Output = bool>>(
        &self,
        token: u32,
        profile: &str,
        active: Option<&str>,
        group: &str,
        next: &str,
        port: impl FnMut(&str, &str) -> F,
    ) -> &'static str {
        let _ticket = Ticket {
            picks: self,
            name: group,
            token,
        };
        let ready = poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            let Some(pending) = state.groups.get_mut(group) else {
                return Poll::Ready(None);
            };
            if !pending.requests.contains_key(&token)
                || pending.requests.last_key_value().unwrap().0 != &token
            {
                return Poll::Ready(None);
            }
            if pending.requests.first_key_value().unwrap().0 == &token {
                return Poll::Ready(Some(pending.confirmed.clone()));
            }
            pending.requests.insert(token, Some(cx.waker().clone()));
            Poll::Pending
        })
        .await;
        let Some(current) = ready else {
            return "superseded";
        };
        let result = select(active, profile, group, &current, next, port).await;
        if result == "saved" {
            if let Some(pending) = self.0.lock().unwrap().groups.get_mut(group) {
                pending.confirmed = next.to_string();
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::ready, pin::pin, task::Context};

    fn finish<T>(f: impl Future<Output = T>) -> T {
        let Poll::Ready(value) = pin!(f).poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("pending")
        };
        value
    }

    #[test]
    fn engine_rejection_stale_profile_and_write_failure_are_distinct() {
        for (active, failure, status, expected) in [
            ("2", "", "invalid", vec![]),
            ("1", "select", "rejected", vec!["select:B"]),
            (
                "1",
                "persist",
                "restored",
                vec!["select:B", "persist:B", "restore:A"],
            ),
            ("1", "", "saved", vec!["select:B", "persist:B"]),
        ] {
            let mut calls = vec![];
            let result = finish(select(
                Some(active),
                "1",
                "Proxy",
                "A",
                "B",
                |method, member| {
                    calls.push(format!("{method}:{member}"));
                    ready(method != failure)
                },
            ));
            assert_eq!(result, status);
            assert_eq!(calls, expected);
        }
        let result = finish(select(Some("1"), "1", "Proxy", "", "B", |method, _| {
            ready(method == "select")
        }));
        assert_eq!(result, "recoveryFailed");
    }

    #[test]
    fn only_the_latest_waiter_runs_after_a_slow_engine_confirmation() {
        let picks = Picks::default();
        let first = picks.choose("G".into(), "A".into());
        let mut cx = Context::from_waker(Waker::noop());
        let slow = std::cell::Cell::new(true);
        let mut initial = pin!(
            picks.run(first, "1", Some("1"), "G", "B", |_, _| poll_fn(|_| {
                if slow.replace(false) {
                    Poll::Pending
                } else {
                    Poll::Ready(true)
                }
            }))
        );
        assert!(initial.as_mut().poll(&mut cx).is_pending());
        let old = picks.choose("G".into(), "A".into());
        let new = picks.choose("G".into(), "A".into());
        assert_eq!(
            finish(picks.run(old, "1", Some("1"), "G", "C", |_, _| ready(false))),
            "superseded"
        );
        let mut latest = pin!(picks.run(new, "1", Some("1"), "G", "D", |op, value| {
            if op == "restore" {
                assert_eq!(value, "B");
            }
            ready(op != "persist")
        }));
        assert!(latest.as_mut().poll(&mut cx).is_pending());
        assert_eq!(initial.as_mut().poll(&mut cx), Poll::Ready("saved"));
        assert_eq!(latest.as_mut().poll(&mut cx), Poll::Ready("restored"));
        assert!(picks.0.lock().unwrap().groups.is_empty());
    }
}
