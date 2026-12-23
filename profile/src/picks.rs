use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

#[derive(Default)]
struct Pending {
    confirmed: String,
    sent: BTreeMap<u32, String>,
    preview: Option<String>,
}

#[derive(Default)]
struct State {
    sequence: u32,
    groups: HashMap<String, Pending>,
}

#[derive(Default)]
pub struct Picks(Mutex<State>);

impl Picks {
    pub fn choose(&self, group: String, current: String, next: String, preview: bool) -> u32 {
        let mut state = self.0.lock().unwrap();
        state.sequence = state.sequence.wrapping_add(1);
        let token = state.sequence;
        let group = state.groups.entry(group).or_insert_with(|| Pending {
            confirmed: current,
            ..Default::default()
        });
        if preview {
            group.preview = Some(next);
        } else {
            group.preview = None;
            group.sent.insert(token, next);
        }
        token
    }

    pub fn settle(
        &self,
        name: &str,
        token: u32,
        accepted: bool,
        displayed: &str,
    ) -> Option<String> {
        let mut state = self.0.lock().unwrap();
        let group = state.groups.get_mut(name)?;
        let latest = group.preview.is_none() && group.sent.last_key_value()?.0 == &token;
        let sent = group.sent.remove(&token)?;
        if accepted {
            group.sent.retain(|id, _| *id > token);
            group.confirmed = sent.clone();
        }
        let restore = (!accepted && latest && sent == displayed).then(|| {
            group
                .sent
                .last_key_value()
                .map_or(&group.confirmed, |(_, v)| v)
                .clone()
        });
        if group.sent.is_empty() && group.preview.is_none() {
            state.groups.remove(name);
        }
        restore
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superseded_and_repeated_taps_only_restore_the_last_confirmed_pick() {
        let picks = Picks::default();
        let choose =
            |a: &str, b: &str, preview| picks.choose("G".into(), a.into(), b.into(), preview);
        choose("A", "B", true);
        let first = choose("B", "C", false);
        let second = choose("C", "C", false);
        assert_eq!(picks.settle("G", first, false, "C"), None);
        assert_eq!(picks.settle("G", second, false, "C").as_deref(), Some("A"));
        let old = choose("A", "B", false);
        let new = choose("B", "C", false);
        assert_eq!(picks.settle("G", new, true, "C"), None);
        assert_eq!(picks.settle("G", old, false, "B"), None);
        let old = choose("C", "", false);
        let new = choose("", "D", false);
        assert_eq!(picks.settle("G", new, false, "D").as_deref(), Some(""));
        assert_eq!(picks.settle("G", old, false, "").as_deref(), Some("C"));
        assert!(picks.0.lock().unwrap().groups.is_empty());
    }
}
