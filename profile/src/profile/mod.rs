use std::collections::{HashMap, HashSet};

pub(crate) mod editor;
pub(crate) mod graph;
mod import;
pub(crate) mod links;
mod order;
mod proxy;
mod relaxed;
mod rules;
mod subscription;

pub use graph::acyclic;
pub use import::{plan_import, resolve};
pub use order::{group_hidden, MAX_CONCURRENT};
pub(crate) use order::{group_order, selection};
pub use rules::{checked_rule, prepend_rules, stored_rule};
pub(crate) use rules::{edit, policy_field, render};
pub use subscription::{convert_share_links, convert_subscription, quota};

pub fn allocate_names(names: Vec<String>, reserved: Vec<String>) -> Vec<String> {
    names.into_iter().map(name_allocator(reserved)).collect()
}

fn name_allocator(reserved: Vec<String>) -> impl FnMut(String) -> String {
    let mut taken: HashSet<_> = reserved.into_iter().collect();
    let mut next = HashMap::new();
    move |base| {
        if taken.insert(base.clone()) {
            return base;
        }
        let index = next.entry(base.clone()).or_insert(1usize);
        loop {
            let name = format!("{}-{:02}", base, *index);
            *index += 1;
            if taken.insert(name.clone()) {
                return name;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_input_order_and_skips_existing_suffixes() {
        let names = ["DIRECT", "HK", "HK-01", "HK", "HK", "HK-01"];
        assert_eq!(
            allocate_names(names.map(String::from).to_vec(), vec!["DIRECT".into()]),
            ["DIRECT-01", "HK", "HK-01", "HK-02", "HK-03", "HK-01-01"]
        );
    }

    #[test]
    fn numbers_duplicate_names_beyond_two_digits() {
        let names = allocate_names(vec!["香港".into(); 1001], vec![]);
        assert_eq!(names[0], "香港");
        assert_eq!(names[1], "香港-01");
        assert_eq!(names[1000], "香港-1000");
    }
}
