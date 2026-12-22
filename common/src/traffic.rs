use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct History {
    baseline: [u64; 2],
    last: [u64; 2],
    hours: BTreeMap<u64, [u64; 2]>,
}

impl History {
    pub fn clear(&mut self, counters: [u64; 2]) {
        self.hours.clear();
        self.baseline = counters;
        self.last = counters;
    }

    pub fn total(&mut self, counters: [u64; 2]) -> [u64; 2] {
        std::array::from_fn(|i| {
            if counters[i] < self.last[i] {
                self.baseline[i] = 0;
                self.last[i] = 0;
            }
            counters[i] - self.baseline[i]
        })
    }

    pub fn sample(&mut self, hour: u64, total: [u64; 2]) {
        self.hours.retain(|&key, _| key <= hour && hour - key < 24);
        let bucket = self.hours.entry(hour).or_default();
        for (i, value) in total.into_iter().enumerate() {
            let change = value.checked_sub(self.last[i]).unwrap_or_else(|| {
                self.baseline[i] = 0;
                value
            });
            bucket[i] = bucket[i].saturating_add(change);
        }
        self.last = total;
    }

    pub fn reset_counter(&mut self) {
        self.baseline = [0, 0];
        self.last = [0, 0];
    }

    pub fn rows(&self, hour: u64) -> Value {
        Value::Array(
            self.hours
                .iter()
                .rev()
                .filter(|&(&time, _)| time <= hour && hour - time < 24)
                .map(|(&time, &[up, down])| json!({"hour":time,"up":up,"down":down}))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_without_double_counting_across_reload() {
        let mut history = History::default();
        history.sample(2, [10, 20]);
        history.sample(2, [20, 40]);
        history.sample(3, [21, 46]);
        history.reset_counter();
        history.sample(3, [10, 20]);
        assert_eq!(
            history.rows(3),
            json!([
                {"hour":3,"up":11,"down":26},{"hour":2,"up":20,"down":40}
            ])
        );
        assert_eq!(history.rows(26).as_array().unwrap().len(), 1);
        assert_eq!(history.rows(27), json!([]));
    }

    #[test]
    fn clear_then_partial_counter_reset_does_not_freeze_totals() {
        let mut history = History::default();
        history.clear([1000, 500]);
        assert_eq!(history.total([1005, 510]), [5, 10]);
        history.sample(8, [1005, 510]);
        assert_eq!(history.total([2, 513]), [2, 13]);
        history.sample(8, [2, 513]);
        assert_eq!(history.rows(8), json!([{"hour":8,"up":7,"down":13}]));
        history.clear([2, 513]);
        assert_eq!(history.rows(8), json!([]));
    }

    #[test]
    fn clock_changes_keep_only_current_and_preceding_hours() {
        let mut history = History::default();
        history.sample(100, [10, 15]);
        history.sample(101, [20, 16]);
        history.sample(99, [25, 22]);
        assert_eq!(history.rows(101), json!([{"hour":99,"up":5,"down":6}]));
        history.sample(123, [27, 23]);
        assert_eq!(history.rows(123), json!([{"hour":123,"up":2,"down":1}]));
    }
}
