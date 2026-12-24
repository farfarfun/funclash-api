mod ledger;
pub use ledger::Ledger;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn counters(sample: &Value) -> [u64; 2] {
    ["upTotal", "downTotal"].map(|key| sample[key].as_u64().unwrap_or(0))
}

pub fn record(history: &mut [History; 2], hour: u64, all: &Value, proxy: &Value) {
    history[0].sample(hour, counters(all));
    history[1].sample(hour, counters(proxy));
}

pub fn read(
    history: &mut [History; 2],
    method: &str,
    args: &Value,
    hour: u64,
    fetch: impl FnOnce(bool) -> Result<Value>,
) -> Result<Value> {
    if method == "getTotalTraffic"
        && let Some(proxy) = args["history"].as_bool()
    {
        return Ok(history[usize::from(proxy)].rows(hour));
    }
    let proxy = match args {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        _ => bail!("invalid_arguments"),
    };
    let sample = fetch(proxy)?;
    let history = &mut history[usize::from(proxy)];
    match method {
        "getTraffic" => Ok(rate(&sample)),
        "getTotalTraffic" => Ok(history.totals(&sample)),
        "getTrafficSnapshot" => Ok(history.snapshot(hour, &sample)),
        _ => bail!("not_implemented"),
    }
}

fn rate(sample: &Value) -> Value {
    json!({"up":sample["up"],"down":sample["down"]})
}

#[derive(Default)]
pub struct History {
    baseline: [u64; 2],
    last: [u64; 2],
    hours: BTreeMap<u64, [u64; 2]>,
}

impl History {
    fn totals(&mut self, sample: &Value) -> Value {
        let [up, down] = self.total(counters(sample));
        json!({"up":up, "down":down})
    }

    pub fn snapshot(&mut self, hour: u64, sample: &Value) -> Value {
        self.sample(hour, counters(sample));
        self.current(sample)
    }

    pub fn current(&mut self, sample: &Value) -> Value {
        json!({"rate":rate(sample), "total":self.totals(sample)})
    }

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
    fn queries_and_events_use_independent_counters_and_the_same_snapshot() -> Result<()> {
        let mut histories = [History::default(), History::default()];
        let data = json!({"up":1,"down":2,"upTotal":100,"downTotal":200});
        let tick = histories[0].snapshot(1, &data);
        assert_eq!(
            read(
                &mut histories,
                "getTrafficSnapshot",
                &Value::Null,
                1,
                |_| Ok(data.clone())
            )?,
            tick
        );
        assert_eq!(
            read(&mut histories, "getTraffic", &json!(false), 1, |_| Ok(
                data.clone()
            ))?,
            tick["rate"]
        );
        histories[1].clear([80, 100]);
        let proxy = read(
            &mut histories,
            "getTrafficSnapshot",
            &json!(true),
            1,
            |only| {
                assert!(only);
                Ok(data)
            },
        )?;
        assert_eq!(proxy["total"], json!({"up":20,"down":100}));
        for (only, total) in [(true, 20), (false, 100)] {
            let rows = read(
                &mut histories,
                "getTotalTraffic",
                &json!({"history":only}),
                1,
                |_| panic!(),
            )?;
            assert_eq!(rows[0]["up"], total);
        }
        assert!(
            read(
                &mut histories,
                "getTotalTraffic",
                &json!({"history":"no"}),
                1,
                |_| panic!()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn sampler_and_reads_share_the_last_counter_across_hour_boundaries() {
        let mut history = [History::default(), History::default()];
        let total = json!({"upTotal":500});
        let proxy = json!({"upTotal":100});
        record(&mut history, 8, &total, &proxy);
        history[0].snapshot(8, &total);
        record(&mut history, 9, &json!({"upTotal":550}), &proxy);
        assert_eq!(
            history[0].rows(9),
            json!([
                {"hour":9, "up":50, "down":0}, {"hour":8, "up":500, "down":0}
            ])
        );
        assert_eq!(history[1].rows(9)[0]["up"], 0);
        assert_eq!(history[1].rows(9)[1]["up"], 100);
    }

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
