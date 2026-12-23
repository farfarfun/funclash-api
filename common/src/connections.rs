use serde_json::Value;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

struct Sample {
    at: Instant,
    start: Option<OffsetDateTime>,
    totals: [u64; 2],
    speeds: [u64; 2],
    smoothed: f64,
    position: usize,
}

#[derive(Default)]
pub struct Ranker(HashMap<String, Sample>);

impl Ranker {
    pub fn rank(&mut self, rows: &mut [Value], now: Instant) {
        let mut previous = std::mem::take(&mut self.0);
        self.0.reserve(rows.len());
        for row in rows.iter_mut() {
            let Some(id) = row["id"].as_str() else { continue };
            let totals = ["upload", "download"].map(|key| row[key].as_u64().unwrap_or_default());
            let (key, mut sample) = previous.remove_entry(id).unwrap_or_else(|| (id.to_owned(), Sample {
                at: now,
                start: row["start"].as_str().and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok()),
                totals,
                speeds: [0; 2],
                smoothed: 0.0,
                position: usize::MAX,
            }));
            let elapsed = now.saturating_duration_since(sample.at);
            if elapsed >= Duration::from_millis(500) {
                let rates = [0, 1].map(|i| {
                    totals[i].saturating_sub(sample.totals[i]) as f64 / elapsed.as_secs_f64()
                });
                sample.speeds = rates.map(|rate| rate.round() as u64);
                sample.smoothed = (sample.smoothed + rates[0] + rates[1]) * 0.5;
                if sample.smoothed < 1.0 {
                    sample.smoothed = 0.0;
                }
                sample.at = now;
                sample.totals = totals;
            }
            let [up, down] = sample.speeds;
            self.0.insert(key, sample);
            row["uploadSpeed"] = up.into();
            row["downloadSpeed"] = down.into();
        }
        rows.sort_by_cached_key(|row| {
            let id = row["id"].as_str().unwrap_or_default();
            let entry = self.0.get_key_value(id);
            let sample = entry.map(|(_, sample)| sample);
            let bucket = sample.map_or(0, |s| u64::BITS - (s.smoothed as u64).leading_zeros());
            let position = sample.filter(|_| bucket > 0).map_or(0, |s| s.position);
            let traffic = row["upload"].as_u64().unwrap_or_default()
                .saturating_add(row["download"].as_u64().unwrap_or_default());
            (Reverse(bucket), position, Reverse(traffic), Reverse(sample.and_then(|s| s.start)),
             entry.map_or("", |(key, _)| key.as_str()))
        });
        for (position, row) in rows.iter().enumerate() {
            if let Some(sample) = row["id"].as_str().and_then(|id| self.0.get_mut(id)) {
                sample.position = position;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn first_sample_orders_by_traffic_and_start_then_active_rows_take_priority() {
        let mut ranker = Ranker::default();
        let now = Instant::now();
        let mut rows = [
            json!({"id":"a","download":100,"upload":10,"start":"2026-01-01T00:00:00Z"}),
            json!({"id":"b","download":900,"start":"2025-01-01T00:00:00Z"}),
            json!({"id":"c","upload":110,"start":"2026-02-01T00:00:00Z"}),
        ];
        ranker.rank(&mut rows, now);
        assert_eq!(rows.each_ref().map(|row| row["id"].as_str().unwrap()), ["b", "c", "a"]);
        assert!(rows.iter().all(|row| row["downloadSpeed"] == 0));
        rows[2]["download"] = json!(4100);
        rows[2]["upload"] = json!(1010);
        ranker.rank(&mut rows, now + Duration::from_secs(2));
        assert_eq!(rows[0]["id"], "a");
        assert_eq!(rows[0]["downloadSpeed"], 2000);
        assert_eq!(rows[0]["uploadSpeed"], 500);
    }

    #[test]
    fn rank_keeps_similar_speeds_stable_and_drops_closed_ids() {
        let mut ranker = Ranker::default();
        let start = Instant::now();
        let mut sample = |ms, a, b| {
            let mut rows = [json!({"id":"a","download":a}), json!({"id":"b","download":b})];
            ranker.rank(&mut rows, start + Duration::from_millis(ms));
            rows
        };
        assert_eq!(sample(0, 0, 100)[0]["id"], "b");
        assert_eq!(sample(1000, 5000, 100)[0]["downloadSpeed"], 5000);
        assert_eq!(sample(1050, 5100, 100)[0]["downloadSpeed"], 5000);
        let ranked = sample(2000, 10000, 5800);
        assert_eq!(ranked[0]["id"], "a");
        assert_eq!(ranked[1]["downloadSpeed"], 5700);
        assert_eq!(sample(3000, 0, 0)[0]["downloadSpeed"], 0);
        ranker.rank(&mut [], start + Duration::from_secs(4));
        let mut rows = [json!({"id":"a","upload":10000})];
        ranker.rank(&mut rows, start + Duration::from_secs(5));
        assert_eq!(rows[0]["uploadSpeed"], 0);
    }
}
