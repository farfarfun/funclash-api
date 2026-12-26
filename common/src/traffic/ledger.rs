use super::*;
use anyhow::{Context, ensure};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const DAY: u64 = 86_400;
const SLOT: u64 = 900;
const DIMS: [&str; 4] = ["app", "domain", "node", "group"];
const MAX_DAYS: u64 = 31;
const MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default)]
pub struct Ledger {
    path: PathBuf,
    days: u64,
    details: bool,
    last: [u64; 4],
    buckets: BTreeMap<u64, Value>,
    dirty: BTreeSet<u64>,
    pending: BTreeSet<u64>,
    last_write: u64,
    storage_error: bool,
    settings_error: bool,
    damaged: Vec<(u64, PathBuf)>,
    candidates: [HashMap<String, u64>; 4],
    candidate_slot: u64,
    current_slot: u64,
}

fn sum(row: &mut Value, field: &str, bytes: u64) {
    row[field] = row[field]
        .as_u64()
        .unwrap_or_default()
        .saturating_add(bytes)
        .into();
}

fn write(path: &Path, name: &str, data: &Value) -> Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec(data)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "traffic storage full");
    let tmp = path.join(".pending");
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path.join(name))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

fn read(path: &Path) -> Result<Value> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_BYTES,
        "invalid usage file"
    );
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn retention(value: &Value) -> Option<u64> {
    value.as_u64().filter(|d| (1..=MAX_DAYS).contains(d))
}

impl Ledger {
    pub fn open(root: &Path, now: u64) -> Self {
        let mut ledger = Self::default();
        ledger.path = root.join("traffic-v1");
        ledger.days = 7;
        if ledger.load(now).is_err() {
            ledger.storage_error = true;
            ledger.path.clear();
        }
        ledger
    }

    fn history_file(path: &Path) -> Option<(u64, bool)> {
        let (number, suffix) = path.file_name()?.to_str()?.split_once('.')?;
        let day = number.parse::<u64>().ok()?;
        let damaged = suffix.strip_prefix("corrupt-").is_some_and(|s| s.parse::<u32>().is_ok());
        (number == day.to_string() && (damaged || suffix == "json")).then_some((day, damaged))
    }

    fn load(&mut self, now: u64) -> Result<()> {
        fs::create_dir_all(&self.path)?;
        ensure!(
            self.path.symlink_metadata()?.is_dir(),
            "invalid traffic directory"
        );
        let _ = fs::remove_file(self.path.join(".pending"));
        let settings = self.path.join("settings");
        if !matches!(settings.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            if let Ok(config) = read(&settings)
                && let Some(days) = retention(&config["days"])
                && let Some(details) = config["details"].as_bool()
            {
                self.days = days;
                self.details = details;
            } else {
                self.settings_error = true;
                self.days = MAX_DAYS;
            }
        }
        for file in fs::read_dir(&self.path)? {
            let path = file?.path();
            let Some((day, damaged)) = Self::history_file(&path) else { continue };
            if damaged {
                self.damaged.push((day, path));
            } else {
                self.pending.insert(day);
            }
        }
        self.prune(now)
    }

    fn load_day(&mut self, day: u64) -> Result<()> {
        let path = self.path.join(format!("{day}.json"));
        let valid = |rows: &[Value]| {
            let mut times = std::collections::HashSet::new();
            rows.len() <= 96 && rows.iter().all(|row| {
                row["time"].as_u64().is_some_and(|slot| {
                    slot / DAY == day && slot % SLOT == 0 && times.insert(slot)
                }) && ["directUp", "directDown", "proxyUp", "proxyDown"].iter()
                    .all(|&key| row.get(key).is_none_or(Value::is_u64))
            })
        };
        let rows = match read(&path) {
            Ok(Value::Array(rows)) if valid(&rows) => rows,
            _ => {
                let mut index = 0u32;
                let backup = loop {
                    let candidate = self.path.join(format!("{day}.corrupt-{index}"));
                    if !candidate.try_exists()? { break candidate; }
                    index += 1;
                };
                fs::rename(path, &backup)?;
                self.damaged.push((day, backup));
                return Ok(());
            }
        };
        for mut row in rows {
            let slot = row["time"].as_u64().unwrap();
            if (!self.details && !self.settings_error) || !row["rank"].is_object() {
                row.as_object_mut().unwrap().remove("rank");
            }
            self.buckets.insert(slot, row);
        }
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        self.details
    }
    pub fn reset(&mut self) {
        self.last = [0; 4];
    }

    fn first(&self, now: u64) -> u64 {
        // Include long local days when clocks move back, regardless of the viewer's time zone.
        now.saturating_sub(self.days * DAY + 7200) / SLOT * SLOT
    }

    fn write_day(&self, day: u64) -> Result<()> {
        let name = format!("{day}.json");
        let rows = self
            .buckets
            .range(day * DAY..(day + 1) * DAY)
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>();
        if rows.is_empty() {
            let file = self.path.join(name);
            if file.try_exists()? {
                fs::remove_file(file)?;
            }
        } else {
            write(&self.path, &name, &Value::Array(rows))?;
        }
        Ok(())
    }

    pub fn flush(&mut self) {
        if self.dirty.is_empty() || self.path.as_os_str().is_empty() {
            return;
        }
        let mut days = std::mem::take(&mut self.dirty);
        days.retain(|day| self.write_day(*day).is_err());
        self.storage_error = !days.is_empty();
        self.dirty = days;
    }

    fn prune(&mut self, now: u64) -> Result<()> {
        let first = self.first(now);
        // A day is replaced as a whole. Load every slot before writing after a clock rollback.
        let start = if self.settings_error { first / DAY } else { 0 };
        while let Some(&day) = self.pending.range(start..=now / DAY).next() {
            if day < first / DAY {
                fs::remove_file(self.path.join(format!("{day}.json")))?;
            } else {
                self.load_day(day)?;
            }
            self.pending.remove(&day);
        }
        if !self.settings_error {
            self.remove_damaged_before(first / DAY)?;
        }
        while let Some((&key, _)) = self.buckets.first_key_value() {
            if key >= first {
                break;
            }
            let day = key / DAY;
            if self.settings_error {
                if day == first / DAY || self.dirty.contains(&day) {
                    break;
                }
                self.pending.insert(day);
                self.buckets.retain(|&s, _| s / DAY != day);
                continue;
            }
            self.buckets.retain(|&s, _| s / DAY != day || s >= first);
            self.write_day(day)?;
        }
        self.current_slot = now / SLOT * SLOT;
        Ok(())
    }

    fn remove_damaged_before(&mut self, cutoff: u64) -> Result<()> {
        for (day, file) in &self.damaged {
            if *day < cutoff && file.try_exists()? {
                fs::remove_file(file)?;
            }
        }
        self.damaged.retain(|(day, _)| *day >= cutoff);
        Ok(())
    }

    pub fn tick(&mut self, now: u64, totals: &Value) {
        if self.path.as_os_str().is_empty() {
            return;
        }
        let [up, down] = counters(&totals["direct"]);
        let [pu, pd] = counters(&totals["proxy"]);
        let current = [up, down, pu, pd];
        let slot = now / SLOT * SLOT;
        if self.current_slot != slot {
            self.flush();
            if self.prune(now).is_err() {
                self.storage_error = true;
                return;
            }
        }
        if current != self.last || !self.buckets.contains_key(&slot) {
            let row = self
                .buckets
                .entry(slot)
                .or_insert_with(|| json!({"time":slot}));
            for (i, name) in ["directUp", "directDown", "proxyUp", "proxyDown"]
                .iter()
                .enumerate()
            {
                sum(
                    row,
                    name,
                    current[i].checked_sub(self.last[i]).unwrap_or(current[i]),
                );
            }
            self.last = current;
            self.dirty.insert(slot / DAY);
        }
        if now.abs_diff(self.last_write) >= 60 {
            self.flush();
            self.last_write = now;
        }
    }

    pub fn attribute(&mut self, now: u64, entry: &Value, bytes: u64) {
        if !self.details || bytes == 0 || self.current_slot != now / SLOT * SLOT {
            return;
        }
        let slot = now / SLOT * SLOT;
        if self.candidate_slot != slot {
            self.candidate_slot = slot;
            self.candidates.iter_mut().for_each(HashMap::clear);
        }
        let row = self
            .buckets
            .entry(slot)
            .or_insert_with(|| json!({"time":slot}));
        let meta = &entry["metadata"];
        let chain = entry["chains"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let keys = [
            meta["process"].as_str(),
            meta["host"].as_str(),
            chain.first().and_then(Value::as_str),
            chain
                .get(1..)
                .and_then(|v| v.last())
                .and_then(Value::as_str),
        ];
        for ((dim, label), waiting) in DIMS.into_iter().zip(keys).zip(&mut self.candidates) {
            let Some(key) = label
                .filter(|s| !s.is_empty() && s.len() <= 96 && !s.chars().any(char::is_control))
            else {
                continue;
            };
            if !row["rank"][dim].is_object() {
                row["rank"][dim] = json!({});
            }
            let rank = &mut row["rank"][dim];
            let map = rank.as_object_mut().unwrap();
            let mut bytes = bytes;
            if map.len() >= 24 && !map.contains_key(key) {
                bytes = bytes.saturating_add(waiting.remove(key).unwrap_or_default());
                let (smallest, previous) = map.iter().min_by_key(|(_, v)| v.as_u64().unwrap_or(0)).unwrap();
                let previous = previous.as_u64().unwrap_or(0);
                let (name, amount) = if bytes > previous {
                    let name = smallest.clone();
                    map.remove(&name);
                    (name, previous)
                } else {
                    (key.to_owned(), bytes)
                };
                if waiting.len() >= 64 {
                    let min = waiting.iter().min_by_key(|(_, v)| **v).unwrap().0.clone();
                    waiting.remove(&min);
                }
                waiting.insert(name, amount);
                if bytes <= previous { continue; }
            }
            sum(rank, key, bytes);
        }
        self.dirty.insert(slot / DAY);
    }

    fn forget_names(&mut self) -> Result<()> {
        self.flush();
        ensure!(self.dirty.is_empty(), "traffic storage unavailable");
        for entry in fs::read_dir(&self.path)? {
            let path = entry?.path();
            let Some((day, damaged)) = Self::history_file(&path) else { continue };
            if damaged {
                fs::remove_file(path)?;
                continue;
            }
            let mut data = read(&path)?;
            let rows = data.as_array_mut().context("invalid usage file")?;
            let mut changed = false;
            for row in rows {
                changed |= row.as_object_mut().context("invalid usage file")?.remove("rank").is_some();
            }
            if changed {
                write(&self.path, &format!("{day}.json"), &data)?;
            }
        }
        self.damaged.clear();
        for row in self.buckets.values_mut() {
            row.as_object_mut().unwrap().remove("rank");
        }
        Ok(())
    }

    pub fn configure(&mut self, now: u64, args: &Value) -> Result<Value> {
        ensure!(
            !self.path.as_os_str().is_empty(),
            "traffic storage unavailable"
        );
        let clear = match args.get("clear") {
            Some(value) => value.as_bool().context("invalid_arguments")?,
            None => false,
        };
        if let Some(expected) = args.get("expected") {
            let days = retention(&expected["days"]).context("invalid_arguments")?;
            let details = expected["details"].as_bool().context("invalid_arguments")?;
            let damaged = expected.get("settingsError").unwrap_or(&Value::Bool(false));
            ensure!(damaged.is_boolean(), "invalid_arguments");
            ensure!(
                clear || args.get("days").is_some() || args.get("details").is_some(),
                "invalid_arguments"
            );
            if days != self.days || details != self.details || damaged != self.settings_error {
                return Ok(json!(false));
            }
        } else {
            ensure!(args.get("days").is_some() && args.get("details").is_some(), "invalid_arguments");
        }
        let days = match args.get("days") {
            Some(value) => retention(value).context("invalid_arguments")?,
            None => self.days,
        };
        let details = match args.get("details") {
            Some(value) => value.as_bool().context("invalid_arguments")?,
            None => self.details,
        };
        if !clear && (self.settings_error || args["details"] == false) {
            self.forget_names()?;
        }
        write(
            &self.path,
            "settings",
            &json!({"days":days,"details":details}),
        )?;
        self.days = days;
        self.details = details;
        self.settings_error = false;
        if clear || !details {
            self.candidates.iter_mut().for_each(HashMap::clear);
            if clear {
                self.buckets.clear();
                self.dirty.clear();
                self.damaged.clear();
                self.pending.clear();
                for entry in fs::read_dir(&self.path)? {
                    let file = entry?.path();
                    if Self::history_file(&file).is_some() {
                        fs::remove_file(file)?;
                    }
                }
            }
        }
        self.prune(now)?;
        self.storage_error = false;
        Ok(json!(true))
    }

    pub fn report(&self, args: &Value) -> Result<Value> {
        let bounds = args["bounds"]
            .as_array()
            .filter(|v| (2..=34).contains(&v.len()))
            .context("invalid_arguments")?;
        let edges: Vec<u64> = bounds
            .iter()
            .map(|n| n.as_u64().context("invalid_arguments"))
            .collect::<Result<_>>()?;
        ensure!(
            edges
                .windows(2)
                .all(|p| p[0] < p[1] && p[1] - p[0] <= DAY + 7200),
            "invalid_arguments"
        );
        let dim = args["dimension"]
            .as_str()
            .filter(|s| DIMS.contains(s))
            .context("invalid_arguments")?;
        let focus = args["focus"].as_u64();
        if let Some(start) = focus {
            ensure!(
                edges[..edges.len() - 1].contains(&start),
                "invalid_arguments"
            );
        }
        let mut ranks = HashMap::<&str, u64>::new();
        let mut rows = Vec::new();
        let (mut up, mut down, mut proxy) = (0u64, 0u64, 0u64);
        let mut captured = false;
        let mut first = None;
        let mut last = None;
        for pair in edges.windows(2) {
            let selected = focus.is_none_or(|t| t == pair[0]);
            let mut total = 0u64;
            let mut recorded = false;
            let damaged = self.damaged.iter().any(|(day, _)| (pair[0] / DAY..=(pair[1] - 1) / DAY).contains(day));
            for (&slot, row) in self.buckets.range(pair[0]..pair[1]) {
                if slot > self.current_slot {
                    break;
                }
                recorded = true;
                first.get_or_insert(slot);
                last = Some(slot);
                let [du, dd, pu, pd] = ["directUp", "directDown", "proxyUp", "proxyDown"]
                    .map(|key| row[key].as_u64().unwrap_or(0));
                let (u, d) = (du.saturating_add(pu), dd.saturating_add(pd));
                total = total.saturating_add(u).saturating_add(d);
                if !selected {
                    continue;
                }
                up = up.saturating_add(u);
                down = down.saturating_add(d);
                proxy = proxy.saturating_add(pu).saturating_add(pd);
                if !self.details {
                    continue;
                }
                captured |= row["rank"][dim].is_object();
                if let Some(map) = row["rank"][dim].as_object() {
                    for (name, n) in map {
                        let bytes = ranks.entry(name).or_default();
                        *bytes = bytes.saturating_add(n.as_u64().unwrap_or_default());
                    }
                }
            }
            rows.push(json!({"time":pair[0],"total":total,"recorded":recorded,"damaged":damaged}));
        }
        let mut ranks: Vec<_> = ranks.into_iter().collect();
        ranks.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let total = up.saturating_add(down);
        let mut left = total;
        let mut leaders = Vec::new();
        let mut other = 0u64;
        for (name, n) in ranks {
            let n = n.min(left);
            if n == 0 {
                continue;
            }
            left -= n;
            if leaders.len() < 20 {
                leaders.push(json!({"name":name,"bytes":n}));
            } else {
                other += n;
            }
        }
        Ok(
            json!({"version":1,"settingsPatch":true,"days":self.days,"details":self.details,"captured":captured,
            "settingsError":self.settings_error,"storageError":self.storage_error || self.settings_error,
            "first":first,"last":last,"rows":rows,"up":up,"down":down,"proxy":proxy,"direct":total.saturating_sub(proxy),
            "leaders":leaders,"other":other,"unknown":left}),
        )
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(up: u64, down: u64) -> Value {
        json!({"direct":{"upTotal":up},"proxy":{"downTotal":down}})
    }

    #[test]
    fn settings_patch_rejects_stale_changes_before_deleting_or_recording() -> Result<()> {
        let root = std::env::temp_dir().join(format!("fc-settings-{}", std::process::id()));
        let t = 20 * DAY;
        let query = json!({"bounds":[t, t + SLOT],"dimension":"domain"});
        let mut ledger = Ledger::open(&root, t);
        let old = json!({"days":7, "details":true});
        assert_eq!(ledger.configure(t, &old)?, true);
        assert_eq!(ledger.report(&query)?["settingsPatch"], true);
        assert_eq!(ledger.configure(t, &json!({"expected":old,"details":false}))?, true);
        assert_eq!(ledger.configure(t, &json!({"expected":old,"days":31}))?, false);
        ledger.tick(t, &usage(384, 0));
        ledger.attribute(t, &json!({"metadata":{"host":"example.org"}}), 384);
        assert!(!ledger.enabled());
        let current = json!({"days":7, "details":false});
        assert_eq!(ledger.configure(t, &json!({"expected":current,"days":31}))?, true);
        assert_eq!(ledger.configure(t, &json!({"expected":current,"days":14}))?, false);
        assert_eq!(ledger.configure(t, &json!({"expected":current,"clear":true}))?, false);
        assert!(ledger.configure(t, &json!({"days":1})).is_err());
        assert!(ledger.configure(t, &json!({"expected":{},"days":14})).is_err());
        drop(ledger);
        let mut ledger = Ledger::open(&root, t);
        let report = ledger.report(&query)?;
        assert_eq!(report["days"], 31);
        assert_eq!(report["details"], false);
        assert_eq!(report["up"], 384);
        assert!(!fs::read_to_string(ledger.path.join("20.json"))?.contains("example.org"));
        assert_eq!(ledger.configure(t, &json!({"expected":report,"clear":true}))?, true);
        assert_eq!(ledger.report(&query)?["up"], 0);
        drop(ledger);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn rollback_restart_hides_then_restores_slots_in_the_same_and_next_day() -> Result<()> {
        let later = 10 * DAY + 2 * SLOT;
        for earlier in [10 * DAY, 10 * DAY - SLOT] {
            let root = std::env::temp_dir().join(format!("fc-restart-{earlier}-{}", std::process::id()));
            let query = json!({"dimension":"domain","bounds":[earlier, later + 2 * SLOT]});
            let mut ledger = Ledger::open(&root, later);
            ledger.configure(later, &json!({"days":7,"details":true}))?;
            ledger.tick(later, &usage(40, 0));
            ledger.attribute(later, &json!({"metadata":{"host":"example.org"}}), 40);
            drop(ledger);
            let mut ledger = Ledger::open(&root, earlier);
            ledger.tick(earlier, &usage(100, 0));
            ledger.flush();
            let hidden = ledger.report(&query)?;
            assert_eq!(hidden["up"], 100);
            assert_eq!(hidden["last"], earlier);
            assert_eq!(hidden["leaders"], json!([]));
            ledger.tick(later + SLOT, &usage(100, 0));
            assert_eq!(ledger.report(&query)?["up"], 140);
            drop(ledger);
            let report = Ledger::open(&root, later + SLOT).report(&query)?;
            assert_eq!(report["up"], 140);
            assert_eq!(report["leaders"][0]["name"], "example.org");
            assert_eq!(report["storageError"], false);
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }

    #[test]
    fn damaged_settings_suspend_expiry_and_recovery_scrubs_all_names() -> Result<()> {
        let t = 50 * DAY;
        let bad = ["{", r#"{"days":0,"details":true}"#, r#"{"days":7,"details":"true"}"#];
        for (index, contents) in bad.into_iter().enumerate() {
            let root = std::env::temp_dir().join(format!("fc-damaged-{index}-{}", std::process::id()));
            let query = json!({"dimension":"domain","bounds":[t,t + DAY,t + 2 * DAY]});
            let mut ledger = Ledger::open(&root, t - 10 * DAY);
            assert_eq!(ledger.report(&query)?["storageError"], false);
            ledger.configure(t - 10 * DAY, &json!({"days":31,"details":true}))?;
            for (time, bytes) in [(t - 10 * DAY, 100), (t, 200), (t + DAY, 300)] {
                ledger.tick(time, &usage(bytes, 0));
                ledger.attribute(time, &json!({"metadata":{"host":"example.org"}}), 100);
            }
            let dir = ledger.path.clone();
            drop(ledger);
            fs::write(dir.join("settings"), contents)?;
            fs::write(dir.join("5.corrupt-0"), "example.org")?;
            fs::write(dir.join("6.json"), "[]")?;
            let mut ledger = Ledger::open(&root, t);
            ledger.tick(t + SLOT, &usage(10, 0));
            ledger.flush();
            let report = ledger.report(&query)?;
            assert_eq!(report["storageError"], true);
            assert_eq!(report["settingsError"], true);
            assert_eq!(report["details"], false);
            assert_eq!(report["leaders"], json!([]));
            for name in ["5.corrupt-0", "6.json", "40.json", "50.json", "51.json"] {
                assert!(dir.join(name).exists());
            }
            assert!(fs::read_to_string(dir.join("50.json"))?.contains("example.org"));
            fs::write(dir.join("51.corrupt-1"), "example.org")?;
            let repair = match index {
                0 => json!({"days":31,"details":false}),
                1 => json!({"expected":report,"details":false}),
                _ => json!({"expected":report,"details":true}),
            };
            assert_eq!(ledger.configure(t + SLOT, &repair)?, true);
            assert_eq!(ledger.report(&query)?["storageError"], false);
            assert!(!dir.join("5.corrupt-0").exists());
            assert!(!dir.join("51.corrupt-1").exists());
            assert!(!dir.join("6.json").exists());
            for name in ["40.json", "50.json", "51.json"] {
                assert!(!fs::read_to_string(dir.join(name))?.contains("example.org"));
            }
            ledger.configure(t + SLOT, &json!({"days":31,"details":true}))?;
            drop(ledger);
            let report = Ledger::open(&root, t + DAY).report(&query)?;
            assert_eq!(report["up"], 210);
            assert_eq!(report["leaders"], json!([]));
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }

    #[test]
    fn clock_rollback_flushes_both_days_and_clear_includes_future_files() -> Result<()> {
        let root = std::env::temp_dir().join(format!("fc-clock-{}", std::process::id()));
        let later = 10 * DAY + SLOT;
        let earlier = later - 2 * SLOT;
        let query = json!({"dimension":"domain","bounds":[earlier,earlier+3600]});
        let mut ledger = Ledger::open(&root, later);
        ledger.configure(later, &json!({"days":7,"details":true}))?;
        ledger.tick(later, &usage(40, 0));
        ledger.attribute(later, &json!({"metadata":{"host":"example.org"}}), 40);
        ledger.tick(earlier, &usage(140, 0));
        ledger.flush();
        drop(ledger);
        let check = Ledger::open(&root, later);
        assert_eq!(check.report(&query)?["up"], 140);
        drop(check);
        let mut ledger = Ledger::open(&root, earlier);
        ledger.configure(earlier, &json!({"days":7,"details":false}))?;
        ledger.configure(earlier, &json!({"days":7,"details":true}))?;
        drop(ledger);
        let mut check = Ledger::open(&root, later);
        assert_eq!(check.report(&query)?["up"], 140);
        assert_eq!(check.report(&query)?["leaders"], json!([]));
        check.attribute(later, &json!({"metadata":{"host":"example.org"}}), 40);
        drop(check);
        let mut ledger = Ledger::open(&root, earlier);
        let extra = ledger.path.join("other.json");
        fs::write(&extra, "keep")?;
        ledger.configure(earlier, &json!({"days":7,"details":true,"clear":true}))?;
        drop(ledger);
        let report = Ledger::open(&root, later).report(&query)?;
        assert_eq!(report["up"], 0);
        assert_eq!(report["leaders"], json!([]));
        assert!(extra.exists());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn local_midnight_repeated_small_samples_and_corrupt_days() -> Result<()> {
        let root = std::env::temp_dir().join(format!("fc-local-{}", std::process::id()));
        let start = 10 * DAY - 8 * 3600;
        let mut ledger = Ledger::open(&root, start);
        ledger.configure(start, &json!({"days":1,"details":true}))?;
        ledger.tick(start, &usage(24_000, 6_000));
        for i in 0..24 {
            ledger.attribute(start, &json!({"metadata":{"host":i.to_string()}}), 1000);
        }
        for _ in 0..60 {
            ledger.attribute(start, &json!({"metadata":{"host":"frequent"}}), 100);
        }
        ledger.tick(10 * DAY, &usage(24_000, 6_000));
        let query = json!({"dimension":"domain","bounds":[start,10*DAY,11*DAY]});
        let report = ledger.report(&query)?;
        assert_eq!(report["leaders"][0], json!({"name":"frequent","bytes":6000}));
        assert_eq!(report["rows"][0]["total"], 30000);
        assert_eq!(report["rows"][1]["recorded"], true);
        drop(ledger);
        let dir = root.join("traffic-v1");
        fs::write(dir.join("9.json"), b"{")?;
        let mut ledger = Ledger::open(&root, 10 * DAY + 1);
        let report = ledger.report(&query)?;
        assert_eq!(report["rows"][0]["damaged"], true);
        assert_eq!(report["rows"][0]["recorded"], false);
        assert_eq!(fs::read(dir.join("9.corrupt-0"))?, b"{");
        ledger.configure(10 * DAY + 1, &json!({"days":1,"details":false,"clear":true}))?;
        assert!(!dir.join("9.corrupt-0").exists());
        drop(ledger);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn slots_survive_restart_and_never_reveal_unrecorded_names() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "funclash-usage-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed()?.as_nanos()
        ));
        let start = DAY * 5;
        let entry = json!({"metadata":{"process":"editor","host":"private.example","processPath":"/secret"},"chains":["A","B","C"]});
        let mut query = json!({"dimension":"domain","bounds":[start-3600,start,start+3600]});
        let mut ledger = Ledger::open(&root, start - 800);
        ledger.tick(start - 800, &usage(20, 40));
        ledger.attribute(start - 800, &entry, 60);
        assert!(!ledger.report(&query)?.to_string().contains("private"));
        ledger.configure(start, &json!({"days":7,"details":true}))?;
        ledger.tick(start, &usage(24, 60));
        ledger.attribute(start, &entry, 22);
        drop(ledger);
        let mut ledger = Ledger::open(&root, start + 61);
        ledger.tick(start + 61, &usage(4, 2));
        ledger.tick(start + 62, &usage(1, 0));
        let report = ledger.report(&query)?;
        assert_eq!(report["rows"][0]["total"], 60);
        assert_eq!(report["rows"][1]["total"], 31);
        assert_eq!(report["proxy"], 62);
        assert_eq!(report["direct"], 29);
        assert_eq!(report["unknown"], 69);
        query["focus"] = json!(start);
        for (dim, name) in DIMS
            .into_iter()
            .zip(["editor", "private.example", "A", "C"])
        {
            query["dimension"] = json!(dim);
            let r = ledger.report(&query)?;
            assert_eq!(r["leaders"][0]["name"], name);
            assert_eq!(r["unknown"], 9);
        }
        ledger.configure(start, &json!({"details":false,"days":1}))?;
        drop(ledger);
        let dir = root.join("traffic-v1");
        assert!(dir.join("4.json").exists());
        assert!(!fs::read_to_string(dir.join("5.json"))?.contains("private.example"));
        let mut ledger = Ledger::open(&root, start + 70);
        ledger.configure(start, &json!({"details":false,"days":1,"clear":true}))?;
        assert_eq!(ledger.report(&query)?["direct"], 0);
        query["bounds"] = json!([2, 1]);
        assert!(ledger.report(&query).is_err());
        drop(ledger);
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
