use crate::archive::{invalid, path};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::digest::{Context, SHA256};
use rusqlite::{Connection, Error, Result};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub fn preview(db: &Connection, args: &Value) -> Result<Value> {
    let mut ids = HashSet::new();
    let mut labels = HashSet::new();
    let mut urls = HashSet::new();
    let mut stmt = db.prepare("SELECT id,label,url FROM profiles")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        ids.insert(row.get::<_, i64>(0)?);
        labels.insert(row.get::<_, String>(1)?.trim().to_owned());
        urls.insert(row.get::<_, String>(2)?);
    }
    let items = args["profiles"].as_array().ok_or(Error::InvalidQuery)?;
    if !args["subscriptions"].as_bool().unwrap_or(false) {
        let incoming: HashSet<_> = items.iter().filter_map(|v| v["id"].as_i64()).collect();
        let shared = incoming.intersection(&ids).count();
        return Ok(
            json!({"added":incoming.len()-shared,"replaced":shared,"local":ids.len()-shared}),
        );
    }
    let staging = path(args, "staging").map_err(|_| Error::InvalidQuery)?;
    let home = path(args, "home").map_err(|_| Error::InvalidQuery)?;
    let mut skipped = vec![];
    let mut conflicts = vec![];
    let mut added = vec![];
    let mut profiles = vec![];
    for (i, row) in items.iter().enumerate() {
        let id = row["id"].as_i64().ok_or(Error::InvalidQuery)?;
        let url = row["url"].as_str().unwrap_or_default();
        let label = row["label"].as_str().unwrap_or_default().trim();
        let file = format!("profiles/{id}.yaml");
        if row["type"] != "url"
            || row["extendType"] != "standard"
            || row["ageSecretKey"].as_str().is_some_and(|s| !s.is_empty())
            || !url::Url::parse(url).is_ok_and(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.host().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
            })
            || !staging.join(&file).is_file()
        {
            skipped.push(i + 1);
        } else if ids.contains(&id)
            || urls.contains(url)
            || (!label.is_empty() && labels.contains(label))
            || home.join(file).try_exists().unwrap_or(true)
        {
            conflicts.push(i + 1);
        } else {
            added.push(i + 1);
            profiles.push(
                json!({"id":id,"label":label,"url":url,"type":"url","autoUpdate":false,
                "autoUpdateDurationMillis":86400000,"selectedMap":row["selectedMap"],"unfoldSet":[],
                "extendType":"standard","lastUpdateDate":row["lastUpdateDate"],"order":ids.len()}),
            );
            ids.insert(id);
            labels.insert(label.to_owned());
            urls.insert(url.to_owned());
        }
    }
    Ok(json!({"added":added,"skipped":skipped,"conflicts":conflicts,"rows":profiles}))
}

type Replacement = (String, bool, Option<String>);

#[derive(Default)]
pub struct Replacements {
    dir: Option<PathBuf>,
    files: Vec<Replacement>,
    installed: bool,
}

fn journal(db: &Connection) -> Option<PathBuf> {
    let path = Path::new(db.path()?);
    let file = path.file_name()?.to_str()?;
    Some(path.parent()?.canonicalize().ok()?.join(format!(".{file}.recovery")))
}

fn private_dirs() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn destination(home: &Path, name: &str) -> io::Result<PathBuf> {
    if !name.contains('/') || !crate::archive::allowed(name) {
        return Err(invalid());
    }
    let dest = home.join(name);
    let parent = dest.parent().ok_or_else(invalid)?;
    if parent.canonicalize()? != parent {
        return Err(invalid());
    }
    Ok(dest)
}

fn copy_digest(mut input: impl Read, mut output: impl Write) -> io::Result<String> {
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 16384];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(STANDARD.encode(hash.finish()));
        }
        hash.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
    }
}

fn undo(dir: &Path, files: &[Replacement]) -> io::Result<()> {
    let root = dir.parent().ok_or_else(invalid)?;
    let home = root.parent().ok_or_else(invalid)?;
    let token = dir.file_name().and_then(|s| s.to_str()).ok_or_else(invalid)?;
    for (i, (name, previous, expected)) in files.iter().enumerate().rev() {
        let old = dir.join(format!("{i}.old"));
        if dir.join(format!("{i}.new")).try_exists()? || (*previous && !old.try_exists()?) {
            continue;
        }
        let dest = destination(home, name)?;
        if *previous && !old.symlink_metadata()?.is_file() {
            return Err(invalid());
        }
        match dest.symlink_metadata() {
            Ok(meta) if meta.is_file() => {
                let digest = copy_digest(File::open(&dest)?, io::sink())?;
                if expected.as_ref() != Some(&digest) {
                    let conflicts = root.with_extension(format!("conflict-{token}"));
                    let parent = conflicts.join(name);
                    let parent = parent.parent().ok_or_else(invalid)?;
                    private_dirs().recursive(true).create(parent)?;
                    let conflict = destination(&conflicts, name)?;
                    if conflict.try_exists()? {
                        return Err(invalid());
                    }
                    fs::rename(&dest, conflict)?;
                    sync_dir(parent)?;
                    sync_dir(&conflicts)?;
                    sync_dir(home)?;
                } else if !previous {
                    fs::remove_file(&dest)?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(invalid()),
        }
        if *previous {
            fs::rename(old, &dest)?;
        }
        sync_dir(dest.parent().unwrap())?;
    }
    Ok(())
}

fn read_plan(path: &Path) -> io::Result<Vec<Replacement>> {
    let data = fs::read(path)?;
    if let Ok(files) = serde_json::from_slice(&data) {
        return Ok(files);
    }
    let legacy: Vec<(String, bool)> = serde_json::from_slice(&data)?;
    Ok(legacy.into_iter().map(|(name, old)| (name, old, None)).collect())
}

pub fn recover(db: &Connection) -> Result<()> {
    let Some(root) = journal(db) else { return Ok(()) };
    let invalid = |_| Error::InvalidQuery;
    if !root.try_exists().map_err(invalid)? {
        return Ok(());
    }
    if !root.symlink_metadata().map_err(invalid)?.is_dir() {
        return Err(Error::InvalidQuery);
    }
    let committed: Option<String> = db.query_row("SELECT max(token) FROM file_commit", [], |r| r.get(0))?;
    for entry in fs::read_dir(&root).map_err(invalid)? {
        let entry = entry.map_err(invalid)?;
        let dir = entry.path();
        let token = entry.file_name().into_string().map_err(|_| Error::InvalidQuery)?;
        if token.parse::<u128>().is_err() || !entry.file_type().map_err(invalid)?.is_dir() {
            return Err(Error::InvalidQuery);
        }
        let plan = dir.join("plan");
        if committed.as_ref() != Some(&token) && plan.try_exists().map_err(invalid)? {
            let files = read_plan(&plan).map_err(invalid)?;
            undo(&dir, &files).map_err(invalid)?;
            fs::remove_file(plan).map_err(invalid)?;
            sync_dir(&dir).map_err(invalid)?;
        }
        fs::remove_dir_all(dir).map_err(invalid)?;
    }
    Ok(())
}

impl Replacements {
    pub fn apply(&mut self, db: &Connection, request: &Value) -> io::Result<()> {
        if request["staging"].is_null() {
            return Ok(());
        }
        let staging = path(request, "staging")?.canonicalize()?;
        let home = path(request, "home")?.canonicalize()?;
        let importing = request["op"] == "import";
        let keys: &[&str] = if importing {
            &["rows"]
        } else {
            &["profiles", "scripts", "clash_providers"]
        };
        let mut owned = db.prepare("SELECT 1 FROM profiles WHERE id=? AND type!='custom'")
            .map_err(|_| invalid())?;
        let mut names = HashSet::new();
        for &key in keys {
            for item in request[key].as_array().ok_or_else(invalid)? {
                let id = item["id"].as_i64().ok_or_else(invalid)?;
                let name = match key {
                    "scripts" => format!("scripts/{id}.js"),
                    "clash_providers" if item["url"] == "" => format!(
                        "providers/rules/{}",
                        funclash_profile::digest(format!("{id}@").as_bytes())
                    ),
                    "clash_providers" => continue,
                    _ => format!("profiles/{id}.yaml"),
                };
                if !names.insert(name.clone()) {
                    continue;
                }
                let adding = importing || (key == "profiles" && !owned.exists([id]).map_err(|_| invalid())?);
                if key == "profiles" && !staging.join(&name).try_exists()? {
                    match item["type"].as_str() {
                        Some("url") if home.join(&name).try_exists()? => {
                            if adding || !destination(&home, &name)?.symlink_metadata()?.is_file() {
                                return Err(invalid());
                            }
                            self.files.push((name, true, None));
                        }
                        Some("url" | "custom") => {}
                        _ => return Err(invalid()),
                    }
                } else {
                    self.copy(&staging, &home, &name, adding)?;
                }
            }
        }
        Ok(())
    }

    fn copy(&mut self, staging: &Path, home: &Path, name: &str, importing: bool) -> io::Result<()> {
        let source = staging.join(name);
        if !fs::symlink_metadata(&source)?.is_file() || !source.canonicalize()?.starts_with(staging)
        {
            return Err(invalid());
        }
        self.install(&source, home, name, importing)
    }

    pub fn install_subscription(&mut self, args: &Value) -> io::Result<()> {
        let id = args["profile"]["id"].as_i64().ok_or_else(invalid)?;
        let source = path(args, "staged")?;
        if !fs::symlink_metadata(source)?.is_file() {
            return Err(invalid());
        }
        self.install(
            source,
            &path(args, "home")?.canonicalize()?,
            &format!("profiles/{id}.yaml"),
            args["previous"].is_null(),
        )
    }

    pub fn add_content(&mut self, home: &Path, name: &str, content: &str) -> io::Result<()> {
        self.stage(home, name, true, content.as_bytes())
    }

    fn install(&mut self, source: &Path, home: &Path, name: &str, importing: bool) -> io::Result<()> {
        self.stage(home, name, importing, File::open(source)?)
    }

    pub fn begin(db: &Connection) -> Result<Self> {
        recover(db)?;
        let root = journal(db).ok_or(Error::InvalidQuery)?;
        let token = rand::random::<u128>().to_string();
        db.execute("INSERT OR REPLACE INTO file_commit VALUES(1,?)", [&token])?;
        let dir = root.join(token);
        let mut builder = private_dirs();
        builder.recursive(true).create(&root).and_then(|_| builder.recursive(false).create(&dir))
            .map_err(|_| Error::InvalidQuery)?;
        Ok(Self { dir: Some(dir), files: Vec::new(), installed: false })
    }

    fn stage(&mut self, home: &Path, name: &str, importing: bool, input: impl Read) -> io::Result<()> {
        let dir = self.dir.as_ref().ok_or_else(invalid)?;
        let home = home.canonicalize()?;
        let home = home.as_path();
        if dir.parent().and_then(Path::parent) != Some(home) {
            return Err(invalid());
        }
        fs::create_dir_all(home.join(name).parent().ok_or_else(invalid)?)?;
        let dest = destination(home, name)?;
        let i = self.files.len();
        let previous = match fs::symlink_metadata(&dest) {
            Ok(meta) if meta.is_file() && !importing => {
                let old = dir.join(format!("{i}.old"));
                if fs::hard_link(&dest, &old).is_err() {
                    fs::copy(&dest, &old)?;
                    File::open(old)?.sync_all()?;
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            _ => return Err(invalid()),
        };
        let mut output = File::create_new(dir.join(format!("{i}.new")))?;
        let digest = copy_digest(input, &mut output)?;
        output.sync_all()?;
        self.files.push((name.to_owned(), previous, Some(digest)));
        Ok(())
    }

    pub fn publish(&mut self) -> io::Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let root = dir.parent().ok_or_else(invalid)?;
        let home = root.parent().ok_or_else(invalid)?;
        let mut plan = File::create_new(dir.join("draft"))?;
        plan.write_all(&serde_json::to_vec(&self.files)?)?;
        plan.sync_all()?;
        drop(plan);
        fs::rename(dir.join("draft"), dir.join("plan"))?;
        sync_dir(dir)?;
        sync_dir(root)?;
        sync_dir(home)?;
        self.installed = true;
        for (i, (name, previous, digest)) in self.files.iter().enumerate() {
            let dest = destination(home, name)?;
            let new = dir.join(format!("{i}.new"));
            if !*previous && dest.try_exists()? {
                return Err(invalid());
            }
            if digest.is_none() {
                fs::rename(&dest, dir.join(format!("{i}.old")))?;
            } else {
                fs::rename(new, &dest)?;
            }
            sync_dir(dir)?;
            sync_dir(dest.parent().unwrap())?;
        }
        Ok(())
    }

    pub fn commit(mut self) {
        self.installed = false;
    }
}

impl Drop for Replacements {
    fn drop(&mut self) {
        let Some(dir) = &self.dir else { return };
        if self.installed {
            if undo(dir, &self.files).is_err() || fs::remove_file(dir.join("plan")).is_err() {
                return;
            }
        }
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(db: &mut Connection) {
        crate::migration::migrate(db).unwrap();
        db.execute_batch("INSERT INTO profiles(id,type,label,url,extend_type,auto_update_duration_millis,auto_update,selected_map,unfold_set)
            SELECT value,'url','sub','https://example.org','standard',86400000,1,'{}','[]' FROM json_each('[1,2,3]')").unwrap();
    }

    #[test]
    fn interrupted_restore_keeps_later_edits_outside_managed_files() {
        let home = std::env::temp_dir().join(format!("fc-edits-{}", rand::random::<u64>()));
        let path = home.join("database.sqlite");
        let stage = home.join("staging");
        fs::create_dir_all(stage.join("profiles")).unwrap();
        fs::create_dir(home.join("profiles")).unwrap();
        for id in [1, 2] {
            fs::write(stage.join(format!("profiles/{id}.yaml")), "new").unwrap();
        }
        for id in [1, 3] {
            fs::write(home.join(format!("profiles/{id}.yaml")), "old").unwrap();
        }
        let mut db = Connection::open(&path).unwrap();
        seed(&mut db);
        let tx = db.transaction().unwrap();
        let mut files = Replacements::begin(&tx).unwrap();
        files.apply(&tx, &json!({"op":"restore","home":home,"staging":stage,
            "profiles":[{"id":1},{"id":2},{"id":3,"type":"url"}],"scripts":[],"clash_providers":[]})).unwrap();
        files.publish().unwrap();
        let dir = files.dir.as_ref().unwrap();
        let token = dir.file_name().unwrap().to_str().unwrap();
        let conflicts = home.join(format!(".database.sqlite.conflict-{token}"));
        std::mem::forget(files);
        tx.rollback().unwrap();
        drop(db);
        for id in 1..=3 {
            fs::write(home.join("edit"), format!("edited {id}")).unwrap();
            fs::rename(home.join("edit"), home.join(format!("profiles/{id}.yaml"))).unwrap();
        }
        drop(crate::Store::open(path.to_str().unwrap()).unwrap());
        for id in 1..=3 {
            let name = format!("profiles/{id}.yaml");
            assert_eq!(fs::read_to_string(conflicts.join(&name)).unwrap(), format!("edited {id}"));
            if id == 2 {
                assert!(!home.join(name).exists());
            } else {
                assert_eq!(fs::read_to_string(home.join(name)).unwrap(), "old");
            }
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn undo_only_published_files_and_remove_missing_url_payloads() {
        let home = std::env::temp_dir().join(format!("fc-plan-{}", rand::random::<u64>()));
        let stage = home.join("staging");
        fs::create_dir_all(stage.join("profiles")).unwrap();
        fs::create_dir(home.join("profiles")).unwrap();
        let first = home.join("profiles/1.yaml");
        let second = home.join("profiles/2.yaml");
        let path = home.join("database.sqlite");
        let mut db = Connection::open(&path).unwrap();
        seed(&mut db);
        let mut req = json!({"op":"restore","home":home,"staging":stage,
            "profiles":[{"id":1},{"id":2,"type":"url"}],"scripts":[],"clash_providers":[]});
        for id in [1, 2] {
            fs::write(stage.join(format!("profiles/{id}.yaml")), "new").unwrap();
        }
        for crash in [false, true] {
            fs::write(&second, "old").unwrap();
            let tx = db.transaction().unwrap();
            let mut files = Replacements::begin(&tx).unwrap();
            files.apply(&tx, &req).unwrap();
            fs::write(&first, "conflict").unwrap();
            fs::write(home.join("edit"), "external").unwrap();
            fs::rename(home.join("edit"), &second).unwrap();
            assert!(files.publish().is_err());
            if crash { std::mem::forget(files); } else { drop(files); }
            tx.rollback().unwrap();
            crate::migration::migrate(&mut db).unwrap();
            assert_eq!(fs::read_to_string(&second).unwrap(), "external");
            fs::remove_file(&first).unwrap();
        }
        fs::remove_file(stage.join("profiles/2.yaml")).unwrap();
        req["profiles"] = json!([{"id":2,"type":"url"}]);
        for commit in [false, true] {
            let tx = db.transaction().unwrap();
            let mut files = Replacements::begin(&tx).unwrap();
            files.apply(&tx, &req).unwrap();
            files.publish().unwrap();
            assert!(!second.exists());
            std::mem::forget(files);
            if commit { tx.commit().unwrap(); } else { tx.rollback().unwrap(); }
            crate::migration::migrate(&mut db).unwrap();
            assert_eq!(second.exists(), !commit);
        }
        drop(db);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn mid_restore_failures_undo_additions_and_replacements() {
        let home = std::env::temp_dir().join(format!("fc-recovery-{}", std::process::id()));
        let stage = home.join("staging");
        fs::create_dir(&home).unwrap();
        fs::create_dir_all(stage.join("profiles")).unwrap();
        fs::create_dir(home.join("profiles")).unwrap();
        fs::write(home.join("profiles/1.yaml"), "old").unwrap();
        fs::create_dir(home.join("profiles/3.yaml")).unwrap();
        for i in 1..=3 {
            fs::write(stage.join(format!("profiles/{i}.yaml")), "new").unwrap()
        }
        let req = json!({"op":"restore","home":home,"staging":stage,"profiles":[{"id":1},{"id":2},{"id":3}],"scripts":[],"clash_providers":[]});
        let mut db = Connection::open(home.join("database.sqlite")).unwrap();
        seed(&mut db);
        let tx = db.transaction().unwrap();
        assert!(Replacements::begin(&tx).unwrap().apply(&tx, &req).is_err());
        tx.rollback().unwrap();
        assert_eq!(
            fs::read_to_string(home.join("profiles/1.yaml")).unwrap(),
            "old"
        );
        assert!(!home.join("profiles/2.yaml").exists());
        fs::remove_dir(home.join("profiles/3.yaml")).unwrap();
        for committed in [false, true] {
            let tx = db.transaction().unwrap();
            let mut files = Replacements::begin(&tx).unwrap();
            files.apply(&tx, &req).unwrap();
            files.publish().unwrap();
            std::mem::forget(files);
            if committed { tx.commit().unwrap(); } else { tx.rollback().unwrap(); }
            drop(db);
            db = Connection::open(home.join("database.sqlite")).unwrap();
            crate::migration::migrate(&mut db).unwrap();
            assert_eq!(fs::read_to_string(home.join("profiles/1.yaml")).unwrap(), if committed {"new"} else {"old"});
            assert_eq!(home.join("profiles/2.yaml").exists(), committed);
        }
        drop(db);
        fs::remove_dir_all(home).unwrap();
    }
}
