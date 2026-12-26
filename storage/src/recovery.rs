use crate::archive::{invalid, path};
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

#[derive(Default)]
pub struct Replacements {
    dir: Option<PathBuf>,
    files: Vec<(String, bool)>,
    removals: HashSet<usize>,
    installed: bool,
}

fn journal(db: &Connection) -> Option<PathBuf> {
    let path = Path::new(db.path()?);
    let file = path.file_name()?.to_str()?;
    Some(path.parent()?.canonicalize().ok()?.join(format!(".{file}.recovery")))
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

fn undo(dir: &Path, files: &[(String, bool)]) -> io::Result<()> {
    let home = dir.parent().and_then(Path::parent).ok_or_else(invalid)?;
    for (i, (name, previous)) in files.iter().enumerate().rev() {
        if dir.join(format!("{i}.new")).try_exists()? {
            continue;
        }
        let dest = destination(home, name)?;
        let old = dir.join(format!("{i}.old"));
        if *previous {
            if old.try_exists()? {
                if !old.symlink_metadata()?.is_file() {
                    return Err(invalid());
                }
                fs::rename(old, &dest)?;
            }
        } else if dest.try_exists()? {
            fs::remove_file(&dest)?;
        }
        sync_dir(dest.parent().unwrap())?;
    }
    Ok(())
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
            let files: Vec<(String, bool)> = serde_json::from_reader(File::open(&plan).map_err(invalid)?)
                .map_err(|_| Error::InvalidQuery)?;
            undo(&dir, &files).map_err(invalid)?;
            fs::remove_file(plan).map_err(invalid)?;
            sync_dir(&dir).map_err(invalid)?;
        }
        fs::remove_dir_all(dir).map_err(invalid)?;
    }
    Ok(())
}

impl Replacements {
    pub fn apply(&mut self, request: &Value) -> io::Result<()> {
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
                if names.insert(name.clone()) {
                    if !importing && key == "profiles" && item["type"] == "url"
                        && !staging.join(&name).try_exists()? && home.join(&name).try_exists()?
                    {
                        if !destination(&home, &name)?.symlink_metadata()?.is_file() {
                            return Err(invalid());
                        }
                        self.removals.insert(self.files.len());
                        self.files.push((name, true));
                    } else {
                        self.copy(&staging, &home, &name, importing)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn copy(&mut self, staging: &Path, home: &Path, name: &str, importing: bool) -> io::Result<()> {
        let source = staging.join(name);
        if !importing && !source.try_exists()? {
            return Ok(());
        }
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
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&root).and_then(|_| builder.recursive(false).create(&dir))
            .map_err(|_| Error::InvalidQuery)?;
        Ok(Self { dir: Some(dir), files: Vec::new(), removals: HashSet::new(), installed: false })
    }

    fn stage(&mut self, home: &Path, name: &str, importing: bool, mut input: impl Read) -> io::Result<()> {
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
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        self.files.push((name.to_owned(), previous));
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
        for (i, (name, previous)) in self.files.iter().enumerate() {
            let dest = destination(home, name)?;
            let new = dir.join(format!("{i}.new"));
            if !*previous && dest.try_exists()? {
                return Err(invalid());
            }
            if self.removals.contains(&i) {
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
        crate::migration::migrate(&mut db).unwrap();
        let mut req = json!({"op":"restore","home":home,"staging":stage,
            "profiles":[{"id":1},{"id":2,"type":"url"}],"scripts":[],"clash_providers":[]});
        for id in [1, 2] {
            fs::write(stage.join(format!("profiles/{id}.yaml")), "new").unwrap();
        }
        for crash in [false, true] {
            fs::write(&second, "old").unwrap();
            let tx = db.transaction().unwrap();
            let mut files = Replacements::begin(&tx).unwrap();
            files.apply(&req).unwrap();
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
            files.apply(&req).unwrap();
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
        crate::migration::migrate(&mut db).unwrap();
        let tx = db.transaction().unwrap();
        assert!(Replacements::begin(&tx).unwrap().apply(&req).is_err());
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
            files.apply(&req).unwrap();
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
