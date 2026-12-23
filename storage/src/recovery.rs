use crate::archive::{invalid, path};
use rusqlite::{Connection, Error, Result};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs::{self, File},
    io,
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
pub struct Replacements(Vec<(PathBuf, Option<PathBuf>)>);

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
                    self.copy(&staging, &home, &name, importing)?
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
        use std::io::Write;
        let home = home.canonicalize()?;
        let dest = home.join(name);
        let parent = dest.parent().ok_or_else(invalid)?;
        fs::create_dir_all(parent)?;
        if parent.canonicalize()? != parent {
            return Err(invalid());
        }
        let mut file = File::create_new(&dest)?;
        self.0.push((dest, None));
        file.write_all(content.as_bytes())?;
        file.sync_all()
    }

    fn install(
        &mut self,
        source: &Path,
        home: &Path,
        name: &str,
        importing: bool,
    ) -> io::Result<()> {
        let dest = home.join(name);
        let parent = dest.parent().ok_or_else(invalid)?;
        fs::create_dir_all(parent)?;
        if !parent.canonicalize()?.starts_with(home) {
            return Err(invalid());
        }
        let original = match fs::symlink_metadata(&dest) {
            Ok(meta) if meta.is_file() && !importing => {
                let backup = dest.with_extension("funclash-rollback");
                if fs::symlink_metadata(&backup).is_ok() {
                    return Err(invalid());
                }
                fs::rename(&dest, &backup)?;
                Some(backup)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(invalid()),
        };
        let mut output = match File::create_new(&dest) {
            Ok(file) => file,
            Err(e) => {
                if let Some(original) = original {
                    fs::rename(original, dest)?
                }
                return Err(e);
            }
        };
        self.0.push((dest, original));
        io::copy(&mut File::open(source)?, &mut output)?;
        output.sync_all()
    }

    pub fn commit(mut self) {
        for (_, backup) in self.0.drain(..) {
            if let Some(file) = backup {
                let _ = fs::remove_file(file);
            }
        }
    }
}

impl Drop for Replacements {
    fn drop(&mut self) {
        for (dest, original) in self.0.drain(..).rev() {
            if let Some(path) = original {
                let _ = fs::rename(path, dest);
            } else {
                let _ = fs::remove_file(dest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(Replacements::default().apply(&req).is_err());
        assert_eq!(
            fs::read_to_string(home.join("profiles/1.yaml")).unwrap(),
            "old"
        );
        assert!(!home.join("profiles/2.yaml").exists());
        fs::remove_dir_all(home).unwrap();
    }
}
