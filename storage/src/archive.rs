use crate::{migration, Store};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

const CONFIG: &str = "config.json";
const DB: &str = "database.sqlite";
const MAX_CONFIG: u64 = 32 << 20;
const MAX_TOTAL: u64 = 2 << 30;
const MAX_ENTRIES: usize = 65536;

pub(crate) fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(crate) fn path<'a>(input: &'a Value, key: &str) -> io::Result<&'a Path> {
    input[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(Path::new)
        .ok_or_else(invalid)
}

fn local_files(db: &Connection) -> io::Result<Vec<(String, bool)>> {
    let mut paths = Vec::new();
    for sql in [
        "SELECT 'profiles/'||id||'.yaml',type='file' FROM profiles",
        "SELECT 'scripts/'||id||'.js',1 FROM scripts",
        "SELECT id||'@',1 FROM clash_providers WHERE kind='rule' AND url=''",
    ] {
        let mut stmt = db.prepare(sql).map_err(|_| invalid())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))
            .map_err(|_| invalid())?;
        for row in rows {
            let (mut file, required) = row.map_err(|_| invalid())?;
            if file.ends_with('@') {
                file = format!(
                    "providers/rules/{}",
                    funclash_profile::digest(file.as_bytes())
                )
            }
            paths.push((file, required))
        }
    }
    Ok(paths)
}

fn file_revision(db: &Connection) -> io::Result<Option<String>> {
    db.query_row("SELECT max(token) FROM file_commit", [], |row| row.get(0))
        .map_err(|_| invalid())
}

fn write(input: &Value) -> io::Result<()> {
    let snapshot = path(input, "snapshot")?;
    let dest = path(input, "archive")?;
    let home = path(input, "home")?;
    let mut config = input["config"].as_object().ok_or_else(invalid)?.clone();
    config.remove("davProps");
    config.remove("dav");
    let config = serde_json::to_vec(&config)?;
    if config.len() as u64 > MAX_CONFIG || !snapshot.is_file() {
        return Err(invalid());
    }
    let store = Store::open(snapshot.to_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let db = store.0.lock().map_err(|_| invalid())?;
    let mut entries = local_files(&db)?;
    let revision = file_revision(&db)?;
    drop(db);
    drop(store);
    entries.push((DB.into(), true));
    if entries.len() + 1 > MAX_ENTRIES {
        return Err(invalid());
    }
    fs::create_dir_all(dest.parent().ok_or_else(invalid)?)?;
    let file = File::create_new(dest)?;
    let result = (|| -> io::Result<()> {
        let mut writer = ZipWriter::new(file);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o600);
        writer.start_file(CONFIG, options)?;
        writer.write_all(&config)?;
        let mut remaining = MAX_TOTAL - config.len() as u64;
        for (name, required) in entries {
            let source = if name == DB {
                snapshot.to_owned()
            } else {
                home.join(&name)
            };
            match fs::symlink_metadata(&source) {
                Err(e) if !required && e.kind() == io::ErrorKind::NotFound => continue,
                Ok(meta) if !meta.is_file() || meta.len() > remaining => return Err(invalid()),
                result => {
                    result?;
                }
            }
            if name != DB && !source.canonicalize()?.starts_with(home.canonicalize()?) {
                return Err(invalid());
            }
            let mut reader = File::open(source)?.take(remaining + 1);
            writer.start_file(name, options)?;
            remaining = remaining
                .checked_sub(io::copy(&mut reader, &mut writer)?)
                .ok_or_else(invalid)?;
        }
        let live = home.join(DB);
        if live != snapshot && live.try_exists()? {
            let db = Connection::open_with_flags(live, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|_| invalid())?;
            db.execute_batch("BEGIN IMMEDIATE").map_err(|_| invalid())?;
            if file_revision(&db)? != revision {
                return Err(invalid());
            }
        }
        writer.finish()?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(dest);
    }
    result
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
}

pub(crate) fn allowed(name: &str) -> bool {
    match name {
        CONFIG | DB => true,
        _ if name.starts_with("profiles/") => name[9..].strip_suffix(".yaml").is_some_and(valid_id),
        _ if name.starts_with("scripts/") => name[8..].strip_suffix(".js").is_some_and(valid_id),
        _ => name
            .strip_prefix("providers/rules/")
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit())),
    }
}

fn unpack(input: &Value) -> io::Result<Value> {
    let root = path(input, "staging")?;
    fs::create_dir_all(root)?;
    if fs::symlink_metadata(root)?.is_symlink() || fs::read_dir(root)?.next().is_some() {
        return Err(invalid());
    }
    let file = File::open(path(input, "archive")?)?;
    if file.metadata()?.len() > MAX_TOTAL + (64 << 20) {
        return Err(invalid());
    }
    let mut zip = ZipArchive::new(file)?;
    if zip.len() > MAX_ENTRIES || zip.has_duplicate_names() || zip.has_overlapping_entries()? {
        return Err(invalid());
    }
    let mut remaining = MAX_TOTAL;
    for i in 0..zip.len() {
        let entry = zip.by_index(i)?;
        if entry.is_symlink() || entry.encrypted() {
            return Err(invalid());
        }
        if entry.is_dir() {
            continue;
        }
        let name = entry.name()?.replace('\\', "/");
        if !allowed(&name) {
            continue;
        }
        let size = entry.size();
        if size > remaining || (name == CONFIG && size > MAX_CONFIG) {
            return Err(invalid());
        }
        let out = root.join(&name);
        fs::create_dir_all(out.parent().ok_or_else(invalid)?)?;
        let mut file = File::create_new(out)?;
        if io::copy(&mut entry.take(size + 1), &mut file)? != size {
            return Err(invalid());
        }
        remaining -= size;
    }
    let config: Value = serde_json::from_reader(File::open(root.join(CONFIG))?)?;
    if !config.is_object() {
        return Err(invalid());
    }
    let version = match config.get("version") {
        None | Some(Value::Null) => 0,
        Some(value) => value.as_u64().ok_or_else(invalid)?,
    };
    if version > input["current"].as_u64().ok_or_else(invalid)? {
        return Ok(json!({"error":"newerVersion"}));
    }
    let database = root.join(DB);
    let mut result = json!({"config":config,"legacy":version==0});
    if version > 0 && database.try_exists()? {
        let schema = inspect(&database)?;
        if schema > migration::VERSION {
            return Ok(json!({"error":"newerVersion"}));
        }
        let store = Store::open(database.to_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        let db = store.0.lock().map_err(|_| invalid())?;
        for (name, required) in local_files(&db)? {
            if required && !root.join(name).is_file() {
                return Err(invalid());
            }
        }
        result["database"] = json!(database);
        result["hasIcons"] = json!(schema >= 17);
    }
    Ok(result)
}

fn inspect(path: &Path) -> io::Result<i64> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| invalid())?;
    db.execute_batch("PRAGMA trusted_schema=OFF")
        .map_err(|_| invalid())?;
    let schema: i64 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|_| invalid())?;
    if schema > migration::VERSION {
        return Ok(schema);
    }
    let ok: String = db
        .pragma_query_value(None, "quick_check", |r| r.get(0))
        .map_err(|_| invalid())?;
    let unsafe_schema:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view') OR upper(sql) LIKE 'CREATE VIRTUAL TABLE%')",[],|r|r.get(0)).map_err(|_|invalid())?;
    if schema < 1 || unsafe_schema || ok != "ok" {
        return Err(invalid());
    }
    Ok(schema)
}

pub fn archive(request: &str) -> String {
    let input: Value = serde_json::from_str(request).unwrap_or_default();
    let result = match input["op"].as_str() {
        Some("write") => write(&input).map(|_| Value::Null),
        Some("legacy") => crate::legacy::migrate(&input),
        Some("read") => unpack(&input),
        _ => Err(invalid()),
    };
    result
        .unwrap_or_else(|_| json!({"error":"invalid"}))
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_recognised_entry_names_are_staged() {
        assert!(allowed("profiles/old-1.yaml"));
        assert!(allowed("providers/rules/6cd3556deb0da54bca060b4c39479839"));
        for name in [
            "profiles/../local.yaml",
            "scripts/C:danger.js",
            "/config.json",
            "../config.json",
            "database.sqlite-journal",
            "profiles/abc\\a.yaml",
            "scripts/.js",
            "providers/rules/test",
        ] {
            assert!(!allowed(name))
        }
    }

    #[test]
    fn read_requires_local_payloads_but_allows_empty_url_caches() {
        let temp = std::env::temp_dir().join(format!("fc-unpack-{}", rand::random::<u64>()));
        fs::create_dir(&temp).unwrap();
        let path = temp.join(DB);
        let mut db = Connection::open(&path).unwrap();
        migration::migrate(&mut db).unwrap();
        db.execute_batch("INSERT INTO profiles(id,type,label,url,extend_type,auto_update_duration_millis,auto_update,selected_map,unfold_set)
            VALUES (1,'file','local','','standard',0,0,'{}','[]'),(2,'url','remote','https://example.org','standard',0,0,'{}','[]');
            INSERT INTO scripts(id,label,last_update_time) VALUES(3,'script',0);
            INSERT INTO clash_providers(id,kind,label,url) VALUES(4,'rule','rules','')").unwrap();
        drop(db);
        let rule = format!("providers/rules/{}", funclash_profile::digest(b"4@"));
        let files = ["profiles/1.yaml", "scripts/3.js", &rule];
        for missing in 0..=files.len() {
            let archive = temp.join(format!("{missing}.zip"));
            let mut zip = ZipWriter::new(File::create_new(&archive).unwrap());
            let options = SimpleFileOptions::default();
            zip.start_file(CONFIG, options).unwrap();
            zip.write_all(br#"{"version":1}"#).unwrap();
            zip.start_file(DB, options).unwrap();
            zip.write_all(&fs::read(&path).unwrap()).unwrap();
            for (i, name) in files.iter().enumerate() {
                if i != missing {
                    zip.start_file(*name, options).unwrap();
                    zip.write_all(b"data").unwrap();
                }
            }
            zip.finish().unwrap();
            let result = unpack(&json!({"staging":temp.join(missing.to_string()),"archive":archive,"current":1}));
            assert_eq!(result.is_ok(), missing == files.len());
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn rejects_duplicate_paths_after_separator_mapping() {
        let temp = std::env::temp_dir().join(format!("fc-test-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let file = temp.join("test.zip");
        let mut zip = ZipWriter::new(File::create_new(&file).unwrap());
        for name in [CONFIG, "profiles/1.yaml", "profiles\\1.yaml"] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(b"{}").unwrap();
        }
        zip.finish().unwrap();
        assert!(unpack(&json!({"staging":temp.join("out"),"archive":file,"current":1})).is_err());
        fs::remove_dir_all(temp).unwrap();
    }
}
