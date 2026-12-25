use funclash_profile::indexing::order;
use rusqlite::{params, Connection, Result, TransactionBehavior};
use serde_json::{Map, Value};
use std::collections::HashSet;

const SCHEMA: &str = include_str!("schema.sql");
pub const VERSION: i64 = 21;

fn columns(db: &Connection, table: &str) -> Result<HashSet<String>> {
    db.prepare("SELECT name FROM pragma_table_info(?1)")?
        .query_map([table], |r| r.get(0))?
        .collect()
}

fn add(db: &Connection, table: &str, fields: &[(&str, &str)]) -> Result<()> {
    let existing = columns(db, table)?;
    for &(name, kind) in fields {
        if !existing.contains(name) {
            db.execute_batch(&format!(
                r#"ALTER TABLE {table} ADD COLUMN "{name}" {kind}"#
            ))?;
        }
    }
    Ok(())
}

fn legacy_rules(db: &Connection) -> Result<()> {
    if columns(db, "old_rules")?.contains("value") {
        let mut statement = db.prepare("SELECT id,value FROM old_rules")?;
        let rows =
            statement.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut save=db.prepare("INSERT INTO rules(id,rule_action,content,rule_target,rule_provider,sub_rule,no_resolve,src) VALUES(?,?,?,?,?,?,?,?)")?;
        for row in rows {
            let (id, line) = row?;
            let item = funclash_profile::profile::stored_rule(&line);
            save.execute(params![
                id,
                item["ruleAction"].as_str(),
                item["content"].as_str(),
                item["ruleTarget"].as_str(),
                item["ruleProvider"].as_str(),
                item["subRule"].as_str(),
                item["noResolve"] == true,
                item["src"] == true
            ])?;
        }
        let mut links = db.prepare(
            r#"SELECT id FROM profile_rule_mapping ORDER BY scene,"order" DESC,id DESC"#,
        )?;
        let ids = links
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>>>()?;
        for (index, id) in ids.into_iter().enumerate() {
            db.execute(
                r#"UPDATE profile_rule_mapping SET "order"=? WHERE id=?"#,
                [order(index), id],
            )?;
        }
    } else {
        db.execute_batch("INSERT INTO rules(id,rule_action,content,rule_target,rule_provider,sub_rule,no_resolve,src)
            SELECT id,rule_action,content,rule_target,rule_provider,sub_rule,no_resolve,src FROM old_rules")?;
    }
    db.execute_batch(r#"
        CREATE TEMP TABLE owners(rule_id INTEGER PRIMARY KEY, profile_id INTEGER, position TEXT);
        INSERT OR IGNORE INTO owners
        SELECT rule_id,profile_id,"order" FROM profile_rule_mapping
        WHERE (profile_id IS NULL AND scene IS NULL)
           OR (scene='added' AND profile_id IN (SELECT id FROM profiles WHERE extend_type IN ('standard','script')))
        ORDER BY profile_id IS NOT NULL,"order";
        DELETE FROM rules WHERE id NOT IN (SELECT rule_id FROM owners);
        UPDATE rules SET (profile_id,"order")=(SELECT profile_id,position FROM owners WHERE rule_id=rules.id);
        INSERT OR IGNORE INTO disabled_rules
        SELECT profile_id,rule_id FROM profile_rule_mapping WHERE scene='disabled'
            AND profile_id IN (SELECT id FROM profiles) AND rule_id IN (SELECT id FROM rules);
        INSERT OR IGNORE INTO disabled_rules
        SELECT p.id,r.id FROM profiles p CROSS JOIN rules r
        WHERE p.extend_type NOT IN ('standard','script') AND r.profile_id IS NULL;
        DROP TABLE owners;
        DROP TABLE profile_rule_mapping;
        DROP TABLE old_rules;
    "#)
}

fn legacy_groups(db: &Connection) -> Result<()> {
    let mut select = db.prepare("SELECT * FROM old_groups")?;
    let fields = select
        .column_names()
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
    let mut rows = select.query([])?;
    let mut save=db.prepare(r#"INSERT INTO proxy_groups(id,profile_id,name,type,proxies,"use",definition,"order") VALUES(?,?,?,?,?,?,?,?)"#)?;
    while let Some(row) = rows.next()? {
        let mut options = Map::new();
        for (i, col) in fields.iter().enumerate() {
            let key = match col.as_str() {
                "id" | "profile_id" | "name" | "type" | "proxies" | "use" | "order" => continue,
                "disable_u_d_p" => "disable-udp".to_string(),
                _ => col.replace('_', "-"),
            };
            let value = match row.get_ref(i)? {
                rusqlite::types::ValueRef::Null => continue,
                rusqlite::types::ValueRef::Integer(n)
                    if matches!(
                        key.as_str(),
                        "lazy"
                            | "disable-udp"
                            | "include-all"
                            | "include-all-proxies"
                            | "include-all-providers"
                            | "hidden"
                    ) =>
                {
                    Value::Bool(n != 0)
                }
                rusqlite::types::ValueRef::Integer(n) => n.into(),
                _ => row.get::<_, String>(i)?.into(),
            };
            options.insert(key, value);
        }
        save.execute(params![
            row.get::<_, i64>("id")?,
            row.get::<_, i64>("profile_id")?,
            row.get::<_, Option<String>>("name")?,
            row.get::<_, Option<String>>("type")?,
            row.get::<_, Option<String>>("proxies")?,
            row.get::<_, Option<String>>("use")?,
            Value::Object(options).to_string(),
            row.get::<_, Option<String>>("order")?
        ])?;
    }
    Ok(())
}

pub fn migrate(db: &mut Connection) -> Result<()> {
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=OFF;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=VERSION).contains(&version) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    if version == 0 {
        if !columns(&tx, "profiles")?.is_empty() {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute_batch(SCHEMA)?;
    } else if version < VERSION {
        let mapped = !columns(&tx, "profile_rule_mapping")?.is_empty();
        let groups = columns(&tx, "proxy_groups")?;
        let split_groups = !mapped && !groups.is_empty() && !groups.contains("definition");
        let old_proxies = columns(&tx, "custom_proxies")?.contains("profile_id");
        let profiles = columns(&tx, "profiles")?;
        if profiles.contains("overwrite_type") {
            tx.execute_batch("ALTER TABLE profiles RENAME COLUMN overwrite_type TO extend_type")?;
        }
        if !profiles.contains("type") {
            tx.execute_batch(
                "ALTER TABLE profiles ADD COLUMN type TEXT NOT NULL DEFAULT 'file';
                UPDATE profiles SET type='url' WHERE url!=''",
            )?;
        }
        add(
            &tx,
            "profiles",
            &[
                ("match_target", "TEXT"),
                ("overrides", "TEXT"),
                ("age_secret_key", "TEXT"),
                ("airport_url", "TEXT"),
            ],
        )?;
        if old_proxies {
            tx.execute_batch("ALTER TABLE custom_proxies RENAME TO old_proxies")?;
        }
        if mapped {
            tx.execute_batch(
                "DROP INDEX IF EXISTS idx_rule_target;
                DROP INDEX IF EXISTS idx_rules_profile_order;
                ALTER TABLE rules RENAME TO old_rules;
                DROP TABLE IF EXISTS proxy_groups;
                DROP TABLE IF EXISTS proxy_dialers",
            )?;
        } else if split_groups {
            tx.execute_batch(
                "DROP INDEX IF EXISTS idx_proxy_groups_profile_order;
                ALTER TABLE proxy_groups RENAME TO old_groups",
            )?;
        }
        tx.execute_batch(SCHEMA)?;
        add(&tx, "scripts", &[("url", "TEXT"), ("order", "INTEGER")])?;
        add(&tx, "custom_proxies", &[("empty_options", "TEXT")])?;
        add(&tx, "icon_sets", &[("last_update_time", "INTEGER")])?;
        if version < 8 {
            let providers = columns(&tx, "clash_providers")?;
            for key in ["interval", "filter", "exclude_filter"] {
                if providers.contains(key) {
                    tx.execute_batch(&format!("ALTER TABLE clash_providers DROP COLUMN {key}"))?;
                }
            }
        }
        if old_proxies {
            tx.execute_batch(
                r#"INSERT INTO custom_proxies(id,definition,"order")
                SELECT id,definition,"order" FROM old_proxies WHERE profile_id IS NULL;
                DROP TABLE old_proxies"#,
            )?;
        }
        if mapped {
            legacy_rules(&tx)?;
        }
        if split_groups {
            legacy_groups(&tx)?;
            tx.execute_batch("DROP TABLE old_groups")?;
        }
        if version < 17 {
            tx.execute_batch("UPDATE profiles SET extend_type='standard',match_target=NULL WHERE extend_type NOT IN ('standard','script')")?;
        }
    }
    tx.execute_batch("CREATE TABLE IF NOT EXISTS subscription_state(slot INTEGER PRIMARY KEY CHECK(slot=1),active INTEGER);
        CREATE TABLE IF NOT EXISTS pending_cleanup(id INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS file_commit(slot INTEGER PRIMARY KEY CHECK(slot=1),token TEXT NOT NULL)")?;
    crate::recovery::recover(&tx)?;
    if version != VERSION {
        tx.pragma_update(None, "user_version", VERSION)?;
    }
    tx.commit()?;
    db.execute_batch("PRAGMA foreign_keys=ON")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upgrade_319_keeps_subscription_data_and_selected_node_across_reopen() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(r#"PRAGMA user_version=21;
            INSERT INTO profiles(id,type,label,url,extend_type,auto_update_duration_millis,auto_update,selected_map,unfold_set)
            VALUES(369053277628665857,'url','old','https://example.org/sub','standard',86400000,1,'{"G":"hk"}','[]');
            INSERT INTO rules(id,profile_id,rule_action,content,rule_target) VALUES(5,369053277628665857,'DOMAIN','example.org','G');"#).unwrap();
        let id = 369053277628665857i64;
        for _ in 0..2 {
            migrate(&mut db).unwrap();
            let request = serde_json::json!({"op":"resumeSubscriptions","active":id});
            assert_eq!(
                crate::subscriptions::transition(&db, &request).unwrap()["active"],
                id
            );
            let row = crate::rows::query(&db, "profiles", "id", &id.into())
                .unwrap()
                .pop()
                .unwrap();
            assert_eq!(row["selectedMap"]["G"], "hk");
            assert_eq!(row["url"], "https://example.org/sub");
            assert_eq!(
                db.query_row(
                    "SELECT rule_target FROM rules WHERE profile_id=?",
                    [id],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
                "G"
            );
            assert_eq!(crate::subscriptions::active(&db).unwrap(), Some(Some(id)));
        }
    }

    #[test]
    fn refuses_newer_or_damaged_shapes_without_committing_ddl() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch("PRAGMA user_version=22").unwrap();
        assert!(migrate(&mut db).is_err());
        db.execute_batch("PRAGMA user_version=10;
            ALTER TABLE profiles RENAME COLUMN extend_type TO overwrite_type;
            CREATE TABLE profile_rule_mapping(id TEXT,rule_id INTEGER,profile_id INTEGER,scene TEXT,\"order\" TEXT);
            ALTER TABLE rules DROP COLUMN src").unwrap();
        assert!(migrate(&mut db).is_err());
        assert!(columns(&db, "profiles").unwrap().contains("overwrite_type"));
        assert_eq!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                .unwrap(),
            10
        );
    }
    #[test]
    fn order_keys_follow_the_original_sequence() {
        assert_eq!(order(0), "a0");
        assert_eq!(order(61), "az");
        assert_eq!(order(62), "b00");
        assert_eq!(order(63), "b01");
    }
}
