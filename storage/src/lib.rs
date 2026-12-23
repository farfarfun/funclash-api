use rusqlite::Connection;
use std::sync::Mutex;

mod migration;

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let mut db = Connection::open(path).map_err(|_| "cannot open profile database")?;
        migration::migrate(&mut db).map_err(|_| "cannot upgrade profile database")?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn snapshot(&self, path: &str) -> Result<(), String> {
        let db = self.0.lock().map_err(|_| "profile database unavailable")?;
        db.execute("VACUUM INTO ?1", [path])
            .map_err(|_| "cannot snapshot profile database")?;
        Ok(())
    }
}
