use anyhow::Result;

#[path = "../../storage/src/vault.rs"]
mod shared;
pub use shared::{Key, LOCAL, credentials, decrypt, seal};

pub async fn backup(password: String, data: Vec<u8>) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || shared::backup(&password, data)).await?
}

pub async fn restore(password: String, file: Vec<u8>) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || shared::restore(&password, file)).await?
}
