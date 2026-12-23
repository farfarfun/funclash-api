use anyhow::{anyhow, ensure, Result};
use ring::{aead, pbkdf2};
use std::num::NonZeroU32;

pub type Key = [u8; 32];
pub const LOCAL: &[u8] = b"FunClash profiles v1";
const DAV: &[u8] = b"FunClash subscriptions v2";

fn cipher(key: &Key) -> aead::LessSafeKey {
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).unwrap())
}

pub fn seal(key: &Key, purpose: &[u8], mut bytes: Vec<u8>) -> Result<Vec<u8>> {
    let nonce = rand::random();
    cipher(key)
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(purpose),
            &mut bytes,
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    bytes.extend(nonce);
    Ok(bytes)
}

pub fn decrypt(key: &Key, purpose: &[u8], mut bytes: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(bytes.len() >= 28, "invalid ciphertext");
    let offset = bytes.len() - 12;
    let (data, nonce) = bytes.split_at_mut(offset);
    let plaintext = cipher(key)
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).unwrap(),
            aead::Aad::from(purpose),
            data,
        )
        .map_err(|_| anyhow!("authentication failed"))?;
    let len = plaintext.len();
    bytes.truncate(len);
    Ok(bytes)
}

fn derive(password: &str, salt: &[u8]) -> Key {
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        salt,
        password.as_bytes(),
        &mut key,
    );
    key
}

pub fn backup(password: &str, data: Vec<u8>) -> Result<Vec<u8>> {
    let salt = rand::random::<[u8; 16]>();
    let mut file = seal(&derive(password, &salt), DAV, data)?;
    file.extend(salt);
    Ok(file)
}

pub fn restore(password: &str, mut file: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(file.len() >= 44, "invalid backup");
    let salt = file.split_off(file.len() - 16);
    decrypt(&derive(password, &salt), DAV, file)
}

#[test]
fn subscription_backups_require_the_original_passphrase() {
    let bytes = br#"{"version":2,"subscriptions":[]}"#;
    let file = backup("correct passphrase", bytes.to_vec()).unwrap();
    assert!(restore("incorrect passphrase", file.clone()).is_err());
    assert_eq!(restore("correct passphrase", file).unwrap(), bytes);
}

pub fn credentials(args: &serde_json::Value) -> Result<(url::Url, &str, &str, &str)> {
    let field = |k: &str| {
        args[k]
            .as_str()
            .filter(|v| v.len() <= 8192 && !v.contains(['\r', '\n']))
            .ok_or_else(|| anyhow!("invalid WebDAV parameter"))
    };
    let root = url::Url::parse(field("uri")?.trim())?;
    ensure!(
        root.host().is_some()
            && root.username().is_empty()
            && root.password().is_none()
            && root.query().is_none()
            && root.fragment().is_none(),
        "invalid WebDAV address"
    );
    ensure!(
        root.scheme() == "https"
            || (root.scheme() == "http"
                && matches!(root.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))),
        "WebDAV requires HTTPS"
    );
    let user = field("user")?.trim();
    let password = field("password")?;
    ensure!(
        !user.is_empty() && !user.contains(':') && !password.is_empty(),
        "invalid WebDAV credentials"
    );
    let phrase = field("passphrase")?;
    ensure!(
        phrase.trim().chars().count() >= 12 && phrase.len() <= 1024 && phrase != password,
        "invalid backup passphrase"
    );
    Ok((root, user, password, phrase))
}
