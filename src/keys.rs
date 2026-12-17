use super::*;
use sha2::{Digest, Sha256};

pub(super) fn load(root: &Path, web: Option<&Path>) -> Result<[u8; 32]> {
    let path = if let Some(file) = std::env::var_os("FUNCLASH_KEY_FILE") {
        PathBuf::from(file)
            .canonicalize()
            .context("missing FUNCLASH_KEY_FILE")?
    } else {
        let dir = std::env::home_dir()
            .context("specify FUNCLASH_KEY_FILE")?
            .join(".config/funclash/keys");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&dir)?;
        let dir = dir.canonicalize()?;
        ensure!(
            !dir.starts_with(root) && !web.is_some_and(|w| dir.starts_with(w)),
            "unsafe key directory"
        );
        let path = dir.join(format!(
            "{:x}",
            Sha256::digest(root.as_os_str().as_encoded_bytes())
        ));
        if !path.try_exists()? {
            ensure!(
                !root.join("profiles.enc").try_exists()?,
                "missing service key"
            );
            let mut file = tempfile::NamedTempFile::new_in(dir)?;
            file.write_all(&rand::random::<[u8; 32]>())?;
            file.as_file().sync_all()?;
            file.persist_noclobber(&path)?;
        }
        path.canonicalize()?
    };
    ensure!(
        path.is_file() && !path.starts_with(root) && !web.is_some_and(|w| path.starts_with(w)),
        "unsafe key location"
    );
    #[cfg(unix)]
    ensure!(
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&path)?.permissions()) & 0o077 == 0,
        "service key must be private"
    );
    fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected a 32-byte service key"))
}
