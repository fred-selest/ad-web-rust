//! Écriture JSON atomique et privée (fichier temporaire, fsync, rename ; 0600 sous Unix).
//! Une coupure pendant l'écriture laisse l'ancien fichier intact, jamais un JSON tronqué.

use crate::{AdError, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{io::Write, path::Path};

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn write_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let body = serde_json::to_vec_pretty(value).map_err(|e| AdError::Io(std::io::Error::other(e)))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Lecture : `Ok(None)` si le fichier n'existe pas ; un JSON illisible est une **erreur**
/// (ne jamais le traiter comme « vide », une sauvegarde suivante l'écraserait).
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).map(Some)
            .map_err(|e| AdError::Directory(format!("{} illisible : {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Identifiant de fichier sûr : 32 hexadécimaux minuscules.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn new_id() -> String { uuid::Uuid::new_v4().simple().to_string() }
