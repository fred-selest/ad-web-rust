//! Écriture JSON atomique et privée (fichier temporaire, fsync, rename ; 0600 sous Unix).
//! Une coupure pendant l'écriture laisse l'ancien fichier intact, jamais un JSON tronqué.
//! Les réglages sensibles sont archivés avant chaque écriture (`backup_before_write`).

use crate::{AdError, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{io::Write, path::{Path, PathBuf}};

/// Nombre de sauvegardes conservées par réglage (les plus récentes).
pub const BACKUP_RETENTION: usize = 20;

/// Racine des sauvegardes de réglages : `<data_dir>/backups/`.
pub fn backup_root(data_dir: &Path) -> PathBuf { data_dir.join("backups") }

/// Archive horodatée du réglage avant sa réécriture, puis purge au-delà de
/// [`BACKUP_RETENTION`] (les plus anciennes d'abord). Un échec d'archivage bloque
/// l'écriture : pas de réglage réécrit sans copie de l'ancien disponible.
pub fn backup_before_write(path: &Path, data_dir: &Path) -> Result<()> {
    let raw = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // rien à archiver
        Err(e) => return Err(e.into()),
    };
    if raw.is_empty() { return Ok(()); }
    let dir = backup_root(data_dir).join(path.file_stem().unwrap_or_default().to_string_lossy().to_string());
    std::fs::create_dir_all(&dir)?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let suffix = path.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
    let name = if suffix.is_empty() { format!("settings-{stamp}") } else { format!("settings-{stamp}.{suffix}") };
    let dest = dir.join(&name);
    if dest.exists() {
        // Deux écritures dans la même seconde : suffixe aléatoire court, jamais d'écrasement.
        let uniq = uuid::Uuid::new_v4().simple().to_string();
        let dest = dir.join(if suffix.is_empty() { format!("settings-{stamp}-{}", &uniq[..6]) } else { format!("settings-{stamp}-{}.{suffix}", &uniq[..6]) });
        std::fs::write(&dest, &raw)?;
    } else {
        std::fs::write(&dest, &raw)?;
    }
    prune_backups(&dir)?;
    Ok(())
}

/// Supprime les sauvegardes au-delà de [`BACKUP_RETENTION`] (tri lexicographique : horodaté).
fn prune_backups(dir: &Path) -> Result<()> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Ok(()) };
    let mut files: Vec<(String, std::path::PathBuf)> = rd.flatten()
        .filter(|e| e.path().is_file())
        .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
        .collect();
    files.sort();
    let excess = files.len().saturating_sub(BACKUP_RETENTION);
    for (_, p) in files.into_iter().take(excess) {
        let _ = std::fs::remove_file(&p);
    }
    Ok(())
}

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

#[cfg(test)]
mod backup_tests {
    use super::*;

    #[test]
    fn backup_copies_then_prunes_and_survives_same_second() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("roles.json");
        std::fs::write(&p, b"{\"a\":1}").unwrap();
        backup_before_write(&p, d.path()).unwrap();
        let dir = backup_root(d.path()).join("roles");
        let files: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string()).collect();
        assert_eq!(files.len(), 1, "une sauvegarde après la première écriture : {files:?}");
        // Deux écritures dans la même seconde : deux sauvegardes distinctes.
        backup_before_write(&p, d.path()).unwrap();
        let files2 = std::fs::read_dir(&dir).unwrap().flatten().count();
        assert_eq!(files2, 2, "pas d'écrasement à la même seconde");
        // Rétention : au-delà de BACKUP_RETENTION, les plus anciennes partent.
        for i in 0..(BACKUP_RETENTION + 5) {
            let mut c = String::from("{\"v\":"); let _ = std::fmt::Write::write_fmt(&mut c, format_args!("{i}}}"));
            std::fs::write(&p, c.as_bytes()).unwrap();
            backup_before_write(&p, d.path()).unwrap();
        }
        let files3 = std::fs::read_dir(&dir).unwrap().flatten().count();
        assert_eq!(files3, BACKUP_RETENTION, "rétention appliquée : {files3}");
        // Un réglage absent n'archive rien.
        let absent = d.path().join("inexistant.json");
        assert!(backup_before_write(&absent, d.path()).is_ok());
        std::fs::remove_dir_all(d).ok();
    }
}

/// Identifiant de fichier sûr : 32 hexadécimaux minuscules.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn new_id() -> String { uuid::Uuid::new_v4().simple().to_string() }
