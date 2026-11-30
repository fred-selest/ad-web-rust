//! Licences Microsoft 365 demandées à la création d'un compte AD : le compte n'existe dans Microsoft 365 qu'après
//! la synchronisation Entra Connect. La demande est conservée (`data/m365-pending.json`) et une tâche de fond
//! l'applique dès que le compte apparaît ; elle expire au bout de [`MAX_AGE_HOURS`].

use crate::{jsonstore, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const MAX_AGE_HOURS: i64 = 24;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLicense {
    pub id: String,
    pub domain: String,
    /// DN du compte AD (lien vers sa fiche).
    pub dn: String,
    pub upn: String,
    pub sam: String,
    pub sku_id: String,
    pub sku_label: String,
    pub requested_by: String,
    pub created: String,
    #[serde(default)] pub attempts: u32,
    /// Dernier échec d'attribution (compte trouvé mais licence refusée), affiché à l'écran.
    #[serde(default)] pub last_error: String,
}

impl PendingLicense {
    pub fn expired(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        chrono::DateTime::parse_from_rfc3339(&self.created)
            .map(|c| now - c.with_timezone(&chrono::Utc) > chrono::Duration::hours(MAX_AGE_HOURS)).unwrap_or(true)
    }
}

/// File persistante ; un verrou sérialise les lectures-écritures du fichier.
pub struct PendingStore { path: PathBuf, lock: Mutex<()> }

impl PendingStore {
    pub fn new(data_dir: &Path) -> Self { Self { path: data_dir.join("m365-pending.json"), lock: Mutex::new(()) } }

    pub fn list(&self) -> Vec<PendingLicense> {
        let _g = self.lock.lock();
        jsonstore::read::<Vec<PendingLicense>>(&self.path).ok().flatten().unwrap_or_default()
    }

    /// Ajoute une demande (une seule par compte et par licence).
    #[allow(clippy::too_many_arguments)]
    pub fn add(&self, domain: &str, dn: &str, upn: &str, sam: &str, sku_id: &str, sku_label: &str, by: &str) -> Result<PendingLicense> {
        let _g = self.lock.lock();
        let mut all = jsonstore::read::<Vec<PendingLicense>>(&self.path)?.unwrap_or_default();
        all.retain(|p| !(p.upn.eq_ignore_ascii_case(upn) && p.sku_id.eq_ignore_ascii_case(sku_id)));
        let p = PendingLicense { id: uuid::Uuid::new_v4().to_string(), domain: domain.into(), dn: dn.into(), upn: upn.into(), sam: sam.into(),
            sku_id: sku_id.into(), sku_label: sku_label.into(), requested_by: by.into(), created: chrono::Utc::now().to_rfc3339(),
            attempts: 0, last_error: String::new() };
        all.push(p.clone());
        if let Some(dir) = self.path.parent() { jsonstore::ensure_private_dir(dir)?; }
        jsonstore::write_atomic(&self.path, &all)?;
        Ok(p)
    }

    /// Remplace la file par `keep` (après traitement).
    pub fn replace(&self, f: impl FnOnce(Vec<PendingLicense>) -> Vec<PendingLicense>) -> Result<()> {
        let _g = self.lock.lock();
        let all = jsonstore::read::<Vec<PendingLicense>>(&self.path)?.unwrap_or_default();
        let keep = f(all);
        if let Some(dir) = self.path.parent() { jsonstore::ensure_private_dir(dir)?; }
        jsonstore::write_atomic(&self.path, &keep)
    }

    pub fn for_dn(&self, dn: &str) -> Vec<PendingLicense> { self.list().into_iter().filter(|p| p.dn.eq_ignore_ascii_case(dn)).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_dedups_and_expires() {
        let d = tempfile::tempdir().unwrap();
        let s = PendingStore::new(d.path());
        s.add("example.local", "CN=A,DC=x", "a@x.fr", "a", "sku", "Basic", "admin").unwrap();
        s.add("example.local", "CN=A,DC=x", "A@x.fr", "a", "sku", "Basic", "admin").unwrap();
        assert_eq!(s.list().len(), 1, "une seule demande par compte et licence");
        assert_eq!(s.for_dn("cn=a,dc=x").len(), 1);
        let p = &s.list()[0];
        assert!(!p.expired(chrono::Utc::now()) && p.expired(chrono::Utc::now() + chrono::Duration::hours(25)));
        s.replace(|_| Vec::new()).unwrap();
        assert!(s.list().is_empty());
    }
}
