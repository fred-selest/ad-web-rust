//! Favoris par utilisateur et par domaine (portés de `core/favorites.py`) : raccourcis vers des comptes,
//! groupes ou ordinateurs, affichés sur le tableau de bord. Stockés dans `data/favorites.json`.

use crate::{jsonstore, AdError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::Mutex};

/// Nombre maximal de favoris par utilisateur et par domaine.
pub const MAX_FAVORITES: usize = 50;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Favorite {
    pub dn: String,
    /// `user` | `group`.
    pub kind: String,
    pub label: String,
    #[serde(default)] pub added: String,
}

impl Favorite {
    /// Lien vers la fiche de l'objet.
    pub fn href(&self) -> String {
        let page = if self.kind == "group" { "/groups/detail" } else { "/users/detail" };
        format!("{page}?dn={}", url_encode(&self.dn))
    }
}

fn url_encode(v: &str) -> String {
    v.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// Clé de stockage : domaine et identifiant en minuscules (un même compte retrouve ses favoris).
fn key(domain: &str, user: &str) -> String { format!("{}|{}", domain.to_ascii_lowercase(), user.to_ascii_lowercase()) }

pub struct FavoriteStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FavoriteStore {
    pub fn new(data_dir: &Path) -> Result<Self> {
        jsonstore::ensure_private_dir(data_dir)?;
        Ok(Self { path: data_dir.join("favorites.json"), lock: Mutex::new(()) })
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock.lock().map_err(|_| AdError::Io(std::io::Error::other("verrou favoris empoisonné")))
    }

    fn load(&self) -> Result<BTreeMap<String, Vec<Favorite>>> { Ok(jsonstore::read(&self.path)?.unwrap_or_default()) }

    pub fn list(&self, domain: &str, user: &str) -> Result<Vec<Favorite>> {
        let _g = self.guard()?;
        Ok(self.load()?.remove(&key(domain, user)).unwrap_or_default())
    }

    pub fn contains(&self, domain: &str, user: &str, dn: &str) -> bool {
        self.list(domain, user).map(|v| v.iter().any(|f| f.dn.eq_ignore_ascii_case(dn))).unwrap_or(false)
    }

    /// Ajoute ou retire `fav` ; renvoie `true` s'il est désormais présent.
    pub fn toggle(&self, domain: &str, user: &str, fav: Favorite) -> Result<bool> {
        if !matches!(fav.kind.as_str(), "user" | "group") { return Err(AdError::Directory("type de favori inconnu".into())); }
        let _g = self.guard()?;
        let mut all = self.load()?;
        let list = all.entry(key(domain, user)).or_default();
        let present = if let Some(i) = list.iter().position(|f| f.dn.eq_ignore_ascii_case(&fav.dn)) {
            list.remove(i);
            false
        } else {
            if list.len() >= MAX_FAVORITES { return Err(AdError::Directory(format!("{MAX_FAVORITES} favoris au maximum"))); }
            let mut fav = fav;
            fav.label = fav.label.chars().filter(|c| !c.is_control()).take(128).collect();
            fav.added = chrono::Utc::now().to_rfc3339();
            list.push(fav);
            true
        };
        jsonstore::write_atomic(&self.path, &all)?;
        Ok(present)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fav(dn: &str) -> Favorite { Favorite { dn: dn.into(), kind: "user".into(), label: "Jean\nDupont".into(), added: String::new() } }

    #[test]
    fn toggle_is_per_user_and_domain_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let s = FavoriteStore::new(dir.path()).unwrap();
        let dn = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
        assert!(s.toggle("example.local", "Admin", fav(dn)).unwrap());
        assert!(s.contains("EXAMPLE.local", "admin", dn), "insensible à la casse");
        assert!(s.list("example.local", "autre").unwrap().is_empty(), "propre à chaque utilisateur");
        assert_eq!(s.list("example.local", "admin").unwrap()[0].label, "JeanDupont");
        assert!(s.list("example.local", "admin").unwrap()[0].href().starts_with("/users/detail?dn=CN%3DJean%20Dupont"));
        assert!(!s.toggle("example.local", "admin", fav(dn)).unwrap(), "second clic = retrait");
        for i in 0..MAX_FAVORITES { s.toggle("d", "u", fav(&format!("CN=U{i},DC=d"))).unwrap(); }
        assert!(s.toggle("d", "u", fav("CN=trop,DC=d")).is_err());
        let bad = Favorite { kind: "script".into(), ..fav(dn) };
        assert!(s.toggle("d", "u2", bad).is_err());
    }
}
