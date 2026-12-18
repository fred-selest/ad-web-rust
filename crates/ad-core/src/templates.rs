//! Modèles de création de comptes (attributs par défaut réutilisables), portés de
//! `core/user_templates.py`. Stockés dans `data/user_templates.json`.

use crate::{jsonstore, models::validate_object_name, security::dn_within, AdError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::Mutex};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserTemplate {
    #[serde(default)] pub id: String,
    pub name: String,
    #[serde(default)] pub description: String,
    /// OU de destination par défaut (DN), vide = saisie libre.
    #[serde(default)] pub ou: String,
    /// Groupes ajoutés après création (DN ou CN), chacun soumis au garde-fou de groupe.
    #[serde(default)] pub groups: Vec<String>,
    #[serde(default)] pub department: String,
    #[serde(default)] pub title: String,
    /// Attribut `description` du compte créé.
    #[serde(default)] pub user_description: String,
    #[serde(default)] pub created: String,
}

fn clean(label: &str, v: &str, max: usize) -> std::result::Result<String, String> {
    let v = v.trim();
    if v.chars().count() > max { return Err(format!("{label} trop long (max {max})")); }
    if v.chars().any(char::is_control) { return Err(format!("{label} : caractères de contrôle interdits")); }
    Ok(v.to_string())
}

/// Valide un modèle saisi ; `groups_raw` = un groupe par ligne.
pub fn validate_template(mut t: UserTemplate, groups_raw: &str, base_dn: &str) -> std::result::Result<UserTemplate, String> {
    t.name = validate_object_name("nom du modèle", &t.name)?;
    t.description = clean("description", &t.description, 256)?;
    t.department = clean("service", &t.department, 64)?;
    t.title = clean("fonction", &t.title, 64)?;
    t.user_description = clean("description du compte", &t.user_description, 256)?;
    t.ou = clean("OU", &t.ou, 255)?;
    if !t.ou.is_empty() && !dn_within(&t.ou, base_dn) { return Err("OU hors du domaine actif".into()); }
    let mut groups = Vec::new();
    for g in groups_raw.lines().map(str::trim).filter(|g| !g.is_empty()) {
        let g = clean("groupe", g, 255)?;
        if g.contains('=') && !dn_within(&g, base_dn) { return Err(format!("groupe hors du domaine actif : {g}")); }
        if !groups.iter().any(|x: &String| x.eq_ignore_ascii_case(&g)) { groups.push(g); }
    }
    if groups.len() > 20 { return Err("20 groupes au maximum par modèle".into()); }
    t.groups = groups;
    Ok(t)
}

pub struct TemplateStore {
    path: PathBuf,
    /// Dossier de données : racine des sauvegardes horodatées.
    data_dir: PathBuf,
    lock: Mutex<()>,
}

impl TemplateStore {
    pub fn new(data_dir: &Path) -> Result<Self> {
        jsonstore::ensure_private_dir(data_dir)?;
        Ok(Self { path: data_dir.join("user_templates.json"), data_dir: data_dir.to_path_buf(), lock: Mutex::new(()) })
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock.lock().map_err(|_| AdError::Io(std::io::Error::other("verrou modèles empoisonné")))
    }

    fn load(&self) -> Result<BTreeMap<String, UserTemplate>> {
        Ok(jsonstore::read(&self.path)?.unwrap_or_default())
    }

    pub fn list(&self) -> Result<Vec<UserTemplate>> {
        let _g = self.guard()?;
        let mut v: Vec<UserTemplate> = self.load()?.into_iter().map(|(id, mut t)| { t.id = id; t }).collect();
        v.sort_by_key(|t| t.name.to_lowercase());
        Ok(v)
    }

    pub fn get(&self, id: &str) -> Result<UserTemplate> {
        if !jsonstore::valid_id(id) { return Err(AdError::NotFound("modèle".into())); }
        let _g = self.guard()?;
        self.load()?.remove(id).map(|mut t| { t.id = id.to_string(); t }).ok_or_else(|| AdError::NotFound("modèle".into()))
    }

    /// Crée (id vide) ou remplace un modèle ; renvoie son id. Nom unique (insensible à la casse).
    pub fn save(&self, mut t: UserTemplate) -> Result<String> {
        let _g = self.guard()?;
        let mut all = self.load()?;
        if t.id.is_empty() {
            t.id = jsonstore::new_id();
            t.created = chrono::Utc::now().to_rfc3339();
        } else {
            let old = all.get(&t.id).ok_or_else(|| AdError::NotFound("modèle".into()))?;
            t.created = old.created.clone();
        }
        if all.iter().any(|(id, o)| *id != t.id && o.name.eq_ignore_ascii_case(&t.name)) {
            return Err(AdError::Directory("un modèle porte déjà ce nom".into()));
        }
        let id = t.id.clone();
        all.insert(id.clone(), t);
        jsonstore::backup_before_write(&self.path, &self.data_dir)?;
        jsonstore::write_atomic(&self.path, &all)?;
        Ok(id)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let _g = self.guard()?;
        let mut all = self.load()?;
        if all.remove(id).is_none() { return Err(AdError::NotFound("modèle".into())); }
        jsonstore::write_atomic(&self.path, &all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "DC=example,DC=local";

    #[test]
    fn validation_bounds_groups_and_domain() {
        let t = UserTemplate { name: "Compta".into(), ou: format!("OU=Compta,{BASE}"), ..Default::default() };
        let ok = validate_template(t.clone(), "Compta\n\n CN=Direction,CN=Users,DC=example,DC=local \ncompta", BASE).unwrap();
        assert_eq!(ok.groups, vec!["Compta".to_string(), "CN=Direction,CN=Users,DC=example,DC=local".into()]);
        assert!(validate_template(t.clone(), "CN=X,DC=autre,DC=local", BASE).is_err());
        let bad_ou = UserTemplate { ou: "OU=X,DC=autre,DC=local".into(), ..t.clone() };
        assert!(validate_template(bad_ou, "", BASE).is_err());
        assert!(validate_template(UserTemplate { name: "a/b".into(), ..t }, "", BASE).is_err());
    }

    #[test]
    fn store_roundtrip_unique_names_and_corrupt_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let s = TemplateStore::new(dir.path()).unwrap();
        let id = s.save(UserTemplate { name: "Compta".into(), ..Default::default() }).unwrap();
        assert!(s.save(UserTemplate { name: "compta".into(), ..Default::default() }).is_err());
        let mut t = s.get(&id).unwrap();
        t.title = "Comptable".into();
        assert_eq!(s.save(t).unwrap(), id);
        assert_eq!(s.list().unwrap()[0].title, "Comptable");
        assert!(s.get("../../etc/passwd").is_err());
        s.delete(&id).unwrap();
        assert!(s.list().unwrap().is_empty());
        std::fs::write(dir.path().join("user_templates.json"), "{tronqué").unwrap();
        assert!(s.list().is_err());
    }
}
