//! Groupes AD qui donnent un rôle dans AD Web (porté de `core/granular_permissions.py`, mappage groupe → droits).
//!
//! Les groupes intégrés (Domain Admins, Administrateurs…, voir [`Role::from_groups`]) restent toujours Admin :
//! ce réglage **ajoute** des groupes, il ne peut retirer de droit à personne ni verrouiller l'accès Admin.
//! Comparaison sur le CN exact du groupe, sans résolution des groupes imbriqués (échec fermé, comme le rôle intégré).
//! Fichier `data/roles.json`, lu à chaque connexion : une modification vaut pour les connexions suivantes.

use crate::models::{group_cn, Role};
use crate::{jsonstore, AdError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MAX_GROUPS: usize = 30;
const FILE: &str = "roles.json";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMap {
    /// Noms (CN) de groupes qui donnent le rôle Opérateur.
    #[serde(default)] pub operator: Vec<String>,
    /// Noms (CN) de groupes qui donnent le rôle Admin.
    #[serde(default)] pub admin: Vec<String>,
}

impl RoleMap {
    fn path(data_dir: &Path) -> PathBuf { data_dir.join(FILE) }

    /// Réglage enregistré ; absent = aucun groupe ajouté. Un fichier illisible est une erreur (jamais « vide »).
    pub fn load(data_dir: &Path) -> Result<Self> { Ok(jsonstore::read(&Self::path(data_dir))?.unwrap_or_default()) }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        jsonstore::ensure_private_dir(data_dir)?;
        // Archivage avant réécriture : une erreur de réglage des rôles est réversible.
        jsonstore::backup_before_write(&Self::path(data_dir), data_dir)?;
        jsonstore::write_atomic(&Self::path(data_dir), self)
    }

    /// Analyse une liste saisie (un nom de groupe par ligne, `CN=…` accepté) ; doublons retirés.
    pub fn parse_list(raw: &str) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let name = line.strip_prefix("CN=").or_else(|| line.strip_prefix("cn=")).unwrap_or(line);
            let name = name.split(',').next().unwrap_or("").trim();
            if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control() || "<>\"*()\\;".contains(c)) {
                return Err(AdError::Config(format!("nom de groupe invalide : {line}")));
            }
            if !out.iter().any(|o| o.eq_ignore_ascii_case(name)) { out.push(name.to_string()); }
        }
        if out.len() > MAX_GROUPS { return Err(AdError::Config(format!("{MAX_GROUPS} groupes au plus par rôle"))); }
        Ok(out)
    }

    /// Rôle effectif : le plus élevé entre le rôle intégré et celui donné par les groupes configurés.
    pub fn effective(&self, builtin: Role, groups: &[String]) -> Role {
        let cns: Vec<String> = groups.iter().map(|g| group_cn(g)).collect();
        let has = |list: &[String]| list.iter().any(|n| cns.contains(&n.trim().to_uppercase()));
        let mapped = if has(&self.admin) { Role::Admin } else if has(&self.operator) { Role::Operator } else { Role::ReadOnly };
        rank_max(builtin, mapped)
    }
}

fn rank(r: Role) -> u8 { match r { Role::ReadOnly => 0, Role::Operator => 1, Role::Admin => 2 } }
fn rank_max(a: Role, b: Role) -> Role { if rank(b) > rank(a) { b } else { a } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_groups_raise_but_never_lower_the_role() {
        let m = RoleMap { operator: vec!["Support informatique".into()], admin: vec!["Admins AD Web".into()] };
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(m.effective(Role::ReadOnly, &g(&["CN=Support Informatique,OU=Groupes,DC=example,DC=local"])), Role::Operator);
        assert_eq!(m.effective(Role::Operator, &g(&["CN=Admins AD Web,OU=Groupes,DC=example,DC=local"])), Role::Admin);
        assert_eq!(m.effective(Role::Admin, &g(&["CN=Support informatique,DC=x"])), Role::Admin, "jamais abaissé");
        assert_eq!(m.effective(Role::ReadOnly, &g(&["CN=Support informatique 2,DC=x"])), Role::ReadOnly, "CN exact, pas de sous-chaîne");
        assert_eq!(RoleMap::default().effective(Role::ReadOnly, &g(&["CN=Support informatique,DC=x"])), Role::ReadOnly);
    }

    #[test]
    fn list_parsing_validates_and_dedups() {
        assert_eq!(RoleMap::parse_list("Support\n\nCN=Helpdesk N2,OU=G,DC=x\nsupport\n").unwrap(), ["Support", "Helpdesk N2"]);
        for bad in ["a*", "(x)", "a\\b", &"x".repeat(65)] { assert!(RoleMap::parse_list(bad).is_err(), "{bad}"); }
        let many: String = (0..=MAX_GROUPS).map(|i| format!("G{i}\n")).collect();
        assert!(RoleMap::parse_list(&many).is_err());
    }

    #[test]
    fn permission_matrix_lists_each_permission_once() {
        use crate::models::Permission;
        for (i, p) in Permission::ALL.iter().enumerate() {
            assert!(!Permission::ALL[i + 1..].contains(p), "{p:?} en double");
            assert!(!p.label().is_empty());
        }
    }

    #[test]
    fn save_and_load_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(RoleMap::load(d.path()).unwrap(), RoleMap::default());
        let m = RoleMap { operator: vec!["Support".into()], admin: vec![] };
        m.save(d.path()).unwrap();
        assert_eq!(RoleMap::load(d.path()).unwrap(), m);
        std::fs::write(d.path().join(FILE), "{").unwrap();
        assert!(RoleMap::load(d.path()).is_err(), "fichier illisible : erreur, jamais vide");
    }
}
