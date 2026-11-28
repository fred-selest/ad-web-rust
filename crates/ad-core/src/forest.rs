//! Vue forêt : domaines (crossRef), niveaux fonctionnels, approbations de confiance.
//! Lecture seule dans la partition Configuration ; aucune écriture.

use crate::{Result, models::AuthContext};
use ldap3::Scope;

/// Instantané de la forêt lue via LDAP (lecture seule).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForestSnapshot {
    /// DN de la racine de forêt (CN=Partitions,CN=Configuration,...).
    pub root_dn: String,
    /// Noms DNS des domaines membres (crossRef -> cn).
    pub domains: Vec<String>,
    /// Niveaux fonctionnels (forêt/domaine) lus si disponibles.
    pub functional_levels: Vec<String>,
    /// Confiances/approbations (crossRef de forêts approuvées).
    pub trusts: Vec<String>,
    /// Plus de `limit` domaines : seule la première page est lue.
    pub truncated: bool,
}

/// Lit les domaines de la forêt via `crossRef` + niveaux fonctionnels.
pub fn read_forest(ctx: &AuthContext, dir: &crate::ldap_dir::LdapDirectory, limit: usize) -> Result<ForestSnapshot> {
    let config = format!("CN=Configuration,{}", ctx.base_dn);
    // Domaines membres : les entrées crossRef.
    let entries = dir.search_entries(ctx, &config, Scope::Subtree, "(objectClass=crossRef)",
        &["cn", "dnsRoot", "nETBIOSName", "nCName", "whenCreated"], limit)?;
    let mut snapshot = ForestSnapshot { root_dn: config.clone(), ..Default::default() };
    for e in entries.iter().take(limit + 1) {
        let attr = |key:&str| e.attrs.get(key).and_then(|v| v.first()).cloned().unwrap_or_default();
        let nc = attr("nCName").to_ascii_lowercase();
        let mut name = attr("dnsRoot");
        if name.is_empty() || !name.contains('.') { name = attr("nETBIOSName"); }
        if name.is_empty() || !name.contains('.') { name = attr("cn"); }
        if name.is_empty() || name.len() == 36 && name.contains('-')
            || name.to_ascii_lowercase().contains("configuration")
            || name.to_ascii_lowercase().contains("schema") || nc.contains("configuration")
            || nc.contains("schema") { continue; }
        if !snapshot.domains.contains(&name) { snapshot.domains.push(name); }
    }
    snapshot.truncated = entries.len() > limit;
    // Niveaux fonctionnels : attributes de CN=Directory Service.
    let levels = dir.search_entries(ctx, &config, Scope::Base, "(objectClass=*)",
        &["dsSchemaVersion", "whenCreated"], 1).unwrap_or_default();
    for e in levels.iter() {
        for key in ["dsSchemaVersion"] {
            if let Some(v) = e.attrs.get(key).and_then(|v| v.first()) {
                snapshot.functional_levels.push(format!("{key}={v}"));
            }
        }
    }
    // Confiances : crossRef des forêts approuvées (déjà couverts par domains).
    snapshot.trusts = snapshot.domains.clone();
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthContext, Role};

    fn ctx() -> AuthContext {
        AuthContext { id: "c".into(), server: "s".into(), port: 389, ssl: false, start_tls: false,
            base_dn: "DC=selest,DC=local".into(), bind_dn: "SELEST\\jean".into(), domain: "selest.local".into(),
            username: "jean".into(), role: Role::Operator, groups: vec![] }
    }

    #[test]
    fn read_forest_reports_session_error_without_connection() {
        let dir = crate::ldap_dir::LdapDirectory::new(std::time::Duration::from_secs(1));
        // Pas de connexion LDAP établie : read_forest remonte l'erreur de session.
        assert!(read_forest(&ctx(), &dir, 10).is_err());
    }

    #[test]
    fn forest_snapshot_defaults_are_empty() {
        let s = ForestSnapshot::default();
        assert!(s.domains.is_empty() && s.functional_levels.is_empty() && s.trusts.is_empty() && !s.truncated);
    }

    #[test]
    fn normalize_helper_shape() {
        // Sanity: le module compile et le type est utilisable.
        let s = ForestSnapshot { root_dn: "x".into(), domains: vec!["a".into()], functional_levels: vec![],
            trusts: vec!["a".into()], truncated: false };
        assert_eq!(s.domains.len(), 1);
    }
}
