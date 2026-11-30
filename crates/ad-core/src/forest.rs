//! Vue forêt : domaines (crossRef), niveaux fonctionnels, approbations de confiance.
//! Lecture seule dans la partition Configuration et `CN=System` ; aucune écriture.

use crate::{Result, models::AuthContext};
use ldap3::Scope;
use std::collections::HashMap;

/// Instantané de la forêt lue via LDAP (lecture seule).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForestSnapshot {
    /// DN de la racine de forêt (CN=Configuration,...).
    pub root_dn: String,
    /// Noms DNS des domaines membres (crossRef portant FLAG_CR_NTDS_DOMAIN).
    pub domains: Vec<String>,
    /// Niveaux fonctionnels de la forêt et du domaine courant (`msDS-Behavior-Version`).
    pub functional_levels: Vec<String>,
    /// Approbations de confiance du domaine courant (objets `trustedDomain`).
    pub trusts: Vec<String>,
    /// Plus de `limit` partitions : seule la première page est lue.
    pub truncated: bool,
}

/// `systemFlags` d'un crossRef : partition de domaine AD (et non partition d'application DNS).
const FLAG_CR_NTDS_DOMAIN: i64 = 0x2;

fn attr(attrs: &HashMap<String, Vec<String>>, key: &str) -> String {
    attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, v)| v.first()).cloned().unwrap_or_default()
}

/// Nom DNS d'un crossRef s'il désigne un domaine, `None` pour Configuration, Schéma
/// et partitions d'application (`DomainDnsZones`, `ForestDnsZones`).
pub fn domain_name(attrs: &HashMap<String, Vec<String>>) -> Option<String> {
    let flags = attr(attrs, "systemFlags");
    let nc = attr(attrs, "nCName").to_ascii_lowercase();
    if nc.contains("cn=configuration") || nc.contains("cn=schema") { return None; }
    match flags.trim().parse::<i64>() {
        Ok(f) if f & FLAG_CR_NTDS_DOMAIN == 0 => return None,
        Ok(_) => {}
        // systemFlags illisible : écarter au moins les partitions DNS connues.
        Err(_) => {
            let n = attr(attrs, "dnsRoot").to_ascii_lowercase();
            if n.starts_with("domaindnszones.") || n.starts_with("forestdnszones.")
                || nc.starts_with("dc=domaindnszones,") || nc.starts_with("dc=forestdnszones,") { return None; }
        }
    }
    let mut name = attr(attrs, "dnsRoot");
    if !name.contains('.') { name = attr(attrs, "nETBIOSName"); }
    if name.is_empty() || (name.len() == 36 && name.contains('-')) { return None; }
    Some(name)
}

/// Libellé d'un `msDS-Behavior-Version`.
pub fn behavior_label(v: &str) -> String {
    let name = match v.trim() {
        "0" => "Windows 2000", "1" => "Windows Server 2003 intermédiaire", "2" => "Windows Server 2003",
        "3" => "Windows Server 2008", "4" => "Windows Server 2008 R2", "5" => "Windows Server 2012",
        "6" => "Windows Server 2012 R2", "7" => "Windows Server 2016", "10" => "Windows Server 2025",
        other => return format!("niveau {other}"),
    };
    name.to_string()
}

/// Description d'un objet `trustedDomain` : partenaire, sens et type.
pub fn trust_label(attrs: &HashMap<String, Vec<String>>) -> Option<String> {
    let partner = attr(attrs, "trustPartner");
    let partner = if partner.is_empty() { attr(attrs, "cn") } else { partner };
    if partner.is_empty() { return None; }
    let dir = match attr(attrs, "trustDirection").trim() {
        "1" => "entrante", "2" => "sortante", "3" => "bidirectionnelle", _ => "désactivée",
    };
    let attributes = attr(attrs, "trustAttributes").trim().parse::<i64>().unwrap_or(0);
    let kind = if attributes & 0x8 != 0 { "forêt" }
        else if attributes & 0x20 != 0 { "intra-forêt" }
        else if attr(attrs, "trustType").trim() == "3" { "royaume Kerberos" }
        else { "externe" };
    Some(format!("{partner} ({kind}, {dir})"))
}

/// Lit les domaines de la forêt via `crossRef`, les niveaux fonctionnels et les approbations.
pub fn read_forest(ctx: &AuthContext, dir: &crate::ldap_dir::LdapDirectory, limit: usize) -> Result<ForestSnapshot> {
    let config = format!("CN=Configuration,{}", ctx.base_dn);
    let partitions = format!("CN=Partitions,{config}");
    let entries = dir.search_entries(ctx, &partitions, Scope::OneLevel, "(objectClass=crossRef)",
        &["cn", "dnsRoot", "nETBIOSName", "nCName", "systemFlags"], limit + 1)?;
    let mut snapshot = ForestSnapshot { root_dn: config.clone(), ..Default::default() };
    for e in entries.iter().take(limit) {
        if let Some(name) = domain_name(&e.attrs) {
            if !snapshot.domains.iter().any(|d| d.eq_ignore_ascii_case(&name)) { snapshot.domains.push(name); }
        }
    }
    snapshot.truncated = entries.len() > limit;
    // Niveaux fonctionnels : CN=Partitions (forêt) et tête du domaine (domaine).
    for (label, base) in [("Forêt", partitions.as_str()), ("Domaine", ctx.base_dn.as_str())] {
        if let Ok(found) = dir.search_entries(ctx, base, Scope::Base, "(objectClass=*)", &["msDS-Behavior-Version"], 1) {
            if let Some(e) = found.first() {
                let v = attr(&e.attrs, "msDS-Behavior-Version");
                if !v.is_empty() { snapshot.functional_levels.push(format!("{label} : {}", behavior_label(&v))); }
            }
        }
    }
    // Approbations : objets trustedDomain du domaine courant (absence = aucune approbation).
    let system = format!("CN=System,{}", ctx.base_dn);
    if let Ok(found) = dir.search_entries(ctx, &system, Scope::OneLevel, "(objectClass=trustedDomain)",
        &["cn", "trustPartner", "trustDirection", "trustType", "trustAttributes"], limit) {
        snapshot.trusts = found.iter().filter_map(|e| trust_label(&e.attrs)).collect();
    }
    Ok(snapshot)
}

/// Les cinq rôles FSMO (maîtres d'opérations) et l'objet qui porte chacun d'eux (`fSMORoleOwner`).
pub fn fsmo_objects(base_dn: &str) -> [(&'static str, String); 5] {
    [
        ("Contrôleur de schéma", format!("CN=Schema,CN=Configuration,{base_dn}")),
        ("Maître d'attribution de noms de domaine", format!("CN=Partitions,CN=Configuration,{base_dn}")),
        ("Émulateur PDC", base_dn.to_string()),
        ("Maître RID", format!("CN=RID Manager$,CN=System,{base_dn}")),
        ("Maître d'infrastructure", format!("CN=Infrastructure,{base_dn}")),
    ]
}

/// Nom du serveur titulaire à partir du DN `CN=NTDS Settings,CN=<SERVEUR>,CN=Servers,CN=<Site>,…`.
pub fn fsmo_server(owner_dn: &str) -> String {
    let mut parts = owner_dn.split(',').map(str::trim);
    match (parts.next(), parts.next()) {
        (Some(first), Some(second)) if first.eq_ignore_ascii_case("CN=NTDS Settings") =>
            second.split_once('=').map(|(_, v)| v.to_string()).unwrap_or_default(),
        _ => owner_dn.to_string(),
    }
}

/// Site AD du titulaire (`CN=<Site>` après `CN=Servers`), vide si absent.
pub fn fsmo_site(owner_dn: &str) -> String {
    let parts: Vec<&str> = owner_dn.split(',').map(str::trim).collect();
    parts.iter().position(|p| p.eq_ignore_ascii_case("CN=Servers"))
        .and_then(|i| parts.get(i + 1)).and_then(|p| p.split_once('=')).map(|(_, v)| v.to_string()).unwrap_or_default()
}

/// Titulaire de chaque rôle FSMO : `(rôle, serveur ou message d'erreur, lisible)`.
pub fn read_fsmo(ctx: &AuthContext, dir: &crate::ldap_dir::LdapDirectory) -> Vec<crate::models::FsmoRole> {
    fsmo_objects(&ctx.base_dn).into_iter().map(|(role, dn)| {
        match dir.search_entries(ctx, &dn, Scope::Base, "(objectClass=*)", &["fSMORoleOwner"], 1) {
            Ok(found) => {
                let owner = found.first().map(|e| attr(&e.attrs, "fSMORoleOwner")).unwrap_or_default();
                if owner.is_empty() { crate::models::FsmoRole { role: role.into(), server: String::new(), site: String::new(), error: Some("attribut absent ou illisible".into()) } }
                else { crate::models::FsmoRole { role: role.into(), server: fsmo_server(&owner), site: fsmo_site(&owner), error: None } }
            }
            Err(e) => crate::models::FsmoRole { role: role.into(), server: String::new(), site: String::new(), error: Some(e.to_string()) },
        }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthContext, Role};

    fn ctx() -> AuthContext {
        AuthContext { id: "c".into(), server: "s".into(), port: 389, ssl: false, start_tls: false,
            base_dn: "DC=example,DC=local".into(), bind_dn: "EXAMPLE\\jean".into(), domain: "example.local".into(),
            username: "jean".into(), role: Role::Operator, groups: vec![] }
    }

    #[test]
    fn read_forest_reports_session_error_without_connection() {
        let dir = crate::ldap_dir::LdapDirectory::new(std::time::Duration::from_secs(1));
        // Pas de connexion LDAP établie : read_forest remonte l'erreur de session.
        assert!(read_forest(&ctx(), &dir, 10).is_err());
    }

    #[test]
    fn fsmo_owner_is_read_from_ntds_settings_dn() {
        let dn = "CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=example,DC=local";
        assert_eq!(fsmo_server(dn), "DC01");
        assert_eq!(fsmo_site(dn), "Default-First-Site-Name");
        assert_eq!(fsmo_server("CN=autre"), "CN=autre");
        assert_eq!(fsmo_objects("DC=x")[3].1, "CN=RID Manager$,CN=System,DC=x");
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

    fn attrs(pairs: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
        pairs.iter().map(|(k, v)| (k.to_string(), vec![v.to_string()])).collect()
    }

    #[test]
    fn domain_name_keeps_only_domain_partitions() {
        // Valeurs standard AD : partitions DNS systemFlags=5, Configuration/Schéma=1, domaine=3.
        let dns = attrs(&[("dnsRoot", "DomainDnsZones.EXAMPLE.local"), ("nCName", "DC=DomainDnsZones,DC=example,DC=local"), ("systemFlags", "5")]);
        let forest_dns = attrs(&[("dnsRoot", "ForestDnsZones.EXAMPLE.local"), ("nCName", "DC=ForestDnsZones,DC=example,DC=local"), ("systemFlags", "5")]);
        let conf = attrs(&[("cn", "Enterprise Configuration"), ("nCName", "CN=Configuration,DC=example,DC=local"), ("systemFlags", "1")]);
        let dom = attrs(&[("dnsRoot", "EXAMPLE.local"), ("nETBIOSName", "EXAMPLE"), ("nCName", "DC=example,DC=local"), ("systemFlags", "3")]);
        assert_eq!(domain_name(&dns), None);
        assert_eq!(domain_name(&forest_dns), None);
        assert_eq!(domain_name(&conf), None);
        assert_eq!(domain_name(&dom).as_deref(), Some("EXAMPLE.local"));
    }

    #[test]
    fn domain_name_without_system_flags_still_drops_dns_zones() {
        let dns = attrs(&[("dnsRoot", "DomainDnsZones.corp.example"), ("nCName", "DC=DomainDnsZones,DC=corp,DC=example")]);
        let dom = attrs(&[("DNSROOT", "corp.example"), ("nCName", "DC=corp,DC=example")]);
        assert_eq!(domain_name(&dns), None);
        assert_eq!(domain_name(&dom).as_deref(), Some("corp.example"));
    }

    #[test]
    fn behavior_and_trust_labels() {
        assert_eq!(behavior_label("7"), "Windows Server 2016");
        assert_eq!(behavior_label("42"), "niveau 42");
        let t = attrs(&[("trustPartner", "partner.example"), ("trustDirection", "3"), ("trustType", "2"), ("trustAttributes", "8")]);
        assert_eq!(trust_label(&t).as_deref(), Some("partner.example (forêt, bidirectionnelle)"));
        let ext = attrs(&[("cn", "old.example"), ("trustDirection", "2"), ("trustType", "2")]);
        assert_eq!(trust_label(&ext).as_deref(), Some("old.example (externe, sortante)"));
    }
}
