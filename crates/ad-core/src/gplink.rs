//! Manipulation de l'attribut `gPLink` (liens de GPO d'une OU ou du domaine), portée de `core/gpo.py`.
//!
//! Format : `[LDAP://cn={GUID},cn=policies,cn=system,DC=…;options]…`, options bit 0 = lien désactivé,
//! bit 1 = imposé. Dans la chaîne, la **dernière** entrée a la priorité la plus haute (ordre 1 dans GPMC).

use crate::models::normalize_guid;

pub const LINK_DISABLED: u32 = 1;
pub const LINK_ENFORCED: u32 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkEntry {
    /// DN de la GPO tel qu'écrit dans le lien.
    pub dn: String,
    /// GUID normalisé (majuscules, accolades).
    pub guid: String,
    pub options: u32,
}

impl LinkEntry {
    pub fn enabled(&self) -> bool { self.options & LINK_DISABLED == 0 }
    pub fn enforced(&self) -> bool { self.options & LINK_ENFORCED != 0 }
}

/// Entrées dans l'ordre de la chaîne ; une entrée illisible est ignorée (et donc retirée à la réécriture,
/// comme le fait GPMC pour un lien vers une GPO inexistante).
pub fn parse(raw: &str) -> Vec<LinkEntry> {
    raw.split('[').filter_map(|chunk| {
        let chunk = chunk.trim().trim_end_matches(']');
        let (uri, opts) = chunk.rsplit_once(';')?;
        let dn = uri.strip_prefix("LDAP://").or_else(|| uri.strip_prefix("ldap://"))?.to_string();
        let first = dn.split(',').next()?;
        let guid = normalize_guid(first.split_once('=').map(|(_, v)| v).unwrap_or(""))?;
        Some(LinkEntry { dn, guid, options: opts.trim().parse().ok()? })
    }).collect()
}

pub fn format(links: &[LinkEntry]) -> String {
    links.iter().map(|l| format!("[LDAP://{};{}]", l.dn, l.options)).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkAction { Add, Remove, Enable, Disable, Enforce, Unenforce, Up, Down }

impl LinkAction {
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim() {
            "add" => Self::Add, "remove" => Self::Remove, "enable" => Self::Enable, "disable" => Self::Disable,
            "enforce" => Self::Enforce, "unenforce" => Self::Unenforce, "up" => Self::Up, "down" => Self::Down,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Add => "Lien ajouté", Self::Remove => "Lien supprimé", Self::Enable => "Lien activé",
            Self::Disable => "Lien désactivé", Self::Enforce => "Lien imposé", Self::Unenforce => "Lien non imposé",
            Self::Up => "Priorité augmentée", Self::Down => "Priorité diminuée",
        }
    }
}

/// Nouvelle valeur de `gPLink` après `action` sur la GPO `guid`. Un nouveau lien prend la priorité la plus haute.
pub fn apply(raw: &str, guid: &str, action: LinkAction, base_dn: &str) -> Result<String, String> {
    let guid = normalize_guid(guid).ok_or("GUID de GPO invalide")?;
    let mut links = parse(raw);
    let index = links.iter().position(|l| l.guid == guid);
    match (action, index) {
        (LinkAction::Add, Some(_)) => return Err("cette stratégie est déjà liée à cette cible".into()),
        (LinkAction::Add, None) => links.push(LinkEntry { dn: format!("cn={guid},cn=policies,cn=system,{base_dn}"), guid, options: 0 }),
        (_, None) => return Err("ce lien n'existe pas (ou plus)".into()),
        (LinkAction::Remove, Some(i)) => { links.remove(i); }
        (LinkAction::Enable, Some(i)) => links[i].options &= !LINK_DISABLED,
        (LinkAction::Disable, Some(i)) => links[i].options |= LINK_DISABLED,
        (LinkAction::Enforce, Some(i)) => links[i].options |= LINK_ENFORCED,
        (LinkAction::Unenforce, Some(i)) => links[i].options &= !LINK_ENFORCED,
        // Monter = priorité plus haute = vers la fin de la chaîne.
        (LinkAction::Up, Some(i)) => { if i + 1 < links.len() { links.swap(i, i + 1); } else { return Err("déjà en priorité 1".into()); } }
        (LinkAction::Down, Some(i)) => { if i > 0 { links.swap(i, i - 1); } else { return Err("déjà en dernière priorité".into()); } }
    }
    Ok(format(&links))
}

/// Ordre GPMC (1 = priorité la plus haute) de la GPO dans ce gPLink.
pub fn link_order(raw: &str, guid: &str) -> Option<usize> {
    let guid = normalize_guid(guid)?;
    let links = parse(raw);
    links.iter().position(|l| l.guid == guid).map(|i| links.len() - i)
}

/// État d'une GPO (attribut `flags`) : 0 activée, 1 paramètres utilisateur désactivés, 2 ordinateur désactivés, 3 désactivée.
pub fn status_label(flags: i32) -> &'static str {
    match flags {
        0 => "Activée", 1 => "Paramètres utilisateur désactivés", 2 => "Paramètres ordinateur désactivés",
        3 => "Désactivée", _ => "Inconnu",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "DC=example,DC=local";
    const A: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";
    const B: &str = "{6AC1786C-016F-11D2-945F-00C04FB984F9}";

    #[test]
    fn parse_and_format_round_trip_keep_order_and_case() {
        let raw = format!("[LDAP://cn={A},cn=policies,cn=system,{BASE};0][LDAP://CN={},CN=Policies,CN=System,{BASE};3]", B.to_lowercase());
        let l = parse(&raw);
        assert_eq!(l.len(), 2);
        assert_eq!(l[1].guid, B);
        assert!(!l[1].enabled() && l[1].enforced());
        assert_eq!(format(&l), raw);
        assert!(parse("[garbage][LDAP://cn=pas-un-guid,cn=x;0]").is_empty());
    }

    #[test]
    fn actions_change_only_the_target_link() {
        let raw = apply("", A, LinkAction::Add, BASE).unwrap();
        let raw = apply(&raw, B, LinkAction::Add, BASE).unwrap();
        assert_eq!(link_order(&raw, B), Some(1), "nouveau lien = priorité 1");
        assert!(apply(&raw, A, LinkAction::Add, BASE).is_err());
        let raw = apply(&raw, A, LinkAction::Disable, BASE).unwrap();
        let raw = apply(&raw, A, LinkAction::Enforce, BASE).unwrap();
        let l = parse(&raw);
        assert_eq!((l[0].options, l[1].options), (3, 0));
        let raw = apply(&raw, A, LinkAction::Up, BASE).unwrap();
        assert_eq!(link_order(&raw, A), Some(1));
        assert!(apply(&raw, A, LinkAction::Up, BASE).is_err());
        let raw = apply(&raw, A, LinkAction::Remove, BASE).unwrap();
        assert_eq!(parse(&raw).len(), 1);
        assert!(apply(&raw, A, LinkAction::Enable, BASE).is_err(), "lien disparu");
        assert!(apply(&raw, "pas-un-guid", LinkAction::Add, BASE).is_err());
        assert_eq!(apply(&raw, B, LinkAction::Remove, BASE).unwrap(), "");
    }
}
