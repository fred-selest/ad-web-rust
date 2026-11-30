//! Stratégies de groupe **résultantes** d'un objet (équivalent « lecture » du RSoP / `gpresult`), portées de
//! `routes/gpo/__init__.py` (vue « applied » et « scope »).
//!
//! Calcul à partir des seuls liens `gPLink` du domaine et des OU parentes, sans interroger le poste :
//! - ordre de traitement de Windows : liens non imposés du domaine vers l'OU la plus proche (dans un conteneur,
//!   de la priorité la plus basse à la plus haute), puis liens imposés de l'OU la plus proche vers le domaine ;
//!   la dernière GPO traitée l'emporte (priorité 1) ;
//! - « Bloquer l'héritage » sur une OU écarte les liens non imposés des conteneurs au-dessus d'elle ;
//! - un lien désactivé, une GPO désactivée (en tout ou pour la partie concernée) ou introuvable est écarté.
//!
//! Non évalués (signalés à l'écran, jamais présumés) : liens de **site**, filtrage de sécurité par groupe,
//! filtres WMI, mode de traitement par boucle de rappel (loopback).

use crate::gplink;
use crate::models::{normalize_guid, Gpo};
use serde::{Deserialize, Serialize};

/// Partie de la stratégie concernée.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side { User, Computer }

impl Side {
    pub fn label(self) -> &'static str { match self { Side::User => "Configuration utilisateur", Side::Computer => "Configuration ordinateur" } }
    /// Bit de `flags` qui désactive cette partie (1 = utilisateur, 2 = ordinateur).
    fn disabled_bit(self) -> i32 { match self { Side::User => 1, Side::Computer => 2 } }
}

/// Liens portés par un conteneur (domaine ou OU) de la chaîne, du domaine vers l'objet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerLinks {
    pub dn: String,
    /// Valeur brute de `gPLink`.
    pub gplink: String,
    /// « Bloquer l'héritage » (`gPOptions` bit 0).
    pub block: bool,
}

/// Raison pour laquelle un lien trouvé sur la chaîne ne s'applique pas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Excluded {
    LinkDisabled,
    GpoDisabled,
    SideDisabled,
    BlockedBy(String),
    NotFound,
    Duplicate,
}

impl Excluded {
    pub fn label(&self) -> String {
        match self {
            Excluded::LinkDisabled => "lien désactivé".into(),
            Excluded::GpoDisabled => "stratégie entièrement désactivée".into(),
            Excluded::SideDisabled => "cette partie de la stratégie est désactivée".into(),
            Excluded::BlockedBy(dn) => format!("héritage bloqué par {dn}"),
            Excluded::NotFound => "stratégie introuvable (lien orphelin)".into(),
            Excluded::Duplicate => "déjà appliquée par un lien plus prioritaire".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedGpo {
    pub guid: String,
    /// Nom affiché ; le GUID si la GPO est introuvable.
    pub name: String,
    /// Conteneur qui porte le lien.
    pub via: String,
    pub enforced: bool,
    /// 1 = la plus prioritaire ; 0 pour une entrée écartée.
    pub precedence: usize,
    pub excluded: Option<Excluded>,
    /// Filtre WMI présent : non évalué.
    pub wmi_filter: bool,
    /// Filtrage de sécurité restreint (pas « Utilisateurs authentifiés ») ou refus explicites : non évalué.
    pub security_filtered: bool,
}

/// SID « Utilisateurs authentifiés », filtrage par défaut d'une GPO.
pub const AUTHENTICATED_USERS: &str = "S-1-5-11";

/// Stratégies applicables à un objet dont `chain` liste les conteneurs, **du domaine vers le parent direct**.
/// Renvoie d'abord les GPO appliquées (priorité croissante : 1, 2, …), puis les liens écartés.
pub fn resultant(chain: &[ContainerLinks], gpos: &[Gpo], side: Side) -> Vec<AppliedGpo> {
    // Conteneur le plus bas qui bloque l'héritage : les liens non imposés au-dessus de lui sont écartés.
    // (Sur la racine du domaine, le blocage ne concerne que les sites, non évalués.)
    let blocker = chain.iter().enumerate().skip(1).rev().find(|(_, c)| c.block).map(|(i, c)| (i, c.dn.clone()));
    let find = |guid: &str| gpos.iter().find(|g| normalize_guid(&g.guid).as_deref() == Some(guid));

    let mut excluded = Vec::new();
    // (index du conteneur, lien) retenus, séparés imposés / non imposés.
    let (mut normal, mut enforced) = (Vec::new(), Vec::new());
    for (i, c) in chain.iter().enumerate() {
        for link in gplink::parse(&c.gplink) {
            let reason = match find(&link.guid) {
                None => Some(Excluded::NotFound),
                Some(_) if !link.enabled() => Some(Excluded::LinkDisabled),
                Some(g) if g.flags & 3 == 3 => Some(Excluded::GpoDisabled),
                Some(g) if g.flags & side.disabled_bit() != 0 => Some(Excluded::SideDisabled),
                Some(_) => match &blocker {
                    Some((b, dn)) if !link.enforced() && i < *b => Some(Excluded::BlockedBy(dn.clone())),
                    _ => None,
                },
            };
            match reason {
                Some(r) => excluded.push(entry(&link.guid, find(&link.guid), &c.dn, link.enforced(), 0, Some(r))),
                None if link.enforced() => enforced.push((i, c.dn.clone(), link)),
                None => normal.push((i, c.dn.clone(), link)),
            }
        }
    }
    // Ordre de traitement : non imposés domaine → OU (chaîne dans l'ordre), puis imposés OU → domaine.
    let mut processing: Vec<(String, gplink::LinkEntry)> = normal.into_iter().map(|(_, dn, l)| (dn, l)).collect();
    let mut enf_by_level: Vec<(usize, String, Vec<gplink::LinkEntry>)> = Vec::new();
    for (i, dn, l) in enforced {
        match enf_by_level.iter_mut().find(|(j, _, _)| *j == i) { Some(level) => level.2.push(l), None => enf_by_level.push((i, dn, vec![l])) }
    }
    enf_by_level.sort_by_key(|(i, _, _)| std::cmp::Reverse(*i));
    for (_, dn, links) in enf_by_level { processing.extend(links.into_iter().map(|l| (dn.clone(), l))); }

    // Priorité : la dernière traitée = 1. Une GPO liée plusieurs fois ne compte qu'une fois (la plus prioritaire).
    let mut applied: Vec<AppliedGpo> = Vec::new();
    for (dn, link) in processing.into_iter().rev() {
        if applied.iter().any(|a| a.guid == link.guid) {
            excluded.push(entry(&link.guid, find(&link.guid), &dn, link.enforced(), 0, Some(Excluded::Duplicate)));
            continue;
        }
        let precedence = applied.len() + 1;
        applied.push(entry(&link.guid, find(&link.guid), &dn, link.enforced(), precedence, None));
    }
    applied.extend(excluded);
    applied
}

fn entry(guid: &str, gpo: Option<&Gpo>, via: &str, enforced: bool, precedence: usize, excluded: Option<Excluded>) -> AppliedGpo {
    AppliedGpo {
        guid: guid.to_string(),
        name: gpo.map(|g| g.name.clone()).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| guid.to_string()),
        via: via.to_string(), enforced, precedence, excluded,
        wmi_filter: gpo.is_some_and(|g| !g.wmi_filter.trim().is_empty()),
        security_filtered: gpo.is_some_and(|g| !g.deny_sids.is_empty()
            || (!g.allow_sids.is_empty() && !g.allow_sids.iter().any(|s| s.eq_ignore_ascii_case(AUTHENTICATED_USERS)))),
    }
}

/// Conteneurs susceptibles de porter des liens de GPO entre la racine du domaine et l'objet `dn` (exclu),
/// du domaine vers le parent direct : la racine puis les OU. Les conteneurs `CN=` (ex. `CN=Users`) ne portent
/// pas de liens et sont ignorés. `None` si `dn` n'est pas dans `base_dn`.
pub fn ancestors(dn: &str, base_dn: &str) -> Option<Vec<String>> {
    if !crate::security::dn_within(dn, base_dn) { return None; }
    let mut out = Vec::new();
    let mut cur = dn.trim();
    // Un conteneur (OU ou domaine) se compte lui-même : ses propres liens s'appliquent à ses objets.
    let is_container = |d: &str| d.eq_ignore_ascii_case(base_dn.trim()) || d.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("ou="));
    let include_self = is_container(cur);
    if include_self { out.push(cur.to_string()); }
    while !cur.eq_ignore_ascii_case(base_dn.trim()) {
        cur = crate::offboarding::parent_dn(cur)?;
        if is_container(cur) { out.push(cur.to_string()); }
    }
    out.reverse();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "DC=example,DC=local";
    const A: &str = "{AAAAAAAA-0000-0000-0000-000000000001}";
    const B: &str = "{BBBBBBBB-0000-0000-0000-000000000002}";
    const C: &str = "{CCCCCCCC-0000-0000-0000-000000000003}";
    const D: &str = "{DDDDDDDD-0000-0000-0000-000000000004}";

    fn gpo(guid: &str, name: &str, flags: i32) -> Gpo {
        Gpo { dn: format!("CN={guid},CN=Policies,CN=System,{BASE}"), name: name.into(), guid: guid.into(), flags, status: String::new(),
              modified: None, user_version: None, computer_version: None, wmi_filter: String::new(), allow_sids: Vec::new(), deny_sids: Vec::new() }
    }
    fn link(guid: &str, opts: u32) -> String { format!("[LDAP://cn={guid},cn=policies,cn=system,{BASE};{opts}]") }
    fn c(dn: &str, gplink: String, block: bool) -> ContainerLinks { ContainerLinks { dn: dn.into(), gplink, block } }
    fn names(v: &[AppliedGpo]) -> Vec<(&str, usize)> { v.iter().filter(|a| a.excluded.is_none()).map(|a| (a.name.as_str(), a.precedence)).collect() }

    #[test]
    fn closest_ou_wins_and_last_link_in_container_has_priority() {
        let gpos = [gpo(A, "Domaine", 0), gpo(B, "OU-bas", 0), gpo(C, "OU-haut", 0)];
        // Dans un gPLink, la dernière entrée est la plus prioritaire.
        let chain = [c(BASE, link(A, 0), false), c("OU=Compta,DC=example,DC=local", format!("{}{}", link(C, 0), link(B, 0)), false)];
        assert_eq!(names(&resultant(&chain, &gpos, Side::User)), [("OU-bas", 1), ("OU-haut", 2), ("Domaine", 3)]);
    }

    #[test]
    fn block_inheritance_drops_parent_links_but_not_enforced_ones() {
        let gpos = [gpo(A, "Domaine imposée", 0), gpo(B, "Domaine", 0), gpo(C, "OU", 0)];
        let ou = "OU=Paris,DC=example,DC=local";
        let chain = [c(BASE, format!("{}{}", link(A, gplink::LINK_ENFORCED), link(B, 0)), false), c(ou, link(C, 0), true)];
        let r = resultant(&chain, &gpos, Side::Computer);
        // L'imposée passe le blocage et l'emporte sur tout.
        assert_eq!(names(&r), [("Domaine imposée", 1), ("OU", 2)]);
        let blocked = r.iter().find(|a| a.name == "Domaine").unwrap();
        assert_eq!(blocked.excluded, Some(Excluded::BlockedBy(ou.into())));
    }

    #[test]
    fn enforced_higher_up_beats_enforced_lower_down() {
        let gpos = [gpo(A, "Domaine", 0), gpo(B, "OU", 0)];
        let chain = [c(BASE, link(A, gplink::LINK_ENFORCED), false), c("OU=X,DC=example,DC=local", link(B, gplink::LINK_ENFORCED), false)];
        assert_eq!(names(&resultant(&chain, &gpos, Side::User)), [("Domaine", 1), ("OU", 2)]);
    }

    #[test]
    fn disabled_links_parts_orphans_and_duplicates_are_explained() {
        let gpos = [gpo(A, "Lien off", 0), gpo(B, "Partie user off", 1), gpo(C, "Tout off", 3)];
        let ou = "OU=X,DC=example,DC=local";
        let chain = [c(BASE, format!("{}{}{}", link(A, gplink::LINK_DISABLED), link(B, 0), link(C, 0)), false),
                     c(ou, format!("{}{}", link(D, 0), link(B, 0)), false)];
        let user = resultant(&chain, &gpos, Side::User);
        assert!(names(&user).is_empty());
        let why = |n: &str| user.iter().find(|a| a.name == n).and_then(|a| a.excluded.clone());
        assert_eq!(why("Lien off"), Some(Excluded::LinkDisabled));
        assert_eq!(why("Partie user off"), Some(Excluded::SideDisabled));
        assert_eq!(why("Tout off"), Some(Excluded::GpoDisabled));
        assert_eq!(why(D), Some(Excluded::NotFound));
        // Côté ordinateur, B s'applique une fois (lien de l'OU, plus prioritaire) ; l'autre lien est un doublon.
        let comp = resultant(&chain, &gpos, Side::Computer);
        assert_eq!(names(&comp), [("Partie user off", 1)]);
        let dup = comp.iter().find(|a| a.excluded == Some(Excluded::Duplicate)).unwrap();
        assert_eq!(dup.via, BASE);
    }

    #[test]
    fn filters_are_flagged_not_evaluated() {
        let mut g = gpo(A, "Filtrée", 0);
        g.allow_sids = vec!["S-1-5-21-1-2-3-1105".into()];
        g.wmi_filter = "[example.local;{X};0]".into();
        let mut open = gpo(B, "Ouverte", 0);
        open.allow_sids = vec![AUTHENTICATED_USERS.into()];
        let r = resultant(&[c(BASE, format!("{}{}", link(A, 0), link(B, 0)), false)], &[g, open], Side::User);
        assert!(r[1].security_filtered && r[1].wmi_filter);
        assert!(!r[0].security_filtered && !r[0].wmi_filter);
    }

    #[test]
    fn ancestors_keep_domain_and_ous_only() {
        assert_eq!(ancestors("CN=Dupont\\, Jean,OU=Paris,OU=Compta,DC=example,DC=local", BASE).unwrap(),
                   [BASE, "OU=Compta,DC=example,DC=local", "OU=Paris,OU=Compta,DC=example,DC=local"]);
        assert_eq!(ancestors("CN=Jean,CN=Users,DC=example,DC=local", BASE).unwrap(), [BASE]);
        // Une OU compte ses propres liens.
        assert_eq!(ancestors("OU=Compta,DC=example,DC=local", BASE).unwrap(), [BASE, "OU=Compta,DC=example,DC=local"]);
        assert_eq!(ancestors(BASE, BASE).unwrap(), [BASE]);
        assert!(ancestors("CN=x,DC=autre,DC=local", BASE).is_none());
    }
}
