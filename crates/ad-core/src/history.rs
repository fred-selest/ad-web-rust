//! Journal des changements du domaine (« boîte noire »), porté de `core/domain_history.py`.
//!
//! Une **photo** enregistre l'état utile de l'annuaire (comptes, groupes et membres, ordinateurs,
//! OU et liens de GPO, GPO). Deux photos comparées donnent des **événements** classés par gravité ;
//! certains sont **annulables** : l'opération inverse est recalculée côté serveur à partir des photos
//! stockées, le navigateur ne transmet que l'identifiant de l'événement.
//!
//! Les objets sont suivis par `objectGUID` : un compte déplacé reste le même objet.
//! Les attributs volatils (dernière connexion…) sont exclus pour ne montrer que de vrais changements.
//! Sensibilité : équivalente au journal d'audit (aucun mot de passe).

use crate::{jsonstore, models::Severity, security::{dn_within, sha256_hex}, AdError, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::Mutex};

/// Nombre de photos conservées par domaine (les plus anciennes sont purgées).
pub const MAX_SNAPSHOTS: usize = 90;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapUser {
    pub dn: String,
    pub name: String,
    #[serde(default)] pub upn: String,
    #[serde(default)] pub mail: String,
    pub enabled: bool,
    pub pwd_never_expires: bool,
    pub admin: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapGroup {
    pub dn: String,
    pub name: String,
    pub privileged: bool,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapComputer {
    pub dn: String,
    pub name: String,
    #[serde(default)] pub os: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapOu {
    pub dn: String,
    pub name: String,
    #[serde(default)] pub gplink: String,
    /// gPOptions bit 0 : héritage des stratégies bloqué.
    #[serde(default)] pub block: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapGpo {
    pub name: String,
    pub flags: i32,
    #[serde(default)] pub user_version: Option<String>,
    #[serde(default)] pub computer_version: Option<String>,
}

/// État collecté de l'annuaire, clés = objectGUID (hex) ; GUID normalisé pour les GPO.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotData {
    pub base_dn: String,
    #[serde(default)] pub notes: Vec<String>,
    #[serde(default)] pub users: BTreeMap<String, SnapUser>,
    #[serde(default)] pub groups: BTreeMap<String, SnapGroup>,
    #[serde(default)] pub computers: BTreeMap<String, SnapComputer>,
    #[serde(default)] pub ous: BTreeMap<String, SnapOu>,
    #[serde(default)] pub gpos: BTreeMap<String, SnapGpo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    /// `AAAAMMJJ-HHMMSS` (UTC), tri chronologique = tri lexical.
    pub name: String,
    pub created: String,
    pub by: String,
    pub domain: String,
    pub data: SnapshotData,
}

/// Résumé d'une photo pour la chronologie (sans charger tout l'état dans la page).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub name: String,
    pub created: String,
    pub by: String,
    pub users: usize,
    pub groups: usize,
    pub computers: usize,
    pub notes: usize,
}

/// Opération inverse d'un changement, exécutable par l'application.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Revert {
    RemoveMember { group: String, member: String },
    AddMember { group: String, member: String },
    SetEnabled { dn: String, enabled: bool },
    SetGplink { dn: String, value: String },
    SetBlock { dn: String, block: bool },
}

impl Revert {
    pub fn label(&self) -> &'static str {
        match self {
            Revert::RemoveMember { .. } => "Retirer du groupe",
            Revert::AddMember { .. } => "Remettre dans le groupe",
            Revert::SetEnabled { enabled: true, .. } => "Réactiver le compte",
            Revert::SetEnabled { enabled: false, .. } => "Désactiver le compte",
            Revert::SetGplink { .. } => "Rétablir les liens de GPO",
            Revert::SetBlock { .. } => "Rétablir l'héritage",
        }
    }

    /// Tous les DN visés doivent appartenir au domaine (une photo est un fichier : on revalide).
    pub fn within(&self, base_dn: &str) -> bool {
        match self {
            Revert::RemoveMember { group, member } | Revert::AddMember { group, member } =>
                dn_within(group, base_dn) && dn_within(member, base_dn),
            Revert::SetEnabled { dn, .. } | Revert::SetGplink { dn, .. } | Revert::SetBlock { dn, .. } => dn_within(dn, base_dn),
        }
    }

    /// Les liens et l'héritage de GPO touchent toute une OU : réservés au rôle Admin.
    pub fn admin_only(&self) -> bool { matches!(self, Revert::SetGplink { .. } | Revert::SetBlock { .. }) }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeEvent {
    pub id: String,
    pub severity: Severity,
    /// `users` | `groups` | `computers` | `ous` | `gpos`.
    pub section: String,
    pub title: String,
    pub detail: String,
    pub revert: Option<Revert>,
}

pub fn section_label(s: &str) -> &'static str {
    match s { "users" => "Utilisateurs", "groups" => "Groupes", "computers" => "Ordinateurs",
              "ous" => "Unités d'organisation", "gpos" => "Stratégies de groupe", _ => "Autre" }
}

fn event(severity: Severity, section: &str, key: &str, title: String, detail: String, revert: Option<Revert>) -> ChangeEvent {
    let id = sha256_hex(&format!("{section}|{key}|{title}|{detail}"))[..16].to_string();
    ChangeEvent { id, severity, section: section.into(), title, detail, revert }
}

fn parent(dn: &str) -> String {
    let rdn = crate::offboarding::rdn_of(dn);
    dn.get(rdn.len() + 1..).unwrap_or("").to_ascii_lowercase()
}

/// Index `dn minuscule -> (guid, nom)` des objets d'une photo.
fn index(d: &SnapshotData) -> BTreeMap<String, (String, String)> {
    let mut out = BTreeMap::new();
    for (g, u) in &d.users { out.insert(u.dn.to_ascii_lowercase(), (g.clone(), u.name.clone())); }
    for (g, x) in &d.groups { out.insert(x.dn.to_ascii_lowercase(), (g.clone(), x.name.clone())); }
    for (g, c) in &d.computers { out.insert(c.dn.to_ascii_lowercase(), (g.clone(), c.name.clone())); }
    out
}

/// DN actuel d'un objet connu par son GUID.
fn dn_of(d: &SnapshotData, guid: &str) -> Option<String> {
    d.users.get(guid).map(|u| u.dn.clone())
        .or_else(|| d.groups.get(guid).map(|g| g.dn.clone()))
        .or_else(|| d.computers.get(guid).map(|c| c.dn.clone()))
}

/// Membres d'un groupe indexés par clé stable (GUID si l'objet est connu, sinon DN minuscule).
fn members(g: &SnapGroup, idx: &BTreeMap<String, (String, String)>) -> BTreeMap<String, (String, String)> {
    g.members.iter().map(|dn| {
        let fallback = crate::offboarding::rdn_of(dn).split_once('=').map(|(_, v)| v.to_string()).unwrap_or_else(|| dn.clone());
        match idx.get(&dn.to_ascii_lowercase()) {
            Some((guid, name)) => (guid.clone(), (dn.clone(), name.clone())),
            None => (dn.to_ascii_lowercase(), (dn.clone(), fallback)),
        }
    }).collect()
}

/// GUID des GPO liées dans un gPLink, dans l'ordre.
pub fn gplink_guids(raw: &str) -> Vec<String> {
    raw.split('[').filter_map(|c| {
        let uri = c.trim_end_matches(']').rsplit_once(';')?.0.to_ascii_lowercase();
        let first = uri.strip_prefix("ldap://")?.split(',').next()?.to_string();
        first.strip_prefix("cn=").map(|g| g.to_ascii_uppercase())
    }).collect()
}

fn links_text(before: &str, after: &str, old: &SnapshotData, new: &SnapshotData) -> String {
    let name = |g: &String, d: &SnapshotData| d.gpos.get(g).map(|x| x.name.clone()).unwrap_or_else(|| g.clone());
    let (then, now) = (gplink_guids(before), gplink_guids(after));
    let added: Vec<String> = now.iter().filter(|g| !then.contains(g)).map(|g| name(g, new)).collect();
    let removed: Vec<String> = then.iter().filter(|g| !now.contains(g)).map(|g| name(g, old)).collect();
    let mut parts = Vec::new();
    if !added.is_empty() { parts.push(format!("liée : {}", added.join(", "))); }
    if !removed.is_empty() { parts.push(format!("déliée : {}", removed.join(", "))); }
    if parts.is_empty() { "ordre ou options des liens modifiés".into() } else { parts.join(" ; ") }
}

fn sev_rank(s: Severity) -> u8 { match s { Severity::Critical => 0, Severity::High => 1, Severity::Medium => 2, Severity::Low => 3 } }

/// Événements séparant deux photos, les plus graves d'abord.
pub fn diff(old: &SnapshotData, new: &SnapshotData) -> Vec<ChangeEvent> {
    use Severity::*;
    let mut ev = Vec::new();
    let (oi, ni) = (index(old), index(new));

    for (g, u) in &new.users {
        let Some(b) = old.users.get(g) else {
            ev.push(event(if u.admin { Critical } else { Low }, "users", g, format!("Compte créé : {}", u.name), u.dn.clone(), None));
            continue;
        };
        if b.enabled != u.enabled {
            ev.push(event(if u.enabled { Medium } else { Low }, "users", g,
                format!("Compte {} : {}", if u.enabled { "réactivé" } else { "désactivé" }, u.name), u.dn.clone(),
                Some(Revert::SetEnabled { dn: u.dn.clone(), enabled: b.enabled })));
        }
        if u.admin && !b.admin {
            ev.push(event(Critical, "users", g, format!("Compte devenu privilégié : {}", u.name),
                "Il est entré dans un groupe d'administration protégé (adminCount=1).".into(), None));
        }
        if u.pwd_never_expires && !b.pwd_never_expires {
            ev.push(event(Medium, "users", g, format!("Mot de passe sans expiration : {}", u.name), u.dn.clone(), None));
        }
        if !b.dn.eq_ignore_ascii_case(&u.dn) {
            let moved = parent(&b.dn) != parent(&u.dn);
            ev.push(event(Low, "users", g, format!("Compte {} : {}", if moved { "déplacé" } else { "renommé" }, u.name),
                format!("{} → {}", b.dn, u.dn), None));
        }
        for (label, before, after) in [("Identifiant de connexion", &b.upn, &u.upn), ("Adresse e-mail", &b.mail, &u.mail)] {
            if before != after {
                let show = |v: &String| if v.is_empty() { "—".to_string() } else { v.clone() };
                ev.push(event(Low, "users", g, format!("{label} modifié : {}", u.name), format!("{} → {}", show(before), show(after)), None));
            }
        }
    }
    for (g, u) in &old.users {
        if !new.users.contains_key(g) {
            ev.push(event(if u.admin { Medium } else { Low }, "users", g, format!("Compte supprimé : {}", u.name),
                format!("{} (restaurable depuis la corbeille AD)", u.dn), None));
        }
    }

    for (g, grp) in &new.groups {
        let sev_add = if grp.privileged { Critical } else { Low };
        let sev_rm = if grp.privileged { Medium } else { Low };
        let (added, removed) = match old.groups.get(g) {
            None => {
                ev.push(event(Low, "groups", g, format!("Groupe créé : {}", grp.name), grp.dn.clone(), None));
                (members(grp, &ni), BTreeMap::new())
            }
            Some(b) => {
                let (now, then) = (members(grp, &ni), members(b, &oi));
                (now.iter().filter(|(k, _)| !then.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect(),
                 then.iter().filter(|(k, _)| !now.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect::<BTreeMap<_, _>>())
            }
        };
        for (k, (dn, name)) in &added {
            ev.push(event(sev_add, "groups", &format!("{g}{k}"), format!("{name} ajouté à {}", grp.name), dn.clone(),
                Some(Revert::RemoveMember { group: grp.dn.clone(), member: dn.clone() })));
        }
        for (k, (dn, name)) in &removed {
            // Remise possible si le membre existe encore (sous son DN actuel) ; supprimé = corbeille AD d'abord.
            let target = if oi.values().any(|(gg, _)| gg == k) { dn_of(new, k) } else { Some(dn.clone()) };
            ev.push(event(sev_rm, "groups", &format!("{g}{k}"), format!("{name} retiré de {}", grp.name), dn.clone(),
                target.map(|m| Revert::AddMember { group: grp.dn.clone(), member: m })));
        }
    }
    for (g, grp) in &old.groups {
        if !new.groups.contains_key(g) {
            ev.push(event(if grp.privileged { Critical } else { Medium }, "groups", g, format!("Groupe supprimé : {}", grp.name),
                format!("{} membre(s) — {}", grp.members.len(), grp.dn), None));
        }
    }

    for (g, c) in &new.computers {
        match old.computers.get(g) {
            None => ev.push(event(Low, "computers", g, format!("Ordinateur ajouté : {}", c.name), c.os.clone(), None)),
            Some(b) if b.enabled != c.enabled => ev.push(event(Low, "computers", g,
                format!("Ordinateur {} : {}", if c.enabled { "réactivé" } else { "désactivé" }, c.name), c.dn.clone(), None)),
            Some(b) if !b.dn.eq_ignore_ascii_case(&c.dn) => ev.push(event(Low, "computers", g,
                format!("Ordinateur déplacé : {}", c.name), format!("{} → {}", b.dn, c.dn), None)),
            _ => {}
        }
    }
    for (g, c) in &old.computers {
        if !new.computers.contains_key(g) {
            ev.push(event(Low, "computers", g, format!("Ordinateur supprimé : {}", c.name), c.dn.clone(), None));
        }
    }

    for (g, ou) in &new.ous {
        let Some(b) = old.ous.get(g) else {
            ev.push(event(Low, "ous", g, format!("Unité d'organisation créée : {}", ou.name), ou.dn.clone(), None));
            continue;
        };
        if b.gplink != ou.gplink {
            ev.push(event(Medium, "ous", g, format!("Stratégies liées modifiées sur {}", ou.name),
                links_text(&b.gplink, &ou.gplink, old, new), Some(Revert::SetGplink { dn: ou.dn.clone(), value: b.gplink.clone() })));
        }
        if b.block != ou.block {
            ev.push(event(Medium, "ous", g, format!("Héritage des stratégies {} sur {}", if ou.block { "bloqué" } else { "rétabli" }, ou.name),
                ou.dn.clone(), Some(Revert::SetBlock { dn: ou.dn.clone(), block: b.block })));
        }
    }
    for (g, ou) in &old.ous {
        if !new.ous.contains_key(g) {
            ev.push(event(Medium, "ous", g, format!("Unité d'organisation supprimée : {}", ou.name), ou.dn.clone(), None));
        }
    }

    for (g, gpo) in &new.gpos {
        let Some(b) = old.gpos.get(g) else {
            ev.push(event(Medium, "gpos", g, format!("Stratégie créée : {}", gpo.name), g.clone(), None));
            continue;
        };
        if (&b.user_version, &b.computer_version) != (&gpo.user_version, &gpo.computer_version) {
            ev.push(event(Medium, "gpos", g, format!("Paramètres modifiés : {}", gpo.name),
                "Restaurable depuis une sauvegarde des stratégies (GPMC).".into(), None));
        }
        if b.flags != gpo.flags {
            ev.push(event(Medium, "gpos", g, format!("État changé : {}", gpo.name), format!("flags {} → {}", b.flags, gpo.flags), None));
        }
    }
    for (g, gpo) in &old.gpos {
        if !new.gpos.contains_key(g) {
            ev.push(event(Critical, "gpos", g, format!("Stratégie supprimée : {}", gpo.name),
                "Restaurable depuis une sauvegarde des stratégies (GPMC).".into(), None));
        }
    }

    ev.sort_by(|a, b| (sev_rank(a.severity), &a.section, a.title.to_lowercase()).cmp(&(sev_rank(b.severity), &b.section, b.title.to_lowercase())));
    ev
}

/// Annulation déjà effectuée (évite un second envoi et l'affiche dans la chronologie).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevertRecord {
    pub by: String,
    pub at: String,
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 15 && b[8] == b'-' && b.iter().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit())
}

pub struct HistoryStore {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl HistoryStore {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("snapshots");
        jsonstore::ensure_private_dir(&dir)?;
        Ok(Self { dir, lock: Mutex::new(()) })
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock.lock().map_err(|_| AdError::Io(std::io::Error::other("verrou historique empoisonné")))
    }

    fn domain_dir(&self, domain: &str) -> Result<PathBuf> {
        let name: String = domain.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c.to_ascii_lowercase() } else { '_' }).collect();
        if name.is_empty() || name.starts_with('.') { return Err(AdError::Config("domaine invalide".into())); }
        let d = self.dir.join(name);
        jsonstore::ensure_private_dir(&d)?;
        Ok(d)
    }

    /// Enregistre une photo (nom horodaté unique) et purge au-delà de `MAX_SNAPSHOTS`.
    pub fn save(&self, domain: &str, by: &str, data: SnapshotData) -> Result<Snapshot> {
        let _g = self.guard()?;
        let dir = self.domain_dir(domain)?;
        let now = chrono::Utc::now();
        let mut name = now.format("%Y%m%d-%H%M%S").to_string();
        // Deux photos dans la même seconde : on avance d'une seconde plutôt que d'écraser.
        let mut t = now;
        while dir.join(format!("{name}.json")).exists() {
            t += chrono::Duration::seconds(1);
            name = t.format("%Y%m%d-%H%M%S").to_string();
        }
        let snap = Snapshot { name: name.clone(), created: now.to_rfc3339(), by: by.into(), domain: domain.into(), data };
        jsonstore::write_atomic(&dir.join(format!("{name}.json")), &snap)?;
        let mut names = self.names_locked(&dir)?;
        while names.len() > MAX_SNAPSHOTS {
            let old = names.remove(names.len() - 1);
            let _ = std::fs::remove_file(dir.join(format!("{old}.json")));
        }
        Ok(snap)
    }

    /// Noms du plus récent au plus ancien.
    fn names_locked(&self, dir: &Path) -> Result<Vec<String>> {
        let mut v: Vec<String> = std::fs::read_dir(dir)?.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".json")).map(str::to_string))
            .filter(|n| valid_name(n)).collect();
        v.sort_by(|a, b| b.cmp(a));
        Ok(v)
    }

    pub fn names(&self, domain: &str) -> Result<Vec<String>> {
        let _g = self.guard()?;
        let dir = self.domain_dir(domain)?;
        self.names_locked(&dir)
    }

    pub fn load(&self, domain: &str, name: &str) -> Result<Snapshot> {
        if !valid_name(name) { return Err(AdError::NotFound("photo".into())); }
        let _g = self.guard()?;
        jsonstore::read(&self.domain_dir(domain)?.join(format!("{name}.json")))?.ok_or_else(|| AdError::NotFound("photo".into()))
    }

    pub fn list(&self, domain: &str, limit: usize) -> Result<Vec<SnapshotInfo>> {
        let mut out = Vec::new();
        for n in self.names(domain)?.into_iter().take(limit) {
            match self.load(domain, &n) {
                Ok(s) => out.push(SnapshotInfo { name: s.name, created: s.created, by: s.by, users: s.data.users.len(),
                    groups: s.data.groups.len(), computers: s.data.computers.len(), notes: s.data.notes.len() }),
                Err(e) => tracing::warn!(error = %e, photo = %n, "photo illisible ignorée"),
            }
        }
        Ok(out)
    }

    /// Photo qui précède `name`.
    pub fn previous(&self, domain: &str, name: &str) -> Result<Option<String>> {
        let names = self.names(domain)?;
        Ok(names.iter().position(|n| n == name).and_then(|i| names.get(i + 1)).cloned())
    }

    /// Une photo a-t-elle déjà été prise aujourd'hui (UTC) ?
    pub fn taken_today(&self, domain: &str) -> Result<bool> {
        let today = chrono::Utc::now().format("%Y%m%d").to_string();
        Ok(self.names(domain)?.first().is_some_and(|n| n.starts_with(&today)))
    }

    fn reverts_path(&self, domain: &str) -> Result<PathBuf> { Ok(self.domain_dir(domain)?.join("reverts.json")) }

    pub fn reverts(&self, domain: &str) -> Result<BTreeMap<String, RevertRecord>> {
        let _g = self.guard()?;
        Ok(jsonstore::read(&self.reverts_path(domain)?)?.unwrap_or_default())
    }

    /// Réserve l'annulation `old:new:event` ; erreur si elle a déjà été faite.
    pub fn mark_reverted(&self, domain: &str, key: &str, by: &str) -> Result<()> {
        let _g = self.guard()?;
        let path = self.reverts_path(domain)?;
        let mut all: BTreeMap<String, RevertRecord> = jsonstore::read(&path)?.unwrap_or_default();
        if all.contains_key(key) { return Err(AdError::Directory("ce changement a déjà été annulé".into())); }
        all.insert(key.into(), RevertRecord { by: by.into(), at: chrono::Utc::now().to_rfc3339() });
        jsonstore::write_atomic(&path, &all)
    }

    /// Libère une réservation après un échec LDAP (l'annulation pourra être retentée).
    pub fn unmark_reverted(&self, domain: &str, key: &str) -> Result<()> {
        let _g = self.guard()?;
        let path = self.reverts_path(domain)?;
        let mut all: BTreeMap<String, RevertRecord> = jsonstore::read(&path)?.unwrap_or_default();
        all.remove(key);
        jsonstore::write_atomic(&path, &all)
    }
}

pub fn revert_key(old: &str, new: &str, event: &str) -> String { format!("{old}:{new}:{event}") }

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "DC=example,DC=local";

    fn base() -> SnapshotData {
        let mut d = SnapshotData { base_dn: BASE.into(), ..Default::default() };
        d.users.insert("u1".into(), SnapUser { dn: format!("CN=Jean,OU=Utilisateurs,{BASE}"), name: "jdupont".into(), enabled: true, ..Default::default() });
        d.users.insert("u2".into(), SnapUser { dn: format!("CN=Marie,OU=Utilisateurs,{BASE}"), name: "mmartin".into(), enabled: true, ..Default::default() });
        d.groups.insert("g1".into(), SnapGroup { dn: format!("CN=Domain Admins,CN=Users,{BASE}"), name: "Domain Admins".into(), privileged: true,
            members: vec![format!("CN=Jean,OU=Utilisateurs,{BASE}")] });
        d.ous.insert("o1".into(), SnapOu { dn: format!("OU=Utilisateurs,{BASE}"), name: "Utilisateurs".into(),
            gplink: "[LDAP://cn={AAA},cn=policies,cn=system,DC=example,DC=local;0]".into(), block: false });
        d.gpos.insert("{AAA}".into(), SnapGpo { name: "Mots de passe".into(), flags: 0, ..Default::default() });
        d
    }

    #[test]
    fn identical_snapshots_have_no_events() {
        assert!(diff(&base(), &base()).is_empty());
    }

    #[test]
    fn privileged_addition_is_critical_and_revertible() {
        let old = base();
        let mut new = base();
        new.groups.get_mut("g1").unwrap().members.push(format!("CN=Marie,OU=Utilisateurs,{BASE}"));
        let ev = diff(&old, &new);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].severity, Severity::Critical);
        assert_eq!(ev[0].title, "mmartin ajouté à Domain Admins");
        assert_eq!(ev[0].revert, Some(Revert::RemoveMember { group: format!("CN=Domain Admins,CN=Users,{BASE}"), member: format!("CN=Marie,OU=Utilisateurs,{BASE}") }));
        // Identifiant stable : recalculable côté serveur.
        assert_eq!(diff(&old, &new)[0].id, ev[0].id);
    }

    #[test]
    fn moved_member_is_followed_by_guid_and_removal_targets_current_dn() {
        let old = base();
        let mut new = base();
        let moved = format!("CN=Jean,OU=Anciens,{BASE}");
        new.users.get_mut("u1").unwrap().dn = moved.clone();
        new.groups.get_mut("g1").unwrap().members.clear();
        let ev = diff(&old, &new);
        assert!(ev.iter().any(|e| e.title == "Compte déplacé : jdupont"));
        let rm = ev.iter().find(|e| e.title == "jdupont retiré de Domain Admins").unwrap();
        assert_eq!(rm.revert, Some(Revert::AddMember { group: format!("CN=Domain Admins,CN=Users,{BASE}"), member: moved }));
    }

    #[test]
    fn disable_gplink_and_block_changes_are_revertible() {
        let old = base();
        let mut new = base();
        new.users.get_mut("u2").unwrap().enabled = false;
        let ou = new.ous.get_mut("o1").unwrap();
        ou.gplink.clear();
        ou.block = true;
        let ev = diff(&old, &new);
        assert!(ev.iter().any(|e| e.revert == Some(Revert::SetEnabled { dn: format!("CN=Marie,OU=Utilisateurs,{BASE}"), enabled: true })));
        let link = ev.iter().find(|e| e.title.starts_with("Stratégies liées")).unwrap();
        assert!(link.detail.contains("déliée : Mots de passe"));
        assert!(link.revert.as_ref().unwrap().admin_only());
        assert!(ev.iter().any(|e| matches!(e.revert, Some(Revert::SetBlock { block: false, .. }))));
    }

    #[test]
    fn revert_targets_are_revalidated_against_the_domain() {
        assert!(!Revert::SetEnabled { dn: "CN=X,DC=autre,DC=local".into(), enabled: true }.within(BASE));
        assert!(Revert::RemoveMember { group: format!("CN=G,{BASE}"), member: format!("CN=U,{BASE}") }.within(BASE));
    }

    #[test]
    fn store_names_previous_purge_and_reverts() {
        let dir = tempfile::tempdir().unwrap();
        let s = HistoryStore::new(dir.path()).unwrap();
        let a = s.save("example.local", "admin", base()).unwrap();
        let b = s.save("example.local", "admin", base()).unwrap();
        assert_ne!(a.name, b.name);
        assert_eq!(s.names("example.local").unwrap(), vec![b.name.clone(), a.name.clone()]);
        assert_eq!(s.previous("example.local", &b.name).unwrap(), Some(a.name.clone()));
        assert!(s.taken_today("example.local").unwrap());
        assert!(s.load("example.local", "../../etc").is_err());
        assert!(s.load("autre.local", &a.name).is_err(), "cloisonné par domaine");
        let k = revert_key(&a.name, &b.name, "abc");
        s.mark_reverted("example.local", &k, "admin").unwrap();
        assert!(s.mark_reverted("example.local", &k, "admin").is_err(), "pas de double annulation");
        s.unmark_reverted("example.local", &k).unwrap();
        s.mark_reverted("example.local", &k, "admin").unwrap();
        assert_eq!(s.list("example.local", 10).unwrap().len(), 2);
    }

    #[test]
    fn gplink_guids_are_extracted_in_order() {
        let raw = "[LDAP://cn={A1},cn=policies,cn=system,DC=x;0][LDAP://CN={B2},CN=Policies,CN=System,DC=x;2]";
        assert_eq!(gplink_guids(raw), vec!["{A1}".to_string(), "{B2}".into()]);
    }
}
