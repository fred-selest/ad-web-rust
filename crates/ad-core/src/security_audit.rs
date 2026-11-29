//! Audit de sécurité complet du domaine, porté et enrichi de `core/security_audit.py`.
//!
//! Lecture seule pour le calcul ; certaines anomalies ont une **correction** (Admin) appliquée objet par
//! objet ou à tout le constat. La correction est toujours recalculée côté serveur : l'objet visé doit encore
//! figurer dans le constat au moment du clic. Les groupes sensibles sont identifiés par leur RID, donc
//! indépendamment de la langue de l'annuaire (« Domain Admins » / « Admins du domaine »).

use crate::models::Severity;
use serde::{Deserialize, Serialize};

/// Nombre maximal d'objets listés par constat (le total exact reste dans `count`).
pub const MAX_ITEMS: usize = 100;

/// Correction applicable à un objet d'un constat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fix {
    /// Retire des bits de `userAccountControl` (compte ou ordinateur, jamais un contrôleur de domaine).
    ClearUac(u32),
    /// Désactive un compte personne.
    DisableAccount,
    /// Désactive un compte ordinateur.
    DisableComputer,
    /// Supprime un groupe de sécurité toujours vide.
    DeleteEmptyGroup,
    /// Passe `ms-DS-MachineAccountQuota` à 0 sur la racine du domaine.
    MachineQuotaZero,
}

impl Fix {
    pub fn label(self) -> &'static str {
        match self {
            Fix::ClearUac(m) if m == uac::DONT_EXPIRE_PASSWORD => "Activer l'expiration du mot de passe",
            Fix::ClearUac(m) if m == uac::TRUSTED_FOR_DELEGATION => "Retirer la délégation sans contrainte",
            Fix::ClearUac(m) if m == uac::PASSWD_NOTREQD => "Exiger un mot de passe",
            Fix::ClearUac(m) if m == uac::ENCRYPTED_TEXT_PWD_ALLOWED => "Interdire le chiffrement réversible",
            Fix::ClearUac(m) if m == uac::DONT_REQ_PREAUTH => "Exiger la pré-authentification Kerberos",
            Fix::ClearUac(m) if m == uac::USE_DES_KEY_ONLY => "Autoriser AES (retirer DES seul)",
            Fix::ClearUac(_) => "Corriger userAccountControl",
            Fix::DisableAccount => "Désactiver le compte",
            Fix::DisableComputer => "Désactiver l'ordinateur",
            Fix::DeleteEmptyGroup => "Supprimer le groupe",
            Fix::MachineQuotaZero => "Passer le quota à 0",
        }
    }

    /// Une correction qui supprime ou désactive est signalée comme destructive (bouton rouge, confirmation).
    pub fn destructive(self) -> bool { matches!(self, Fix::DisableAccount | Fix::DisableComputer | Fix::DeleteEmptyGroup) }
}

pub mod uac {
    pub const DISABLED: u32 = 0x2;
    pub const PASSWD_NOTREQD: u32 = 0x20;
    pub const ENCRYPTED_TEXT_PWD_ALLOWED: u32 = 0x80;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x2000;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x1_0000;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x8_0000;
    pub const USE_DES_KEY_ONLY: u32 = 0x20_0000;
    pub const DONT_REQ_PREAUTH: u32 = 0x40_0000;
    pub const PARTIAL_SECRETS_ACCOUNT: u32 = 0x400_0000;
}

/// Groupes sensibles par RID (domaine ou intégré).
pub mod rid {
    pub const GUEST: u32 = 501;
    pub const DOMAIN_ADMINS: u32 = 512;
    pub const SCHEMA_ADMINS: u32 = 518;
    pub const ENTERPRISE_ADMINS: u32 = 519;
    pub const PROTECTED_USERS: u32 = 525;
    pub const ADMINISTRATORS: u32 = 544;
    pub const ACCOUNT_OPERATORS: u32 = 548;
    pub const SERVER_OPERATORS: u32 = 549;
    pub const PRINT_OPERATORS: u32 = 550;
    pub const BACKUP_OPERATORS: u32 = 551;
}

/// RID (dernière sous-autorité) d'un SID binaire ; `None` si illisible.
pub fn sid_rid(sid: &[u8]) -> Option<u32> {
    if sid.len() < 12 || sid[0] != 1 { return None; }
    let count = sid[1] as usize;
    if count == 0 || sid.len() < 8 + 4 * count { return None; }
    let off = 8 + 4 * (count - 1);
    Some(u32::from_le_bytes([sid[off], sid[off + 1], sid[off + 2], sid[off + 3]]))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecItem {
    pub dn: String,
    pub label: String,
    #[serde(default)] pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecFinding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: Severity,
    pub count: usize,
    pub items: Vec<SecItem>,
    pub why: String,
    pub remediation: String,
    pub fix: Option<Fix>,
    /// Contrôle non exécuté (attribut absent du schéma, droits insuffisants…) : jamais affiché « conforme ».
    #[serde(default)] pub error: Option<String>,
}

impl SecFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(id: &str, category: &str, title: &str, severity: Severity, mut items: Vec<SecItem>, count: usize,
               why: &str, remediation: &str, fix: Option<Fix>) -> Self {
        items.truncate(MAX_ITEMS);
        Self { id: id.into(), category: category.into(), title: title.into(), severity, count, items,
               why: why.into(), remediation: remediation.into(), fix, error: None }
    }

    /// Contrôle qui n'a pas pu s'exécuter.
    pub fn failed(id: &str, category: &str, title: &str, severity: Severity, error: &str) -> Self {
        Self { error: Some(error.into()), ..Self::new(id, category, title, severity, Vec::new(), 0, "", "", None) }
    }

    pub fn open(&self) -> bool { self.count > 0 }
}

/// Note sur 100 : pénalité par constat ouvert (le volume ne compte pas : un seul compte suffit à exposer).
pub fn score(findings: &[SecFinding]) -> u8 {
    let p: u32 = findings.iter().filter(|f| f.open()).map(|f| match f.severity {
        Severity::Critical => 15, Severity::High => 8, Severity::Medium => 4, Severity::Low => 1 }).sum();
    100u32.saturating_sub(p) as u8
}

pub fn severity_rank(s: Severity) -> u8 { match s { Severity::Critical => 0, Severity::High => 1, Severity::Medium => 2, Severity::Low => 3 } }

/// Tri d'affichage : constats ouverts d'abord, puis gravité, puis catégorie.
pub fn sort(findings: &mut [SecFinding]) {
    findings.sort_by_key(|f| (!f.open(), severity_rank(f.severity), f.category.clone(), f.title.clone()));
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub created: String,
    pub score: u8,
    pub findings: Vec<SecFinding>,
}

impl SecurityReport {
    pub fn new(mut findings: Vec<SecFinding>) -> Self {
        sort(&mut findings);
        Self { created: chrono::Utc::now().to_rfc3339(), score: score(&findings), findings }
    }
    pub fn open(&self) -> usize { self.findings.iter().filter(|f| f.open()).count() }
    pub fn find(&self, id: &str) -> Option<&SecFinding> { self.findings.iter().find(|f| f.id == id) }
}

/// Systèmes d'exploitation sans support éditeur (mise à jour de sécurité arrêtée).
pub fn obsolete_os(os: &str) -> bool {
    let o = os.to_ascii_lowercase();
    ["windows xp", "windows vista", "windows 7", "windows 8", "server 2003", "server 2008", "server 2012"]
        .iter().any(|k| o.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, sev: Severity, n: usize) -> SecFinding {
        SecFinding::new(id, "c", id, sev, Vec::new(), n, "", "", None)
    }

    #[test]
    fn rid_is_read_from_binary_sid() {
        // S-1-5-21-1-2-3-512
        let mut sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, 3, 512] { sid.extend_from_slice(&sub.to_le_bytes()); }
        assert_eq!(sid_rid(&sid), Some(512));
        // S-1-5-32-544 (Administrateurs intégrés)
        let mut b = vec![1u8, 2, 0, 0, 0, 0, 0, 5];
        for sub in [32u32, 544] { b.extend_from_slice(&sub.to_le_bytes()); }
        assert_eq!(sid_rid(&b), Some(544));
        assert_eq!(sid_rid(&[1, 5, 0]), None);
    }

    #[test]
    fn score_and_sort_put_open_critical_first() {
        let mut v = vec![f("low", Severity::Low, 3), f("closed", Severity::Critical, 0), f("crit", Severity::Critical, 1), f("high", Severity::High, 2)];
        assert_eq!(score(&v), 100 - 15 - 8 - 1);
        sort(&mut v);
        assert_eq!(v.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["crit", "high", "low", "closed"]);
        let r = SecurityReport::new(v);
        assert_eq!(r.open(), 3);
        assert!(r.find("high").is_some());
    }

    #[test]
    fn obsolete_systems_and_fix_labels() {
        assert!(obsolete_os("Windows Server 2012 R2 Standard") && obsolete_os("Windows 7 Professionnel"));
        assert!(!obsolete_os("Windows 11 Pro") && !obsolete_os("Windows Server 2022 Datacenter"));
        assert_eq!(Fix::ClearUac(uac::DONT_EXPIRE_PASSWORD).label(), "Activer l'expiration du mot de passe");
        assert!(Fix::DeleteEmptyGroup.destructive() && !Fix::ClearUac(uac::PASSWD_NOTREQD).destructive());
    }
}
