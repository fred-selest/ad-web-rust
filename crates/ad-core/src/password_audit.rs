//! Audit des mots de passe et des comptes à risque, porté de `password_audit/` (Python).
//! Les contrôles sont des filtres LDAP en lecture seule ; aucun secret n'est lu.
//! Chaque exécution est historisée (`data/password_audit/<domaine>/<id>.json`) pour comparaison.

use crate::{jsonstore, models::Severity, AdError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Nombre maximal de comptes conservés par constat (le total exact reste dans `count`).
pub const MAX_ACCOUNTS: usize = 200;

/// Bits `userAccountControl` utilisés par les contrôles.
pub mod uac {
    pub const ACCOUNTDISABLE: u32 = 0x2;
    pub const PASSWD_NOTREQD: u32 = 0x20;
    pub const ENCRYPTED_TEXT_PWD_ALLOWED: u32 = 0x80;
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x2000;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x1_0000;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x8_0000;
    pub const USE_DES_KEY_ONLY: u32 = 0x20_0000;
    pub const DONT_REQ_PREAUTH: u32 = 0x40_0000;
}

/// Contrôle défini par un filtre LDAP (sous-arbre du domaine, `sAMAccountName` lu).
pub struct FilterCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub filter: &'static str,
    pub remediation: &'static str,
}

/// Comptes personnes **actifs** uniquement : un compte désactivé ne s'authentifie pas.
macro_rules! active_person { ($extra:expr) => {
    concat!("(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))", $extra, ")")
} }

pub const FILTER_CHECKS: &[FilterCheck] = &[
    FilterCheck { id: "not_required", title: "Mot de passe non requis (PASSWD_NOTREQD)", severity: Severity::Critical,
        filter: active_person!("(userAccountControl:1.2.840.113556.1.4.803:=32)"),
        remediation: "Exiger un mot de passe : Set-ADUser -PasswordNotRequired $false, puis réinitialiser le mot de passe." },
    FilterCheck { id: "reversible", title: "Chiffrement réversible autorisé", severity: Severity::Critical,
        filter: active_person!("(userAccountControl:1.2.840.113556.1.4.803:=128)"),
        remediation: "Décocher « Enregistrer le mot de passe en utilisant un chiffrement réversible » puis changer le mot de passe." },
    FilterCheck { id: "admin_never_expires", title: "Compte privilégié dont le mot de passe n'expire jamais", severity: Severity::Critical,
        filter: active_person!("(adminCount=1)(userAccountControl:1.2.840.113556.1.4.803:=65536)"),
        remediation: "Activer l'expiration sur les comptes privilégiés ou les placer sous une stratégie affinée (PSO)." },
    FilterCheck { id: "kerberoastable_admin", title: "Compte privilégié avec SPN (Kerberoasting)", severity: Severity::Critical,
        filter: active_person!("(adminCount=1)(servicePrincipalName=*)"),
        remediation: "Retirer le SPN du compte privilégié ou le remplacer par un gMSA." },
    FilterCheck { id: "no_preauth", title: "Pré-authentification Kerberos désactivée (AS-REP roasting)", severity: Severity::High,
        filter: active_person!("(userAccountControl:1.2.840.113556.1.4.803:=4194304)"),
        remediation: "Cocher « La pré-authentification Kerberos est requise » (Set-ADAccountControl -DoesNotRequirePreAuth $false)." },
    FilterCheck { id: "kerberoastable", title: "Compte utilisateur avec SPN (Kerberoasting)", severity: Severity::High,
        filter: active_person!("(servicePrincipalName=*)(!(sAMAccountName=krbtgt))"),
        remediation: "Mot de passe de 25+ caractères aléatoires ou migration vers un gMSA." },
    FilterCheck { id: "unconstrained_delegation", title: "Délégation sans contrainte (hors contrôleurs de domaine)", severity: Severity::High,
        filter: "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
        remediation: "Remplacer par une délégation contrainte (KCD) ou basée sur les ressources (RBCD)." },
    FilterCheck { id: "never_expires", title: "Mot de passe qui n'expire jamais", severity: Severity::Medium,
        filter: active_person!("(userAccountControl:1.2.840.113556.1.4.803:=65536)"),
        remediation: "Décocher « Le mot de passe n'expire jamais » ; pour les comptes de service, préférer un gMSA." },
    FilterCheck { id: "des_only", title: "Chiffrement DES uniquement", severity: Severity::Medium,
        filter: active_person!("(userAccountControl:1.2.840.113556.1.4.803:=2097152)"),
        remediation: "Décocher « Utiliser uniquement les types de chiffrement DES » et activer AES." },
    FilterCheck { id: "constrained_delegation", title: "Délégation contrainte configurée", severity: Severity::Low,
        filter: "(&(objectClass=user)(msDS-AllowedToDelegateTo=*))",
        remediation: "Vérifier que chaque délégation est nécessaire et documentée." },
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    /// Total exact (au plus `MAX_SCAN`) ; `accounts` est plafonné à `MAX_ACCOUNTS`.
    pub count: usize,
    pub accounts: Vec<String>,
    pub remediation: String,
}

impl AuditFinding {
    pub fn new(id: &str, title: &str, severity: Severity, accounts: Vec<String>, count: usize, remediation: &str) -> Self {
        let mut accounts = accounts;
        accounts.truncate(MAX_ACCOUNTS);
        Self { id: id.into(), title: title.into(), severity, count, accounts, remediation: remediation.into() }
    }
}

/// Pénalité par constat non vide : la note ne dépend pas du volume (un seul compte suffit à exposer).
fn penalty(s: Severity) -> u32 {
    match s { Severity::Critical => 20, Severity::High => 10, Severity::Medium => 5, Severity::Low => 2 }
}

pub fn score(findings: &[AuditFinding]) -> u8 {
    let p: u32 = findings.iter().filter(|f| f.count > 0).map(|f| penalty(f.severity)).sum();
    100u32.saturating_sub(p) as u8
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditReport {
    pub id: String,
    pub created: String,
    pub domain: String,
    pub actor: String,
    pub max_age_days: u32,
    pub score: u8,
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    pub fn new(domain: &str, actor: &str, max_age_days: u32, mut findings: Vec<AuditFinding>) -> Self {
        findings.sort_by_key(|f| (penalty(f.severity) as i64 * -1, f.id.clone()));
        Self { id: jsonstore::new_id(), created: chrono::Utc::now().to_rfc3339(), domain: domain.into(),
               actor: actor.into(), max_age_days, score: score(&findings), findings }
    }

    pub fn open_findings(&self) -> usize { self.findings.iter().filter(|f| f.count > 0).count() }
}

/// Évolution d'un contrôle entre deux audits (comptes apparus / disparus).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub id: String,
    pub title: String,
    pub before: usize,
    pub after: usize,
    pub new_accounts: Vec<String>,
    pub fixed_accounts: Vec<String>,
}

pub fn compare(previous: &AuditReport, current: &AuditReport) -> Vec<Delta> {
    let mut out = Vec::new();
    for cur in &current.findings {
        let prev = previous.findings.iter().find(|p| p.id == cur.id);
        let before: &[String] = prev.map(|p| p.accounts.as_slice()).unwrap_or(&[]);
        let has = |list: &[String], a: &String| list.iter().any(|x| x.eq_ignore_ascii_case(a));
        let new_accounts: Vec<String> = cur.accounts.iter().filter(|a| !has(before, a)).cloned().collect();
        let fixed_accounts: Vec<String> = before.iter().filter(|a| !has(&cur.accounts, a)).cloned().collect();
        let before_n = prev.map(|p| p.count).unwrap_or(0);
        if before_n != cur.count || !new_accounts.is_empty() || !fixed_accounts.is_empty() {
            out.push(Delta { id: cur.id.clone(), title: cur.title.clone(), before: before_n, after: cur.count, new_accounts, fixed_accounts });
        }
    }
    out
}

pub fn report_csv(r: &AuditReport) -> String {
    let rows = r.findings.iter().flat_map(|f| {
        let sev = format!("{:?}", f.severity).to_lowercase();
        if f.accounts.is_empty() {
            vec![vec![f.id.clone(), sev, f.title.clone(), f.count.to_string(), String::new(), f.remediation.clone()]]
        } else {
            f.accounts.iter().map(|a| vec![f.id.clone(), sev.clone(), f.title.clone(), f.count.to_string(), a.clone(), f.remediation.clone()]).collect()
        }
    });
    crate::csv::build(&["controle", "gravite", "constat", "total", "compte", "remediation"], rows)
}

/// Historique par domaine. Les fichiers portent un identifiant validé (aucun chemin injectable).
pub struct AuditStore {
    dir: PathBuf,
}

fn domain_dir_name(domain: &str) -> String {
    domain.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c.to_ascii_lowercase() } else { '_' }).collect()
}

impl AuditStore {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("password_audit");
        jsonstore::ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn domain_dir(&self, domain: &str) -> Result<PathBuf> {
        let name = domain_dir_name(domain);
        if name.is_empty() || name.starts_with('.') { return Err(AdError::Config("domaine invalide".into())); }
        let d = self.dir.join(name);
        jsonstore::ensure_private_dir(&d)?;
        Ok(d)
    }

    pub fn save(&self, r: &AuditReport) -> Result<()> {
        if !jsonstore::valid_id(&r.id) { return Err(AdError::Config("identifiant d'audit invalide".into())); }
        jsonstore::write_atomic(&self.domain_dir(&r.domain)?.join(format!("{}.json", r.id)), r)
    }

    pub fn load(&self, domain: &str, id: &str) -> Result<AuditReport> {
        if !jsonstore::valid_id(id) { return Err(AdError::NotFound("audit".into())); }
        jsonstore::read(&self.domain_dir(domain)?.join(format!("{id}.json")))?.ok_or_else(|| AdError::NotFound("audit".into()))
    }

    /// Audits du domaine, du plus récent au plus ancien (au plus `limit`). Un fichier illisible est ignoré et signalé.
    pub fn list(&self, domain: &str, limit: usize) -> Result<Vec<AuditReport>> {
        let mut out: Vec<AuditReport> = Vec::new();
        for entry in std::fs::read_dir(self.domain_dir(domain)?)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") { continue; }
            match jsonstore::read::<AuditReport>(&path) {
                Ok(Some(r)) => out.push(r),
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "audit de mots de passe illisible ignoré"),
            }
        }
        out.sort_by(|a, b| b.created.cmp(&a.created));
        out.truncate(limit);
        Ok(out)
    }

    /// Audit qui précède `id` (pour la comparaison), s'il existe.
    pub fn previous(&self, domain: &str, id: &str) -> Result<Option<AuditReport>> {
        let all = self.list(domain, 1000)?;
        Ok(all.iter().position(|r| r.id == id).and_then(|i| all.get(i + 1)).cloned())
    }

    pub fn delete(&self, domain: &str, id: &str) -> Result<()> {
        if !jsonstore::valid_id(id) { return Err(AdError::NotFound("audit".into())); }
        std::fs::remove_file(self.domain_dir(domain)?.join(format!("{id}.json")))
            .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { AdError::NotFound("audit".into()) } else { e.into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, sev: Severity, acc: &[&str]) -> AuditFinding {
        AuditFinding::new(id, id, sev, acc.iter().map(|s| s.to_string()).collect(), acc.len(), "")
    }

    #[test]
    fn filters_only_target_active_accounts_and_use_correct_bits() {
        let never = FILTER_CHECKS.iter().find(|c| c.id == "never_expires").unwrap();
        assert!(never.filter.contains(":=65536)") && never.filter.contains("(!(userAccountControl:1.2.840.113556.1.4.803:=2))"));
        assert!(FILTER_CHECKS.iter().all(|c| c.filter.starts_with("(&") && c.filter.matches('(').count() == c.filter.matches(')').count()));
    }

    #[test]
    fn score_counts_each_open_finding_once() {
        let fs = vec![f("a", Severity::Critical, &["x", "y", "z"]), f("b", Severity::Medium, &["x"]), f("c", Severity::High, &[])];
        assert_eq!(score(&fs), 75);
    }

    #[test]
    fn comparison_lists_new_and_fixed_accounts() {
        let a = AuditReport::new("example.local", "admin", 90, vec![f("never", Severity::Medium, &["svc1", "svc2"])]);
        let b = AuditReport::new("example.local", "admin", 90, vec![f("never", Severity::Medium, &["SVC2", "svc3"]), f("rev", Severity::Critical, &[])]);
        let d = compare(&a, &b);
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].new_accounts.clone(), d[0].fixed_accounts.clone()), (vec!["svc3".to_string()], vec!["svc1".to_string()]));
    }

    #[test]
    fn store_history_previous_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let s = AuditStore::new(dir.path()).unwrap();
        let mut a = AuditReport::new("example.local", "admin", 90, vec![]);
        a.created = "2026-01-01T00:00:00Z".into();
        let b = AuditReport::new("example.local", "admin", 90, vec![f("x", Severity::Low, &["u"])]);
        s.save(&a).unwrap();
        s.save(&b).unwrap();
        assert_eq!(s.list("example.local", 10).unwrap()[0].id, b.id);
        assert_eq!(s.previous("example.local", &b.id).unwrap().unwrap().id, a.id);
        assert!(s.load("autre.local", &b.id).is_err(), "cloisonné par domaine");
        assert!(s.load("example.local", "../x").is_err());
        s.delete("example.local", &a.id).unwrap();
        assert_eq!(s.list("example.local", 10).unwrap().len(), 1);
        assert!(report_csv(&b).contains("controle,gravite"));
    }
}
