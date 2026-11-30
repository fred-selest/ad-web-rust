//! Alertes de comptes en lecture seule (F13) : comptes désactivés, verrouillés et expirations proches.
//!
//! La tâche s'appuie sur les contextes des sessions déjà ouvertes (aucun compte de service,
//! aucun secret stocké) : sans session active sur un domaine, ce domaine n'est pas analysé.
//! Rien n'est écrit dans l'annuaire ; seul le journal d'audit reçoit une ligne (acteur `system`).

use crate::{audit::AuditLog, directory::Directory, models::{AccountAlerts, AuthContext}};
use std::collections::HashMap;

/// Nombre maximal de comptes lus par catégorie et par passage.
const LIMIT: usize = 500;
/// Noms détaillés au plus par catégorie dans la ligne d'audit.
const SAMPLE: usize = 20;

fn detail(a: &AccountAlerts) -> String {
    let sample = |label: &str, v: &[String]| if v.is_empty() { String::new() } else {
        format!(" {label}=[{}]", v.iter().take(SAMPLE).cloned().collect::<Vec<_>>().join(","))
    };
    format!("{}{}{}{}", a.summary(), sample("désactivés", &a.disabled), sample("verrouillés", &a.locked),
        sample("expirants", &a.expiring))
}

/// Un passage : interroge chaque domaine, journalise seulement si le résultat a changé depuis
/// le passage précédent (`last`, indexé par domaine). Renvoie le nombre de lignes journalisées.
pub fn run_once(directory: &dyn Directory, audit: &AuditLog, ctxs: &[AuthContext], days: u32,
                last: &mut HashMap<String, String>) -> usize {
    let mut logged = 0;
    for ctx in ctxs {
        match directory.account_alerts(ctx, days, LIMIT) {
            Ok(alerts) => {
                let d = detail(&alerts);
                if last.get(&ctx.domain) == Some(&d) { continue; }
                if audit.record("alert_accounts", "system", &ctx.domain, &d).is_ok() {
                    last.insert(ctx.domain.clone(), d);
                    logged += 1;
                }
            }
            Err(e) => tracing::warn!(domain = %ctx.domain, error = %e, "alertes de comptes : lecture impossible"),
        }
    }
    logged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_dir::MockDirectory;

    #[test]
    fn logs_once_per_change_with_system_actor_and_no_directory_write() {
        let dir = MockDirectory::default();
        let ctx = dir.authenticate("localhost", 389, false, false, "DC=example,DC=local", "admin", "x").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::new(tmp.path(), 1_000_000).unwrap();
        let mut last = HashMap::new();
        assert_eq!(run_once(&dir, &audit, std::slice::from_ref(&ctx), 14, &mut last), 1);
        // Même état : rien de nouveau dans le journal.
        assert_eq!(run_once(&dir, &audit, std::slice::from_ref(&ctx), 14, &mut last), 0);
        let rows = audit.tail(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["event"], "alert_accounts");
        assert_eq!(rows[0]["actor"], "system");
        assert!(rows[0]["detail"].as_str().unwrap().contains("verrouillés=1"));
        // L'état de l'annuaire a changé : nouvelle ligne.
        dir.unlock_user(&ctx, "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local").unwrap();
        assert_eq!(run_once(&dir, &audit, std::slice::from_ref(&ctx), 14, &mut last), 1);
    }

    #[test]
    fn unreadable_domain_is_skipped_without_logging() {
        let dir = MockDirectory::default();
        let mut ghost = dir.authenticate("localhost", 389, false, false, "DC=example,DC=local", "admin", "x").unwrap();
        ghost.domain = "inconnu.local".into();
        let tmp = tempfile::tempdir().unwrap();
        let audit = AuditLog::new(tmp.path(), 1_000_000).unwrap();
        assert_eq!(run_once(&dir, &audit, &[ghost], 14, &mut HashMap::new()), 0);
        assert!(audit.tail(10).unwrap().is_empty());
    }
}
