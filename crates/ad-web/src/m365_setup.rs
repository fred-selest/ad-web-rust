//! Connexion Microsoft 365 depuis l'interface : identifiants enregistrés dans `data/m365/credentials.json`
//! (accès restreint à SYSTEM et Administrateurs, comme la clé TLS) et état de l'assistant en cours.

use ad_core::m365::M365Credentials;
use std::{path::{Path, PathBuf}, time::Instant};

pub fn store_path(data_dir: &Path) -> PathBuf { data_dir.join("m365").join("credentials.json") }

/// Identifiants enregistrés par l'interface, s'ils sont complets.
pub fn load(data_dir: &Path) -> Option<M365Credentials> {
    let raw = std::fs::read_to_string(store_path(data_dir)).ok()?;
    serde_json::from_str::<M365Credentials>(&raw).ok().filter(|c| c.complete())
}

pub fn save(data_dir: &Path, creds: &M365Credentials) -> std::io::Result<()> {
    let path = store_path(data_dir);
    let dir = path.parent().unwrap_or(data_dir);
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("credentials.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(creds).map_err(std::io::Error::other)?)?;
    crate::https_setup::protect_key(&tmp);
    std::fs::rename(&tmp, &path)?;
    crate::https_setup::protect_key(&path);
    Ok(())
}

pub fn delete(data_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(store_path(data_dir)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Identifiants au démarrage : ceux de l'interface, sinon les variables M365_* .
pub fn startup_credentials(data_dir: &Path, env: M365Credentials) -> M365Credentials {
    load(data_dir).unwrap_or(env)
}

/// Nom de l'application créée dans Entra ID (un par serveur, réutilisé à chaque reconnexion).
pub fn app_name() -> String {
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    let host: String = host.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(40).collect();
    if host.is_empty() { "AD Web".into() } else { format!("AD Web - {host}") }
}

/// Étape de l'assistant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// L'administrateur doit saisir le code sur la page Microsoft.
    Waiting { user_code: String, uri: String },
    /// Création en cours (libellé de l'étape).
    Working(String),
    Done(String),
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub id: u64,
    pub stage: Stage,
    pub expires: Instant,
    pub actor: String,
}

impl Flow {
    pub fn active(&self) -> bool { matches!(self.stage, Stage::Waiting { .. } | Stage::Working(_)) }
}

/// Étapes affichées et position de l'étape courante (1 = première).
pub const STEPS: [&str; 5] = ["Validation sur la page Microsoft", "Création de l'application",
    "Consentement administrateur", "Génération du secret", "Vérification de l'accès"];

pub fn step_index(stage: &Stage) -> usize {
    match stage {
        Stage::Waiting { .. } => 1,
        Stage::Working(s) => STEPS.iter().position(|x| x == s).map(|i| i + 1).unwrap_or(2),
        Stage::Done(_) => STEPS.len() + 1,
        Stage::Failed(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roundtrip_and_delete() {
        let d = tempfile::tempdir().unwrap();
        assert!(load(d.path()).is_none());
        let c = M365Credentials { tenant_id: "t".into(), client_id: "c".into(), client_secret: "s".into(), source: "manuel".into(), ..Default::default() };
        save(d.path(), &c).unwrap();
        assert_eq!(load(d.path()), Some(c.clone()));
        assert!(!d.path().join("m365/credentials.json.tmp").exists());
        let env = M365Credentials::default();
        assert_eq!(startup_credentials(d.path(), env.clone()), c);
        delete(d.path()).unwrap();
        delete(d.path()).unwrap();
        assert_eq!(startup_credentials(d.path(), env.clone()), env);
    }

    #[test]
    fn step_positions() {
        assert_eq!(step_index(&Stage::Waiting { user_code: "A".into(), uri: "https://x".into() }), 1);
        assert_eq!(step_index(&Stage::Working("Génération du secret".into())), 4);
        assert!(app_name().starts_with("AD Web"));
    }
}
