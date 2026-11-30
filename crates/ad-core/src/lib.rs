//! Noyau du portage Rust de l'interface web Active Directory.
//!
//! Aucune dépendance à un framework web : ce crate est utilisable aussi bien
//! par le serveur HTTP que par un service Windows ou un outil en ligne de commande.

pub mod alerts;
pub mod config;
pub mod csv;
pub mod rate_limit;
pub mod directory;
pub mod ldap_dir;
pub mod forest;
pub mod mock_dir;
pub mod models;
pub mod m365;
pub mod m365_connect;
pub mod offboarding;
pub mod search;
pub mod security;
pub mod session;
pub mod mfa;
pub mod audit;
pub mod login_guard;
pub mod proxy;
pub mod jsonstore;
pub mod templates;
pub mod naming;
pub mod dns;
pub mod sd;
pub mod password_audit;
pub mod history;
pub mod update;
pub mod gplink;
pub mod favorites;
pub mod security_audit;
pub mod gpo_rsop;
pub mod gpo_backup;
pub mod password_strength;
pub mod role_map;
pub mod pwd_policy;
pub mod pending_license;
pub mod smb_scan;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdError {
    #[error("configuration invalide : {0}")]
    Config(String),
    #[error("annuaire : {0}")]
    Directory(String),
    #[error("authentification refusée : {0}")]
    Auth(String),
    #[error("introuvable : {0}")]
    NotFound(String),
    #[error("session expirée ou invalide")]
    Session,
    #[error("jeton CSRF invalide ou absent")]
    Csrf,
    #[error("Microsoft 365 : {0}")]
    M365(String),
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
}

impl From<ldap3::LdapError> for AdError {
    fn from(e: ldap3::LdapError) -> Self {
        AdError::Directory(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, AdError>;
