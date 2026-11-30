//! Configuration : uniquement des variables d'environnement, aucun secret écrit sur disque.

use crate::{AdError, Result, proxy::TrustedProxies, security};
use std::{env, path::PathBuf, time::Duration};

#[derive(Clone)]
pub struct Config {
    pub bind_addr: String,
    /// Écoute HTTPS optionnelle (AD_TLS_BIND_ADDR, ex. 0.0.0.0:5443).
    pub tls_bind_addr: Option<String>,
    /// Certificat PEM et clé privée PEM (AD_TLS_CERT_FILE / AD_TLS_KEY_FILE).
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    /// Rediriger le HTTP clair vers HTTPS, sauf /api/health (AD_HTTP_REDIRECT).
    pub redirect_http: bool,
    pub data_dir: PathBuf,
    pub secret_key: String,
    pub mock: bool,
    pub ldap_host: String,
    pub ldap_port: u16,
    pub ldap_ssl: bool,
    pub ldap_starttls: bool,
    /// Si vrai, toute connexion LDAP sans LDAPS/StartTLS est refusée
    /// (AD_REQUIRE_TLS ; défaut : vrai hors mock, faux en mock).
    pub require_tls: bool,
    /// CA interne (PEM) ajoutée aux autorités système (AD_LDAP_CA_FILE) ; la validation reste complète.
    pub ldap_ca_file: Option<PathBuf>,
    pub ldap_base_dn: String,
    pub ldap_bind_dn: String,
    pub ldap_timeout: Duration,
    /// Inactivité maximale d'une session (AD_SESSION_TTL_S, défaut 1800).
    pub session_ttl: Duration,
    /// Durée de vie absolue d'une session depuis sa création (AD_SESSION_MAX_AGE_S, défaut 28800).
    pub session_max_age: Duration,
    /// Proxys dont l'en-tête `X-Forwarded-For` est cru (AD_TRUSTED_PROXIES, défaut : aucun).
    pub trusted_proxies: TrustedProxies,
    pub secure_cookie: bool,
    pub m365_tenant_id: String,
    pub m365_client_id: String,
    pub m365_client_secret: String,
    pub max_login_failures: usize,
    pub login_window: Duration,
    pub login_cooldown: Duration,
    /// Fenêtre de la limitation de débit (AD_RATE_LIMIT_WINDOW_S, défaut 60).
    pub rate_window: Duration,
    /// Requêtes `/api/v1/*` max. par fenêtre et par session (AD_RATE_LIMIT_API, défaut 120).
    pub rate_api_max: usize,
    /// Écritures (POST) max. par fenêtre et par session (AD_RATE_LIMIT_WRITE, défaut 30).
    pub rate_write_max: usize,
    /// Période de la tâche d'alertes de comptes (AD_ALERT_INTERVAL_S, défaut 3600 ; 0 = désactivée).
    pub alert_interval: Duration,
    /// Horizon des expirations de compte signalées (AD_ALERT_EXPIRY_DAYS, défaut 14).
    pub alert_expiry_days: u32,
    /// Second facteur obligatoire après le bind LDAP (AD_MFA_REQUIRED, défaut false).
    pub mfa_required: bool,
    /// Inscription TOTP proposée après la saisie du code (AD_MFA_ENROLLMENT, défaut true).
    pub mfa_enrollment: bool,
    /// Photo quotidienne du domaine à la première visite d'un Admin (`AD_HISTORY_AUTO`, défaut true).
    pub history_auto_daily: bool,
    /// Dépôt GitHub des releases (`AD_UPDATE_REPO`, défaut `fred-selest/ad-web-rust`).
    pub update_repo: String,
    /// Clé publique Ed25519 (base64, 32 octets) des manifestes de release (`AD_UPDATE_PUBKEY`).
    /// Vide = consultation seule, aucune installation possible.
    pub update_pubkey: String,
    /// Jeton GitHub en lecture (`AD_UPDATE_TOKEN`), requis seulement si le dépôt est privé. Jamais affiché.
    pub update_token: String,
    /// Vérification périodique des releases, en heures (`AD_UPDATE_CHECK_HOURS`, défaut 6 ; 0 = désactivée).
    pub update_check_hours: u64,
    /// Racine SYSVOL locale du domaine (`AD_SYSVOL_ROOT`, ex. `C:\Windows\SYSVOL\domain` sur le contrôleur) pour la
    /// sauvegarde des GPO ; absente = chemin UNC `gPCFileSysPath` de chaque GPO.
    pub sysvol_root: Option<PathBuf>,
    /// Codes de secours (hachages SHA-256, AD_MFA_RECOVERY_CODES, séparés par des virgules).
    pub mfa_recovery_codes: Vec<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("data_dir", &self.data_dir)
            .field("mock", &self.mock)
            .field("ldap_host", &self.ldap_host)
            .field("ldap_port", &self.ldap_port)
            .field("ldap_ssl", &self.ldap_ssl)
            .field("ldap_base_dn", &self.ldap_base_dn)
            .field("secret_key", &"***")
            .field("max_login_failures", &self.max_login_failures)
            .finish_non_exhaustive()
    }
}

fn var(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn flag(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        Err(_) => default,
    }
}

/// Cible LDAP imposée par le serveur : jamais issue d'un formulaire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapTarget {
    pub server: String,
    pub port: u16,
    pub ssl: bool,
    pub starttls: bool,
    pub base_dn: String,
}

/// Clé de signature : obligatoire (≥ 32 caractères) hors mock. En mock seulement, une clé
/// temporaire est générée si la variable est absente (sessions perdues au redémarrage).
fn resolve_secret_key(raw: Option<String>, mock: bool) -> Result<String> {
    match raw {
        Some(s) if s.len() >= 32 => Ok(s),
        Some(_) => Err(AdError::Config("AD_SECRET_KEY doit faire au moins 32 caracteres".into())),
        None if mock => {
            tracing::warn!("AD_SECRET_KEY absent (mode mock) : cle temporaire generee, sessions invalidees au redemarrage");
            Ok(security::random_token(32))
        }
        None => Err(AdError::Config("AD_SECRET_KEY est obligatoire hors mock (au moins 32 caracteres)".into())),
    }
}

impl Config {
    /// Cible LDAP issue exclusivement de la configuration (AD_LDAP_HOST/PORT/SSL/STARTTLS, AD_BASE_DN).
    /// Refuse si AD_REQUIRE_TLS est actif et qu'aucun TLS n'est configuré.
    pub fn ldap_target(&self) -> Result<LdapTarget> {
        if self.require_tls && !(self.ldap_ssl || self.ldap_starttls) {
            return Err(AdError::Config("TLS requis (AD_REQUIRE_TLS) mais ni LDAPS ni StartTLS n'est configuré".into()));
        }
        Ok(LdapTarget {
            server: self.ldap_host.clone(),
            port: self.ldap_port,
            ssl: self.ldap_ssl,
            starttls: self.ldap_starttls,
            base_dn: self.ldap_base_dn.clone(),
        })
    }

    /// Avertissements de démarrage liés à TLS (vide si tout est conforme ou en mock).
    pub fn tls_warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.mock { return w; }
        if !self.require_tls {
            w.push("AD_REQUIRE_TLS=false hors mock : le LDAP en clair est autorisé (mots de passe AD non chiffrés)".into());
        }
        if !(self.ldap_ssl || self.ldap_starttls) {
            w.push("ni AD_LDAP_SSL ni AD_LDAP_STARTTLS : liaison LDAP en clair (réinitialisation de mot de passe et départs impossibles)".into());
        }
        w
    }

    /// Certificat et clé posés par l'assistant `/setup/https` (dossier de données).
    pub fn default_tls_files(&self) -> (PathBuf, PathBuf) {
        let d = self.data_dir.join("tls");
        (d.join("cert.pem"), d.join("key.pem"))
    }

    /// Sans `AD_TLS_*`, active HTTPS (port 5443) si l'assistant a installé un certificat dans
    /// `<data>/tls` : l'activation ne modifie pas la configuration du service, un redémarrage suffit.
    /// Redirection HTTP → HTTPS activée sauf si `AD_HTTP_REDIRECT` est fixé explicitement.
    pub fn apply_tls_defaults(&mut self, redirect_explicit: bool) {
        if self.tls_bind_addr.is_some() || self.tls_cert_file.is_some() || self.tls_key_file.is_some() { return; }
        let (cert, key) = self.default_tls_files();
        if !(cert.exists() && key.exists()) { return; }
        self.tls_bind_addr = Some("0.0.0.0:5443".into());
        self.tls_cert_file = Some(cert);
        self.tls_key_file = Some(key);
        if !redirect_explicit { self.redirect_http = true; }
    }

    pub fn from_env() -> Result<Self> {
        let mock = matches!(var("AD_MOCK", "1").to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        // Compatibilité avec le .env historique du service Windows (AD_SERVER/AD_PORT/AD_USE_SSL).
        let port_raw = match env::var("AD_LDAP_PORT") {
            Ok(v) if !v.trim().is_empty() => v,
            _ => var("AD_PORT", "389"),
        };
        let port: u16 = port_raw.trim().parse()
            .map_err(|_| AdError::Config("AD_LDAP_PORT/AD_PORT doit etre un entier".into()))?;
        let secret_key = resolve_secret_key(env::var("AD_SECRET_KEY").ok(), mock)?;
        let mut cfg = Self {
            bind_addr: var("AD_BIND_ADDR", "127.0.0.1:8080"),
            data_dir: PathBuf::from(var("AD_DATA_DIR",
                if cfg!(windows) { r"C:\AD-WebInterface\ad-web-rust\data" }
                else { "/home/admin/workspace/ad-web-rust/data" })),
            secret_key,
            mock,
            ldap_host: match env::var("AD_LDAP_HOST") {
                Ok(v) if !v.trim().is_empty() => v,
                _ => var("AD_SERVER", "localhost"),
            },
            ldap_port: port,
            ldap_ssl: matches!(match env::var("AD_LDAP_SSL") {
                Ok(v) if !v.trim().is_empty() => v,
                _ => var("AD_USE_SSL", "false"),
            }.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
            ldap_starttls: matches!(var("AD_LDAP_STARTTLS", "false").to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
            // Vide = détecté sur le contrôleur (RootDSE `defaultNamingContext`) à la connexion.
            ldap_base_dn: var("AD_BASE_DN", "").trim().to_string(),
            ldap_bind_dn: var("AD_BIND_DN", ""),
            ldap_timeout: Duration::from_secs(var("AD_LDAP_TIMEOUT_S", "5").parse().unwrap_or(5)),
            session_ttl: Duration::from_secs(var("AD_SESSION_TTL_S", "1800").parse().unwrap_or(1800)),
            session_max_age: Duration::from_secs(var("AD_SESSION_MAX_AGE_S", "28800").parse().unwrap_or(28800)),
            trusted_proxies: TrustedProxies::parse(&var("AD_TRUSTED_PROXIES", ""))?,
            // TLS exigé par défaut hors mock ; seul le mock tolère le LDAP en clair sans réglage explicite.
            require_tls: flag("AD_REQUIRE_TLS", !mock),
            ldap_ca_file: env::var("AD_LDAP_CA_FILE").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from),
            sysvol_root: env::var("AD_SYSVOL_ROOT").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from),
            tls_bind_addr: env::var("AD_TLS_BIND_ADDR").ok().filter(|v| !v.trim().is_empty()),
            tls_cert_file: env::var("AD_TLS_CERT_FILE").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from),
            tls_key_file: env::var("AD_TLS_KEY_FILE").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from),
            redirect_http: flag("AD_HTTP_REDIRECT", false),
            // Sécurisé par défaut ; la dérogation HTTP doit être explicite.
            secure_cookie: !flag("AD_INSECURE_COOKIE", false),
            m365_tenant_id: var("M365_TENANT_ID", ""),
            m365_client_id: var("M365_CLIENT_ID", ""),
            m365_client_secret: var("M365_CLIENT_SECRET", ""),
            max_login_failures: var("AD_MAX_LOGIN_FAILURES", "5").parse().unwrap_or(5),
            login_window: Duration::from_secs(var("AD_LOGIN_WINDOW_S", "300").parse().unwrap_or(300)),
            login_cooldown: Duration::from_secs(var("AD_LOGIN_COOLDOWN_S", "900").parse().unwrap_or(900)),
            rate_window: Duration::from_secs(var("AD_RATE_LIMIT_WINDOW_S", "60").parse().unwrap_or(60).max(1)),
            rate_api_max: var("AD_RATE_LIMIT_API", "120").parse().unwrap_or(120).max(1),
            rate_write_max: var("AD_RATE_LIMIT_WRITE", "30").parse().unwrap_or(30).max(1),
            alert_interval: Duration::from_secs(var("AD_ALERT_INTERVAL_S", "3600").parse().unwrap_or(3600)),
            alert_expiry_days: var("AD_ALERT_EXPIRY_DAYS", "14").parse().unwrap_or(14).clamp(1, 365),
            mfa_required: flag("AD_MFA_REQUIRED", false),
            mfa_enrollment: flag("AD_MFA_ENROLLMENT", true),
            history_auto_daily: flag("AD_HISTORY_AUTO", true),
            update_repo: var("AD_UPDATE_REPO", "fred-selest/ad-web-rust"),
            update_pubkey: var("AD_UPDATE_PUBKEY", ""),
            update_token: var("AD_UPDATE_TOKEN", ""),
            update_check_hours: var("AD_UPDATE_CHECK_HOURS", "6").parse().unwrap_or(6).min(24 * 7),
            mfa_recovery_codes: env::var("AD_MFA_RECOVERY_CODES").unwrap_or_default()
                .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        };
        cfg.apply_tls_defaults(env::var("AD_HTTP_REDIRECT").is_ok());
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(require_tls: bool, ssl: bool, starttls: bool) -> Config {
        Config {
            bind_addr: String::new(), tls_bind_addr: None, tls_cert_file: None, tls_key_file: None,
            redirect_http: false, data_dir: PathBuf::new(), secret_key: "k".repeat(32), mock: false,
            ldap_host: "192.168.10.252".into(), ldap_port: 389, ldap_ssl: ssl, ldap_starttls: starttls,
            require_tls, ldap_ca_file: None, ldap_base_dn: "DC=selest,DC=local".into(), ldap_bind_dn: String::new(),
            ldap_timeout: Duration::from_secs(5), session_ttl: Duration::from_secs(60),
            session_max_age: Duration::from_secs(28800), trusted_proxies: TrustedProxies::default(), secure_cookie: true,
            m365_tenant_id: String::new(), m365_client_id: String::new(), m365_client_secret: String::new(),
            max_login_failures: 5, login_window: Duration::from_secs(300),
            login_cooldown: Duration::from_secs(900), rate_window: Duration::from_secs(60),
            rate_api_max: 120, rate_write_max: 30,
            alert_interval: Duration::ZERO, alert_expiry_days: 14,
            mfa_required: false, mfa_enrollment: true, mfa_recovery_codes: vec![], history_auto_daily: false,
            update_repo: "o/r".into(), update_pubkey: String::new(), update_token: String::new(), update_check_hours: 0,
            sysvol_root: None,
        }
    }

    #[test]
    fn secret_key_is_mandatory_outside_mock() {
        let long = "k".repeat(32);
        assert_eq!(resolve_secret_key(Some(long.clone()), false).unwrap(), long);
        assert!(resolve_secret_key(None, false).is_err());
        assert!(resolve_secret_key(Some("court".into()), false).is_err());
        assert!(resolve_secret_key(Some("court".into()), true).is_err());
        assert_eq!(resolve_secret_key(None, true).unwrap().len(), 32);
    }

    #[test]
    fn plain_ldap_allowed_only_when_tls_not_required() {
        let t = cfg(false, false, false).ldap_target().unwrap();
        assert_eq!((t.server.as_str(), t.port, t.base_dn.as_str()), ("192.168.10.252", 389, "DC=selest,DC=local"));
    }

    #[test]
    fn tls_warnings_only_outside_mock() {
        assert!(!cfg(false, false, false).tls_warnings().is_empty());
        assert!(cfg(true, true, false).tls_warnings().is_empty());
        let mut mock = cfg(false, false, false);
        mock.mock = true;
        assert!(mock.tls_warnings().is_empty());
    }

    #[test]
    fn require_tls_rejects_plain_and_accepts_tls() {
        assert!(cfg(true, false, false).ldap_target().is_err());
        assert!(cfg(true, true, false).ldap_target().is_ok());
        assert!(cfg(true, false, true).ldap_target().is_ok());
    }

    #[test]
    fn tls_defaults_follow_files_installed_by_the_wizard() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(true, false, true);
        c.data_dir = dir.path().into();
        c.apply_tls_defaults(false);
        assert!(c.tls_bind_addr.is_none(), "sans fichiers, rien ne change");
        std::fs::create_dir_all(dir.path().join("tls")).unwrap();
        std::fs::write(dir.path().join("tls/cert.pem"), "c").unwrap();
        std::fs::write(dir.path().join("tls/key.pem"), "k").unwrap();
        c.apply_tls_defaults(false);
        assert_eq!(c.tls_bind_addr.as_deref(), Some("0.0.0.0:5443"));
        assert!(c.redirect_http && c.tls_cert_file.as_ref().unwrap().ends_with("cert.pem"));
        // Configuration explicite : jamais écrasée.
        let mut d = cfg(true, false, true);
        d.data_dir = dir.path().into(); d.tls_cert_file = Some("x.pem".into());
        d.apply_tls_defaults(false);
        assert!(d.tls_bind_addr.is_none());
    }
}
