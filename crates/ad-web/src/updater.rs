//! Accès réseau et système de la mise à jour : téléchargement GitHub, auto-test du nouveau binaire,
//! redémarrage. Abstraits derrière des traits pour que les routes soient testables sans réseau ni processus.

use std::{io::Read, path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};

pub const USER_AGENT: &str = concat!("ad-web-rust-updater/", env!("CARGO_PKG_VERSION"));

pub trait Fetcher: Send + Sync {
    /// GET borné à `max` octets ; `accept` = en-tête Accept.
    fn get(&self, url: &str, accept: &str, max: usize) -> Result<Vec<u8>, String>;
}

/// Client créé à chaque appel, dans le thread bloquant (`spawn_blocking`) : un client `reqwest::blocking`
/// ne doit être ni construit ni détruit dans le runtime async.
pub struct GitHubFetcher {
    token: String,
}

impl GitHubFetcher {
    pub fn new(token: &str) -> Result<Self, String> { Ok(Self { token: token.trim().to_string() }) }
}

impl Fetcher for GitHubFetcher {
    fn get(&self, url: &str, accept: &str, max: usize) -> Result<Vec<u8>, String> {
        let parsed = url::Url::parse(url).map_err(|_| "URL invalide".to_string())?;
        if parsed.scheme() != "https" { return Err("HTTPS obligatoire".into()); }
        let client = reqwest::blocking::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(120))
            .https_only(true)
            .build().map_err(|e| e.to_string())?;
        let mut req = client.get(url).header("Accept", accept).header("X-GitHub-Api-Version", "2022-11-28");
        // Le jeton n'est envoyé qu'à l'API GitHub ; reqwest le retire lors d'une redirection vers un autre hôte.
        if !self.token.is_empty() && parsed.host_str() == Some("api.github.com") {
            req = req.bearer_auth(&self.token);
        }
        let resp = req.send().map_err(|e| format!("GitHub injoignable : {}", error_chain(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(match status.as_u16() {
                404 => "introuvable (dépôt privé sans AD_UPDATE_TOKEN, ou aucune release publiée)".into(),
                401 | 403 => format!("accès refusé par GitHub ({status}) : vérifier AD_UPDATE_TOKEN ou la limite d'appels"),
                _ => format!("réponse GitHub {status}"),
            });
        }
        if resp.content_length().is_some_and(|l| l as usize > max) { return Err("fichier trop volumineux".into()); }
        let mut out = Vec::new();
        resp.take(max as u64 + 1).read_to_end(&mut out).map_err(|e| format!("lecture interrompue : {e}"))?;
        if out.len() > max { return Err("fichier trop volumineux".into()); }
        Ok(out)
    }
}

/// Erreur et ses causes (`reqwest` n'affiche pas la cause : TLS, DNS, proxy…).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        out.push_str(" : ");
        out.push_str(&c.to_string());
        cur = c.source();
    }
    out
}

/// Actions système de l'installation (remplaçables en test).
pub trait SystemHooks: Send + Sync {
    /// Chemin du binaire en cours d'exécution.
    fn exe_path(&self) -> Result<PathBuf, String>;
    /// Lance `binaire self-test` et vérifie qu'il annonce `version` et réussit.
    fn self_test(&self, binary: &Path, version: &str) -> Result<(), String>;
    /// Arrête le processus après la réponse HTTP : le gestionnaire de service (WinSW `onfailure restart`,
    /// systemd `Restart=on-failure`) relance le binaire remplacé.
    fn restart(&self);
}

pub struct RealHooks;

/// Code de sortie demandant un redémarrage (≠ 0 pour déclencher `onfailure`).
pub const RESTART_EXIT_CODE: i32 = 75;

impl SystemHooks for RealHooks {
    fn exe_path(&self) -> Result<PathBuf, String> { std::env::current_exe().map_err(|e| e.to_string()) }

    fn self_test(&self, binary: &Path, version: &str) -> Result<(), String> {
        let mut child = Command::new(binary).arg("self-test")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| format!("lancement impossible : {e}"))?;
        let start = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().map_err(|e| e.to_string())? { break s; }
            if start.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                return Err("auto-test sans réponse après 30 s".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let mut out = String::new();
        if let Some(mut o) = child.stdout.take() { let _ = o.read_to_string(&mut out); }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() { let _ = e.read_to_string(&mut err); }
        let expected = format!("ad-web {version} OK");
        if status.success() && out.lines().any(|l| l.trim() == expected) { return Ok(()); }
        let tail: String = format!("{out} {err}").chars().take(400).collect();
        Err(format!("auto-test échoué ({status}) : {}", tail.trim()))
    }

    fn restart(&self) {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            tracing::warn!("arrêt pour mise à jour : le gestionnaire de service relance le binaire");
            std::process::exit(RESTART_EXIT_CODE);
        });
    }
}

/// `ad-web self-test` : vérifie que ce binaire démarre avec la configuration courante, sans écouter.
pub fn self_test_command() -> anyhow::Result<()> {
    let config = ad_core::config::Config::from_env()?;
    std::fs::create_dir_all(&config.data_dir)?;
    let probe = config.data_dir.join(".self-test");
    std::fs::write(&probe, b"ok")?;
    std::fs::remove_file(&probe)?;
    if config.tls_bind_addr.is_some() {
        for f in [&config.tls_cert_file, &config.tls_key_file].into_iter().flatten() {
            anyhow::ensure!(f.exists(), "fichier TLS introuvable : {}", f.display());
        }
    }
    println!("ad-web {} OK", env!("CARGO_PKG_VERSION"));
    Ok(())
}
