//! Accès réseau et système de la mise à jour : téléchargement GitHub, auto-test du nouveau binaire,
//! redémarrage. Abstraits derrière des traits pour que les routes soient testables sans réseau ni processus.

use std::{io::Read, path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};

pub const USER_AGENT: &str = concat!("ad-web-rust-updater/", env!("CARGO_PKG_VERSION"));

pub trait Fetcher: Send + Sync {
    /// GET borné à `max` octets ; `accept` = en-tête Accept.
    fn get(&self, url: &str, accept: &str, max: usize) -> Result<Vec<u8>, String>;

    /// Comme `get`, en signalant l'avancement `(octets reçus, taille annoncée)` pendant la lecture.
    fn get_progress(&self, url: &str, accept: &str, max: usize, progress: &(dyn Fn(usize, Option<usize>) + Sync)) -> Result<Vec<u8>, String> {
        let v = self.get(url, accept, max)?;
        progress(v.len(), Some(v.len()));
        Ok(v)
    }
}

/// Avancement d'un téléchargement de mise à jour, affiché par la page /update (rafraîchie toutes les 2 s).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateProgress {
    /// Étape courante (1 à `STEPS.len()`).
    pub step: usize,
    pub done: usize,
    pub total: Option<usize>,
    pub running: bool,
    pub error: Option<String>,
    pub version: String,
}

pub const STEPS: [&str; 5] = ["Lecture de la release", "Vérification de la signature du manifeste",
    "Téléchargement du binaire", "Contrôle SHA-256 et préparation", "Prêt à installer"];

impl UpdateProgress {
    /// Pourcentage global (les étapes rapides comptent peu, le téléchargement l'essentiel).
    pub fn percent(&self) -> u8 {
        let base = match self.step { 0 | 1 => 0.0, 2 => 5.0, 3 => 10.0, 4 => 95.0, _ => 100.0 };
        let pct = if self.step == 3 {
            base + self.total.filter(|t| *t > 0).map(|t| 85.0 * (self.done.min(t) as f64) / t as f64).unwrap_or(0.0)
        } else { base };
        pct.round().clamp(0.0, 100.0) as u8
    }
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
        self.get_progress(url, accept, max, &|_, _| {})
    }

    fn get_progress(&self, url: &str, accept: &str, max: usize, progress: &(dyn Fn(usize, Option<usize>) + Sync)) -> Result<Vec<u8>, String> {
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
        let total = resp.content_length().map(|l| l as usize);
        if total.is_some_and(|l| l > max) { return Err("fichier trop volumineux".into()); }
        let mut out = Vec::with_capacity(total.unwrap_or(0).min(max));
        let mut reader = resp.take(max as u64 + 1);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("lecture interrompue : {e}"))?;
            if n == 0 { break; }
            out.extend_from_slice(&buf[..n]);
            if out.len() > max { return Err("fichier trop volumineux".into()); }
            progress(out.len(), total);
        }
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
    /// Contrôle de santé du service en cours : `/api/health` en HTTP local (version attendue) et
    /// écoute HTTPS si elle est configurée.
    fn health_probe(&self, config: &ad_core::config::Config) -> Result<(), String>;
}

/// `0.0.0.0:5000` -> `127.0.0.1:5000` (on sonde l'écoute locale).
fn local_addr(bind: &str) -> Result<std::net::SocketAddr, String> {
    let addr: std::net::SocketAddr = bind.parse().map_err(|_| format!("adresse d'écoute illisible : {bind}"))?;
    Ok(if addr.ip().is_unspecified() {
        std::net::SocketAddr::new(if addr.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() }, addr.port())
    } else { addr })
}

/// Sonde réelle, sans dépendance : HTTP/1.0 brut sur la boucle locale, connexion TCP au port HTTPS.
pub fn probe_listeners(config: &ad_core::config::Config) -> Result<(), String> {
    use std::io::Write;
    let timeout = Duration::from_secs(5);
    let http = local_addr(&config.bind_addr)?;
    let mut s = std::net::TcpStream::connect_timeout(&http, timeout).map_err(|e| format!("HTTP {http} injoignable : {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut body = String::new();
    s.take(64 * 1024).read_to_string(&mut body).map_err(|e| format!("réponse HTTP illisible : {e}"))?;
    let want = format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"));
    if !body.contains("\"status\":\"healthy\"") || !body.contains(&want) {
        return Err(format!("/api/health inattendu : {}", body.lines().last().unwrap_or("").chars().take(200).collect::<String>()));
    }
    if let Some(tls) = &config.tls_bind_addr {
        let a = local_addr(tls)?;
        std::net::TcpStream::connect_timeout(&a, timeout).map_err(|e| format!("HTTPS {a} n'écoute pas : {e}"))?;
    }
    Ok(())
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

    fn health_probe(&self, config: &ad_core::config::Config) -> Result<(), String> { probe_listeners(config) }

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
