//! Sites locaux : AD Web publie en HTTPS un service interne (`os.example.local` → `http://192.0.2.7:8770/`).
//!
//! - Liste dans `<data>/sites.json`, certificat et clé de chaque site dans `<data>/sites/<nom>/`.
//! - Certificat demandé à l'autorité d'entreprise (modèle WebServer, `certreq`), renouvelé avant expiration.
//! - Écoute HTTPS dédiée (443 par défaut, `AD_SITES_BIND_ADDR`) : certificat choisi selon le nom demandé (SNI),
//!   requêtes relayées telles quelles vers l'adresse interne, WebSocket compris. Redirection HTTP → HTTPS
//!   sur le port 80 quand il est libre (`AD_SITES_HTTP_ADDR`, `off` pour désactiver).
//! - Routeur séparé de l'interface d'AD Web : ni ses cookies, ni ses en-têtes, ni ses pages n'y sont exposés.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

/// Modèle de certificat demandé (le nom vient de la demande).
pub const TEMPLATE: &str = "WebServer";
pub const MAX_SITES: usize = 50;
/// Renouvellement quand il reste moins de jours que ceci.
pub const RENEW_DAYS: i64 = 30;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Attente maximale des en-têtes de réponse du service interne.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
/// Contrôle de joignabilité affiché sur la page.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    /// Nom public (FQDN, minuscules).
    pub name: String,
    /// Adresse interne normalisée (`http://hôte:port/chemin`).
    pub upstream: String,
    /// Adresse de l'enregistrement A créé par AD Web (vide : DNS non géré ici).
    #[serde(default)] pub dns_ip: String,
    /// Autorité utilisée (`serveur\autorité`).
    #[serde(default)] pub ca: String,
    /// Demande en attente d'approbation sur l'autorité.
    #[serde(default)] pub request_id: String,
    /// Dernière erreur d'obtention du certificat.
    #[serde(default)] pub error: String,
    #[serde(default)] pub created: String,
}

impl Site {
    pub fn dir(&self, data_dir: &Path) -> PathBuf { site_dir(data_dir, &self.name) }
    pub fn cert_path(&self, data_dir: &Path) -> PathBuf { self.dir(data_dir).join("cert.pem") }
    pub fn key_path(&self, data_dir: &Path) -> PathBuf { self.dir(data_dir).join("key.pem") }
}

fn site_dir(data_dir: &Path, name: &str) -> PathBuf { data_dir.join("sites").join(name) }

/// Adresse interne décomposée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Préfixe de chemin sans `/` final (`""` = racine).
    pub base: String,
}

impl Upstream {
    /// `hôte[:port]` tel qu'envoyé dans l'en-tête Host (port omis s'il est celui par défaut).
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.https { 443 } else { 80 } { host } else { format!("{host}:{}", self.port) }
    }
    pub fn origin(&self) -> String { format!("{}://{}", if self.https { "https" } else { "http" }, self.authority()) }
    pub fn normalized(&self) -> String { format!("{}{}/", self.origin(), self.base) }
}

pub fn parse_upstream(s: &str) -> Result<Upstream, String> {
    let s = s.trim();
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("http://{s}") };
    let u = url::Url::parse(&with_scheme).map_err(|_| format!("adresse interne invalide : {s}"))?;
    let https = match u.scheme() { "http" => false, "https" => true, other => return Err(format!("protocole non pris en charge : {other} (http ou https)")) };
    if !u.username().is_empty() || u.password().is_some() { return Err("identifiants interdits dans l'adresse interne".into()); }
    if u.query().is_some() || u.fragment().is_some() { return Err("l'adresse interne ne doit pas contenir de « ? » ni de « # »".into()); }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err("hôte manquant dans l'adresse interne".into()),
    };
    let port = u.port_or_known_default().unwrap_or(if https { 443 } else { 80 });
    Ok(Upstream { https, host, port, base: u.path().trim_end_matches('/').to_string() })
}

/// Nom public valide : FQDN avec au moins un point, sans caractère spécial.
pub fn valid_name(n: &str) -> bool { crate::valid_fqdn(n) && n.contains('.') && !n.starts_with('*') }

// ---------------------------------------------------------------- stockage

pub fn list_path(data_dir: &Path) -> PathBuf { data_dir.join("sites.json") }

pub fn load(data_dir: &Path) -> Vec<Site> {
    ad_core::jsonstore::read::<Vec<Site>>(&list_path(data_dir)).ok().flatten().unwrap_or_default()
}

pub fn save(data_dir: &Path, sites: &[Site]) -> anyhow::Result<()> {
    ad_core::jsonstore::ensure_private_dir(data_dir)?;
    // Archivage avant réécriture : une liste de sites erronée est réversible.
    ad_core::jsonstore::backup_before_write(&list_path(data_dir), data_dir)?;
    ad_core::jsonstore::write_atomic(&list_path(data_dir), &sites.to_vec())?;
    Ok(())
}

/// Retire certificat, clé et demande en cours d'un site.
pub fn remove_files(data_dir: &Path, name: &str) {
    if valid_name(name) { let _ = std::fs::remove_dir_all(site_dir(data_dir, name)); }
}

// ---------------------------------------------------------------- certificat

/// Demande (ou récupère, si une demande attend l'approbation) le certificat du site auprès de `site.ca`
/// et l'installe dans le dossier du site. Met `request_id` et `error` à jour. Bloquant (certreq).
pub fn obtain_cert(data_dir: &Path, site: &mut Site) -> Result<String, String> {
    use crate::https_setup::{self as hs, Submit};
    let r = obtain_inner(data_dir, site);
    match &r {
        Ok(_) => { site.error.clear(); site.request_id.clear(); }
        Err(e) => site.error = e.clone(),
    }
    return r;

    fn obtain_inner(data_dir: &Path, site: &mut Site) -> Result<String, String> {
        if site.ca.is_empty() { return Err("aucune autorité de certification d'entreprise trouvée dans l'annuaire".into()); }
        let pending = site.dir(data_dir).join("pending");
        let submit = if !site.request_id.is_empty() && pending.join("key.pem").exists() {
            hs::certreq_retrieve(&pending, &site.ca, &site.request_id)
        } else {
            let _ = std::fs::remove_dir_all(&pending);
            crate::generate_cert_material(&site.name, &[], &pending.display().to_string()).map_err(|e| e.to_string())?;
            hs::protect_key(&pending.join("key.pem"));
            hs::certreq_submit(&pending, &site.ca, TEMPLATE)
        };
        let text = match submit {
            Submit::Issued(t) => t,
            Submit::Pending(id) => {
                site.request_id = id.clone();
                return Err(format!("demande n° {id} en attente d'approbation sur {} : l'approuver puis cliquer « Obtenir le certificat »", site.ca));
            }
            Submit::Failed(reason) => {
                site.request_id.clear();
                let hint = if reason.contains("0x80094012") {
                    " — bouton « Accorder le droit et réessayer » (ou, sur l'autorité, certtmpl.msc : « Lire » et « Inscrire » sur le modèle WebServer pour le compte de ce serveur)."
                } else { "" };
                return Err(format!("{reason}{hint}"));
            }
        };
        let pem = hs::normalize_cert(&text).map_err(|e| e.to_string())?;
        let summary = crate::validate_certificate_pem_or_der(&pem, &site.name).map_err(|e| e.to_string())?;
        let key = std::fs::read_to_string(pending.join("key.pem")).map_err(|e| e.to_string())?;
        hs::key_matches(&pem, &key).map_err(|e| e.to_string())?;
        install_pair(data_dir, site, &pem, &key)?;
        let _ = std::fs::remove_dir_all(&pending);
        Ok(summary)
    }
}

/// Enregistre certificat et clé du site (clé protégée).
pub fn install_pair(data_dir: &Path, site: &Site, cert_pem: &str, key_pem: &str) -> Result<(), String> {
    load_certified(cert_pem.as_bytes(), key_pem.as_bytes()).map_err(|e| format!("paire certificat/clé refusée : {e}"))?;
    std::fs::create_dir_all(site.dir(data_dir)).map_err(|e| e.to_string())?;
    let key_path = site.key_path(data_dir);
    std::fs::write(&key_path, key_pem).map_err(|e| e.to_string())?;
    crate::https_setup::protect_key(&key_path);
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)); }
    std::fs::write(site.cert_path(data_dir), cert_pem).map_err(|e| e.to_string())
}

fn load_certified(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(cert_pem)).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "aucun certificat");
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_pem))?.ok_or_else(|| anyhow::anyhow!("clé privée illisible"))?;
    let signer = rustls::crypto::ring::default_provider().key_provider.load_private_key(key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(certs, signer)))
}

/// Jours restants du certificat installé (`None` : pas de certificat lisible).
pub fn cert_days(data_dir: &Path, site: &Site) -> Option<(i64, String)> {
    let b = std::fs::read(site.cert_path(data_dir)).ok()?;
    crate::https_setup::read_cert_info(&b).ok().map(|c| (c.days, c.not_after))
}

// ---------------------------------------------------------------- service

struct Live {
    up: Upstream,
    key: Option<Arc<rustls::sign::CertifiedKey>>,
}

/// État de l'écoute (adresse en service, ou raison de l'échec).
#[derive(Clone, Debug, Default)]
pub struct ListenStatus {
    pub https: Option<Result<String, String>>,
    pub http: Option<Result<String, String>>,
}

/// Trafic relayé d'un site depuis le démarrage d'AD Web.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub requests: u64,
    /// Requêtes que le relais n'a pas pu servir (service interne injoignable, délai dépassé…).
    pub errors: u64,
    pub last_request: Option<String>,
    /// (date, message) de la dernière erreur du relais.
    pub last_error: Option<(String, String)>,
    /// La dernière requête a échoué.
    pub last_failed: bool,
}

/// Requête relayée (journal en mémoire, sans la chaîne de requête qui peut porter des jetons).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub when: String,
    pub site: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub ms: u128,
}

/// Taille du journal des dernières requêtes (tous sites confondus).
pub const RECENT_MAX: usize = 100;

pub struct Sites {
    data_dir: PathBuf,
    recent: Mutex<std::collections::VecDeque<Access>>,
    traffic: Mutex<HashMap<String, Traffic>>,
    live: RwLock<HashMap<String, Live>>,
    /// Adresse d'écoute HTTPS (`None` : relais désactivé, par ex. dans les tests).
    bind: Option<String>,
    http_bind: Option<String>,
    status: Mutex<ListenStatus>,
    /// Arrêt des écoutes en cours (ports rendus à IIS).
    handles: Mutex<Vec<axum_server::Handle>>,
}

impl Sites {
    pub fn new(data_dir: &Path, bind: Option<String>, http_bind: Option<String>) -> Self {
        let s = Self { data_dir: data_dir.to_path_buf(), traffic: Mutex::new(HashMap::new()), recent: Mutex::new(Default::default()), live: RwLock::new(HashMap::new()), bind, http_bind, status: Mutex::new(ListenStatus::default()), handles: Mutex::new(Vec::new()) };
        s.reload();
        s
    }

    /// Adresses d'écoute depuis l'environnement (`AD_SITES_BIND_ADDR`, `AD_SITES_HTTP_ADDR` ; `off` = désactivé).
    pub fn from_env(data_dir: &Path) -> Self {
        let var = |k: &str, d: &str| match std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
            Some(v) if v.eq_ignore_ascii_case("off") => None,
            Some(v) => Some(v),
            None => Some(d.to_string()),
        };
        Self::new(data_dir, var("AD_SITES_BIND_ADDR", "0.0.0.0:443"), var("AD_SITES_HTTP_ADDR", "0.0.0.0:80"))
    }

    /// Relit la liste et les certificats (après ajout, retrait, renouvellement).
    pub fn reload(&self) {
        let mut map = HashMap::new();
        for s in load(&self.data_dir) {
            let Ok(up) = parse_upstream(&s.upstream) else { continue };
            let key = match (std::fs::read(s.cert_path(&self.data_dir)), std::fs::read(s.key_path(&self.data_dir))) {
                (Ok(c), Ok(k)) => load_certified(&c, &k).map_err(|e| tracing::warn!(site = %s.name, error = %e, "certificat du site illisible")).ok(),
                _ => None,
            };
            map.insert(s.name.clone(), Live { up, key });
        }
        if let Ok(mut g) = self.live.write() { *g = map; }
    }

    pub fn status(&self) -> ListenStatus { self.status.lock().map(|g| g.clone()).unwrap_or_default() }
    pub fn https_port(&self) -> u16 {
        self.bind.as_deref().and_then(|b| b.rsplit(':').next()).and_then(|p| p.parse().ok()).unwrap_or(443)
    }
    /// Ports d'écoute configurés (HTTPS puis redirection HTTP).
    pub fn ports(&self) -> Vec<u16> {
        [&self.bind, &self.http_bind].into_iter().flatten()
            .filter_map(|b| b.rsplit(':').next().and_then(|p| p.parse().ok())).collect()
    }
    /// Ports configurés dont l'écoute n'est pas (encore) en service.
    pub fn ports_down(&self) -> Vec<u16> {
        let st = self.status();
        let port = |b: &Option<String>| b.as_deref().and_then(|b| b.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok());
        let mut v = Vec::new();
        if let (false, Some(p)) = (matches!(st.https, Some(Ok(_))), port(&self.bind)) { v.push(p); }
        if let (false, Some(p)) = (matches!(st.http, Some(Ok(_))), port(&self.http_bind)) { v.push(p); }
        v
    }

    /// Arrête les écoutes (avant de rendre les ports à IIS).
    pub fn stop(&self) {
        if let Ok(mut h) = self.handles.lock() { for x in h.drain(..) { x.shutdown(); } }
        if let Ok(mut st) = self.status.lock() { *st = ListenStatus::default(); }
    }

    pub fn traffic(&self, name: &str) -> Traffic {
        self.traffic.lock().ok().and_then(|g| g.get(name).cloned()).unwrap_or_default()
    }

    /// Dernières requêtes relayées, la plus récente d'abord.
    pub fn recent(&self) -> Vec<Access> {
        self.recent.lock().map(|g| g.iter().rev().cloned().collect()).unwrap_or_default()
    }

    fn record(&self, name: &str, error: Option<&str>, access: Access) {
        let now = access.when.clone();
        if let Ok(mut g) = self.recent.lock() {
            if g.len() >= RECENT_MAX { g.pop_front(); }
            g.push_back(access);
        }
        if let Ok(mut g) = self.traffic.lock() {
            let t = g.entry(name.to_string()).or_default();
            t.requests += 1;
            t.last_failed = error.is_some();
            if let Some(e) = error { t.errors += 1; t.last_error = Some((now.clone(), e.chars().take(300).collect())); }
            t.last_request = Some(now);
        }
    }

    fn upstream(&self, host: &str) -> Option<Upstream> {
        self.live.read().ok()?.get(host).map(|l| l.up.clone())
    }

    fn cert_for(&self, host: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.live.read().ok()?.get(&host.to_ascii_lowercase()).and_then(|l| l.key.clone())
    }

    /// Démarre l'écoute au premier site (une seule fois ; un échec est retenu pour la page).
    pub fn ensure_listening(self: &Arc<Self>) {
        if self.live.read().map(|g| g.is_empty()).unwrap_or(true) { return; }
        let mut st = match self.status.lock() { Ok(g) => g, Err(_) => return };
        if crate::ports::paused(&self.data_dir) {
            st.https = Some(Err("ports rendus à IIS (bouton « Libérer les ports » pour le relancer)".into()));
            return;
        }
        if !matches!(st.https, Some(Ok(_))) {
            let Some(bind) = self.bind.clone() else {
                st.https = Some(Err("relais désactivé (AD_SITES_BIND_ADDR=off)".into()));
                return;
            };
            st.https = Some(self.start_https(&bind));
        }
        // Redirection HTTP : retentée tant qu'elle n'est pas en service (port libéré entre-temps).
        if let (Some(Ok(_)), false, Some(hb)) = (&st.https, matches!(st.http, Some(Ok(_))), self.http_bind.clone()) {
            st.http = Some(self.start_http(&hb));
        }
    }

    fn start_https(self: &Arc<Self>, bind: &str) -> Result<String, String> {
        let addr: SocketAddr = bind.parse().map_err(|_| format!("adresse d'écoute invalide : {bind}"))?;
        let sock = std::net::TcpListener::bind(addr).map_err(|e| format!("écoute {addr} impossible : {e} (port déjà utilisé ?)"))?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(self.clone())));
        // HTTP/1.1 seulement : le passage en WebSocket (Upgrade) est relayé tel quel.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(cfg));
        let app = axum::Router::new().fallback(proxy).with_state(self.clone());
        let handle = axum_server::Handle::new();
        if let Ok(mut h) = self.handles.lock() { h.push(handle.clone()); }
        tokio::spawn(async move {
            if let Err(e) = axum_server::from_tcp_rustls(sock, tls).handle(handle).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await {
                tracing::error!(error = %e, "relais des sites locaux interrompu");
            }
        });
        crate::https_setup::open_firewall(addr.port());
        tracing::info!("sites locaux : relais HTTPS sur {addr}");
        Ok(addr.to_string())
    }

    fn start_http(self: &Arc<Self>, bind: &str) -> Result<String, String> {
        let addr: SocketAddr = bind.parse().map_err(|_| format!("adresse invalide : {bind}"))?;
        let sock = std::net::TcpListener::bind(addr).map_err(|e| format!("port {} occupé : {e}", addr.port()))?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let app = axum::Router::new().fallback(redirect_https).with_state(self.clone());
        let handle = axum_server::Handle::new();
        if let Ok(mut h) = self.handles.lock() { h.push(handle.clone()); }
        tokio::spawn(async move { let _ = axum_server::from_tcp(sock).handle(handle).serve(app.into_make_service()).await; });
        crate::https_setup::open_firewall(addr.port());
        Ok(addr.to_string())
    }
}

/// Certificat choisi d'après le nom demandé par le navigateur (SNI).
struct Resolver(Arc<Sites>);

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("SitesResolver") }
}

impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.cert_for(hello.server_name()?)
    }
}

fn request_host(headers: &HeaderMap, uri: &Uri) -> String {
    let raw = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string)
        .or_else(|| uri.host().map(str::to_string)).unwrap_or_default();
    let h = if raw.starts_with('[') { raw.split(']').next().unwrap_or("").trim_start_matches('[').to_string() }
        else { raw.split(':').next().unwrap_or("").to_string() };
    h.trim_end_matches('.').to_ascii_lowercase()
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], msg.to_string()).into_response()
}

async fn redirect_https(State(sites): State<Arc<Sites>>, req: Request) -> Response {
    let host = request_host(req.headers(), req.uri());
    if sites.upstream(&host).is_none() { return plain(StatusCode::NOT_FOUND, "Site inconnu."); }
    let port = sites.https_port();
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let target = if port == 443 { format!("https://{host}{pq}") } else { format!("https://{host}:{port}{pq}") };
    (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, target)]).into_response()
}

/// En-têtes propres à une connexion, jamais relayés (RFC 9110 §7.6.1).
const HOP_BY_HOP: [&str; 8] = ["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding"];

fn strip_hop_by_hop(h: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<HeaderName> = h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .filter(|n| n != "upgrade").filter_map(|n| HeaderName::from_bytes(n.as_bytes()).ok()).collect();
    for n in listed { h.remove(n); }
    for n in HOP_BY_HOP { h.remove(n); }
    if keep_upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        h.remove(header::UPGRADE);
    }
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

async fn connect(up: &Upstream) -> Result<Box<dyn Io>, String> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect((up.host.as_str(), up.port))).await
        .map_err(|_| "délai de connexion dépassé".to_string())?.map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);
    if !up.https { return Ok(Box::new(tcp)); }
    // Service interne en HTTPS : son certificat (souvent auto-signé) n'est pas vérifié.
    let cfg = crate::certs::accept_any_client_config()?;
    let name = rustls::pki_types::ServerName::try_from(up.host.clone()).map_err(|_| "nom d'hôte invalide".to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| format!("TLS : {e}"))?;
    Ok(Box::new(tls))
}

/// Location absolue vers le service interne → même chemin sur le nom public.
fn rewrite_location(loc: &str, up: &Upstream, host: &str, port: u16) -> Option<String> {
    let public = if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") };
    let explicit = format!("{}://{}:{}", if up.https { "https" } else { "http" }, up.host, up.port);
    for origin in [up.origin(), explicit] {
        if let Some(rest) = loc.strip_prefix(&origin) {
            if !(rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')) { continue; }
            let rest = rest.strip_prefix(up.base.as_str()).filter(|r| !up.base.is_empty() && (r.is_empty() || r.starts_with('/'))).unwrap_or(rest);
            return Some(format!("{public}{}", if rest.is_empty() { "/" } else { rest }));
        }
    }
    None
}

/// Le service interne accepte-t-il les connexions ? Durée de connexion en millisecondes.
pub async fn probe(upstream: &str) -> Result<u128, String> {
    let up = parse_upstream(upstream)?;
    let t = std::time::Instant::now();
    tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect((up.host.as_str(), up.port))).await
        .map_err(|_| format!("pas de réponse en {} s", PROBE_TIMEOUT.as_secs()))?
        .map_err(|e| e.to_string())?;
    Ok(t.elapsed().as_millis())
}

async fn proxy(State(sites): State<Arc<Sites>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request) -> Response {
    let host = request_host(req.headers(), req.uri());
    let Some(up) = sites.upstream(&host) else { return plain(StatusCode::NOT_FOUND, "Site inconnu."); };
    let started = std::time::Instant::now();
    let mut access = Access { when: String::new(), site: host.clone(), ip: peer.ip().to_string(), method: req.method().to_string(),
        path: req.uri().path().chars().take(200).collect(), status: 0, ms: 0 };
    let r = forward(&sites, peer, req, &host, up).await;
    access.when = chrono::Local::now().format("%d/%m/%Y %H:%M:%S").to_string();
    access.ms = started.elapsed().as_millis();
    match r {
        Ok(r) => { access.status = r.status().as_u16(); sites.record(&host, None, access); r }
        Err((status, msg)) => { access.status = status.as_u16(); sites.record(&host, Some(&msg), access); plain(status, &msg) }
    }
}

async fn forward(sites: &Sites, peer: SocketAddr, mut req: Request, host: &str, up: Upstream) -> Result<Response, (StatusCode, String)> {
    let host = host.to_string();
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    let pq = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    parts.uri = match format!("{}{pq}", up.base).parse() { Ok(u) => u, Err(_) => return Err((StatusCode::BAD_REQUEST, "Chemin invalide.".into())) };
    parts.version = axum::http::Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers, upgrade);
    for n in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded"] { parts.headers.remove(n); }
    let ip = peer.ip().to_string();
    if let Ok(v) = HeaderValue::from_str(&ip) { parts.headers.insert("x-forwarded-for", v.clone()); parts.headers.insert("x-real-ip", v); }
    parts.headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Ok(v) = HeaderValue::from_str(&host) { parts.headers.insert("x-forwarded-host", v); }
    if let Ok(v) = HeaderValue::from_str(&up.authority()) { parts.headers.insert(header::HOST, v); }
    let io = match connect(&up).await {
        Ok(io) => io,
        Err(e) => {
            tracing::warn!(site = %host, upstream = %up.normalized(), error = %e, "service interne injoignable");
            return Err((StatusCode::BAD_GATEWAY, format!("Service interne injoignable ({}) : {e}", up.normalized())));
        }
    };
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new().handshake::<_, Body>(hyper_util::rt::TokioIo::new(io)).await {
        Ok(x) => x,
        Err(e) => return Err((StatusCode::BAD_GATEWAY, format!("Service interne : {e}"))),
    };
    tokio::spawn(async move { let _ = conn.with_upgrades().await; });
    let mut resp = match tokio::time::timeout(RESPONSE_TIMEOUT, sender.send_request(axum::http::Request::from_parts(parts, body))).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err((StatusCode::BAD_GATEWAY, format!("Service interne : {e}"))),
        Err(_) => return Err((StatusCode::GATEWAY_TIMEOUT, "Le service interne n'a pas répondu à temps.".into())),
    };
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client) = client_upgrade {
            let server = hyper::upgrade::on(&mut resp);
            tokio::spawn(async move {
                if let (Ok(c), Ok(s)) = (client.await, server.await) {
                    let (mut c, mut s) = (hyper_util::rt::TokioIo::new(c), hyper_util::rt::TokioIo::new(s));
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
                }
            });
        }
        let (parts, _) = resp.into_parts();
        return Ok(Response::from_parts(parts, Body::empty()));
    }
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers, false);
    if let Some(loc) = parts.headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) {
        if let Some(new) = rewrite_location(loc, &up, &host, sites.https_port()).and_then(|l| HeaderValue::from_str(&l).ok()) {
            parts.headers.insert(header::LOCATION, new);
        }
    }
    Ok(Response::from_parts(parts, Body::new(body)))
}

/// Adresse IPv4 locale utilisée pour joindre `host` (adresse de ce serveur sur le réseau du domaine).
pub fn local_ipv4_towards(host: &str) -> Option<std::net::Ipv4Addr> {
    use std::net::ToSocketAddrs;
    let target = (host, 389).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(target).ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_parsing_and_location_rewrite() {
        let u = parse_upstream("http://192.0.2.7:8770/").unwrap();
        assert_eq!((u.https, u.host.as_str(), u.port, u.base.as_str()), (false, "192.0.2.7", 8770, ""));
        assert_eq!(u.normalized(), "http://192.0.2.7:8770/");
        assert_eq!(parse_upstream("truenas.example.local").unwrap().normalized(), "http://truenas.example.local/");
        assert_eq!(parse_upstream("https://nas:444/ui/").unwrap().normalized(), "https://nas:444/ui/");
        for bad in ["ftp://x", "http://u:p@x/", "http://x/?a=1", "http://", "http://x/#f"] { assert!(parse_upstream(bad).is_err(), "{bad}"); }
        assert_eq!(rewrite_location("http://192.0.2.7:8770/login?x=1", &u, "os.example.local", 443).as_deref(), Some("https://os.example.local/login?x=1"));
        assert_eq!(rewrite_location("http://192.0.2.7:8770", &u, "os.example.local", 8443).as_deref(), Some("https://os.example.local:8443/"));
        assert_eq!(rewrite_location("http://192.0.2.7:87701/", &u, "os.example.local", 443), None);
        assert_eq!(rewrite_location("/relative", &u, "os.example.local", 443), None);
        let b = parse_upstream("https://nas:444/ui").unwrap();
        assert_eq!(rewrite_location("https://nas:444/ui/page", &b, "nas.example.local", 443).as_deref(), Some("https://nas.example.local/page"));
        assert!(valid_name("os.example.local") && !valid_name("os") && !valid_name("*.example.local") && !valid_name("a b.local"));
    }

    fn self_signed(name: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap().self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// Relais de bout en bout : SNI, en-têtes transmis, Location réécrite, passage en WebSocket.
    #[tokio::test]
    async fn proxies_http_and_upgrades() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Service interne minimal : renvoie les en-têtes reçus, redirige /go, passe en « echo » sur Upgrade.
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = s.read(&mut b).await.unwrap_or(0);
                        if n == 0 { return; }
                        buf.extend_from_slice(&b[..n]);
                    }
                    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    if head.contains("upgrade: echo") {
                        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
                        let n = s.read(&mut b).await.unwrap();
                        s.write_all(&b[..n]).await.unwrap();
                    } else if head.starts_with("get /go") {
                        let loc = format!("http://127.0.0.1:{up_port}/after");
                        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
                    } else {
                        let body = head.replace("\r\n", "|");
                        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                    }
                });
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let site = Site { name: "os.test.local".into(), upstream: format!("http://127.0.0.1:{up_port}/"), ..Default::default() };
        save(dir.path(), std::slice::from_ref(&site)).unwrap();
        let (c, k) = self_signed("os.test.local");
        install_pair(dir.path(), &site, &c, &k).unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let sites = Arc::new(Sites::new(dir.path(), Some(free.to_string()), None));
        sites.ensure_listening();
        assert!(matches!(sites.status().https, Some(Ok(_))), "{:?}", sites.status());
        let client = reqwest::Client::builder().danger_accept_invalid_certs(true).redirect(reqwest::redirect::Policy::none())
            .resolve("os.test.local", free).build().unwrap();
        let base = format!("https://os.test.local:{}", free.port());
        let body = client.get(format!("{base}/hello?a=1")).send().await.unwrap().text().await.unwrap();
        assert!(body.starts_with("get /hello?a=1 http/1.1"), "{body}");
        assert!(body.contains(&format!("host: 127.0.0.1:{up_port}")) && body.contains("x-forwarded-host: os.test.local")
            && body.contains("x-forwarded-proto: https") && body.contains("x-forwarded-for: 127.0.0.1"), "{body}");
        let r = client.get(format!("{base}/go")).send().await.unwrap();
        assert_eq!(r.headers()[header::LOCATION], format!("https://os.test.local:{}/after", free.port()));
        // Nom inconnu : aucun certificat, la poignée de main échoue.
        let other = reqwest::Client::builder().danger_accept_invalid_certs(true).resolve("autre.test.local", free).build().unwrap();
        assert!(other.get(format!("https://autre.test.local:{}/", free.port())).send().await.is_err());
        // WebSocket (Upgrade) relayé dans les deux sens.
        let tcp = tokio::net::TcpStream::connect(free).await.unwrap();
        let cfg = crate::certs::accept_any_client_config().unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(rustls::pki_types::ServerName::try_from("os.test.local").unwrap(), tcp).await.unwrap();
        tls.write_all(b"GET /ws HTTP/1.1\r\nHost: os.test.local\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 512];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") { let n = tls.read(&mut b).await.unwrap(); assert!(n > 0); got.extend_from_slice(&b[..n]); }
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 101"));
        tls.write_all(b"ping").await.unwrap();
        let n = tls.read(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"ping");
        let t = sites.traffic("os.test.local");
        assert_eq!((t.requests, t.errors), (3, 0));
        assert!(probe(&site.upstream).await.is_ok());

        // Service interne arrêté : 502, compté en échec et visible au contrôle.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let mut list = load(dir.path());
        list[0].upstream = format!("http://{dead}/");
        save(dir.path(), &list).unwrap();
        sites.reload();
        let r = client.get(format!("{base}/x")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        let t = sites.traffic("os.test.local");
        assert_eq!((t.requests, t.errors), (4, 1));
        assert!(t.last_error.unwrap().1.contains("injoignable"));
        assert!(probe(&list[0].upstream).await.is_err());
        assert_eq!(sites.traffic("autre.test.local"), Traffic::default());
        let recent = sites.recent();
        assert_eq!(recent.len(), 4);
        assert_eq!((recent[0].path.as_str(), recent[0].status), ("/x", 502));
        assert_eq!((recent[3].method.as_str(), recent[3].path.as_str(), recent[3].status, recent[3].ip.as_str()), ("GET", "/hello", 200, "127.0.0.1"));
        assert!(recent.iter().all(|a| !a.path.contains('?')));
    }
}
