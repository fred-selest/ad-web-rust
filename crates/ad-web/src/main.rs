use ad_core::mfa::MfaStore;
mod app;
mod html;
mod updater;
mod diagnostic;
mod https_setup;
mod certs;
mod sites;
mod ports;
mod m365_setup;
mod logbuf;
mod adsync;

use ad_core::{audit::AuditLog, config::Config, directory::Directory, ldap_dir::LdapDirectory,
              login_guard::LoginGuard, m365::M365Client, mock_dir::MockDirectory, offboarding::OffboardStore,
              rate_limit::RateLimiter, session::SessionStore};
use app::AppState;
use std::{io::BufReader, net::SocketAddr, sync::Arc};
use axum::{extract::Request, http::header::HOST, middleware::{self, Next}, response::{IntoResponse, Redirect}, Router};
use axum_server::tls_rustls::RustlsConfig;

/// Construit la configuration TLS depuis les PEM du serveur.
fn build_tls_config(config: &Config) -> anyhow::Result<RustlsConfig> {
    let cert = config.tls_cert_file.as_ref().ok_or_else(|| anyhow::anyhow!("AD_TLS_CERT_FILE manquant"))?;
    let key = config.tls_key_file.as_ref().ok_or_else(|| anyhow::anyhow!("AD_TLS_KEY_FILE manquant"))?;
    Ok(RustlsConfig::from_config(https_setup::server_config(&std::fs::read(cert)?, &std::fs::read(key)?)?))
}

/// Redirige le clair vers HTTPS, sauf les sondes de santé.
async fn redirect_to_https(req: Request, next: Next, port: u16) -> axum::response::Response {
    let path = req.uri().path().to_string();
    if path == "/api/health" || path == "/health" { return next.run(req).await; }
    let raw_host = req.headers().get(HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let host = raw_host.split(':').next().unwrap_or(raw_host);
    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    Redirect::permanent(&format!("https://{host}:{port}{path}{query}")).into_response()
}

/// Génère une clé privée et une CSR PKCS#10 pour l'installation automatisée.
/// `ad-web.exe cert-request --fqdn hôte.domaine --outdir dossier`
fn cert_request(args: &[String]) -> anyhow::Result<()> {
    let mut fqdn = String::new();
    let mut outdir = String::new();
    let mut org = String::from("Organisation");
    let mut locality = String::from("Ville");
    let mut country = String::from("FR");
    let mut i = 0;
    while i < args.len() {
        let (key, value) = (args[i].as_str(), args.get(i + 1).cloned().unwrap_or_default());
        match key {
            "--fqdn" => fqdn = value,
            "--outdir" => outdir = value,
            "--org" => org = value,
            "--locality" => locality = value,
            "--country" => country = value,
            other => anyhow::bail!("option inconnue : {other}"),
        }
        i += 2;
    }
    if fqdn.trim().is_empty() || outdir.trim().is_empty() {
        anyhow::bail!("cert-request nécessite --fqdn et --outdir");
    }
    use rcgen::{BasicConstraints, CertificateParams, DnType, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose};
    let mut params = CertificateParams::new(vec![fqdn.clone()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &fqdn);
    dn.push(DnType::OrganizationName, &org);
    dn.push(DnType::LocalityName, &locality);
    dn.push(DnType::CountryName, &country);
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.is_ca = IsCa::NoCa;
    let key = rcgen::KeyPair::generate()?;
    let csr = params.serialize_request(&key)?;
    std::fs::create_dir_all(&outdir)?;
    let key_path = std::path::Path::new(&outdir).join("key.pem");
    let csr_path = std::path::Path::new(&outdir).join("request.csr");
    std::fs::write(&key_path, key.serialize_pem())?;
    std::fs::write(&csr_path, csr.pem()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("CSR_OK fqdn={fqdn} outdir={outdir}");
    Ok(())
}

/// Valide un FQDN (hostname DNS) : labels alphanumériques séparés par des points.
pub fn valid_fqdn(fqdn: &str) -> bool {
    let fqdn = fqdn.trim().trim_end_matches('.');
    if fqdn.is_empty() || fqdn.len() > 253 || !fqdn.contains('.') { return false; }
    fqdn.split('.').all(|l| !l.is_empty() && l.len() <= 63
        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Cœur réutilisable de la génération CSR : écrit key.pem + request.csr dans `outdir`
/// et retourne le PEM de la CSR. Appelable sans process externe (route /setup/https).
/// `alt_names` : noms supplémentaires du certificat (nom court du serveur…), le FQDN restant le nom principal.
pub fn generate_cert_material(fqdn: &str, alt_names: &[String], outdir: &str) -> anyhow::Result<String> {
    use rcgen::{CertificateParams, DnType, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose};
    let mut names = vec![fqdn.to_string()];
    names.extend(alt_names.iter().filter(|n| !n.eq_ignore_ascii_case(fqdn)).cloned());
    let mut params = CertificateParams::new(names)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, fqdn);
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.is_ca = IsCa::NoCa;
    let key = rcgen::KeyPair::generate()?;
    let csr = params.serialize_request(&key)?;
    let csr_pem = csr.pem()?;
    std::fs::create_dir_all(outdir)?;
    let key_path = std::path::Path::new(outdir).join("key.pem");
    let csr_path = std::path::Path::new(outdir).join("request.csr");
    std::fs::write(&key_path, key.serialize_pem())?;
    std::fs::write(&csr_path, &csr_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(csr_pem)
    }

/// Extrait les SAN (DNS) et l'EKU serverAuth d'un certificat DER via x509-parser.
pub fn inspect_cert_der(der: &[u8]) -> anyhow::Result<(Vec<String>, bool)> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der)?;
    let mut sans: Vec<String> = Vec::new();
    let mut server_auth = false;
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    if let GeneralName::DNSName(s) = name { sans.push(s.to_string()); }
                }
            }
            ParsedExtension::ExtendedKeyUsage(eku) => { server_auth = eku.server_auth; }
            _ => {}
        }
    }
    Ok((sans, server_auth))
}

/// Valide un certificat (PEM ou DER base64) contre le FQDN attendu : sujet/SAN contient
/// le FQDN et l'EKU serverAuth est présent. Retourne un libellé de synthèse.
pub fn validate_certificate_pem_or_der(text: &str, fqdn: &str) -> anyhow::Result<String> {
    let trimmed = text.trim();
    let der: Vec<u8> = if trimmed.contains("BEGIN CERTIFICATE") {
        let mut reader = BufReader::new(std::io::Cursor::new(trimmed.as_bytes()));
        let mut certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() { anyhow::bail!("aucun bloc BEGIN CERTIFICATE exploitable"); }
        certs.remove(0).as_ref().to_vec()
    } else {
        let b64: String = trimmed.chars().filter(|c| !c.is_whitespace() && *c != '\r' && *c != '\n').collect();
        let b64 = b64.strip_prefix("-----BEGIN CERTIFICATE-----").unwrap_or(&b64);
        let b64 = b64.strip_suffix("-----END CERTIFICATE-----").unwrap_or(b64);
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
            .map_err(|e| anyhow::anyhow!("base64 invalide : {e}"))?
    };
    let (sans, server_auth) = inspect_cert_der(&der)?;
    let want = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let san_ok = sans.iter().any(|s| s.to_ascii_lowercase() == want);
    let cn_ok = {
        use x509_parser::prelude::*;
        let (_, cert) = X509Certificate::from_der(&der)?;
        cert.subject().iter_common_name().any(|a| a.as_str().map(|s| s.to_ascii_lowercase() == want).unwrap_or(false))
    };
    anyhow::ensure!(san_ok || cn_ok, "le certificat ne couvre pas le FQDN {fqdn} (SAN: {}, CN: {})",
        if sans.is_empty() { "aucun".into() } else { sans.join(",") }, if cn_ok { "ok" } else { "absent/mismatch" });
    anyhow::ensure!(server_auth, "EKU serverAuth absent du certificat");
    Ok(format!("certificat valide pour {fqdn} (SAN: {})", sans.join(",")))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("cert-request") {
        return cert_request(&args[2..]);
    }
    match args.get(1).map(String::as_str) {
        Some("--version") | Some("version") => { println!("ad-web {}", env!("CARGO_PKG_VERSION")); return Ok(()); }
        Some("self-test") => return updater::self_test_command(),
        _ => {}
    }
    {
        use tracing_subscriber::prelude::*;
        tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
            .with(tracing_subscriber::fmt::layer())
            .with(logbuf::CaptureLayer)
            .init();
    }

    let config = Arc::new(Config::from_env()?);
    // Rétention des archives du journal d'audit (É1 de l'audit Rust) : 0 = illimitée.
    let audit_retention: usize = std::env::var("AD_AUDIT_RETENTION").ok()
        .and_then(|v| v.trim().parse().ok()).unwrap_or(ad_core::audit::DEFAULT_RETENTION);
    std::fs::create_dir_all(&config.data_dir)?;
    let directory: Arc<dyn Directory> = if config.mock {
        tracing::warn!("backend MOCK actif — aucune connexion Active Directory réelle");
        Arc::new(MockDirectory::default())
    } else {
        Arc::new(LdapDirectory::with_ca_file(config.ldap_timeout, config.ldap_ca_file.as_deref())?)
    };
    for w in config.tls_warnings() {
        tracing::warn!("TLS : {w}");
    }
    if config.ldap_ca_file.is_some() {
        tracing::info!("CA LDAP interne chargée (AD_LDAP_CA_FILE) en plus des autorités système");
    }
    if config.trusted_proxies.is_empty() {
        tracing::info!("AD_TRUSTED_PROXIES vide : X-Forwarded-For ignoré, IP cliente = adresse du pair");
    }
    let state = AppState {
        config: config.clone(),
        login_guard: Arc::new(LoginGuard::new(config.max_login_failures,
            config.login_window, config.login_cooldown)),
        rate: Arc::new(RateLimiter::new(config.rate_window)),
        directory,
        sessions: Arc::new(SessionStore::with_max_age(config.session_ttl, config.session_max_age)),
        audit: Arc::new(AuditLog::with_retention(&config.data_dir, 5_000_000, audit_retention)?),
        offboard: Arc::new(OffboardStore::new(&config.data_dir.join("offboard"))?),
        m365: Arc::new(M365Client::with_credentials(m365_setup::startup_credentials(&config.data_dir,
            app::env_m365_credentials(&config)))),
        m365_flow: Arc::new(std::sync::Mutex::new(None)),
        mfa: Arc::new(MfaStore::new(&config.data_dir)),
        templates: Arc::new(ad_core::templates::TemplateStore::new(&config.data_dir)?),
        pw_audit: Arc::new(ad_core::password_audit::AuditStore::new(&config.data_dir)?),
        history: Arc::new(ad_core::history::HistoryStore::new(&config.data_dir)?),
        snapshot_busy: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        updates: Arc::new(ad_core::update::UpdateStore::new(&config.data_dir)?),
        fetcher: Arc::new(updater::GitHubFetcher::new(&config.update_token).map_err(|e| anyhow::anyhow!(e))?),
        hooks: Arc::new(updater::RealHooks),
        adsync: Arc::new(adsync::RealAdSync),
        pending: Arc::new(ad_core::pending_license::PendingStore::new(&config.data_dir)),
        share_scanner: Arc::new(|host: &str| ad_core::smb_scan::scan(host, std::time::Duration::from_secs(8))),
        release_cache: Arc::new(std::sync::Mutex::new(None)),
        domain_info: Arc::new(std::sync::Mutex::new(None)),
        cert_cache: Default::default(),
        sites: Arc::new(sites::Sites::from_env(&config.data_dir)),
        tls: Arc::new(std::sync::OnceLock::new()),
        favorites: Arc::new(ad_core::favorites::FavoriteStore::new(&config.data_dir)?),
        stats_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        update_progress: Arc::new(std::sync::Mutex::new(Default::default())),
        security_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        started: std::time::Instant::now(),
    };
    // Suite d'une mise à jour : compteur de démarrages, retour automatique si la nouvelle version ne tient pas.
    if !app::update_on_boot(&state) {
        tracing::error!("retour automatique à la version précédente : arrêt pour redémarrage par le gestionnaire de service");
        std::process::exit(updater::RESTART_EXIT_CODE);
    }
    tokio::spawn(app::confirm_update_after(state.clone(), std::time::Duration::from_secs(45)));
    // Licences demandées à la création d'un compte : attribuées dès que le compte apparaît dans Microsoft 365.
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop { tick.tick().await; app::process_pending_licenses(&st).await; }
        });
    }
    app::spawn_update_checker(&state);
    app::spawn_cert_checker(&state);
    app::spawn_site_renewer(&state);
    state.sites.ensure_listening();
    // Purge périodique : retire les sessions expirées et ferme leurs connexions LDAP.
    {
        let sessions = state.sessions.clone();
        let directory = state.directory.clone();
        let rate = state.rate.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                let _ = sessions.purge();
                rate.purge();
                let orphans = sessions.take_orphans();
                if orphans.is_empty() { continue; }
                let dir = directory.clone();
                let _ = tokio::task::spawn_blocking(move || { for id in orphans { dir.disconnect(&id); } }).await;
            }
        });
    }
    if !config.secure_cookie {
        tracing::warn!("AD_INSECURE_COOKIE actif : cookie de session sans attribut Secure (HTTP)");
    }
    let router = app::router(state.clone());
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!("AD Web Rust écoute sur {} (mock={})", config.bind_addr, config.mock);
    if let Some(addr) = config.tls_bind_addr.clone() {
        // Un certificat illisible ou un port déjà pris ne doit ni empêcher le démarrage, ni rediriger
        // vers un HTTPS absent : l'interface reste joignable en HTTP pour corriger depuis /setup/https.
        let started = build_tls_config(&config).and_then(|tls| {
            let tls_addr: SocketAddr = addr.parse()?;
            let sock = std::net::TcpListener::bind(tls_addr)
                .map_err(|e| anyhow::anyhow!("écoute {tls_addr} impossible : {e}"))?;
            sock.set_nonblocking(true)?;
            Ok((tls, sock))
        });
        match started {
            Ok((tls, sock)) => {
                let _ = state.tls.set(tls.clone());
                let https_router = router.clone();
                tokio::spawn(async move {
                    if let Err(e) = axum_server::from_tcp_rustls(sock, tls)
                        .serve(https_router.into_make_service_with_connect_info::<SocketAddr>()).await {
                        tracing::error!(error = %e, "serveur HTTPS interrompu");
                    }
                });
                tracing::info!("AD Web Rust HTTPS sur {} (certificat {})", addr,
                    config.tls_cert_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default());
                if config.redirect_http {
                    let port = addr.rsplit(':').next().unwrap_or("5443").parse::<u16>().unwrap_or(5443);
                    let http_router = router.layer(middleware::from_fn(move |req, next| {
                        let port = port;
                        async move { redirect_to_https(req, next, port).await }
                    }));
                    axum::serve(listener, http_router.into_make_service_with_connect_info::<SocketAddr>()).await?;
                    return Ok(());
                }
            }
            Err(e) => tracing::error!(error = %e, "HTTPS désactivé : service en HTTP seul (sans redirection)"),
        }
    }
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[cfg(test)]
mod cert_tests {
    use super::cert_request;

    #[test]
    fn cert_request_generates_key_and_csr() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().to_str().unwrap();
        let args = vec![
            "--fqdn".to_string(), "srv.example.local".to_string(),
            "--outdir".to_string(), out.to_string(),
        ];
        cert_request(&args).unwrap();
        let key = std::fs::read_to_string(dir.path().join("key.pem")).unwrap();
        let csr = std::fs::read_to_string(dir.path().join("request.csr")).unwrap();
        assert!(key.contains("PRIVATE KEY"));
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
    }
}
