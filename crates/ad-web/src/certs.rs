//! Inventaire des certificats HTTPS/TLS : AD Web lui-même, LDAPS du contrôleur et des cibles ajoutées
//! par l'administrateur (`hôte[:port]`). Lecture seule : une poignée de main TLS par cible, le certificat
//! présenté est lu SANS être validé (une autorité interne n'est pas forcément reconnue ici) — le but est
//! d'en connaître le nom, l'émetteur et l'expiration, pas de s'y fier.

use serde::{Deserialize, Serialize};
use std::{io::Write, net::ToSocketAddrs, path::{Path, PathBuf}, sync::Arc, time::Duration};

/// Seuil d'alerte (jours avant expiration).
pub const WARN_DAYS: i64 = 30;
/// Nombre maximal de cibles ajoutées.
pub const MAX_TARGETS: usize = 100;
/// Durée maximale de connexion + poignée de main par cible.
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);

/// Cible ajoutée par l'administrateur.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub label: String,
    /// Ajoutée par la détection automatique.
    #[serde(default)]
    pub auto: bool,
}

impl Target {
    pub fn addr(&self) -> String { format!("{}:{}", self.host, self.port) }
}

/// Résultat de la vérification d'une cible.
#[derive(Clone, Debug, Default)]
pub struct CertStatus {
    /// Libellé lisible (« AD Web (ce serveur) », nom saisi…).
    pub label: String,
    /// `hôte:port` vérifié, vide pour un fichier local.
    pub addr: String,
    /// Cible ajoutée par l'administrateur (supprimable).
    pub custom: bool,
    /// Cible trouvée par la détection automatique.
    pub auto: bool,
    pub cn: String,
    pub sans: Vec<String>,
    pub issuer: String,
    pub not_after: String,
    pub days: i64,
    /// Le nom contacté figure dans le certificat (CN ou SAN, jokers compris).
    pub name_ok: bool,
    /// Émetteur = sujet : certificat auto-signé.
    pub self_signed: bool,
    /// Lecture impossible (injoignable, pas de TLS…).
    pub error: Option<String>,
}

/// Gravité d'un résultat, pour le tri et les alertes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level { Bad, Warn, Good }

impl CertStatus {
    pub fn level(&self) -> Level {
        if self.error.is_some() || self.days < 0 { Level::Bad }
        else if self.days <= WARN_DAYS || !self.name_ok { Level::Warn }
        else { Level::Good }
    }
}

/// Synthèse pour le tableau de bord, les alertes et le journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary { pub expired: usize, pub expiring: usize, pub unreachable: usize, pub name_mismatch: usize }

impl Summary {
    pub fn of(list: &[CertStatus]) -> Self {
        let mut s = Summary::default();
        for c in list {
            if c.error.is_some() { s.unreachable += 1 }
            else if c.days < 0 { s.expired += 1 }
            else {
                if c.days <= WARN_DAYS { s.expiring += 1 }
                if !c.name_ok { s.name_mismatch += 1 }
            }
        }
        s
    }
    pub fn problems(&self) -> usize { self.expired + self.expiring + self.unreachable + self.name_mismatch }
    /// Ligne de journal stable (comparée d'un passage à l'autre).
    pub fn detail(&self, list: &[CertStatus]) -> String {
        let bad: Vec<String> = list.iter().filter(|c| c.level() != Level::Good).map(|c| {
            let what = match &c.error { Some(_) => "injoignable".to_string(),
                None if c.days < 0 => "expiré".into(), None if c.days <= WARN_DAYS => format!("expire {}", c.not_after),
                None => "nom absent".into() };
            format!("{} ({what})", if c.addr.is_empty() { &c.label } else { &c.addr })
        }).collect();
        format!("expirés={} bientôt={} injoignables={} nom={} [{}]", self.expired, self.expiring, self.unreachable, self.name_mismatch, bad.join(", "))
    }
}

// ---------- Cibles (fichier JSON dans le dossier de données) ----------

pub fn store_path(data_dir: &Path) -> PathBuf { data_dir.join("certificats.json") }

pub fn load_targets(data_dir: &Path) -> Vec<Target> {
    std::fs::read_to_string(store_path(data_dir)).ok()
        .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_targets(data_dir: &Path, list: &[Target]) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let path = store_path(data_dir);
    // Archivage avant réécriture : une liste de cibles erronée est réversible.
    ad_core::jsonstore::backup_before_write(&path, data_dir)?;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(serde_json::to_string_pretty(list)?.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Nom d'hôte DNS ou IPv4 : lettres, chiffres, `.` et `-`, 253 caractères au plus.
fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && !h.starts_with(['.', '-']) && !h.ends_with('-')
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63)
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Une ligne saisie : `hôte`, `hôte:port`, `https://hôte[:port]/…`, suivie d'un libellé facultatif
/// après une espace (« truenas.example.local:444 Interface TrueNAS »).
pub fn parse_target(line: &str) -> Result<Target, String> {
    let line = line.trim();
    let (addr, label) = match line.split_once(char::is_whitespace) { Some((a, l)) => (a, l.trim()), None => (line, "") };
    let addr = addr.strip_prefix("https://").unwrap_or(addr);
    let addr = addr.split('/').next().unwrap_or("");
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("port invalide : {line}"))?),
        None => (addr, 443),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if !valid_host(&host) { return Err(format!("nom d'hôte invalide : {line}")); }
    let label: String = label.chars().filter(|c| !c.is_control()).take(80).collect();
    Ok(Target { host, port, label, auto: false })
}

/// Ajoute les lignes valides (doublons ignorés) ; renvoie (ajoutées, erreurs).
pub fn add_targets(list: &mut Vec<Target>, text: &str) -> (usize, Vec<String>) {
    let (mut added, mut errors) = (0, Vec::new());
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match parse_target(line) {
            Ok(t) if list.iter().any(|x| x.host == t.host && x.port == t.port) => {}
            Ok(_) if list.len() >= MAX_TARGETS => { errors.push(format!("limite de {MAX_TARGETS} cibles atteinte")); break; }
            Ok(t) => { list.push(t); added += 1; }
            Err(e) => errors.push(e),
        }
    }
    (added, errors)
}

// ---------- Lecture des certificats ----------

/// Le nom `host` est-il couvert par `name` (joker `*.` limité au premier niveau) ?
pub fn name_matches(name: &str, host: &str) -> bool {
    let (n, h) = (name.trim_end_matches('.').to_ascii_lowercase(), host.to_ascii_lowercase());
    if let Some(rest) = n.strip_prefix("*.") {
        h.split_once('.').is_some_and(|(first, tail)| !first.is_empty() && tail == rest)
    } else { n == h }
}

/// Analyse un certificat DER ; `host` vide = pas de contrôle du nom.
pub fn analyse_der(der: &[u8], host: &str) -> Result<CertStatus, String> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| format!("certificat illisible : {e}"))?;
    let cn = cert.subject().iter_common_name().filter_map(|a| a.as_str().ok()).next().unwrap_or("").to_string();
    let mut sans = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for n in &san.general_names {
                match n {
                    GeneralName::DNSName(s) => sans.push(s.to_string()),
                    GeneralName::IPAddress(b) if b.len() == 4 => sans.push(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])),
                    _ => {}
                }
            }
        }
    }
    let issuer = cert.issuer().iter_common_name().filter_map(|a| a.as_str().ok()).next()
        .map(str::to_string).unwrap_or_else(|| cert.issuer().to_string());
    let ts = cert.validity().not_after.timestamp();
    let days = (ts - chrono::Utc::now().timestamp()).div_euclid(86_400);
    let not_after = chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%d/%m/%Y").to_string()).unwrap_or_default();
    // Sans SAN, les navigateurs ignorent le CN : on ne le retient que s'il n'y a aucun SAN.
    let name_ok = host.is_empty() || if sans.is_empty() { name_matches(&cn, host) } else { sans.iter().any(|s| name_matches(s, host)) };
    let self_signed = cert.subject().as_raw() == cert.issuer().as_raw();
    Ok(CertStatus { cn, sans, issuer, not_after, days, name_ok, self_signed, ..Default::default() })
}

/// Vérificateur qui accepte tout certificat (signature de la poignée de main contrôlée quand même) :
/// on lit le certificat, on ne lui accorde aucune confiance — aucune donnée n'est envoyée.
#[derive(Debug)]
struct ReadOnly(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for ReadOnly {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime)
        -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Connexion TLS à `host:port` et lecture du certificat présenté (bloquant, borné par `PROBE_TIMEOUT`).
pub fn probe(host: &str, port: u16) -> Result<CertStatus, String> { probe_timeout(host, port, PROBE_TIMEOUT) }

/// Client TLS qui accepte tout certificat présenté (lecture des certificats, relais vers un service
/// interne au certificat auto-signé). La signature de la poignée de main reste contrôlée.
pub(crate) fn accept_any_client_config() -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(ReadOnly(provider)))
        .with_no_client_auth())
}

fn probe_timeout(host: &str, port: u16, timeout: Duration) -> Result<CertStatus, String> {
    let config = accept_any_client_config()?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "nom d'hôte invalide".to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    // Toutes les adresses du nom (IPv6 puis IPv4…) : un service peut n'écouter que sur l'une d'elles.
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("nom introuvable : {e}"))?.collect();
    if addrs.is_empty() { return Err("nom introuvable".into()); }
    let mut last = String::new();
    let mut sock = None;
    for a in &addrs {
        match std::net::TcpStream::connect_timeout(a, timeout) {
            Ok(s) => { sock = Some(s); break; }
            Err(e) => last = e.to_string(),
        }
    }
    let mut sock = sock.ok_or_else(|| format!("connexion impossible : {last}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let deadline = std::time::Instant::now() + timeout;
    while conn.is_handshaking() {
        if std::time::Instant::now() > deadline { return Err("délai dépassé pendant la négociation TLS".into()); }
        conn.complete_io(&mut sock).map_err(|e| format!("négociation TLS impossible : {e}"))?;
    }
    let der = conn.peer_certificates().and_then(|c| c.first()).ok_or("aucun certificat présenté")?.as_ref().to_vec();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    analyse_der(&der, host)
}

/// Certificat d'un fichier PEM local (AD Web lui-même).
pub fn from_pem_file(path: &Path, host: &str) -> Result<CertStatus, String> {
    let pem = std::fs::read(path).map_err(|e| format!("fichier illisible : {e}"))?;
    let der = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice())).next()
        .ok_or("aucun certificat dans le fichier")?.map_err(|e| format!("PEM illisible : {e}"))?;
    analyse_der(der.as_ref(), host)
}

/// Vérifie toutes les cibles en parallèle (un fil par cible, chacune bornée par `PROBE_TIMEOUT`).
pub fn check_all(builtin: Vec<CertStatus>, probes: Vec<(String, Target, bool)>) -> Vec<CertStatus> {
    let handles: Vec<_> = probes.into_iter().map(|(label, t, custom)| std::thread::spawn(move || {
        let mut s = probe(&t.host, t.port).unwrap_or_else(|e| CertStatus { error: Some(e), ..Default::default() });
        s.label = label; s.addr = t.addr(); s.custom = custom; s.auto = t.auto;
        s
    })).collect();
    let mut out = builtin;
    out.extend(handles.into_iter().filter_map(|h| h.join().ok()));
    out.sort_by(|a, b| a.level().cmp(&b.level()).then(a.days.cmp(&b.days)));
    out
}

/// Ports essayés par la détection : HTTPS, interfaces d'administration courantes (TrueNAS 444, 8443, 9443), LDAPS.
pub const DISCOVERY_PORTS: [u16; 5] = [443, 444, 8443, 9443, 636];
/// Délai par tentative de détection : court, la plupart des ports sont fermés.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Tentatives menées en même temps.
const DISCOVERY_PARALLEL: usize = 96;

/// Cherche les services TLS sur `hosts` × `ports` ; renvoie les nouvelles cibles (hors `known`), triées.
/// Seules les poignées de main réussies comptent : port fermé, service sans TLS ou nom introuvable = ignoré.
pub fn discover(hosts: &[String], ports: &[u16], known: &[(String, u16)]) -> Vec<Target> {
    let pairs: Vec<(String, u16)> = hosts.iter().flat_map(|h| ports.iter().map(move |p| (h.to_ascii_lowercase(), *p)))
        .filter(|(h, p)| !known.iter().any(|(kh, kp)| kh.eq_ignore_ascii_case(h) && kp == p))
        .collect();
    let mut found = Vec::new();
    for chunk in pairs.chunks(DISCOVERY_PARALLEL) {
        let handles: Vec<_> = chunk.iter().cloned().map(|(h, p)| std::thread::spawn(move || {
            probe_timeout(&h, p, DISCOVERY_TIMEOUT).ok().map(|_| Target { host: h, port: p, label: String::new(), auto: true })
        })).collect();
        found.extend(handles.into_iter().filter_map(|h| h.join().ok().flatten()));
    }
    found.sort_by(|a, b| a.host.cmp(&b.host).then(a.port.cmp(&b.port)));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_parse_urls_ports_labels_and_reject_garbage() {
        assert_eq!(parse_target("truenas.example.local:444 Interface TrueNAS").unwrap(),
            Target { host: "truenas.example.local".into(), port: 444, label: "Interface TrueNAS".into(), auto: false });
        assert_eq!(parse_target("https://N8N.exemple.fr/home").unwrap().addr(), "n8n.exemple.fr:443");
        for bad in ["", "a:99999", "host:0", "-x.local", "evil.local;rm", "a..b", "x:abc"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        let mut list = Vec::new();
        let (n, errs) = add_targets(&mut list, "a.local\n# commentaire\na.local:443\nb.local:8443\nbad_host!\n");
        assert_eq!((n, errs.len(), list.len()), (2, 1, 2));
    }

    #[test]
    fn wildcard_covers_one_level_only() {
        assert!(name_matches("*.exemple.fr", "n8n.exemple.fr"));
        assert!(!name_matches("*.exemple.fr", "exemple.fr") && !name_matches("*.exemple.fr", "a.b.exemple.fr"));
        assert!(name_matches("TrueNAS.example.local", "truenas.example.local"));
    }

    fn self_signed_der(names: &[&str], days: i64) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        use chrono::Datelike;
        let d = (chrono::Utc::now() + chrono::Duration::days(days)).date_naive();
        p.not_after = rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8);
        if days < 0 { let b = d - chrono::Duration::days(30); p.not_before = rcgen::date_time_ymd(b.year(), b.month() as u8, b.day() as u8); }
        let key = rcgen::KeyPair::generate().unwrap();
        p.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn analysis_grades_expiry_name_and_self_signature() {
        let s = analyse_der(&self_signed_der(&["web.example.local"], 10), "web.example.local").unwrap();
        assert!(s.self_signed && s.name_ok && (9..=10).contains(&s.days));
        assert_eq!(s.level(), Level::Warn);
        let wrong = analyse_der(&self_signed_der(&["autre.local"], 400), "web.example.local").unwrap();
        assert!(!wrong.name_ok && wrong.level() == Level::Warn);
        let old = analyse_der(&self_signed_der(&["web.example.local"], -3), "web.example.local").unwrap();
        assert_eq!(old.level(), Level::Bad);
        let ok = analyse_der(&self_signed_der(&["web.example.local"], 400), "web.example.local").unwrap();
        let down = CertStatus { error: Some("x".into()), addr: "x.local:443".into(), ..Default::default() };
        let sum = Summary::of(&[s, wrong, old, ok, down]);
        assert_eq!(sum, Summary { expired: 1, expiring: 1, unreachable: 1, name_mismatch: 1 });
    }

    #[test]
    fn probe_reads_a_live_tls_server_and_reports_unreachable() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into())).unwrap();
        let cfg = Arc::new(cfg);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 { if let Ok((mut s, _)) = listener.accept() {
                let mut c = rustls::ServerConnection::new(cfg.clone()).unwrap();
                while c.is_handshaking() { if c.complete_io(&mut s).is_err() { break; } }
                let _ = c.complete_io(&mut s);
            } }
        });
        // Détection : seul le port TLS ouvert est retenu ; une cible déjà connue n'est pas recontactée.
        let closed0 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(discover(&["127.0.0.1".into()], &[port], &[("127.0.0.1".into(), port)]).is_empty());
        let found = discover(&["127.0.0.1".into()], &[port, closed0], &[]);
        assert_eq!(found.iter().map(|t| (t.addr(), t.auto)).collect::<Vec<_>>(), vec![(format!("127.0.0.1:{port}"), true)]);
        let s = probe("localhost", port).unwrap();
        assert!(s.name_ok && s.self_signed && s.error.is_none(), "{s:?}");
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(probe("127.0.0.1", closed).is_err());
    }
}
