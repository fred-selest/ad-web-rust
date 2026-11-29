//! Assistant HTTPS (`/setup/https`) : demande de certificat à l'autorité d'entreprise,
//! vérification, installation et rechargement à chaud du certificat servi.
//!
//! Parcours : la clé et la demande (CSR) sont générées dans `<data>/tls/pending`, soumises à
//! l'autorité trouvée dans l'annuaire (`certreq`, Windows), puis le certificat délivré est
//! vérifié (nom, usage serveur, correspondance avec la clé) avant de remplacer l'ancien.
//! Si l'autorité ne répond pas, la demande reste en attente : l'utilisateur peut la télécharger
//! et coller le certificat obtenu par un autre moyen.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use ad_core::config::Config;

/// Modèle demandé par défaut (certificat de serveur web, nom fourni par la demande).
pub const DEFAULT_TEMPLATE: &str = "WebServer";
/// Modèles essayés ensuite : ils sont construits depuis l'annuaire et couvrent le nom DNS du
/// serveur ; le compte machine (service) y est en général autorisé, contrairement à WebServer.
pub const FALLBACK_TEMPLATES: [&str; 2] = ["DomainController", "Machine"];
/// Durée maximale d'un appel à `certreq`.
const CERTREQ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Synthèse lisible d'un certificat.
#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub cn: String,
    pub sans: Vec<String>,
    pub issuer: String,
    /// Date d'expiration (JJ/MM/AAAA).
    pub not_after: String,
    pub days: i64,
}

pub fn read_cert_info(pem: &[u8]) -> Result<CertInfo, String> {
    use x509_parser::prelude::*;
    let der = rustls_pemfile::certs(&mut std::io::BufReader::new(pem)).next()
        .ok_or("aucun certificat dans le fichier")?.map_err(|e| format!("PEM illisible : {e}"))?;
    let (_, cert) = X509Certificate::from_der(der.as_ref()).map_err(|e| format!("certificat illisible : {e}"))?;
    let (cn, sans, days) = crate::diagnostic::cert_summary(pem)?;
    let issuer = cert.issuer().iter_common_name().filter_map(|a| a.as_str().ok()).next()
        .map(str::to_string).unwrap_or_else(|| cert.issuer().to_string());
    let ts = cert.validity().not_after.timestamp();
    let not_after = chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%d/%m/%Y").to_string()).unwrap_or_default();
    Ok(CertInfo { cn, sans, issuer, not_after, days })
}

/// Demande en cours (clé + CSR en attente d'un certificat).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Pending {
    pub fqdn: String,
    /// Autorité utilisée (`serveur\autorité`), vide si aucune trouvée.
    #[serde(default)] pub ca: String,
    #[serde(default)] pub template: String,
    /// Numéro de demande attribué par l'autorité quand elle la met en attente d'approbation.
    #[serde(default)] pub request_id: String,
    /// Raison pour laquelle le certificat n'a pas pu être obtenu automatiquement.
    #[serde(default)] pub error: String,
    #[serde(default)] pub created: String,
}

pub fn pending_dir(data_dir: &Path) -> PathBuf { data_dir.join("tls").join("pending") }

pub fn load_pending(dir: &Path) -> Option<Pending> {
    if !(dir.join("key.pem").exists() && dir.join("request.csr").exists()) { return None; }
    std::fs::read_to_string(dir.join("state.json")).ok().and_then(|s| serde_json::from_str(&s).ok())
}

pub fn save_pending(dir: &Path, p: &Pending) -> anyhow::Result<()> {
    std::fs::write(dir.join("state.json"), serde_json::to_string_pretty(p)?)?;
    Ok(())
}

pub fn cancel_pending(dir: &Path) { let _ = std::fs::remove_dir_all(dir); }

/// Nouvelle clé + CSR pour `fqdn` (toute demande précédente est abandonnée).
pub fn start_request(dir: &Path, fqdn: &str) -> anyhow::Result<Pending> {
    cancel_pending(dir);
    crate::generate_cert_material(fqdn, &dir.display().to_string())?;
    let p = Pending { fqdn: fqdn.to_string(), created: chrono::Local::now().format("%d/%m/%Y %H:%M").to_string(), ..Default::default() };
    save_pending(dir, &p)?;
    Ok(p)
}

/// Réponse de l'autorité.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Submit {
    /// Certificat délivré (texte brut du fichier produit par certreq).
    Issued(String),
    /// Demande en attente d'approbation (numéro de demande).
    Pending(String),
    Failed(String),
}

/// `certreq -submit` auprès de l'autorité `ca` (`serveur\autorité`) avec le modèle `template`.
pub fn certreq_submit(dir: &Path, ca: &str, template: &str) -> Submit {
    let csr = dir.join("request.csr").display().to_string();
    let out = dir.join("issued.cer");
    run_certreq(&["-submit", "-q", "-f", "-config", ca, "-attrib", &format!("CertificateTemplate:{template}"), &csr],
        &out, dir)
}

/// `certreq -retrieve` d'une demande mise en attente puis approuvée sur l'autorité.
pub fn certreq_retrieve(dir: &Path, ca: &str, request_id: &str) -> Submit {
    let out = dir.join("issued.cer");
    run_certreq(&["-retrieve", "-q", "-f", "-config", ca, request_id], &out, dir)
}

#[cfg(windows)]
fn run_certreq(args: &[&str], out: &Path, dir: &Path) -> Submit {
    use std::process::{Command, Stdio};
    let _ = std::fs::remove_file(out);
    let log_path = dir.join("certreq.log");
    let log = match std::fs::File::create(&log_path) { Ok(f) => f, Err(e) => return Submit::Failed(e.to_string()) };
    let err = match log.try_clone() { Ok(f) => f, Err(e) => return Submit::Failed(e.to_string()) };
    let mut cmd = Command::new("certreq");
    cmd.args(args).arg(out).stdin(Stdio::null()).stdout(log).stderr(err);
    let mut child = match cmd.spawn() { Ok(c) => c, Err(e) => return Submit::Failed(format!("certreq introuvable : {e}")) };
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > CERTREQ_TIMEOUT => {
                let _ = child.kill();
                return Submit::Failed("l'autorité de certification n'a pas répondu dans les 2 minutes".into());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(300)),
            Err(e) => return Submit::Failed(e.to_string()),
        }
    }
    let output = std::fs::read(&log_path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    interpret_certreq(&output, std::fs::read(out).ok())
}

#[cfg(not(windows))]
fn run_certreq(_args: &[&str], _out: &Path, _dir: &Path) -> Submit {
    let _ = CERTREQ_TIMEOUT;
    Submit::Failed("la demande automatique n'est possible que lorsque le service tourne sur Windows (certreq)".into())
}

/// Lit le résultat de certreq : fichier produit = certificat délivré ; sinon numéro de demande
/// en attente, sinon les dernières lignes de sortie comme raison de l'échec.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn interpret_certreq(output: &str, issued: Option<Vec<u8>>) -> Submit {
    if let Some(bytes) = issued.filter(|b| !b.is_empty()) {
        return Submit::Issued(match String::from_utf8(bytes.clone()) {
            Ok(s) => s,
            Err(_) => base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes),
        });
    }
    let lower = output.to_ascii_lowercase();
    let request_id = output.lines().find(|l| l.to_ascii_lowercase().contains("requestid"))
        .map(|l| l.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect::<String>())
        .unwrap_or_default();
    if !request_id.is_empty() && (lower.contains("pending") || lower.contains("attente") || lower.contains("submission")) {
        return Submit::Pending(request_id);
    }
    let reason: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let tail = reason[reason.len().saturating_sub(3)..].join(" ");
    Submit::Failed(if tail.is_empty() { "l'autorité n'a pas délivré de certificat".into() } else { tail })
}

/// Certificat collé ou produit par certreq (PEM, DER en base64 ou DER brut) → PEM.
pub fn normalize_cert(text: &str) -> anyhow::Result<String> {
    let t = text.trim();
    if t.contains("BEGIN CERTIFICATE") {
        let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(t.as_bytes())).collect::<Result<Vec<_>, _>>()?;
        anyhow::ensure!(!certs.is_empty(), "aucun bloc BEGIN CERTIFICATE exploitable");
        return Ok(certs.iter().map(|c| pem_block(c.as_ref())).collect());
    }
    let b64: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &b64)
        .map_err(|_| anyhow::anyhow!("le texte collé n'est pas un certificat (PEM ou base64 attendu)"))?;
    Ok(pem_block(&der))
}

fn pem_block(der: &[u8]) -> String {
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

/// Le certificat doit porter la clé publique de la demande (sinon il ne sert à rien).
pub fn key_matches(cert_pem: &str, key_pem: &str) -> anyhow::Result<()> {
    use x509_parser::prelude::*;
    let der = rustls_pemfile::certs(&mut std::io::BufReader::new(cert_pem.as_bytes())).next()
        .ok_or_else(|| anyhow::anyhow!("certificat absent"))??;
    let (_, cert) = X509Certificate::from_der(der.as_ref())?;
    let key = rcgen::KeyPair::from_pem(key_pem)?;
    anyhow::ensure!(cert.public_key().raw == rcgen::PublicKeyData::subject_public_key_info(&key).as_slice(),
        "ce certificat ne correspond pas à la demande en cours (autre clé) : utiliser le certificat délivré pour cette demande");
    Ok(())
}

/// Configuration TLS prête à servir (contrôle que rustls accepte la paire).
pub fn server_config(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(cert_pem)).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_pem))?
        .ok_or_else(|| anyhow::anyhow!("clé privée TLS illisible"))?;
    Ok(Arc::new(rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(certs, key)?))
}

/// Fichiers servis : ceux de la configuration, sinon ceux de l'assistant (`<data>/tls`).
pub fn target_files(config: &Config) -> (PathBuf, PathBuf) {
    let (c, k) = config.default_tls_files();
    (config.tls_cert_file.clone().unwrap_or(c), config.tls_key_file.clone().unwrap_or(k))
}

/// Résultat d'une installation réussie.
pub struct Installed {
    pub summary: String,
    pub tls: Arc<rustls::ServerConfig>,
}

/// Vérifie le certificat pour la demande en cours puis remplace certificat et clé servis
/// (copies horodatées `.bak` des anciens). La demande en cours est ensuite effacée.
pub fn install(cert_path: &Path, key_path: &Path, dir: &Path, cert_text: &str) -> anyhow::Result<Installed> {
    let pending = load_pending(dir).ok_or_else(|| anyhow::anyhow!("aucune demande en cours : relancer la demande de certificat"))?;
    let pem = normalize_cert(cert_text)?;
    let summary = crate::validate_certificate_pem_or_der(&pem, &pending.fqdn)?;
    let key = std::fs::read_to_string(dir.join("key.pem"))?;
    key_matches(&pem, &key)?;
    let tls = server_config(pem.as_bytes(), key.as_bytes())?;
    let stamp = chrono::Local::now().format("%Y%m%d%H%M%S");
    for p in [cert_path, key_path] {
        if let Some(parent) = p.parent() { std::fs::create_dir_all(parent)?; }
        if p.exists() {
            let mut bak = p.to_path_buf().into_os_string();
            bak.push(format!(".{stamp}.bak"));
            std::fs::copy(p, PathBuf::from(bak))?;
        }
    }
    std::fs::write(&key_path, &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::write(&cert_path, &pem)?;
    cancel_pending(dir);
    Ok(Installed { summary, tls })
}

/// Ouvre le port HTTPS dans le pare-feu Windows (règle créée une seule fois).
pub fn open_firewall(port: u16) {
    #[cfg(windows)]
    {
        let name = format!("name=AD Web HTTPS {port}");
        let exists = std::process::Command::new("netsh").args(["advfirewall", "firewall", "show", "rule", &name])
            .output().map(|o| o.status.success()).unwrap_or(false);
        if !exists {
            let _ = std::process::Command::new("netsh").args(["advfirewall", "firewall", "add", "rule", &name,
                "dir=in", "action=allow", "protocol=TCP", &format!("localport={port}")]).output();
        }
    }
    #[cfg(not(windows))]
    let _ = port;
}

/// Nom proposé pour le certificat : celui du certificat actuel, sinon `<poste>.<domaine>`,
/// sinon le contrôleur configuré.
pub fn default_fqdn(current_cn: Option<&str>, computer: Option<&str>, domain: Option<&str>, ldap_host: &str) -> String {
    if let Some(cn) = current_cn.filter(|c| crate::valid_fqdn(c)) { return cn.to_ascii_lowercase(); }
    if let (Some(pc), Some(d)) = (computer.filter(|c| !c.trim().is_empty()), domain.filter(|d| !d.is_empty())) {
        let f = format!("{}.{}", pc.trim().to_ascii_lowercase(), d.to_ascii_lowercase());
        if crate::valid_fqdn(&f) { return f; }
    }
    ldap_host.to_ascii_lowercase()
}

/// Port d'une adresse `hôte:port` (5443 par défaut).
pub fn port_of(addr: &str) -> u16 { addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(5443) }

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_for_key(fqdn: &str, key_pem: &str) -> String {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose};
        let mut params = CertificateParams::new(vec![fqdn.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::from_pem(key_pem).unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn certreq_output_is_interpreted() {
        assert_eq!(interpret_certreq("RequestId: 12\r\nCertificate request is pending: Taken Under Submission (0)", None),
            Submit::Pending("12".into()));
        assert_eq!(interpret_certreq("RequestId : 7\r\nLa demande de certificat est en attente", None), Submit::Pending("7".into()));
        assert!(matches!(interpret_certreq("x", Some(b"-----BEGIN CERTIFICATE-----".to_vec())), Submit::Issued(_)));
        assert!(matches!(interpret_certreq("x", Some(vec![0x30, 0x82, 0xff])), Submit::Issued(s) if !s.contains("BEGIN")));
        match interpret_certreq("RequestId: 13\nDenied by Policy Module\nThe permissions on the certificate template do not allow", None) {
            Submit::Failed(r) => assert!(r.contains("permissions"), "{r}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn install_checks_name_and_key_then_keeps_backups() {
        let data = tempfile::tempdir().unwrap();
        let (c, k) = (data.path().join("tls/cert.pem"), data.path().join("tls/key.pem"));
        let dir = pending_dir(data.path());
        assert!(install(&c, &k, &dir, "x").is_err(), "sans demande en cours");
        start_request(&dir, "srv.selest.local").unwrap();
        assert_eq!(load_pending(&dir).unwrap().fqdn, "srv.selest.local");
        let key = std::fs::read_to_string(dir.join("key.pem")).unwrap();
        // Mauvais nom, puis bon nom mais autre clé : refusés, la demande reste.
        assert!(install(&c, &k, &dir, &cert_for_key("autre.local", &key)).is_err());
        let other = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let err = install(&c, &k, &dir, &cert_for_key("srv.selest.local", &other)).err().unwrap().to_string();
        assert!(err.contains("ne correspond pas"), "{err}");
        assert!(load_pending(&dir).is_some());
        // Bon certificat, collé en base64 sans en-têtes : installé dans <data>/tls.
        let pem = cert_for_key("srv.selest.local", &key);
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        install(&c, &k, &dir, &b64).unwrap();
        assert!(c.exists() && k.exists() && load_pending(&dir).is_none());
        let info = read_cert_info(&std::fs::read(&c).unwrap()).unwrap();
        assert!(info.sans.contains(&"srv.selest.local".to_string()) && info.days > 0 && !info.not_after.is_empty());
        // Renouvellement : l'ancien certificat est conservé en .bak.
        start_request(&dir, "srv.selest.local").unwrap();
        let key2 = std::fs::read_to_string(dir.join("key.pem")).unwrap();
        install(&c, &k, &dir, &cert_for_key("srv.selest.local", &key2)).unwrap();
        let baks = std::fs::read_dir(data.path().join("tls")).unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".bak")).count();
        assert_eq!(baks, 2);
    }

    #[test]
    fn default_fqdn_prefers_current_certificate_then_computer_name() {
        assert_eq!(default_fqdn(Some("SRV.selest.local"), Some("X"), Some("d.local"), "dc"), "srv.selest.local");
        assert_eq!(default_fqdn(None, Some("SRVDC2022"), Some("selest.local"), "dc"), "srvdc2022.selest.local");
        assert_eq!(default_fqdn(None, None, Some("selest.local"), "dc.selest.local"), "dc.selest.local");
        assert_eq!(port_of("0.0.0.0:8443"), 8443);
        assert_eq!(port_of("bad"), 5443);
    }
}
