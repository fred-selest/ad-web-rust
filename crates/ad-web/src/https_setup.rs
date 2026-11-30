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
    /// Noms supplémentaires du certificat (nom court du serveur).
    #[serde(default)] pub alt_names: Vec<String>,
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
    // Nom court en plus du FQDN : le site reste valide si on l'ouvre par https://serveur:5443.
    let alt_names: Vec<String> = fqdn.split('.').next().filter(|s| !s.is_empty() && *s != fqdn).map(|s| vec![s.to_string()]).unwrap_or_default();
    crate::generate_cert_material(fqdn, &alt_names, &dir.display().to_string())?;
    protect_key(&dir.join("key.pem"));
    let p = Pending { fqdn: fqdn.to_string(), alt_names, created: chrono::Local::now().format("%d/%m/%Y %H:%M").to_string(), ..Default::default() };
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
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); } // CREATE_NO_WINDOW
    let mut child = match cmd.spawn() { Ok(c) => c, Err(e) => return Submit::Failed(format!("certreq introuvable : {e}")) };
    let start = std::time::Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if start.elapsed() > CERTREQ_TIMEOUT => {
                let _ = child.kill();
                return Submit::Failed("l'autorité de certification n'a pas répondu dans les 2 minutes".into());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(300)),
            Err(e) => return Submit::Failed(e.to_string()),
        }
    };
    let output = std::fs::read(&log_path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    interpret_certreq(&output, code, std::fs::read(out).ok())
}

#[cfg(not(windows))]
fn run_certreq(_args: &[&str], _out: &Path, _dir: &Path) -> Submit {
    let _ = CERTREQ_TIMEOUT;
    Submit::Failed("la demande automatique n'est possible que lorsque le service tourne sur Windows (certreq)".into())
}

/// Lit le résultat de certreq sans dépendre de la langue de Windows : fichier produit = certificat
/// délivré ; code d'erreur (`0x8…`, sortie ou code de retour) = refus expliqué ; sinon un numéro de
/// demande avec un code de retour nul = demande en attente d'approbation.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn interpret_certreq(output: &str, exit_code: Option<i32>, issued: Option<Vec<u8>>) -> Submit {
    if let Some(bytes) = issued.filter(|b| !b.is_empty()) {
        return Submit::Issued(match String::from_utf8(bytes.clone()) {
            Ok(s) => s,
            Err(_) => base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes),
        });
    }
    let request_id = output.lines().find(|l| l.to_ascii_lowercase().contains("requestid"))
        .map(|l| l.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect::<String>())
        .unwrap_or_default();
    let hresult = hresult_in(output).or_else(|| exit_code.filter(|c| *c != 0).map(|c| c as u32));
    if hresult.is_none() && !request_id.is_empty() && exit_code.map_or(true, |c| c == 0) {
        return Submit::Pending(request_id);
    }
    let lines: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(2)..].join(" ");
    Submit::Failed(match hresult {
        Some(hr) => match explain_hresult(hr) {
            Some(text) => format!("{text} (code 0x{hr:08X})"),
            None if !tail.is_empty() => format!("{tail} (code 0x{hr:08X})"),
            None => format!("échec de certreq (code 0x{hr:08X})"),
        },
        None if !tail.is_empty() => tail,
        None => "l'autorité n'a pas délivré de certificat".into(),
    })
}

/// Premier code d'erreur Windows `0x8XXXXXXX` présent dans la sortie.
fn hresult_in(output: &str) -> Option<u32> {
    let lower = output.to_ascii_lowercase();
    lower.match_indices("0x8").find_map(|(i, _)| {
        let hex = lower.get(i + 2..i + 10)?;
        (hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| u32::from_str_radix(hex, 16).ok()).flatten()
    })
}

/// Causes fréquentes, en clair (les messages de certreq suivent la langue de Windows).
pub fn explain_hresult(hr: u32) -> Option<&'static str> {
    Some(match hr {
        0x8009_4012 => "le compte du service n'a pas le droit « Inscrire » sur ce modèle de certificat",
        0x8009_4011 => "l'autorité a refusé l'inscription",
        0x8009_4800 => "ce modèle n'est pas publié sur l'autorité",
        0x8009_4801 => "la demande ne précise pas de modèle accepté",
        0x8009_4806 => "le compte du service n'a pas de nom DNS dans l'annuaire (dNSHostName)",
        0x8009_4802 | 0x8009_4803 => "le modèle ne convient pas à cette demande",
        0x8007_06BA | 0x8007_06BF | 0x8007_06D9 => "autorité injoignable (service de certificats arrêté ou ports RPC bloqués par un pare-feu)",
        0x8007_0005 => "accès refusé par l'autorité",
        0x8007_054B => "domaine injoignable depuis ce serveur",
        0x8007_0002 | 0x8007_0003 => "fichier de demande introuvable",
        _ => return None,
    })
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
            let bak = PathBuf::from(bak);
            std::fs::copy(p, &bak)?;
            if p == key_path { protect_key(&bak); }
        }
    }
    std::fs::write(key_path, &key)?;
    protect_key(key_path);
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

/// Certificat auto-signé pour la demande en cours (aucune autorité disponible) : 2 ans, usage serveur.
/// Les navigateurs afficheront une alerte tant qu'il n'est pas approuvé sur les postes.
pub fn self_signed(dir: &Path) -> anyhow::Result<String> {
    use chrono::Datelike;
    let p = load_pending(dir).ok_or_else(|| anyhow::anyhow!("aucune demande en cours"))?;
    let key = rcgen::KeyPair::from_pem(&std::fs::read_to_string(dir.join("key.pem"))?)?;
    let mut names = vec![p.fqdn.clone()];
    names.extend(p.alt_names.iter().cloned());
    let mut params = rcgen::CertificateParams::new(names)?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, &p.fqdn);
    params.distinguished_name = dn;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature, rcgen::KeyUsagePurpose::KeyEncipherment];
    let today = chrono::Utc::now().date_naive() - chrono::Duration::days(1);
    params.not_before = rcgen::date_time_ymd(today.year(), today.month() as u8, today.day() as u8);
    params.not_after = rcgen::date_time_ymd(today.year() + 2, today.month() as u8, today.day().min(28) as u8);
    Ok(params.self_signed(&key)?.pem())
}

/// Clé privée lisible seulement par SYSTEM, les Administrateurs et le compte du service.
/// SID plutôt que noms : `Administrateurs` / `Administratoren`… varient selon la langue.
pub fn protect_key(path: &Path) {
    #[cfg(windows)]
    {
        use std::process::Command;
        let mut grants = vec!["*S-1-5-18:F".to_string(), "*S-1-5-32-544:F".to_string()];
        if let Some(sid) = current_sid() { grants.push(format!("*{sid}:R")); }
        let mut cmd = Command::new("icacls");
        cmd.arg(path).args(["/inheritance:r", "/grant:r"]).args(&grants);
        match cmd.output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(path = %path.display(), code = ?o.status.code(), "droits de la clé TLS non restreints (icacls)"),
            Err(e) => tracing::warn!(error = %e, "icacls indisponible : droits de la clé TLS non restreints"),
        }
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

/// SID du compte qui exécute le service (`whoami /user /fo csv /nh` : `"nom","S-1-…"`).
#[cfg(windows)]
pub fn current_sid() -> Option<String> {
    let o = std::process::Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().ok()?;
    let text = String::from_utf8_lossy(&o.stdout);
    text.split(',').filter_map(|f| { let f = f.trim().trim_matches('"'); f.starts_with("S-1-").then(|| f.to_string()) }).last()
}

/// L'adresse d'écoute HTTPS est-elle libre ? (évite d'activer HTTPS sur un port déjà pris).
pub fn port_free(addr: &str) -> bool { std::net::TcpListener::bind(addr).is_ok() }

/// Nom DNS complet de ce serveur selon Windows (registre TCP/IP : `Hostname` + `Domain`, à défaut
/// le suffixe principal `NV Domain`). Couvre les serveurs membres et les espaces de noms disjoints.
pub fn system_fqdn() -> Option<String> {
    #[cfg(windows)]
    {
        let key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
        let host = reg_value(key, "Hostname")?;
        let domain = reg_value(key, "Domain").filter(|d| !d.is_empty()).or_else(|| reg_value(key, "NV Domain"))?;
        let f = format!("{host}.{domain}").to_ascii_lowercase();
        return crate::valid_fqdn(&f).then_some(f);
    }
    #[cfg(not(windows))]
    None
}

/// Valeur REG_SZ lue par `reg query` (noms de valeur et type non traduits).
#[cfg(windows)]
pub fn reg_value(key: &str, name: &str) -> Option<String> {
    let o = std::process::Command::new("reg").args(["query", key, "/v", name]).output().ok()?;
    if !o.status.success() { return None; }
    let text = String::from_utf8_lossy(&o.stdout);
    text.lines().find_map(|l| {
        let (left, value) = l.split_once("REG_SZ")?;
        left.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

/// Nom proposé pour le certificat : celui du certificat actuel, sinon le nom DNS du serveur selon
/// Windows, sinon `<poste>.<domaine AD>`, sinon le contrôleur configuré.
pub fn default_fqdn(current_cn: Option<&str>, system: Option<&str>, computer: Option<&str>, domain: Option<&str>, ldap_host: &str) -> String {
    if let Some(cn) = current_cn.filter(|c| crate::valid_fqdn(c)) { return cn.to_ascii_lowercase(); }
    if let Some(f) = system.filter(|f| crate::valid_fqdn(f)) { return f.to_ascii_lowercase(); }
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
    fn certreq_output_is_interpreted_without_depending_on_language() {
        // En attente : numéro de demande, code de retour nul, quelle que soit la langue du message.
        assert_eq!(interpret_certreq("RequestId: 12\r\nCertificate request is pending: Taken Under Submission (0)", Some(0), None),
            Submit::Pending("12".into()));
        assert_eq!(interpret_certreq("RequestId : 7\r\nZertifikatanforderung ausstehend", Some(0), None), Submit::Pending("7".into()));
        assert!(matches!(interpret_certreq("x", Some(0), Some(b"-----BEGIN CERTIFICATE-----".to_vec())), Submit::Issued(_)));
        assert!(matches!(interpret_certreq("x", Some(0), Some(vec![0x30, 0x82, 0xff])), Submit::Issued(s) if !s.contains("BEGIN")));
        // Refus : code HRESULT expliqué en français, même si le texte est en allemand ou en anglais.
        match interpret_certreq("RequestId: 13\nVom Richtlinienmodul verweigert 0x80094012 (-2146877422)", Some(-2146877422), None) {
            Submit::Failed(r) => assert!(r.contains("Inscrire") && r.contains("0x80094012"), "{r}"),
            other => panic!("{other:?}"),
        }
        // Code seulement en code de retour (RPC indisponible).
        match interpret_certreq("", Some(0x800706BAu32 as i32), None) {
            Submit::Failed(r) => assert!(r.contains("injoignable"), "{r}"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(interpret_certreq("Erreur inconnue", Some(1), None), Submit::Failed(_)));
    }

    #[test]
    fn self_signed_covers_fqdn_and_short_name_and_installs() {
        let data = tempfile::tempdir().unwrap();
        let dir = pending_dir(data.path());
        start_request(&dir, "web01.client.lan").unwrap();
        assert_eq!(load_pending(&dir).unwrap().alt_names, vec!["web01".to_string()]);
        let pem = self_signed(&dir).unwrap();
        let info = read_cert_info(pem.as_bytes()).unwrap();
        assert!(info.sans.contains(&"web01.client.lan".to_string()) && info.sans.contains(&"web01".to_string()));
        assert!(info.days > 700);
        let (c, k) = (data.path().join("tls/cert.pem"), data.path().join("tls/key.pem"));
        install(&c, &k, &dir, &pem).unwrap();
        assert!(c.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_helpers_work_on_this_machine() {
        // Exécuté par la CI Windows : registre, whoami et icacls réels.
        let key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
        assert!(reg_value(key, "Hostname").is_some_and(|h| !h.is_empty()));
        assert!(current_sid().is_some_and(|s| s.starts_with("S-1-")));
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("key.pem");
        std::fs::write(&f, "k").unwrap();
        protect_key(&f);
        let acl = std::process::Command::new("icacls").arg(&f).output().unwrap();
        let text = String::from_utf8_lossy(&acl.stdout).to_string();
        assert!(!text.contains("(I)"), "héritage retiré : {text}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "k", "toujours lisible par le compte courant");
    }

    #[test]
    fn install_checks_name_and_key_then_keeps_backups() {
        let data = tempfile::tempdir().unwrap();
        let (c, k) = (data.path().join("tls/cert.pem"), data.path().join("tls/key.pem"));
        let dir = pending_dir(data.path());
        assert!(install(&c, &k, &dir, "x").is_err(), "sans demande en cours");
        start_request(&dir, "srv.example.local").unwrap();
        assert_eq!(load_pending(&dir).unwrap().fqdn, "srv.example.local");
        let key = std::fs::read_to_string(dir.join("key.pem")).unwrap();
        // Mauvais nom, puis bon nom mais autre clé : refusés, la demande reste.
        assert!(install(&c, &k, &dir, &cert_for_key("autre.local", &key)).is_err());
        let other = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let err = install(&c, &k, &dir, &cert_for_key("srv.example.local", &other)).err().unwrap().to_string();
        assert!(err.contains("ne correspond pas"), "{err}");
        assert!(load_pending(&dir).is_some());
        // Bon certificat, collé en base64 sans en-têtes : installé dans <data>/tls.
        let pem = cert_for_key("srv.example.local", &key);
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        install(&c, &k, &dir, &b64).unwrap();
        assert!(c.exists() && k.exists() && load_pending(&dir).is_none());
        let info = read_cert_info(&std::fs::read(&c).unwrap()).unwrap();
        assert!(info.sans.contains(&"srv.example.local".to_string()) && info.days > 0 && !info.not_after.is_empty());
        // Renouvellement : l'ancien certificat est conservé en .bak.
        start_request(&dir, "srv.example.local").unwrap();
        let key2 = std::fs::read_to_string(dir.join("key.pem")).unwrap();
        install(&c, &k, &dir, &cert_for_key("srv.example.local", &key2)).unwrap();
        let baks = std::fs::read_dir(data.path().join("tls")).unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".bak")).count();
        assert_eq!(baks, 2);
    }

    #[test]
    fn default_fqdn_prefers_current_certificate_then_computer_name() {
        assert_eq!(default_fqdn(Some("SRV.example.local"), Some("w.x.lan"), Some("X"), Some("d.local"), "dc"), "srv.example.local");
        assert_eq!(default_fqdn(None, Some("Web01.Client.LAN"), Some("WEB01"), Some("ad.client.com"), "dc"), "web01.client.lan");
        assert_eq!(default_fqdn(None, None, Some("DC01"), Some("example.local"), "dc"), "dc01.example.local");
        assert_eq!(default_fqdn(None, None, None, Some("example.local"), "dc.example.local"), "dc.example.local");
        assert_eq!(port_of("0.0.0.0:8443"), 8443);
        assert_eq!(port_of("bad"), 5443);
    }
}
