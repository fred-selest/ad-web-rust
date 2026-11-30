//! Page de diagnostic (portée de `routes/admin_tools.py` › diagnostic) : état du service, de l'annuaire,
//! du certificat HTTPS, des données, de la sécurité et des mises à jour, en lecture seule.
//! Aucun secret n'est affiché (clé de session, jeton GitHub, mots de passe).

use crate::app::AppState;
use ad_core::models::AuthContext;
use std::{path::Path, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level { Good, Info, Warn, Bad }

#[derive(Clone, Debug)]
pub struct Check {
    pub section: &'static str,
    pub label: String,
    pub level: Level,
    pub detail: String,
}

fn check(section: &'static str, label: &str, level: Level, detail: impl Into<String>) -> Check {
    Check { section, label: label.into(), level, detail: detail.into() }
}

/// Validité d'un certificat PEM : (sujet CN, SAN DNS, jours restants).
pub fn cert_summary(pem: &[u8]) -> Result<(String, Vec<String>, i64), String> {
    use x509_parser::prelude::*;
    let mut reader = std::io::BufReader::new(pem);
    let der = rustls_pemfile::certs(&mut reader).next().ok_or("aucun certificat dans le fichier")?
        .map_err(|e| format!("PEM illisible : {e}"))?;
    let (_, cert) = X509Certificate::from_der(der.as_ref()).map_err(|e| format!("certificat illisible : {e}"))?;
    let cn = cert.subject().iter_common_name().filter_map(|a| a.as_str().ok()).next().unwrap_or("").to_string();
    let mut sans = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for n in &san.general_names { if let GeneralName::DNSName(s) = n { sans.push(s.to_string()); } }
        }
    }
    let days = (cert.validity().not_after.timestamp() - chrono::Utc::now().timestamp()) / 86_400;
    Ok((cn, sans, days))
}

/// Niveau selon les jours restants d'un certificat.
pub fn cert_level(days: i64) -> Level {
    if days < 0 { Level::Bad } else if days < 30 { Level::Warn } else { Level::Good }
}

fn dir_writable(dir: &Path) -> Result<(), String> {
    let probe = dir.join(".diagnostic-probe");
    std::fs::write(&probe, b"ok").map_err(|e| e.to_string())?;
    std::fs::remove_file(&probe).map_err(|e| e.to_string())
}

fn human_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} Mo", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} Ko", n as f64 / 1024.0),
        n => format!("{n} o"),
    }
}

pub async fn collect(st: &AppState, ctx: &AuthContext) -> Vec<Check> {
    use Level::*;
    let cfg = &st.config;
    let mut out = Vec::new();

    // ---- Service
    let up = st.started.elapsed().as_secs();
    out.push(check("Service", "Version", Info, format!("{} ({})", env!("CARGO_PKG_VERSION"), ad_core::update::current_target())));
    out.push(check("Service", "Démarré depuis", Info, format!("{} j {} h {} min", up / 86_400, up % 86_400 / 3600, up % 3600 / 60)));
    out.push(check("Service", "Annuaire", if cfg.mock { Warn } else { Good },
        if cfg.mock { "backend de DÉMONSTRATION (AD_MOCK) : aucune donnée réelle".to_string() } else { "Active Directory (LDAP)".into() }));
    out.push(check("Service", "Sessions ouvertes", Info, st.sessions.count().to_string()));
    let (errors, warnings) = crate::logbuf::global().counts();
    out.push(check("Service", "Journal du service", if errors > 0 { Warn } else { Good },
        format!("{errors} erreur(s), {warnings} avertissement(s) depuis le démarrage (page Journal du service)")));

    // ---- Annuaire (connexion de la session courante)
    let tls = if ctx.ssl { "LDAPS" } else if ctx.start_tls { "StartTLS" } else { "en clair" };
    out.push(check("Annuaire", "Connexion", if cfg.mock || ctx.ssl || ctx.start_tls { Good } else { Bad },
        format!("{}:{} ({tls}), domaine {}, base {}", ctx.server, ctx.port, ctx.domain, ctx.base_dn)));
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let t = Instant::now();
    let probe = tokio::task::spawn_blocking(move || dir.list_ous(&c2, 1)).await;
    let ms = t.elapsed().as_millis();
    out.push(match probe {
        Ok(Ok(_)) => check("Annuaire", "Temps de réponse", if ms > 2000 { Warn } else { Good }, format!("{ms} ms (lecture d'une OU)")),
        Ok(Err(e)) => check("Annuaire", "Temps de réponse", Bad, format!("lecture impossible : {e}")),
        Err(e) => check("Annuaire", "Temps de réponse", Bad, e.to_string()),
    });
    out.push(check("Annuaire", "Rôle de la session", Info, format!("{:?} ({})", ctx.role, ctx.username)));
    match &cfg.ldap_ca_file {
        Some(p) if p.exists() => out.push(check("Annuaire", "AC interne LDAP", Good, p.display().to_string())),
        Some(p) => out.push(check("Annuaire", "AC interne LDAP", Bad, format!("fichier introuvable : {}", p.display()))),
        None => out.push(check("Annuaire", "AC interne LDAP", Info, "non configurée (magasin système)")),
    }
    let domain = ctx.domain.clone();
    match ad_core::gpo_backup::detect_sysvol_root(cfg.sysvol_root.as_deref(), &domain) {
        Some(p) if p.join("Policies").is_dir() => out.push(check("Annuaire", "SYSVOL (GPO, stratégie de mot de passe)", Good,
            format!("{}{}", p.display(), if cfg.sysvol_root.is_some() { " (AD_SYSVOL_ROOT)" } else { " (détecté)" }))),
        Some(p) => out.push(check("Annuaire", "SYSVOL (GPO, stratégie de mot de passe)", Bad, format!("dossier Policies introuvable sous {}", p.display()))),
        None => out.push(check("Annuaire", "SYSVOL (GPO, stratégie de mot de passe)", Info, "non trouvé sur ce serveur : chemin réseau de chaque GPO (AD Web n'est pas sur un contrôleur de domaine ?)")),
    }

    // ---- HTTPS
    match (&cfg.tls_bind_addr, &cfg.tls_cert_file) {
        (Some(addr), Some(cert)) => {
            out.push(check("HTTPS", "Écoute", Good, addr.clone()));
            match std::fs::read(cert).map_err(|e| e.to_string()).and_then(|b| cert_summary(&b)) {
                Ok((cn, sans, days)) => out.push(check("HTTPS", "Certificat", cert_level(days),
                    format!("{cn} — SAN : {} — expire dans {days} jour(s)", if sans.is_empty() { "aucun".into() } else { sans.join(", ") }))),
                Err(e) => out.push(check("HTTPS", "Certificat", Bad, format!("{} : {e}", cert.display()))),
            }
            if let Some(k) = &cfg.tls_key_file {
                out.push(check("HTTPS", "Clé privée", if k.exists() { Good } else { Bad }, k.display().to_string()));
            }
            out.push(check("HTTPS", "Redirection HTTP → HTTPS", if cfg.redirect_http { Good } else { Warn },
                if cfg.redirect_http { "active (hors /api/health)" } else { "désactivée : l'interface reste accessible en HTTP" }));
        }
        _ => out.push(check("HTTPS", "Écoute", if cfg.mock { Info } else { Warn }, "HTTPS natif non configuré (AD_TLS_BIND_ADDR)")),
    }
    out.push(check("HTTPS", "Cookie de session", if cfg.secure_cookie { Good } else { Warn },
        if cfg.secure_cookie { "Secure, __Host-, SameSite=Strict" } else { "sans Secure (AD_INSECURE_COOKIE)" }));

    // ---- Sécurité
    for w in cfg.tls_warnings() { out.push(check("Sécurité", "LDAP", Bad, w)); }
    out.push(check("Sécurité", "Double authentification", if cfg.mfa_required { Good } else { Warn },
        if cfg.mfa_required { "obligatoire (TOTP)" } else { "facultative (AD_MFA_REQUIRED=false)" }));
    out.push(check("Sécurité", "Sessions", Info, format!("inactivité {} min, durée maximale {} h",
        cfg.session_ttl.as_secs() / 60, cfg.session_max_age.as_secs() / 3600)));
    out.push(check("Sécurité", "Verrouillage applicatif", Info, format!("{} échecs en {} min → blocage {} min",
        cfg.max_login_failures, cfg.login_window.as_secs() / 60, cfg.login_cooldown.as_secs() / 60)));

    // ---- Données
    out.push(match dir_writable(&cfg.data_dir) {
        Ok(()) => check("Données", "Dossier de données", Good, format!("{} (écriture OK)", cfg.data_dir.display())),
        Err(e) => check("Données", "Dossier de données", Bad, format!("{} : écriture impossible ({e})", cfg.data_dir.display())),
    });
    let audit_size = std::fs::metadata(st.audit.path()).map(|m| m.len()).unwrap_or(0);
    out.push(check("Données", "Journal d'audit", Good, format!("{} événement(s), {}", st.audit.count(), human_bytes(audit_size))));
    let snaps = st.history.names(&ctx.domain).map(|v| v.len()).unwrap_or(0);
    out.push(check("Données", "Photos du domaine", if snaps == 0 { Warn } else { Good },
        if snaps == 0 { "aucune : le journal des changements ne peut rien comparer".to_string() } else { format!("{snaps} photo(s)") }));
    let audits = st.pw_audit.list(&ctx.domain, 1).ok().and_then(|v| v.into_iter().next());
    out.push(match audits {
        Some(a) => check("Données", "Dernier audit des mots de passe", if a.score >= 80 { Good } else { Warn }, format!("{} — note {}/100", a.created, a.score)),
        None => check("Données", "Dernier audit des mots de passe", Info, "aucun"),
    });

    // ---- Mise à jour
    let keys = ad_core::update::parse_public_keys(&cfg.update_pubkey).map(|k| k.len()).unwrap_or(0);
    out.push(check("Mise à jour", "Clé de signature", if keys > 0 { Good } else { Warn },
        if keys > 0 { format!("{keys} clé(s) publique(s)") } else { "absente : installation impossible depuis /update".into() }));
    out.push(check("Mise à jour", "Vérification automatique", Info,
        if cfg.update_check_hours == 0 { "désactivée".to_string() } else { format!("toutes les {} h ({})", cfg.update_check_hours, cfg.update_repo) }));
    let state = st.updates.state().unwrap_or_default();
    if let Some(p) = &state.pending {
        out.push(check("Mise à jour", "Opération en cours", Warn, format!("{} {} → {} (démarrages : {})", p.kind, p.from, p.to, p.boots)));
    }
    if !state.last_result.is_empty() {
        let lvl = if state.last_result.contains("Intervention manuelle") || state.last_result.contains("automatique") { Warn } else { Info };
        out.push(check("Mise à jour", "Dernier résultat", lvl, state.last_result.clone()));
    }
    if let Ok(exe) = st.hooks.exe_path() {
        let prev = ad_core::update::previous_binary(&exe);
        out.push(check("Mise à jour", "Version précédente conservée", Info,
            if prev.exists() { prev.display().to_string() } else { "aucune".into() }));
    }

    // ---- Tâches de fond
    out.push(check("Tâches", "Alertes de comptes", Info, if cfg.alert_interval.is_zero() { "désactivées".to_string() }
        else { format!("toutes les {} min, horizon {} j", cfg.alert_interval.as_secs() / 60, cfg.alert_expiry_days) }));
    out.push(check("Tâches", "Photo quotidienne du domaine", Info, if cfg.history_auto_daily { "active (première visite Admin)" } else { "désactivée" }));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_expiry_is_read_and_graded() {
        let mut params = rcgen::CertificateParams::new(vec!["srvdc2022.selest.local".to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let (_, sans, days) = cert_summary(pem.as_bytes()).unwrap();
        assert_eq!(sans, vec!["srvdc2022.selest.local".to_string()]);
        assert!(days > 365 * 50);
        assert_eq!((cert_level(-1), cert_level(10), cert_level(90)), (Level::Bad, Level::Warn, Level::Good));
        assert!(cert_summary(b"pas un certificat").is_err());
        assert_eq!(human_bytes(2 * 1024 * 1024), "2.0 Mo");
    }
}
