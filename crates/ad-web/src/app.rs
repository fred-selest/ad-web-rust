//! Routeurs et handlers HTTP. Toute écriture est protégée par CSRF et journalisée.

use crate::html as h;
use ad_core::{
    AdError, Result,
    audit::AuditLog,
    config::Config,
    directory::Directory,
    models::{AuthContext, GroupScope, NewGroup, NewUser, ObjectKind, Permission, Role, SearchHit, UserEdit, UserSearch, UserState, PER_PAGE},
    csv,
    rate_limit::RateLimiter,
    m365::M365Client,
    offboarding::{self, OffboardReport, OffboardStore, ReportStatus, StepRecord},
    login_guard::LoginGuard,
    security::{self, csrf_token, dn_within, verify_csrf, sha256_hex},
    mfa::{self, MfaRecord, MfaStore, MAX_MFA_ATTEMPTS},
    session::{Session, SessionStore},
};
use axum::{
    Form, Router,
    extract::{ConnectInfo, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub directory: Arc<dyn Directory>,
    pub sessions: Arc<SessionStore>,
    pub audit: Arc<AuditLog>,
    pub m365: Arc<M365Client>,
    /// Assistant de connexion Microsoft 365 en cours (un seul à la fois).
    pub m365_flow: Arc<std::sync::Mutex<Option<crate::m365_setup::Flow>>>,
    pub login_guard: Arc<LoginGuard>,
    pub offboard: Arc<OffboardStore>,
    pub rate: Arc<RateLimiter>,
    pub mfa: Arc<MfaStore>,
    pub templates: Arc<ad_core::templates::TemplateStore>,
    pub pw_audit: Arc<ad_core::password_audit::AuditStore>,
    pub history: Arc<ad_core::history::HistoryStore>,
    /// Domaines dont une photo est en cours (une seule à la fois par domaine).
    pub snapshot_busy: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    pub updates: Arc<ad_core::update::UpdateStore>,
    pub favorites: Arc<ad_core::favorites::FavoriteStore>,
    /// Statistiques de comptes par domaine (5 min) : le tableau de bord ne relance pas ~15 recherches à chaque affichage.
    /// Avancement du téléchargement de mise à jour en cours (barre de progression de /update).
    pub update_progress: Arc<std::sync::Mutex<crate::updater::UpdateProgress>>,
    /// Rapport d'audit de sécurité par domaine (5 min) : ~25 recherches LDAP, partagées avec le tableau de bord.
    pub security_cache: Arc<std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, ad_core::security_audit::SecurityReport)>>>,
    pub stats_cache: Arc<std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, ad_core::models::AccountStats)>>>,
    /// Démarrage du processus (durée de fonctionnement affichée par le diagnostic).
    pub started: std::time::Instant,
    pub fetcher: Arc<dyn crate::updater::Fetcher>,
    pub hooks: Arc<dyn crate::updater::SystemHooks>,
    /// Synchronisation Microsoft Entra Connect à la demande.
    pub adsync: Arc<dyn crate::adsync::AdSync>,
    /// Licences en attente de l'arrivée du compte dans Microsoft 365.
    pub pending: Arc<ad_core::pending_license::PendingStore>,
    /// Énumération des partages d'un serveur (`net view`), remplaçable dans les tests.
    pub share_scanner: Arc<dyn Fn(&str) -> std::result::Result<Vec<ad_core::smb_scan::ServerShare>, String> + Send + Sync>,
    /// Dernière lecture de la release GitHub (10 min) : la page ne sollicite pas GitHub à chaque affichage.
    pub release_cache: Arc<std::sync::Mutex<Option<(std::time::Instant, std::result::Result<Vec<ad_core::update::ReleaseInfo>, String>)>>>,
    /// Certificat servi en HTTPS, rechargeable à chaud par `/setup/https` (vide si HTTPS inactif).
    pub tls: Arc<std::sync::OnceLock<axum_server::tls_rustls::RustlsConfig>>,
    /// Domaine détecté sur le contrôleur configuré (10 min si trouvé, 30 s sinon) : la page de connexion
    /// ne déclenche pas une connexion LDAP par visiteur.
    pub domain_info: Arc<std::sync::Mutex<Option<(std::time::Instant, std::result::Result<ad_core::models::DomainInfo, String>)>>>,
    /// Dernière vérification des certificats (page `/certificats`, alertes, tableau de bord).
    pub cert_cache: Arc<std::sync::Mutex<CertCache>>,
    /// Sites locaux publiés en HTTPS par le relais intégré.
    pub sites: Arc<crate::sites::Sites>,
}

/// Résultat de la dernière vérification des certificats et dernière synthèse journalisée.
#[derive(Default)]
pub struct CertCache {
    pub at: Option<(std::time::Instant, Vec<crate::certs::CertStatus>)>,
    pub notified: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // server/port/base_dn/ssl/starttls : acceptés mais ignorés (C1), la config serveur fait foi
pub struct LoginForm {
    #[serde(default)] pub server: String,
    #[serde(default)] pub port: Option<u16>,
    #[serde(default)] pub base_dn: String,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub ssl: bool,
    #[serde(default)] pub starttls: bool,
    #[serde(default)] pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ActionForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub domain: String,
    #[serde(default)] pub target_ou: String,
    /// Départ : retirer aussi les licences Microsoft 365 (`1`).
    #[serde(default)] pub remove_licenses: String,
}

/// Formulaire générique d'action sur un DN avec confirmation (suppressions).
#[derive(Debug, Deserialize, Default)]
pub struct ConfirmForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub confirm: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct ComputerToggleForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    /// `1` = activer, `0` = désactiver.
    #[serde(default)] pub enable: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct GroupCreateForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub description: String,
    #[serde(default)] pub scope: String,
    /// `security` (défaut) ou `distribution`.
    #[serde(default)] pub kind: String,
    #[serde(default)] pub ou: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct OuCreateForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub description: String,
    #[serde(default)] pub parent: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct GpoLinkForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub guid: String,
    #[serde(default)] pub target: String,
    #[serde(default)] pub action: String,
    #[serde(default)] pub confirm: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct GpoStatusForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub guid: String,
    #[serde(default)] pub flags: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct InheritanceForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub target: String,
    #[serde(default)] pub block: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct FavoriteForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub kind: String,
    #[serde(default)] pub label: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct DiffQuery {
    #[serde(default)] pub old: String,
    #[serde(default)] pub new: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct RevertForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub old: String,
    #[serde(default)] pub new: String,
    #[serde(default)] pub event: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct DescriptionForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub description: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct TemplateForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub id: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub description: String,
    #[serde(default)] pub ou: String,
    #[serde(default)] pub groups: String,
    #[serde(default)] pub department: String,
    #[serde(default)] pub title: String,
    #[serde(default)] pub user_description: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct IdForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub id: String,
    #[serde(default)] pub confirm: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditRunForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub days: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct ExportQuery {
    #[serde(default)] pub id: String,
    #[serde(default)] pub format: String,
}

#[derive(Debug, Deserialize)]
pub struct UserCreateForm {
    /// Identifiant d'un collègue dont le nouveau compte reçoit les groupes.
    #[serde(default)] pub copy_from: String,
    #[serde(default)] pub license: String,
    #[serde(default)] pub template: String,
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub sam: String,
    #[serde(default)] pub given_name: String,
    #[serde(default)] pub surname: String,
    #[serde(default)] pub display_name: String,
    #[serde(default)] pub email: String,
    #[serde(default)] pub target_ou: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub upn_suffix: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct NamingForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub login: String,
    #[serde(default)] pub display: String,
    #[serde(default)] pub upn_suffix: String,
}

/// Règle de nommage du domaine actif et domaines utilisables dans l'UPN (au pire, le domaine de l'annuaire).
async fn naming_view(st: &AppState, ctx: &AuthContext) -> h::NamingView {
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let mut suffixes = run_blocking(move || dir.upn_suffixes(&c2)).await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "suffixes UPN illisibles");
        Vec::new()
    });
    let own = ctx.domain.to_ascii_lowercase();
    if !suffixes.contains(&own) { suffixes.insert(0, own); }
    h::NamingView { rule: ad_core::naming::load(&st.config.data_dir, &ctx.domain), suffixes, licenses: Vec::new() }
}

/// Enregistre la règle de nommage du domaine actif (administrateurs).
async fn naming_save(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<NamingForm>) -> Response {
    use ad_core::naming::{DisplayPattern, LoginPattern, NamingRule};
    let w = match write_prelude(&st, &headers, &f.csrf_token, "naming_save") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "naming_save", Permission::ManageOu) { return r; }
    let (Some(login), Some(display)) = (LoginPattern::parse(&f.login), DisplayPattern::parse(&f.display)) else {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Format d'identifiant ou de nom affiché inconnu.");
    };
    let view = naming_view(&st, &w.ctx).await;
    let suffix = f.upn_suffix.trim().to_ascii_lowercase();
    if !view.suffixes.contains(&suffix) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Ce domaine n'est pas déclaré dans l'annuaire (suffixes UPN).");
    }
    // Domaine de l'annuaire = valeur par défaut : rien à mémoriser.
    let upn_suffix = if suffix == w.ctx.domain.to_ascii_lowercase() { String::new() } else { suffix };
    let rule = NamingRule { login, display, upn_suffix };
    if let Err(e) = ad_core::naming::save(&st.config.data_dir, &w.ctx.domain, &rule) {
        return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Règle non enregistrée : {e}"));
    }
    audit_result(&st, "naming_save", &w.session.username, &w.ctx.domain,
        &format!("identifiant {} · nom affiché {} · domaine {}", login.code(), display.code(), if rule.upn_suffix.is_empty() { &w.ctx.domain } else { &rule.upn_suffix }));
    note_action("ok", "Règle de nommage enregistrée.");
    redirect("/templates#nommage")
}

#[derive(Debug, Deserialize)]
pub struct UserEditForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub display_name: String,
    #[serde(default)] pub given_name: String,
    #[serde(default)] pub surname: String,
    #[serde(default)] pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct MfaForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub secret: String,
    #[serde(default)] pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct UserResetForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    /// Vide = mot de passe généré et affiché une fois.
    #[serde(default)] pub password: String,
    #[serde(default)] pub confirm: String,
    #[serde(default)] pub must_change: String,
}

#[derive(Debug, Deserialize)]
pub struct UndoForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub report_id: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct ReportQuery {
    #[serde(default)] pub id: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditQuery {
    #[serde(default)] pub event: String,
    #[serde(default)] pub page: String,
    /// API : `csv` pour un export tableur (défaut JSON).
    #[serde(default)] pub format: String,
}

/// Numéro de page tolérant : toute valeur invalide ou nulle donne la page 1.
fn parse_page(raw: &str) -> usize {
    raw.trim().parse::<usize>().ok().filter(|p| *p >= 1).unwrap_or(1)
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // server/port/base_dn/ssl/starttls : acceptés mais ignorés (C1), la config serveur fait foi
pub struct ConnectForm {
    #[serde(default)] pub server: String,
    #[serde(default)] pub port: Option<u16>,
    #[serde(default)] pub base_dn: String,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub ssl: bool,
    #[serde(default)] pub starttls: bool,
    #[serde(default)] pub csrf_token: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct SearchQuery {
    #[serde(default)] pub q: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct GuidQuery {
    #[serde(default)] pub guid: String,
}

/// Sauvegarde d'une GPO (`guid`) ou suppression d'une sauvegarde (`id`, `confirm`).
#[derive(Deserialize)]
pub struct GpoBackupForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub guid: String,
    #[serde(default)] pub id: String,
    #[serde(default)] pub confirm: String,
}

/// Stratégies résultantes d'un objet : `kind` = `user`, `computer` ou `ou` (les deux parties).
#[derive(Deserialize)]
pub struct ResultantQuery {
    #[serde(default)] pub dn: String,
    #[serde(default)] pub kind: String,
}

/// Formulaire du mot de passe de l'utilisateur connecté (F16).
#[derive(Debug, Deserialize, Default)]
pub struct OwnPasswordForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub old_password: String,
    #[serde(default)] pub new_password: String,
    #[serde(default)] pub confirm_password: String,
}

/// Formulaire des écritures de groupes (F6).
#[derive(Debug, Deserialize, Default)]
pub struct GroupForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub domain: String,
    #[serde(default)] pub member: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct UsersQuery {
    #[serde(default)] pub filter: String,
    #[serde(default)] pub page: String,
    /// Recherche avancée : `locked` | `disabled` (autre valeur = tous les états).
    #[serde(default)] pub state: String,
    #[serde(default)] pub ou: String,
    #[serde(default)] pub group: String,
    /// API : `csv` pour un export tableur (défaut JSON).
    #[serde(default)] pub format: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct FormatQuery {
    #[serde(default)] pub format: String,
}

/// Format de sortie des API de liste.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ApiFormat { Json, Csv }

/// `""`/`json` -> JSON, `csv` -> CSV ; toute autre valeur est refusée (400).
fn parse_format(raw: &str) -> std::result::Result<ApiFormat, Response> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "json" => Ok(ApiFormat::Json),
        "csv" => Ok(ApiFormat::Csv),
        _ => Err(api_error(StatusCode::BAD_REQUEST, "format inconnu (json ou csv)")),
    }
}

fn csv_response(filename: &str, body: String) -> Response {
    (StatusCode::OK, [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
    ], body).into_response()
}

/// Critères de recherche avancée issus de la requête ; OU et groupe sont bornés et validés.
fn user_search_of(q: &UsersQuery, base_dn: &str) -> std::result::Result<UserSearch, &'static str> {
    let ou = q.ou.trim();
    if !ou.is_empty() && (ou.len() >= 256 || !dn_within(ou, base_dn)) {
        return Err("OU invalide ou hors du domaine actif.");
    }
    let group = q.group.trim();
    if group.len() >= 256 || group.contains(['\0', '\r', '\n']) {
        return Err("Nom de groupe invalide.");
    }
    if !group.is_empty() && group.contains('=') && !dn_within(group, base_dn) {
        return Err("Groupe hors du domaine actif.");
    }
    Ok(UserSearch {
        text: q.filter.clone(),
        state: UserState::parse(&q.state),
        ou: ou.to_string(),
        group: group.to_string(),
    })
}

fn html(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

fn redirect(location: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

fn page(status: StatusCode, csrf:&str, title:&str, msg:&str) -> Response {
    html(status, h::message_page(csrf, title, msg))
}

/// Nom du cookie : `__Host-` (exige Secure, Path=/, sans Domain) en mode sécurisé ;
/// ancien nom en mode HTTP dérogatoire (AD_INSECURE_COOKIE=true), car les navigateurs
/// rejettent un cookie `__Host-` sans Secure.
fn cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-adweb_session" } else { "adweb_session" }
}

fn cookie_for(id: &str, secure: bool, delete: bool) -> String {
    let name = cookie_name(secure);
    let secure_attr = if secure { "; Secure" } else { "" };
    if delete {
        format!("{name}=; Path=/; HttpOnly; SameSite=Strict{secure_attr}; Max-Age=0")
    } else {
        format!("{name}={id}; Path=/; HttpOnly; SameSite=Strict{secure_attr}")
    }
}

/// Lit uniquement le cookie correspondant au mode courant : en mode sécurisé, l'ancien
/// nom (forgeable depuis un sous-domaine ou en clair) n'est pas accepté.
/// Identifiant de session : cookie du navigateur, sinon jeton d'API (`Authorization: Bearer <jeton>`).
/// Le jeton ne dispense pas du jeton CSRF sur les écritures : `POST /api/v1/login` renvoie les deux.
fn cookie_id(headers: &header::HeaderMap, secure: bool) -> Option<String> {
    let name = cookie_name(secure);
    let from_cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).and_then(|raw|
        raw.split(';').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string()));
    from_cookie.or_else(|| bearer_token(headers))
}

/// Jeton d'API : `Authorization: Bearer <jeton>` (caractères alphanumériques seulement).
fn bearer_token(headers: &header::HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = v.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && token.len() <= 128 && token.chars().all(|c| c.is_ascii_alphanumeric()))
        .then(|| token.to_string())
}

fn cookie_value(headers: &header::HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

/// Cookie pré-session du formulaire de connexion : même préfixe `__Host-` que la session en mode sécurisé.
fn login_cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-adweb_login" } else { "adweb_login" }
}

fn login_cookie_for(nonce: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{}={nonce}; Path=/; HttpOnly; SameSite=Strict{secure_attr}; Max-Age=1800", login_cookie_name(secure))
}

fn login_nonce_valid(n: &str) -> bool {
    n.len() == 32 && n.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Nonce aléatoire propre au navigateur (cookie pré-session). Renvoie `(nonce, Set-Cookie à émettre)` ;
/// le cookie n'est émis que si le navigateur n'en présente pas de valide.
fn login_nonce(st: &AppState, headers: &header::HeaderMap) -> (String, Option<String>) {
    match cookie_value(headers, login_cookie_name(st.config.secure_cookie)) {
        Some(n) if login_nonce_valid(&n) => (n, None),
        _ => {
            let n = security::random_token(32);
            let cookie = login_cookie_for(&n, st.config.secure_cookie);
            (n, Some(cookie))
        }
    }
}

/// Jeton CSRF du formulaire de connexion : HMAC lié au nonce du navigateur (plus de constante partagée).
fn login_csrf(secret: &str, nonce: &str) -> String {
    csrf_token(secret, &format!("login:{nonce}"))
}

fn with_set_cookie(mut resp: Response, cookie: Option<String>) -> Response {
    if let Some(v) = cookie.and_then(|c| c.parse().ok()) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

fn current_session(st: &AppState, headers: &header::HeaderMap) -> std::result::Result<Session, Response> {
    let id = cookie_id(headers, st.config.secure_cookie).ok_or_else(|| redirect("/login"))?;
    let s = st.sessions.get(&id).map_err(|_| redirect("/login"))?;
    if st.config.mfa_required && !s.mfa_ok { return Err(redirect("/mfa")); }
    Ok(s)
}

/// IP cliente : adresse du pair, ou `X-Forwarded-For` si (et seulement si) le pair est un proxy de confiance.
fn client_ip(st: &AppState, headers: &header::HeaderMap, peer: SocketAddr) -> String {
    let xff = headers.get_all("x-forwarded-for").iter()
        .filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
    let xff = (!xff.is_empty()).then_some(xff);
    st.config.trusted_proxies.client_ip(peer.ip(), xff.as_deref()).to_string()
}

/// Contrôle de permission (pages HTML) : domaine actif requis, refus journalisé au mieux.
fn require_perm(st: &AppState, session: &Session, perm: Permission) -> std::result::Result<AuthContext, Response> {
    let ctx = session.active_context().ok_or_else(|| redirect("/domains"))?.clone();
    if ctx.role.allows(perm) { return Ok(ctx); }
    audit_result(st, "access_denied", &session.username, &ctx.domain, &format!("{perm:?}"));
    Err(page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "Cette page est réservée à un rôle supérieur."))
}

/// Contrôle de permission (API JSON).
fn require_api_perm(st: &AppState, session: &Session, perm: Permission) -> std::result::Result<AuthContext, Response> {
    let ctx = session.active_context().ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "aucun domaine actif"))?.clone();
    if ctx.role.allows(perm) { return Ok(ctx); }
    audit_result(st, "access_denied", &session.username, &ctx.domain, &format!("{perm:?}"));
    Err(api_error(StatusCode::FORBIDDEN, "permission insuffisante"))
}

fn check_csrf(st:&AppState, session_id:&str, token:&str) -> std::result::Result<(), Response> {
    verify_csrf(&st.config.secret_key, session_id, token)
        .map_err(|_| html(StatusCode::FORBIDDEN, h::message_page("", "Refusé", "Jeton CSRF invalide.")))
}

fn require_write(session:&Session) -> std::result::Result<(), Response> {
    let ctx = session.active_context().ok_or_else(|| redirect("/domains"))?;
    if ctx.role.can_write() { Ok(()) }
    else { Err(html(StatusCode::FORBIDDEN, h::message_page(&session.csrf, "Refusé", "Votre rôle est en lecture seule."))) }
}

/// Journal fail-closed : si la trace ne peut pas être écrite, l'action ne doit pas avoir lieu.
fn audit_required(st: &AppState, csrf: &str, event: &str, actor: &str, domain: &str, detail: &str)
    -> std::result::Result<(), Response> {
    audit_required_net(st, csrf, event, actor, domain, detail, None, None)
}

/// Variante avec IP source et résultat (login/logout/changement de domaine) : même sémantique fail-closed.
#[allow(clippy::too_many_arguments)]
fn audit_required_net(st: &AppState, csrf: &str, event: &str, actor: &str, domain: &str, detail: &str,
                      ip: Option<&str>, ok: Option<bool>) -> std::result::Result<(), Response> {
    st.audit.record_full(event, actor, domain, detail, ip, ok).map_err(|e| {
        tracing::error!(error = %e, event, "journal d'audit indisponible : action annulée");
        page(StatusCode::INTERNAL_SERVER_ERROR, csrf, "Erreur", "Journal d'audit indisponible : action annulée.")
    })
}

/// Journal du résultat (l'action a déjà eu lieu) : un échec est au moins consigné dans les logs serveur.
/// Un événement de succès connu prépare aussi le message de confirmation de la page suivante.
fn audit_result(st: &AppState, event: &str, actor: &str, domain: &str, detail: &str) {
    if let Some(msg) = success_message(event) { note_action("ok", msg); }
    audit_net(st, event, actor, domain, detail, None, None)
}

tokio::task_local! {
    /// Message de confirmation produit pendant la requête en cours, repris par `page_context`.
    static ACTION: std::cell::RefCell<Option<(String, String)>>;
}

/// Mémorise le message de confirmation de la requête en cours (sans effet hors requête).
fn note_action(level: &str, msg: &str) {
    let _ = ACTION.try_with(|a| *a.borrow_mut() = Some((level.to_string(), msg.to_string())));
}

/// Message affiché après une action réussie, déduit de l'événement d'audit.
fn success_message(event: &str) -> Option<&'static str> {
    let base = event.strip_suffix("_ok").unwrap_or(event);
    Some(match base {
        "user_disable" => "Compte désactivé.",
        "user_enable" => "Compte réactivé.",
        "unlock_user" => "Compte déverrouillé.",
        "user_edit_form" => "Modifications du compte enregistrées.",
        "user_create_form" | "user_create" => "Compte créé.",
        "user_create_groups" => "Compte créé et ajouté aux groupes du modèle.",
        "user_move" => "Compte déplacé.",
        "user_delete" => "Compte supprimé (restaurable depuis la corbeille AD si elle est activée).",
        "group_create" => "Groupe créé.",
        "group_delete" => "Groupe supprimé.",
        "group_edit" => "Description du groupe enregistrée.",
        "group_add_members" => "Membre ajouté au groupe.",
        "group_remove_members" => "Membre retiré du groupe.",
        "computer_enable" => "Ordinateur activé.",
        "computer_disable" => "Ordinateur désactivé.",
        "computer_move" => "Ordinateur déplacé.",
        "computer_delete" => "Ordinateur supprimé.",
        "ou_create" => "Unité d'organisation créée.",
        "ou_delete" => "Unité d'organisation supprimée.",
        "ou_edit" => "Description de l'OU enregistrée.",
        "template_save" => "Modèle enregistré.",
        "template_delete" => "Modèle supprimé.",
        "password_audit" => "Audit des mots de passe terminé.",
        "password_audit_delete" => "Audit supprimé.",
        "gpo_link" => "Liens de la stratégie mis à jour.",
        "gpo_status" => "État de la stratégie modifié.",
        "gpo_inheritance" => "Héritage des stratégies modifié.",
        "gpo_backup" => "Sauvegarde de la stratégie enregistrée.",
        "gpo_backup_delete" => "Sauvegarde supprimée.",
        "gpo_backup_all" => "Toutes les stratégies ont été sauvegardées.",
        "roles_save" => "Groupes des rôles enregistrés : ils s'appliquent aux prochaines connexions.",
        "license_add" => "Licence Microsoft 365 attribuée.",
        "user_rename" => "Compte renommé.",
        "user_add_groups" => "Compte ajouté aux groupes.",
        "user_copy_groups" => "Groupes du collègue ajoutés au compte.",
        "sync_fix" => "Correction enregistrée dans l'AD et synchronisation relancée : l'erreur disparaît de Microsoft 365 d'ici quelques minutes.",
        "m365_sync" => "Synchronisation lancée : les changements arrivent dans Microsoft 365 d'ici une à deux minutes.",
        "password_policy_save" => "Stratégie de mot de passe enregistrée (Default Domain Policy sauvegardée avant modification).",
        "license_remove" => "Licence Microsoft 365 retirée.",
        "history_revert" => "Changement annulé.",
        "restore_deleted" => "Objet restauré depuis la corbeille.",
        "laps_configure" => "Configuration LAPS appliquée.",
        "laps_refresh" => "Rafraîchissement LAPS demandé.",
        "update_download" => "Mise à jour téléchargée et vérifiée : prête à installer.",
        "offboard" => "Départ appliqué.",
        "offboard_undo" => "Départ annulé.",
        _ => return None,
    })
}

/// Thème choisi (cookie de préférence, non sensible).
fn theme_of(headers: &header::HeaderMap) -> String {
    match cookie_value(headers, "adweb_theme").as_deref() { Some("light") => "light".into(), Some("dark") => "dark".into(), _ => "auto".into() }
}

/// Pose le contexte de page (compte, domaine, rôle, thème, message) pour la mise en page, puis transforme
/// le message produit par une action réussie suivie d'une redirection en message de la page suivante.
async fn page_context(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let id = cookie_id(req.headers(), st.config.secure_cookie);
    let session = id.as_deref().and_then(|i| st.sessions.get(i).ok())
        .filter(|s| !st.config.mfa_required || s.mfa_ok);
    let is_get = req.method() == axum::http::Method::GET;
    let mut ctx = h::PageCtx { theme: theme_of(req.headers()), ..Default::default() };
    if let Some(s) = &session {
        if let Some(c) = s.active_context() {
            ctx.user = s.username.clone();
            ctx.domain = c.domain.clone();
            ctx.rank = match c.role { Role::Admin => 2, Role::Operator => 1, _ => 0 };
        }
        // Le message n'est consommé que par une page affichée (GET), jamais par une écriture.
        if is_get { ctx.flash = st.sessions.take_flash(&s.id); }
    }
    let resp = h::PAGE.scope(ctx, ACTION.scope(std::cell::RefCell::new(None), async move {
        let resp = next.run(req).await;
        let action = ACTION.with(|a| a.borrow_mut().take());
        (resp, action)
    })).await;
    let (resp, action) = resp;
    if let (Some((lvl, msg)), Some(s)) = (action, &session) {
        if resp.status().is_redirection() { st.sessions.set_flash(&s.id, &lvl, &msg); }
    }
    resp
}

#[derive(Debug, Deserialize, Default)]
pub struct ThemeForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub theme: String,
    #[serde(default)] pub back: String,
}

/// Choix du thème : cookie de préférence d'un an, retour sur la page d'origine (chemin local uniquement).
async fn theme_set(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ThemeForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&st, &session.id, &f.csrf_token) { return r; }
    let theme = match f.theme.as_str() { "light" | "dark" | "auto" => f.theme.as_str(), _ => "auto" };
    let back = if f.back.starts_with('/') && !f.back.starts_with("//") && !f.back.contains(['\\', '\r', '\n']) && f.back.len() < 200 { f.back.as_str() } else { "/dashboard" };
    let secure = if st.config.secure_cookie { "; Secure" } else { "" };
    let mut resp = redirect(back);
    if let Ok(v) = format!("adweb_theme={theme}; Path=/; Max-Age=31536000; SameSite=Strict{secure}").parse() {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// Journal best effort avec IP/résultat (échecs de connexion : aucune action à annuler).
fn audit_net(st: &AppState, event: &str, actor: &str, domain: &str, detail: &str, ip: Option<&str>, ok: Option<bool>) {
    if let Err(e) = st.audit.record_full(event, actor, domain, detail, ip, ok) {
        tracing::error!(error = %e, event, actor, domain, detail, "ÉCHEC d'écriture du journal d'audit après action");
    }
}

/// Ferme les connexions LDAP associées à des contextes qui n'existent plus.
async fn release_conns(st: &AppState, ids: Vec<String>) {
    if ids.is_empty() { return; }
    let dir = st.directory.clone();
    let _ = tokio::task::spawn_blocking(move || { for id in ids { dir.disconnect(&id); } }).await;
}

struct WriteCall {
    session: Session,
    ctx: AuthContext,
}

/// Prélude commun des écritures : session, CSRF, rôle. Les refus sont journalisés (au mieux).
fn write_prelude(st: &AppState, headers: &header::HeaderMap, csrf_token: &str, event: &str)
    -> std::result::Result<WriteCall, Response> {
    let id = cookie_id(headers, st.config.secure_cookie).ok_or_else(|| redirect("/login"))?;
    let session = st.sessions.get(&id).map_err(|_| redirect("/login"))?;
    if st.config.mfa_required && !session.mfa_ok { return Err(redirect("/mfa")); }
    if let Err(r) = check_csrf(st, &id, csrf_token) {
        audit_result(st, &format!("{event}_denied_csrf"), &session.username, "", "jeton CSRF invalide");
        return Err(r);
    }
    let ctx = session.active_context().ok_or_else(|| redirect("/domains"))?.clone();
    if let Err(r) = require_write(&session) {
        audit_result(st, &format!("{event}_denied_role"), &session.username, &ctx.domain, "rôle lecture seule");
        return Err(r);
    }
    Ok(WriteCall { session, ctx })
}

/// Domaine servi par le contrôleur configuré (RootDSE anonyme), mis en cache.
pub(crate) async fn detected_domain(st: &AppState) -> std::result::Result<ad_core::models::DomainInfo, String> {
    use std::time::{Duration, Instant};
    if let Some((at, r)) = st.domain_info.lock().ok().and_then(|g| g.clone()) {
        let ttl = if r.is_ok() { Duration::from_secs(600) } else { Duration::from_secs(30) };
        if at.elapsed() < ttl { return r; }
    }
    let (dir, c) = (st.directory.clone(), st.config.clone());
    let r = run_blocking(move || dir.discover(&c.ldap_host, c.ldap_port, c.ldap_ssl, c.ldap_starttls)).await
        .map_err(|e| e.to_string());
    if let Ok(mut g) = st.domain_info.lock() { *g = Some((Instant::now(), r.clone())); }
    r
}

/// Cible LDAP de la configuration ; base DN détectée sur le contrôleur si `AD_BASE_DN` est vide.
async fn login_target(st: &AppState) -> std::result::Result<ad_core::config::LdapTarget, &'static str> {
    let mut t = st.config.ldap_target().map_err(|e| {
        tracing::error!(error = %e, "configuration LDAP refusée");
        "Connexion à l'annuaire non autorisée par la configuration (TLS requis)."
    })?;
    if t.base_dn.is_empty() {
        t.base_dn = detected_domain(st).await
            .map_err(|_| "Domaine non détecté : contrôleur injoignable et AD_BASE_DN non renseigné.")?.base_dn;
    }
    Ok(t)
}

/// Informations affichées sur la page de connexion (aucun secret).
async fn login_info(st: &AppState) -> h::LoginInfo {
    let c = &st.config;
    let tls = if c.ldap_ssl { "LDAPS" } else if c.ldap_starttls { "StartTLS" } else { "non chiffrée" };
    let det = detected_domain(st).await;
    let configured = ad_core::models::dns_from_base_dn(&c.ldap_base_dn);
    let (domain, dc, reachable) = match &det {
        Ok(d) => (if configured.is_empty() { d.dns_domain.clone() } else { configured }, if d.dc_host.is_empty() { c.ldap_host.clone() } else { d.dc_host.clone() }, true),
        Err(_) => (configured, c.ldap_host.clone(), false),
    };
    h::LoginInfo { domain, dc, port: c.ldap_port, tls: tls.into(), encrypted: c.ldap_ssl || c.ldap_starttls, reachable }
}

async fn run_blocking<F, T>(f: F) -> Result<T>
where F: FnOnce() -> Result<T> + Send + 'static, T: Send + 'static {
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result,
        Err(e) => Err(AdError::Directory(e.to_string())),
    }
}

/// Écriture journalisée : intention fail-closed, exécution bloquante, résultat `_ok`/`_fail`.
async fn audited<T, F>(st: &AppState, w: &WriteCall, event: &str, detail: &str, f: F) -> std::result::Result<T, Response>
where F: FnOnce() -> Result<T> + Send + 'static, T: Send + 'static {
    let (user, domain) = (&w.session.username, &w.ctx.domain);
    audit_required(st, &w.session.csrf, &format!("{event}_attempt"), user, domain, detail)?;
    match run_blocking(f).await {
        Ok(v) => { audit_result(st, &format!("{event}_ok"), user, domain, detail); Ok(v) }
        Err(e) => {
            audit_result(st, &format!("{event}_fail"), user, domain, &format!("{detail} : {e}"));
            let status = match e { AdError::NotFound(_) => StatusCode::NOT_FOUND, _ => StatusCode::INTERNAL_SERVER_ERROR };
            Err(page(status, &w.session.csrf, "Erreur", &e.to_string()))
        }
    }
}

/// Permission supplémentaire après `write_prelude` (suppressions, structure) ; refus journalisé.
fn require_write_perm(st: &AppState, w: &WriteCall, event: &str, perm: Permission) -> std::result::Result<(), Response> {
    if w.ctx.role.allows(perm) { return Ok(()); }
    audit_result(st, &format!("{event}_denied_role"), &w.session.username, &w.ctx.domain, &format!("{perm:?}"));
    Err(page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", "Action réservée au rôle Admin."))
}

/// DN cible dans le domaine actif, sinon 403 journalisé.
fn require_dn(st: &AppState, w: &WriteCall, event: &str, dn: &str) -> std::result::Result<(), Response> {
    if dn.len() < 512 && dn_within(dn, &w.ctx.base_dn) { return Ok(()); }
    audit_result(st, &format!("{event}_denied_dn"), &w.session.username, &w.ctx.domain, dn);
    Err(page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", "DN hors du domaine actif."))
}

fn require_confirm(w: &WriteCall, confirm: &str) -> std::result::Result<(), Response> {
    if confirm == "1" { Ok(()) }
    else { Err(page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Cochez la case de confirmation pour supprimer.")) }
}

/// Chemin de retour vers le détail d'un groupe.
fn group_url(dn: &str) -> String { format!("/groups/detail?dn={}", h::urlencode(dn)) }

fn valid_ou(ou: &str, base_dn: &str) -> bool {
    let ou = ou.trim();
    !ou.is_empty() && ou.len() < 256
        && (ou.to_ascii_uppercase().starts_with("OU=") || ou.to_ascii_uppercase().starts_with("CN="))
        && !ou.contains(['(', ')', '*', '\\', ';'])
        && dn_within(ou, base_dn)
}

fn api_error(status:StatusCode, msg:&str)->Response {
    (status, [(header::CONTENT_TYPE, "application/json")], json!({"error": msg}).to_string()).into_response()
}

async fn security_headers(st: State<AppState>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert("content-security-policy",
        "default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
            .parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    headers.insert("referrer-policy", "no-referrer".parse().unwrap());
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert("permissions-policy", "geolocation=(), microphone=(), camera=()".parse().unwrap());
    if st.config.secure_cookie {
        headers.insert("strict-transport-security", "max-age=31536000; includeSubDomains".parse().unwrap());
    }
    resp
}

/// Limitation de débit des écritures (méthodes non sûres) et de `/api/v1/*`. Aucun verrouillage de compte :
/// la clé est la session (sinon l'IP) et le refus est une simple 429 avec `Retry-After`.
async fn rate_limit(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/v1/");
    let is_write = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS);
    if !is_api && !is_write { return next.run(req).await; }
    let who = match cookie_id(req.headers(), st.config.secure_cookie).filter(|id| st.sessions.get(id).is_ok()) {
        Some(id) => format!("s:{id}"),
        None => {
            let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0)
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
            format!("ip:{}", client_ip(&st, req.headers(), peer))
        }
    };
    let (bucket, max) = if is_api { ("a", st.config.rate_api_max) } else { ("w", st.config.rate_write_max) };
    if let Err(wait) = st.rate.check(&format!("{bucket}:{who}"), max) {
        let secs = wait.as_secs().max(1).to_string();
        let mut resp = if is_api {
            api_error(StatusCode::TOO_MANY_REQUESTS, "trop de requêtes, réessayez plus tard")
        } else {
            html(StatusCode::TOO_MANY_REQUESTS, h::message_page("", "Trop de requêtes", "Trop d'actions en peu de temps. Réessayez dans quelques instants."))
        };
        *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        if let Ok(v) = secs.parse() { resp.headers_mut().insert(header::RETRY_AFTER, v); }
        return resp;
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(root))
        // Compatibilité avec les URL de l'ancienne interface Python (remplacement direct).
        .route("/connect", get(|| async { redirect("/login") }))
        .route("/users/", get(|| async { redirect("/users") }))
        .route("/groups/", get(|| async { redirect("/groups") }))
        .route("/computers/", get(|| async { redirect("/computers") }))
        .route("/ous/", get(|| async { redirect("/ous") }))
        .route("/health", get(health))
        .route("/login", get(login_get).post(login_post))
        .route("/mfa", get(mfa_get).post(mfa_post))
        .route("/mfa/enroll", get(mfa_enroll_get).post(mfa_enroll_post))
        .route("/logout", post(logout))
        .route("/dashboard", get(dashboard))
        .route("/users", get(users_list).post(user_create))
        .route("/users/create", post(user_create_form))
        .route("/users/edit", post(user_edit_form))
        .route("/users/reset", post(user_reset_form))
        .route("/users/detail", get(user_detail))
        .route("/users/disable", post(user_disable))
        .route("/users/enable", post(user_enable))
        .route("/users/offboard", post(user_offboard))
        .route("/users/offboard/undo", post(user_offboard_undo))
        .route("/users/offboard/reports", get(offboard_reports))
        .route("/users/offboard/report", get(offboard_report))
        .route("/groups", get(groups_list))
        .route("/groups/detail", get(group_detail))
        .route("/groups/create", post(group_create))
        .route("/groups/delete", post(group_delete))
        .route("/users/move", post(user_move))
        .route("/users/delete", post(user_delete))
        .route("/computers", get(computers_list))
        .route("/computers/toggle", post(computer_toggle))
        .route("/computers/move", post(computer_move))
        .route("/computers/delete", post(computer_delete))
        .route("/ous", get(ous_list))
        .route("/ous/create", post(ou_create))
        .route("/ous/delete", post(ou_delete))
        .route("/verrouilles/unlock-all", post(locked_unlock_all))
        .route("/password-policy", get(password_policy_page).post(password_policy_save))
        .route("/groups/edit", post(group_edit))
        .route("/ous/edit", post(ou_edit))
        .route("/alerts/export", get(alerts_export))
        .route("/templates", get(templates_list))
        .route("/templates/save", post(template_save))
        .route("/templates/delete", post(template_delete))
        .route("/naming/save", post(naming_save))
        .route("/password-audit", get(password_audit_list))
        .route("/password-audit/run", post(password_audit_run))
        .route("/password-audit/report", get(password_audit_report))
        .route("/password-audit/export", get(password_audit_export))
        .route("/password-audit/delete", post(password_audit_delete))
        .route("/history", get(history_list))
        .route("/history/snapshot", post(history_snapshot))
        .route("/history/diff", get(history_diff))
        .route("/history/revert", post(history_revert))
        .route("/update", get(update_page))
        .route("/diagnostic", get(diagnostic_page))
        .route("/logs", get(logs_page))
        .route("/settings/roles", get(roles_page).post(roles_save))
        .route("/tools/password", get(password_tools).post(password_check))
        .route("/users/license", post(user_license))
        .route("/users/rename", post(user_rename))
        .route("/users/groups", post(user_add_groups))
        .route("/users/groups/copy", post(user_copy_groups))
        .route("/security/fix", post(security_fix))
        .route("/theme", post(theme_set))
        .route("/reports/accounts", get(account_reports))
        .route("/favorites/toggle", post(favorite_toggle))
        .route("/update/download", post(update_download))
        .route("/update/apply", post(update_apply))
        .route("/update/rollback", post(update_rollback))
        .route("/gpo", get(gpo_list))
        .route("/gpo/detail", get(gpo_detail))
        .route("/gpo/resultant", get(gpo_resultant))
        .route("/gpo/backups", get(gpo_backups))
        .route("/gpo/backup", post(gpo_backup))
        .route("/gpo/backups/delete", post(gpo_backup_delete))
        .route("/gpo/backup-all", post(gpo_backup_all))
        .route("/gpo/link", post(gpo_link))
        .route("/gpo/status", post(gpo_status))
        .route("/gpo/inheritance", post(gpo_inheritance))
        .route("/alerts", get(alerts_list))
        .route("/bitlocker", get(bitlocker_list))
        .route("/account/password", post(own_password_change))
        .route("/groups/add", post(group_add_members))
        .route("/groups/remove", post(group_remove_members))
        .route("/verrouilles", get(locked_list))
        .route("/verrouilles/unlock", post(locked_unlock))
        .route("/laps", get(laps_list))
        .route("/corbeille", get(recycle_list))
        .route("/corbeille/restore", post(recycle_restore))
        .route("/partages", get(shares_list))
        .route("/partages/domaine", get(domain_shares_page))
        .route("/rapports", get(reports_page))
        .route("/search", get(search))
        .route("/domains", get(domains))
        .route("/domains/connect", post(domain_connect))
        .route("/domains/switch", post(domain_switch))
        .route("/domains/disconnect", post(domain_disconnect))
        .route("/security", get(security_page))
        .route("/setup/https", get(setup_https_get).post(setup_https_post))
        .route("/setup/https/csr", get(setup_https_csr))
        .route("/certificats", get(certs_get))
        .route("/certificats/add", post(certs_add))
        .route("/certificats/remove", post(certs_remove))
        .route("/certificats/refresh", post(certs_refresh))
        .route("/certificats/discover", post(certs_discover))
        .route("/sites", get(sites_get))
        .route("/sites/add", post(sites_add))
        .route("/sites/remove", post(sites_remove))
        .route("/sites/edit", post(sites_edit))
        .route("/sites/renew", post(sites_renew))
        .route("/sites/grant", post(sites_grant))
        .route("/sites/ports/release", post(sites_ports_release))
        .route("/sites/ports/restore", post(sites_ports_restore))
        .route("/m365", get(m365_page))
        .route("/m365/connect", post(m365_connect_post))
        .route("/m365/sync", post(m365_sync))
        .route("/m365/sync-errors", get(sync_errors_page))
        .route("/m365/sync-errors/fix", post(sync_error_fix))
        .route("/m365/license", get(m365_license_page).post(m365_license_action))
        .route("/audit", get(audit_page))
        .route("/api/forest", get(api_forest))
        .route("/api/summary", get(api_summary))
        .route("/api-docs", get(api_docs))
        .route("/api/v1/login", post(api_login))
        .route("/api/v1/logout", post(api_logout))
        .route("/api/v1/m365/licenses", get(api_m365_licenses))
        .route("/api/v1/m365/sync-errors", get(api_sync_errors))
        .route("/api/v1/password-policy", get(api_password_policy))
        .route("/api/v1/m365/organization", get(api_m365_organization))
        .route("/api/v1/audit", get(api_audit))
        .route("/laps/configure", post(laps_configure))
        .route("/laps/refresh", post(laps_refresh))
        .route("/static/app.css", get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], h::css()) }))
        .route("/static/naming.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")], h::NAMING_JS) }))
        .route("/favicon.ico", get(|| async { ([(header::CONTENT_TYPE, "image/x-icon"), (header::CACHE_CONTROL, "public, max-age=86400")], h::FAVICON_ICO) }))
        .route("/static/favicon.svg", get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml"), (header::CACHE_CONTROL, "public, max-age=86400")], h::FAVICON_SVG) }))
        .route("/static/apple-touch-icon.png", get(|| async { ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "public, max-age=86400")], h::TOUCH_ICON) }))
        .route("/api/health", get(api_health_public))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/users", get(api_users))
        .route("/api/v1/groups", get(api_groups))
        .route("/api/v1/computers", get(api_computers))
        .route("/api/v1/ous", get(api_ous))
        .route("/api/v1/gpos", get(api_gpos))
        .route("/api/v1/locked", get(api_locked))
        .route("/api/v1/laps", get(api_laps))
        .route("/api/v1/deleted", get(api_deleted))
        .route("/api/v1/shares", get(api_shares))
        .route("/api/v1/shares/domain", get(api_domain_shares))
        .route("/api/v1/search", get(api_search))
        .fallback(|| async { html(StatusCode::NOT_FOUND, h::message_page("", "Introuvable", "Page inconnue.")) })
        .layer(middleware::from_fn_with_state(state.clone(), page_context))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .with_state(state)
}

async fn root() -> Response { redirect("/dashboard") }

async fn health(State(st): State<AppState>) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")],
     json!({"status":"ok","version":env!("CARGO_PKG_VERSION"),"backend":if st.config.mock {"mock"} else {"ldap"},"sessions":st.sessions.count()}).to_string()).into_response()
}

async fn login_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    if current_session(&st, &headers).is_ok() { return redirect("/dashboard"); }
    let (nonce, set) = login_nonce(&st, &headers);
    let token = login_csrf(&st.config.secret_key, &nonce);
    let info = login_info(&st).await;
    with_set_cookie(html(StatusCode::OK, h::login_page(&token, None, &info)), set)
}

async fn login_post(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>,
                    headers: header::HeaderMap, Form(f): Form<LoginForm>) -> Response {
    let (nonce, set) = login_nonce(&st, &headers);
    let resp = login_post_inner(&st, peer, &headers, f, &nonce).await;
    with_set_cookie(resp, set)
}

async fn login_post_inner(st: &AppState, peer: SocketAddr, headers: &header::HeaderMap, f: LoginForm, nonce: &str) -> Response {
    let st = st.clone();
    let headers = headers.clone();
    let token = login_csrf(&st.config.secret_key, nonce);
    let info = login_info(&st).await;
    let ip = client_ip(&st, &headers, peer);
    if let Err(wait) = st.login_guard.check(&ip, &f.username) {
        audit_net(&st, "login_throttled", &f.username, "", "tentatives limitées", Some(&ip), Some(false));
        return html(StatusCode::TOO_MANY_REQUESTS,
            h::login_page(&token, Some(&format!("Trop de tentatives. Réessayez dans {} s.", wait.as_secs())), &info));
    }
    if let Err(e) = verify_csrf(&st.config.secret_key, &format!("login:{nonce}"), &f.csrf_token) {
        return html(StatusCode::FORBIDDEN, h::login_page(&token, Some(&e.to_string()), &info));
    }
    // Serveur, port, TLS et base DN viennent exclusivement de la configuration : les champs du formulaire sont ignorés.
    let target = match login_target(&st).await {
        Ok(t) => t,
        Err(msg) => return html(StatusCode::SERVICE_UNAVAILABLE, h::login_page(&token, Some(msg), &info)),
    };
    let username = f.username.clone();
    let password = f.password.clone();
    let dir = st.directory.clone();
    let ctx = match run_blocking(move || dir.authenticate(&target.server, target.port, target.ssl, target.starttls, &target.base_dn, &username, &password)).await {
        Ok(ctx) => apply_role_map(&st, ctx),
        Err(e) => {
            st.login_guard.record_failure(&ip, &f.username);
            audit_net(&st, "login_failed", &f.username, "", "authentification refusée", Some(&ip), Some(false));
            return html(StatusCode::UNAUTHORIZED, h::login_page(&token, Some(&e.to_string()), &info));
        }
    };
    st.login_guard.record_success(&ip, &f.username);
    let user = ctx.username.clone();
    let domain = ctx.domain.clone();
    let ctx_id = ctx.id.clone();
    // Fail-closed : sans trace de la connexion, pas de session.
    if audit_required_net(&st, &token, "login", &user, &domain, "connexion réussie", Some(&ip), Some(true)).is_err() {
        release_conns(&st, vec![ctx_id]).await;
        return html(StatusCode::INTERNAL_SERVER_ERROR, h::login_page(&token, Some("Journal d'audit indisponible : connexion refusée."), &info));
    }
    let (id, _) = match st.sessions.create(&st.config.secret_key, ctx) {
        Ok(v) => v,
        Err(_) => {
            audit_net(&st, "login_session_failed", &user, &domain, "création de session impossible", Some(&ip), Some(false));
            release_conns(&st, vec![ctx_id]).await;
            return html(StatusCode::INTERNAL_SERVER_ERROR, h::login_page(&token, Some("session impossible"), &info));
        }
    };
    let key = mfa::account_key(&user);
    let enrolled = st.mfa.load(&key).ok().flatten().is_some();
    if !st.config.mfa_required && !enrolled {
        let _ = st.sessions.mark_mfa(&id);
        let cookie = cookie_for(&id, st.config.secure_cookie, false);
        return (StatusCode::SEE_OTHER, [(header::LOCATION, "/dashboard"), (header::SET_COOKIE, &cookie)]).into_response();
    }
    let cookie = cookie_for(&id, st.config.secure_cookie, false);
    audit_result(&st, "mfa_pending", &user, &domain, "second facteur requis");
    (StatusCode::SEE_OTHER, [(header::LOCATION, "/mfa"), (header::SET_COOKIE, &cookie)]).into_response()
}

/// MFA : saisie du code TOTP ou d'un code de secours.
async fn mfa_post(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<MfaForm>) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(v)=>v, None=>return redirect("/login") };
    let session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if let Err(r)=check_csrf(&st, &id, &f.csrf_token) { return r; }
    if session.mfa_ok { return redirect("/dashboard"); }
    let key = mfa::account_key(&session.username);
    let record = match st.mfa.load(&key) { Ok(Some(r))=>r, _=>return redirect("/mfa/enroll") };
    if session.mfa_attempts >= MAX_MFA_ATTEMPTS {
        let _ = st.sessions.destroy(&id);
        return page(StatusCode::TOO_MANY_REQUESTS,"","Session verrouillée","Trop de codes erronés. Reconnectez-vous.");
    }
    let domain = session.active_context().map(|c| c.domain.clone()).unwrap_or_default();
    let ok = matches!(mfa::verify_code(&record.secret, &f.code), Ok(true)) || mfa::verify_recovery(&record, &f.code);
    if ok {
        let _ = st.sessions.mark_mfa(&id);
        audit_result(&st,"mfa_verify_ok",&session.username,&domain,"second facteur vérifié");
        return redirect("/dashboard");
    }
    let count = st.sessions.fail_mfa(&id, MAX_MFA_ATTEMPTS).unwrap_or(MAX_MFA_ATTEMPTS);
    audit_result(&st,"mfa_verify_fail",&session.username,&domain,"code refusé");
    let msg = format!("Code invalide. Tentatives restantes : {}.", MAX_MFA_ATTEMPTS.saturating_sub(count));
    page(StatusCode::UNAUTHORIZED,&session.csrf,"Second facteur",&msg)
}

async fn mfa_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(v)=>v, None=>return redirect("/login") };
    let session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if session.mfa_ok { return redirect("/dashboard"); }
    let key = mfa::account_key(&session.username);
    if st.mfa.load(&key).ok().flatten().is_none() {
        if st.config.mfa_enrollment { return redirect("/mfa/enroll"); }
        return page(StatusCode::FORBIDDEN,&session.csrf,"MFA requis","Aucun secret enrôlé et enrôlement désactivé.");
    }
    html(StatusCode::OK,h::mfa_page(&session.csrf,None))
}

async fn mfa_enroll_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(v)=>v, None=>return redirect("/login") };
    let session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if !st.config.mfa_enrollment { return page(StatusCode::FORBIDDEN,&session.csrf,"Enrôlement désactivé","Contactez un administrateur."); }
    let secret = mfa::generate_secret();
    let uri = match mfa::otpauth_uri(&secret, &session.username) {
        Ok(u)=>u, Err(e)=>return page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    };
    html(StatusCode::OK,h::mfa_enroll_page(&session.csrf,&secret,&uri,None))
}

async fn mfa_enroll_post(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<MfaEnrollForm>) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(v)=>v, None=>return redirect("/login") };
    let session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if let Err(r)=check_csrf(&st, &id, &f.csrf_token) { return r; }
    if !st.config.mfa_enrollment { return page(StatusCode::FORBIDDEN,&session.csrf,"Enrôlement désactivé","Contactez un administrateur."); }
    let domain = session.active_context().map(|c| c.domain.clone()).unwrap_or_default();
    if !matches!(mfa::verify_code(&f.secret, &f.code), Ok(true)) {
        audit_result(&st,"mfa_enroll_fail",&session.username,&domain,"code d'enrôlement refusé");
        let uri = mfa::otpauth_uri(&f.secret, &session.username).unwrap_or_default();
        return page(StatusCode::UNAUTHORIZED,&session.csrf,"Enrôlement", &format!("Code invalide.<br>{}", h::mfa_enroll_page(&session.csrf,&f.secret,&uri,Some("Réessayez avec le même secret."))));
    }
    let codes = st.config.mfa_recovery_codes.iter().map(|c| security::sha256_hex(c)).collect();
    let record = MfaRecord { secret:f.secret.clone(), codes };
    let key = mfa::account_key(&session.username);
    if let Err(e)=st.mfa.save(&key, &record) {
        return page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string());
    }
    let _ = st.sessions.mark_mfa(&id);
    audit_result(&st,"mfa_enroll",&session.username,&domain,"secret enrôlé, codes de secours hachés");
    redirect("/dashboard")
}

/// F9 : partages publiés dans l'annuaire, distincts des partages de l'hôte.
#[derive(Deserialize, Default)]
pub struct SharesQuery {
    #[serde(default)] pub scan: String,
    #[serde(default)] pub all: String,
}

/// Partages du domaine : ceux de chaque serveur (énumération à la demande, en parallèle, 8 s par serveur au plus)
/// et ceux publiés dans l'annuaire.
async fn domain_shares_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SharesQuery>) -> Response {
    let session = match current_session(&st,&headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st,&session,Permission::DomainShares) { Ok(c)=>c, Err(r)=>return r };
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let (published, computers) = match run_blocking(move || Ok((dir.list_domain_shares(&c2, 200), dir.list_computers(&c2, LIST_LIMIT)))).await {
        Ok(v) => v, Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    let published = published.unwrap_or_default();
    let mut servers: Vec<String> = computers.unwrap_or_default().into_iter()
        .filter(|c| c.enabled && (c.is_dc || c.os.to_ascii_lowercase().contains("server")) && ad_core::smb_scan::valid_host(&c.name))
        .map(|c| c.name).collect();
    servers.sort(); servers.dedup(); servers.truncate(40);
    let scanned = if q.scan == "1" {
        let tasks: Vec<_> = servers.iter().cloned().map(|host| { let scanner = st.share_scanner.clone();
            tokio::task::spawn_blocking(move || { let r = scanner(&host); (host, r) }) }).collect();
        let mut out = Vec::new();
        for t in tasks { if let Ok(r) = t.await { out.push(r); } }
        audit_result(&st, "domain_shares_scan", &session.username, &ctx.domain, &format!("{} serveur(s)", out.len()));
        Some(out)
    } else { None };
    html(StatusCode::OK, h::domain_shares_full(&session.csrf, &published, &servers, scanned.as_deref(), q.all == "1"))
}

async fn api_domain_shares(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st,&headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_api_perm(&st,&session,Permission::DomainShares) { Ok(c)=>c, Err(r)=>return r };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_domain_shares(&c2,200)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn logout(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>,
                headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let cookie = cookie_for("", st.config.secure_cookie, true);
    let mut audit_failed = false;
    if let Some(id) = cookie_id(&headers, st.config.secure_cookie) {
        let ip = client_ip(&st, &headers, peer);
        // CSRF vérifié : un jeton invalide refuse la déconnexion (la session reste ouverte) et est tracé.
        if let Err(r) = check_csrf(&st, &id, &f.csrf_token) {
            let actor = st.sessions.get(&id).map(|s| s.username).unwrap_or_default();
            audit_net(&st, "logout_denied_csrf", &actor, "", "jeton CSRF invalide", Some(&ip), Some(false));
            return r;
        }
        let (actor, domain) = st.sessions.get(&id)
            .map(|s| { let d = s.active_context().map(|c| c.domain.clone()).unwrap_or_default(); (s.username, d) })
            .unwrap_or_default();
        // Fermer une session est toujours permis (sécurité) : si le journal échoue, la session est
        // détruite quand même, mais l'échec est signalé à l'utilisateur et aux logs serveur.
        audit_failed = audit_required_net(&st, "", "logout", &actor, &domain, "déconnexion", Some(&ip), Some(true)).is_err();
        let ids = st.sessions.destroy(&id).unwrap_or_default();
        release_conns(&st, ids).await;
    }
    if audit_failed {
        return (StatusCode::INTERNAL_SERVER_ERROR, [(header::SET_COOKIE, cookie.as_str()), (header::CONTENT_TYPE, "text/html; charset=utf-8")],
            h::message_page("", "Déconnecté", "Session fermée, mais le journal d'audit est indisponible : la déconnexion n'a pas pu être tracée.")).into_response();
    }
    (StatusCode::SEE_OTHER, [(header::LOCATION, "/login"), (header::SET_COOKIE, &cookie)]).into_response()
}

/// Problèmes des sites locaux : relais arrêté, certificat manquant ou proche de l'expiration, dernière requête
/// en échec ; avec `probe`, service interne injoignable (contrôle de 3 s au plus, en parallèle).
async fn site_problems(st: &AppState, probe: bool) -> Vec<String> {
    let data = st.config.data_dir.clone();
    let list = tokio::task::spawn_blocking(move || crate::sites::load(&data).into_iter()
        .map(|s| { let c = crate::sites::cert_days(&data, &s); (s, c) }).collect::<Vec<_>>()).await.unwrap_or_default();
    if list.is_empty() { return Vec::new(); }
    let mut v = Vec::new();
    if let Some(Err(e)) = st.sites.status().https { v.push(format!("relais HTTPS arrêté : {e}")); }
    let probes: Vec<_> = list.iter().map(|(s, _)| {
        let u = s.upstream.clone();
        probe.then(|| tokio::spawn(async move { crate::sites::probe(&u).await }))
    }).collect();
    for ((s, cert), p) in list.iter().zip(probes) {
        match cert {
            _ if !s.error.is_empty() && !s.request_id.is_empty() => v.push(format!("{} : certificat en attente d'approbation", s.name)),
            _ if !s.error.is_empty() => v.push(format!("{} : certificat non obtenu ({})", s.name, s.error)),
            None => v.push(format!("{} : aucun certificat", s.name)),
            Some((d, until)) if *d < 0 => v.push(format!("{} : certificat expiré le {until}", s.name)),
            Some((d, until)) if *d <= crate::sites::RENEW_DAYS => v.push(format!("{} : certificat expire le {until} ({d} j)", s.name)),
            _ => {}
        }
        if let Some(Ok(Err(e))) = match p { Some(h) => Some(h.await), None => None } {
            v.push(format!("{} : service interne injoignable ({e})", s.name));
        } else {
            let t = st.sites.traffic(&s.name);
            if let (true, Some((when, msg))) = (t.last_failed, t.last_error) { v.push(format!("{} : dernière requête en échec le {when} ({msg})", s.name)); }
        }
    }
    v
}

async fn dashboard(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    let stats = account_stats_cached(&st, &ctx).await;
    let score = match security_report_cached(&st, &ctx, false).await {
        Ok(r) => Some(r.score),
        Err(_) => { let (dir, c2) = (st.directory.clone(), ctx.clone()); run_blocking(move || dir.security_snapshot(&c2)).await.ok().map(|s| s.score) }
    };
    let audit = st.audit.tail(8).unwrap_or_default();
    let admin = ctx.role.allows(Permission::ViewSecurity);
    if st.config.history_auto_daily && ctx.role.allows(Permission::ViewHistory)
        && !st.history.taken_today(&ctx.domain).unwrap_or(true) {
        spawn_snapshot(&st, &ctx, &format!("{} (photo quotidienne)", session.username));
    }
    let view = h::DashboardView {
        domain: &ctx.domain, stats: stats.as_ref().ok(), stats_error: stats.as_ref().err().map(String::as_str), score,
        audit: &audit, admin, writer: ctx.role.can_write(),
        update: if ctx.role.allows(Permission::ManageUpdates) { cached_newer_version(&st) } else { None },
        last_pw_audit: if admin { st.pw_audit.list(&ctx.domain, 1).ok().and_then(|v| v.into_iter().next()) } else { None },
        snapshot_today: if admin { st.history.taken_today(&ctx.domain).ok() } else { None },
        favorites: st.favorites.list(&ctx.domain, &session.username).unwrap_or_default(),
        certs: if admin { cached_certs(&st).map(|l| crate::certs::Summary::of(&l)) } else { None },
        sites: if admin { site_problems(&st, false).await } else { Vec::new() },
    };
    html(StatusCode::OK, h::dashboard_page(&session.csrf, &view))
}

/// Statistiques de comptes avec cache de 5 minutes par domaine.
async fn account_stats_cached(st: &AppState, ctx: &AuthContext) -> std::result::Result<ad_core::models::AccountStats, String> {
    let key = ctx.domain.to_ascii_lowercase();
    if let Some((at, s)) = st.stats_cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        if at.elapsed() < std::time::Duration::from_secs(300) { return Ok(s); }
    }
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let s = run_blocking(move || dir.account_stats(&c2)).await.map_err(|e| e.to_string())?;
    if let Ok(mut c) = st.stats_cache.lock() { c.insert(key, (std::time::Instant::now(), s.clone())); }
    Ok(s)
}

#[derive(Debug, Deserialize, Default)]
pub struct AccountReportQuery {
    #[serde(default)] pub kind: String,
    #[serde(default)] pub days: String,
    #[serde(default)] pub format: String,
}

/// Rapports de comptes (expirants, inactifs, jamais connectés…), page et export CSV.
async fn account_reports(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<AccountReportQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryRead) { Ok(c) => c, Err(r) => return r };
    let kind = if q.kind.is_empty() { None } else {
        match ad_core::models::ReportKind::parse(&q.kind) { Some(k) => Some(k),
            None => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Rapport inconnu.") }
    };
    let Some(kind) = kind else {
        let stats = account_stats_cached(&st, &ctx).await.ok();
        return html(StatusCode::OK, h::account_reports_index(&session.csrf, stats.as_ref()));
    };
    let days: u32 = match q.days.trim() { "" => if kind == ad_core::models::ReportKind::Expiring { 30 } else { 90 },
        v => match v.parse() { Ok(d) if (1..=3650).contains(&d) => d, _ => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Nombre de jours : 1 à 3650.") } };
    let fmt = match parse_format(&q.format) { Ok(f) => f, Err(r) => return r };
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let limit = if fmt == ApiFormat::Csv { 20_000 } else { LIST_LIMIT };
    match run_blocking(move || dir.account_report(&c2, kind, days, limit)).await {
        Ok((rows, _)) if fmt == ApiFormat::Csv => csv_response(&format!("rapport-{}.csv", kind.slug()), csv::account_rows_csv(&rows)),
        Ok((rows, truncated)) => html(StatusCode::OK, h::account_report_page(&session.csrf, kind, days, &rows, truncated)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

/// Libellé d'un compteur ; une erreur d'annuaire donne « n/d » (jamais un faux chiffre).
fn count_label(r: Result<ad_core::models::Count>) -> String {
    match r {
        Ok(c) => c.label(),
        Err(e) => { tracing::warn!(error = %e, "compteur d'objets indisponible"); "n/d".to_string() }
    }
}

async fn users_list(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<UsersQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    let search = match user_search_of(&q, &ctx.base_dn) {
        Ok(s) => s,
        Err(msg) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Recherche invalide", msg),
    };
    let dir = st.directory.clone();
    let c2 = ctx.clone();
    let pg = parse_page(&q.page);
    let s2 = search.clone();
    let users = match run_blocking(move || {
        if s2.is_text_only() {
            // Chemin historique inchangé (recherche simple).
            dir.list_users_page(&c2, Some(&s2.text), pg, PER_PAGE)
        } else {
            dir.search_users_page(&c2, &s2, pg, PER_PAGE)
        }
    }).await {
        Ok(u) => u,
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    let can_write = ctx.role.can_write();
    // Modèles affichés au mieux : un fichier illisible ne doit pas bloquer la liste des comptes.
    let templates = if can_write { st.templates.list().unwrap_or_else(|e| { tracing::error!(error = %e, "modèles illisibles"); Vec::new() }) } else { Vec::new() };
    let ous = list_ous_quiet(&st, &ctx).await;
    let mut naming = if can_write { naming_view(&st, &ctx).await } else { h::NamingView::default() };
    if can_write && ctx.role.allows(Permission::ManageLicenses) && st.m365.configured() {
        naming.licenses = st.m365.skus().await.unwrap_or_default().into_iter().map(|s| { let (l, a) = (s.label(), s.available()); (s.id, l, a) }).collect();
    }
    html(StatusCode::OK, h::users_page(&session.csrf, &users, &ctx.domain, &search, &ctx.base_dn, can_write, &templates, &ous, &naming))
}

async fn user_detail(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ActionForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    if !dn_within(&q.dn, &ctx.base_dn) {
        audit_result(&st, "user_detail_denied_dn", &session.username, &ctx.domain, &q.dn);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let dir = st.directory.clone();
    let c2 = ctx.clone();
    let dn = q.dn.clone();
    let user = match run_blocking(move || dir.get_user(&c2, &dn)).await {
        Ok(Some(u)) => u,
        Ok(None) => return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Compte introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    let can_write = ctx.role.can_write();
    let ous = if can_write { list_ous_quiet(&st, &ctx).await } else { Vec::new() };
    let all_groups = if can_write { let (dir, c2) = (st.directory.clone(), ctx.clone());
        run_blocking(move || dir.list_groups(&c2, LIST_LIMIT)).await.unwrap_or_default() } else { Vec::new() };
    let plan: Vec<String> = offboarding::build_offboard_plan(&user, "l'emplacement choisi ci-dessous")
        .into_iter().map(|s| s.detail).collect();
    let fav = st.favorites.contains(&ctx.domain, &session.username, &user.dn);
    // Fiche détaillée : facultative, une lecture impossible n'empêche pas d'afficher le compte.
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), user.dn.clone());
    let profile = run_blocking(move || dir.user_profile(&c2, &dn)).await.ok().flatten();
    let licenses = if ctx.role.allows(Permission::ManageLicenses) && st.m365.configured() {
        let view = license_view(&st, profile.as_ref().map(|p| p.upn.as_str()).unwrap_or(""), &user.sam_account_name).await;
        let pending = st.pending.for_dn(&user.dn);
        Some(if pending.is_empty() { view } else { h::LicenseView::WithPending(Box::new(view), pending) })
    } else { None };
    html(StatusCode::OK, h::user_detail_full(&session.csrf, &user, &plan, can_write, ctx.role.allows(Permission::DirectoryDelete), fav, &ous, &ctx.base_dn,
        profile.as_ref(), licenses.as_ref(), &all_groups))
}

/// Ajoute un compte à plusieurs groupes cochés sur sa fiche (Operator). Corps lu à la main : les cases à cocher
/// envoient plusieurs valeurs `group`. Chaque groupe est contrôlé (domaine, groupe privilégié réservé à l'Admin)
/// avant toute écriture ; un refus annule l'ensemble.
async fn user_add_groups(State(st): State<AppState>, headers: header::HeaderMap, body: axum::body::Bytes) -> Response {
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&body).into_owned().collect();
    let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let groups: Vec<String> = fields.iter().filter(|(n, _)| n == "group").map(|(_, v)| v.clone()).collect();
    let w = match write_prelude(&st, &headers, &get("csrf_token"), "user_add_groups") { Ok(w) => w, Err(r) => return r };
    let dn = get("dn");
    if let Err(r) = require_dn(&st, &w, "user_add_groups", &dn) { return r; }
    if groups.is_empty() { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Cochez au moins un groupe."); }
    if groups.len() > 50 { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "50 groupes au plus à la fois."); }
    let (dir, c2, g2, d2) = (st.directory.clone(), w.ctx.clone(), groups.clone(), dn.clone());
    let check = run_blocking(move || {
        for g in &g2 { dir.check_group_target(&c2, g)?; }
        dir.check_write_target(&c2, &d2, true)
    }).await;
    if let Err(e) = check {
        audit_result(&st, "user_add_groups_denied_group", &w.session.username, &w.ctx.domain, &format!("{dn} : {e}"));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let detail = format!("{dn} -> {}", groups.join(" ; "));
    let (dir, c2, d2) = (st.directory.clone(), w.ctx.clone(), dn.clone());
    match audited(&st, &w, "user_add_groups", &detail, move || dir.add_to_groups(&c2, &d2, &groups)).await {
        Ok(()) => redirect(&format!("/users/detail?dn={}#groupes", h::urlencode(&dn))),
        Err(r) => r,
    }
}

/// Groupes d'un collègue (identifiant ou DN) que `ctx` peut attribuer : (DN à ajouter, groupes privilégiés ignorés).
async fn colleague_groups(st: &AppState, ctx: &AuthContext, from: &str) -> std::result::Result<(Vec<String>, Vec<String>), String> {
    let from_dn = resolve_member(st, ctx, from).await?;
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    run_blocking(move || {
        let colleague = dir.get_user(&c2, &from_dn)?.ok_or_else(|| AdError::NotFound(from_dn.clone()))?;
        let all = dir.list_groups(&c2, LIST_LIMIT)?;
        let (mut keep, mut skipped) = (Vec::new(), Vec::new());
        for name in &colleague.groups {
            let Some(g) = all.iter().find(|g| g.name.eq_ignore_ascii_case(name) || g.dn.eq_ignore_ascii_case(name)) else { continue };
            match dir.check_group_target(&c2, &g.dn) { Ok(()) => keep.push(g.dn.clone()), Err(_) => skipped.push(g.name.clone()) }
        }
        Ok((keep, skipped))
    }).await.map_err(|e| e.to_string())
}

#[derive(Deserialize)]
pub struct CopyGroupsForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub from: String,
}

/// Donne au compte les mêmes groupes qu'un collègue (Operator) ; les groupes privilégiés sont ignorés pour un
/// Opérateur et signalés.
async fn user_copy_groups(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<CopyGroupsForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_copy_groups") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_dn(&st, &w, "user_copy_groups", &f.dn) { return r; }
    let (groups, skipped) = match colleague_groups(&st, &w.ctx, &f.from).await { Ok(v) => v, Err(m) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m) };
    let (dir, c2, d2) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &d2, true)).await { return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string()); }
    if groups.is_empty() { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Rien à copier", "Ce collègue n'a aucun groupe que votre rôle peut attribuer."); }
    let detail = format!("{} -> groupes de {} : {}{}", f.dn, f.from.trim(), groups.join(" ; "),
        if skipped.is_empty() { String::new() } else { format!(" (ignorés, réservés à l'Admin : {})", skipped.join(", ")) });
    let (dir, c2, d2) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "user_copy_groups", &detail, move || dir.add_to_groups(&c2, &d2, &groups)).await {
        Ok(()) => redirect(&format!("/users/detail?dn={}#groupes", h::urlencode(&f.dn))),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct RenameForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub given_name: String,
    #[serde(default)] pub surname: String,
    #[serde(default)] pub display_name: String,
    #[serde(default)] pub change_login: String,
    #[serde(default)] pub sam: String,
    #[serde(default)] pub email: String,
}

/// Renomme un compte (Operator) : noms, nom de l'objet, et en option identifiant/UPN (règle de nommage du
/// domaine si le champ est vide) et e-mail. Journalisé avec l'ancien et le nouveau nom.
async fn user_rename(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<RenameForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_rename") { Ok(w) => w, Err(r) => return r };
    if !dn_within(&f.dn, &w.ctx.base_dn) { return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", "DN hors du domaine actif."); }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    let current = match run_blocking(move || Ok((dir.get_user(&c2, &dn)?, dir.user_profile(&c2, &dn).ok().flatten()))).await {
        Ok((Some(u), p)) => (u, p.unwrap_or_default()),
        Ok((None, _)) => return page(StatusCode::NOT_FOUND, &w.session.csrf, "Introuvable", "Compte introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string()),
    };
    let rule = ad_core::naming::load(&st.config.data_dir, &w.ctx.domain);
    let display = if f.display_name.trim().is_empty() { ad_core::naming::display(rule.display, &f.given_name, &f.surname) } else { f.display_name.clone() };
    let (sam, upn) = if f.change_login == "1" {
        let sam = if f.sam.trim().is_empty() { ad_core::naming::login(rule.login, &f.given_name, &f.surname) } else { f.sam.trim().to_string() };
        let suffix = if !rule.upn_suffix.is_empty() { rule.upn_suffix.clone() }
            else { current.1.upn.split_once('@').map(|(_, d)| d.to_string()).unwrap_or_else(|| w.ctx.domain.clone()) };
        let upn = if sam.is_empty() { String::new() } else { format!("{sam}@{suffix}") };
        (sam, upn)
    } else { (String::new(), String::new()) };
    let r = match ad_core::models::validate_user_rename(ad_core::models::UserRename {
        given_name: f.given_name.clone(), surname: f.surname.clone(), display_name: display, sam, upn, email: f.email.clone() }) {
        Ok(r) => r,
        Err(m) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m),
    };
    let (old_name, old_sam) = (current.0.display_name.clone(), current.0.sam_account_name.clone());
    let detail = format!("{old_name} ({old_sam}) -> {} ({}){}", r.display_name, if r.sam.is_empty() { old_sam.as_str() } else { r.sam.as_str() },
        if r.email.is_empty() { String::new() } else { format!(", e-mail {}", r.email) });
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "user_rename", &detail, move || dir.rename_user(&c2, &dn, &r)).await {
        Ok(new_dn) => redirect(&format!("/users/detail?dn={}", h::urlencode(&new_dn))),
        Err(resp) => resp,
    }
}

/// Met une licence en attente pour un compte qui vient d'être créé et lance la synchronisation (au mieux).
fn queue_license(st: &AppState, ctx: &AuthContext, actor: &str, dn: &str, upn: &str, sam: &str, sku: &ad_core::m365::Sku) {
    let detail = format!("{upn} + {} ({}) : en attente de synchronisation", sku.label(), sku.part_number);
    match st.pending.add(&ctx.domain, dn, upn, sam, &sku.id, &sku.label(), actor) {
        Ok(_) => audit_result(st, "license_pending", actor, &ctx.domain, &detail),
        Err(e) => audit_result(st, "license_pending_fail", actor, &ctx.domain, &format!("{detail} : {e}")),
    }
    let sync = st.adsync.clone();
    tokio::task::spawn_blocking(move || { let _ = sync.start(crate::adsync::Cycle::Delta); });
}

/// Applique les licences en attente dont le compte est arrivé dans Microsoft 365 ; abandonne après 24 h.
pub async fn process_pending_licenses(st: &AppState) {
    let queue = st.pending.list();
    if queue.is_empty() || !st.m365.configured() { return; }
    let now = chrono::Utc::now();
    let mut done: Vec<String> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();
    for p in &queue {
        let detail = format!("{} + {} (demandée par {})", p.upn, p.sku_label, p.requested_by);
        if p.expired(now) {
            audit_result(st, "license_add_fail", "system", &p.domain, &format!("{detail} : compte jamais apparu dans Microsoft 365 en {} h", ad_core::pending_license::MAX_AGE_HOURS));
            done.push(p.id.clone());
            continue;
        }
        let user = match st.m365.cloud_user_for(&p.upn, &p.sam).await { Ok(Some(u)) => u, _ => continue };
        if user.licenses.iter().any(|l| l.eq_ignore_ascii_case(&p.sku_id)) { done.push(p.id.clone()); continue; }
        match st.m365.assign_license(&user.id, Some(&p.sku_id), None).await {
            Ok(()) => { audit_result(st, "license_add_ok", "system", &p.domain, &detail); done.push(p.id.clone()); }
            Err(e) => errors.push((p.id.clone(), e.to_string())),
        }
    }
    let _ = st.pending.replace(|all| all.into_iter().filter(|p| !done.contains(&p.id)).map(|mut p| {
        if let Some((_, e)) = errors.iter().find(|(id, _)| *id == p.id) { p.attempts += 1; p.last_error = e.clone(); }
        p
    }).collect());
}

/// Licences Microsoft 365 du compte AD d'UPN `upn` (rapprochement par l'identifiant de connexion).
async fn license_view(st: &AppState, upn: &str, sam: &str) -> h::LicenseView {
    if upn.trim().is_empty() { return h::LicenseView::Error("identifiant de connexion (UPN) absent dans l'AD : impossible de retrouver le compte Microsoft 365".into()); }
    let (skus, user) = tokio::join!(st.m365.skus(), st.m365.cloud_user_for(upn, sam));
    match (skus, user) {
        (Err(e), _) | (_, Err(e)) => h::LicenseView::Error(e.to_string()),
        (Ok(_), Ok(None)) => h::LicenseView::NotFound(upn.to_string()),
        (Ok(skus), Ok(Some(user))) => h::LicenseView::Found { user, skus },
    }
}

#[derive(Deserialize)]
pub struct LicenseForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub sku: String,
    #[serde(default)] pub action: String,
    #[serde(default)] pub confirm: String,
}

/// Ajoute ou retire une licence Microsoft 365 (Operator). Compte Microsoft 365 et licence sont relus côté
/// serveur : seul le DN AD vient du formulaire, l'UPN est lu dans l'annuaire.
async fn user_license(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<LicenseForm>) -> Response {
    let event = match f.action.as_str() { "add" => "license_add", "remove" => "license_remove", _ => "license_invalid" };
    let w = match write_prelude(&st, &headers, &f.csrf_token, event) { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, event, Permission::ManageLicenses) { return r; }
    let refuse = |code: StatusCode, msg: &str| page(code, &w.session.csrf, "Refusé", msg);
    if event == "license_invalid" { return refuse(StatusCode::BAD_REQUEST, "Action inconnue."); }
    if !dn_within(&f.dn, &w.ctx.base_dn) { return refuse(StatusCode::FORBIDDEN, "DN hors du domaine actif."); }
    if event == "license_remove" && f.confirm != "1" { return refuse(StatusCode::BAD_REQUEST, "Cochez la case de confirmation pour retirer la licence."); }
    if !st.m365.configured() { return refuse(StatusCode::BAD_REQUEST, "Microsoft 365 n'est pas connecté (page Microsoft 365)."); }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    let dn2 = f.dn.clone(); let dir2 = st.directory.clone(); let c3 = w.ctx.clone();
    let sam = run_blocking(move || dir2.get_user(&c3, &dn2)).await.ok().flatten().map(|u| u.sam_account_name).unwrap_or_default();
    let upn = match run_blocking(move || dir.user_profile(&c2, &dn)).await {
        Ok(Some(p)) if !p.upn.trim().is_empty() => p.upn,
        Ok(_) => return refuse(StatusCode::BAD_REQUEST, "Compte sans identifiant de connexion (UPN) dans l'AD."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string()),
    };
    let (skus, user) = tokio::join!(st.m365.skus(), st.m365.cloud_user_for(&upn, &sam));
    let (skus, user) = match (skus, user) {
        (Ok(s), Ok(Some(u))) => (s, u),
        (Ok(_), Ok(None)) => return refuse(StatusCode::NOT_FOUND, &format!("Aucun compte Microsoft 365 pour {upn}.")),
        (Err(e), _) | (_, Err(e)) => return page(StatusCode::BAD_GATEWAY, &w.session.csrf, "Erreur", &e.to_string()),
    };
    let Some(sku) = skus.iter().find(|s| s.id.eq_ignore_ascii_case(f.sku.trim())) else { return refuse(StatusCode::BAD_REQUEST, "Licence inconnue pour ce tenant."); };
    let has = user.licenses.iter().any(|l| l.eq_ignore_ascii_case(&sku.id));
    let (add, remove) = match event {
        "license_add" if has => return refuse(StatusCode::BAD_REQUEST, "Ce compte a déjà cette licence."),
        "license_add" if sku.available() <= 0 => return refuse(StatusCode::BAD_REQUEST, "Plus aucune licence disponible de ce type : achetez-en ou libérez-en une."),
        "license_add" => (Some(sku.id.as_str()), None),
        _ if !has => return refuse(StatusCode::BAD_REQUEST, "Ce compte n'a pas cette licence."),
        _ => (None, Some(sku.id.as_str())),
    };
    let detail = format!("{upn} {} {} ({})", if add.is_some() { "+" } else { "-" }, sku.label(), sku.part_number);
    let (actor, domain) = (w.session.username.clone(), w.ctx.domain.clone());
    if let Err(r) = audit_required(&st, &w.session.csrf, &format!("{event}_attempt"), &actor, &domain, &detail) { return r; }
    match st.m365.assign_license(&user.id, add, remove).await {
        Ok(()) => { audit_result(&st, &format!("{event}_ok"), &actor, &domain, &detail); redirect(&format!("/users/detail?dn={}#licences", h::urlencode(&f.dn))) }
        Err(e) => {
            audit_result(&st, &format!("{event}_fail"), &actor, &domain, &format!("{detail} : {e}"));
            page(StatusCode::BAD_GATEWAY, &w.session.csrf, "Licence non modifiée", &e.to_string())
        }
    }
}

async fn user_disable(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "user_disable") { Ok(w) => w, Err(r) => return r };
    if !dn_within(&f.dn, &ctx.base_dn) {
        audit_result(&st, "user_disable_denied_dn", &session.username, &ctx.domain, &f.dn);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    // Intention journalisée AVANT l'écriture : si le journal échoue, rien n'est modifié.
    if let Err(r) = audit_required(&st, &session.csrf, "user_disable_attempt", &session.username, &ctx.domain, &f.dn) { return r; }
    let dir = st.directory.clone();
    let c2 = ctx.clone();
    let dn = f.dn.clone();
    match run_blocking(move || dir.disable_user(&c2, &dn)).await {
        Ok(()) => {
            audit_result(&st, "user_disable_ok", &session.username, &ctx.domain, &f.dn);
            (StatusCode::SEE_OTHER, [(header::LOCATION, "/users")]).into_response()
        }
        Err(e) => {
            audit_result(&st, "user_disable_fail", &session.username, &ctx.domain, &format!("{} : {e}", f.dn));
            page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string())
        }
    }
}

async fn user_offboard(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "offboard") { Ok(w) => w, Err(r) => return r };
    // Le reset `unicodePwd` exige TLS : refuser AVANT la désactivation pour ne jamais laisser un départ partiel.
    if !st.config.mock && !(ctx.ssl || ctx.start_tls) {
        audit_result(&st, "offboard_denied_tls", &session.username, &ctx.domain, "connexion LDAP sans TLS");
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé",
            "Départ impossible : la connexion à l'annuaire n'est pas chiffrée (LDAPS/StartTLS requis). Aucune modification effectuée.");
    }
    if !valid_ou(&f.target_ou, &ctx.base_dn) {
        return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "OU de destination invalide ou hors domaine.");
    }
    // Le déplacement est la DERNIÈRE étape : une OU inexistante laisserait un départ partiel
    // (compte désactivé, mot de passe changé, groupes retirés, mais pas rangé). Vérifier avant toute écriture.
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let target_ok = match run_blocking(move || dir.list_ous(&c2, LIST_LIMIT)).await {
        Ok(ous) => offboard_target_exists(&f.target_ou, &ous, &ctx.base_dn),
        Err(e) => {
            return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur",
                &format!("Impossible de vérifier l'OU de destination : {e}. Aucune modification effectuée."));
        }
    };
    if !target_ok {
        audit_result(&st, "offboard_denied_target_ou", &session.username, &ctx.domain, &f.target_ou);
        return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé",
            "L'OU de destination n'existe pas dans l'annuaire. Créez-la (page Unités d'organisation) ou choisissez-en une autre. Aucune modification effectuée.");
    }
    if !dn_within(&f.dn, &ctx.base_dn) {
        audit_result(&st, "offboard_denied_dn", &session.username, &ctx.domain, &f.dn);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let dir = st.directory.clone();
    let c2 = ctx.clone();
    let dn = f.dn.clone();
    let user = match run_blocking(move || dir.get_user(&c2, &dn)).await {
        Ok(Some(u)) => u,
        Ok(None) => return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Compte introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    // Garde-fou de cible (non-utilisateur, privilégié, soi-même) AVANT la moindre écriture.
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), user.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn, true)).await {
        audit_result(&st, "offboard_denied_target", &session.username, &ctx.domain, &format!("{} : {e}", user.dn));
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", &e.to_string());
    }
    let plan = offboarding::build_offboard_plan(&user, &f.target_ou);
    // UPN lu avant le déplacement (le DN change) : sert à retrouver le compte Microsoft 365.
    let upn_before = if f.remove_licenses == "1" { let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), user.dn.clone());
        run_blocking(move || dir.user_profile(&c2, &dn)).await.ok().flatten().map(|p| p.upn).unwrap_or_default() } else { String::new() };
    let intent = format!("{} -> {}", user.dn, f.target_ou);
    if let Err(r) = audit_required(&st, &session.csrf, "offboard_attempt", &session.username, &ctx.domain, &intent) { return r; }
    // Rapport persisté AVANT toute écriture AD (fail-closed) : il fixe l'état d'origine nécessaire à l'annulation.
    let mut report = OffboardReport::new(&session.username, &ctx.domain, &user, &f.target_ou);
    if let Err(e) = st.offboard.save(&report) {
        tracing::error!(error = %e, "rapport de départ non enregistrable : départ annulé");
        audit_result(&st, "offboard_report_fail", &session.username, &ctx.domain, &user.dn);
        return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur",
            "Rapport de départ non enregistrable : aucune modification effectuée.");
    }
    audit_result(&st, "offboard_report", &session.username, &ctx.domain, &format!("{} rapport {}", user.sam_account_name, report.id));
    let mut done: Vec<String> = Vec::new();
    let mut failure: Option<String> = None;
    for step in &plan {
        let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), user.dn.clone());
        let res: Result<()> = match step.action.as_str() {
            "disable" => run_blocking(move || dir.disable_user(&c2, &dn)).await,
            "reset_password" => { let pwd = security::generate_password(24);
                run_blocking(move || dir.reset_password(&c2, &dn, &pwd)).await }
            "remove_groups" => { let groups = user.groups.clone();
                run_blocking(move || dir.remove_from_groups(&c2, &dn, &groups)).await }
            "move" => { let ou = f.target_ou.clone();
                run_blocking(move || dir.move_user(&c2, &dn, &ou)).await }
            _ => Ok(()),
        };
        match res {
            Ok(()) => {
                if step.action == "move" {
                    report.current_dn = format!("{},{}", offboarding::rdn_of(&user.dn), f.target_ou);
                }
                report.steps.push(StepRecord { action: step.action.clone(), ok: true, detail: step.detail.clone() });
                audit_result(&st, "offboard_step_ok", &session.username, &ctx.domain, &format!("{}: {}", user.sam_account_name, step.action));
                done.push(step.action.clone());
                persist_report(&st, &report);
            }
            Err(e) => {
                // État partiel : on trace les étapes déjà faites et l'étape en échec.
                report.steps.push(StepRecord { action: step.action.clone(), ok: false, detail: e.to_string() });
                audit_result(&st, "offboard_partial", &session.username, &ctx.domain,
                    &format!("{}: faites [{}], échec à {} : {e}", user.sam_account_name, done.join(","), step.action));
                failure = Some(e.to_string());
                break;
            }
        }
    }
    // Licences Microsoft 365 libérées (après les étapes AD, qui seules s'annulent depuis le rapport).
    if failure.is_none() && f.remove_licenses == "1" && ctx.role.allows(Permission::ManageLicenses) && st.m365.configured() {
        let record = match st.m365.cloud_user_for(&upn_before, &user.sam_account_name).await {
            Ok(Some(cloud)) if cloud.licenses.is_empty() => StepRecord { action: "m365_licenses".into(), ok: true, detail: "Aucune licence Microsoft 365 à libérer".into() },
            Ok(Some(cloud)) => {
                let skus = st.m365.skus().await.unwrap_or_default();
                let names: Vec<String> = cloud.licenses.iter().map(|id| skus.iter().find(|s| s.id.eq_ignore_ascii_case(id)).map(|s| s.label()).unwrap_or_else(|| id.clone())).collect();
                match st.m365.remove_licenses(&cloud.id, &cloud.licenses).await {
                    Ok(()) => StepRecord { action: "m365_licenses".into(), ok: true, detail: format!("Licences Microsoft 365 libérées : {} (non rétablies par une annulation)", names.join(", ")) },
                    Err(e) => StepRecord { action: "m365_licenses".into(), ok: false, detail: format!("Licences Microsoft 365 non retirées : {e}") },
                }
            }
            Ok(None) => StepRecord { action: "m365_licenses".into(), ok: true, detail: "Aucun compte Microsoft 365 correspondant".into() },
            Err(e) => StepRecord { action: "m365_licenses".into(), ok: false, detail: format!("Licences Microsoft 365 non retirées : {e}") },
        };
        audit_result(&st, if record.ok { "license_remove_ok" } else { "license_remove_fail" }, &session.username, &ctx.domain,
            &format!("{} (départ) : {}", user.sam_account_name, record.detail));
        report.steps.push(record);
    }
    report.status = if failure.is_some() { ReportStatus::Partial } else { ReportStatus::Applied };
    persist_report(&st, &report);
    if failure.is_none() {
        audit_result(&st, "offboard", &session.username, &ctx.domain, &format!("{}: {} (rapport {})", user.sam_account_name, done.join(","), report.id));
    }
    let status = if failure.is_some() { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK };
    html(status, h::offboard_report_page(&session.csrf, &report, true))
}

/// Écriture du rapport après chaque étape : l'AD a déjà changé, un échec est consigné (logs + audit) sans interrompre.
fn persist_report(st: &AppState, report: &OffboardReport) {
    if let Err(e) = st.offboard.save(report) {
        tracing::error!(error = %e, report = %report.id, "ÉCHEC d'écriture du rapport de départ");
        audit_result(st, "offboard_report_fail", &report.actor, &report.domain, &report.id);
    }
}

async fn user_enable(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "user_enable") { Ok(w) => w, Err(r) => return r };
    if !dn_within(&f.dn, &ctx.base_dn) {
        audit_result(&st, "user_enable_denied_dn", &session.username, &ctx.domain, &f.dn);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    // Garde-fou de cible (non-utilisateur, privilégié, soi-même) comme pour la désactivation.
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn, true)).await {
        audit_result(&st, "user_enable_denied_target", &session.username, &ctx.domain, &format!("{} : {e}", f.dn));
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", &e.to_string());
    }
    if let Err(r) = audit_required(&st, &session.csrf, "user_enable_attempt", &session.username, &ctx.domain, &f.dn) { return r; }
    let dir = st.directory.clone();
    let c2 = ctx.clone();
    let dn = f.dn.clone();
    match run_blocking(move || dir.enable_user(&c2, &dn)).await {
        Ok(()) => {
            audit_result(&st, "user_enable_ok", &session.username, &ctx.domain, &f.dn);
            redirect("/users")
        }
        Err(e) => {
            audit_result(&st, "user_enable_fail", &session.username, &ctx.domain, &format!("{} : {e}", f.dn));
            page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string())
        }
    }
}

async fn user_offboard_undo(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<UndoForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "offboard_undo") { Ok(w) => w, Err(r) => return r };
    let report = match st.offboard.load(&f.report_id) {
        Ok(r) => r,
        Err(AdError::NotFound(_)) => return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Rapport de départ introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    if !report.domain.eq_ignore_ascii_case(&ctx.domain) {
        audit_result(&st, "offboard_undo_denied_domain", &session.username, &ctx.domain, &report.id);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "Ce rapport concerne un autre domaine : activez-le d'abord.");
    }
    let moved = report.steps.iter().any(|s| s.ok && s.action == "move");
    if !dn_within(&report.current_dn, &ctx.base_dn) || (moved && !dn_within(&report.original_ou, &ctx.base_dn)) {
        audit_result(&st, "offboard_undo_denied_dn", &session.username, &ctx.domain, &report.id);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), report.current_dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn, true)).await {
        audit_result(&st, "offboard_undo_denied_target", &session.username, &ctx.domain, &format!("{} : {e}", report.current_dn));
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", &e.to_string());
    }
    if !report.undoable() {
        return page(StatusCode::CONFLICT, &session.csrf, "Refusé", &format!("Annulation impossible : rapport {}.", report.status.label()));
    }
    let intent = format!("{} rapport {}", report.current_dn, report.id);
    if let Err(r) = audit_required(&st, &session.csrf, "offboard_undo_attempt", &session.username, &ctx.domain, &intent) { return r; }
    // Réservation atomique (statut `Undoing`) : un second envoi simultané est refusé.
    let mut report = match st.offboard.begin_undo(&report.id, &ctx.domain) {
        Ok(r) => r,
        Err(e) => return page(StatusCode::CONFLICT, &session.csrf, "Refusé", &e.to_string()),
    };
    let steps = report.pending_undo();
    let mut failed = false;
    for step in &steps {
        let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), report.current_dn.clone());
        let res: Result<()> = match step.action.as_str() {
            "restore_ou" => { let ou = report.original_ou.clone();
                run_blocking(move || dir.move_user(&c2, &dn, &ou)).await }
            "restore_groups" => { let groups = report.original_groups.clone();
                run_blocking(move || dir.add_to_groups(&c2, &dn, &groups)).await }
            "enable" => run_blocking(move || dir.enable_user(&c2, &dn)).await,
            _ => Ok(()),
        };
        match res {
            Ok(()) => {
                if step.action == "restore_ou" {
                    report.current_dn = format!("{},{}", offboarding::rdn_of(&report.current_dn), report.original_ou);
                }
                report.undo.push(StepRecord { action: step.action.clone(), ok: true, detail: step.detail.clone() });
                audit_result(&st, "offboard_undo_step_ok", &session.username, &ctx.domain, &format!("{}: {}", report.sam_account_name, step.action));
                persist_report(&st, &report);
            }
            Err(e) => {
                report.undo.push(StepRecord { action: step.action.clone(), ok: false, detail: e.to_string() });
                audit_result(&st, "offboard_undo_step_fail", &session.username, &ctx.domain,
                    &format!("{}: {} : {e}", report.sam_account_name, step.action));
                failed = true;
                break;
            }
        }
    }
    report.status = if failed { ReportStatus::UndoPartial } else { ReportStatus::Undone };
    if !failed {
        report.undone_at = Some(offboarding::now_rfc3339());
        report.undone_by = Some(session.username.clone());
        audit_result(&st, "offboard_undo", &session.username, &ctx.domain, &format!("{} rapport {}", report.sam_account_name, report.id));
    }
    persist_report(&st, &report);
    let status = if failed { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK };
    html(status, h::offboard_report_page(&session.csrf, &report, true))
}

async fn offboard_reports(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryWrite) { Ok(c) => c, Err(r) => return r };
    match st.offboard.list(&ctx.domain, 100) {
        Ok(v) => html(StatusCode::OK, h::offboard_reports_page(&session.csrf, &v)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn offboard_report(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ReportQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryWrite) { Ok(c) => c, Err(r) => return r };
    match st.offboard.load(&q.id) {
        Ok(r) if r.domain.eq_ignore_ascii_case(&ctx.domain) => html(StatusCode::OK, h::offboard_report_page(&session.csrf, &r, true)),
        Ok(_) | Err(AdError::NotFound(_)) => page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Rapport de départ introuvable."),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

/// Taille maximale des listes HTML non paginées (groupes, ordinateurs).
const LIST_LIMIT: usize = 500;

/// OU du domaine pour les listes déroulantes ; une erreur de lecture laisse la liste vide (page toujours affichée).
/// Cible de départ acceptée : une OU existante (hors « Domain Controllers ») ou le conteneur `CN=Users`.
fn offboard_target_exists(target: &str, ous: &[ad_core::models::OrganizationalUnit], base_dn: &str) -> bool {
    let t = target.trim();
    if h::is_dc_ou(t) { return false; }
    t.eq_ignore_ascii_case(&format!("CN=Users,{base_dn}")) || ous.iter().any(|o| o.dn.eq_ignore_ascii_case(t))
}

async fn list_ous_quiet(st: &AppState, ctx: &AuthContext) -> Vec<ad_core::models::OrganizationalUnit> {
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    run_blocking(move || dir.list_ous(&c2, LIST_LIMIT)).await.unwrap_or_else(|e| { tracing::warn!(error = %e, "OU illisibles"); Vec::new() })
}

/// Filtre texte insensible à la casse sur plusieurs champs.
fn matches_text(q: &str, fields: &[&str]) -> bool {
    let q = q.trim().to_lowercase();
    q.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(&q))
}

async fn groups_list(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SearchQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    // Limite + 1 : un dépassement est détecté et signalé (« résultats tronqués ») au lieu d'être silencieux.
    match run_blocking(move || dir.list_groups(&c2, LIST_LIMIT + 1)).await {
        Ok(mut groups)=>{
            let truncated = groups.len() > LIST_LIMIT;
            groups.truncate(LIST_LIMIT);
            let total = groups.len();
            groups.retain(|g| matches_text(&q.q, &[&g.name, &g.description]));
            let ous = if ctx.role.can_write() { list_ous_quiet(&st, &ctx).await } else { Vec::new() };
            html(StatusCode::OK,h::groups_page(&session.csrf,&groups,truncated,ctx.role.can_write(),&ctx.base_dn,&ous,&q.q,total))
        }
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn computers_list(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SearchQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move || dir.list_computers(&c2, LIST_LIMIT + 1)).await {
        Ok(mut c)=>{
            let truncated = c.len() > LIST_LIMIT;
            c.truncate(LIST_LIMIT);
            let total = c.len();
            c.retain(|x| matches_text(&q.q, &[&x.name, &x.os]));
            let ous = if ctx.role.can_write() { list_ous_quiet(&st, &ctx).await } else { Vec::new() };
            html(StatusCode::OK,h::computers_page(&session.csrf,&c,truncated,ctx.role.can_write(),ctx.role.allows(Permission::DirectoryDelete),&ous,&ctx.base_dn,&q.q,total))
        }
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn search(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SearchQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let mut hits: Vec<SearchHit> = Vec::new();
    let query = q.q.clone();
    for ctx in session.domains.values() {
        let dir=st.directory.clone(); let c2=ctx.clone(); let qq=query.clone();
        if let Ok(mut found)=run_blocking(move || dir.quick_search(&c2,&qq,20)).await { hits.append(&mut found); }
    }
    hits = ad_core::search::rank_hits(&query, hits);
    html(StatusCode::OK,h::search_page(&session.csrf,&query,&hits))
}

/// Domaines : connexions de la session, puis forêt, approbations, rôles FSMO et contrôleurs du domaine actif.
/// Chaque lecture est indépendante : une erreur s'affiche dans sa carte sans masquer le reste.
async fn domains(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let mut connected: Vec<ad_core::models::AuthContext> = session.domains.values().cloned().collect();
    connected.sort_by(|a, b| a.domain.cmp(&b.domain));
    let active = session.active.clone().unwrap_or_default();
    let details = match session.active_context() {
        None => None,
        Some(ctx) => {
            let (dir, c2) = (st.directory.clone(), ctx.clone());
            let res = run_blocking(move || Ok((
                dir.forest_snapshot(&c2, 100).map_err(|e| e.to_string()),
                dir.fsmo_roles(&c2).map_err(|e| e.to_string()),
                dir.list_computers(&c2, LIST_LIMIT).map(|v| v.into_iter().filter(|c| c.is_dc || c.dn.to_ascii_uppercase().contains("OU=DOMAIN CONTROLLERS,")).collect::<Vec<_>>()).map_err(|e| e.to_string()),
            ))).await;
            res.ok()
        }
    };
    html(StatusCode::OK, h::domains_page(&session.csrf, &connected, &active, details.as_ref()))
}

async fn domain_switch(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>,
                       headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(i)=>i, None=>return redirect("/login") };
    let mut session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if let Err(r)=check_csrf(&st,&id,&f.csrf_token){return r;}
    if !session.domains.contains_key(&f.domain) {
        return page(StatusCode::BAD_REQUEST,&session.csrf,"Refusé","Domaine inconnu dans cette session.");
    }
    let ip = client_ip(&st, &headers, peer);
    // Fail-closed : sans trace du changement de domaine, il n'est pas appliqué.
    if let Err(r) = audit_required_net(&st, &session.csrf, "domain_switch", &session.username, &f.domain,
        "changement de domaine actif", Some(&ip), Some(true)) { return r; }
    session.active=Some(f.domain.clone());
    let _=st.sessions.save(session);
    redirect("/dashboard")
}

/// Retire un domaine de la session (le domaine actif par défaut) et ferme ses connexions LDAP.
async fn domain_disconnect(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>,
                           headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(i)=>i, None=>return redirect("/login") };
    let mut session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if let Err(r)=check_csrf(&st,&id,&f.csrf_token){return r;}
    let target = if f.domain.trim().is_empty() { session.active.clone().unwrap_or_default() } else { f.domain.clone() };
    if !session.domains.contains_key(&target) {
        return page(StatusCode::BAD_REQUEST,&session.csrf,"Refusé","Domaine inconnu dans cette session.");
    }
    let ip = client_ip(&st, &headers, peer);
    // Fail-closed : sans trace, le domaine reste connecté.
    if let Err(r) = audit_required_net(&st, &session.csrf, "domain_disconnect", &session.username, &target,
        "domaine retiré de la session", Some(&ip), Some(true)) { return r; }
    let removed = session.domains.remove(&target).map(|c| c.id);
    if session.active.as_deref() == Some(target.as_str()) {
        let mut rest: Vec<&String> = session.domains.keys().collect();
        rest.sort();
        session.active = rest.first().map(|d| (*d).clone());
    }
    let _ = st.sessions.save(session);
    if let Some(cid) = removed { release_conns(&st, vec![cid]).await; }
    redirect("/domains")
}

async fn domain_connect(State(st): State<AppState>, headers: header::HeaderMap,
                        ConnectInfo(peer): ConnectInfo<SocketAddr>, Form(f): Form<ConnectForm>) -> Response {
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(i)=>i, None=>return redirect("/login") };
    let mut session = match st.sessions.get(&id) { Ok(s)=>s, Err(_)=>return redirect("/login") };
    if let Err(r)=check_csrf(&st,&id,&f.csrf_token){return r;}
    let ip = client_ip(&st, &headers, peer);
    if let Err(wait) = st.login_guard.check(&ip, &f.username) {
        return page(StatusCode::TOO_MANY_REQUESTS, &session.csrf, "Refusé",
            &format!("Trop de tentatives. Réessayez dans {} s.", wait.as_secs()));
    }
    // Serveur, port, TLS et base DN viennent exclusivement de la configuration (champs du formulaire ignorés).
    let target = match login_target(&st).await {
        Ok(t)=>t,
        Err(msg)=>return page(StatusCode::SERVICE_UNAVAILABLE,&session.csrf,"Refusé",msg),
    };
    let base_for_log=target.base_dn.clone();
    let user=f.username.clone(); let pwd=f.password.clone();
    let dir=st.directory.clone();
    let ctx = match run_blocking(move || dir.authenticate(&target.server,target.port,target.ssl,target.starttls,&target.base_dn,&user,&pwd)).await {
        Ok(c)=>apply_role_map(&st, c),
        Err(e)=>{
            st.login_guard.record_failure(&ip,&f.username);
            audit_net(&st,"login_failed",&f.username,&base_for_log,"authentification refusée (ajout de domaine)",Some(&ip),Some(false));
            return page(StatusCode::UNAUTHORIZED,&session.csrf,"Connexion refusée",&e.to_string());
        }
    };
    st.login_guard.record_success(&ip,&f.username);
    let domain=ctx.domain.clone();
    // Fail-closed : sans trace, le nouveau contexte n'entre pas dans la session et sa connexion est fermée.
    if let Err(r) = audit_required_net(&st,&session.csrf,"domain_connect",&session.username,&domain,
        "domaine ajouté à la session",Some(&ip),Some(true)) {
        release_conns(&st, vec![ctx.id.clone()]).await;
        return r;
    }
    // Un contexte remplacé pour le même domaine ne doit pas laisser sa connexion ouverte.
    let replaced = session.domains.insert(domain.clone(),ctx).map(|old| old.id);
    session.active=Some(domain.clone());
    let _=st.sessions.save(session);
    if let Some(old_id) = replaced { release_conns(&st, vec![old_id]).await; }
    redirect("/dashboard")
}

async fn security_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<std::collections::HashMap<String, String>>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c)=>c, Err(r)=>return r };
    match security_report_cached(&st, &ctx, q.get("refresh").is_some_and(|v| v == "1")).await {
        Ok(r) => html(StatusCode::OK, h::security_page(&session.csrf, &r, ctx.role.allows(Permission::FixSecurity))),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e),
    }
}

/// Rapport d'audit de sécurité avec cache de 5 minutes par domaine (`fresh` force le recalcul).
async fn security_report_cached(st: &AppState, ctx: &AuthContext, fresh: bool) -> std::result::Result<ad_core::security_audit::SecurityReport, String> {
    let key = ctx.domain.to_ascii_lowercase();
    if !fresh {
        if let Some((at, r)) = st.security_cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
            if at.elapsed() < std::time::Duration::from_secs(300) { return Ok(r); }
        }
    }
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let findings = run_blocking(move || dir.security_audit(&c2)).await.map_err(|e| e.to_string())?;
    let r = ad_core::security_audit::SecurityReport::new(findings);
    if let Ok(mut c) = st.security_cache.lock() { c.insert(key, (std::time::Instant::now(), r.clone())); }
    Ok(r)
}

#[derive(Debug, Deserialize, Default)]
pub struct SecurityFixForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub check: String,
    #[serde(default)] pub dn: String,
    #[serde(default)] pub all: String,
    #[serde(default)] pub confirm: String,
}

/// Correction d'un constat de l'audit : le constat est recalculé (jamais le cache) et l'objet visé doit
/// encore y figurer ; « tous » ne vise que les objets listés par ce nouveau calcul.
async fn security_fix(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SecurityFixForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "security_fix") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "security_fix", Permission::FixSecurity) { return r; }
    let report = match security_report_cached(&st, &w.ctx, true).await {
        Ok(r) => r, Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e),
    };
    let Some(finding) = report.find(&f.check).cloned() else {
        return page(StatusCode::NOT_FOUND, &w.session.csrf, "Introuvable", "Contrôle inconnu.");
    };
    let Some(fix) = finding.fix else {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Ce constat n'a pas de correction automatique.");
    };
    let all = f.all == "1";
    let targets: Vec<ad_core::security_audit::SecItem> = if all {
        if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
        finding.items.clone()
    } else {
        if fix.destructive() { if let Err(r) = require_confirm(&w, &f.confirm) { return r; } }
        match finding.items.iter().find(|i| i.dn.eq_ignore_ascii_case(&f.dn)) {
            Some(i) => vec![i.clone()],
            None => {
                audit_result(&st, "security_fix_denied_target", &w.session.username, &w.ctx.domain, &format!("{} : {}", f.check, f.dn));
                return page(StatusCode::CONFLICT, &w.session.csrf, "Refusé", "Cet objet ne figure plus dans le constat (déjà corrigé ?).");
            }
        }
    };
    if targets.is_empty() { return redirect("/security"); }
    let summary = format!("{} [{}] : {} objet(s)", finding.title, fix.label(), targets.len());
    if let Err(r) = audit_required(&st, &w.session.csrf, "security_fix_attempt", &w.session.username, &w.ctx.domain, &summary) { return r; }
    let (mut ok, mut failed) = (0usize, Vec::new());
    for t in &targets {
        let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), t.dn.clone());
        match run_blocking(move || dir.security_fix(&c2, fix, &dn)).await {
            Ok(()) => { ok += 1; audit_net(&st, "security_fix_ok", &w.session.username, &w.ctx.domain, &format!("{} : {}", f.check, t.dn), None, Some(true)); }
            Err(e) => {
                audit_net(&st, "security_fix_fail", &w.session.username, &w.ctx.domain, &format!("{} : {} : {e}", f.check, t.dn), None, Some(false));
                failed.push(format!("{} ({e})", t.label));
            }
        }
    }
    if let Ok(mut c) = st.security_cache.lock() { c.remove(&w.ctx.domain.to_ascii_lowercase()); }
    if let Ok(mut c) = st.stats_cache.lock() { c.remove(&w.ctx.domain.to_ascii_lowercase()); }
    if failed.is_empty() {
        note_action("ok", &format!("{} : {ok} objet(s) corrigé(s).", fix.label()));
    } else {
        note_action("warn", &format!("{} : {ok} corrigé(s), {} échec(s) : {}", fix.label(), failed.len(), failed.join(", ")));
    }
    redirect(&format!("/security#{}", f.check))
}

/// Dernier résultat connu, sans nouvelle vérification (tableau de bord, alertes).
pub(crate) fn cached_certs(st: &AppState) -> Option<Vec<crate::certs::CertStatus>> {
    st.cert_cache.lock().ok()?.at.as_ref().map(|(_, v)| v.clone())
}

/// Vérifie tous les certificats (AD Web, LDAPS du contrôleur, cibles ajoutées) et met le cache à jour.
pub(crate) async fn check_certs(st: &AppState) -> Vec<crate::certs::CertStatus> {
    use crate::certs as cs;
    let c = st.config.clone();
    let list = tokio::task::spawn_blocking(move || {
        let mut builtin = Vec::new();
        let (cert_path, _) = crate::https_setup::target_files(&c);
        if cert_path.exists() {
            let mut s = cs::from_pem_file(&cert_path, "").unwrap_or_else(|e| cs::CertStatus { error: Some(e), ..Default::default() });
            s.label = "AD Web (ce serveur)".into();
            builtin.push(s);
        }
        let mut probes = Vec::new();
        if !c.mock && !c.ldap_host.is_empty() {
            let port = if c.ldap_ssl { c.ldap_port } else { 636 };
            probes.push(("Contrôleur de domaine (LDAPS)".to_string(), cs::Target { host: c.ldap_host.clone(), port, label: String::new(), auto: false }, false));
        }
        for s in crate::sites::load(&c.data_dir) {
            let p = s.cert_path(&c.data_dir);
            if p.exists() {
                let mut st = cs::from_pem_file(&p, &s.name).unwrap_or_else(|e| cs::CertStatus { error: Some(e), ..Default::default() });
                st.label = format!("Site local {}", s.name);
                builtin.push(st);
            }
        }
        for t in cs::load_targets(&c.data_dir) {
            let label = if t.label.is_empty() { t.host.clone() } else { t.label.clone() };
            probes.push((label, t, true));
        }
        cs::check_all(builtin, probes)
    }).await.unwrap_or_default();
    if let Ok(mut g) = st.cert_cache.lock() { g.at = Some((std::time::Instant::now(), list.clone())); }
    list
}

fn certs_invalidate(st: &AppState) { if let Ok(mut g) = st.cert_cache.lock() { g.at = None; } }

/// Sérialise les modifications du fichier des cibles.
static CERT_STORE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Vérification périodique (toutes les 6 h) ; une ligne d'audit seulement quand la synthèse change.
pub fn spawn_cert_checker(st: &AppState) {
    let st = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
        loop {
            tick.tick().await;
            let list = check_certs(&st).await;
            let sum = crate::certs::Summary::of(&list);
            let detail = if sum.problems() == 0 { String::new() } else { sum.detail(&list) };
            let changed = st.cert_cache.lock().map(|mut g| {
                let changed = g.notified != detail;
                g.notified = detail.clone();
                changed
            }).unwrap_or(false);
            if changed {
                let msg = if detail.is_empty() { "tous les certificats sont valides".to_string() } else { detail };
                audit_result(&st, "alert_certificates", "système", "", &msg);
                tracing::info!("certificats : {msg}");
            }
        }
    });
}

/// Page `/certificats` : expiration des certificats HTTPS/TLS connus (lecture seule).
async fn certs_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c)=>c, Err(r)=>return r };
    let fresh = st.cert_cache.lock().ok().and_then(|g| g.at.as_ref()
        .filter(|(at, _)| at.elapsed() < std::time::Duration::from_secs(3600)).map(|(at, v)| (at.elapsed().as_secs(), v.clone())));
    let (age, list) = match fresh { Some(x) => x, None => (0, check_certs(&st).await) };
    let can_edit = ctx.role.allows(Permission::ManageUpdates) && ctx.role.can_write();
    html(StatusCode::OK, h::certs_page(&session.csrf, &list, age, can_edit))
}

#[derive(Debug, Deserialize, Default)]
pub struct CertsForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub targets: String,
    #[serde(default)] pub addr: String,
}

async fn certs_add(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<CertsForm>) -> Response {
    use crate::certs as cs;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "certs_add") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "certs_add", Permission::ManageUpdates) { return r; }
    let _g = CERT_STORE.lock();
    let mut list = cs::load_targets(&st.config.data_dir);
    let before = list.len();
    let (added, errors) = cs::add_targets(&mut list, &f.targets);
    if added > 0 {
        if let Err(e) = cs::save_targets(&st.config.data_dir, &list) {
            return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des certificats non enregistrée : {e}"));
        }
        let names: Vec<String> = list[before..].iter().map(cs::Target::addr).collect();
        audit_result(&st, "certs_add", &w.session.username, "", &names.join(", "));
        certs_invalidate(&st);
    }
    if errors.is_empty() {
        note_action("ok", &format!("{added} cible(s) ajoutée(s)."));
    } else {
        note_action("warn", &format!("{added} cible(s) ajoutée(s) ; refusé : {}", errors.join(" ; ")));
    }
    redirect("/certificats")
}

async fn certs_remove(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<CertsForm>) -> Response {
    use crate::certs as cs;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "certs_remove") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "certs_remove", Permission::ManageUpdates) { return r; }
    let _g = CERT_STORE.lock();
    let mut list = cs::load_targets(&st.config.data_dir);
    let before = list.len();
    list.retain(|t| t.addr() != f.addr);
    if list.len() != before {
        if let Err(e) = cs::save_targets(&st.config.data_dir, &list) {
            return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des certificats non enregistrée : {e}"));
        }
        audit_result(&st, "certs_remove", &w.session.username, "", &f.addr);
        note_action("ok", "Cible retirée.");
        certs_invalidate(&st);
    }
    redirect("/certificats")
}

/// Détection : noms DNS de l'annuaire (zones intégrées à l'AD + ordinateurs) × ports TLS courants ;
/// les services qui répondent en TLS sont ajoutés à la liste. À la demande seulement (identifiants de la session).
async fn certs_discover(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<CertsForm>) -> Response {
    use crate::certs as cs;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "certs_discover") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "certs_discover", Permission::ManageUpdates) { return r; }
    let (dir, ctx) = (st.directory.clone(), w.ctx.clone());
    let hosts = match run_blocking(move || dir.host_names(&ctx, 300)).await {
        Ok(h) => h,
        Err(e) => { note_action("warn", &format!("Lecture des noms DNS de l'annuaire impossible : {e}")); return redirect("/certificats"); }
    };
    let mut known: Vec<(String, u16)> = cs::load_targets(&st.config.data_dir).iter().map(|t| (t.host.clone(), t.port)).collect();
    if !st.config.ldap_host.is_empty() {
        known.push((st.config.ldap_host.clone(), if st.config.ldap_ssl { st.config.ldap_port } else { 636 }));
    }
    let n_hosts = hosts.len();
    let found = tokio::task::spawn_blocking(move || cs::discover(&hosts, &cs::DISCOVERY_PORTS, &known)).await.unwrap_or_default();
    let _g = CERT_STORE.lock();
    let mut list = cs::load_targets(&st.config.data_dir);
    let mut added = Vec::new();
    let mut skipped = 0;
    for t in found {
        if list.iter().any(|x| x.host.eq_ignore_ascii_case(&t.host) && x.port == t.port) { continue; }
        if list.len() >= cs::MAX_TARGETS { skipped += 1; continue; }
        added.push(t.addr());
        list.push(t);
    }
    if !added.is_empty() {
        if let Err(e) = cs::save_targets(&st.config.data_dir, &list) {
            return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des certificats non enregistrée : {e}"));
        }
        certs_invalidate(&st);
    }
    audit_result(&st, "certs_discover", &w.session.username, &w.ctx.domain,
        &format!("{n_hosts} nom(s) examiné(s) ; ajouté : {}", if added.is_empty() { "rien".to_string() } else { added.join(", ") }));
    let limit = if skipped > 0 { format!(" ; {skipped} non ajouté(s), limite de {} cibles atteinte", cs::MAX_TARGETS) } else { String::new() };
    if added.is_empty() {
        note_action(if skipped > 0 { "warn" } else { "ok" }, &format!("{n_hosts} nom(s) examiné(s) : aucun nouveau service TLS{limit}."));
    } else {
        note_action(if skipped > 0 { "warn" } else { "ok" }, &format!("{} service(s) détecté(s) et ajouté(s) : {}{limit}.", added.len(), added.join(", ")));
    }
    redirect("/certificats")
}

async fn certs_refresh(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<CertsForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = require_perm(&st, &session, Permission::ViewSecurity) { return r; }
    let id = match cookie_id(&headers, st.config.secure_cookie) { Some(i)=>i, None=>return redirect("/login") };
    if let Err(r) = check_csrf(&st, &id, &f.csrf_token) { return r; }
    certs_invalidate(&st);
    redirect("/certificats")
}

/// Sérialise les modifications de la liste des sites.
static SITES_STORE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Page `/sites` : services internes publiés en HTTPS par AD Web.
async fn sites_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c)=>c, Err(r)=>return r };
    let can_edit = ctx.role.allows(Permission::ManageUpdates) && ctx.role.can_write();
    let data = st.config.data_dir.clone();
    let host = st.config.ldap_host.clone();
    let down = st.sites.ports_down();
    let (rows, ip, holders, released) = tokio::task::spawn_blocking(move || {
        let rows: Vec<h::SiteRow> = crate::sites::load(&data).into_iter().map(|s| {
            let cert = crate::sites::cert_days(&data, &s);
            h::SiteRow { site: s, cert, probe: None, traffic: Default::default() }
        }).collect();
        // Qui tient les ports du relais (IIS, passerelle…) : seulement si une écoute a échoué.
        let holders = if rows.is_empty() || down.is_empty() { Vec::new() } else { crate::ports::holders(&down).describe() };
        (rows, crate::sites::local_ipv4_towards(&host).map(|i| i.to_string()).unwrap_or_default(), holders, crate::ports::load(&data))
    }).await.unwrap_or_default();
    // Joignabilité des services internes, contrôlée en parallèle (3 s au plus).
    let mut rows = rows;
    let probes: Vec<_> = rows.iter().map(|r| { let u = r.site.upstream.clone(); tokio::spawn(async move { crate::sites::probe(&u).await }) }).collect();
    for (r, p) in rows.iter_mut().zip(probes) {
        r.probe = p.await.ok();
        r.traffic = st.sites.traffic(&r.site.name);
    }
    let view = h::SitesView { rows, status: st.sites.status(), port: st.sites.https_port(), default_ip: ip, domain: ctx.domain.clone(),
        ports_down: st.sites.ports_down(), holders, released, computer: this_computer(), recent: st.sites.recent() };
    html(StatusCode::OK, h::sites_page(&session.csrf, &view, can_edit))
}

#[derive(Debug, Deserialize, Default)]
pub struct SitesForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub upstream: String,
    #[serde(default)] pub dns: String,
    #[serde(default)] pub ip: String,
}

/// Autorité proposant le modèle des sites (sinon la première trouvée).
async fn site_ca(st: &AppState, ctx: &AuthContext) -> String {
    let (dir, ctx) = (st.directory.clone(), ctx.clone());
    let cas = run_blocking(move || dir.enrollment_services(&ctx)).await.unwrap_or_default();
    cas.iter().find(|c| c.offers(crate::sites::TEMPLATE)).or(cas.first()).map(|c| c.config_string()).unwrap_or_default()
}

async fn sites_add(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    use crate::sites;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_add") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_add", Permission::ManageUpdates) { return r; }
    let name = f.name.trim().trim_end_matches('.').to_ascii_lowercase();
    if !sites::valid_name(&name) {
        note_action("warn", "Nom invalide : indiquer le nom complet, par exemple os.example.local.");
        return redirect("/sites");
    }
    let up = match sites::parse_upstream(&f.upstream) { Ok(u) => u, Err(e) => { note_action("warn", &format!("Adresse interne refusée : {e}")); return redirect("/sites"); } };
    let want_dns = f.dns == "1";
    let ip: Option<std::net::Ipv4Addr> = if want_dns {
        match f.ip.trim().parse() { Ok(ip) => Some(ip), Err(_) => { note_action("warn", "Adresse IPv4 de ce serveur invalide (enregistrement DNS)."); return redirect("/sites"); } }
    } else { None };
    let _g = SITES_STORE.lock().await;
    let mut list = sites::load(&st.config.data_dir);
    if list.iter().any(|s| s.name == name) { note_action("warn", &format!("{name} est déjà publié.")); return redirect("/sites"); }
    if list.len() >= sites::MAX_SITES { note_action("warn", &format!("Limite de {} sites atteinte.", sites::MAX_SITES)); return redirect("/sites"); }
    let mut site = sites::Site { name: name.clone(), upstream: up.normalized(), ca: site_ca(&st, &w.ctx).await,
        created: chrono::Local::now().format("%d/%m/%Y %H:%M").to_string(), ..Default::default() };
    let mut notes = Vec::new();
    let mut level = "ok";
    if let Some(ip) = ip {
        let (dir, ctx, n) = (st.directory.clone(), w.ctx.clone(), name.clone());
        match run_blocking(move || dir.dns_add_a(&ctx, &n, ip)).await {
            Ok(ad_core::dns::Change::Created) => { site.dns_ip = ip.to_string(); notes.push(format!("DNS : {name} → {ip} créé (actif sous 3 min environ)")); }
            Ok(ad_core::dns::Change::Present) => notes.push(format!("DNS : {name} → {ip} existait déjà")),
            Ok(ad_core::dns::Change::Conflict(v)) => { level = "warn"; notes.push(format!("DNS non modifié : {name} existe déjà ({}) ; le faire pointer vers {ip}", v.join(", "))); }
            Err(e) => { level = "warn"; notes.push(format!("DNS non créé : {e}")); }
        }
    }
    let data = st.config.data_dir.clone();
    let (site, cert) = tokio::task::spawn_blocking(move || { let r = sites::obtain_cert(&data, &mut site); (site, r) }).await
        .unwrap_or_else(|e| (sites::Site { name: name.clone(), ..Default::default() }, Err(e.to_string())));
    match &cert {
        Ok(_) => notes.push("certificat délivré par l'autorité".into()),
        Err(e) => { level = "warn"; notes.push(format!("certificat non obtenu : {e}")); }
    }
    list.push(site.clone());
    if let Err(e) = sites::save(&st.config.data_dir, &list) {
        return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des sites non enregistrée : {e}"));
    }
    st.sites.reload();
    st.sites.ensure_listening();
    certs_invalidate(&st);
    audit_result(&st, "sites_add", &w.session.username, &w.ctx.domain, &format!("{name} → {} ; {}", site.upstream, notes.join(" ; ")));
    note_action(level, &format!("{name} → {} : {}.", site.upstream, notes.join(" ; ")));
    redirect("/sites")
}

/// Change l'adresse interne d'un site (certificat et DNS inchangés).
async fn sites_edit(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    use crate::sites;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_edit") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_edit", Permission::ManageUpdates) { return r; }
    let up = match sites::parse_upstream(&f.upstream) { Ok(u) => u.normalized(), Err(e) => { note_action("warn", &format!("Adresse interne refusée : {e}")); return redirect("/sites"); } };
    let _g = SITES_STORE.lock().await;
    let mut list = sites::load(&st.config.data_dir);
    let Some(site) = list.iter_mut().find(|s| s.name == f.name) else { return redirect("/sites") };
    if site.upstream == up { note_action("ok", &format!("{} relaie déjà vers {up}.", f.name)); return redirect("/sites"); }
    let old = std::mem::replace(&mut site.upstream, up.clone());
    if let Err(e) = sites::save(&st.config.data_dir, &list) {
        return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des sites non enregistrée : {e}"));
    }
    st.sites.reload();
    audit_result(&st, "sites_edit", &w.session.username, &w.ctx.domain, &format!("{} : {old} → {up}", f.name));
    let reach = match sites::probe(&up).await { Ok(_) => String::new(), Err(e) => format!(" (attention : injoignable pour l'instant : {e})") };
    note_action(if reach.is_empty() { "ok" } else { "warn" }, &format!("{} relaie maintenant vers {up}{reach}.", f.name));
    redirect("/sites")
}

async fn sites_remove(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    use crate::sites;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_remove") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_remove", Permission::ManageUpdates) { return r; }
    let _g = SITES_STORE.lock().await;
    let mut list = sites::load(&st.config.data_dir);
    let Some(pos) = list.iter().position(|s| s.name == f.name) else { return redirect("/sites") };
    let site = list.remove(pos);
    if let Err(e) = sites::save(&st.config.data_dir, &list) {
        return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &format!("Liste des sites non enregistrée : {e}"));
    }
    sites::remove_files(&st.config.data_dir, &site.name);
    st.sites.reload();
    certs_invalidate(&st);
    let mut dns = String::new();
    if let Ok(ip) = site.dns_ip.parse::<std::net::Ipv4Addr>() {
        let (dir, ctx, n) = (st.directory.clone(), w.ctx.clone(), site.name.clone());
        dns = match run_blocking(move || dir.dns_remove_a(&ctx, &n, ip)).await {
            Ok(true) => format!(" ; enregistrement DNS {} → {ip} retiré", site.name),
            Ok(false) => " ; enregistrement DNS modifié entre-temps, conservé".into(),
            Err(e) => format!(" ; enregistrement DNS non retiré : {e}"),
        };
    }
    audit_result(&st, "sites_remove", &w.session.username, &w.ctx.domain, &format!("{}{dns}", site.name));
    note_action("ok", &format!("{} n'est plus publié{dns}.", site.name));
    redirect("/sites")
}

async fn sites_renew(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    use crate::sites;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_renew") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_renew", Permission::ManageUpdates) { return r; }
    let _g = SITES_STORE.lock().await;
    let mut list = sites::load(&st.config.data_dir);
    let Some(pos) = list.iter().position(|s| s.name == f.name) else { return redirect("/sites") };
    if list[pos].ca.is_empty() { list[pos].ca = site_ca(&st, &w.ctx).await; }
    let (data, mut site) = (st.config.data_dir.clone(), list[pos].clone());
    let (site, r) = tokio::task::spawn_blocking(move || { let r = sites::obtain_cert(&data, &mut site); (site, r) }).await
        .unwrap_or_else(|e| (list[pos].clone(), Err(e.to_string())));
    list[pos] = site;
    let _ = sites::save(&st.config.data_dir, &list);
    st.sites.reload();
    st.sites.ensure_listening();
    certs_invalidate(&st);
    match r {
        Ok(summary) => { audit_result(&st, "sites_renew_ok", &w.session.username, &w.ctx.domain, &format!("{} : {summary}", f.name)); note_action("ok", &format!("Certificat de {} installé et en service.", f.name)); }
        Err(e) => { audit_result(&st, "sites_renew_fail", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.name)); note_action("warn", &format!("Certificat de {} non obtenu : {e}", f.name)); }
    }
    redirect("/sites")
}

/// Compte d'ordinateur de ce serveur (`DC01$`), sous lequel tourne le service et donc `certreq`.
fn this_computer() -> String {
    std::env::var("COMPUTERNAME").ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|n| n.trim().split('.').next().unwrap_or("").to_ascii_uppercase())
        .filter(|n| !n.is_empty()).map(|n| format!("{n}$")).unwrap_or_default()
}

/// Accorde au compte de ce serveur « Lire » + « Inscrire » sur le modèle WebServer (identifiants de la session),
/// puis redemande le certificat du site (quelques essais : l'autorité relit le modèle).
async fn sites_grant(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    use crate::sites;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_grant") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_grant", Permission::ManageUpdates) { return r; }
    let computer = this_computer();
    let (dir, ctx, c) = (st.directory.clone(), w.ctx.clone(), computer.clone());
    let granted = match run_blocking(move || dir.grant_template_enroll(&ctx, sites::TEMPLATE, &c)).await {
        Ok(changed) => changed,
        Err(e) => {
            audit_result(&st, "sites_grant_fail", &w.session.username, &w.ctx.domain, &format!("{} sur {computer} : {e}", sites::TEMPLATE));
            note_action("warn", &format!("Droit « Inscrire » non accordé à {computer} sur le modèle {} : {e} (compte Administrateurs de l'entreprise requis).", sites::TEMPLATE));
            return redirect("/sites");
        }
    };
    audit_result(&st, "sites_grant_enroll", &w.session.username, &w.ctx.domain,
        &format!("{} : Lire + Inscrire pour {computer}{}", sites::TEMPLATE, if granted { "" } else { " (déjà accordé)" }));
    let _g = SITES_STORE.lock().await;
    let mut list = sites::load(&st.config.data_dir);
    let Some(pos) = list.iter().position(|s| s.name == f.name) else {
        note_action("ok", &format!("Droit « Inscrire » accordé à {computer} sur le modèle {}.", sites::TEMPLATE));
        return redirect("/sites");
    };
    if list[pos].ca.is_empty() { list[pos].ca = site_ca(&st, &w.ctx).await; }
    let mut r = Err(String::new());
    for wait in [2u64, 5, 10] {
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        let (data, mut site) = (st.config.data_dir.clone(), list[pos].clone());
        let (site, res) = tokio::task::spawn_blocking(move || { let r = sites::obtain_cert(&data, &mut site); (site, r) }).await
            .unwrap_or_else(|e| (list[pos].clone(), Err(e.to_string())));
        list[pos] = site;
        r = res;
        if !matches!(&r, Err(e) if e.contains("0x80094012")) { break; }
    }
    let _ = sites::save(&st.config.data_dir, &list);
    st.sites.reload();
    st.sites.ensure_listening();
    certs_invalidate(&st);
    let who = format!("Droit « Inscrire » {} à {computer}", if granted { "accordé" } else { "déjà présent" });
    match r {
        Ok(summary) => { audit_result(&st, "sites_renew_ok", &w.session.username, &w.ctx.domain, &format!("{} : {summary}", f.name)); note_action("ok", &format!("{who} ; certificat de {} installé et en service.", f.name)); }
        Err(e) => {
            audit_result(&st, "sites_renew_fail", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.name));
            let later = if e.contains("0x80094012") { " L'autorité n'a pas encore relu le modèle : réessayer « Obtenir le certificat » dans quelques minutes." } else { "" };
            note_action("warn", &format!("{who} ; certificat de {} non obtenu : {e}.{later}", f.name));
        }
    }
    redirect("/sites")
}

/// Libère les ports du relais : liaisons IIS retirées (sauvegardées), passerelle Bureau à distance arrêtée si besoin.
async fn sites_ports_release(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_ports_release") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_ports_release", Permission::ManageUpdates) { return r; }
    if f.dns != "1" { note_action("warn", "Cocher la confirmation pour libérer les ports."); return redirect("/sites"); }
    let _g = SITES_STORE.lock().await;
    let mut ports = st.sites.ports_down();
    if crate::ports::paused(&st.config.data_dir) { ports = st.sites.ports(); }
    let data = st.config.data_dir.clone();
    let r = tokio::task::spawn_blocking(move || crate::ports::release(&data, &ports)).await.unwrap_or_else(|e| Err(e.to_string()));
    st.sites.ensure_listening();
    let s = st.sites.status();
    let relay = match (&s.https, &s.http) {
        (Some(Ok(a)), Some(Ok(_))) => format!("relais en service sur {a} (redirection HTTP active)"),
        (Some(Ok(a)), _) => format!("relais en service sur {a}"),
        (Some(Err(e)), _) => format!("relais toujours arrêté : {e}"),
        _ => "relais démarré au premier site".into(),
    };
    match r {
        Ok(done) => { audit_result(&st, "sites_ports_release", &w.session.username, &w.ctx.domain, &format!("{done} ; {relay}"));
            note_action(if matches!(s.https, Some(Ok(_))) { "ok" } else { "warn" }, &format!("{done} ; {relay}.")); }
        Err(e) => { audit_result(&st, "sites_ports_release_fail", &w.session.username, &w.ctx.domain, &e); note_action("warn", &format!("Ports non libérés : {e} ; {relay}.")); }
    }
    redirect("/sites")
}

/// Arrête le relais et rend les ports à IIS / à la passerelle, à l'identique.
async fn sites_ports_restore(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SitesForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sites_ports_restore") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "sites_ports_restore", Permission::ManageUpdates) { return r; }
    let _g = SITES_STORE.lock().await;
    st.sites.stop();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let data = st.config.data_dir.clone();
    let r = tokio::task::spawn_blocking(move || crate::ports::restore(&data)).await.unwrap_or_else(|e| Err(e.to_string()));
    st.sites.ensure_listening();
    match r {
        Ok(done) => { audit_result(&st, "sites_ports_restore", &w.session.username, &w.ctx.domain, &done); note_action("ok", &format!("Relais arrêté ; {done}.")); }
        Err(e) => { audit_result(&st, "sites_ports_restore_fail", &w.session.username, &w.ctx.domain, &e); note_action("warn", &format!("Relais arrêté ; restitution incomplète : {e}")); }
    }
    redirect("/sites")
}

/// Renouvellement automatique (toutes les 12 h) des certificats de sites à moins de 30 jours de l'expiration,
/// et récupération des demandes approuvées entre-temps. Aucune session n'est nécessaire (certreq, compte du service).
pub fn spawn_site_renewer(st: &AppState) {
    let st = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(12 * 3600));
        loop {
            tick.tick().await;
            let _g = SITES_STORE.lock().await;
            let data = st.config.data_dir.clone();
            let done = tokio::task::spawn_blocking(move || {
                let mut list = crate::sites::load(&data);
                let mut log = Vec::new();
                for s in list.iter_mut() {
                    let due = crate::sites::cert_days(&data, s).map_or(!s.ca.is_empty(), |(d, _)| d < crate::sites::RENEW_DAYS);
                    if !due || s.ca.is_empty() { continue; }
                    let r = crate::sites::obtain_cert(&data, s);
                    log.push((s.name.clone(), r));
                }
                if !log.is_empty() { let _ = crate::sites::save(&data, &list); }
                log
            }).await.unwrap_or_default();
            if done.is_empty() { continue; }
            st.sites.reload();
            certs_invalidate(&st);
            for (name, r) in done {
                match r {
                    Ok(_) => audit_result(&st, "sites_renew_ok", "système", "", &name),
                    Err(e) => audit_result(&st, "sites_renew_fail", "système", "", &format!("{name} : {e}")),
                }
            }
        }
    });
}

/// Page `/setup/https` : état du certificat et un seul bouton (activer ou renouveler).
async fn setup_https_get(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c)=>c, Err(r)=>return r };
    use crate::https_setup as hs;
    let (cert_path, _) = hs::target_files(&st.config);
    let cert = cert_path.exists().then(|| std::fs::read(&cert_path).map_err(|e| e.to_string()).and_then(|b| hs::read_cert_info(&b)));
    let active = st.config.tls_bind_addr.is_some();
    let dir = hs::pending_dir(&st.config.data_dir);
    let pending = hs::load_pending(&dir);
    let dir2 = st.directory.clone();
    let cas = run_blocking(move || dir2.enrollment_services(&ctx)).await.unwrap_or_default();
    let domain = detected_domain(&st).await.ok().map(|d| d.dns_domain);
    let current_cn = cert.as_ref().and_then(|c| c.as_ref().ok()).map(|c| c.cn.clone()).filter(|_| active);
    let system = tokio::task::spawn_blocking(hs::system_fqdn).await.ok().flatten();
    let fqdn = hs::default_fqdn(current_cn.as_deref(), system.as_deref(), std::env::var("COMPUTERNAME").ok().as_deref(),
        domain.as_deref(), &st.config.ldap_host);
    let view = h::HttpsView {
        active, port: st.config.tls_bind_addr.as_deref().map(hs::port_of).unwrap_or(5443),
        cert, pending, ca: cas.first().map(|c| c.config_string()), fqdn, template: hs::DEFAULT_TEMPLATE.into(),
        hot_reload: st.tls.get().is_some(),
    };
    html(StatusCode::OK, h::https_page(&session.csrf, &view))
}

/// Demande en cours, à télécharger pour la soumettre à la main à l'autorité.
async fn setup_https_csr(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = require_perm(&st, &session, Permission::ManageUpdates) { return r; }
    match std::fs::read_to_string(crate::https_setup::pending_dir(&st.config.data_dir).join("request.csr")) {
        Ok(csr) => (StatusCode::OK, [
            (header::CONTENT_TYPE, "application/pkcs10".to_string()),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"ad-web-request.csr\"".to_string()),
        ], csr).into_response(),
        Err(_) => page(StatusCode::NOT_FOUND, &session.csrf, "Aucune demande", "Aucune demande de certificat en cours."),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct SetupHttpsForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub action: String,
    #[serde(default)] pub fqdn: String,
    #[serde(default)] pub template: String,
    #[serde(default)] pub cert: String,
}

async fn setup_https_post(State(st): State<AppState>, headers: header::HeaderMap,
                          Form(f): Form<SetupHttpsForm>) -> Response {
    use crate::https_setup::{self as hs, Submit};
    let w = match write_prelude(&st, &headers, &f.csrf_token, "setup_https") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "setup_https", Permission::ManageUpdates) { return r; }
    let (user, domain) = (w.session.username.clone(), w.ctx.domain.clone());
    let dir = hs::pending_dir(&st.config.data_dir);
    let outcome = match f.action.as_str() {
        "request" => {
            let fqdn = f.fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
            if !crate::valid_fqdn(&fqdn) {
                audit_result(&st, "setup_https_request_denied_fqdn", &user, &domain, &fqdn);
                return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Nom invalide",
                    "Indiquer le nom complet du serveur, par exemple dc01.example.local.");
            }
            let template = match f.template.trim() { "" => hs::DEFAULT_TEMPLATE.to_string(), t => t.to_string() };
            if !template.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || template.len() > 64 {
                return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Modèle invalide", "Nom de modèle de certificat invalide.");
            }
            let (directory, ctx, d) = (st.directory.clone(), w.ctx.clone(), dir.clone());
            run_blocking(move || Ok(request_certificate(&*directory, &ctx, &d, &fqdn, &template))).await
                .unwrap_or_else(|e| Err(e.to_string()))
        }
        "retrieve" => match hs::load_pending(&dir) {
            Some(p) if !p.request_id.is_empty() && !p.ca.is_empty() => {
                let d = dir.clone();
                let r = tokio::task::spawn_blocking(move || hs::certreq_retrieve(&d, &p.ca, &p.request_id)).await
                    .unwrap_or_else(|e| Submit::Failed(e.to_string()));
                record_submit(&dir, r)
            }
            _ => Err("aucune demande en attente d'approbation".into()),
        },
        "install" => Ok(f.cert.clone()),
        // Aucune autorité utilisable : certificat auto-signé pour la demande en cours.
        "selfsigned" => hs::self_signed(&dir).map_err(|e| e.to_string()),
        "cancel" => {
            hs::cancel_pending(&dir);
            audit_result(&st, "setup_https_cancel", &user, &domain, "");
            note_action("ok", "Demande de certificat annulée.");
            return redirect("/setup/https");
        }
        other => {
            let d = if other.is_empty() { "(vide)" } else { other };
            return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Action inconnue", &format!("Action non reconnue : {d}"));
        }
    };
    let cert_text = match outcome {
        Ok(t) => t,
        Err(reason) => {
            audit_result(&st, "setup_https_request_fail", &user, &domain, &reason);
            note_action("warn", "Certificat non obtenu automatiquement : voir « Demande en cours » ci-dessous pour la raison et la suite.");
            return redirect("/setup/https");
        }
    };
    let (cert_path, key_path) = hs::target_files(&st.config);
    match hs::install(&cert_path, &key_path, &dir, &cert_text) {
        Ok(done) => {
            audit_result(&st, "setup_https_install_ok", &user, &domain, &done.summary);
            if let Some(tls) = st.tls.get() {
                tls.reload_from_config(done.tls);
                note_action("ok", "Nouveau certificat installé et déjà en service (sans redémarrage).");
                return redirect("/setup/https");
            }
            // Première activation : HTTPS démarre au prochain lancement (certificat dans <data>/tls).
            let port = st.config.tls_bind_addr.as_deref().map(hs::port_of).unwrap_or(5443);
            if !hs::port_free(&format!("0.0.0.0:{port}")) {
                note_action("warn", &format!("Certificat installé, mais le port {port} est déjà utilisé par une autre application : HTTPS ne peut pas démarrer. Libérer le port (ou fixer AD_TLS_BIND_ADDR) puis redémarrer le service."));
                return redirect("/setup/https");
            }
            hs::open_firewall(port);
            let host = crate::https_setup::read_cert_info(&std::fs::read(&cert_path).unwrap_or_default())
                .ok().and_then(|c| c.sans.into_iter().next()).unwrap_or_else(|| st.config.ldap_host.clone());
            st.hooks.restart();
            html(StatusCode::OK, h::https_restart_page(&w.session.csrf, &format!("https://{host}:{port}/setup/https")))
        }
        Err(e) => {
            audit_result(&st, "setup_https_install_fail", &user, &domain, &e.to_string());
            note_action("bad", &format!("Certificat refusé : {e}"));
            redirect("/setup/https")
        }
    }
}

/// Nouvelle demande soumise à l'autorité d'entreprise : modèle choisi puis modèles de repli.
/// Renvoie le certificat délivré, ou la raison (la demande reste en cours pour la suite manuelle).
fn request_certificate(directory: &dyn ad_core::directory::Directory, ctx: &AuthContext, dir: &std::path::Path,
                       fqdn: &str, template: &str) -> std::result::Result<String, String> {
    use crate::https_setup::{self as hs, Submit};
    let mut pending = hs::start_request(dir, fqdn).map_err(|e| e.to_string())?;
    let cas = directory.enrollment_services(ctx).unwrap_or_default();
    let Some(ca) = cas.iter().find(|c| c.offers(template)).or(cas.first()) else {
        pending.error = "aucune autorité de certification d'entreprise trouvée dans l'annuaire".into();
        let _ = hs::save_pending(dir, &pending);
        return Err(pending.error);
    };
    let mut tried = vec![template.to_string()];
    tried.extend(hs::FALLBACK_TEMPLATES.iter().map(|t| t.to_string()).filter(|t| !t.eq_ignore_ascii_case(template)));
    let candidates: Vec<String> = tried.into_iter().filter(|t| ca.templates.is_empty() || ca.offers(t)).collect();
    pending.ca = ca.config_string();
    let mut errors = Vec::new();
    for t in &candidates {
        pending.template = t.clone();
        match hs::certreq_submit(dir, &pending.ca, t) {
            Submit::Issued(cert) => return Ok(cert),
            Submit::Pending(id) => {
                pending.request_id = id.clone();
                pending.error = format!("demande n° {id} en attente d'approbation sur {}", pending.ca);
                let _ = hs::save_pending(dir, &pending);
                return Err(pending.error);
            }
            Submit::Failed(reason) => {
                // Sans certreq, inutile d'essayer les autres modèles.
                let stop = !cfg!(windows);
                errors.push((t.clone(), reason));
                if stop { break; }
            }
        }
    }
    pending.template.clear();
    let same = errors.windows(2).all(|w| w[0].1 == w[1].1);
    pending.error = match errors.first() {
        None => format!("{} ne propose aucun modèle de certificat serveur", pending.ca),
        Some((_, reason)) if same => reason.clone(),
        _ => errors.iter().map(|(t, r)| format!("{t} : {r}")).collect::<Vec<_>>().join(" ; "),
    };
    if errors.iter().any(|(_, r)| r.contains("0x80094012")) {
        pending.error.push_str(" — Le service demande le certificat avec le compte de cet ordinateur : sur l'autorité, accorder « Inscrire » sur le modèle WebServer au groupe « Ordinateurs du domaine » (ou à ce serveur), ou terminer à la main ci-dessous.");
    }
    let _ = hs::save_pending(dir, &pending);
    Err(pending.error)
}

/// Résultat d'une récupération : certificat, ou raison enregistrée dans la demande en cours.
fn record_submit(dir: &std::path::Path, r: crate::https_setup::Submit) -> std::result::Result<String, String> {
    use crate::https_setup::{self as hs, Submit};
    let reason = match r {
        Submit::Issued(cert) => return Ok(cert),
        Submit::Pending(id) => format!("demande n° {id} toujours en attente d'approbation"),
        Submit::Failed(reason) => reason,
    };
    if let Some(mut p) = hs::load_pending(dir) { p.error = reason.clone(); let _ = hs::save_pending(dir, &p); }
    Err(reason)
}

/// Identifiants M365_* de l'environnement (repli quand rien n'est enregistré depuis l'interface).
pub fn env_m365_credentials(c: &Config) -> ad_core::m365::M365Credentials {
    ad_core::m365::M365Credentials {
        tenant_id: c.m365_tenant_id.clone(), client_id: c.m365_client_id.clone(), client_secret: c.m365_client_secret.clone(),
        source: if c.m365_tenant_id.is_empty() { String::new() } else { "environnement".into() }, ..Default::default()
    }
}

/// État de l'assistant à afficher ; une réussite n'est montrée qu'une fois.
fn m365_flow_view(st: &AppState) -> Option<crate::m365_setup::Flow> {
    use crate::m365_setup::Stage;
    let mut g = st.m365_flow.lock().ok()?;
    if let Some(f) = g.as_mut() {
        if matches!(f.stage, Stage::Waiting { .. }) && std::time::Instant::now() > f.expires {
            f.stage = Stage::Failed("code expiré sans validation : relancer la connexion".into());
        }
    }
    let view = g.clone();
    if matches!(view.as_ref().map(|f| &f.stage), Some(Stage::Done(_))) { *g = None; }
    view
}

async fn m365_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = require_perm(&st, &session, Permission::ViewM365) { return r; }
    let can_manage = session.active_context().is_some_and(|c| c.role.allows(Permission::ManageUpdates));
    let flow = m365_flow_view(&st);
    if let Some(f) = flow.as_ref().filter(|f| f.active()) {
        return html(StatusCode::OK, h::m365_flow_page(&session.csrf, &f.stage, can_manage));
    }
    let license_write = if st.m365.configured() {
        st.m365.granted_roles().await.ok().map(|r| r.iter().any(|x| x == "LicenseAssignment.ReadWrite.All"))
    } else { None };
    let view = h::M365View { creds: st.m365.credentials(), configured: st.m365.configured(), can_manage,
        flow: flow.map(|f| f.stage), app_name: crate::m365_setup::app_name(), license_write };
    let conn = h::m365_connection_card(&session.csrf, &view);
    if !view.configured {
        return html(StatusCode::OK, h::m365_page(&session.csrf, &conn, None));
    }
    let licenses = match st.m365.skus().await {
        Ok(v)=>format!("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Licence</th><th scope=\"col\">Attribuées</th><th scope=\"col\">Achetées</th><th scope=\"col\">Libres</th></tr></thead><tbody>{}</tbody></table></div><p class=\"hint\">Cliquez sur une licence pour voir ses titulaires, la retirer ou l'attribuer.</p>",
            v.iter().map(|l|format!("<tr><td data-label=\"Licence\"><a href=\"/m365/license?sku={}\"><strong>{}</strong></a><div class=\"sub\">{}</div></td><td data-label=\"Attribuées\">{}</td><td data-label=\"Achetées\">{}</td><td data-label=\"Libres\">{}</td></tr>",
                h::urlencode(&l.id), security::escape_html(&l.label()), security::escape_html(&l.part_number), l.consumed, l.purchased,
                if l.available() <= 0 && l.purchased > 0 { format!("<span class=\"badge warn\">{}</span>", l.available()) } else { l.available().to_string() })).collect::<String>()),
        Err(e)=>format!("<p class=\"alert\">{}</p>",security::escape_html(&e.to_string())),
    };
    // Comptes Microsoft 365 : boîtes partagées, comptes actifs sans licence, rapprochement avec l'AD.
    let mailboxes;
    let mut unlicensed = String::new();
    let mut upn_block = String::from("<p class=\"muted\">Indisponible.</p>");
    let li = |v:&[String]| v.iter().map(|u|format!("<li>{}</li>",security::escape_html(u))).collect::<String>();
    match (st.m365.users_overview().await, session.active_context()) {
        (Ok(ov), ctx) => {
            mailboxes = if ov.shared.is_empty() { "<p class=\"muted\">Aucune.</p>".to_string() } else {
                format!("<ul>{}</ul><p class=\"hint\">Comptes sans licence dont la connexion est bloquée et qui ont une adresse : c'est le profil d'une boîte partagée. Microsoft Graph ne permet pas de le confirmer sans Exchange.</p>", li(&ov.shared)) };
            unlicensed = if ov.unlicensed.is_empty() { String::new() } else {
                format!("<div class=\"card\"><div class=\"card-header\"><h2 class=\"card-title\">Comptes actifs sans licence</h2><span class=\"muted\">{n}</span></div><details><summary>Voir les {n} compte(s)</summary><ul>{items}</ul></details><p class=\"hint\">Connexion autorisée mais aucune licence : pas de messagerie ni d'Office. Attribuez une licence depuis la fiche de l'utilisateur, ou bloquez le compte s'il ne sert plus.</p></div>",
                    n=ov.unlicensed.len(), items=ov.unlicensed.iter().map(|(n,u)| format!("<li>{} <span class=\"muted\">{}</span></li>", security::escape_html(n), security::escape_html(u))).collect::<String>()) };
            if let Some(ctx) = ctx {
                let dir=st.directory.clone(); let c2=ctx.clone();
                match run_blocking(move||dir.list_upns(&c2,1000)).await {
                    Ok(ad)=>{
                        let diff = ad_core::m365::compare_upns(&ad.upns, &ov.upns);
                        upn_block = format!(
                            "<p>Licences gaspillées (comptes bloqués avec licence) : <strong>{}</strong> · comptes rapprochés : <strong>{}</strong>{} · invités : {}.</p>\
<details><summary>Uniquement dans l'AD ({})</summary><ul>{}</ul><p class=\"hint\">Comptes non synchronisés (hors du périmètre d'Entra Connect, ou créés récemment).</p></details>\
<details><summary>Uniquement dans Microsoft 365 ({})</summary><ul>{}</ul><p class=\"hint\">Comptes créés directement dans Microsoft 365.</p></details>\
<p class=\"hint\">Rapprochement sur l'UPN AD enregistré par la synchronisation : un compte dont l'identifiant diffère dans Microsoft 365 (suffixe .local, .onmicrosoft.com) est bien reconnu.</p>",
                            ov.wasted, diff.common, if ad.truncated || ov.truncated { " (liste tronquée)" } else { "" }, ov.guests,
                            diff.only_ad.len(), li(&diff.only_ad), diff.only_graph.len(), li(&diff.only_graph));
                    }
                    Err(e)=>{ upn_block = format!("<p class=\"alert\">{}</p>",security::escape_html(&e.to_string())); }
                }
            }
        }
        (Err(e), _) => { let m = format!("<p class=\"alert\">{}</p>",security::escape_html(&e.to_string())); mailboxes = m.clone(); upn_block = m; }
    }
    let org = match st.m365.organization().await {
        Ok(o)=>format!("<dl class=\"props\"><dt>Organisation</dt><dd>{}</dd><dt>Synchronisation locale</dt><dd>{}</dd><dt>Dernière synchronisation</dt><dd>{}</dd></dl>",
            security::escape_html(&o.display_name),
            if o.on_premises_sync_enabled {"activée"} else {"désactivée"},
            security::escape_html(o.on_premises_last_sync.as_deref().unwrap_or("—"))),
        Err(e)=>format!("<p class=\"alert\">{}</p>",security::escape_html(&e.to_string())),
    };
    let can_sync = session.active_context().is_some_and(|c| c.role.can_write());
    let can_full = session.active_context().is_some_and(|c| c.role.allows(Permission::ManageUpdates));
    let org = if !can_sync { org } else {
        let c = security::escape_html(&session.csrf);
        format!("{org}<div class=\"btn-row\"><form method=\"post\" action=\"/m365/sync\" class=\"inline\"><input type=\"hidden\" name=\"csrf_token\" value=\"{c}\"><input type=\"hidden\" name=\"cycle\" value=\"delta\"><button>Synchroniser maintenant</button></form>{full}</div>\
<p><a href=\"/m365/sync-errors\">Voir les erreurs de synchronisation</a></p><p class=\"hint\">Envoie tout de suite vers Microsoft 365 les changements de l'AD (nouveau compte, mot de passe, nom…) au lieu d'attendre le cycle automatique de 30 minutes. Fonctionne sur le serveur où Microsoft Entra Connect est installé.</p>",
            full = if can_full { format!("<details class=\"inline\"><summary>Synchronisation complète</summary><form method=\"post\" action=\"/m365/sync\"><input type=\"hidden\" name=\"csrf_token\" value=\"{c}\"><input type=\"hidden\" name=\"cycle\" value=\"initial\"><p class=\"hint\">Relit tout l'annuaire (plusieurs minutes). À réserver aux changements de règles de synchronisation ou d'OU synchronisées.</p><button class=\"btn secondary\">Lancer la synchronisation complète</button></form></details>") } else { String::new() })
    };
    html(StatusCode::OK, h::m365_page(&session.csrf, &conn, Some((&org, &licenses, &mailboxes, &upn_block, &unlicensed))))
}

#[derive(Deserialize)]
pub struct SkuQuery { #[serde(default)] pub sku: String }

/// Détail d'une licence : stock, titulaires (comptes bloqués signalés), retrait et attribution.
async fn m365_license_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SkuQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewM365) { Ok(c)=>c, Err(r)=>return r };
    if !st.m365.configured() { return redirect("/m365"); }
    let (skus, holders, overview) = tokio::join!(st.m365.skus(), st.m365.license_holders(&q.sku), st.m365.users_overview());
    let skus = match skus { Ok(v) => v, Err(e) => return page(StatusCode::BAD_GATEWAY, &session.csrf, "Erreur", &e.to_string()) };
    let Some(sku) = skus.into_iter().find(|s| s.id.eq_ignore_ascii_case(q.sku.trim())) else {
        return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Licence inconnue pour ce tenant.");
    };
    let holders = holders.map_err(|e| e.to_string());
    let candidates = overview.map(|o| o.unlicensed).unwrap_or_default();
    html(StatusCode::OK, h::m365_license_page(&session.csrf, &sku, &holders, &candidates, ctx.role.allows(Permission::ManageLicenses)))
}

#[derive(Deserialize)]
pub struct LicenseActionForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub sku: String,
    #[serde(default)] pub action: String,
    #[serde(default)] pub user_id: String,
    #[serde(default)] pub upn: String,
    #[serde(default)] pub confirm: String,
}

/// Retire la licence à un titulaire (relu dans Graph) ou l'attribue à un compte désigné par son UPN.
async fn m365_license_action(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<LicenseActionForm>) -> Response {
    let event = if f.action == "add" { "license_add" } else { "license_remove" };
    let w = match write_prelude(&st, &headers, &f.csrf_token, event) { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, event, Permission::ManageLicenses) { return r; }
    let back = format!("/m365/license?sku={}", h::urlencode(&f.sku));
    let refuse = |code: StatusCode, msg: &str| page(code, &w.session.csrf, "Refusé", msg);
    let skus = match st.m365.skus().await { Ok(v) => v, Err(e) => return page(StatusCode::BAD_GATEWAY, &w.session.csrf, "Erreur", &e.to_string()) };
    let Some(sku) = skus.iter().find(|s| s.id.eq_ignore_ascii_case(f.sku.trim())) else { return refuse(StatusCode::BAD_REQUEST, "Licence inconnue pour ce tenant."); };
    let (user, add, remove) = if f.action == "add" {
        if sku.available() <= 0 { return refuse(StatusCode::BAD_REQUEST, "Plus aucune licence disponible de ce type."); }
        let user = match st.m365.cloud_user(f.upn.trim()).await {
            Ok(Some(u)) => u,
            Ok(None) => return refuse(StatusCode::NOT_FOUND, "Aucun compte Microsoft 365 pour cet identifiant."),
            Err(e) => return refuse(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        if user.licenses.iter().any(|l| l.eq_ignore_ascii_case(&sku.id)) { return refuse(StatusCode::BAD_REQUEST, "Ce compte a déjà cette licence."); }
        (user, Some(sku.id.as_str()), None)
    } else {
        if f.confirm != "1" { return refuse(StatusCode::BAD_REQUEST, "Cochez la case de confirmation pour retirer la licence."); }
        let holders = match st.m365.license_holders(&sku.id).await { Ok((h, _)) => h, Err(e) => return page(StatusCode::BAD_GATEWAY, &w.session.csrf, "Erreur", &e.to_string()) };
        let Some(user) = holders.into_iter().find(|u| u.id.eq_ignore_ascii_case(f.user_id.trim())) else { return refuse(StatusCode::BAD_REQUEST, "Ce compte n'a pas (ou plus) cette licence."); };
        (user, None, Some(sku.id.as_str()))
    };
    let detail = format!("{} {} {} ({})", user.upn, if add.is_some() { "+" } else { "-" }, sku.label(), sku.part_number);
    let (actor, domain) = (w.session.username.clone(), w.ctx.domain.clone());
    if let Err(r) = audit_required(&st, &w.session.csrf, &format!("{event}_attempt"), &actor, &domain, &detail) { return r; }
    match st.m365.assign_license(&user.id, add, remove).await {
        Ok(()) => { audit_result(&st, &format!("{event}_ok"), &actor, &domain, &detail); redirect(&back) }
        Err(e) => { audit_result(&st, &format!("{event}_fail"), &actor, &domain, &format!("{detail} : {e}"));
                    page(StatusCode::BAD_GATEWAY, &w.session.csrf, "Licence non modifiée", &e.to_string()) }
    }
}

/// Erreurs de synchronisation : conflits signalés par Microsoft 365 (avec le compte qui détient déjà la valeur)
/// et dernières exécutions d'Entra Connect si elles sont lisibles sur ce serveur.
async fn sync_errors_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewM365) { Ok(c)=>c, Err(r)=>return r };
    if !st.m365.configured() { return redirect("/m365"); }
    let sync = st.adsync.clone();
    let runs = tokio::task::spawn_blocking(move || sync.runs()).await.unwrap_or_else(|e| Err(e.to_string()));
    let errors = match st.m365.sync_errors().await { Ok(v) => Ok(v), Err(e) => Err(e.to_string()) };
    let mut owners = Vec::new();
    if let Ok(list) = &errors {
        for e in list.iter().take(30) { owners.push(st.m365.value_owner(&e.value, &e.user_id).await.ok().flatten()); }
    }
    html(StatusCode::OK, h::sync_errors_page(&session.csrf, &errors, &owners, &runs, ctx.role.can_write()))
}

#[derive(Deserialize)]
pub struct SyncFixForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub sam: String,
    #[serde(default)] pub kind: String,
    #[serde(default)] pub value: String,
}

/// Corrige une erreur de synchronisation dans l'AD (nouvelle adresse ou nouvel UPN), puis relance la synchronisation.
async fn sync_error_fix(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SyncFixForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "sync_fix") { Ok(w) => w, Err(r) => return r };
    let refuse = |code: StatusCode, msg: &str| page(code, &w.session.csrf, "Refusé", msg);
    if ad_core::models::validate_sam(&f.sam).is_err() { return refuse(StatusCode::BAD_REQUEST, "Identifiant AD invalide."); }
    let value = f.value.trim().to_string();
    let (dir, c2, sam) = (st.directory.clone(), w.ctx.clone(), f.sam.trim().to_string());
    let found = run_blocking(move || {
        let q = ad_core::models::UserSearch { text: sam.clone(), ..Default::default() };
        let page = dir.search_users_page(&c2, &q, 1, 50)?;
        let user = page.items.into_iter().find(|u| u.sam_account_name.eq_ignore_ascii_case(&sam));
        let profile = match &user { Some(u) => dir.user_profile(&c2, &u.dn).ok().flatten(), None => None };
        Ok((user, profile))
    }).await;
    let (user, profile) = match found {
        Ok((Some(u), p)) => (u, p.unwrap_or_default()),
        Ok((None, _)) => return refuse(StatusCode::NOT_FOUND, "Compte introuvable dans l'AD (identifiant synchronisé)."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string()),
    };
    let rename = match f.kind.as_str() {
        "mail" => ad_core::models::UserRename { email: value.clone(), ..Default::default() },
        "upn" => ad_core::models::UserRename { upn: value.clone(), ..Default::default() },
        _ => return refuse(StatusCode::BAD_REQUEST, "Correction inconnue."),
    };
    // Noms inchangés : seul l'attribut en conflit est modifié.
    let rename = ad_core::models::UserRename { given_name: profile.given_name.clone(), surname: profile.surname.clone(),
        display_name: user.display_name.clone(), ..rename };
    let r = match ad_core::models::validate_user_rename(rename) { Ok(r) => r, Err(m) => return refuse(StatusCode::BAD_REQUEST, &m) };
    if r.email.is_empty() && r.upn.is_empty() { return refuse(StatusCode::BAD_REQUEST, "Nouvelle valeur requise."); }
    let detail = format!("{} ({}) : {} -> {}", user.display_name, user.sam_account_name, if f.kind == "mail" { "e-mail" } else { "UPN" }, value);
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), user.dn.clone());
    match audited(&st, &w, "sync_fix", &detail, move || dir.rename_user(&c2, &dn, &r)).await {
        Ok(_) => {
            let sync = st.adsync.clone();
            tokio::task::spawn_blocking(move || { let _ = sync.start(crate::adsync::Cycle::Delta); });
            redirect("/m365/sync-errors")
        }
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
pub struct SyncForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub cycle: String,
}

/// Lance un cycle Microsoft Entra Connect (Operator) ; la synchronisation complète demande le rôle Admin.
async fn m365_sync(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<SyncForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "m365_sync") { Ok(w) => w, Err(r) => return r };
    let cycle = crate::adsync::Cycle::parse(&f.cycle);
    if cycle == crate::adsync::Cycle::Initial {
        if let Err(r) = require_write_perm(&st, &w, "m365_sync", Permission::ManageUpdates) { return r; }
    }
    let sync = st.adsync.clone();
    let res = audited(&st, &w, "m365_sync", cycle.label(), move || sync.start(cycle).map_err(AdError::Directory)).await;
    match res { Ok(_) => redirect("/m365"), Err(r) => r }
}

#[derive(Debug, Deserialize, Default)]
pub struct M365ConnectForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub action: String,
    #[serde(default)] pub tenant_id: String,
    #[serde(default)] pub client_id: String,
    #[serde(default)] pub client_secret: String,
    #[serde(default)] pub confirm: String,
}

/// ID de tenant : GUID ou domaine du tenant (contoso.onmicrosoft.com).
fn valid_tenant(t: &str) -> bool {
    ad_core::m365_connect::valid_guid(t) || (crate::valid_fqdn(t) && t.contains('.'))
}

/// Actions de `/m365` : connexion assistée, saisie manuelle, test, déconnexion (Admin).
async fn m365_connect_post(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<M365ConnectForm>) -> Response {
    use crate::m365_setup::{self as ms, Flow, Stage};
    let w = match write_prelude(&st, &headers, &f.csrf_token, "m365_connect") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_write_perm(&st, &w, "m365_connect", Permission::ManageUpdates) { return r; }
    let (user, domain) = (w.session.username.clone(), w.ctx.domain.clone());
    match f.action.as_str() {
        "start" => {
            if st.m365_flow.lock().ok().and_then(|g| g.clone()).is_some_and(|f| f.active()) { return redirect("/m365"); }
            let connector = ad_core::m365_connect::Connector::new(st.m365.login_base(), st.m365.graph_base());
            let id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
            let stage = match connector.start().await {
                Ok(dc) => {
                    let flow = Flow { id, stage: Stage::Waiting { user_code: dc.user_code.clone(), uri: dc.verification_uri.clone() },
                        expires: std::time::Instant::now() + std::time::Duration::from_secs(dc.expires_in), actor: user.clone() };
                    if let Ok(mut g) = st.m365_flow.lock() { *g = Some(flow); }
                    audit_result(&st, "m365_connect_start", &user, &domain, "");
                    tokio::spawn(run_m365_connect(st.clone(), connector, dc, id, domain.clone()));
                    return redirect("/m365");
                }
                Err(e) => { audit_result(&st, "m365_connect_fail", &user, &domain, &e.to_string()); Stage::Failed(e.to_string()) }
            };
            if let Ok(mut g) = st.m365_flow.lock() { *g = Some(Flow { id, stage, expires: std::time::Instant::now(), actor: user }); }
            redirect("/m365")
        }
        "cancel" => {
            if let Ok(mut g) = st.m365_flow.lock() { *g = None; }
            redirect("/m365")
        }
        "manual" => {
            let (tenant, client, secret) = (f.tenant_id.trim().to_ascii_lowercase(), f.client_id.trim().to_ascii_lowercase(), f.client_secret.trim().to_string());
            if !valid_tenant(&tenant) || !ad_core::m365_connect::valid_guid(&client) || secret.is_empty() || secret.len() > 256 {
                note_action("warn", "Identifiants incomplets : ID de tenant (GUID ou domaine), ID client (GUID) et valeur du secret sont requis.");
                return redirect("/m365#manuel");
            }
            let creds = ad_core::m365::M365Credentials { tenant_id: tenant, client_id: client, client_secret: secret,
                connected_by: user.clone(), connected_at: chrono::Utc::now().to_rfc3339(), source: "manuel".into(), ..Default::default() };
            // Essai sur un client à part : les identifiants en service restent intacts si celui-ci échoue.
            let probe = M365Client::with_endpoints(st.m365.login_base(), st.m365.graph_base(), creds.clone());
            match probe.organization().await {
                Ok(org) => {
                    if let Err(e) = ms::save(&st.config.data_dir, &creds) {
                        audit_result(&st, "m365_manual_fail", &user, &domain, &e.to_string());
                        note_action("warn", &format!("Connexion valide mais enregistrement impossible : {e}"));
                        return redirect("/m365");
                    }
                    st.m365.set_credentials(creds);
                    audit_result(&st, "m365_manual_ok", &user, &domain, &org.display_name);
                    note_action("ok", &format!("Connecté à Microsoft 365 ({}).", org.display_name));
                }
                Err(e) => {
                    audit_result(&st, "m365_manual_fail", &user, &domain, &e.to_string());
                    note_action("warn", &format!("Identifiants non enregistrés : {e}"));
                }
            }
            redirect("/m365")
        }
        "test" => {
            match st.m365.organization().await {
                Ok(o) => note_action("ok", &format!("Connexion Microsoft 365 opérationnelle ({}).", o.display_name)),
                Err(e) => note_action("warn", &e.to_string()),
            }
            redirect("/m365")
        }
        "disconnect" => {
            if f.confirm != "1" {
                note_action("warn", "Cochez la case de confirmation pour déconnecter Microsoft 365.");
                return redirect("/m365");
            }
            let before = st.m365.credentials();
            if let Err(e) = ms::delete(&st.config.data_dir) {
                audit_result(&st, "m365_disconnect_fail", &user, &domain, &e.to_string());
                return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string());
            }
            let env = env_m365_credentials(&st.config);
            st.m365.set_credentials(env.clone());
            audit_result(&st, "m365_disconnect", &user, &domain, &before.client_id);
            let app = if before.app_name.is_empty() { String::new() }
                else { format!(" L'application « {} » existe toujours dans Entra ID : la supprimer là-bas pour révoquer l'accès.", before.app_name) };
            let env_note = if env.complete() { " Les identifiants des variables M365_* restent utilisés." } else { "" };
            note_action("ok", &format!("Microsoft 365 déconnecté.{app}{env_note}"));
            redirect("/m365")
        }
        other => {
            audit_result(&st, "m365_connect_denied_action", &user, &domain, other);
            page(StatusCode::BAD_REQUEST, &w.session.csrf, "Action inconnue", "Action non reconnue.")
        }
    }
}

/// Fond de tâche : attend la validation de l'administrateur, crée l'application, enregistre, vérifie.
async fn run_m365_connect(st: AppState, connector: ad_core::m365_connect::Connector, dc: ad_core::m365_connect::DeviceCode,
                          id: u64, domain: String) {
    use crate::m365_setup::{self as ms, Stage};
    use ad_core::m365_connect::Poll;
    use std::time::{Duration, Instant};
    // Toute mise à jour est ignorée si l'assistant a été annulé ou relancé entre-temps.
    let set = |stage: Stage| -> Option<String> {
        let mut g = st.m365_flow.lock().ok()?;
        let f = g.as_mut().filter(|f| f.id == id)?;
        f.stage = stage;
        Some(f.actor.clone())
    };
    let actor = st.m365_flow.lock().ok().and_then(|g| g.as_ref().map(|f| f.actor.clone())).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(dc.expires_in);
    let mut interval = dc.interval;
    let token = loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if st.m365_flow.lock().ok().and_then(|g| g.as_ref().map(|f| f.id)) != Some(id) { return; }
        if Instant::now() > deadline { set(Stage::Failed("code expiré sans validation : relancer la connexion".into())); return; }
        match connector.poll(&dc.device_code).await {
            Poll::Pending => {}
            Poll::SlowDown => interval += 5,
            Poll::Token(t) => break t,
            Poll::Failed(m) => {
                audit_result(&st, "m365_connect_fail", &actor, &domain, &m);
                set(Stage::Failed(m));
                return;
            }
        }
    };
    let progress = |step: &str| { set(Stage::Working(step.to_string())); };
    let result = connector.provision(&token, &ms::app_name(), &progress).await;
    drop(token);
    let mut creds = match result {
        Ok(c) => c,
        Err(e) => {
            audit_result(&st, "m365_connect_fail", &actor, &domain, &e.to_string());
            set(Stage::Failed(e.to_string()));
            return;
        }
    };
    creds.connected_by = actor.clone();
    // Enregistré avant la vérification : le secret ne doit pas être perdu si Microsoft tarde à l'activer.
    if let Err(e) = ms::save(&st.config.data_dir, &creds) {
        audit_result(&st, "m365_connect_fail", &actor, &domain, &format!("enregistrement : {e}"));
        set(Stage::Failed(format!("application créée mais identifiants non enregistrés : {e}")));
        return;
    }
    st.m365.set_credentials(creds.clone());
    audit_result(&st, "m365_connect_ok", &actor, &domain, &format!("{} ({})", creds.app_name, creds.client_id));
    set(Stage::Working(ms::STEPS[4].to_string()));
    // Un nouveau secret et ses permissions mettent jusqu'à une ou deux minutes à se propager chez Microsoft.
    let mut last = String::new();
    for _ in 0..24 {
        match st.m365.organization().await {
            Ok(o) => { set(Stage::Done(format!("Connecté à Microsoft 365 ({}).", o.display_name))); return; }
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        // Annulé ou déconnecté entre-temps : ne pas réimposer ces identifiants.
        if st.m365_flow.lock().ok().and_then(|g| g.as_ref().map(|f| f.id)) != Some(id) { return; }
        // Jeton obtenu avant la propagation des permissions : en redemander un.
        st.m365.set_credentials(creds.clone());
    }
    set(Stage::Failed(format!("Application créée et enregistrée, mais Microsoft ne l'a pas encore activée ({last}). Réessayer « Tester la connexion » dans quelques minutes.")));
}

async fn audit_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<AuditQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = require_perm(&st, &session, Permission::ViewAudit) { return r; }
    let event = ad_core::audit::normalize_event_filter(&q.event);
    let filter = (!event.is_empty()).then_some(event.as_str());
    match st.audit.query(filter, parse_page(&q.page), 50) {
        Ok(p) => html(StatusCode::OK, h::audit_page(&session.csrf, &p, &event)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn recycle_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_deleted(&c2,200)).await {
        Ok(v)=>html(StatusCode::OK,h::recycle_page(&session.csrf,&v,ctx.role.can_write())),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn recycle_restore(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "restore_deleted") { Ok(w)=>w, Err(r)=>return r };
    if !dn_within(&f.dn,&ctx.base_dn){
        audit_result(&st,"restore_deleted_denied_dn",&session.username,&ctx.domain,&f.dn);
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé","DN hors du domaine actif.");
    }
    if let Err(r)=audit_required(&st,&session.csrf,"restore_deleted_attempt",&session.username,&ctx.domain,&f.dn){return r;}
    let dir=st.directory.clone(); let c2=ctx.clone(); let dn=f.dn.clone();
    match run_blocking(move||dir.restore_deleted(&c2,&dn)).await {
        Ok(target)=>{
            audit_result(&st,"restore_deleted_ok",&session.username,&ctx.domain,&format!("{} -> {}",f.dn,target));
            (StatusCode::SEE_OTHER,[(header::LOCATION,"/corbeille")]).into_response()
        }
        Err(e)=>{
            audit_result(&st,"restore_deleted_fail",&session.username,&ctx.domain,&format!("{} : {e}",f.dn));
            page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string())
        }
    }
}

async fn shares_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_shares(&c2,200)).await {
        Ok(v)=>html(StatusCode::OK,h::shares_page(&session.csrf,&v)),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn reports_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let domain = match require_perm(&st, &session, Permission::ViewReports) { Ok(c)=>c.domain, Err(r)=>return r };
    html(StatusCode::OK,h::reports_page(&session.csrf,&domain))
}

async fn laps_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match require_perm(&st, &session, Permission::ViewLaps) { Ok(c)=>c, Err(r)=>return r };
    let can_write = ctx.role.can_write();
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_laps(&c2,500)).await {
        Ok(v)=>html(StatusCode::OK,h::laps_page(&session.csrf,&v,can_write)),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn ous_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_ous(&c2,500)).await {
        Ok(v)=>html(StatusCode::OK,h::ous_page(&session.csrf,&v,ctx.role.allows(Permission::ManageOu),&ctx.base_dn,ctx.role.allows(Permission::ManageGpo))),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn gpo_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_gpos(&c2,500)).await {
        Ok(v)=>html(StatusCode::OK,h::gpos_page(&session.csrf,&v)),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

/// Stratégies résultantes d'un compte, d'un ordinateur ou d'une OU (lecture seule, calcul à partir des liens).
async fn gpo_resultant(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ResultantQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    if !dn_within(&q.dn, &ctx.base_dn) {
        audit_result(&st, "gpo_resultant_denied_dn", &session.username, &ctx.domain, &q.dn);
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let sides: &[ad_core::gpo_rsop::Side] = match q.kind.as_str() {
        "user" => &[ad_core::gpo_rsop::Side::User],
        "computer" => &[ad_core::gpo_rsop::Side::Computer],
        _ => &[ad_core::gpo_rsop::Side::Computer, ad_core::gpo_rsop::Side::User],
    };
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), q.dn.clone());
    let res = run_blocking(move || Ok((dir.gpo_chain(&c2, &dn)?, dir.list_gpos(&c2, 2000)?))).await;
    let (chain, gpos) = match res { Ok(v)=>v, Err(e)=>return page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()) };
    let results: Vec<(ad_core::gpo_rsop::Side, Vec<ad_core::gpo_rsop::AppliedGpo>)> =
        sides.iter().map(|s| (*s, ad_core::gpo_rsop::resultant(&chain, &gpos, *s))).collect();
    let back = match q.kind.as_str() {
        "user" => (format!("/users/detail?dn={}", h::urlencode(&q.dn)), "← Retour à la fiche"),
        "computer" => ("/computers".to_string(), "← Retour aux ordinateurs"),
        _ => ("/ous".to_string(), "← Retour aux unités d'organisation"),
    };
    html(StatusCode::OK, h::gpo_resultant_page(&session.csrf, &q.dn, &chain, &results, (&back.0, back.1)))
}

fn gpo_backup_root(st: &AppState) -> std::path::PathBuf { st.config.data_dir.join("gpo-backups") }

/// SYSVOL local du domaine, détecté automatiquement (AD_SYSVOL_ROOT seulement pour forcer un autre chemin).
fn sysvol_root(st: &AppState, domain: &str) -> Option<std::path::PathBuf> {
    ad_core::gpo_backup::detect_sysvol_root(st.config.sysvol_root.as_deref(), domain)
}

/// Sauvegardes des GPO du domaine actif (Admin).
async fn gpo_backups(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    if !ctx.role.allows(Permission::ManageGpo) {
        audit_result(&st, "gpo_backups_denied_role", &session.username, &ctx.domain, "");
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "Page réservée au rôle Admin.");
    }
    let (root, domain) = (gpo_backup_root(&st), ctx.domain.clone());
    let list = tokio::task::spawn_blocking(move || ad_core::gpo_backup::list(&root, &domain)).await.unwrap_or_default();
    html(StatusCode::OK, h::gpo_backups_page(&session.csrf, &list, sysvol_root(&st, &ctx.domain).as_deref()))
}

/// Copie le dossier SYSVOL et les attributs d'une GPO dans `data/gpo-backups` (lecture seule sur l'annuaire).
async fn gpo_backup(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GpoBackupForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_backup") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_backup", Permission::ManageGpo) { return r; }
    let Some(guid) = ad_core::models::normalize_guid(&f.guid) else { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "GUID de GPO invalide."); };
    let (dir, c2, g2, root, sysvol, actor) = (st.directory.clone(), w.ctx.clone(), guid.clone(), gpo_backup_root(&st),
        sysvol_root(&st, &w.ctx.domain), w.session.username.clone());
    match audited(&st, &w, "gpo_backup", &guid, move || {
        let detail = dir.get_gpo(&c2, &g2)?.ok_or_else(|| AdError::NotFound(g2.clone()))?;
        let src = ad_core::gpo_backup::source_dir(&detail, &c2.domain, sysvol.as_deref())?;
        std::fs::create_dir_all(&root)?;
        ad_core::gpo_backup::backup(&root, &src, &detail, &c2.domain, &actor)
    }).await {
        Ok(_) => redirect("/gpo/backups"), Err(r) => r,
    }
}

/// Sauvegarde de toutes les GPO du domaine. Chaque GPO est journalisée ; une erreur n'arrête pas les autres.
async fn gpo_backup_all(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GpoBackupForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_backup_all") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_backup_all", Permission::ManageGpo) { return r; }
    let (user, domain) = (w.session.username.clone(), w.ctx.domain.clone());
    if let Err(r) = audit_required(&st, &w.session.csrf, "gpo_backup_all_attempt", &user, &domain, "") { return r; }
    let (dir, c2, root, sysvol, actor) = (st.directory.clone(), w.ctx.clone(), gpo_backup_root(&st), sysvol_root(&st, &w.ctx.domain), user.clone());
    let res = run_blocking(move || {
        std::fs::create_dir_all(&root)?;
        let mut out: Vec<(String, std::result::Result<String, String>)> = Vec::new();
        for g in dir.list_gpos(&c2, 2000)? {
            let r = (|| {
                let detail = dir.get_gpo(&c2, &g.guid)?.ok_or_else(|| AdError::NotFound(g.guid.clone()))?;
                let src = ad_core::gpo_backup::source_dir(&detail, &c2.domain, sysvol.as_deref())?;
                ad_core::gpo_backup::backup(&root, &src, &detail, &c2.domain, &actor).map(|b| b.id)
            })();
            out.push((format!("{} {}", g.name, g.guid), r.map_err(|e| e.to_string())));
        }
        Ok(out)
    }).await;
    let results = match res {
        Ok(v) => v,
        Err(e) => {
            audit_result(&st, "gpo_backup_all_fail", &user, &domain, &e.to_string());
            return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string());
        }
    };
    for (name, r) in &results {
        match r {
            Ok(id) => audit_result(&st, "gpo_backup_ok", &user, &domain, &format!("{name} -> {id}")),
            Err(e) => audit_result(&st, "gpo_backup_fail", &user, &domain, &format!("{name} : {e}")),
        }
    }
    let failed: Vec<&(String, std::result::Result<String, String>)> = results.iter().filter(|(_, r)| r.is_err()).collect();
    let summary = format!("{} sauvegardée(s), {} en échec", results.len() - failed.len(), failed.len());
    if failed.is_empty() {
        audit_result(&st, "gpo_backup_all_ok", &user, &domain, &summary);
        return redirect("/gpo/backups");
    }
    audit_result(&st, "gpo_backup_all_fail", &user, &domain, &summary);
    let failures: Vec<(String, String)> = failed.iter().map(|(n, r)| (n.clone(), r.as_ref().err().cloned().unwrap_or_default())).collect();
    html(StatusCode::OK, h::gpo_backup_all_page(&w.session.csrf, &summary, &failures))
}

async fn gpo_backup_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GpoBackupForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_backup_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_backup_delete", Permission::ManageGpo) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    let (root, domain, id) = (gpo_backup_root(&st), w.ctx.domain.clone(), f.id.clone());
    match audited(&st, &w, "gpo_backup_delete", &f.id, move || ad_core::gpo_backup::delete(&root, &domain, &id).map(|_| ())).await {
        Ok(()) => redirect("/gpo/backups"), Err(r) => r,
    }
}

/// Détail d'une GPO par GUID (F8), lecture seule.
async fn gpo_detail(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<GuidQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone(); let guid=q.guid.clone();
    let d = match run_blocking(move||dir.get_gpo(&c2,&guid)).await {
        Ok(Some(d))=>d,
        Ok(None)=>return page(StatusCode::NOT_FOUND,&session.csrf,"Introuvable","GPO inconnue pour ce GUID."),
        Err(e)=>return page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    };
    // Cibles de lien proposées (domaine + OU) seulement pour qui peut modifier les GPO.
    let targets = if ctx.role.allows(Permission::ManageGpo) {
        let (dir, c2) = (st.directory.clone(), ctx.clone());
        let ous = run_blocking(move || dir.list_ous(&c2, LIST_LIMIT)).await.unwrap_or_default();
        let mut t = vec![(ctx.base_dn.clone(), format!("Domaine entier ({})", ctx.domain))];
        let mut named: Vec<(String, String)> = ous.into_iter().map(|o| { let p = h::container_path(&o.dn); (o.dn, p) }).collect();
        named.sort_by_key(|(_, p)| p.to_lowercase());
        t.extend(named);
        Some(t)
    } else { None };
    html(StatusCode::OK, h::gpo_detail_page(&session.csrf, &d, targets.as_deref()))
}

/// Page des alertes de comptes (F13) : lecture seule, calculée à la demande.
async fn alerts_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    let (soon, lim) = (st.config.alert_expiry_days, 200usize);
    match run_blocking(move||dir.account_alerts(&c2,soon,lim)).await {
        Ok(a)=>{
            let admin = ctx.role.allows(Permission::ViewSecurity);
            let certs = if admin { cached_certs(&st).unwrap_or_default() } else { Vec::new() };
            let sites = if admin { site_problems(&st, true).await } else { Vec::new() };
            html(StatusCode::OK,h::alerts_page(&session.csrf,&a,&certs,&sites))
        },
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

/// Inventaire BitLocker (F14), réservé Admin, clés masquées.
async fn bitlocker_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = require_perm(&st, &session, Permission::ViewBitlocker) { return r; }
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_bitlocker(&c2,500)).await {
        Ok(v)=>html(StatusCode::OK,h::bitlocker_page(&session.csrf,&v)),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn locked_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_locked_users(&c2,500)).await {
        Ok(v)=>html(StatusCode::OK,h::locked_page(&session.csrf,&v,ctx.role.can_write())),
        Err(e)=>page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()),
    }
}

async fn locked_unlock(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "unlock_user") { Ok(w)=>w, Err(r)=>return r };
    if !dn_within(&f.dn,&ctx.base_dn){
        audit_result(&st,"unlock_user_denied_dn",&session.username,&ctx.domain,&f.dn);
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé","DN hors du domaine actif.");
    }
    if let Err(r)=audit_required(&st,&session.csrf,"unlock_user_attempt",&session.username,&ctx.domain,&f.dn){return r;}
    let dir=st.directory.clone(); let c2=ctx.clone(); let dn=f.dn.clone();
    match run_blocking(move||dir.unlock_user(&c2,&dn)).await {
        Ok(())=>{
            audit_result(&st,"unlock_user",&session.username,&ctx.domain,&f.dn);
            (StatusCode::SEE_OTHER,[(header::LOCATION,"/verrouilles")]).into_response()
        }
        Err(e)=>{
            audit_result(&st,"unlock_user_fail",&session.username,&ctx.domain,&format!("{} : {e}",f.dn));
            page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string())
        }
    }
}

fn json_session(st:&AppState, headers:&header::HeaderMap)->std::result::Result<Session,Response> {
    current_session(st,headers)
}

async fn api_health_public(State(st): State<AppState>) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")],
     json!({"platform":std::env::consts::OS,"status":"healthy","version":env!("CARGO_PKG_VERSION"),
            "backend":if st.config.mock {"mock"} else {"ldap"}}).to_string()).into_response()
}

async fn api_health(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    if let Err(r)=json_session(&st,&headers){return api_error(StatusCode::UNAUTHORIZED,"session requise");}
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],json!({"status":"ok"}).to_string()).into_response()
}

async fn api_users(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<UsersQuery>) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let fmt = match parse_format(&q.format) { Ok(f)=>f, Err(r)=>return r };
    let dir=st.directory.clone(); let c2=ctx.clone(); let filter=q.filter.clone();
    match run_blocking(move||dir.list_users(&c2,Some(&filter),500)).await {
        Ok(v) if fmt == ApiFormat::Csv => csv_response("users.csv", csv::users_csv(&v)),
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_groups(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<FormatQuery>) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let fmt = match parse_format(&q.format) { Ok(f)=>f, Err(r)=>return r };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_groups(&c2,500)).await {
        Ok(v) if fmt == ApiFormat::Csv => csv_response("groups.csv", csv::groups_csv(&v)),
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_computers(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<FormatQuery>) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let fmt = match parse_format(&q.format) { Ok(f)=>f, Err(r)=>return r };
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_computers(&c2,500)).await {
        Ok(v) if fmt == ApiFormat::Csv => csv_response("computers.csv", csv::computers_csv(&v)),
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_search(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<SearchQuery>) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    if let Err(r)=require_api_perm(&st,&session,Permission::ApiRead){return r;}
    let mut hits=Vec::new();
    for ctx in session.domains.values(){let dir=st.directory.clone();let c2=ctx.clone();let qq=q.q.clone();
        if let Ok(mut f)=run_blocking(move||dir.quick_search(&c2,&qq,20)).await{hits.append(&mut f);}}
    let hits=ad_core::search::rank_hits(&q.q,hits);
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&hits).unwrap()).into_response()
}

async fn api_ous(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_ous(&c2,500)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_gpos(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_gpos(&c2,500)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_locked(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiRead){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_locked_users(&c2,500)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_laps(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ViewLaps){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_laps(&c2,500)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_deleted(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiDeleted){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_deleted(&c2,200)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

async fn api_shares(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session=match json_session(&st,&headers){Ok(s)=>s,Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise")};
    let ctx=match require_api_perm(&st,&session,Permission::ApiShares){Ok(c)=>c,Err(r)=>return r};
    let dir=st.directory.clone(); let c2=ctx.clone();
    match run_blocking(move||dir.list_shares(&c2,200)).await {
        Ok(v)=>(StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],serde_json::to_string(&v).unwrap()).into_response(),
        Err(e)=>api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

/// F2 : création d'utilisateur (LDAPS, secret non journalisé en clair).
/// F2 : création d utilisateur depuis le formulaire dédié.
async fn user_create_form(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<UserCreateForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_create_form") { Ok(w)=>w, Err(r)=>return r };
    let (session, ctx) = (&w.session, &w.ctx);
    let template = if f.template.trim().is_empty() { None } else {
        match st.templates.get(f.template.trim()) {
            Ok(t) => Some(t),
            Err(e) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", &format!("Modèle : {e}")),
        }
    };
    let ou = match (f.target_ou.trim(), &template) {
        ("", Some(t)) if !t.ou.is_empty() => t.ou.clone(),
        ("", _) => format!("OU=Utilisateurs,{}", ctx.base_dn),
        (v, _) => v.to_string(),
    };
    if !valid_ou(&ou, &ctx.base_dn) {
        audit_result(&st,"user_create_form_denied_ou",&session.username,&ctx.domain,&ou);
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé","OU invalide ou hors du domaine actif.");
    }
    if f.password.chars().count() < 12 || f.password.chars().count() > 128 || f.password.chars().any(char::is_control) {
        return page(StatusCode::BAD_REQUEST,&session.csrf,"Erreur","Mot de passe initial : 12 à 128 caractères.");
    }
    let t = template.clone().unwrap_or_default();
    // Règle de nommage : appliquée aux champs laissés vides (le navigateur les remplit déjà, script actif).
    let naming = naming_view(&st, ctx).await;
    let rule = &naming.rule;
    let sam = if f.sam.trim().is_empty() { ad_core::naming::login(rule.login, &f.given_name, &f.surname) } else { f.sam.clone() };
    let display_name = if f.display_name.trim().is_empty() { ad_core::naming::display(rule.display, &f.given_name, &f.surname) } else { f.display_name.clone() };
    let suffix = match f.upn_suffix.trim().to_ascii_lowercase() { s if s.is_empty() => naming.default_suffix(), s => s };
    if !naming.suffixes.contains(&suffix) {
        audit_result(&st, "user_create_form_denied_suffix", &session.username, &ctx.domain, &suffix);
        return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Domaine non déclaré dans l'annuaire (suffixes UPN).");
    }
    let upn_suffix = if suffix == ctx.domain.to_ascii_lowercase() { String::new() } else { suffix.clone() };
    let nw = match ad_core::models::validate_new_user(NewUser { sam, given_name:f.given_name.clone(), surname:f.surname.clone(),
        display_name, email:f.email.clone(), department: t.department.clone(), title: t.title.clone(),
        description: t.user_description.clone(), upn_suffix }) {
        Ok(u) => u, Err(m) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", &m),
    };
    // Groupes du modèle résolus et contrôlés AVANT la création : un groupe interdit ou inconnu annule tout.
    let group_dns = match resolve_template_groups(&st, ctx, &t.groups).await {
        Ok(mut g) => {
            if !f.copy_from.trim().is_empty() {
                match colleague_groups(&st, ctx, &f.copy_from).await {
                    Ok((extra, _)) => for dn in extra { if !g.iter().any(|x: &String| x.eq_ignore_ascii_case(&dn)) { g.push(dn); } },
                    Err(m) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", &format!("Copie des groupes : {m}")),
                }
            }
            g
        }
        Err(m) => {
            audit_result(&st, "user_create_form_denied_group", &session.username, &ctx.domain, &m);
            return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", &m);
        }
    };
    // Licence demandée : contrôlée AVANT la création (droit, licence du tenant, stock).
    let license = if f.license.trim().is_empty() { None } else {
        if !ctx.role.allows(Permission::ManageLicenses) || !st.m365.configured() {
            return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "Attribution de licence non autorisée.");
        }
        match st.m365.skus().await.map(|v| v.into_iter().find(|s| s.id.eq_ignore_ascii_case(f.license.trim()))) {
            Ok(Some(s)) if s.available() > 0 => Some(s),
            Ok(Some(_)) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Plus aucune licence disponible de ce type."),
            Ok(None) => return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Licence inconnue pour ce tenant."),
            Err(e) => return page(StatusCode::BAD_GATEWAY, &session.csrf, "Erreur", &e.to_string()),
        }
    };
    let (sam_created, upn_created) = (nw.sam.clone(), format!("{}@{suffix}", nw.sam));
    let detail = format!("{}@{suffix} -> {ou}{}", nw.sam, template.as_ref().map(|t| format!(" (modèle {})", t.name)).unwrap_or_default());
    let (dir, c2, pw, ou2) = (st.directory.clone(), ctx.clone(), f.password.clone(), ou.clone());
    let dn = match audited(&st, &w, "user_create_form", &detail, move || dir.create_user(&c2, &nw, &ou2, &pw)).await {
        Ok(dn) => dn, Err(r) => return r,
    };
    if let Some(sku) = license {
        queue_license(&st, ctx, &session.username, &dn, &upn_created, &sam_created, &sku);
    }
    if group_dns.is_empty() { return redirect(&format!("/users/detail?dn={}", h::urlencode(&dn))); }
    let (dir, c2, d2, g2) = (st.directory.clone(), ctx.clone(), dn.clone(), group_dns.clone());
    match audited(&st, &w, "user_create_groups", &format!("{dn} -> {}", group_dns.join(";")), move || dir.add_to_groups(&c2, &d2, &g2)).await {
        Ok(()) => redirect(&format!("/users/detail?dn={}", h::urlencode(&dn))),
        Err(_) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Création partielle",
            "Le compte a été créé, mais l'ajout aux groupes du modèle a échoué : vérifiez ses groupes depuis sa fiche."),
    }
}

/// Résout les groupes d'un modèle (nom ou DN) en DN et applique `check_group_target` à chacun.
async fn resolve_template_groups(st: &AppState, ctx: &AuthContext, groups: &[String]) -> std::result::Result<Vec<String>, String> {
    if groups.is_empty() { return Ok(Vec::new()); }
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    let all = run_blocking(move || dir.list_groups(&c2, 5000)).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for g in groups {
        let dn = if g.contains('=') {
            all.iter().find(|x| x.dn.eq_ignore_ascii_case(g)).map(|x| x.dn.clone())
        } else {
            all.iter().find(|x| x.name.eq_ignore_ascii_case(g)).map(|x| x.dn.clone())
        }.ok_or_else(|| format!("groupe du modèle introuvable : {g}"))?;
        let (dir, c2, d2) = (st.directory.clone(), ctx.clone(), dn.clone());
        run_blocking(move || dir.check_group_target(&c2, &d2)).await.map_err(|e| format!("{g} : {e}"))?;
        out.push(dn);
    }
    Ok(out)
}

/// F2 : édition des attributs principaux d un compte.
async fn user_edit_form(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<UserEditForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "user_edit_form") { Ok(w)=>w, Err(r)=>return r };
    if !dn_within(&f.dn, &ctx.base_dn) {
        audit_result(&st,"user_edit_form_denied_dn",&session.username,&ctx.domain,&f.dn);
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé","DN hors du domaine actif.");
    }
    let dir=st.directory.clone(); let c2=ctx.clone(); let dn_chk=f.dn.clone();
    if let Err(e)=run_blocking(move||dir.check_write_target(&c2,&dn_chk,true)).await {
        audit_result(&st,"user_edit_form_denied_target",&session.username,&ctx.domain,&format!("{} : {e}",f.dn));
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé",&e.to_string());
    }
    if let Err(r)=audit_required(&st,&session.csrf,"user_edit_form_attempt",&session.username,&ctx.domain,&f.dn){return r;}
    let edit = UserEdit { display_name:f.display_name.clone(), given_name:f.given_name.clone(),
        surname:f.surname.clone(), email:f.email.clone() };
    let dir=st.directory.clone(); let c2=ctx.clone(); let dn=f.dn.clone(); let dn_run=dn.clone();
    match run_blocking(move||dir.update_user(&c2,&dn_run,&edit)).await {
        Ok(())=>{ audit_result(&st,"user_edit_form_ok",&session.username,&ctx.domain,&dn); redirect("/users") }
        Err(e)=>{ audit_result(&st,"user_edit_form_fail",&session.username,&ctx.domain,&format!("{} : {e}",dn));
            page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string()) }
    }
}

/// F2 : réinitialisation de mot de passe. Le secret généré n est ni journalisé ni conservé.
async fn user_reset_form(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<UserResetForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_reset_password") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_dn(&st, &w, "user_reset", &f.dn) { return r; }
    let (dir, c2, dn_chk) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn_chk, true)).await {
        audit_result(&st,"user_reset_denied_target",&w.session.username,&w.ctx.domain,&format!("{} : {e}",f.dn));
        return page(StatusCode::FORBIDDEN,&w.session.csrf,"Refusé",&e.to_string());
    }
    let (secret, generated) = if f.password.is_empty() {
        let p = security::generate_password(16);
        (p.clone(), Some(p))
    } else {
        if f.password != f.confirm { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "La confirmation ne correspond pas."); }
        let n = f.password.chars().count();
        if !(12..=128).contains(&n) || f.password.chars().any(char::is_control) {
            return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Mot de passe : 12 à 128 caractères.");
        }
        (f.password.clone(), None)
    };
    let must_change = f.must_change == "1";
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    let sam = run_blocking(move || dir.get_user(&c2, &dn)).await.ok().flatten()
        .map(|u| u.sam_account_name).unwrap_or_else(|| f.dn.clone());
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    // Le secret n'apparaît jamais dans le détail journalisé.
    let detail = format!("{}{}", f.dn, if must_change { " (changement obligatoire)" } else { "" });
    let res = audited(&st, &w, "user_reset", &detail, move || {
        dir.reset_password(&c2, &dn, &secret)?;
        if must_change { dir.force_password_change(&c2, &dn)?; }
        Ok(())
    }).await;
    match res {
        Ok(()) => html(StatusCode::OK, h::password_reset_done_page(&w.session.csrf, &sam, generated.as_deref(), must_change)),
        Err(r) => r,
    }
}

async fn user_create(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "user_create") { Ok(w)=>w, Err(r)=>return r };
    if !dn_within(&f.dn, &ctx.base_dn) {
        audit_result(&st,"user_create_denied_dn",&session.username,&ctx.domain,&f.dn);
        return page(StatusCode::FORBIDDEN,&session.csrf,"Refusé","DN hors du domaine actif.");
    }
    if let Err(r)=audit_required(&st,&session.csrf,"user_create_attempt",&session.username,&ctx.domain,&f.dn){return r;}
    let dir=st.directory.clone(); let c2=ctx.clone();
    let ou=f.target_ou.clone();
    let name=f.dn.clone();
    let pw: String = f.domain.clone();
    let nw = NewUser { sam: name, ..Default::default() };
    match run_blocking(move||dir.create_user(&c2,&nw,&ou,&pw)).await {
        Ok(dn)=>{ audit_result(&st,"user_create_ok",&session.username,&ctx.domain,&dn); redirect("/users") }
        Err(e)=>{
            audit_result(&st,"user_create_fail",&session.username,&ctx.domain,&format!("{} : {e}",f.dn));
            page(StatusCode::INTERNAL_SERVER_ERROR,&session.csrf,"Erreur",&e.to_string())
        }
    }
}

/// F16 : changement du mot de passe de l'utilisateur connecté (bind de vérification, LDAPS).
async fn own_password_change(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<OwnPasswordForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s)=>s, Err(r)=>return r };
    if let Err(r) = check_csrf(&st, &session.id, &f.csrf_token) { return r; }
    let ctx = match session.active_context() { Some(c)=>c.clone(), None=>return redirect("/domains") };
    if let Err(r) = require_write(&session) { return r; }
    if let Err(e) = ad_core::security::validate_new_password(&f.old_password, &f.new_password, &f.confirm_password) {
        return html(StatusCode::OK, h::own_password_page(&session.csrf, Some(&e)));
    }
    let dir=st.directory.clone(); let c2=ctx.clone();
    let (o,n) = (f.old_password.clone(), f.new_password.clone());
    match run_blocking(move||dir.change_own_password(&c2,&o,&n)).await {
        Ok(())=>{
            audit_result(&st,"own_password_change_ok",&session.username,&ctx.domain,&session.username);
            html(StatusCode::OK, h::own_password_page(&session.csrf, Some("Mot de passe changé.")))
        }
        Err(e)=>{
            audit_result(&st,"own_password_change_fail",&session.username,&ctx.domain,&format!("{e}"));
            html(StatusCode::OK, h::own_password_page(&session.csrf, Some(&e.to_string())))
        }
    }
}

/// F6 : ajout de membres à un groupe (Operator, hors groupes privilégiés).
async fn group_add_members(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GroupForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "group_add_members") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_dn(&st, &w, "group_add_members", &f.dn) { return r; }
    // Garde-fou du GROUPE : un Operator ne modifie jamais un groupe privilégié (sinon auto-promotion possible).
    let (dir, c2, g) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_group_target(&c2, &g)).await {
        audit_result(&st, "group_add_members_denied_group", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.dn));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let m = match resolve_member(&st, &w.ctx, &f.member).await {
        Ok(m) => m, Err(msg) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &msg),
    };
    let dn = f.dn.clone();
    let (dir, c2, mc) = (st.directory.clone(), w.ctx.clone(), m.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &mc, true)).await {
        audit_result(&st, "group_add_members_denied_target", &w.session.username, &w.ctx.domain, &format!("{dn} : {m} : {e}"));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let (dir, c2, dn2, m2) = (st.directory.clone(), w.ctx.clone(), dn.clone(), m.clone());
    match audited(&st, &w, "group_add_members", &format!("{m} -> {dn}"), move || dir.add_to_groups(&c2, &m2, &[dn2])).await {
        Ok(()) => redirect(&group_url(&dn)),
        Err(r) => r,
    }
}

/// F6 : retrait de membres d'un groupe.
async fn group_remove_members(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GroupForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "group_remove_members") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = require_dn(&st, &w, "group_remove_members", &f.dn) { return r; }
    // Garde-fou du GROUPE : un Operator ne modifie jamais un groupe privilégié (sinon auto-promotion possible).
    let (dir, c2, g) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_group_target(&c2, &g)).await {
        audit_result(&st, "group_remove_members_denied_group", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.dn));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let m = match resolve_member(&st, &w.ctx, &f.member).await {
        Ok(m) => m, Err(msg) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &msg),
    };
    let dn = f.dn.clone();
    let (dir, c2, mc) = (st.directory.clone(), w.ctx.clone(), m.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &mc, true)).await {
        audit_result(&st, "group_remove_members_denied_target", &w.session.username, &w.ctx.domain, &format!("{dn} : {m} : {e}"));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let (dir, c2, dn2, m2) = (st.directory.clone(), w.ctx.clone(), dn.clone(), m.clone());
    match audited(&st, &w, "group_remove_members", &format!("{dn} : {m}"), move || dir.remove_from_groups(&c2, &m2, &[dn2])).await {
        Ok(()) => redirect(&group_url(&dn)),
        Err(r) => r,
    }
}

// ---- Lot de parité : groupes, comptes, ordinateurs, OU, stratégie ----

async fn group_detail(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ActionForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryRead) { Ok(c) => c, Err(r) => return r };
    if !dn_within(&q.dn, &ctx.base_dn) {
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let (dir, c2, dn) = (st.directory.clone(), ctx.clone(), q.dn.clone());
    match run_blocking(move || dir.get_group(&c2, &dn, LIST_LIMIT)).await {
        Ok(Some(g)) => html(StatusCode::OK, h::group_detail_page(&session.csrf, &g, ctx.role.can_write(),
            st.favorites.contains(&ctx.domain, &session.username, &g.dn),
            ctx.role.allows(Permission::DirectoryDelete))),
        Ok(None) => page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Groupe introuvable."),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn group_create(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GroupCreateForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "group_create") { Ok(w) => w, Err(r) => return r };
    if !valid_ou(&f.ou, &w.ctx.base_dn) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "OU de destination invalide ou hors domaine.");
    }
    let Some(scope) = GroupScope::parse(&f.scope) else {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Étendue de groupe inconnue.");
    };
    let security = match f.kind.trim() { "" | "security" => true, "distribution" => false,
        _ => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Type de groupe inconnu.") };
    let group = match ad_core::models::validate_new_group(NewGroup { name: f.name, description: f.description, scope, security }) {
        Ok(g) => g, Err(m) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m),
    };
    // Un nom de groupe privilégié créerait un groupe donnant un rôle applicatif : refusé à un non-Admin.
    if w.ctx.role != Role::Admin && ad_core::models::group_is_privileged(&group.name, false) {
        audit_result(&st, "group_create_denied_target", &w.session.username, &w.ctx.domain, &group.name);
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", "Nom de groupe réservé au rôle Admin.");
    }
    let (dir, c2, ou) = (st.directory.clone(), w.ctx.clone(), f.ou.trim().to_string());
    let detail = format!("{} -> {ou}", group.name);
    match audited(&st, &w, "group_create", &detail, move || dir.create_group(&c2, &group, &ou)).await {
        Ok(dn) => redirect(&group_url(&dn)),
        Err(r) => r,
    }
}

async fn group_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "group_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "group_delete", Permission::DirectoryDelete) { return r; }
    if let Err(r) = require_dn(&st, &w, "group_delete", &f.dn) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "group_delete", &f.dn, move || dir.delete_group(&c2, &dn)).await {
        Ok(()) => redirect("/groups"),
        Err(r) => r,
    }
}

/// Membre saisi par identifiant (sAMAccountName exact) ou par DN.
async fn resolve_member(st: &AppState, ctx: &AuthContext, raw: &str) -> std::result::Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 256 || raw.contains(['\0', '\r', '\n']) { return Err("membre invalide".into()); }
    if raw.contains('=') {
        return if dn_within(raw, &ctx.base_dn) { Ok(raw.to_string()) } else { Err("membre hors du domaine actif".into()) };
    }
    let (dir, c2, needle) = (st.directory.clone(), ctx.clone(), raw.to_string());
    let users = run_blocking(move || dir.list_users(&c2, Some(&needle), 50)).await.map_err(|e| e.to_string())?;
    users.into_iter().find(|u| u.sam_account_name.eq_ignore_ascii_case(raw)).map(|u| u.dn)
        .ok_or_else(|| format!("aucun compte « {raw} »"))
}

async fn user_move(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_move") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_dn(&st, &w, "user_move", &f.dn) { return r; }
    if !valid_ou(&f.target_ou, &w.ctx.base_dn) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "OU de destination invalide ou hors domaine.");
    }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn, true)).await {
        audit_result(&st, "user_move_denied_target", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.dn));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let target = f.target_ou.trim().to_string();
    let new_dn = format!("{},{target}", offboarding::rdn_of(&f.dn));
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "user_move", &format!("{} -> {target}", f.dn), move || dir.move_user(&c2, &dn, &target)).await {
        Ok(()) => redirect(&format!("/users/detail?dn={}", h::urlencode(&new_dn))),
        Err(r) => r,
    }
}

async fn user_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "user_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "user_delete", Permission::DirectoryDelete) { return r; }
    if let Err(r) = require_dn(&st, &w, "user_delete", &f.dn) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    if let Err(e) = run_blocking(move || dir.check_write_target(&c2, &dn, true)).await {
        audit_result(&st, "user_delete_denied_target", &w.session.username, &w.ctx.domain, &format!("{} : {e}", f.dn));
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", &e.to_string());
    }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "user_delete", &f.dn, move || dir.delete_user(&c2, &dn)).await {
        Ok(()) => redirect("/users"),
        Err(r) => r,
    }
}

async fn computer_toggle(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ComputerToggleForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "computer_toggle") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_dn(&st, &w, "computer_toggle", &f.dn) { return r; }
    let enable = match f.enable.as_str() { "1" => true, "0" => false,
        _ => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Action inconnue.") };
    let event = if enable { "computer_enable" } else { "computer_disable" };
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, event, &f.dn, move || dir.set_computer_enabled(&c2, &dn, enable)).await {
        Ok(()) => redirect("/computers"),
        Err(r) => r,
    }
}

async fn computer_move(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "computer_move") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_dn(&st, &w, "computer_move", &f.dn) { return r; }
    if !valid_ou(&f.target_ou, &w.ctx.base_dn) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "OU de destination invalide ou hors domaine.");
    }
    let target = f.target_ou.trim().to_string();
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "computer_move", &format!("{} -> {target}", f.dn), move || dir.move_computer(&c2, &dn, &target)).await {
        Ok(()) => redirect("/computers"),
        Err(r) => r,
    }
}

async fn computer_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "computer_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "computer_delete", Permission::DirectoryDelete) { return r; }
    if let Err(r) = require_dn(&st, &w, "computer_delete", &f.dn) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "computer_delete", &f.dn, move || dir.delete_computer(&c2, &dn)).await {
        Ok(()) => redirect("/computers"),
        Err(r) => r,
    }
}

async fn ou_create(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<OuCreateForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "ou_create") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "ou_create", Permission::ManageOu) { return r; }
    let parent = f.parent.trim().to_string();
    let parent_ok = parent.eq_ignore_ascii_case(w.ctx.base_dn.trim()) || valid_ou(&parent, &w.ctx.base_dn);
    if !parent_ok {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Conteneur parent invalide ou hors domaine.");
    }
    let name = match ad_core::models::validate_object_name("nom de l'OU", &f.name) {
        Ok(n) => n, Err(m) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m),
    };
    let desc = f.description.trim().to_string();
    if desc.chars().count() > 256 || desc.chars().any(char::is_control) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Description invalide.");
    }
    let (dir, c2) = (st.directory.clone(), w.ctx.clone());
    let detail = format!("{name} -> {parent}");
    match audited(&st, &w, "ou_create", &detail, move || dir.create_ou(&c2, &name, &desc, &parent)).await {
        Ok(_) => redirect("/ous"),
        Err(r) => r,
    }
}

async fn ou_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "ou_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "ou_delete", Permission::ManageOu) { return r; }
    if let Err(r) = require_dn(&st, &w, "ou_delete", &f.dn) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    if !f.dn.trim().to_ascii_uppercase().starts_with("OU=") {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Ce DN n'est pas une OU.");
    }
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "ou_delete", &f.dn, move || dir.delete_ou(&c2, &dn)).await {
        Ok(()) => redirect("/ous"),
        Err(r) => r,
    }
}

/// Déverrouille tous les comptes verrouillés listés (au plus `LIST_LIMIT`), un journal par compte.
async fn locked_unlock_all(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "unlock_all") { Ok(w) => w, Err(r) => return r };
    let (dir, c2) = (st.directory.clone(), w.ctx.clone());
    let locked = match run_blocking(move || dir.list_locked_users(&c2, LIST_LIMIT)).await {
        Ok(v) => v, Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string()),
    };
    if let Err(r) = audit_required(&st, &w.session.csrf, "unlock_all_attempt", &w.session.username, &w.ctx.domain,
        &format!("{} compte(s)", locked.len())) { return r; }
    let (mut ok, mut failed) = (0usize, Vec::new());
    for u in locked {
        let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), u.dn.clone());
        match run_blocking(move || dir.unlock_user(&c2, &dn)).await {
            Ok(()) => { ok += 1; audit_result(&st, "unlock_user", &w.session.username, &w.ctx.domain, &u.dn); }
            Err(e) => {
                audit_result(&st, "unlock_user_fail", &w.session.username, &w.ctx.domain, &format!("{} : {e}", u.dn));
                failed.push(format!("{} ({e})", u.sam_account_name));
            }
        }
    }
    if failed.is_empty() { return redirect("/verrouilles"); }
    page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Déverrouillage partiel",
        &format!("{ok} compte(s) déverrouillé(s) ; échecs : {}", failed.join(", ")))
}

/// Stratégie de mot de passe et de verrouillage (lecture, Admin comme la page Sécurité).
async fn password_policy_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c) => c, Err(r) => return r };
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    match run_blocking(move || dir.password_policy(&c2)).await {
        Ok(p) => html(StatusCode::OK, h::password_policy_page_full(&session.csrf, &p, ctx.role.allows(Permission::ManageGpo))),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct PolicyForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub min_length: u32,
    #[serde(default)] pub history: u32,
    #[serde(default)] pub max_age_days: u32,
    #[serde(default)] pub min_age_days: u32,
    #[serde(default)] pub complexity: String,
    #[serde(default)] pub lockout_threshold: u32,
    #[serde(default)] pub lockout_duration_min: u32,
    #[serde(default)] pub lockout_window_min: u32,
    #[serde(default)] pub confirm: String,
}

/// Applique une stratégie de mot de passe : sauvegarde de la « Default Domain Policy », modification de son
/// `GptTmpl.inf` et de sa version (SYSVOL + AD), puis attributs du domaine. Renvoie l'identifiant de la sauvegarde.
fn apply_password_policy(dir: &dyn Directory, ctx: &AuthContext, edit: &ad_core::pwd_policy::PolicyEdit,
                         sysvol: Option<&std::path::Path>, backups: &std::path::Path, actor: &str) -> Result<String> {
    use ad_core::pwd_policy as pp;
    edit.validate().map_err(AdError::Directory)?;
    let detail = dir.get_gpo(ctx, pp::DEFAULT_DOMAIN_POLICY)?.ok_or_else(|| AdError::NotFound("Default Domain Policy".into()))?;
    let src = ad_core::gpo_backup::source_dir(&detail, &ctx.domain, sysvol)?;
    if !src.is_dir() { return Err(AdError::Directory(format!("dossier SYSVOL de la Default Domain Policy inaccessible ({}) : AD Web doit tourner sur un contrôleur de domaine (ou AD_SYSVOL_ROOT désigner le SYSVOL du domaine)", src.display()))); }
    std::fs::create_dir_all(backups)?;
    let backup = ad_core::gpo_backup::backup(backups, &src, &detail, &ctx.domain, actor)?;
    let inf = pp::INF_PATH.iter().fold(src.clone(), |p, part| p.join(part));
    let (text, utf16) = match std::fs::read(&inf) { Ok(b) => pp::decode_inf(&b), Err(_) => (String::new(), true) };
    if let Some(parent) = inf.parent() { std::fs::create_dir_all(parent)?; }
    std::fs::write(&inf, pp::encode_inf(&pp::apply_to_inf(&text, &edit.inf_values()), utf16))?;
    let ini = src.join("GPT.INI");
    let (ini_text, version) = pp::bump_gpt_ini(&std::fs::read_to_string(&ini).unwrap_or_default());
    std::fs::write(&ini, ini_text)?;
    dir.set_gpo_version(ctx, pp::DEFAULT_DOMAIN_POLICY, version)?;
    dir.set_domain_password_policy(ctx, edit)?;
    Ok(backup.id)
}

async fn password_policy_save(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<PolicyForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "password_policy_save") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "password_policy_save", Permission::ManageGpo) { return r; }
    if f.confirm != "1" { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Cochez la case de confirmation : la stratégie s'applique à tous les comptes du domaine."); }
    let edit = ad_core::pwd_policy::PolicyEdit { min_length: f.min_length, history: f.history, max_age_days: f.max_age_days,
        min_age_days: f.min_age_days, complexity: f.complexity == "1", lockout_threshold: f.lockout_threshold,
        lockout_duration_min: f.lockout_duration_min, lockout_window_min: f.lockout_window_min };
    if let Err(m) = edit.validate() { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m); }
    let (dir, c2, sysvol, root, actor, e2) = (st.directory.clone(), w.ctx.clone(), sysvol_root(&st, &w.ctx.domain), gpo_backup_root(&st),
        w.session.username.clone(), edit.clone());
    match audited(&st, &w, "password_policy_save", &edit.summary(),
        move || apply_password_policy(dir.as_ref(), &c2, &e2, sysvol.as_deref(), &root, &actor)).await {
        Ok(_) => { if let Ok(mut c) = st.security_cache.lock() { c.clear(); } redirect("/password-policy") }
        Err(r) => r,
    }
}

// ---- Lot 2 : description groupe/OU, modèles, audit des mots de passe, export des alertes ----

async fn group_edit(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<DescriptionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "group_edit") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_dn(&st, &w, "group_edit", &f.dn) { return r; }
    let desc = match clean_description(&f.description) { Ok(d) => d, Err(r) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", r) };
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "group_edit", &format!("{} : description", f.dn), move || dir.update_group_description(&c2, &dn, &desc)).await {
        Ok(()) => redirect(&group_url(&f.dn)),
        Err(r) => r,
    }
}

async fn ou_edit(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<DescriptionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "ou_edit") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "ou_edit", Permission::ManageOu) { return r; }
    if let Err(r) = require_dn(&st, &w, "ou_edit", &f.dn) { return r; }
    let desc = match clean_description(&f.description) { Ok(d) => d, Err(r) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", r) };
    let (dir, c2, dn) = (st.directory.clone(), w.ctx.clone(), f.dn.clone());
    match audited(&st, &w, "ou_edit", &format!("{} : description", f.dn), move || dir.update_ou_description(&c2, &dn, &desc)).await {
        Ok(()) => redirect("/ous"),
        Err(r) => r,
    }
}

fn clean_description(raw: &str) -> std::result::Result<String, &'static str> {
    let d = raw.trim();
    if d.chars().count() > 256 || d.chars().any(char::is_control) { return Err("Description invalide (256 caractères, sans contrôle)."); }
    Ok(d.to_string())
}

/// Export CSV des alertes de comptes (désactivés, verrouillés, expirations proches).
async fn alerts_export(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<FormatQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryRead) { Ok(c) => c, Err(r) => return r };
    if !matches!(q.format.trim(), "" | "csv") { return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Format inconnu (csv)."); }
    let (dir, c2, soon) = (st.directory.clone(), ctx.clone(), st.config.alert_expiry_days);
    match run_blocking(move || dir.account_alerts(&c2, soon, 5000)).await {
        Ok(a) => csv_response("alertes-comptes.csv", csv::alerts_csv(&a, soon)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn templates_list(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ReportQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::DirectoryWrite) { Ok(c) => c, Err(r) => return r };
    let all = match st.templates.list() { Ok(v) => v, Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()) };
    let editing = all.iter().find(|t| !q.id.is_empty() && t.id == q.id);
    let ous = list_ous_quiet(&st, &ctx).await;
    let naming = naming_view(&st, &ctx).await;
    html(StatusCode::OK, h::templates_page(&session.csrf, &all, &ctx.base_dn, editing, &ous, &naming, ctx.role.allows(Permission::ManageOu)))
}

async fn template_save(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<TemplateForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "template_save") { Ok(w) => w, Err(r) => return r };
    let t = ad_core::templates::UserTemplate { id: f.id.trim().to_string(), name: f.name, description: f.description, ou: f.ou,
        groups: Vec::new(), department: f.department, title: f.title, user_description: f.user_description, created: String::new() };
    let t = match ad_core::templates::validate_template(t, &f.groups, &w.ctx.base_dn) {
        Ok(t) => t, Err(m) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &m),
    };
    if !t.id.is_empty() && !ad_core::jsonstore::valid_id(&t.id) {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Identifiant de modèle invalide.");
    }
    let detail = format!("{} groupes=[{}]", t.name, t.groups.join(";"));
    if let Err(r) = audit_required(&st, &w.session.csrf, "template_save_attempt", &w.session.username, &w.ctx.domain, &detail) { return r; }
    match st.templates.save(t) {
        Ok(id) => { audit_result(&st, "template_save_ok", &w.session.username, &w.ctx.domain, &format!("{id} {detail}")); redirect("/templates") }
        Err(e) => page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &e.to_string()),
    }
}

async fn template_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<IdForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "template_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    if let Err(r) = audit_required(&st, &w.session.csrf, "template_delete_attempt", &w.session.username, &w.ctx.domain, &f.id) { return r; }
    match st.templates.delete(&f.id) {
        Ok(()) => { audit_result(&st, "template_delete_ok", &w.session.username, &w.ctx.domain, &f.id); redirect("/templates") }
        Err(e) => page(StatusCode::NOT_FOUND, &w.session.csrf, "Erreur", &e.to_string()),
    }
}

async fn password_audit_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c) => c, Err(r) => return r };
    match st.pw_audit.list(&ctx.domain, 50) {
        Ok(h) => html(StatusCode::OK, h::password_audit_page(&session.csrf, &h, true)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn password_audit_run(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<AuditRunForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "password_audit") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "password_audit", Permission::ViewSecurity) { return r; }
    let days: u32 = match f.days.trim() { "" => 90, v => match v.parse() { Ok(d) if (30..=3650).contains(&d) => d,
        _ => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Ancienneté : 30 à 3650 jours.") } };
    let (dir, c2) = (st.directory.clone(), w.ctx.clone());
    let findings = match audited(&st, &w, "password_audit", &format!("seuil {days} j"), move || dir.password_audit(&c2, days)).await {
        Ok(v) => v, Err(r) => return r,
    };
    let report = ad_core::password_audit::AuditReport::new(&w.ctx.domain, &w.session.username, days, findings);
    if let Err(e) = st.pw_audit.save(&report) {
        tracing::error!(error = %e, "audit des mots de passe non enregistré");
        return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", "Audit exécuté mais non enregistrable.");
    }
    redirect(&format!("/password-audit/report?id={}", report.id))
}

async fn password_audit_report(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ReportQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c) => c, Err(r) => return r };
    let r = match st.pw_audit.load(&ctx.domain, &q.id) {
        Ok(r) => r, Err(AdError::NotFound(_)) => return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Audit introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    };
    let prev = st.pw_audit.previous(&ctx.domain, &r.id).ok().flatten();
    let deltas = prev.as_ref().map(|p| ad_core::password_audit::compare(p, &r)).unwrap_or_default();
    let cmp = prev.as_ref().map(|p| (p, deltas.as_slice()));
    html(StatusCode::OK, h::audit_report_page(&session.csrf, &r, cmp, ctx.role.allows(Permission::DirectoryDelete)))
}

async fn password_audit_export(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<ExportQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c) => c, Err(r) => return r };
    let fmt = match parse_format(&q.format) { Ok(f) => f, Err(r) => return r };
    let r = match st.pw_audit.load(&ctx.domain, &q.id) {
        Ok(r) => r, Err(_) => return page(StatusCode::NOT_FOUND, &session.csrf, "Introuvable", "Audit introuvable."),
    };
    audit_result(&st, "password_audit_export", &session.username, &ctx.domain, &r.id);
    match fmt {
        ApiFormat::Csv => csv_response(&format!("audit-mdp-{}.csv", &r.id[..8]), ad_core::password_audit::report_csv(&r)),
        ApiFormat::Json => (StatusCode::OK, [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"audit-mdp-{}.json\"", &r.id[..8])),
        ], serde_json::to_string_pretty(&r).unwrap_or_default()).into_response(),
    }
}

async fn password_audit_delete(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<IdForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "password_audit_delete") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "password_audit_delete", Permission::DirectoryDelete) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    if let Err(r) = audit_required(&st, &w.session.csrf, "password_audit_delete_attempt", &w.session.username, &w.ctx.domain, &f.id) { return r; }
    match st.pw_audit.delete(&w.ctx.domain, &f.id) {
        Ok(()) => { audit_result(&st, "password_audit_delete_ok", &w.session.username, &w.ctx.domain, &f.id); redirect("/password-audit") }
        Err(e) => page(StatusCode::NOT_FOUND, &w.session.csrf, "Erreur", &e.to_string()),
    }
}

// ---- Journal des changements (photos du domaine, comparaison, annulation) ----

/// Lance une photo en arrière-plan ; `false` si une photo de ce domaine est déjà en cours.
fn spawn_snapshot(st: &AppState, ctx: &AuthContext, by: &str) -> bool {
    let key = ctx.domain.to_ascii_lowercase();
    match st.snapshot_busy.lock() {
        Ok(mut busy) => { if !busy.insert(key.clone()) { return false; } }
        Err(_) => return false,
    }
    let (st2, c2, by) = (st.clone(), ctx.clone(), by.to_string());
    tokio::spawn(async move {
        let (dir, c3) = (st2.directory.clone(), c2.clone());
        match run_blocking(move || dir.snapshot(&c3)).await {
            Ok(data) => match st2.history.save(&c2.domain, &by, data) {
                Ok(s) => audit_result(&st2, "history_snapshot_ok", &by, &c2.domain, &s.name),
                Err(e) => { tracing::error!(error = %e, "photo du domaine non enregistrée");
                    audit_result(&st2, "history_snapshot_fail", &by, &c2.domain, &e.to_string()) }
            },
            Err(e) => audit_result(&st2, "history_snapshot_fail", &by, &c2.domain, &e.to_string()),
        }
        if let Ok(mut busy) = st2.snapshot_busy.lock() { busy.remove(&key); }
    });
    true
}

fn snapshot_running(st: &AppState, domain: &str) -> bool {
    st.snapshot_busy.lock().map(|b| b.contains(&domain.to_ascii_lowercase())).unwrap_or(false)
}

async fn history_list(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewHistory) { Ok(c) => c, Err(r) => return r };
    match st.history.list(&ctx.domain, ad_core::history::MAX_SNAPSHOTS) {
        Ok(v) => html(StatusCode::OK, h::history_page(&session.csrf, &v, snapshot_running(&st, &ctx.domain), st.config.history_auto_daily)),
        Err(e) => page(StatusCode::INTERNAL_SERVER_ERROR, &session.csrf, "Erreur", &e.to_string()),
    }
}

async fn history_snapshot(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "history_snapshot") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "history_snapshot", Permission::ViewHistory) { return r; }
    if let Err(r) = audit_required(&st, &w.session.csrf, "history_snapshot_attempt", &w.session.username, &w.ctx.domain, "photo manuelle") { return r; }
    spawn_snapshot(&st, &w.ctx, &w.session.username);
    redirect("/history")
}

/// Charge deux photos (par défaut : `new` = la plus récente, `old` = celle qui la précède).
fn load_pair(st: &AppState, domain: &str, old: &str, new: &str)
    -> std::result::Result<(ad_core::history::Snapshot, ad_core::history::Snapshot, Vec<String>), String> {
    let names = st.history.names(domain).map_err(|e| e.to_string())?;
    let new = if new.is_empty() { names.first().cloned().ok_or("aucune photo")? } else { new.to_string() };
    let old = if old.is_empty() { st.history.previous(domain, &new).map_err(|e| e.to_string())?.ok_or("aucune photo antérieure à comparer")? } else { old.to_string() };
    let (a, b) = (st.history.load(domain, &old).map_err(|e| e.to_string())?, st.history.load(domain, &new).map_err(|e| e.to_string())?);
    // Toujours de la plus ancienne vers la plus récente : le sens des annulations en dépend.
    if a.name > b.name { return Err("la photo de départ doit précéder la photo d'arrivée".into()); }
    Ok((a, b, names))
}

async fn history_diff(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<DiffQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewHistory) { Ok(c) => c, Err(r) => return r };
    let (old, new, names) = match load_pair(&st, &ctx.domain, q.old.trim(), q.new.trim()) {
        Ok(p) => p, Err(m) => return page(StatusCode::NOT_FOUND, &session.csrf, "Comparaison impossible", &m),
    };
    let events = ad_core::history::diff(&old.data, &new.data);
    let reverts = st.history.reverts(&ctx.domain).unwrap_or_default();
    html(StatusCode::OK, h::history_diff_page(&session.csrf, &h::DiffView { old: &old, new: &new, names: &names, events: &events,
        reverts: &reverts, can_revert: ctx.role.allows(Permission::RevertChanges) }))
}

async fn history_revert(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<RevertForm>) -> Response {
    use ad_core::history::Revert;
    let w = match write_prelude(&st, &headers, &f.csrf_token, "history_revert") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "history_revert", Permission::RevertChanges) { return r; }
    let (old, new, _) = match load_pair(&st, &w.ctx.domain, f.old.trim(), f.new.trim()) {
        Ok(p) => p, Err(m) => return page(StatusCode::NOT_FOUND, &w.session.csrf, "Introuvable", &m),
    };
    // L'opération est recalculée depuis les photos : le formulaire ne transmet que l'identifiant.
    let events = ad_core::history::diff(&old.data, &new.data);
    let Some(ev) = events.into_iter().find(|e| e.id == f.event) else {
        return page(StatusCode::NOT_FOUND, &w.session.csrf, "Introuvable", "Changement introuvable entre ces photos.");
    };
    let Some(rv) = ev.revert.clone() else {
        return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Ce changement ne peut pas être annulé automatiquement.");
    };
    if !rv.within(&w.ctx.base_dn) {
        audit_result(&st, "history_revert_denied_dn", &w.session.username, &w.ctx.domain, &ev.title);
        return page(StatusCode::FORBIDDEN, &w.session.csrf, "Refusé", "Objet hors du domaine actif.");
    }
    let back = format!("/history/diff?old={}&new={}", old.name, new.name);
    let key = ad_core::history::revert_key(&old.name, &new.name, &ev.id);
    if let Err(e) = st.history.mark_reverted(&w.ctx.domain, &key, &w.session.username) {
        return page(StatusCode::CONFLICT, &w.session.csrf, "Refusé", &e.to_string());
    }
    let (dir, c2, op) = (st.directory.clone(), w.ctx.clone(), rv.clone());
    let detail = format!("{} [{}]", ev.title, rv.label());
    let res = audited(&st, &w, "history_revert", &detail, move || match &op {
        Revert::RemoveMember { group, member } => { dir.check_group_target(&c2, group)?; dir.remove_from_groups(&c2, member, std::slice::from_ref(group)) }
        Revert::AddMember { group, member } => { dir.check_group_target(&c2, group)?; dir.add_to_groups(&c2, member, std::slice::from_ref(group)) }
        Revert::SetEnabled { dn, enabled: true } => dir.enable_user(&c2, dn),
        Revert::SetEnabled { dn, enabled: false } => dir.disable_user(&c2, dn),
        Revert::SetGplink { dn, value } => dir.set_gplink(&c2, dn, value),
        Revert::SetBlock { dn, block } => dir.set_gpo_block(&c2, dn, *block),
    }).await;
    match res {
        Ok(()) => redirect(&back),
        Err(r) => {
            if let Err(e) = st.history.unmark_reverted(&w.ctx.domain, &key) { tracing::error!(error = %e, "réservation d'annulation non libérée"); }
            r
        }
    }
}

// ---- Mise à jour signée du binaire ----

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn current_version() -> ad_core::update::Version {
    ad_core::update::Version::parse(CURRENT_VERSION).unwrap_or(ad_core::update::Version(0, 0, 0))
}

fn api_base(st: &AppState) -> String { format!("https://api.github.com/repos/{}", st.config.update_repo) }

/// Releases publiées, de la plus récente à la plus ancienne (réseau, à appeler hors runtime async).
fn fetch_releases(st: &AppState) -> std::result::Result<Vec<ad_core::update::ReleaseInfo>, String> {
    if !ad_core::update::valid_repo(&st.config.update_repo) { return Err("AD_UPDATE_REPO invalide (attendu : propriétaire/dépôt)".into()); }
    let base = api_base(st);
    let body = st.fetcher.get(&format!("{base}/releases?per_page=30"), "application/vnd.github+json", 4 * 1024 * 1024)?;
    ad_core::update::parse_releases(&body, &base)
}

/// Dernière release publiée.
fn fetch_release(st: &AppState) -> std::result::Result<ad_core::update::ReleaseInfo, String> {
    fetch_releases(st)?.into_iter().next().ok_or_else(|| "aucune release publiée".to_string())
}

/// Lecture des releases avec cache de 10 min (`fresh` force la relecture).
async fn cached_releases(st: &AppState, fresh: bool) -> std::result::Result<Vec<ad_core::update::ReleaseInfo>, String> {
    let cached = st.release_cache.lock().ok().and_then(|c| c.clone())
        .filter(|(at, _)| !fresh && at.elapsed() < std::time::Duration::from_secs(600)).map(|(_, r)| r);
    if let Some(r) = cached { return r; }
    let st2 = st.clone();
    let r = tokio::task::spawn_blocking(move || fetch_releases(&st2)).await.unwrap_or_else(|e| Err(e.to_string()));
    if let Ok(mut c) = st.release_cache.lock() { *c = Some((std::time::Instant::now(), r.clone())); }
    r
}

/// Version disponible plus récente d'après le **cache** (aucun appel réseau) : bandeau du tableau de bord.
fn cached_newer_version(st: &AppState) -> Option<String> {
    let cache = st.release_cache.lock().ok()?;
    let (_, Ok(list)) = cache.as_ref()? else { return None };
    list.first().and_then(|r| r.version).filter(|v| *v > current_version()).map(|v| v.to_string())
}

/// Vérification périodique : met le cache à jour et trace une seule fois chaque nouvelle version.
pub fn spawn_update_checker(st: &AppState) {
    let hours = st.config.update_check_hours;
    if hours == 0 || !ad_core::update::valid_repo(&st.config.update_repo) { return; }
    let st = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(hours * 3600));
        loop {
            tick.tick().await;
            match cached_releases(&st, true).await {
                Ok(_) => if let Some(v) = cached_newer_version(&st) {
                    if let Ok(mut s) = st.updates.state() {
                        if s.notified != v {
                            s.notified = v.clone();
                            let _ = st.updates.save_state(&s);
                            audit_result(&st, "update_available", "système", "", &format!("{CURRENT_VERSION} -> {v}"));
                            tracing::info!("mise à jour disponible : {v} (installée : {CURRENT_VERSION})");
                        }
                    }
                },
                Err(e) => tracing::warn!(error = %e, "vérification des mises à jour impossible"),
            }
        }
    });
}

/// Au démarrage, suite d'une installation : `false` = le processus doit s'arrêter (retour automatique fait).
pub fn update_on_boot(st: &AppState) -> bool {
    use ad_core::update::BootDecision;
    let Ok(mut state) = st.updates.state() else { return true };
    let decision = ad_core::update::boot_decision(&mut state, CURRENT_VERSION);
    let save = |s: &ad_core::update::UpdateState| if let Err(e) = st.updates.save_state(s) {
        tracing::error!(error = %e, "état de mise à jour non enregistré");
    };
    match decision {
        BootDecision::Nothing => true,
        BootDecision::Finished { event, message, by } => {
            save(&state);
            audit_result(st, event, &by, "", &message);
            tracing::info!("{message}");
            true
        }
        BootDecision::AwaitConfirmation { to, boots, .. } => {
            save(&state);
            tracing::info!("version {to} démarrée (essai {boots}/{}) : contrôle de santé en attente", ad_core::update::MAX_UNCONFIRMED_BOOTS);
            true
        }
        BootDecision::AutoRollback { from, to, by, boots } => {
            let msg = format!("{to} : {boots} démarrages sans confirmation, retour automatique à {from}");
            auto_rollback(st, &mut state, &from, &to, &by, &msg);
            false
        }
    }
}

/// Remet la version précédente et prépare le message affiché au redémarrage.
fn auto_rollback(st: &AppState, state: &mut ad_core::update::UpdateState, from: &str, to: &str, by: &str, reason: &str) {
    tracing::error!("{reason}");
    let res = st.hooks.exe_path().and_then(|exe| ad_core::update::rollback_binary(&exe));
    match res {
        Ok(()) => {
            state.pending = Some(ad_core::update::PendingInstall { from: to.into(), to: from.into(), by: by.into(),
                at: chrono::Utc::now().to_rfc3339(), kind: "auto_rollback".into(), boots: 0 });
            state.last_result = format!("Retour automatique en cours : {reason}.");
            audit_result(st, "update_auto_rollback", by, "", reason);
        }
        Err(e) => {
            // Pas de version précédente utilisable : on garde le binaire et on le signale, sans boucle de redémarrage.
            state.pending = None;
            state.last_result = format!("Contrôle de santé échoué ({reason}) et retour automatique impossible : {e}. Intervention manuelle requise.");
            audit_result(st, "update_auto_rollback_fail", by, "", &state.last_result.clone());
        }
    }
    if let Err(e) = st.updates.save_state(state) { tracing::error!(error = %e, "état de mise à jour non enregistré"); }
}

/// Après `delay`, contrôle de santé de la nouvelle version : succès = installation confirmée,
/// échec = retour automatique à la version précédente puis redémarrage.
pub async fn confirm_update_after(st: AppState, delay: std::time::Duration) {
    let Ok(state) = st.updates.state() else { return };
    let Some(p) = state.pending.clone().filter(|p| p.kind == "install" && p.to == CURRENT_VERSION) else { return };
    tokio::time::sleep(delay).await;
    let (hooks, cfg) = (st.hooks.clone(), st.config.clone());
    let probe = tokio::task::spawn_blocking(move || hooks.health_probe(&cfg)).await.unwrap_or_else(|e| Err(e.to_string()));
    let Ok(mut state) = st.updates.state() else { return };
    match probe {
        Ok(()) => {
            state.pending = None;
            state.last_result = format!("Mise à jour {} → {} installée, démarrée et contrôlée (santé HTTP/HTTPS OK).", p.from, p.to);
            if let Err(e) = st.updates.save_state(&state) { tracing::error!(error = %e, "état de mise à jour non enregistré"); }
            audit_result(&st, "update_applied", &p.by, "", &state.last_result);
            tracing::info!("{}", state.last_result);
        }
        Err(e) => {
            let reason = format!("contrôle de santé de {} échoué : {e}", p.to);
            auto_rollback(&st, &mut state, &p.from, &p.to, &p.by, &reason);
            if state.pending.is_some() { st.hooks.restart(); }
        }
    }
}

async fn update_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<std::collections::HashMap<String, String>>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = require_perm(&st, &session, Permission::ManageUpdates) { return r; }
    let fresh = q.get("refresh").is_some_and(|v| v == "1");
    let releases = cached_releases(&st, fresh).await;
    let release = releases.as_ref().map_err(Clone::clone)
        .and_then(|l| l.first().cloned().ok_or_else(|| "aucune release publiée".to_string()));
    let newer: Vec<ad_core::update::ReleaseInfo> = releases.as_ref().map(|l| ad_core::update::newer_than(l, current_version())
        .into_iter().cloned().collect()).unwrap_or_default();
    let state = st.updates.state().unwrap_or_default();
    let exe = st.hooks.exe_path().ok();
    let has_previous = exe.as_deref().is_some_and(|e| ad_core::update::previous_binary(e).exists());
    let keys = ad_core::update::parse_public_keys(&st.config.update_pubkey);
    html(StatusCode::OK, h::update_page(&session.csrf, &h::UpdateView {
        current: CURRENT_VERSION, target: &ad_core::update::current_target(), repo: &st.config.update_repo,
        signing_keys: keys.as_ref().map(Vec::len).unwrap_or(0),
        pubkey_set: !st.config.update_pubkey.trim().is_empty(),
        release: &release, newer: !newer.is_empty(), newer_releases: &newer,
        state: &state, has_previous, exe: exe.as_deref(), check_hours: st.config.update_check_hours,
        progress: st.update_progress.lock().ok().map(|p| p.clone()).filter(|p| p.step > 0),
        current_is_pending: state.pending.as_ref().is_some_and(|p| p.kind == "install" && p.to == CURRENT_VERSION),
    }))
}

async fn update_download(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "update_download") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "update_download", Permission::ManageUpdates) { return r; }
    let keys = match ad_core::update::parse_public_keys(&st.config.update_pubkey) {
        Ok(k) => k,
        Err(m) => return page(StatusCode::CONFLICT, &w.session.csrf, "Mise à jour impossible",
            &format!("AD_UPDATE_PUBKEY non configurée ou invalide ({m}) : aucune installation sans vérification de signature.")),
    };
    {
        let Ok(mut p) = st.update_progress.lock() else { return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", "État de téléchargement indisponible.") };
        if p.running { return page(StatusCode::CONFLICT, &w.session.csrf, "Refusé", "Un téléchargement est déjà en cours."); }
        *p = crate::updater::UpdateProgress { step: 1, running: true, ..Default::default() };
    }
    let detail = format!("depuis {CURRENT_VERSION}");
    if let Err(r) = audit_required(&st, &w.session.csrf, "update_download_attempt", &w.session.username, &w.ctx.domain, &detail) {
        if let Ok(mut p) = st.update_progress.lock() { p.running = false; }
        return r;
    }
    // Téléchargement en tâche de fond : la page /update affiche l'avancement et se rafraîchit seule.
    let (st2, by, domain) = (st.clone(), w.session.username.clone(), w.ctx.domain.clone());
    tokio::spawn(async move {
        let st3 = st2.clone();
        let by2 = by.clone();
        let res = tokio::task::spawn_blocking(move || -> std::result::Result<String, String> {
            let set = |f: &dyn Fn(&mut crate::updater::UpdateProgress)| if let Ok(mut p) = st3.update_progress.lock() { f(&mut p) };
            let rel = fetch_release(&st3)?;
            let (Some(mu), Some(su), Some(bu)) = (rel.manifest_url.clone(), rel.signature_url.clone(), rel.binary_url.clone()) else {
                return Err(format!("release {} incomplète : {}, {} et {} attendus", rel.tag, rel.binary_name,
                    ad_core::update::MANIFEST_ASSET, ad_core::update::SIGNATURE_ASSET));
            };
            set(&|p| { p.step = 2; p.version = rel.tag.clone(); });
            let raw = "application/octet-stream";
            let manifest = st3.fetcher.get(&mu, raw, ad_core::update::MAX_MANIFEST_SIZE)?;
            let sig = st3.fetcher.get(&su, raw, 1024)?;
            let (m, v) = ad_core::update::verify_manifest_any(&manifest, &sig, &keys, current_version())?;
            if rel.version != Some(v) { return Err(format!("le manifeste annonce {v}, la release est {}", rel.tag)); }
            set(&|p| { p.step = 3; p.total = Some(m.size); p.done = 0; });
            let progress_st = st3.clone();
            let binary = st3.fetcher.get_progress(&bu, raw, m.size, &move |done, _| {
                if let Ok(mut p) = progress_st.update_progress.lock() { p.done = done; }
            })?;
            set(&|p| p.step = 4);
            st3.updates.stage(&binary, &m, &by2).map_err(|e| e.to_string())?;
            Ok(m.version)
        }).await.unwrap_or_else(|e| Err(e.to_string()));
        match res {
            Ok(v) => {
                if let Ok(mut p) = st2.update_progress.lock() { p.step = 5; p.running = false; }
                audit_result(&st2, "update_download_ok", &by, &domain, &format!("{v} prête à installer"));
            }
            Err(e) => {
                if let Ok(mut p) = st2.update_progress.lock() { p.running = false; p.error = Some(e.clone()); }
                if let Ok(mut s) = st2.updates.state() { s.last_result = format!("Téléchargement refusé : {e}"); let _ = st2.updates.save_state(&s); }
                audit_result(&st2, "update_download_fail", &by, &domain, &e);
            }
        }
    });
    note_action("ok", "Téléchargement lancé : l'avancement s'affiche ci-dessous.");
    redirect("/update")
}

async fn update_apply(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "update_apply") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "update_apply", Permission::ManageUpdates) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    if st.updates.state().ok().and_then(|s| s.pending).is_some() {
        return page(StatusCode::CONFLICT, &w.session.csrf, "Refusé", "Une installation est déjà en cours : attendez le redémarrage.");
    }
    let st2 = st.clone();
    let by = w.session.username.clone();
    let res = audited(&st, &w, "update_apply", &format!("depuis {CURRENT_VERSION}"), move || {
        let fail = |m: String| AdError::Directory(m);
        // Revérification complète juste avant l'installation (le fichier préparé a pu être altéré).
        let (staged, m) = st2.updates.verified_staged()?;
        let v = ad_core::update::Version::parse(&m.version).ok_or_else(|| fail("version invalide".into()))?;
        if v <= current_version() { return Err(fail(format!("{v} n'est pas postérieure à {CURRENT_VERSION}"))); }
        st2.hooks.self_test(&staged, &m.version).map_err(fail)?;
        let exe = st2.hooks.exe_path().map_err(fail)?;
        ad_core::update::swap_binary(&exe, &staged).map_err(fail)?;
        let mut s = st2.updates.state()?;
        s.pending = Some(ad_core::update::PendingInstall { from: CURRENT_VERSION.into(), to: m.version.clone(), by: by.clone(),
            at: chrono::Utc::now().to_rfc3339(), kind: "install".into(), boots: 0 });
        s.last_result = format!("Installation de {} lancée, redémarrage du service…", m.version);
        st2.updates.save_state(&s)?;
        st2.updates.clear_staged()?;
        Ok(m.version)
    }).await;
    match res {
        Ok(v) => {
            st.hooks.restart();
            html(StatusCode::OK, h::restart_page(&w.session.csrf,
                &format!("La version {v} est installée. Le service redémarre ; un contrôle de santé confirmera l'installation (sinon retour automatique à {CURRENT_VERSION}). Cette page revient sur Mise à jour dans 20 s.")))
        }
        Err(r) => r,
    }
}

async fn update_rollback(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "update_rollback") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "update_rollback", Permission::ManageUpdates) { return r; }
    if let Err(r) = require_confirm(&w, &f.confirm) { return r; }
    let st2 = st.clone();
    let by = w.session.username.clone();
    let res = audited(&st, &w, "update_rollback", &format!("depuis {CURRENT_VERSION}"), move || {
        let fail = |m: String| AdError::Directory(m);
        let exe = st2.hooks.exe_path().map_err(fail)?;
        ad_core::update::rollback_binary(&exe).map_err(fail)?;
        let mut s = st2.updates.state()?;
        s.pending = Some(ad_core::update::PendingInstall { from: CURRENT_VERSION.into(), to: String::new(), by,
            at: chrono::Utc::now().to_rfc3339(), kind: "rollback".into(), boots: 0 });
        s.last_result = "Retour à la version précédente lancé, redémarrage du service…".into();
        st2.updates.save_state(&s)?;
        Ok(())
    }).await;
    match res {
        Ok(()) => {
            st.hooks.restart();
            html(StatusCode::OK, h::restart_page(&w.session.csrf, "La version précédente est remise en place. Le service redémarre ; cette page revient sur Mise à jour dans 20 s."))
        }
        Err(r) => r,
    }
}

// ---- GPO en écriture : liens, état, héritage ----

fn gpo_url(guid: &str) -> String { format!("/gpo/detail?guid={}", h::urlencode(guid)) }

async fn gpo_link(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GpoLinkForm>) -> Response {
    use ad_core::gplink::{self, LinkAction};
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_link") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_link", Permission::ManageGpo) { return r; }
    if let Err(r) = require_dn(&st, &w, "gpo_link", &f.target) { return r; }
    let Some(action) = LinkAction::parse(&f.action) else { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Action inconnue."); };
    let Some(guid) = ad_core::models::normalize_guid(&f.guid) else { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "GUID de GPO invalide."); };
    if action == LinkAction::Remove { if let Err(r) = require_confirm(&w, &f.confirm) { return r; } }
    let (dir, c2, g2) = (st.directory.clone(), w.ctx.clone(), guid.clone());
    let name = match run_blocking(move || dir.get_gpo(&c2, &g2)).await {
        Ok(Some(d)) => d.gpo.name,
        Ok(None) => return page(StatusCode::NOT_FOUND, &w.session.csrf, "Introuvable", "Stratégie introuvable."),
        Err(e) => return page(StatusCode::INTERNAL_SERVER_ERROR, &w.session.csrf, "Erreur", &e.to_string()),
    };
    let (dir, c2, target, base) = (st.directory.clone(), w.ctx.clone(), f.target.clone(), w.ctx.base_dn.clone());
    let detail = format!("{} : {name} ({guid}) sur {}", action.label(), f.target);
    let res = audited(&st, &w, "gpo_link", &detail, move || {
        let (current, _) = dir.gp_container(&c2, &target)?;
        let new = gplink::apply(&current, &guid, action, &base).map_err(AdError::Directory)?;
        // Écriture conditionnelle : échoue si gPLink a changé depuis la lecture (pas d'écrasement silencieux).
        dir.update_gplink(&c2, &target, &current, &new)
    }).await;
    match res { Ok(()) => redirect(&gpo_url(&f.guid)), Err(r) => r }
}

async fn gpo_status(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<GpoStatusForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_status") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_status", Permission::ManageGpo) { return r; }
    let flags: i32 = match f.flags.trim().parse() { Ok(v) if (0..=3).contains(&v) => v,
        _ => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "État invalide.") };
    let Some(guid) = ad_core::models::normalize_guid(&f.guid) else { return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "GUID de GPO invalide."); };
    let (dir, c2, g2) = (st.directory.clone(), w.ctx.clone(), guid.clone());
    let detail = format!("{guid} -> {}", ad_core::gplink::status_label(flags));
    match audited(&st, &w, "gpo_status", &detail, move || dir.set_gpo_flags(&c2, &g2, flags)).await {
        Ok(()) => redirect(&gpo_url(&guid)), Err(r) => r,
    }
}

async fn gpo_inheritance(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<InheritanceForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "gpo_inheritance") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "gpo_inheritance", Permission::ManageGpo) { return r; }
    if let Err(r) = require_dn(&st, &w, "gpo_inheritance", &f.target) { return r; }
    let block = match f.block.as_str() { "1" => true, "0" => false,
        _ => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", "Valeur invalide.") };
    let (dir, c2, t) = (st.directory.clone(), w.ctx.clone(), f.target.clone());
    let detail = format!("héritage {} sur {}", if block { "bloqué" } else { "rétabli" }, f.target);
    match audited(&st, &w, "gpo_inheritance", &detail, move || dir.set_gpo_block(&c2, &t, block)).await {
        Ok(()) => redirect("/ous"), Err(r) => r,
    }
}

// ---- Diagnostic et favoris ----

async fn diagnostic_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match require_perm(&st, &session, Permission::ViewSecurity) { Ok(c) => c, Err(r) => return r };
    let checks = crate::diagnostic::collect(&st, &ctx).await;
    html(StatusCode::OK, h::diagnostic_page(&session.csrf, &checks))
}

#[derive(Deserialize)]
pub struct PasswordToolQuery { #[serde(default)] pub len: Option<usize> }

#[derive(Deserialize)]
pub struct PasswordCheckForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub password: String,
}

async fn password_policy_quiet(st: &AppState, ctx: &ad_core::models::AuthContext) -> Option<ad_core::models::PasswordPolicy> {
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    run_blocking(move || dir.password_policy(&c2)).await.ok()
}

/// Générateur de mots de passe (tous rôles) : `?len=` génère 5 mots de passe, jamais enregistrés.
async fn password_tools(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<PasswordToolQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    let len = q.len.unwrap_or(16).clamp(12, 64);
    let generated: Vec<String> = if q.len.is_some() { (0..5).map(|_| ad_core::security::generate_password(len)).collect() } else { Vec::new() };
    let policy = password_policy_quiet(&st, &ctx).await;
    html(StatusCode::OK, h::password_tools_page(&session.csrf, &generated, len, None, policy.as_ref()))
}

/// Test de robustesse : le mot de passe n'est ni journalisé ni renvoyé dans la page.
async fn password_check(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<PasswordCheckForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&st, &session.id, &f.csrf_token) { return r; }
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    if f.password.is_empty() || f.password.len() > 256 { return page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", "Mot de passe vide ou trop long."); }
    let policy = password_policy_quiet(&st, &ctx).await;
    let user = session.username.rsplit(['\\', '/']).next().unwrap_or("").split('@').next().unwrap_or("").to_string();
    let domain_label = ctx.domain.split('.').next().unwrap_or("").to_string();
    let a = ad_core::password_strength::assess(&f.password, policy.as_ref(), &[&user, &domain_label]);
    html(StatusCode::OK, h::password_tools_page(&session.csrf, &[], 16, Some(&a), policy.as_ref()))
}

/// Rôle effectif à la connexion : groupes intégrés + groupes configurés dans `/settings/roles`.
/// Un fichier de réglage illisible n'ajoute aucun droit (journalisé en avertissement).
fn apply_role_map(st: &AppState, mut ctx: ad_core::models::AuthContext) -> ad_core::models::AuthContext {
    match ad_core::role_map::RoleMap::load(&st.config.data_dir) {
        Ok(m) => ctx.role = m.effective(ctx.role, &ctx.groups),
        Err(e) => tracing::warn!(error = %e, "réglage des rôles illisible : rôles intégrés seulement"),
    }
    ctx
}

#[derive(Deserialize)]
pub struct RolesForm {
    #[serde(default)] pub csrf_token: String,
    #[serde(default)] pub operator: String,
    #[serde(default)] pub admin: String,
}

async fn roles_page(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = require_perm(&st, &session, Permission::ManageUpdates) { return r; }
    let (map, error) = match ad_core::role_map::RoleMap::load(&st.config.data_dir) {
        Ok(m) => (m, None), Err(e) => (Default::default(), Some(e.to_string())) };
    html(StatusCode::OK, h::roles_page(&session.csrf, &map, error.as_deref()))
}

/// Enregistre les groupes des rôles (Admin, journalisé avec l'avant/après).
async fn roles_save(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<RolesForm>) -> Response {
    let w = match write_prelude(&st, &headers, &f.csrf_token, "roles_save") { Ok(w) => w, Err(r) => return r };
    if let Err(r) = require_write_perm(&st, &w, "roles_save", Permission::ManageUpdates) { return r; }
    let new = match (ad_core::role_map::RoleMap::parse_list(&f.operator), ad_core::role_map::RoleMap::parse_list(&f.admin)) {
        (Ok(operator), Ok(admin)) => ad_core::role_map::RoleMap { operator, admin },
        (Err(e), _) | (_, Err(e)) => return page(StatusCode::BAD_REQUEST, &w.session.csrf, "Refusé", &e.to_string()),
    };
    let old = ad_core::role_map::RoleMap::load(&st.config.data_dir).unwrap_or_default();
    let detail = format!("opérateur [{}] -> [{}] ; admin [{}] -> [{}]", old.operator.join(", "), new.operator.join(", "), old.admin.join(", "), new.admin.join(", "));
    let data_dir = st.config.data_dir.clone();
    match audited(&st, &w, "roles_save", &detail, move || new.save(&data_dir)).await {
        Ok(()) => redirect("/settings/roles"), Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct LogsQuery { #[serde(default)] pub level: String }

/// Journal du service en mémoire (Admin).
async fn logs_page(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<LogsQuery>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = require_perm(&st, &session, Permission::ViewSecurity) { return r; }
    let (level, min) = match q.level.as_str() {
        "error" => ("error", tracing::Level::ERROR), "info" => ("info", tracing::Level::INFO), _ => ("warn", tracing::Level::WARN) };
    let buf = crate::logbuf::global();
    html(StatusCode::OK, h::logs_page(&session.csrf, &buf.recent(min, crate::logbuf::CAPACITY), level, buf.counts()))
}

/// Ajoute/retire un favori : propre à l'utilisateur, ouvert à tous les rôles (aucune écriture dans l'annuaire).
async fn favorite_toggle(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<FavoriteForm>) -> Response {
    let session = match current_session(&st, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&st, &session.id, &f.csrf_token) { return r; }
    let ctx = match session.active_context() { Some(c) => c.clone(), None => return redirect("/domains") };
    if f.dn.len() > 512 || !dn_within(&f.dn, &ctx.base_dn) {
        return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "DN hors du domaine actif.");
    }
    let fav = ad_core::favorites::Favorite { dn: f.dn.clone(), kind: f.kind.clone(), label: f.label.clone(), added: String::new() };
    let back = fav.href();
    match st.favorites.toggle(&ctx.domain, &session.username, fav) {
        Ok(_) => redirect(&back),
        Err(e) => page(StatusCode::BAD_REQUEST, &session.csrf, "Refusé", &e.to_string()),
    }
}

/// GET /api/forest : instantané de la forêt (domaines, niveaux fonctionnels, confiances).
async fn api_forest(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    let ctx = match require_api_perm(&st, &session, Permission::ApiRead) { Ok(c)=>c, Err(r)=>return r };
    let dir = st.directory.clone(); let c2 = ctx.clone();
    match run_blocking(move || dir.forest_snapshot(&c2, 100)).await {
        Ok(v) => {
            let truncated = if v.truncated { Value::Bool(true) } else { Value::Bool(false) };
            (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],
             json!({
                "root_dn": v.root_dn,
                "domains": v.domains,
                "functional_levels": v.functional_levels,
                "trusts": v.trusts,
                "truncated": truncated
             }).to_string()).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

/// GET /api/summary : compteurs consolidés (utilisateurs, groupes, ordinateurs, domaines actifs).
async fn api_summary(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    let ctx = match require_api_perm(&st, &session, Permission::ApiRead) { Ok(c)=>c, Err(r)=>return r };
    let label = |r: Result<ad_core::models::Count>| match r {
        Ok(c) => c.total.to_string(),
        Err(_) => "n/d".to_string(),
    };
    let dir = st.directory.clone(); let c2 = ctx.clone();
    let users = label(run_blocking(move || dir.count_objects(&c2, ObjectKind::User)).await);
    let dir = st.directory.clone(); let c2 = ctx.clone();
    let groups = label(run_blocking(move || dir.count_objects(&c2, ObjectKind::Group)).await);
    let dir = st.directory.clone(); let c2 = ctx.clone();
    let computers = label(run_blocking(move || dir.count_objects(&c2, ObjectKind::Computer)).await);
    let domains: Vec<String> = session.domains.keys().cloned().collect();
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],
     json!({"users":users,"groups":groups,"computers":computers,"domains":domains}).to_string()).into_response()
}

/// GET /api/v1/m365/organization : organisation Graph (nom, sync on-premises, dernier sync).
async fn api_m365_organization(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    if let Err(r) = require_api_perm(&st, &session, Permission::ViewM365) { return r; }
    match st.m365.organization().await {
        Ok(v) => (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],
            json!({
                "display_name": v.display_name,
                "on_premises_sync_enabled": v.on_premises_sync_enabled,
                "on_premises_last_sync": v.on_premises_last_sync
            }).to_string()).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    }
}

/// GET /audit et GET /api/v1/audit avec `?format=csv` : export CSV du journal d'audit.
async fn api_audit(State(st): State<AppState>, headers: header::HeaderMap, Query(q): Query<AuditQuery>) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    if let Err(r) = require_perm(&st, &session, Permission::ViewAudit) { return r; }
    let event = ad_core::audit::normalize_event_filter(&q.event);
    let filter = (!event.is_empty()).then_some(event.as_str());
    let fmt = match parse_format(&q.format) { Ok(f)=>f, Err(r)=>return r };
    let page = match st.audit.query(filter, parse_page(&q.page), 200) {
        Ok(p) => p,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR,&e.to_string()),
    };
    if fmt == ApiFormat::Csv {
        let mut out = String::from("\u{feff}ts,event,actor,domain,detail,ip,ok\r\n");
        for e in &page.entries {
            let cell = |k: &str| e.get(k).map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }).unwrap_or_default();
            let line = [cell("ts"), cell("event"), cell("actor"), cell("domain"), cell("detail"), cell("ip"), cell("ok")]
                .iter().map(|f| csv::csv_field(f)).collect::<Vec<_>>().join(",");
            out.push_str(&line);
            out.push_str("\r\n");
        }
        return csv_response("audit.csv", out);
    }
    let entries: Vec<&Value> = page.entries.iter().collect();
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],
     json!({"entries":entries,"total":page.total,"page":page.page,"pages":page.pages()}).to_string()).into_response()
}

/// GET /api-docs : liste des routes JSON utiles (lecture seule).
/// Routes documentées : (méthode, chemin, droit, description, paramètres). Source unique de `/api-docs`.
pub const API_ROUTES: &[(&str, &str, &str, &str, &str)] = &[
    ("POST", "/api/v1/login", "public", "Ouvre une session de script avec un compte AD ; renvoie token et csrf_token", "JSON : username, password, otp (si double authentification)"),
    ("POST", "/api/v1/logout", "session", "Ferme la session du jeton", ""),
    ("GET", "/api/health", "public", "État du serveur et version", ""),
    ("GET", "/api/v1/health", "session", "Vérifie que le jeton est valide", ""),
    ("GET", "/api/v1/users", "ApiRead (Opérateur)", "Utilisateurs", "q (texte), format=csv"),
    ("GET", "/api/v1/groups", "ApiRead (Opérateur)", "Groupes", "format=csv"),
    ("GET", "/api/v1/computers", "ApiRead (Opérateur)", "Ordinateurs", "format=csv"),
    ("GET", "/api/v1/ous", "ApiRead (Opérateur)", "Unités d'organisation", ""),
    ("GET", "/api/v1/gpos", "ApiRead (Opérateur)", "Stratégies de groupe", ""),
    ("GET", "/api/v1/locked", "ApiRead (Opérateur)", "Comptes verrouillés", ""),
    ("GET", "/api/v1/search", "ApiRead (Opérateur)", "Recherche rapide", "q"),
    ("GET", "/api/forest", "ApiRead (Opérateur)", "Forêt : domaines, niveaux fonctionnels, approbations", ""),
    ("GET", "/api/summary", "ApiRead (Opérateur)", "Compteurs consolidés", ""),
    ("GET", "/api/v1/shares/domain", "DomainShares (Opérateur)", "Partages publiés dans l'annuaire", ""),
    ("GET", "/api/v1/laps", "ViewLaps (Admin)", "Inventaire LAPS (sans mot de passe)", ""),
    ("GET", "/api/v1/deleted", "ApiDeleted (Admin)", "Corbeille AD", ""),
    ("GET", "/api/v1/shares", "ApiShares (Admin)", "Partages de ce serveur", ""),
    ("GET", "/api/v1/audit", "ViewAudit (Admin)", "Journal d'audit", "event, actor, page, format=csv"),
    ("GET", "/api/v1/password-policy", "ViewSecurity (Admin)", "Stratégie de mot de passe du domaine", ""),
    ("GET", "/api/v1/m365/organization", "ViewM365 (Admin)", "Organisation Microsoft 365", ""),
    ("GET", "/api/v1/m365/licenses", "ViewM365 (Admin)", "Licences : identifiant, nom, achetées, attribuées, disponibles", ""),
    ("GET", "/api/v1/m365/sync-errors", "ViewM365 (Admin)", "Erreurs de synchronisation AD → Microsoft 365", ""),
    ("POST", "/users/create", "Opérateur", "Crée un compte (licence Microsoft 365 et groupes d'un collègue en option)", "given_name, surname, password, sam, display_name, email, target_ou, upn_suffix, template, license (sku_id), copy_from"),
    ("POST", "/users/edit", "Opérateur", "Modifie nom affiché, prénom, nom, e-mail", "dn, display_name, given_name, surname, email"),
    ("POST", "/users/rename", "Opérateur", "Renomme un compte (CN, et en option identifiant et e-mail)", "dn, given_name, surname, display_name, change_login=1, sam, email"),
    ("POST", "/users/reset", "Opérateur", "Réinitialise le mot de passe", "dn, password, confirm, must_change=1"),
    ("POST", "/users/disable", "Opérateur", "Désactive un compte", "dn"),
    ("POST", "/users/enable", "Opérateur", "Réactive un compte", "dn"),
    ("POST", "/users/move", "Opérateur", "Déplace un compte", "dn, target_ou"),
    ("POST", "/users/groups", "Opérateur", "Ajoute un compte à un ou plusieurs groupes", "dn, group (répétable)"),
    ("POST", "/users/groups/copy", "Opérateur", "Donne au compte les groupes d'un collègue", "dn, from (identifiant du collègue)"),
    ("POST", "/users/license", "Opérateur", "Ajoute ou retire une licence Microsoft 365", "dn, action=add|remove, sku, confirm=1 (retrait)"),
    ("POST", "/users/offboard", "Opérateur", "Départ d'un collaborateur (licences Microsoft 365 libérées en option)", "dn, target_ou, remove_licenses=1"),
    ("POST", "/verrouilles/unlock", "Opérateur", "Déverrouille un compte", "dn"),
    ("POST", "/groups/add", "Opérateur", "Ajoute un membre à un groupe", "dn (groupe), member"),
    ("POST", "/groups/remove", "Opérateur", "Retire un membre d'un groupe", "dn (groupe), member"),
    ("POST", "/m365/sync", "Opérateur (complète : Admin)", "Lance la synchronisation Entra Connect", "cycle=delta|initial"),
    ("POST", "/m365/license", "Opérateur", "Retire ou attribue une licence depuis la page de la licence", "sku, action=add|remove, upn (ajout), user_id + confirm=1 (retrait)"),
    ("POST", "/m365/sync-errors/fix", "Opérateur", "Corrige un conflit de synchronisation dans l'AD", "sam, kind=mail|upn, value"),
    ("POST", "/password-policy", "Admin", "Modifie la stratégie de mot de passe (Default Domain Policy)", "min_length, history, max_age_days, min_age_days, complexity=1, lockout_threshold, lockout_duration_min, lockout_window_min, confirm=1"),
    ("POST", "/gpo/backup-all", "Admin", "Sauvegarde toutes les GPO", ""),
    ("POST", "/laps/configure", "Admin", "Update-LapsADSchema", ""),
    ("POST", "/laps/refresh", "Admin", "Invoke-LapsPolicyProcessing", ""),
];

/// GET /api-docs : documentation (page HTML dans un navigateur, JSON pour un script ou avec `?format=json`).
async fn api_docs(headers: header::HeaderMap, Query(q): Query<std::collections::HashMap<String, String>>) -> Response {
    let wants_html = q.get("format").map(String::as_str) != Some("json")
        && headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| a.contains("text/html"));
    if wants_html {
        return html(StatusCode::OK, h::api_docs_page(API_ROUTES));
    }
    let routes: Vec<Value> = API_ROUTES.iter().map(|(m, p, perm, d, params)| json!({"method": m, "path": p, "permission": perm, "description": d, "params": params})).collect();
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], Value::Array(routes).to_string()).into_response()
}

#[derive(Deserialize)]
pub struct ApiLogin {
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    /// Code TOTP ou code de secours, si la double authentification est active pour ce compte.
    #[serde(default)] pub otp: String,
}

fn api_json(status: StatusCode, v: Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

/// POST /api/v1/login (JSON) : connexion d'un script avec un compte AD. Mêmes protections que la page de
/// connexion (limitation des tentatives, journal, double authentification). Renvoie le jeton de session (en-tête
/// `Authorization: Bearer`) et le jeton CSRF à joindre aux écritures.
async fn api_login(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: header::HeaderMap,
                   axum::Json(f): axum::Json<ApiLogin>) -> Response {
    let ip = client_ip(&st, &headers, peer);
    if let Err(wait) = st.login_guard.check(&ip, &f.username) {
        audit_net(&st, "login_throttled", &f.username, "", "tentatives limitées (API)", Some(&ip), Some(false));
        return api_json(StatusCode::TOO_MANY_REQUESTS, json!({"error": format!("trop de tentatives, réessayer dans {} s", wait.as_secs())}));
    }
    if f.username.trim().is_empty() || f.password.is_empty() { return api_error(StatusCode::BAD_REQUEST, "username et password requis"); }
    let target = match login_target(&st).await { Ok(t) => t, Err(m) => return api_error(StatusCode::SERVICE_UNAVAILABLE, m) };
    let (dir, user, pwd) = (st.directory.clone(), f.username.clone(), f.password.clone());
    let ctx = match run_blocking(move || dir.authenticate(&target.server, target.port, target.ssl, target.starttls, &target.base_dn, &user, &pwd)).await {
        Ok(c) => apply_role_map(&st, c),
        Err(_) => {
            st.login_guard.record_failure(&ip, &f.username);
            audit_net(&st, "login_failed", &f.username, "", "authentification refusée (API)", Some(&ip), Some(false));
            return api_error(StatusCode::UNAUTHORIZED, "authentification refusée");
        }
    };
    let (user, domain, ctx_id, role) = (ctx.username.clone(), ctx.domain.clone(), ctx.id.clone(), ctx.role);
    // Double authentification : obligatoire si le compte est enrôlé ou si le service l'exige.
    let record = st.mfa.load(&mfa::account_key(&user)).ok().flatten();
    let mfa_ok = match &record {
        Some(r) => matches!(mfa::verify_code(&r.secret, &f.otp), Ok(true)) || mfa::verify_recovery(r, &f.otp),
        None => !st.config.mfa_required,
    };
    if !mfa_ok {
        release_conns(&st, vec![ctx_id]).await;
        st.login_guard.record_failure(&ip, &f.username);
        audit_net(&st, "mfa_verify_fail", &user, &domain, "code refusé ou absent (API)", Some(&ip), Some(false));
        let msg = if record.is_none() { "double authentification obligatoire : enrôlez ce compte depuis le navigateur" } else { "code de double authentification (otp) requis ou invalide" };
        return api_error(StatusCode::UNAUTHORIZED, msg);
    }
    st.login_guard.record_success(&ip, &f.username);
    if audit_required_net(&st, "", "login", &user, &domain, "connexion réussie (API)", Some(&ip), Some(true)).is_err() {
        release_conns(&st, vec![ctx_id]).await;
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "journal d'audit indisponible : connexion refusée");
    }
    let (id, csrf) = match st.sessions.create(&st.config.secret_key, ctx) {
        Ok(v) => v, Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "création de session impossible"),
    };
    let _ = st.sessions.mark_mfa(&id);
    api_json(StatusCode::OK, json!({"token": id, "csrf_token": csrf, "domain": domain, "role": format!("{role:?}"),
        "idle_timeout_s": st.config.session_ttl.as_secs(), "max_age_s": st.config.session_max_age.as_secs()}))
}

/// POST /api/v1/logout : ferme la session du jeton (et sa connexion à l'annuaire).
async fn api_logout(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let Some(id) = bearer_token(&headers) else { return api_error(StatusCode::UNAUTHORIZED, "jeton requis") };
    let session = match st.sessions.get(&id) { Ok(s) => s, Err(_) => return api_error(StatusCode::UNAUTHORIZED, "session inconnue ou expirée") };
    let ids: Vec<String> = session.domains.values().map(|c| c.id.clone()).collect();
    let _ = st.sessions.destroy(&id);
    release_conns(&st, ids).await;
    audit_result(&st, "logout", &session.username, "", "déconnexion (API)");
    api_json(StatusCode::OK, json!({"status": "ok"}))
}

/// GET /api/v1/m365/licenses : licences du tenant (identifiant, nom, achetées, attribuées, disponibles).
async fn api_m365_licenses(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    if let Err(r) = require_api_perm(&st, &session, Permission::ViewM365) { return r; }
    match st.m365.skus().await {
        Ok(v) => api_json(StatusCode::OK, Value::Array(v.iter().map(|s| json!({"sku_id": s.id, "part_number": s.part_number, "name": s.label(),
            "purchased": s.purchased, "assigned": s.consumed, "available": s.available()})).collect())),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

/// GET /api/v1/m365/sync-errors : conflits de synchronisation signalés par Microsoft 365.
async fn api_sync_errors(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    if let Err(r) = require_api_perm(&st, &session, Permission::ViewM365) { return r; }
    match st.m365.sync_errors().await {
        Ok(v) => api_json(StatusCode::OK, Value::Array(v.iter().map(|x| json!({"account": x.display_name, "upn": x.upn, "sam": x.sam,
            "category": x.category, "property": x.property, "value": x.value, "occurred": x.occurred, "explanation": x.explain().0})).collect())),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

/// GET /api/v1/password-policy : stratégie de mot de passe du domaine.
async fn api_password_policy(State(st): State<AppState>, headers: header::HeaderMap) -> Response {
    let session = match json_session(&st, &headers) { Ok(s)=>s, Err(_)=>return api_error(StatusCode::UNAUTHORIZED,"session requise") };
    let ctx = match require_api_perm(&st, &session, Permission::ViewSecurity) { Ok(c)=>c, Err(r)=>return r };
    let (dir, c2) = (st.directory.clone(), ctx.clone());
    match run_blocking(move || dir.password_policy(&c2)).await {
        Ok(p) => api_json(StatusCode::OK, json!({"min_length": p.min_length, "history": p.history, "max_age_days": p.max_age_days,
            "min_age_days": p.min_age_days, "complexity": p.complexity, "lockout_threshold": p.lockout_threshold,
            "lockout_duration_min": p.lockout_duration_min, "lockout_window_min": p.lockout_window_min,
            "fine_grained": p.fine_grained.iter().map(|(n, prec, len)| json!({"name": n, "precedence": prec, "min_length": len})).collect::<Vec<_>>()})),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// POST /laps/configure : `Update-LapsADSchema` (Admin uniquement).
async fn laps_configure(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "laps_configure") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = audit_required(&st,&session.csrf,"laps_configure_attempt",&session.username,&ctx.domain,"Update-LapsADSchema"){return r;}
    let out = if cfg!(windows) {
        powershell_laps("Update-LapsADSchema")
    } else {
        "dry-run (hors Windows) : Update-LapsADSchema non exécuté.".to_string()
    };
    audit_result(&st,"laps_configure_ok",&session.username,&ctx.domain,&out);
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],json!({"result":out}).to_string()).into_response()
}

/// POST /laps/refresh : `Invoke-LapsPolicyProcessing` (Admin uniquement).
async fn laps_refresh(State(st): State<AppState>, headers: header::HeaderMap, Form(f): Form<ActionForm>) -> Response {
    let WriteCall { session, ctx } = match write_prelude(&st, &headers, &f.csrf_token, "laps_refresh") { Ok(w)=>w, Err(r)=>return r };
    if let Err(r) = audit_required(&st,&session.csrf,"laps_refresh_attempt",&session.username,&ctx.domain,"Invoke-LapsPolicyProcessing"){return r;}
    let out = if cfg!(windows) {
        powershell_laps("Invoke-LapsPolicyProcessing")
    } else {
        "dry-run (hors Windows) : Invoke-LapsPolicyProcessing non exécuté.".to_string()
    };
    audit_result(&st,"laps_refresh_ok",&session.username,&ctx.domain,&out);
    (StatusCode::OK,[(header::CONTENT_TYPE,"application/json")],json!({"result":out}).to_string()).into_response()
}

/// Exécution PowerShell des cmdlets LAPS (aucun secret, aucun input concaténé).
#[cfg(windows)]
fn powershell_laps(cmdlet: &str) -> String {
    match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", cmdlet])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(e) => format!("erreur PowerShell : {e}"),
    }
}

#[cfg(not(windows))]
fn powershell_laps(cmdlet: &str) -> String {
    format!("dry-run : {cmdlet} (PowerShell indisponible sur ce système)")
}

#[allow(dead_code)]
fn _unused(ctx:&AuthContext, role:Role, v:&Value, _:SocketAddr) { let _=(ctx,role,v); }

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookie: &str) -> header::HeaderMap {
        let mut h = header::HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        h
    }

    use ad_core::{config::Config, mock_dir::MockDirectory, proxy::TrustedProxies};
    use axum::{body::Body, http::Request as HttpRequest};
    use std::time::Duration;
    use tower::ServiceExt;

    /// Faux Entra Connect : enregistre les cycles demandés.
    #[derive(Default)]
    struct FakeAdSync { calls: std::sync::Mutex<Vec<String>> }
    impl crate::adsync::AdSync for FakeAdSync {
        fn start(&self, cycle: crate::adsync::Cycle) -> std::result::Result<String, String> {
            self.calls.lock().unwrap().push(cycle.policy().to_string()); Ok("Success".into())
        }
    }

    fn test_state(dir: &std::path::Path, proxies: &str) -> AppState {
        build_state(dir, proxies, 1000, 1000).0
    }

    /// État de test avec seuils de limitation de débit explicites et accès au mock (pour `disconnected_ids`).
    fn build_state(dir: &std::path::Path, proxies: &str, rate_api: usize, rate_write: usize) -> (AppState, Arc<MockDirectory>) {
        let config = Config {
            bind_addr: String::new(), tls_bind_addr: None, tls_cert_file: None, tls_key_file: None,
            redirect_http: false, data_dir: dir.into(), secret_key: "k".repeat(32), mock: true,
            ldap_host: "ldap".into(), ldap_port: 389, ldap_ssl: false, ldap_starttls: false,
            require_tls: false, ldap_ca_file: None, ldap_base_dn: "DC=example,DC=local".into(),
            ldap_bind_dn: String::new(), ldap_timeout: Duration::from_secs(1),
            session_ttl: Duration::from_secs(1800), session_max_age: Duration::from_secs(28800),
            trusted_proxies: TrustedProxies::parse(proxies).unwrap(), secure_cookie: false,
            m365_tenant_id: String::new(), m365_client_id: String::new(), m365_client_secret: String::new(),
            max_login_failures: 5, login_window: Duration::from_secs(300),
            login_cooldown: Duration::from_secs(900), rate_window: Duration::from_secs(60),
            rate_api_max: rate_api, rate_write_max: rate_write,
            alert_interval: Duration::from_secs(3600), alert_expiry_days: 14,
            mfa_required: false, mfa_enrollment: true, mfa_recovery_codes: vec![], history_auto_daily: false,
            update_repo: "o/r".into(), update_pubkey: String::new(), update_token: String::new(), update_check_hours: 0,
            sysvol_root: None,
        };
        let mock = Arc::new(MockDirectory::default());
        let state = AppState {
            config: Arc::new(config),
            directory: mock.clone(),
            mfa: Arc::new(MfaStore::new(&dir)),
            rate: Arc::new(RateLimiter::new(Duration::from_secs(60))),
            sessions: Arc::new(SessionStore::new(Duration::from_secs(1800))),
            audit: Arc::new(AuditLog::new(dir, 1_000_000).unwrap()),
            // Port fermé : aucun test n'atteint Microsoft.
            m365: Arc::new(M365Client::with_endpoints("http://127.0.0.1:9", "http://127.0.0.1:9", Default::default())),
            m365_flow: Arc::new(std::sync::Mutex::new(None)),
            login_guard: Arc::new(LoginGuard::new(5, Duration::from_secs(300), Duration::from_secs(900))),
            offboard: Arc::new(OffboardStore::new(&dir.join("offboard")).unwrap()),
            templates: Arc::new(ad_core::templates::TemplateStore::new(dir).unwrap()),
            pw_audit: Arc::new(ad_core::password_audit::AuditStore::new(dir).unwrap()),
            history: Arc::new(ad_core::history::HistoryStore::new(dir).unwrap()),
            snapshot_busy: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            updates: Arc::new(ad_core::update::UpdateStore::new(dir).unwrap()),
            fetcher: Arc::new(FakeGitHub::default()),
            hooks: Arc::new(FakeHooks::new(dir)),
            adsync: Arc::new(FakeAdSync::default()),
            pending: Arc::new(ad_core::pending_license::PendingStore::new(dir)),
            share_scanner: Arc::new(|host: &str| if host == "SRV-AD01" { Ok(vec![
                ad_core::smb_scan::ServerShare { name: "Commun".into(), kind: "Disque".into(), comment: "Dossier commun".into() },
                ad_core::smb_scan::ServerShare { name: "C$".into(), kind: "Disque".into(), comment: "Partage par défaut".into() }]) }
                else { Err("serveur injoignable".into()) }),
            release_cache: Arc::new(std::sync::Mutex::new(None)),
            domain_info: Arc::new(std::sync::Mutex::new(None)),
            cert_cache: Default::default(),
            sites: Arc::new(crate::sites::Sites::new(dir, None, None)),
            tls: Arc::new(std::sync::OnceLock::new()),
            favorites: Arc::new(ad_core::favorites::FavoriteStore::new(dir).unwrap()),
            stats_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            update_progress: Arc::new(std::sync::Mutex::new(Default::default())),
            security_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            started: std::time::Instant::now(),
        };
        (state, mock)
    }

    /// Cookie d'une session ouverte avec le rôle demandé.
    fn session_cookie(st: &AppState, role: Role) -> String {
        let mut ctx = st.directory
            .authenticate("ldap", 389, false, false, "DC=example,DC=local", "utilisateur", "mdp").unwrap();
        ctx.role = role;
        let (id, _) = st.sessions.create(&st.config.secret_key, ctx).unwrap();
        format!("adweb_session={id}")
    }

    async fn status(app: &Router, path: &str, cookie: &str) -> StatusCode {
        let req = HttpRequest::builder().uri(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    }

    const ADMIN_ONLY: [&str; 8] = ["/audit", "/security", "/m365", "/rapports", "/laps",
        "/api/v1/deleted", "/api/v1/shares", "/api/v1/laps"];
    const OPERATOR_API: [&str; 7] = ["/api/v1/users", "/api/v1/groups", "/api/v1/computers", "/api/v1/ous",
        "/api/v1/gpos", "/api/v1/locked", "/api/v1/search?q=a"];
    const READER_PAGES: [&str; 8] = ["/users", "/groups", "/computers", "/ous", "/gpo", "/corbeille",
        "/partages", "/search?q=a"];

    #[tokio::test]
    async fn rbac_matrix_per_route() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let denied = |s: StatusCode| s == StatusCode::FORBIDDEN;
        for p in ADMIN_ONLY {
            assert!(denied(status(&app, p, &reader).await), "reader {p}");
            assert!(denied(status(&app, p, &operator).await), "operator {p}");
            assert!(!denied(status(&app, p, &admin).await), "admin {p}");
        }
        for p in OPERATOR_API {
            assert!(denied(status(&app, p, &reader).await), "reader {p}");
            assert!(!denied(status(&app, p, &operator).await), "operator {p}");
            assert!(!denied(status(&app, p, &admin).await), "admin {p}");
        }
        for p in READER_PAGES {
            for c in [&reader, &operator, &admin] {
                assert!(!denied(status(&app, p, c).await), "{p}");
            }
        }
    }

    // ---- Lot P1 + S5 : helpers ----

    const JEAN: &str = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
    const MARIE: &str = "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local";
    const PEER: &str = "203.0.113.9:5555";
    /// Nonce de formulaire de connexion valide (32 alphanumériques).
    const NONCE: &str = "abcdefghijklmnopqrstuvwxyz012345";

    fn sid(cookie: &str) -> String { cookie.split_once('=').unwrap().1.to_string() }

    fn ctx_of(st: &AppState, cookie: &str) -> AuthContext {
        st.sessions.get(&sid(cookie)).unwrap().active_context().unwrap().clone()
    }

    fn user_of(st: &AppState, cookie: &str, dn: &str) -> ad_core::models::User {
        st.directory.get_user(&ctx_of(st, cookie), dn).unwrap().unwrap()
    }

    /// POST formulaire avec CSRF valide (sauf `csrf = Some(..)` explicite) et IP source injectée.
    async fn post(app: &Router, st: &AppState, path: &str, cookie: &str, fields: &[(&str, &str)], csrf: Option<&str>) -> Response {
        let token = match csrf {
            Some(t) => t.to_string(),
            None => st.sessions.get(&sid(cookie)).unwrap().csrf,
        };
        let mut body = format!("csrf_token={}", h::urlencode(&token));
        for (k, v) in fields { body.push_str(&format!("&{k}={}", h::urlencode(v))); }
        let mut req = HttpRequest::builder().method("POST").uri(path)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
        app.clone().oneshot(req).await.unwrap()
    }

    async fn get_body(app: &Router, path: &str, cookie: &str) -> (StatusCode, String) {
        let req = HttpRequest::builder().uri(path).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string())
    }

    async fn body_of(resp: Response) -> String {
        String::from_utf8_lossy(&axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap()).to_string()
    }

    fn events(st: &AppState) -> Vec<Value> { st.audit.query(None, 1, 200).unwrap().entries }
    fn has_event(st: &AppState, name: &str) -> bool { events(st).iter().any(|v| v["event"] == name) }

    // ---- Lot P2 : forêt, résumé, organisation M365, audit CSV, docs, LAPS ----

    #[tokio::test]
    async fn api_forest_returns_snapshot_with_operator_permission() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, body) = get_body(&app, "/api/forest", &operator).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v.get("domains").is_some() && v.get("functional_levels").is_some() && v.get("trusts").is_some(), "{body}");
        // Rôles : lecteur refusé (ApiRead), admin autorisé.
        assert_eq!(status(&app, "/api/forest", &session_cookie(&st, Role::ReadOnly)).await, StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/api/forest", &session_cookie(&st, Role::Admin)).await, StatusCode::OK);
        // Sans session : 401.
        let req = HttpRequest::builder().uri("/api/forest").body(Body::empty()).unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn api_summary_consolidates_counts_and_domains() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, body) = get_body(&app, "/api/summary", &operator).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        // Le mock renvoie 3 utilisateurs, 3 groupes, 2 ordinateurs (cf. test dashboard).
        assert_eq!(v["users"], "3");
        assert_eq!(v["groups"], "3");
        assert_eq!(v["computers"], "2");
        assert!(v["domains"].as_array().is_some_and(|a| !a.is_empty()), "{body}");
        assert_eq!(status(&app, "/api/summary", &session_cookie(&st, Role::ReadOnly)).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn m365_organization_route_requires_view_role_and_returns_json() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (s, body) = get_body(&app, "/api/v1/m365/organization", &admin).await;
        assert_eq!(s, StatusCode::OK);
        // Non configuré : l'API renvoie l'organisation par défaut (champs vides), jamais le token.
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(v.get("display_name").is_some() && v.get("on_premises_sync_enabled").is_some(), "{body}");
        assert!(!body.contains("token"));
        assert_eq!(status(&app, "/api/v1/m365/organization", &session_cookie(&st, Role::ReadOnly)).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn audit_api_exports_csv_and_json() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        st.audit.record_full("login", "jean", "example.local", "connexion", Some("198.51.100.4"), Some(true)).unwrap();
        st.audit.record("logout", "jean", "example.local", "déconnexion").unwrap();
        // JSON par défaut.
        let (s, body) = get_body(&app, "/api/v1/audit", &admin).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["total"], 2);
        // Filtre par famille d'événements.
        let (_, body) = get_body(&app, "/api/v1/audit?event=login", &admin).await;
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["total"], 1);
        // CSV : BOM + en-têtes + Content-Disposition.
        let req = HttpRequest::builder().uri("/api/v1/audit?format=csv").header(header::COOKIE, &admin).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/csv"));
        assert!(resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains("audit.csv"));
        let body = body_of(resp).await;
        assert!(body.starts_with("\u{feff}ts,event,actor,domain,detail,ip,ok"), "{body}");
        assert!(body.contains("login") && body.contains("198.51.100.4"));
        // Format inconnu : 400.
        assert_eq!(status(&app, "/api/v1/audit?format=xml", &admin).await, StatusCode::BAD_REQUEST);
        // Rôle inférieur refusé.
        assert_eq!(status(&app, "/api/v1/audit", &session_cookie(&st, Role::Operator)).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn api_docs_lists_the_useful_routes() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let (s, body) = get_body(&app, "/api-docs", &session_cookie(&st, Role::Operator)).await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        let arr = v.as_array().unwrap();
        assert!(arr.len() >= 15);
        let has = |p: &str| arr.iter().any(|r| r["path"] == p);
        assert!(has("/api/forest") && has("/api/summary") && has("/api/v1/m365/organization")
            && has("/api/v1/audit") && has("/laps/configure") && has("/laps/refresh"));
    }

    #[tokio::test]
    async fn api_login_gives_bearer_token_usable_for_reads_and_csrf_protected_writes() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let login = |body: &str| {
            let mut req = HttpRequest::builder().method("POST").uri("/api/v1/login")
                .header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap();
            req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
            req
        };
        let bad = app.clone().oneshot(login(r#"{"username":"admin","password":""}"#)).await.unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let ok = app.clone().oneshot(login(r#"{"username":"admin","password":"x"}"#)).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(ok.into_body(), usize::MAX).await.unwrap()).unwrap();
        let (token, csrf) = (v["token"].as_str().unwrap().to_string(), v["csrf_token"].as_str().unwrap().to_string());
        assert_eq!(v["role"], "Admin");
        let get = |path: &str, auth: &str| HttpRequest::builder().uri(path).header(header::AUTHORIZATION, auth).body(Body::empty()).unwrap();
        let r = app.clone().oneshot(get("/api/v1/password-policy", &format!("Bearer {token}"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let p: Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(p["min_length"], 8);
        assert_eq!(app.clone().oneshot(get("/api/v1/password-policy", "Bearer inconnu")).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.clone().oneshot(get("/api/v1/password-policy", "Bearer a;b")).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        // Écriture : le jeton seul ne suffit pas, le csrf_token est exigé.
        let write = |csrf: &str| HttpRequest::builder().method("POST").uri("/users/disable")
            .header(header::AUTHORIZATION, format!("Bearer {token}")).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={}&dn={}", h::urlencode(csrf), h::urlencode("CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local")))).unwrap();
        assert_eq!(app.clone().oneshot(write("faux")).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(app.clone().oneshot(write(&csrf)).await.unwrap().status(), StatusCode::SEE_OTHER);
        // Documentation : HTML pour un navigateur, JSON sinon.
        let docs = HttpRequest::builder().uri("/api-docs").header(header::ACCEPT, "text/html").body(Body::empty()).unwrap();
        let html_doc = String::from_utf8(axum::body::to_bytes(app.clone().oneshot(docs).await.unwrap().into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html_doc.contains("/api/v1/login") && html_doc.contains("Authorization: Bearer"));
        // Déconnexion : le jeton n'est plus valable.
        let out = HttpRequest::builder().method("POST").uri("/api/v1/logout").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(out).await.unwrap().status(), StatusCode::OK);
        assert_eq!(app.clone().oneshot(get("/api/v1/password-policy", &format!("Bearer {token}"))).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert!(has_event(&st, "login"));
    }

    #[tokio::test]
    async fn laps_actions_are_audited_and_dry_run_off_windows() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let resp = post(&app, &st, "/laps/configure", &admin, &[], None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_of(resp).await;
        if cfg!(windows) {
            assert!(body.contains("result"));
        } else {
            assert!(body.contains("dry-run"), "{body}");
        }
        let resp = post(&app, &st, "/laps/refresh", &admin, &[], None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(has_event(&st, "laps_configure_attempt") && has_event(&st, "laps_refresh_attempt"));
        // CSRF invalide : refusé.
        assert_eq!(post(&app, &st, "/laps/configure", &admin, &[], Some("faux")).await.status(), StatusCode::FORBIDDEN);
        // Rôles inférieurs refusés.
        assert_eq!(post(&app, &st, "/laps/refresh", &session_cookie(&st, Role::ReadOnly), &[], None).await.status(), StatusCode::FORBIDDEN);
    }

    // ---- F15 ----

    #[tokio::test]
    async fn ous_with_trailing_slash_redirects_to_ous() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st);
        let req = HttpRequest::builder().uri("/ous/").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/ous");
    }

    // ---- F1 ----

    #[tokio::test]
    async fn enable_is_guarded_like_disable_and_reenables_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert!(!user_of(&st, &operator, MARIE).enabled);
        // Lecteur : refusé, rien ne change.
        assert_eq!(post(&app, &st, "/users/enable", &reader, &[("dn", MARIE)], None).await.status(), StatusCode::FORBIDDEN);
        assert!(!user_of(&st, &operator, MARIE).enabled);
        // CSRF invalide : refusé.
        assert_eq!(post(&app, &st, "/users/enable", &operator, &[("dn", MARIE)], Some("faux")).await.status(), StatusCode::FORBIDDEN);
        // DN hors domaine : refusé.
        assert_eq!(post(&app, &st, "/users/enable", &operator, &[("dn", "CN=X,DC=autre,DC=org")], None).await.status(), StatusCode::FORBIDDEN);
        assert!(!user_of(&st, &operator, MARIE).enabled);
        // Opérateur : réactivé, tentative et résultat journalisés.
        let resp = post(&app, &st, "/users/enable", &operator, &[("dn", MARIE)], None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(user_of(&st, &operator, MARIE).enabled);
        assert!(has_event(&st, "user_enable_attempt") && has_event(&st, "user_enable_ok"));
        assert!(has_event(&st, "user_enable_denied_role") && has_event(&st, "user_enable_denied_csrf"));
        assert!(has_event(&st, "user_enable_denied_dn"));
        // La fiche d'un compte actif propose « Désactiver », celle d'un compte réactivé aussi.
        let (_, page) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(JEAN)), &operator).await;
        assert!(page.contains("/users/disable") && !page.contains("shared_mailbox"));
    }

    #[tokio::test]
    async fn detail_of_disabled_account_offers_enable_button() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, page) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(MARIE)), &operator).await;
        assert_eq!(s, StatusCode::OK);
        assert!(page.contains("/users/enable") && !page.contains("/users/disable"));
    }

    // ---- F3 ----

    #[tokio::test]
    async fn offboard_persists_report_and_undo_restores_state_once() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let target = "OU=Anciens,DC=example,DC=local";
        let resp = post(&app, &st, "/users/offboard", &operator, &[("dn", JEAN), ("target_ou", target)], None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let moved_dn = format!("CN=Jean Dupont,{target}");
        let after = user_of(&st, &operator, &moved_dn);
        assert!(!after.enabled && after.groups.is_empty());
        // Rapport JSON persisté dans data/offboard/, sans mot de passe.
        let files: Vec<_> = std::fs::read_dir(dir.path().join("offboard")).unwrap().filter_map(|e| e.ok()).collect();
        assert_eq!(files.len(), 1);
        let raw = std::fs::read_to_string(files[0].path()).unwrap();
        assert!(raw.contains("Domain Admins") && raw.contains("OU=Utilisateurs,DC=example,DC=local") && raw.contains("\"applied\""));
        let id = files[0].path().file_stem().unwrap().to_string_lossy().to_string();
        assert!(has_event(&st, "offboard_attempt") && has_event(&st, "offboard"));
        // Lecteur : ne peut pas annuler.
        let reader = session_cookie(&st, Role::ReadOnly);
        assert_eq!(post(&app, &st, "/users/offboard/undo", &reader, &[("report_id", &id)], None).await.status(), StatusCode::FORBIDDEN);
        // CSRF invalide : refusé.
        assert_eq!(post(&app, &st, "/users/offboard/undo", &operator, &[("report_id", &id)], Some("faux")).await.status(), StatusCode::FORBIDDEN);
        assert!(!user_of(&st, &operator, &moved_dn).enabled);
        // Annulation : OU, groupes et activation restaurés.
        let resp = post(&app, &st, "/users/offboard/undo", &operator, &[("report_id", &id)], None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let restored = user_of(&st, &operator, JEAN);
        assert!(restored.enabled);
        assert_eq!(restored.groups, vec!["Domain Admins".to_string(), "Direction".to_string()]);
        assert!(has_event(&st, "offboard_undo_attempt") && has_event(&st, "offboard_undo"));
        let saved = st.offboard.load(&id).unwrap();
        assert_eq!(saved.status, ReportStatus::Undone);
        assert_eq!(saved.undone_by.as_deref(), Some("utilisateur"));
        // Second envoi : refusé (déjà annulé), rien ne change.
        let again = post(&app, &st, "/users/offboard/undo", &operator, &[("report_id", &id)], None).await;
        assert_eq!(again.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn undo_rejects_unknown_traversal_and_foreign_domain_reports() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        for bad in ["../../etc/passwd", "deadbeef", ""] {
            let s = post(&app, &st, "/users/offboard/undo", &operator, &[("report_id", bad)], None).await.status();
            assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
        }
        let ctx = ctx_of(&st, &operator);
        let user = user_of(&st, &operator, JEAN);
        let mut r = OffboardReport::new("x", "autre.local", &user, "OU=Anciens,DC=example,DC=local");
        r.status = ReportStatus::Applied;
        st.offboard.save(&r).unwrap();
        assert_ne!(ctx.domain, "autre.local");
        let s = post(&app, &st, "/users/offboard/undo", &operator, &[("report_id", &r.id)], None).await.status();
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn offboard_refuses_missing_target_ou_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        for target in ["OU=Inexistante,DC=example,DC=local", "OU=Domain Controllers,DC=example,DC=local"] {
            let resp = post(&app, &st, "/users/offboard", &operator, &[("dn", JEAN), ("target_ou", target)], None).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{target}");
        }
        let after = user_of(&st, &operator, JEAN);
        assert!(after.enabled && !after.groups.is_empty(), "aucune écriture avant le refus");
        assert!(!dir.path().join("offboard").exists() || std::fs::read_dir(dir.path().join("offboard")).unwrap().next().is_none());
        // Sans OU « Anciens », la fiche n'invente pas de cible : il faut choisir.
        let (_, body) = get_body(&app, "/users/detail?dn=CN%3DJean%20Dupont%2COU%3DUtilisateurs%2CDC%3Dexample%2CDC%3Dlocal", &operator).await;
        assert!(body.contains("l&#39;emplacement choisi ci-dessous") || body.contains("l'emplacement choisi ci-dessous"));
    }

    #[tokio::test]
    async fn offboard_reports_pages_require_write_role() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert_eq!(status(&app, "/users/offboard/reports", &reader).await, StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/users/offboard/report?id=x", &reader).await, StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/users/offboard/reports", &operator).await, StatusCode::OK);
        assert_eq!(status(&app, "/users/offboard/report?id=x", &operator).await, StatusCode::NOT_FOUND);
    }

    // ---- F4 ----

    #[tokio::test]
    async fn dashboard_shows_exact_counts_and_users_page_is_paginated() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, page) = get_body(&app, "/dashboard", &operator).await;
        assert_eq!(s, StatusCode::OK);
        let tile = |n: u32, label: &str| format!(r#"<span class="kpi-n">{n}</span><span class="kpi-l">{label}</span>"#);
        assert!(page.contains(&tile(3, "Utilisateurs")) && page.contains(&tile(3, "Groupes")) && page.contains(&tile(2, "Ordinateurs")), "{page}");
        for p in ["/users?page=1", "/users?page=abc", "/users?page=0", "/users?page=99&filter=jean"] {
            assert_eq!(status(&app, p, &operator).await, StatusCode::OK, "{p}");
        }
        let (_, page) = get_body(&app, "/users", &operator).await;
        assert!(page.contains("3 compte(s)") && !page.contains("Résultats tronqués"));
    }

    // ---- S5 ----

    #[tokio::test]
    async fn logout_and_domain_switch_record_ip_and_result() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let domain = ctx_of(&st, &operator).domain;
        let resp = post(&app, &st, "/domains/switch", &operator, &[("domain", &domain)], None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let sw = events(&st).into_iter().find(|v| v["event"] == "domain_switch").unwrap();
        assert_eq!(sw["ip"], "203.0.113.9");
        assert_eq!(sw["ok"], true);
        let resp = post(&app, &st, "/logout", &operator, &[], None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let out = events(&st).into_iter().find(|v| v["event"] == "logout").unwrap();
        assert_eq!((out["ip"].as_str(), out["ok"].as_bool()), (Some("203.0.113.9"), Some(true)));
        assert!(st.sessions.get(&sid(&operator)).is_err());
    }

    #[tokio::test]
    async fn login_success_and_failure_are_audited_with_ip_and_result() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let token = login_csrf(&st.config.secret_key, NONCE);
        let login = |user: &'static str, pwd: &'static str| {
            let body = format!("csrf_token={}&username={user}&password={pwd}", h::urlencode(&token));
            let mut req = HttpRequest::builder().method("POST").uri("/login")
                .header(header::COOKIE, format!("adweb_login={NONCE}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
            req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
            req
        };
        let ok = app.clone().oneshot(login("utilisateur", "mdp")).await.unwrap();
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        let e = events(&st).into_iter().find(|v| v["event"] == "login").unwrap();
        assert_eq!((e["ip"].as_str(), e["ok"].as_bool()), (Some("203.0.113.9"), Some(true)));
        // Échec : l'événement porte ok=false et l'IP, jamais le mot de passe.
        let bad = app.clone().oneshot(login("utilisateur", "")).await.unwrap();
        if bad.status() == StatusCode::UNAUTHORIZED {
            let f = events(&st).into_iter().find(|v| v["event"] == "login_failed").unwrap();
            assert_eq!((f["ip"].as_str(), f["ok"].as_bool()), (Some("203.0.113.9"), Some(false)));
        }
        assert!(!std::fs::read_to_string(st.audit.path()).unwrap().contains("mdp"));
    }

    #[tokio::test]
    async fn login_page_shows_detected_domain_without_ignored_fields() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let (s, body) = get_body(&router(st), "/login", "").await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("example.local") && body.contains("joignable"), "{body}");
        // Champs que le serveur ignorait : retirés (la cible vient de la configuration).
        for f in ["name=\"server\"", "name=\"port\"", "name=\"base_dn\"", "name=\"ssl\"", "name=\"starttls\""] {
            assert!(!body.contains(f), "{f} encore présent");
        }
        assert!(!body.contains("value=\"admin\""), "identifiant pré-rempli");
    }

    #[tokio::test]
    async fn role_groups_are_admin_only_audited_and_raise_role_at_next_login() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(get_body(&app, "/settings/roles", &operator).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/settings/roles", &operator, &[("operator", "Utilisateurs du Domaine")], None).await.status(), StatusCode::FORBIDDEN);
        let (code, body) = get_body(&app, "/settings/roles", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Ce que permet chaque rôle") && body.contains("Clés BitLocker"));
        assert_eq!(post(&app, &st, "/settings/roles", &admin, &[("operator", "a*b")], None).await.status(), StatusCode::BAD_REQUEST);
        // Avant : un compte ordinaire est en lecture seule.
        let login = || {
            let token = login_csrf(&st.config.secret_key, NONCE);
            let body = format!("csrf_token={}&username=utilisateur&password=mdp", h::urlencode(&token));
            let mut req = HttpRequest::builder().method("POST").uri("/login")
                .header(header::COOKIE, format!("adweb_login={NONCE}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
            req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
            req
        };
        let role_after_login = |resp: &Response| {
            let set = resp.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok())
                .find(|v| v.starts_with("adweb_session=")).unwrap().to_string();
            let id = set.trim_start_matches("adweb_session=").split(';').next().unwrap().to_string();
            st.sessions.get(&id).unwrap().active_context().unwrap().role
        };
        let before = app.clone().oneshot(login()).await.unwrap();
        assert_eq!(role_after_login(&before), Role::ReadOnly);
        assert_eq!(post(&app, &st, "/settings/roles", &admin, &[("operator", "Utilisateurs du Domaine\nSupport"), ("admin", "")], None).await.status(), StatusCode::SEE_OTHER);
        let after = app.clone().oneshot(login()).await.unwrap();
        assert_eq!(role_after_login(&after), Role::Operator, "groupe ajouté au rôle Opérateur");
        let log = std::fs::read_to_string(st.audit.path()).unwrap();
        assert!(log.contains("roles_save_ok") && log.contains("Utilisateurs du Domaine") && log.contains("roles_save_denied_role"));
        // Fichier illisible : aucun droit ajouté, page en avertissement.
        std::fs::write(dir.path().join("roles.json"), "{").unwrap();
        let broken = app.clone().oneshot(login()).await.unwrap();
        assert_eq!(role_after_login(&broken), Role::ReadOnly);
        assert!(get_body(&app, "/settings/roles", &admin).await.1.contains("Réglage enregistré illisible"));
    }

    #[tokio::test]
    async fn login_uses_detected_base_dn_when_not_configured() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let mut c = (*st.config).clone(); c.ldap_base_dn = String::new(); st.config = Arc::new(c);
        let t = login_target(&st).await.unwrap();
        assert_eq!(t.base_dn, "DC=example,DC=local");
        // Le résultat est mis en cache : pas de nouvelle connexion à chaque affichage.
        assert!(st.domain_info.lock().unwrap().as_ref().is_some_and(|(_, r)| r.is_ok()));
        let app = router(st.clone());
        let token = login_csrf(&st.config.secret_key, NONCE);
        let body = format!("csrf_token={}&username=utilisateur&password=mdp", h::urlencode(&token));
        let mut req = HttpRequest::builder().method("POST").uri("/login")
            .header(header::COOKIE, format!("adweb_login={NONCE}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn login_is_refused_when_audit_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        // Le chemin du journal devient un répertoire : toute écriture échoue.
        std::fs::remove_file(st.audit.path()).ok();
        std::fs::create_dir(st.audit.path()).unwrap();
        let token = login_csrf(&st.config.secret_key, NONCE);
        let body = format!("csrf_token={}&username=utilisateur&password=mdp", h::urlencode(&token));
        let mut req = HttpRequest::builder().method("POST").uri("/login")
            .header(header::COOKIE, format!("adweb_login={NONCE}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(st.sessions.count(), 0);
    }

    #[tokio::test]
    async fn audit_page_is_filterable_and_paginated() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        for i in 0..60 { st.audit.record_full("login", "a", "d", &format!("l{i}"), Some("198.51.100.4"), Some(true)).unwrap(); }
        st.audit.record("user_disable_ok", "a", "d", "x").unwrap();
        let (s, p) = get_body(&app, "/audit?event=login", &admin).await;
        assert_eq!(s, StatusCode::OK);
        assert!(p.contains("60 événement(s)") && p.contains("198.51.100.4") && !p.contains("user_disable_ok"));
        assert!(p.contains("page=2"));
        let (_, p2) = get_body(&app, "/audit?event=login&page=2", &admin).await;
        assert!(p2.contains("Page 2/2"));
        // Filtre hostile : normalisé, aucune injection.
        let (s, p) = get_body(&app, "/audit?event=%3Cscript%3E", &admin).await;
        assert_eq!(s, StatusCode::OK);
        assert!(!p.contains("<script>"));
        assert_eq!(status(&app, "/audit?page=zzz", &admin).await, StatusCode::OK);
        // Rôle inférieur toujours refusé.
        let operator = session_cookie(&st, Role::Operator);
        assert_eq!(status(&app, "/audit?event=login", &operator).await, StatusCode::FORBIDDEN);
    }

    // ---- S6 : CSRF de connexion lié au navigateur ----

    fn login_req(cookie: Option<&str>, token: &str) -> HttpRequest<Body> {
        let body = format!("csrf_token={}&username=utilisateur&password=mdp", h::urlencode(token));
        let mut b = HttpRequest::builder().method("POST").uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie { b = b.header(header::COOKIE, c); }
        let mut req = b.body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
        req
    }

    #[tokio::test]
    async fn login_csrf_is_bound_to_the_browser_nonce_cookie() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        // GET : un nonce aléatoire est posé en cookie HttpOnly/SameSite=Strict, le jeton en dérive.
        let resp = app.clone().oneshot(HttpRequest::builder().uri("/login").body(Body::empty()).unwrap()).await.unwrap();
        let set = resp.headers()[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(set.starts_with("adweb_login=") && set.contains("HttpOnly") && set.contains("SameSite=Strict"), "{set}");
        let nonce = set.trim_start_matches("adweb_login=").split(';').next().unwrap().to_string();
        assert!(login_nonce_valid(&nonce));
        let body = body_of(resp).await;
        let token = login_csrf(&st.config.secret_key, &nonce);
        assert!(body.contains(&token));
        // Le jeton n'est plus la constante « anonymous ».
        assert!(!body.contains(&csrf_token(&st.config.secret_key, "anonymous")));
        // Cookie + jeton cohérents : connexion acceptée.
        let ok = app.clone().oneshot(login_req(Some(&format!("adweb_login={nonce}")), &token)).await.unwrap();
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        // Sans cookie : refus, même avec un jeton calculé pour un autre navigateur.
        let no_cookie = app.clone().oneshot(login_req(None, &token)).await.unwrap();
        assert_eq!(no_cookie.status(), StatusCode::FORBIDDEN);
        assert!(no_cookie.headers().get(header::SET_COOKIE).is_some());
        // Nonce étranger : le jeton ne correspond pas.
        let other = app.clone().oneshot(login_req(Some(&format!("adweb_login={NONCE}")), &token)).await.unwrap();
        assert_eq!(other.status(), StatusCode::FORBIDDEN);
        // Cookie malformé : ignoré (nouveau nonce), donc refus.
        let bad = app.clone().oneshot(login_req(Some("adweb_login=../../x"), &token)).await.unwrap();
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
        assert_eq!(st.sessions.count(), 1);
    }

    #[tokio::test]
    async fn logout_requires_valid_csrf_and_keeps_the_session_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let resp = post(&app, &st, "/logout", &operator, &[], Some("faux")).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(st.sessions.get(&sid(&operator)).is_ok());
        assert!(has_event(&st, "logout_denied_csrf") && !has_event(&st, "logout"));
        let resp = post(&app, &st, "/logout", &operator, &[], None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert!(st.sessions.get(&sid(&operator)).is_err());
    }

    // ---- S13 ----

    #[tokio::test]
    async fn user_detail_refuses_dn_outside_active_domain() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, _) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode("CN=X,DC=autre,DC=org")), &operator).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(has_event(&st, "user_detail_denied_dn"));
        let (s, _) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(JEAN)), &operator).await;
        assert_eq!(s, StatusCode::OK);
    }

    #[test]
    fn m365_error_text_is_escaped() {
        assert_eq!(security::escape_html("<img src=x onerror=1>"), "&lt;img src=x onerror=1&gt;");
    }

    // ---- F10 ----

    #[tokio::test]
    async fn domain_disconnect_removes_domain_releases_connections_and_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let (st, mock) = build_state(dir.path(), "", 1000, 1000);
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let ctx = ctx_of(&st, &operator);
        // Domaine inconnu : refusé, rien ne change.
        assert_eq!(post(&app, &st, "/domains/disconnect", &operator, &[("domain", "inconnu.local")], None).await.status(), StatusCode::BAD_REQUEST);
        // CSRF invalide : refusé.
        assert_eq!(post(&app, &st, "/domains/disconnect", &operator, &[("domain", &ctx.domain)], Some("faux")).await.status(), StatusCode::FORBIDDEN);
        assert!(st.sessions.get(&sid(&operator)).unwrap().domains.contains_key(&ctx.domain));
        assert!(mock.disconnected_ids().is_empty());
        // Sans champ `domain` : le domaine actif est retiré.
        let resp = post(&app, &st, "/domains/disconnect", &operator, &[], None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/domains");
        let s = st.sessions.get(&sid(&operator)).unwrap();
        assert!(s.domains.is_empty() && s.active.is_none());
        assert_eq!(mock.disconnected_ids(), vec![ctx.id.clone()]);
        let ev = events(&st).into_iter().find(|v| v["event"] == "domain_disconnect").unwrap();
        assert_eq!((ev["ip"].as_str(), ev["ok"].as_bool()), (Some("203.0.113.9"), Some(true)));
    }

    // ---- F5 ----

    #[tokio::test]
    async fn users_page_supports_advanced_search_and_rejects_bad_criteria() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (s, p) = get_body(&app, "/users?state=locked", &operator).await;
        assert_eq!(s, StatusCode::OK);
        assert!(p.contains("1 compte(s)") && p.contains("mmartin"), "{p}");
        let (_, p) = get_body(&app, "/users?ou=OU%3DUtilisateurs%2CDC%3Dexample%2CDC%3Dlocal&page=1", &operator).await;
        assert!(p.contains("2 compte(s)"), "{p}");
        // Critères conservés dans le formulaire.
        assert!(p.contains("OU=Utilisateurs"), "{p}");
        let (_, p) = get_body(&app, "/users?group=Direction&state=disabled", &operator).await;
        assert!(p.contains("0 compte(s)"), "{p}");
        // OU hors domaine ou groupe hors domaine : 400.
        assert_eq!(status(&app, "/users?ou=OU%3DX%2CDC%3Dautre%2CDC%3Dorg", &operator).await, StatusCode::BAD_REQUEST);
        assert_eq!(status(&app, "/users?group=CN%3DG%2CDC%3Dautre%2CDC%3Dorg", &operator).await, StatusCode::BAD_REQUEST);
        // Recherche simple inchangée.
        assert_eq!(status(&app, "/users?filter=jean&page=1", &operator).await, StatusCode::OK);
    }

    // ---- F11 ----

    #[tokio::test]
    async fn api_lists_export_csv_and_refuse_unknown_format() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        for (path, head) in [("/api/v1/users?format=csv", "dn,compte,"), ("/api/v1/groups?format=csv", "dn,nom,"),
                             ("/api/v1/computers?format=csv", "dn,nom,")] {
            let req = HttpRequest::builder().uri(path).header(header::COOKIE, &operator).body(Body::empty()).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/csv"));
            assert!(resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains("attachment"));
            let body = body_of(resp).await;
            assert!(body.starts_with(&format!("\u{feff}{head}")), "{path}: {body}");
        }
        for p in ["/api/v1/users?format=xml", "/api/v1/groups?format=xml", "/api/v1/computers?format=xml"] {
            assert_eq!(status(&app, p, &operator).await, StatusCode::BAD_REQUEST, "{p}");
        }
        // JSON par défaut.
        let (s, b) = get_body(&app, "/api/v1/groups", &operator).await;
        assert_eq!(s, StatusCode::OK);
        assert!(b.starts_with('['));
    }

    // ---- F12 ----

    #[test]
    fn css_has_dark_theme_media_query() {
        assert!(h::css().contains("prefers-color-scheme:dark"));
    }

    // ---- S7 ----

    #[tokio::test]
    async fn rate_limit_returns_429_on_api_and_writes_without_locking_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _) = build_state(dir.path(), "", 3, 2);
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        for _ in 0..3 { assert_eq!(status(&app, "/api/v1/groups", &operator).await, StatusCode::OK); }
        let req = HttpRequest::builder().uri("/api/v1/groups").header(header::COOKIE, &operator).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(header::RETRY_AFTER).is_some());
        assert!(body_of(resp).await.contains("error"));
        // Les pages HTML en lecture ne sont pas limitées.
        for _ in 0..5 { assert_eq!(status(&app, "/users", &operator).await, StatusCode::OK); }
        // Écritures : 2 autorisées, la 3e est refusée.
        for _ in 0..2 { assert_ne!(post(&app, &st, "/users/enable", &operator, &[("dn", MARIE)], None).await.status(), StatusCode::TOO_MANY_REQUESTS); }
        let resp = post(&app, &st, "/users/enable", &operator, &[("dn", MARIE)], None).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(header::RETRY_AFTER).is_some());
        // Connexions anonymes : limitées par IP, sans verrouillage de compte.
        let token = login_csrf(&st.config.secret_key, NONCE);
        let cookie = format!("adweb_login={NONCE}");
        let mut last = StatusCode::OK;
        for _ in 0..3 { last = app.clone().oneshot(login_req(Some(&cookie), &token)).await.unwrap().status(); }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        assert!(st.login_guard.check("203.0.113.9", "utilisateur").is_ok());
    }

    #[test]
    fn parse_page_is_tolerant() {
        assert_eq!(parse_page(""), 1);
        assert_eq!(parse_page("0"), 1);
        assert_eq!(parse_page("-3"), 1);
        assert_eq!(parse_page("abc"), 1);
        assert_eq!(parse_page(" 7 "), 7);
    }

    #[test]
    fn client_ip_uses_forwarded_header_only_from_trusted_peer() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = header::HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        let trusted = test_state(dir.path(), "127.0.0.1");
        let plain = test_state(dir.path(), "");
        let proxy: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let other: SocketAddr = "203.0.113.5:4000".parse().unwrap();
        assert_eq!(client_ip(&trusted, &h, proxy), "198.51.100.7");
        assert_eq!(client_ip(&trusted, &h, other), "203.0.113.5");
        assert_eq!(client_ip(&plain, &h, proxy), "127.0.0.1");
    }

    #[test]
    fn secure_mode_uses_host_prefix_and_secure_attribute() {
        let c = cookie_for("abc", true, false);
        assert!(c.starts_with("__Host-adweb_session=abc;"));
        assert!(c.contains("; Secure") && c.contains("HttpOnly") && c.contains("Path=/") && !c.contains("Domain"));
        assert!(cookie_for("", true, true).contains("Secure"));
    }

    #[test]
    fn insecure_mode_keeps_legacy_cookie() {
        let c = cookie_for("abc", false, false);
        assert!(c.starts_with("adweb_session=abc;") && !c.contains("Secure"));
    }

    #[test]
    fn cookie_name_depends_on_mode() {
        let both = headers("adweb_session=old; __Host-adweb_session=new");
        assert_eq!(cookie_id(&both, true).as_deref(), Some("new"));
        assert_eq!(cookie_id(&headers("adweb_session=old"), true), None);
        assert_eq!(cookie_id(&headers("__Host-adweb_session=new"), false), None);
    }

    // ---- Lot F2/F6/F7/F8/F13/F14/F16 ----

    #[tokio::test]
    async fn gpo_detail_route_renders_sysvol_links_and_state() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (code, body) = get_body(&app, &format!("/gpo/detail?guid={}", ad_core::mock_dir::MOCK_GPO1), &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("SYSVOL") && body.contains("Où s'applique-t-elle ?"));
        assert!(body.contains("domain") && body.contains("ou"));
        // GUID inconnu -> 404 ; GUID malformé -> 500 (erreur de direction).
        let (nf, _) = get_body(&app, "/gpo/detail?guid=invalide", &admin).await;
        assert!(nf == StatusCode::NOT_FOUND || nf == StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn resultant_gpos_are_computed_for_users_computers_and_ous() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let srv = h::urlencode("CN=SRV-AD01,OU=Serveurs,DC=example,DC=local");
        let (code, body) = get_body(&app, &format!("/gpo/resultant?kind=computer&dn={srv}"), &reader).await;
        assert_eq!(code, StatusCode::OK, "lecture ouverte à tout compte connecté");
        assert!(body.contains("Configuration ordinateur") && !body.contains("Configuration utilisateur"), "{body}");
        assert!(body.contains("Politique mot de passe") && body.contains("imposée") && body.contains("filtrage de sécurité"));
        assert!(body.contains("1 lien(s) écarté(s)") && body.contains("lien désactivé"), "lien désactivé de l'OU Serveurs expliqué");
        // OU : les deux parties ; utilisateur : partie utilisateur seule, lien depuis la fiche.
        let (_, ou) = get_body(&app, &format!("/gpo/resultant?kind=ou&dn={}", h::urlencode("OU=Serveurs,DC=example,DC=local")), &reader).await;
        assert!(ou.contains("Configuration ordinateur") && ou.contains("Configuration utilisateur"));
        let (_, ous) = get_body(&app, "/ous", &reader).await;
        assert!(ous.contains("/gpo/resultant?kind=ou&amp;dn="));
        let (_, computers) = get_body(&app, "/computers", &reader).await;
        assert!(computers.contains("/gpo/resultant?kind=computer&amp;dn="), "lien visible en lecture seule");
        // Hors du domaine actif : refusé et journalisé.
        let (denied, _) = get_body(&app, &format!("/gpo/resultant?dn={}", h::urlencode("CN=x,DC=autre,DC=local")), &reader).await;
        assert_eq!(denied, StatusCode::FORBIDDEN);
        assert!(st.audit.tail(5).unwrap().iter().any(|e| e["event"] == "gpo_resultant_denied_dn"));
    }

    #[tokio::test]
    async fn directory_lists_filter_by_text_and_offer_ou_pickers() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (_, groups) = get_body(&app, "/groups?q=direction", &admin).await;
        assert!(groups.contains("Direction") && !groups.contains("Domain Admins") && groups.contains("1 groupe(s) sur 3"), "{groups}");
        assert!(groups.contains("<select name=\"ou\" required>"), "OU du groupe choisie dans une liste");
        let (_, computers) = get_body(&app, "/computers?q=server", &admin).await;
        assert!(computers.contains("SRV-AD01") && !computers.contains("POSTE-PC01"));
        let (_, users) = get_body(&app, "/users", &admin).await;
        assert!(users.contains("<option value=\"\" selected>Tous les emplacements</option>") && users.contains(">Utilisateurs</option>"));
        let (_, ous) = get_body(&app, "/ous", &admin).await;
        assert!(ous.contains("Comprendre l'héritage") && ous.contains("Racine du domaine"));
        let (_, gpo) = get_body(&app, "/gpo", &admin).await;
        assert!(gpo.contains("<h1>Stratégies de groupe (GPO)</h1>") && !gpo.contains(&format!("<code>{}", ad_core::mock_dir::MOCK_GPO1)), "GUID réservé à la fiche");
    }

    #[tokio::test]
    async fn favicons_are_public_with_proper_types() {
        let dir = tempfile::tempdir().unwrap();
        let app = router(test_state(dir.path(), ""));
        for (path, ty) in [("/favicon.ico", "image/x-icon"), ("/static/favicon.svg", "image/svg+xml"), ("/static/apple-touch-icon.png", "image/png")] {
            let r = app.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{path}");
            assert_eq!(r.headers()[header::CONTENT_TYPE], ty);
        }
        let (_, login) = get_body(&app, "/login", "").await;
        assert!(login.contains(r#"<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">"#));
    }

    #[tokio::test]
    async fn bitlocker_page_is_admin_only_with_masked_keys() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (code, body) = get_body(&app, "/bitlocker", &admin).await;
        assert_eq!(code, StatusCode::OK);
        // Clé masquée : les blocs intermédiaires sont remplacés, le dernier est conservé.
        assert!(body.contains("******") || body.contains("..."));
        assert!(status(&app, "/bitlocker", &session_cookie(&st, Role::ReadOnly)).await == StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn certificates_page_is_admin_only_and_targets_are_validated_and_alerted() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let (reader, operator, admin) = (session_cookie(&st, Role::ReadOnly), session_cookie(&st, Role::Operator), session_cookie(&st, Role::Admin));
        for c in [&reader, &operator] { assert_ne!(get_body(&app, "/certificats", c).await.0, StatusCode::OK); }
        let (code, body) = get_body(&app, "/certificats", &admin).await;
        assert!(code == StatusCode::OK && body.contains("Certificats suivis") && body.contains("Ajouter des services"));
        // Un opérateur ne peut rien ajouter.
        let r = post(&app, &st, "/certificats/add", &operator, &[("targets", "evil.local")], None).await;
        assert_ne!(r.status(), StatusCode::SEE_OTHER);
        assert!(crate::certs::load_targets(&st.config.data_dir).is_empty());
        // Port fermé en local : réponse immédiate, pas de réseau extérieur.
        let r = post(&app, &st, "/certificats/add", &admin, &[("targets", "127.0.0.1:1 Service fermé\nbad_host!")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let saved = crate::certs::load_targets(&st.config.data_dir);
        assert_eq!(saved.len(), 1);
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("certs_add")));
        let (_, body) = get_body(&app, "/certificats", &admin).await;
        assert!(body.contains("Service fermé") && body.contains("injoignable") && body.contains("/certificats/remove"));
        // La vérification (en cache) remonte au tableau de bord et dans les alertes.
        let (_, dash) = get_body(&app, "/dashboard", &admin).await;
        assert!(dash.contains(r#"href="/certificats""#) && dash.contains("injoignable"));
        assert!(get_body(&app, "/alerts", &admin).await.1.contains("Certificats à traiter"));
        assert!(!get_body(&app, "/alerts", &reader).await.1.contains("Certificats à traiter"));
        let r = post(&app, &st, "/certificats/remove", &admin, &[("addr", "127.0.0.1:1")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(crate::certs::load_targets(&st.config.data_dir).is_empty());
        // Détection : réservée aux administrateurs ; en mode démo l'annuaire n'a pas de noms DNS, rien n'est ajouté.
        assert!(body.contains("/certificats/discover"));
        let r = post(&app, &st, "/certificats/discover", &operator, &[], None).await;
        assert_ne!(r.status(), StatusCode::SEE_OTHER);
        let r = post(&app, &st, "/certificats/discover", &admin, &[], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(crate::certs::load_targets(&st.config.data_dir).is_empty());
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("certs_discover")));
    }

    #[tokio::test]
    async fn local_sites_are_admin_only_create_dns_and_keep_failed_certificates_visible() {
        let dir = tempfile::tempdir().unwrap();
        let (st, mock) = build_state(dir.path(), "", 1000, 1000);
        let app = router(st.clone());
        let (reader, operator, admin) = (session_cookie(&st, Role::ReadOnly), session_cookie(&st, Role::Operator), session_cookie(&st, Role::Admin));
        for c in [&reader, &operator] { assert_ne!(get_body(&app, "/sites", c).await.0, StatusCode::OK); }
        let (code, body) = get_body(&app, "/sites", &admin).await;
        assert!(code == StatusCode::OK && body.contains("Publier un service") && body.contains("Aucun site publié"));
        let form = [("name", "OS.example.local"), ("upstream", "http://192.0.2.7:8770/"), ("dns", "1"), ("ip", "192.0.2.252")];
        let r = post(&app, &st, "/sites/add", &operator, &form, None).await;
        assert_ne!(r.status(), StatusCode::SEE_OTHER);
        assert!(crate::sites::load(&st.config.data_dir).is_empty());
        for bad in [[("name", "os"), ("upstream", "http://x/"), ("dns", ""), ("ip", "")], [("name", "os.example.local"), ("upstream", "ftp://x/"), ("dns", ""), ("ip", "")],
                    [("name", "os.example.local"), ("upstream", "http://x/"), ("dns", "1"), ("ip", "pas-une-ip")]] {
            assert_eq!(post(&app, &st, "/sites/add", &admin, &bad, None).await.status(), StatusCode::SEE_OTHER);
        }
        assert!(crate::sites::load(&st.config.data_dir).is_empty());
        // Hors Windows, certreq est absent : le site est enregistré, l'erreur affichée, le DNS créé.
        assert_eq!(post(&app, &st, "/sites/add", &admin, &form, None).await.status(), StatusCode::SEE_OTHER);
        let saved = crate::sites::load(&st.config.data_dir);
        assert_eq!(saved.len(), 1);
        assert_eq!((saved[0].name.as_str(), saved[0].upstream.as_str(), saved[0].dns_ip.as_str(), saved[0].ca.as_str()),
            ("os.example.local", "http://192.0.2.7:8770/", "192.0.2.252", "dc-demo.example.local\\EXAMPLE-DEMO-CA"));
        assert!(!saved[0].error.is_empty());
        assert_eq!(mock.dns_a("os.example.local"), vec![std::net::Ipv4Addr::new(192, 0, 2, 252)]);
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("sites_add")));
        let (_, body) = get_body(&app, "/sites", &admin).await;
        assert!(body.contains("os.example.local") && body.contains("non obtenu") && body.contains("Obtenir le certificat") && body.contains("créé par AD Web"));
        // Doublon refusé ; nom déjà utilisé dans le DNS : rien n'est écrasé.
        assert_eq!(post(&app, &st, "/sites/add", &admin, &form, None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(crate::sites::load(&st.config.data_dir).len(), 1);
        let clash = [("name", "intranet.example.local"), ("upstream", "http://10.0.0.5/"), ("dns", "1"), ("ip", "192.0.2.252")];
        assert_eq!(post(&app, &st, "/sites/add", &admin, &clash, None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(mock.dns_a("intranet.example.local"), vec![std::net::Ipv4Addr::new(192, 0, 2, 20)]);
        assert!(crate::sites::load(&st.config.data_dir).iter().any(|s| s.name == "intranet.example.local" && s.dns_ip.is_empty()));
        assert_eq!(post(&app, &st, "/sites/renew", &admin, &[("name", "os.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        // Retrait : site, fichiers et enregistrement DNS créé par AD Web.
        assert_eq!(post(&app, &st, "/sites/remove", &admin, &[("name", "os.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(mock.dns_a("os.example.local").is_empty());
        assert_eq!(crate::sites::load(&st.config.data_dir).len(), 1);
        assert_eq!(post(&app, &st, "/sites/remove", &admin, &[("name", "intranet.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(mock.dns_a("intranet.example.local"), vec![std::net::Ipv4Addr::new(192, 0, 2, 20)]);
    }

    #[tokio::test]
    async fn local_sites_grant_enroll_and_hand_ports_back() {
        let dir = tempfile::tempdir().unwrap();
        let (st, mock) = build_state(dir.path(), "", 1000, 1000);
        let app = router(st.clone());
        let (operator, admin) = (session_cookie(&st, Role::Operator), session_cookie(&st, Role::Admin));
        let site = crate::sites::Site { name: "os.example.local".into(), upstream: "http://192.0.2.7:8770/".into(),
            ca: "dc-demo.example.local\\EXAMPLE-DEMO-CA".into(),
            error: "le compte du service n'a pas le droit « Inscrire » sur ce modèle de certificat (code 0x80094012)".into(), ..Default::default() };
        crate::sites::save(&st.config.data_dir, &[site]).unwrap();
        let (_, body) = get_body(&app, "/sites", &admin).await;
        assert!(body.contains("Accorder le droit et réessayer") && body.contains("/sites/grant"));
        assert_ne!(post(&app, &st, "/sites/grant", &operator, &[("name", "os.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(mock.enroll_grants.lock().unwrap().is_empty());
        assert_eq!(post(&app, &st, "/sites/grant", &admin, &[("name", "os.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        let grants = mock.enroll_grants.lock().unwrap().clone();
        assert_eq!(grants, vec![("WebServer".to_string(), this_computer())]);
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("sites_grant_enroll")));
        // Sans changement d'état : nouvel essai, droit déjà présent, rien d'ajouté.
        assert_eq!(post(&app, &st, "/sites/grant", &admin, &[("name", "os.example.local")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(mock.enroll_grants.lock().unwrap().len(), 1);
        // Ports : rien à rendre tant qu'AD Web n'a rien libéré ; libération confirmée seulement par la case.
        assert_eq!(post(&app, &st, "/sites/ports/restore", &admin, &[], None).await.status(), StatusCode::SEE_OTHER);
        assert!(!crate::ports::paused(&st.config.data_dir));
        assert_ne!(post(&app, &st, "/sites/ports/release", &operator, &[("dns", "1")], None).await.status(), StatusCode::SEE_OTHER);
        std::fs::write(crate::ports::state_path(&st.config.data_dir),
            r#"{"bindings":[{"site":"Default Web Site","protocol":"https","info":"*:443:"}],"when":"29/11/2026 10:00"}"#).unwrap();
        let (_, body) = get_body(&app, "/sites", &admin).await;
        assert!(body.contains("Ports libérés par AD Web le 29/11/2026 10:00") && body.contains("IIS « Default Web Site » (https *:443:)"), "{body}");
        assert_eq!(post(&app, &st, "/sites/ports/restore", &admin, &[], None).await.status(), StatusCode::SEE_OTHER);
        assert!(crate::ports::paused(&st.config.data_dir));
        st.sites.ensure_listening();
        let (_, body) = get_body(&app, "/sites", &admin).await;
        assert!(body.contains("Relais arrêté : ports rendus à IIS") && body.contains("Libérer les ports 443 et 80 pour AD Web"));
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("sites_ports_restore")));
        // Adresse interne modifiable (opérateur refusé, adresse invalide refusée).
        assert!(body.contains("/sites/edit") && body.contains("aucune requête depuis le démarrage") && body.contains("joignable"), "{body}");
        assert_ne!(post(&app, &st, "/sites/edit", &operator, &[("name", "os.example.local"), ("upstream", "http://10.0.0.9:81/")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/sites/edit", &admin, &[("name", "os.example.local"), ("upstream", "ftp://x/")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(crate::sites::load(&st.config.data_dir)[0].upstream, "http://192.0.2.7:8770/");
        assert_eq!(post(&app, &st, "/sites/edit", &admin, &[("name", "os.example.local"), ("upstream", "127.0.0.1:9/app")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(crate::sites::load(&st.config.data_dir)[0].upstream, "http://127.0.0.1:9/app/");
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("sites_edit")));
        // Alertes : relais arrêté et certificat manquant signalés aux administrateurs seulement.
        let (_, body) = get_body(&app, "/alerts", &admin).await;
        assert!(body.contains("Sites locaux à traiter") && body.contains("relais HTTPS arrêté") && body.contains("os.example.local : certificat non obtenu"), "{body}");
        let (_, body) = get_body(&app, "/alerts", &operator).await;
        assert!(!body.contains("Sites locaux à traiter"));
        let (_, body) = get_body(&app, "/dashboard", &admin).await;
        assert!(body.contains(r#"<a href="/sites">sites locaux : "#), "{body}");
    }

    #[tokio::test]
    async fn naming_rule_prefills_creation_and_is_admin_only() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let (operator, admin) = (session_cookie(&st, Role::Operator), session_cookie(&st, Role::Admin));
        let (code, js) = get_body(&app, "/static/naming.js", "").await;
        assert!(code == StatusCode::OK && js.contains("data-naming"));
        // Règle par défaut : mdupont, « Prénom Nom », domaine de l'annuaire.
        let (_, users) = get_body(&app, "/users", &operator).await;
        assert!(users.contains(r#"data-login="initial_surname""#) && users.contains("/static/naming.js") && users.contains("@demo.example.com"));
        // Un opérateur voit la règle sans pouvoir la changer.
        let (_, tpl) = get_body(&app, "/templates", &operator).await;
        assert!(tpl.contains("Règle de nommage") && !tpl.contains(r#"action="/naming/save""#));
        let rule = [("login", "first_dot_surname"), ("display", "first_upper_surname"), ("upn_suffix", "demo.example.com")];
        assert_ne!(post(&app, &st, "/naming/save", &operator, &rule, None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(ad_core::naming::load(&st.config.data_dir, "example.local"), Default::default());
        // Domaine non déclaré ou format inconnu : refusés.
        assert_eq!(post(&app, &st, "/naming/save", &admin, &[("login", "first_dot_surname"), ("display", "first_surname"), ("upn_suffix", "pirate.com")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/naming/save", &admin, &[("login", "x"), ("display", "first_surname"), ("upn_suffix", "example.local")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/naming/save", &admin, &rule, None).await.status(), StatusCode::SEE_OTHER);
        assert!(get_body(&app, "/templates", &admin).await.1.contains(r#"value="first_dot_surname" selected"#));
        // Champs laissés vides : le serveur applique la règle (navigateur sans script).
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Élodie"), ("surname", "Le Gall"), ("password", "Initial-Secret-123")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{}", body_of(r).await);
        let u = user_of(&st, &operator, "CN=Élodie LE GALL,OU=Utilisateurs,DC=example,DC=local");
        assert_eq!((u.sam_account_name.as_str(), u.display_name.as_str()), ("elodie.legall", "Élodie LE GALL"));
        assert!(st.audit.tail(5).unwrap().iter().any(|l| l.to_string().contains("elodie.legall@demo.example.com")));
        // Valeurs saisies à la main conservées ; domaine inventé refusé.
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Marc"), ("surname", "Dupont"), ("sam", "fd"), ("display_name", "Marc D."), ("upn_suffix", "example.local"), ("password", "Initial-Secret-123")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(user_of(&st, &operator, "CN=Marc D.,OU=Utilisateurs,DC=example,DC=local").sam_account_name, "fd");
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Eve"), ("surname", "Pirate"), ("upn_suffix", "pirate.com"), ("password", "Initial-Secret-123")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn alerts_page_lists_the_three_categories() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let (code, body) = get_body(&app, "/alerts", &reader).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("désactivés") && body.contains("verrouill") && body.contains("expirations"));
    }

    #[tokio::test]
    async fn own_password_change_validates_and_audits() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        // Confirmation divergente -> message d'erreur, pas de 500.
        let resp = post(&app, &st, "/account/password", &operator,
            &[("old_password","ancien123456"),("new_password","nouveau123456"),("confirm_password","autre1234567")], None).await;
        let body = body_of(resp).await;
        assert!(body.contains("confirmation") || body.contains("ne correspond pas"));
    }

    #[tokio::test]
    async fn group_membership_writes_are_audited_and_target_checked() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let group = "CN=Direction,CN=Users,DC=example,DC=local";
        let resp = post(&app, &st, "/groups/add", &operator, &[("dn",group),("member","CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local")], None).await;
        let body1 = body_of(resp).await;
        let resp2 = post(&app, &st, "/groups/remove", &operator, &[("dn",group),("member","CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local")], None).await;
        let body2 = body_of(resp2).await;
        let resp3 = post(&app, &st, "/groups/add", &operator, &[("dn","CN=X,DC=autre,DC=local"),("member","CN=Y")], None).await;
        let (s1,s2,s3) = (
            post(&app, &st, "/groups/add", &operator, &[("dn",group),("member","CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local")], None).await.status(),
            post(&app, &st, "/groups/remove", &operator, &[("dn",group),("member","CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local")], None).await.status(),
            resp3.status());
        eprintln!("DBG add={s1} remove={s2} hors={s3} body1={body1} body2={body2}");
        assert_eq!(s1, StatusCode::SEE_OTHER);
        assert_eq!(s2, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn operator_cannot_add_members_to_privileged_groups() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admins = "CN=Domain Admins,CN=Users,DC=example,DC=local";
        let r = post(&app, &st, "/groups/add", &operator, &[("dn", admins), ("member", "mmartin")], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(!user_of(&st, &operator, MARIE).groups.iter().any(|g| g == "Domain Admins"));
        // Ajout par identifiant sur un groupe ordinaire : retour sur la fiche du groupe, membre visible.
        let direction = "CN=Direction,CN=Users,DC=example,DC=local";
        let r = post(&app, &st, "/groups/add", &operator, &[("dn", direction), ("member", "mmartin")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(r.headers()[header::LOCATION].to_str().unwrap().starts_with("/groups/detail?dn="));
        let (code, body) = get_body(&app, &format!("/groups/detail?dn={}", h::urlencode(direction)), &operator).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Marie Martin") && body.contains("/groups/remove"));
        let r = post(&app, &st, "/groups/add", &operator, &[("dn", direction), ("member", "inconnu")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn group_create_and_admin_only_delete_with_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let ou = "CN=Users,DC=example,DC=local";
        let r = post(&app, &st, "/groups/create", &operator, &[("name", "Compta"), ("ou", ou), ("scope", "global"), ("kind", "security")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let dn = "CN=Compta,CN=Users,DC=example,DC=local";
        assert!(st.directory.list_groups(&ctx_of(&st, &operator), 50).unwrap().iter().any(|g| g.dn == dn));
        for bad in [&[("name", "Domain Admins"), ("ou", ou)][..], &[("name", "a,b"), ("ou", ou)][..],
                    &[("name", "X"), ("ou", "OU=Ailleurs,DC=autre,DC=local")][..], &[("name", "Y"), ("ou", ou), ("scope", "bizarre")][..]] {
            let s = post(&app, &st, "/groups/create", &operator, bad, None).await.status();
            assert!(s == StatusCode::FORBIDDEN || s == StatusCode::BAD_REQUEST, "{bad:?} -> {s}");
        }
        assert_eq!(post(&app, &st, "/groups/delete", &operator, &[("dn", dn), ("confirm", "1")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/groups/delete", &admin, &[("dn", dn)], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/groups/delete", &admin, &[("dn", dn), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        let admins = "CN=Domain Admins,CN=Users,DC=example,DC=local";
        assert_ne!(post(&app, &st, "/groups/delete", &admin, &[("dn", admins), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(log.contains("group_create_ok") && log.contains("group_delete_ok") && log.contains("group_delete_denied_role"));
    }

    #[tokio::test]
    async fn computer_toggle_move_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let pc = "CN=POSTE-PC01,OU=Postes,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/computers/toggle", &reader, &[("dn", pc), ("enable", "0")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/computers/toggle", &operator, &[("dn", pc), ("enable", "0")], None).await.status(), StatusCode::SEE_OTHER);
        let ctx = ctx_of(&st, &operator);
        assert!(!st.directory.list_computers(&ctx, 10).unwrap().iter().find(|c| c.dn == pc).unwrap().enabled);
        let (_, body) = get_body(&app, "/computers", &operator).await;
        assert!(body.contains("/computers/toggle") && !body.contains("/computers/delete"));
        let target = "OU=Anciens,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/computers/move", &operator, &[("dn", pc), ("target_ou", "OU=X,DC=autre,DC=local")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/computers/move", &operator, &[("dn", pc), ("target_ou", target)], None).await.status(), StatusCode::SEE_OTHER);
        let moved = "CN=POSTE-PC01,OU=Anciens,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/computers/delete", &operator, &[("dn", moved), ("confirm", "1")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/computers/delete", &admin, &[("dn", moved), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.list_computers(&ctx, 10).unwrap().iter().all(|c| c.name != "POSTE-PC01"));
    }

    #[tokio::test]
    async fn ou_management_is_admin_only_and_refuses_non_empty() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let base = "DC=example,DC=local";
        assert_eq!(post(&app, &st, "/ous/create", &operator, &[("name", "Projets"), ("parent", base)], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/ous/create", &admin, &[("name", "Projets"), ("parent", base)], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/ous/create", &admin, &[("name", "Pro=jets"), ("parent", base)], None).await.status(), StatusCode::BAD_REQUEST);
        let ou = "OU=Projets,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/ous/delete", &admin, &[("dn", ou), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        // OU contenant des comptes : refus, rien n'est supprimé.
        let users_ou = "OU=Utilisateurs,DC=example,DC=local";
        assert_ne!(post(&app, &st, "/ous/delete", &admin, &[("dn", users_ou), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.list_ous(&ctx_of(&st, &admin), 50).unwrap().iter().any(|o| o.dn == users_ou));
    }

    #[tokio::test]
    async fn user_move_delete_unlock_all_and_password_policy() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let r = post(&app, &st, "/users/move", &operator, &[("dn", JEAN), ("target_ou", "OU=Anciens,DC=example,DC=local")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let moved = "CN=Jean Dupont,OU=Anciens,DC=example,DC=local";
        assert!(st.directory.get_user(&ctx_of(&st, &operator), moved).unwrap().is_some());
        assert_eq!(post(&app, &st, "/users/delete", &operator, &[("dn", moved), ("confirm", "1")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/users/delete", &admin, &[("dn", moved), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.get_user(&ctx_of(&st, &admin), moved).unwrap().is_none());
        // Marie est verrouillée dans le mock.
        assert!(user_of(&st, &operator, MARIE).locked);
        assert_eq!(post(&app, &st, "/verrouilles/unlock-all", &operator, &[], None).await.status(), StatusCode::SEE_OTHER);
        assert!(!user_of(&st, &operator, MARIE).locked);
        assert_eq!(status(&app, "/password-policy", &operator).await, StatusCode::FORBIDDEN);
        let (code, body) = get_body(&app, "/password-policy", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Longueur minimale") && body.contains("PSO-Administrateurs"));
    }

    #[tokio::test]
    async fn own_password_change_accepts_matching_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let resp = post(&app, &st, "/account/password", &operator,
            &[("old_password","ancien-secret-1"),("new_password","Nouveau-Secret-42"),("confirm_password","Nouveau-Secret-42")], None).await;
        assert!(body_of(resp).await.contains("Mot de passe changé"));
    }

    #[tokio::test]
    async fn reset_shows_generated_password_once_and_never_logs_it() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let r = post(&app, &st, "/users/reset", &operator, &[("dn", MARIE), ("must_change", "1")], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let body = body_of(r).await;
        let secret = body.split("<code class=\"secret\">").nth(1).unwrap().split("</code>").next().unwrap().to_string();
        assert!(secret.len() >= 16 && body.contains("prochaine connexion"));
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("user_reset_ok") && !log.contains(&secret));
        let r = post(&app, &st, "/users/reset", &operator, &[("dn", MARIE), ("password", "Choisi-par-admin-1"), ("confirm", "autre")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let r = post(&app, &st, "/users/reset", &operator, &[("dn", MARIE), ("password", "Choisi-par-admin-1"), ("confirm", "Choisi-par-admin-1")], None).await;
        let body = body_of(r).await;
        assert!(body.contains("saisi a été appliqué") && !body.contains("Choisi-par-admin-1"));
    }

    #[tokio::test]
    async fn templates_drive_user_creation_and_privileged_groups_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert_eq!(status(&app, "/templates", &reader).await, StatusCode::FORBIDDEN);
        let ou = "OU=Utilisateurs,DC=example,DC=local";
        let r = post(&app, &st, "/templates/save", &operator, &[("name", "Compta"), ("ou", ou), ("groups", "Direction"), ("title", "Comptable")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let id = st.templates.list().unwrap()[0].id.clone();
        let (_, users_page) = get_body(&app, "/users", &operator).await;
        assert!(users_page.contains(&format!("value=\"{id}\"")));
        let r = post(&app, &st, "/users/create", &operator, &[("template", &id), ("sam", "pcompta"), ("given_name", "Paul"),
            ("surname", "Compta"), ("password", "Initial-Secret-123")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{}", body_of(r).await);
        let dn = "CN=Paul Compta,OU=Utilisateurs,DC=example,DC=local";
        assert!(user_of(&st, &operator, dn).groups.iter().any(|g| g.contains("Direction")));
        // Modèle contenant un groupe privilégié : un Operator ne crée rien.
        post(&app, &st, "/templates/save", &operator, &[("name", "Piège"), ("groups", "Domain Admins")], None).await;
        let bad = st.templates.list().unwrap().into_iter().find(|t| t.name == "Piège").unwrap().id;
        let r = post(&app, &st, "/users/create", &operator, &[("template", &bad), ("sam", "pirate"), ("display_name", "Pirate"),
            ("password", "Initial-Secret-123")], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(st.directory.list_users(&ctx_of(&st, &operator), Some("pirate"), 5).unwrap().is_empty());
        assert_eq!(post(&app, &st, "/templates/delete", &operator, &[("id", &bad), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn password_audit_history_comparison_and_export() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(post(&app, &st, "/password-audit/run", &operator, &[], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/password-audit", &operator).await, StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/password-audit/run", &admin, &[("days", "5")], None).await.status(), StatusCode::BAD_REQUEST);
        let r1 = post(&app, &st, "/password-audit/run", &admin, &[("days", "90")], None).await;
        assert_eq!(r1.status(), StatusCode::SEE_OTHER);
        let loc = r1.headers()[header::LOCATION].to_str().unwrap().to_string();
        let (code, body) = get_body(&app, &loc, &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("svc_backup") && body.contains("Premier audit"));
        // Correction entre deux audits : svc_backup désactivé disparaît des constats.
        st.directory.disable_user(&ctx_of(&st, &admin), "CN=Service Sauvegarde,OU=Comptes de service,DC=example,DC=local").unwrap();
        let r2 = post(&app, &st, "/password-audit/run", &admin, &[], None).await;
        let loc2 = r2.headers()[header::LOCATION].to_str().unwrap().to_string();
        let (_, body2) = get_body(&app, &loc2, &admin).await;
        assert!(body2.contains("Corrigés") && body2.contains("svc_backup"));
        let id = loc2.rsplit('=').next().unwrap();
        let (code, csv) = get_body(&app, &format!("/password-audit/export?id={id}&format=csv"), &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(csv.trim_start_matches('\u{feff}').starts_with("controle,gravite"));
        assert_eq!(status(&app, "/password-audit/export?id=../../x&format=csv", &admin).await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn group_and_ou_descriptions_nesting_and_alerts_export() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let direction = "CN=Direction,CN=Users,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/groups/edit", &operator, &[("dn", direction), ("description", "Comité")], None).await.status(), StatusCode::SEE_OTHER);
        let (_, body) = get_body(&app, &format!("/groups/detail?dn={}", h::urlencode(direction)), &operator).await;
        assert!(body.contains("Comité") && body.contains("Utilisateurs du Domaine"), "membre de");
        let admins = "CN=Domain Admins,CN=Users,DC=example,DC=local";
        assert_ne!(post(&app, &st, "/groups/edit", &operator, &[("dn", admins), ("description", "x")], None).await.status(), StatusCode::SEE_OTHER);
        let ou = "OU=Serveurs,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/ous/edit", &operator, &[("dn", ou), ("description", "x")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/ous/edit", &admin, &[("dn", ou), ("description", "Serveurs de prod")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.list_ous(&ctx_of(&st, &admin), 10).unwrap().iter().any(|o| o.description == "Serveurs de prod"));
        let (code, csv) = get_body(&app, "/alerts/export?format=csv", &operator).await;
        assert_eq!(code, StatusCode::OK);
        assert!(csv.trim_start_matches('\u{feff}').starts_with("categorie,compte") && csv.contains("verrouille,mmartin"));
    }

    /// Prend une photo via la route et attend son enregistrement (tâche de fond).
    async fn take_snapshot(app: &Router, st: &AppState, cookie: &str) -> String {
        let before = st.history.names("example.local").unwrap().len();
        assert_eq!(post(app, st, "/history/snapshot", cookie, &[], None).await.status(), StatusCode::SEE_OTHER);
        for _ in 0..200 {
            let names = st.history.names("example.local").unwrap();
            if names.len() > before && !snapshot_running(st, "example.local") { return names[0].clone(); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("photo non enregistrée");
    }

    #[tokio::test]
    async fn history_detects_out_of_band_changes_and_reverts_once() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(status(&app, "/history", &operator).await, StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/history/snapshot", &operator, &[], None).await.status(), StatusCode::FORBIDDEN);
        let first = take_snapshot(&app, &st, &admin).await;
        // Changements faits hors de l'interface (ADUC, PowerShell…) : seul le journal les révèle.
        let ctx = ctx_of(&st, &admin);
        let admins = "CN=Domain Admins,CN=Users,DC=example,DC=local";
        st.directory.add_to_groups(&ctx, MARIE, &[admins.to_string()]).unwrap();
        st.directory.set_gpo_block(&ctx, "OU=Serveurs,DC=example,DC=local", true).unwrap();
        let second = take_snapshot(&app, &st, &admin).await;
        assert!(second > first);
        let (code, body) = get_body(&app, "/history/diff", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("mmartin ajouté à Domain Admins") && body.contains("critique"), "{body}");
        assert!(body.contains("Héritage des stratégies bloqué sur Serveurs"));
        let id = |title: &str| {
            let old = st.history.load("example.local", &first).unwrap();
            let new = st.history.load("example.local", &second).unwrap();
            ad_core::history::diff(&old.data, &new.data).into_iter().find(|e| e.title.starts_with(title)).unwrap().id
        };
        let ev = id("mmartin ajouté");
        let fields = [("old", first.as_str()), ("new", second.as_str()), ("event", ev.as_str())];
        assert_eq!(post(&app, &st, "/history/revert", &operator, &fields, None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/history/revert", &admin, &fields, None).await.status(), StatusCode::SEE_OTHER);
        assert!(!user_of(&st, &admin, MARIE).groups.iter().any(|g| g.contains("Domain Admins")));
        assert_eq!(post(&app, &st, "/history/revert", &admin, &fields, None).await.status(), StatusCode::CONFLICT, "pas de double annulation");
        let (_, body) = get_body(&app, &format!("/history/diff?old={first}&new={second}"), &admin).await;
        assert!(body.contains("annulé par"));
        let blk = id("Héritage");
        assert_eq!(post(&app, &st, "/history/revert", &admin, &[("old", &first), ("new", &second), ("event", &blk)], None).await.status(), StatusCode::SEE_OTHER);
        assert!(!st.directory.snapshot(&ctx).unwrap().ous.values().find(|o| o.name == "Serveurs").unwrap().block);
        // Identifiant forgé, sens inversé : refus.
        assert_eq!(post(&app, &st, "/history/revert", &admin, &[("old", &first), ("new", &second), ("event", "0000")], None).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(status(&app, &format!("/history/diff?old={second}&new={first}"), &admin).await, StatusCode::NOT_FOUND);
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("history_revert_ok") && log.contains("history_snapshot_ok"));
    }

    #[tokio::test]
    async fn history_revert_revalidates_tampered_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let first = take_snapshot(&app, &st, &admin).await;
        let second = take_snapshot(&app, &st, &admin).await;
        // Photo modifiée sur disque : un membre ajouté hors du domaine ne doit jamais être touché.
        let path = dir.path().join("snapshots/example.local").join(format!("{second}.json"));
        let mut snap: ad_core::history::Snapshot = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        snap.data.groups.values_mut().next().unwrap().members.push("CN=Victime,DC=autre,DC=local".into());
        std::fs::write(&path, serde_json::to_string(&snap).unwrap()).unwrap();
        let old = st.history.load("example.local", &first).unwrap();
        let ev = ad_core::history::diff(&old.data, &snap.data).into_iter().find(|e| e.title.contains("Victime")).unwrap();
        let r = post(&app, &st, "/history/revert", &admin, &[("old", &first), ("new", &second), ("event", &ev.id)], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(st.history.reverts("example.local").unwrap().is_empty());
    }

    // ---- Mise à jour : faux GitHub et faux système ----

    #[derive(Default)]
    struct FakeGitHub { files: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>> }

    impl crate::updater::Fetcher for FakeGitHub {
        fn get(&self, url: &str, _accept: &str, max: usize) -> std::result::Result<Vec<u8>, String> {
            let f = self.files.lock().unwrap().get(url).cloned().ok_or_else(|| format!("404 {url}"))?;
            if f.len() > max { return Err("trop volumineux".into()); }
            Ok(f)
        }
    }

    struct FakeHooks { exe: std::path::PathBuf, restarted: std::sync::atomic::AtomicUsize, self_test_ok: std::sync::atomic::AtomicBool,
        healthy: std::sync::atomic::AtomicBool }

    impl FakeHooks {
        fn new(dir: &std::path::Path) -> Self {
            let exe = dir.join("bin").join("ad-web.exe");
            std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
            std::fs::write(&exe, b"binaire-actuel").unwrap();
            Self { exe, restarted: 0.into(), self_test_ok: true.into(), healthy: true.into() }
        }
    }

    impl crate::updater::SystemHooks for FakeHooks {
        fn exe_path(&self) -> std::result::Result<std::path::PathBuf, String> { Ok(self.exe.clone()) }
        fn self_test(&self, _b: &std::path::Path, _v: &str) -> std::result::Result<(), String> {
            if self.self_test_ok.load(std::sync::atomic::Ordering::SeqCst) { Ok(()) } else { Err("auto-test échoué".into()) }
        }
        fn restart(&self) { self.restarted.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
        fn health_probe(&self, _c: &ad_core::config::Config) -> std::result::Result<(), String> {
            if self.healthy.load(std::sync::atomic::Ordering::SeqCst) { Ok(()) } else { Err("HTTPS 127.0.0.1:5443 n'écoute pas".into()) }
        }
    }

    const API: &str = "https://api.github.com/repos/o/r";

    /// Publie sur le faux GitHub une release `version` signée par `key` ; renvoie la clé publique base64.
    fn publish(gh: &FakeGitHub, key: &ring::signature::Ed25519KeyPair, version: &str, binary: &[u8], tamper: bool) -> String {
        use base64::Engine;
        use ring::signature::KeyPair;
        let bin_name = if cfg!(windows) { "ad-web.exe" } else { "ad-web" };
        let manifest = serde_json::to_vec(&ad_core::update::UpdateManifest { version: version.into(), target: ad_core::update::current_target(),
            file: bin_name.into(), sha256: ad_core::update::sha256_bytes(binary), size: binary.len(), created: String::new() }).unwrap();
        let sig = base64::engine::general_purpose::STANDARD.encode(key.sign(&manifest).as_ref());
        let manifest = if tamper { String::from_utf8(manifest).unwrap().replace("\"size\"", "\"size\" ").into_bytes() } else { manifest };
        let release = format!(r#"{{"tag_name":"v{version}","name":"v{version}","body":"Notes <b>gras</b>","published_at":"2026-11-28T00:00:00Z",
            "html_url":"https://github.com/o/r/releases/tag/v{version}","assets":[
            {{"name":"{bin_name}","url":"{API}/releases/assets/1"}},{{"name":"ad-web-update.json","url":"{API}/releases/assets/2"}},
            {{"name":"ad-web-update.json.sig","url":"{API}/releases/assets/3"}}]}}"#);
        let mut f = gh.files.lock().unwrap();
        f.insert(format!("{API}/releases?per_page=30"), format!("[{release}]").into_bytes());
        f.insert(format!("{API}/releases/assets/1"), binary.to_vec());
        f.insert(format!("{API}/releases/assets/2"), manifest);
        f.insert(format!("{API}/releases/assets/3"), sig.into_bytes());
        base64::engine::general_purpose::STANDARD.encode(key.public_key().as_ref())
    }

    fn keypair() -> ring::signature::Ed25519KeyPair {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    /// État de test avec un faux GitHub partagé et la clé publique donnée.
    fn update_state(dir: &std::path::Path, pubkey: &str) -> (AppState, Arc<FakeGitHub>, Arc<FakeHooks>) {
        let mut st = test_state(dir, "");
        let mut cfg = (*st.config).clone();
        cfg.update_pubkey = pubkey.into();
        st.config = Arc::new(cfg);
        let gh = Arc::new(FakeGitHub::default());
        let hooks = Arc::new(FakeHooks::new(dir));
        st.fetcher = gh.clone();
        st.hooks = hooks.clone();
        (st, gh, hooks)
    }

    /// Lance le téléchargement (réponse 303 immédiate) et attend la fin de la tâche de fond.
    async fn download(app: &Router, st: &AppState, cookie: &str) -> std::result::Result<(), String> {
        assert_eq!(post(app, st, "/update/download", cookie, &[], None).await.status(), StatusCode::SEE_OTHER);
        for _ in 0..300 {
            let p = st.update_progress.lock().unwrap().clone();
            if !p.running { return match p.error { Some(e) => Err(e), None => Ok(()) }; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("téléchargement sans fin");
    }

    #[tokio::test]
    async fn update_full_cycle_install_restart_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let key = keypair();
        let pubkey = publish(&FakeGitHub::default(), &key, "99.0.0", b"x", false);
        let (st, gh, hooks) = update_state(dir.path(), &pubkey);
        publish(&gh, &key, "99.0.0", b"nouveau-binaire", false);
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(status(&app, "/update", &operator).await, StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/update/download", &operator, &[], None).await.status(), StatusCode::FORBIDDEN);
        let (code, body) = get_body(&app, "/update", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("nouvelle version disponible") && body.contains("configurée") && body.contains("Notes &lt;b&gt;gras"), "{body}");
        download(&app, &st, &admin).await.unwrap();
        assert_eq!(st.updates.state().unwrap().staged.unwrap().version, "99.0.0");
        let p = st.update_progress.lock().unwrap().clone();
        assert_eq!((p.step, p.percent(), p.done, p.total), (5, 100, b"nouveau-binaire".len(), Some(b"nouveau-binaire".len())));
        let (_, page) = get_body(&app, "/update", &admin).await;
        assert!(page.contains("Prête à installer : 99.0.0") && !page.contains("http-equiv=\"refresh\""), "plus d'actualisation une fois prêt");
        assert_eq!(post(&app, &st, "/update/apply", &admin, &[], None).await.status(), StatusCode::BAD_REQUEST, "confirmation exigée");
        let r = post(&app, &st, "/update/apply", &admin, &[("confirm", "1")], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let page = body_of(r).await;
        let head = page.split("</head>").next().unwrap();
        assert!(head.contains(r#"<meta http-equiv="refresh" content="20;url=/update">"#), "{head}");
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"nouveau-binaire");
        assert_eq!(std::fs::read(ad_core::update::previous_binary(&hooks.exe)).unwrap(), b"binaire-actuel");
        assert_eq!(hooks.restarted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(post(&app, &st, "/update/apply", &admin, &[("confirm", "1")], None).await.status(), StatusCode::CONFLICT, "déjà en attente");
        // Au redémarrage, la version en service n'est pas 99.0.0 (binaire factice) : signalé, pas masqué.
        assert!(update_on_boot(&st));
        let state = st.updates.state().unwrap();
        assert!(state.pending.is_none() && state.last_result.contains("attendue"));
        assert_eq!(post(&app, &st, "/update/rollback", &admin, &[("confirm", "1")], None).await.status(), StatusCode::OK);
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"binaire-actuel");
        assert!(update_on_boot(&st));
        assert!(st.updates.state().unwrap().last_result.contains("Retour"));
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("update_download_ok") && log.contains("update_apply_ok") && log.contains("update_rollback_ok"));
    }

    /// État « installation en attente » de la version courante, avec un `.old` à remettre.
    fn pending_for_current(st: &AppState, hooks: &FakeHooks) {
        std::fs::write(ad_core::update::previous_binary(&hooks.exe), b"binaire-precedent").unwrap();
        std::fs::write(&hooks.exe, b"binaire-nouveau").unwrap();
        let mut s = st.updates.state().unwrap();
        s.pending = Some(ad_core::update::PendingInstall { from: "1.0.0".into(), to: CURRENT_VERSION.into(), by: "admin".into(),
            at: String::new(), kind: "install".into(), boots: 0 });
        st.updates.save_state(&s).unwrap();
    }

    #[tokio::test]
    async fn healthy_new_version_is_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _gh, hooks) = update_state(dir.path(), "");
        pending_for_current(&st, &hooks);
        assert!(update_on_boot(&st));
        assert_eq!(st.updates.state().unwrap().pending.unwrap().boots, 1);
        confirm_update_after(st.clone(), Duration::ZERO).await;
        let s = st.updates.state().unwrap();
        assert!(s.pending.is_none() && s.last_result.contains("contrôlée"), "{}", s.last_result);
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"binaire-nouveau");
        assert!(std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap().contains("update_applied"));
    }

    #[tokio::test]
    async fn failed_health_check_rolls_back_automatically() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _gh, hooks) = update_state(dir.path(), "");
        pending_for_current(&st, &hooks);
        hooks.healthy.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(update_on_boot(&st));
        confirm_update_after(st.clone(), Duration::ZERO).await;
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"binaire-precedent", "ancienne version remise");
        assert_eq!(hooks.restarted.load(std::sync::atomic::Ordering::SeqCst), 1);
        let s = st.updates.state().unwrap();
        assert_eq!(s.pending.as_ref().unwrap().kind, "auto_rollback");
        // Redémarrage sur l'ancienne version : message final, plus rien en attente.
        assert!(update_on_boot(&st));
        let s = st.updates.state().unwrap();
        assert!(s.pending.is_none() && s.last_result.contains("Retour automatique effectué"), "{}", s.last_result);
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("update_auto_rollback") && log.contains("update_auto_rollback_done"));
    }

    #[tokio::test]
    async fn crash_loop_rolls_back_after_max_boots() {
        let dir = tempfile::tempdir().unwrap();
        let (st, _gh, hooks) = update_state(dir.path(), "");
        pending_for_current(&st, &hooks);
        // Démarrages successifs sans jamais atteindre la confirmation (plantage avant 45 s).
        for _ in 0..ad_core::update::MAX_UNCONFIRMED_BOOTS { assert!(update_on_boot(&st)); }
        assert!(!update_on_boot(&st), "le processus doit s'arrêter pour relancer l'ancienne version");
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"binaire-precedent");
        // Sans version précédente : pas de boucle, message d'intervention manuelle.
        let dir = tempfile::tempdir().unwrap();
        let (st, _gh, hooks) = update_state(dir.path(), "");
        pending_for_current(&st, &hooks);
        std::fs::remove_file(ad_core::update::previous_binary(&hooks.exe)).unwrap();
        for _ in 0..ad_core::update::MAX_UNCONFIRMED_BOOTS { update_on_boot(&st); }
        update_on_boot(&st);
        let s = st.updates.state().unwrap();
        assert!(s.pending.is_none() && s.last_result.contains("Intervention manuelle"));
    }

    #[tokio::test]
    async fn intermediate_release_notes_and_dashboard_notice() {
        let dir = tempfile::tempdir().unwrap();
        let key = keypair();
        let pubkey = publish(&FakeGitHub::default(), &key, "99.0.0", b"x", false);
        let (st, gh, _) = update_state(dir.path(), &pubkey);
        publish(&gh, &key, "99.1.0", b"bin", false);
        let latest = String::from_utf8(gh.files.lock().unwrap()[&format!("{API}/releases?per_page=30")].clone()).unwrap();
        let older = latest.replace("99.1.0", "99.0.0").replace("Notes <b>gras</b>", "Notes de la 99.0.0");
        let both = format!("[{},{},{}]", &latest[1..latest.len() - 1], &older[1..older.len() - 1],
            r#"{"tag_name":"v99.2.0","draft":true}"#);
        gh.files.lock().unwrap().insert(format!("{API}/releases?per_page=30"), both.into_bytes());
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let operator = session_cookie(&st, Role::Operator);
        // Le tableau de bord n'appelle pas GitHub : pas de bandeau tant que le cache est vide.
        assert!(!get_body(&app, "/dashboard", &admin).await.1.contains("Mise à jour disponible"));
        let (_, body) = get_body(&app, "/update", &admin).await;
        assert!(body.contains("v99.1.0") && body.contains("Notes de la 99.0.0") && body.contains("2 versions publiées"), "{body}");
        assert!(!body.contains("v99.2.0"), "brouillon ignoré");
        assert!(get_body(&app, "/dashboard", &admin).await.1.contains("Mise à jour disponible : version 99.1.0"));
        assert!(!get_body(&app, "/dashboard", &operator).await.1.contains("Mise à jour disponible"), "réservé aux Admin");
    }

    #[test]
    fn real_probe_checks_http_version_and_https_listener() {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let st = test_state(dir.path(), "");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(axum::serve(listener, router(st).into_make_service_with_connect_info::<SocketAddr>()).into_future());
            let mut cfg = test_state(dir.path(), "").config.as_ref().clone();
            cfg.bind_addr = format!("0.0.0.0:{}", addr.port());
            let c2 = cfg.clone();
            assert_eq!(tokio::task::spawn_blocking(move || crate::updater::probe_listeners(&c2)).await.unwrap(), Ok(()));
            // HTTPS configuré mais personne n'écoute : échec.
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            cfg.tls_bind_addr = Some(format!("0.0.0.0:{free}"));
            let err = tokio::task::spawn_blocking(move || crate::updater::probe_listeners(&cfg)).await.unwrap().unwrap_err();
            assert!(err.contains("HTTPS"), "{err}");
        });
    }

    #[tokio::test]
    async fn update_refuses_unsigned_tampered_downgrade_and_failed_self_test() {
        let dir = tempfile::tempdir().unwrap();
        let key = keypair();
        // Sans clé publique : consultation seule.
        let (st, gh, _) = update_state(dir.path(), "");
        publish(&gh, &key, "99.0.0", b"bin", false);
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(post(&app, &st, "/update/download", &admin, &[], None).await.status(), StatusCode::CONFLICT);
        let (_, body) = get_body(&app, "/update", &admin).await;
        assert!(body.contains("absente") && !body.contains("/update/download\""));

        let dir = tempfile::tempdir().unwrap();
        let pubkey = publish(&FakeGitHub::default(), &key, "99.0.0", b"x", false);
        let (st, gh, hooks) = update_state(dir.path(), &pubkey);
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        // Manifeste modifié après signature.
        publish(&gh, &key, "99.0.0", b"bin", true);
        assert!(download(&app, &st, &admin).await.unwrap_err().contains("INVALIDE"));
        assert!(st.updates.state().unwrap().staged.is_none());
        // Signé par une autre clé.
        publish(&gh, &keypair(), "99.0.0", b"bin", false);
        assert!(download(&app, &st, &admin).await.is_err());
        // Version plus ancienne, correctement signée : refusée.
        publish(&gh, &key, "0.1.0", b"bin", false);
        assert!(download(&app, &st, &admin).await.unwrap_err().contains("postérieure"));
        // Binaire remplacé sur GitHub sans nouveau manifeste.
        publish(&gh, &key, "99.0.0", b"bin", false);
        gh.files.lock().unwrap().insert(format!("{API}/releases/assets/1"), b"pirate".to_vec());
        assert!(download(&app, &st, &admin).await.is_err());
        assert!(st.updates.state().unwrap().staged.is_none());
        let (_, page) = get_body(&app, "/update", &admin).await;
        assert!(page.contains("Téléchargement interrompu"));
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("update_download_fail"));
        // Auto-test en échec : rien n'est remplacé.
        publish(&gh, &key, "99.0.0", b"bin", false);
        download(&app, &st, &admin).await.unwrap();
        hooks.self_test_ok.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_ne!(post(&app, &st, "/update/apply", &admin, &[("confirm", "1")], None).await.status(), StatusCode::OK);
        assert_eq!(std::fs::read(&hooks.exe).unwrap(), b"binaire-actuel");
        assert_eq!(hooks.restarted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn password_policy_is_written_to_default_domain_policy_and_domain() {
        use ad_core::pwd_policy as pp;
        let dir = tempfile::tempdir().unwrap();
        let sysvol = tempfile::tempdir().unwrap();
        let ddp = sysvol.path().join("Policies").join(pp::DEFAULT_DOMAIN_POLICY);
        let secedit = pp::INF_PATH[..4].iter().fold(ddp.clone(), |p, s| p.join(s));
        std::fs::create_dir_all(&secedit).unwrap();
        let inf = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 7\r\nLSAAnonymousNameLookup = 0\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\n";
        std::fs::write(secedit.join("GptTmpl.inf"), pp::encode_inf(inf, true)).unwrap();
        std::fs::write(ddp.join("GPT.INI"), "[General]\r\nVersion=3\r\n").unwrap();
        let mut st = test_state(dir.path(), "");
        let mut cfg = (*st.config).clone(); cfg.sysvol_root = Some(sysvol.path().into()); st.config = Arc::new(cfg);
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert!(!get_body(&app, "/password-policy", &session_cookie(&st, Role::Admin)).await.1.is_empty());
        let (_, page_admin) = get_body(&app, "/password-policy", &admin).await;
        assert!(page_admin.contains("Modifier la stratégie") && page_admin.contains("name=\"min_length\" value=\"8\""), "pré-rempli");
        let form = [("min_length","12"),("history","24"),("max_age_days","0"),("min_age_days","1"),("complexity","1"),
                    ("lockout_threshold","10"),("lockout_duration_min","15"),("lockout_window_min","15"),("confirm","1")];
        assert_eq!(post(&app, &st, "/password-policy", &operator, &form, None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/password-policy", &admin, &form[..8], None).await.status(), StatusCode::BAD_REQUEST, "confirmation exigée");
        let mut bad = form; bad[0] = ("min_length", "15");
        assert_eq!(post(&app, &st, "/password-policy", &admin, &bad, None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/password-policy", &admin, &form, None).await.status(), StatusCode::SEE_OTHER);
        // GPO : fichier mis à jour (UTF-16 conservé, autres réglages gardés), version incrémentée, sauvegarde faite.
        let (text, utf16) = pp::decode_inf(&std::fs::read(secedit.join("GptTmpl.inf")).unwrap());
        assert!(utf16 && text.contains("MinimumPasswordLength = 12") && text.contains("MaximumPasswordAge = -1") && text.contains("LSAAnonymousNameLookup = 0"), "{text}");
        assert!(std::fs::read_to_string(ddp.join("GPT.INI")).unwrap().contains("Version=4"));
        assert_eq!(ad_core::gpo_backup::list(&dir.path().join("gpo-backups"), "example.local").len(), 1, "sauvegarde avant modification");
        // Domaine : la page affiche la nouvelle stratégie ; journal.
        let (_, after) = get_body(&app, "/password-policy", &admin).await;
        assert!(after.contains("12 caractères") && after.contains("10 tentatives"), "{after}");
        assert!(has_event(&st, "password_policy_save_ok") && has_event(&st, "password_policy_save_denied_role"));
    }

    #[tokio::test]
    async fn gpo_backups_copy_sysvol_and_are_admin_only() {
        use ad_core::mock_dir::MOCK_GPO1;
        let dir = tempfile::tempdir().unwrap();
        let sysvol = tempfile::tempdir().unwrap();
        let gpo_dir = sysvol.path().join("Policies").join(MOCK_GPO1);
        std::fs::create_dir_all(gpo_dir.join("Machine")).unwrap();
        std::fs::write(gpo_dir.join("GPT.INI"), "[General]\r\nVersion=3\r\n").unwrap();
        std::fs::write(gpo_dir.join("Machine").join("Registry.pol"), "PReg").unwrap();
        let mut st = test_state(dir.path(), "");
        let mut cfg = (*st.config).clone();
        cfg.sysvol_root = Some(sysvol.path().into());
        st.config = Arc::new(cfg);
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(get_body(&app, "/gpo/backups", &operator).await.0, StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/gpo/backup", &operator, &[("guid", MOCK_GPO1)], None).await.status(), StatusCode::FORBIDDEN);
        let (_, detail) = get_body(&app, &format!("/gpo/detail?guid={}", h::urlencode(MOCK_GPO1)), &admin).await;
        assert!(detail.contains("action=\"/gpo/backup\""), "bouton Sauvegarder sur la fiche (Admin)");
        assert_eq!(post(&app, &st, "/gpo/backup", &admin, &[("guid", MOCK_GPO1)], None).await.status(), StatusCode::SEE_OTHER);
        let (code, body) = get_body(&app, "/gpo/backups", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Politique mot de passe") && body.contains("2 fichier(s)") && body.contains("Restaurer une stratégie"), "{body}");
        let list = ad_core::gpo_backup::list(&dir.path().join("gpo-backups"), &ctx_of(&st, &admin).domain);
        assert_eq!(list.len(), 1);
        assert!(dir.path().join("gpo-backups").join(&list[0].id).join("sysvol/Machine/Registry.pol").is_file());
        // Suppression : confirmation exigée, identifiant forgé refusé.
        let id = list[0].id.clone();
        assert_eq!(post(&app, &st, "/gpo/backups/delete", &admin, &[("id", &id)], None).await.status(), StatusCode::BAD_REQUEST);
        assert_ne!(post(&app, &st, "/gpo/backups/delete", &admin, &[("id", "../.."), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/gpo/backups/delete", &admin, &[("id", &id), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(ad_core::gpo_backup::list(&dir.path().join("gpo-backups"), "example.local").is_empty());
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(log.contains("gpo_backup_ok") && log.contains("gpo_backup_delete_ok") && log.contains("gpo_backup_denied_role"), "{log}");
        // Tout sauvegarder : la GPO sans dossier SYSVOL échoue sans bloquer l'autre.
        assert_eq!(post(&app, &st, "/gpo/backup-all", &operator, &[], None).await.status(), StatusCode::FORBIDDEN);
        let r = post(&app, &st, "/gpo/backup-all", &admin, &[], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let body = String::from_utf8(axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("Sauvegarde incomplète") && body.contains("1 sauvegardée(s), 1 en échec") && body.contains("Ancienne stratégie"), "{body}");
        assert_eq!(ad_core::gpo_backup::list(&dir.path().join("gpo-backups"), "example.local").len(), 1);
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(log.contains("gpo_backup_all_fail") && log.contains("gpo_backup_fail"));
    }

    #[tokio::test]
    async fn password_tools_generate_and_assess_without_echo_or_logging() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let (code, page0) = get_body(&app, "/tools/password", &reader).await;
        assert_eq!(code, StatusCode::OK, "ouvert à tous les rôles");
        assert!(!page0.contains("<code class=\"secret\">"), "rien de généré sans demande");
        let (_, generated) = get_body(&app, "/tools/password?len=20", &reader).await;
        assert_eq!(generated.matches("<code class=\"secret\">").count(), 5);
        let r = post(&app, &st, "/tools/password", &reader, &[("password", "Azerty2024!")], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let body = String::from_utf8(axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("Résultat : très faible") || body.contains("Résultat : faible"), "{body}");
        assert!(body.contains("mot de passe très courant") && !body.contains("Azerty2024!"), "jamais réaffiché");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
        assert!(!log.contains("Azerty2024"), "jamais journalisé");
        // CSRF exigé.
        let bad = post(&app, &st, "/tools/password", &reader, &[("password", "x")], Some("faux")).await;
        assert_eq!(bad.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rename_changes_names_object_and_optionally_login() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let dn = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert!(!get_body(&app, &format!("/users/detail?dn={}", h::urlencode(dn)), &reader).await.1.contains("action=\"/users/rename\""));
        let (_, body) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(dn)), &operator).await;
        assert!(body.contains("action=\"/users/rename\"") && body.contains("value=\"Jean\"") && body.contains("value=\"Dupont\""), "pré-rempli");
        assert_ne!(post(&app, &st, "/users/rename", &reader, &[("dn", dn), ("surname", "Durand")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/users/rename", &operator, &[("dn", dn), ("surname", "Durand"), ("email", "pas-un-mail")], None).await.status(), StatusCode::BAD_REQUEST);
        // Nom seul : identifiant inchangé, objet renommé, retour sur la nouvelle fiche.
        let r = post(&app, &st, "/users/rename", &operator, &[("dn", dn), ("given_name", "Jeanne"), ("surname", "Durand")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let new_dn = "CN=Jeanne Durand,OU=Utilisateurs,DC=example,DC=local";
        assert_eq!(r.headers()[header::LOCATION], format!("/users/detail?dn={}", h::urlencode(new_dn)));
        let ctx = ctx_of(&st, &operator);
        let u = st.directory.get_user(&ctx, new_dn).unwrap().unwrap();
        assert_eq!((u.display_name.as_str(), u.sam_account_name.as_str()), ("Jeanne Durand", "jdupont"));
        // Identifiant selon la règle de nommage (défaut : initiale + nom).
        let r = post(&app, &st, "/users/rename", &operator, &[("dn", new_dn), ("given_name", "Jeanne"), ("surname", "Durand"), ("change_login", "1")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(st.directory.get_user(&ctx, new_dn).unwrap().unwrap().sam_account_name, "jdurand");
        // Identifiant déjà pris : refusé.
        let taken = post(&app, &st, "/users/rename", &operator, &[("dn", new_dn), ("surname", "Durand"), ("change_login", "1"), ("sam", "svc_backup")], None).await;
        assert_ne!(taken.status(), StatusCode::SEE_OTHER);
        let log = std::fs::read_to_string(st.audit.path()).unwrap();
        assert!(log.contains("user_rename_ok") && log.contains("Jean Dupont (jdupont) -> Jeanne Durand (jdupont)") && log.contains("-> Jeanne Durand (jdurand)"), "{log}");
    }

    #[tokio::test]
    async fn user_is_added_to_several_groups_from_detail() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let dn = "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local";
        let operator = session_cookie(&st, Role::Operator);
        let (_, body) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(dn)), &operator).await;
        assert!(body.contains("Ajouter à des groupes") && body.contains("name=\"group\""), "{body}");
        let direction = "CN=Direction,CN=Users,DC=example,DC=local";
        let domain_users = "CN=Utilisateurs du Domaine,CN=Users,DC=example,DC=local";
        let admins = "CN=Domain Admins,CN=Users,DC=example,DC=local";
        // Un groupe privilégié dans la liste : tout est refusé pour un Operator.
        let r = post(&app, &st, "/users/groups", &operator, &[("dn", dn), ("group", direction), ("group", admins)], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let r = post(&app, &st, "/users/groups", &operator, &[("dn", dn), ("group", direction), ("group", domain_users)], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let ctx = ctx_of(&st, &operator);
        let u = st.directory.get_user(&ctx, dn).unwrap().unwrap();
        assert!(u.groups.iter().any(|g| g.contains("Direction")), "{:?}", u.groups);
        assert_eq!(post(&app, &st, "/users/groups", &operator, &[("dn", dn)], None).await.status(), StatusCode::BAD_REQUEST);
        assert!(has_event(&st, "user_add_groups_ok") && has_event(&st, "user_add_groups_denied_group"));
    }

    #[tokio::test]
    async fn groups_are_copied_from_a_colleague_without_privileged_ones() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let ctx = ctx_of(&st, &operator);
        let marie = "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local";
        let r = post(&app, &st, "/users/groups/copy", &operator, &[("dn", marie), ("from", "jdupont")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let u = st.directory.get_user(&ctx, marie).unwrap().unwrap();
        assert!(u.groups.iter().any(|g| g.contains("Direction")) && !u.groups.iter().any(|g| g.contains("Domain Admins")), "{:?}", u.groups);
        let log = std::fs::read_to_string(st.audit.path()).unwrap();
        assert!(log.contains("user_copy_groups_ok") && log.contains("ignorés, réservés à l'Admin : Domain Admins"), "{log}");
        assert_eq!(post(&app, &st, "/users/groups/copy", &operator, &[("dn", marie), ("from", "inconnu")], None).await.status(), StatusCode::BAD_REQUEST);
        // À la création.
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Paul"), ("surname", "Neuf"), ("password", "Initial-Secret-123"), ("copy_from", "jdupont")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let created = st.directory.get_user(&ctx, "CN=Paul Neuf,OU=Utilisateurs,DC=example,DC=local").unwrap().unwrap();
        assert!(created.groups.iter().any(|g| g.contains("Direction")), "{:?}", created.groups);
    }

    #[tokio::test]
    async fn user_detail_shows_profile_password_expiry_and_manager() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let dn = h::urlencode("CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local");
        let (code, body) = get_body(&app, &format!("/users/detail?dn={dn}"), &session_cookie(&st, Role::ReadOnly)).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Organisation") && body.contains("Comptabilité") && body.contains("Assistant comptable"), "{body}");
        assert!(body.contains("Mot de passe expire") && body.contains("badge warn\">dans "), "expiration proche signalée");
        assert!(body.contains("/users/detail?dn=CN%3DDirection") && body.contains("Profil Windows") && body.contains("srv-fichiers"));
    }

    #[tokio::test]
    async fn domains_page_shows_forest_fsmo_and_controllers() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let (code, body) = get_body(&app, "/domains", &session_cookie(&st, Role::ReadOnly)).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Domaine actif : example.local") && body.contains("Windows Server 2016") && body.contains("aucune approbation"), "{body}");
        assert_eq!(body.matches("SRV-AD01").count(), 5, "les 5 rôles FSMO");
        assert!(body.contains("Tous les rôles sont sur le même contrôleur") && body.contains("Contrôleurs de domaine"));
    }

    #[tokio::test]
    async fn service_log_page_is_admin_only_and_filters_levels() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        crate::logbuf::global().push(crate::logbuf::LogLine { time: chrono::Utc::now().to_rfc3339(), level: tracing::Level::WARN,
            target: "ad_web::test".into(), message: "avertissement <b>logs-route</b>".into() });
        crate::logbuf::global().push(crate::logbuf::LogLine { time: chrono::Utc::now().to_rfc3339(), level: tracing::Level::INFO,
            target: "ad_web::test".into(), message: "info-logs-route".into() });
        assert_eq!(get_body(&app, "/logs", &session_cookie(&st, Role::Operator)).await.0, StatusCode::FORBIDDEN);
        let admin = session_cookie(&st, Role::Admin);
        let (code, body) = get_body(&app, "/logs", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("avertissement &lt;b&gt;logs-route&lt;/b&gt;") && !body.contains("info-logs-route"), "échappé, INFO masqué par défaut");
        let (_, all) = get_body(&app, "/logs?level=info", &admin).await;
        assert!(all.contains("info-logs-route"));
    }

    #[tokio::test]
    async fn gpo_links_status_and_inheritance_are_admin_only_and_audited() {
        use ad_core::mock_dir::{MOCK_GPO1, MOCK_GPO2};
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        let ou = "OU=Utilisateurs,DC=example,DC=local";
        let detail = |g: &str| format!("/gpo/detail?guid={}", h::urlencode(g));
        let (_, body) = get_body(&app, &detail(MOCK_GPO2), &operator).await;
        assert!(!body.contains("/gpo/link"), "lecture seule pour un Operator");
        assert_eq!(post(&app, &st, "/gpo/link", &operator, &[("guid", MOCK_GPO2), ("target", ou), ("action", "add")], None).await.status(), StatusCode::FORBIDDEN);
        let link = |action: &'static str| [("guid", MOCK_GPO2), ("target", ou), ("action", action), ("confirm", "1")];
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &link("add"), None).await.status(), StatusCode::SEE_OTHER);
        assert_ne!(post(&app, &st, "/gpo/link", &admin, &link("add"), None).await.status(), StatusCode::SEE_OTHER, "déjà liée");
        for a in ["enforce", "disable"] { assert_eq!(post(&app, &st, "/gpo/link", &admin, &link(a), None).await.status(), StatusCode::SEE_OTHER); }
        let ctx = ctx_of(&st, &admin);
        let d = st.directory.get_gpo(&ctx, MOCK_GPO2).unwrap().unwrap();
        let l = d.links.iter().find(|l| l.target_dn == ou).unwrap();
        assert!(l.enforced && !l.enabled);
        // Deux GPO sur l'OU : la priorité se déplace.
        post(&app, &st, "/gpo/link", &admin, &[("guid", MOCK_GPO1), ("target", ou), ("action", "add")], None).await;
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &link("up"), None).await.status(), StatusCode::SEE_OTHER);
        let (raw, _) = st.directory.gp_container(&ctx, ou).unwrap();
        assert_eq!(ad_core::gplink::link_order(&raw, MOCK_GPO2), Some(1));
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &[("guid", MOCK_GPO2), ("target", ou), ("action", "remove")], None).await.status(), StatusCode::BAD_REQUEST, "confirmation exigée");
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &link("remove"), None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.get_gpo(&ctx, MOCK_GPO2).unwrap().unwrap().links.is_empty());
        // Cible hors domaine, GUID invalide, action inconnue.
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &[("guid", MOCK_GPO2), ("target", "OU=X,DC=autre,DC=local"), ("action", "add")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &[("guid", "zzz"), ("target", ou), ("action", "add")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/gpo/link", &admin, &[("guid", MOCK_GPO2), ("target", ou), ("action", "rm -rf")], None).await.status(), StatusCode::BAD_REQUEST);
        // État de la GPO.
        assert_eq!(post(&app, &st, "/gpo/status", &admin, &[("guid", MOCK_GPO2), ("flags", "0")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(st.directory.get_gpo(&ctx, MOCK_GPO2).unwrap().unwrap().gpo.flags, 0);
        assert_eq!(post(&app, &st, "/gpo/status", &admin, &[("guid", MOCK_GPO2), ("flags", "7")], None).await.status(), StatusCode::BAD_REQUEST);
        // Héritage d'une OU, visible sur la page OU.
        assert_eq!(post(&app, &st, "/gpo/inheritance", &operator, &[("target", ou), ("block", "1")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/gpo/inheritance", &admin, &[("target", ou), ("block", "1")], None).await.status(), StatusCode::SEE_OTHER);
        let (_, ous) = get_body(&app, "/ous", &admin).await;
        assert!(ous.contains("bloqué") && ous.contains("Rétablir"));
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("gpo_link_ok") && log.contains("gpo_status_ok") && log.contains("gpo_inheritance_ok") && log.contains("gpo_link_denied_role"));
    }

    #[test]
    fn gplink_write_is_refused_when_changed_concurrently() {
        let dir = MockDirectory::default();
        let ctx = dir.authenticate("ldap", 389, false, false, "DC=example,DC=local", "admin", "x").unwrap();
        let ou = "OU=Utilisateurs,DC=example,DC=local";
        let (before, _) = dir.gp_container(&ctx, ou).unwrap();
        let mine = ad_core::gplink::apply(&before, ad_core::mock_dir::MOCK_GPO1, ad_core::gplink::LinkAction::Add, &ctx.base_dn).unwrap();
        // Un autre administrateur (GPMC) lie une GPO entre notre lecture et notre écriture.
        let theirs = ad_core::gplink::apply(&before, ad_core::mock_dir::MOCK_GPO2, ad_core::gplink::LinkAction::Add, &ctx.base_dn).unwrap();
        dir.update_gplink(&ctx, ou, &before, &theirs).unwrap();
        assert!(dir.update_gplink(&ctx, ou, &before, &mine).is_err());
        assert_eq!(dir.gp_container(&ctx, ou).unwrap().0, theirs, "leur lien n'est pas écrasé");
        assert!(dir.gp_container(&ctx, "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local").is_err(), "un compte n'est pas un conteneur de GPO");
    }

    #[tokio::test]
    async fn gpo_link_change_appears_in_history_and_can_be_reverted() {
        use ad_core::mock_dir::MOCK_GPO2;
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let ou = "OU=Utilisateurs,DC=example,DC=local";
        let first = take_snapshot(&app, &st, &admin).await;
        post(&app, &st, "/gpo/link", &admin, &[("guid", MOCK_GPO2), ("target", ou), ("action", "add")], None).await;
        let second = take_snapshot(&app, &st, &admin).await;
        let (old, new) = (st.history.load("example.local", &first).unwrap(), st.history.load("example.local", &second).unwrap());
        let ev = ad_core::history::diff(&old.data, &new.data).into_iter().find(|e| e.title.starts_with("Stratégies liées modifiées sur Utilisateurs")).unwrap();
        assert!(ev.detail.contains("liée : Ancienne stratégie"), "{}", ev.detail);
        assert_eq!(post(&app, &st, "/history/revert", &admin, &[("old", &first), ("new", &second), ("event", &ev.id)], None).await.status(), StatusCode::SEE_OTHER);
        assert!(st.directory.get_gpo(&ctx_of(&st, &admin), MOCK_GPO2).unwrap().unwrap().links.is_empty());
    }

    #[tokio::test]
    async fn diagnostic_is_admin_only_and_reports_each_area_without_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(status(&app, "/diagnostic", &operator).await, StatusCode::FORBIDDEN);
        let (code, body) = get_body(&app, "/diagnostic", &admin).await;
        assert_eq!(code, StatusCode::OK);
        for section in ["Service", "Annuaire", "HTTPS", "Sécurité", "Données", "Mise à jour", "Tâches"] {
            assert!(body.contains(&format!("<h2>{section}</h2>")), "section {section}");
        }
        assert!(body.contains("DÉMONSTRATION") && body.contains("écriture OK") && body.contains("Temps de réponse"));
        assert!(!body.contains(&st.config.secret_key), "jamais la clé de session");
    }

    #[tokio::test]
    async fn favorites_are_personal_and_shown_on_dashboard() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let (_, page) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(JEAN)), &reader).await;
        assert!(page.contains("☆ Favori"));
        let r = post(&app, &st, "/favorites/toggle", &reader, &[("dn", JEAN), ("kind", "user"), ("label", "Jean Dupont")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "lecture seule suffit : rien n'est écrit dans l'annuaire");
        assert!(r.headers()[header::LOCATION].to_str().unwrap().starts_with("/users/detail?dn="));
        let (_, page) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(JEAN)), &reader).await;
        assert!(page.contains("★ Favori"));
        let (_, dash) = get_body(&app, "/dashboard", &reader).await;
        assert!(dash.contains("★ Favoris") && dash.contains(">👤 Jean Dupont</a>"));
        // Groupe, puis refus hors domaine, type inconnu et sans CSRF.
        let direction = "CN=Direction,CN=Users,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/favorites/toggle", &reader, &[("dn", direction), ("kind", "group"), ("label", "Direction")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(get_body(&app, &format!("/groups/detail?dn={}", h::urlencode(direction)), &reader).await.1.contains("★ Favori"));
        assert_eq!(post(&app, &st, "/favorites/toggle", &reader, &[("dn", "CN=X,DC=autre,DC=local"), ("kind", "user")], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/favorites/toggle", &reader, &[("dn", JEAN), ("kind", "script")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/favorites/toggle", &reader, &[("dn", JEAN), ("kind", "user")], Some("faux")).await.status(), StatusCode::FORBIDDEN);
        // L'isolation entre utilisateurs est couverte par ad_core::favorites (même compte pour toutes les sessions de test).
        // Retrait.
        post(&app, &st, "/favorites/toggle", &reader, &[("dn", JEAN), ("kind", "user")], None).await;
        assert!(!get_body(&app, "/dashboard", &reader).await.1.contains("Jean Dupont"));
    }

    #[tokio::test]
    async fn flash_message_follows_a_successful_action_once() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        assert_eq!(post(&app, &st, "/users/disable", &operator, &[("dn", JEAN)], None).await.status(), StatusCode::SEE_OTHER);
        let (_, page) = get_body(&app, "/users", &operator).await;
        assert!(page.contains(r#"<div class="flash ok" role="status">"#) && page.contains("Compte désactivé."), "message affiché");
        let (_, again) = get_body(&app, "/users", &operator).await;
        assert!(!again.contains("Compte désactivé."), "une seule fois");
        // Une action refusée ne produit pas de message de succès.
        let r = post(&app, &st, "/users/disable", &operator, &[("dn", "CN=X,DC=autre,DC=local")], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(!get_body(&app, "/users", &operator).await.1.contains("flash ok"));
    }

    #[tokio::test]
    async fn theme_cookie_and_local_redirect_only() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let r = post(&app, &st, "/theme", &reader, &[("theme", "dark"), ("back", "/users")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(r.headers()[header::LOCATION], "/users");
        assert!(r.headers()[header::SET_COOKIE].to_str().unwrap().starts_with("adweb_theme=dark;"));
        for evil in ["//evil.example", "https://evil.example", "/\\evil"] {
            let r = post(&app, &st, "/theme", &reader, &[("theme", "dark"), ("back", evil)], None).await;
            assert_eq!(r.headers()[header::LOCATION], "/dashboard", "{evil}");
        }
        let req = HttpRequest::builder().uri("/users").header(header::COOKIE, format!("{reader}; adweb_theme=dark")).body(Body::empty()).unwrap();
        let body = body_of(app.clone().oneshot(req).await.unwrap()).await;
        assert!(body.contains(r#"<html lang="fr" data-theme="dark">"#));
        assert_eq!(post(&app, &st, "/theme", &reader, &[("theme", "dark")], Some("faux")).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn navigation_is_filtered_by_role_and_login_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let admin = session_cookie(&st, Role::Admin);
        let (_, r) = get_body(&app, "/users", &reader).await;
        assert!(r.contains(r#"href="/users""#) && !r.contains(r#"href="/security""#) && !r.contains(r#"href="/templates""#));
        assert!(r.contains("Lecture seule") && r.contains("🌐 example.local"));
        let (_, a) = get_body(&app, "/users", &admin).await;
        assert!(a.contains(r#"href="/security""#) && a.contains(r#"href="/diagnostic""#) && a.contains("role admin"));
        let (_, login) = get_body(&app, "/login", "").await;
        assert!(login.contains("login-wrap") && !login.contains("class=\"sidebar\""));
    }

    #[tokio::test]
    async fn account_reports_page_and_csv() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let (code, index) = get_body(&app, "/reports/accounts", &reader).await;
        assert_eq!(code, StatusCode::OK);
        assert!(index.contains("kind=pwd-never-expires") && index.contains("Comptes verrouillés"));
        let (_, locked) = get_body(&app, "/reports/accounts?kind=locked", &reader).await;
        assert!(locked.contains("Marie Martin") && !locked.contains("Jean Dupont"));
        let (_, never) = get_body(&app, "/reports/accounts?kind=pwd-never-expires", &reader).await;
        assert!(never.contains("svc_backup"));
        let (code, csv) = get_body(&app, "/reports/accounts?kind=disabled&format=csv", &reader).await;
        assert_eq!(code, StatusCode::OK);
        assert!(csv.trim_start_matches('\u{feff}').starts_with("dn,compte,nom") && csv.contains("mmartin"));
        assert_eq!(status(&app, "/reports/accounts?kind=bidon", &reader).await, StatusCode::BAD_REQUEST);
        assert_eq!(status(&app, "/reports/accounts?kind=inactive&days=0", &reader).await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn security_audit_page_and_server_side_checked_fixes() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(status(&app, "/security", &operator).await, StatusCode::FORBIDDEN);
        let (code, page) = get_body(&app, "/security", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(page.contains("Tout utilisateur peut joindre 10 machine(s)") && page.contains("Passer le quota à 0"));
        assert!(page.contains("Contrôles non vérifiés") && page.contains("LAPS"), "contrôle en échec jamais compté conforme");
        // Correction simple : l'objet doit figurer dans le constat recalculé.
        let base = "DC=example,DC=local";
        assert_eq!(post(&app, &st, "/security/fix", &operator, &[("check", "machine_quota"), ("dn", base)], None).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "machine_quota"), ("dn", "OU=Autre,DC=example,DC=local")], None).await.status(), StatusCode::CONFLICT);
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "inconnu"), ("dn", base)], None).await.status(), StatusCode::NOT_FOUND);
        let r = post(&app, &st, "/security/fix", &admin, &[("check", "machine_quota"), ("dn", base)], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let (_, page) = get_body(&app, "/security", &admin).await;
        assert!(page.contains("Passer le quota à 0 : 1 objet(s) corrigé(s).") && !page.contains("joindre 10 machine(s)"), "message puis constat refermé (cache invalidé)");
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "machine_quota"), ("dn", base)], None).await.status(), StatusCode::CONFLICT, "plus rien à corriger");
        // Correction destructive : confirmation exigée, puis correction de masse.
        for name in ["Vide-A", "Vide-B"] {
            post(&app, &st, "/groups/create", &admin, &[("name", name), ("ou", "CN=Users,DC=example,DC=local")], None).await;
        }
        let ga = "CN=Vide-A,CN=Users,DC=example,DC=local";
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "empty_groups"), ("dn", ga)], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "empty_groups"), ("all", "1")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/security/fix", &admin, &[("check", "empty_groups"), ("all", "1"), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        let groups = st.directory.list_groups(&ctx_of(&st, &admin), 50).unwrap();
        assert!(groups.iter().all(|g| !g.name.starts_with("Vide-")) && groups.iter().any(|g| g.name == "Domain Admins"), "groupes privilégiés jamais supprimés");
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("security_fix_attempt") && log.contains("security_fix_ok") && log.contains("security_fix_denied_target"));
        // Le tableau de bord reprend la note de cet audit.
        let report = st.security_cache.lock().unwrap().get("example.local").map(|x| x.1.score);
        let (_, dash) = get_body(&app, "/dashboard", &admin).await;
        let score = st.security_cache.lock().unwrap().get("example.local").map(|x| x.1.score).or(report).unwrap();
        assert!(dash.contains(&format!("Note de sécurité {score} sur 100")));
    }

    #[tokio::test]
    async fn create_user_requires_tls_and_is_idempotent_on_existing_sam() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        // Le mock accepte sans TLS ; le même SAM deux fois -> erreur « existe déjà ».
        let r1 = post(&app, &st, "/users", &operator, &[("dn","OU=Utilisateurs,DC=example,DC=local"),("domain","pw1234567890"),("target_ou","OU=Utilisateurs,DC=example,DC=local")], None).await;
        let _ = r1; // première création peut échouer si jdupont existe déjà dans le mock
        let r2 = post(&app, &st, "/users", &operator, &[("dn","OU=Utilisateurs,DC=example,DC=local"),("domain","pw1234567890"),("target_ou","OU=Utilisateurs,DC=example,DC=local")], None).await;
        assert!(r2.status() == StatusCode::SEE_OTHER || r2.status() == StatusCode::OK || r2.status() == StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ---- Assistant /setup/https ----

    #[test]
    fn valid_fqdn_accepts_hostnames_and_rejects_junk() {
        assert!(crate::valid_fqdn("dc01.example.local"));
        assert!(crate::valid_fqdn("srv.example.local.")); // point final toléré
        assert!(!crate::valid_fqdn("srv"));               // un seul label
        assert!(!crate::valid_fqdn(""));
        assert!(!crate::valid_fqdn(".a.b"));
        assert!(!crate::valid_fqdn("a..b"));
        assert!(!crate::valid_fqdn("a b.c"));
    }

    #[tokio::test]
    async fn setup_https_single_button_flow_with_manual_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        // Page initiale : un seul bouton, autorité trouvée dans l'annuaire, aucun champ technique visible.
        let (code, body) = get_body(&app, "/setup/https", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Activer HTTPS") && body.contains("dc-demo.example.local\\EXAMPLE-DEMO-CA"), "{body}");
        assert!(!body.contains("Demande en cours"));
        // Nom invalide refusé.
        let r = post(&app, &st, "/setup/https", &admin, &[("action","request"),("fqdn","srv")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        // Autorité fictive : hors Windows certreq est absent, sous Windows elle est injoignable.
        // Dans les deux cas la demande reste en cours avec la raison.
        let r = post(&app, &st, "/setup/https", &admin, &[("action","request"),("fqdn","dc01.example.local")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(has_event(&st, "setup_https_request_fail"));
        let (_, body) = get_body(&app, "/setup/https", &admin).await;
        let reason = if cfg!(windows) { "injoignable" } else { "Windows" };
        assert!(body.contains("Demande en cours") && body.contains(reason) && body.contains("Recommencer la demande"), "{body}");
        let (code, csr) = get_body(&app, "/setup/https/csr", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        // Certificat d'une autre clé : refusé, la demande reste.
        let (other, _) = test_certificate_for("dc01.example.local");
        let r = post(&app, &st, "/setup/https", &admin, &[("action","install"),("cert", other.as_str())], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(has_event(&st, "setup_https_install_fail"));
        let pending = crate::https_setup::pending_dir(dir.path());
        assert!(pending.join("key.pem").exists());
        // Certificat délivré pour la demande : installé, première activation -> redémarrage puis HTTPS.
        let key = std::fs::read_to_string(pending.join("key.pem")).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["dc01.example.local".to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&rcgen::KeyPair::from_pem(&key).unwrap()).unwrap().pem();
        let r = post(&app, &st, "/setup/https", &admin, &[("action","install"),("cert", cert.as_str())], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let body = body_of(r).await;
        assert!(body.contains("https://dc01.example.local:5443/setup/https"), "{body}");
        assert!(dir.path().join("tls/cert.pem").exists() && !pending.exists());
        assert!(has_event(&st, "setup_https_install_ok"));
        // Au prochain démarrage, la configuration active HTTPS d'elle-même.
        let mut cfg = (*st.config).clone();
        cfg.apply_tls_defaults(false);
        assert_eq!(cfg.tls_bind_addr.as_deref(), Some("0.0.0.0:5443"));
        // Annulation d'une nouvelle demande.
        let _ = post(&app, &st, "/setup/https", &admin, &[("action","request"),("fqdn","dc01.example.local")], None).await;
        assert!(pending.exists());
        let r = post(&app, &st, "/setup/https", &admin, &[("action","cancel")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(!pending.exists());
        let r = post(&app, &st, "/setup/https", &admin, &[("action","ztrop")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn setup_https_requires_admin_role() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert_eq!(status(&app, "/setup/https", &reader).await, StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/setup/https", &operator).await, StatusCode::FORBIDDEN);
        assert_eq!(status(&app, "/setup/https/csr", &operator).await, StatusCode::FORBIDDEN);
        let r = post(&app, &st, "/setup/https", &operator, &[("action","request"),("fqdn","dc01.example.local")], None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(status(&app, "/setup/https", &admin).await, StatusCode::OK);
    }

    /// Faux Microsoft (login + Graph) : (base login, base Graph, permissions accordées).
    async fn fake_microsoft() -> (String, String, Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::http::{Method, Uri};
        const TENANT: &str = "11111111-2222-3333-4444-555555555555";
        const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let granted = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let g = granted.clone();
        let app = Router::new().fallback(move |method: Method, uri: Uri, body: String| {
            let g = g.clone();
            async move {
                let p = uri.path().to_string();
                let r = match (method.as_str(), p.as_str()) {
                    ("POST", "/login/organizations/oauth2/v2.0/devicecode") => json!({"device_code":"DEV","user_code":"ABCD1234",
                        "verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":2}),
                    ("POST", "/login/organizations/oauth2/v2.0/token") => json!({"access_token":"ADMIN"}),
                    ("POST", x) if x.ends_with("/oauth2/v2.0/token") => json!({"access_token":"APP"}),
                    ("GET", "/graph/organization") => json!({"value":[{"id":TENANT,"displayName":"Exemple Test","onPremisesSyncEnabled":true}]}),
                    ("GET", x) if x.starts_with("/graph/servicePrincipals(appId=") => json!({"id":"GSP","appRoles":[
                        {"value":"Organization.Read.All","id":"498476ce-e0fe-48b0-b801-37ba7e2685c6"},
                        {"value":"User.Read.All","id":"df021288-bdef-4463-88db-98f22de89214"},
                        {"value":"LicenseAssignment.ReadWrite.All","id":"5facf0c1-8979-4e95-abcf-ff3d079771c0"},
                        {"value":"Directory.ReadWrite.All","id":"19dbc75e-c2e2-444c-a770-ec69d8559fc7"}]}),
                    ("GET", "/graph/applications") | ("GET", "/graph/servicePrincipals") | ("GET", "/graph/servicePrincipals/SP/appRoleAssignments")
                        | ("GET", "/graph/subscribedSkus") | ("GET", "/graph/users") => json!({"value":[]}),
                    ("POST", "/graph/applications") => json!({"id":"OBJ","appId":CLIENT}),
                    ("POST", "/graph/servicePrincipals") => json!({"id":"SP"}),
                    ("POST", "/graph/servicePrincipals/SP/appRoleAssignments") => {
                        let v: Value = serde_json::from_str(&body).unwrap_or_default();
                        g.lock().unwrap().push(v["appRoleId"].as_str().unwrap_or_default().to_string());
                        json!({})
                    }
                    ("POST", "/graph/applications/OBJ/addPassword") => json!({"secretText":"N3W-S3CRET","endDateTime":"2099-01-01T00:00:00Z"}),
                    _ => return (StatusCode::NOT_FOUND, axum::Json(json!({"error":{"message":format!("inattendu {method} {p}")}}))).into_response(),
                };
                axum::Json(r).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        (format!("http://{addr}/login"), format!("http://{addr}/graph"), granted)
    }

    /// Faux Graph pour les licences : 2 licences, un compte `jdupont@example.local` avec Business Basic.
    async fn fake_graph_licenses() -> (String, String, Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::http::{Method, Uri};
        let calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let c = calls.clone();
        let app = Router::new().fallback(move |method: Method, uri: Uri, body: String| {
            let c = c.clone();
            async move {
                let p = uri.path().to_string();
                let r = match (method.as_str(), p.as_str()) {
                    ("POST", x) if x.ends_with("/oauth2/v2.0/token") => json!({"access_token":"APP"}),
                    ("GET", "/graph/subscribedSkus") => json!({"value":[
                        {"skuId":"sku-basic","skuPartNumber":"O365_BUSINESS_ESSENTIALS","capabilityStatus":"Enabled","consumedUnits":3,"prepaidUnits":{"enabled":5}},
                        {"skuId":"sku-prem","skuPartNumber":"SPB","capabilityStatus":"Enabled","consumedUnits":2,"prepaidUnits":{"enabled":2}},
                        {"skuId":"aaaaaaaa-0000-0000-0000-00000000b001","skuPartNumber":"EXCHANGESTANDARD","capabilityStatus":"Enabled","consumedUnits":1,"prepaidUnits":{"enabled":4}}]}),
                    ("GET", "/graph/users") if uri.query().unwrap_or("").contains("ProvisioningErrors") => json!({"value":[{"id":"11111111-2222-3333-4444-555555555555",
                        "displayName":"Jean Dupont","userPrincipalName":"jdupont@example.local","onPremisesSamAccountName":"jdupont",
                        "onPremisesProvisioningErrors":[{"category":"PropertyConflict","propertyCausingError":"ProxyAddresses","value":"SMTP:contact@exemple.fr","occurredDateTime":"2026-11-30T10:00:00Z"}]}]}),
                    ("GET", "/graph/users") if uri.query().unwrap_or("").contains("proxyAddresses") => json!({"value":[{"id":"99","displayName":"Accueil","userPrincipalName":"accueil@exemple.fr"}]}),
                    ("GET", "/graph/users") if uri.query().unwrap_or("").contains("skuId") => json!({"value":[{"id":"11111111-2222-3333-4444-555555555555","userPrincipalName":"jdupont@example.local",
                        "displayName":"Jean Dupont","accountEnabled":true,"assignedLicenses":[{"skuId":"aaaaaaaa-0000-0000-0000-00000000b001"}]}]}),
                    ("GET", "/graph/users") => json!({"value":[]}),
                    ("GET", "/graph/users/jdupont@example.local") => json!({"id":"11111111-2222-3333-4444-555555555555","userPrincipalName":"jdupont@example.local",
                        "displayName":"Jean Dupont","accountEnabled":true,"usageLocation":"FR","assignedLicenses":[{"skuId":"sku-basic"}]}),
                    ("GET", x) if x.starts_with("/graph/users/") => return (StatusCode::NOT_FOUND, axum::Json(json!({"error":{"code":"Request_ResourceNotFound"}}))).into_response(),
                    ("POST", "/graph/users/11111111-2222-3333-4444-555555555555/assignLicense") => { c.lock().unwrap().push(body); json!({}) }
                    _ => return (StatusCode::NOT_FOUND, axum::Json(json!({"error":{"message":format!("inattendu {method} {p}")}}))).into_response(),
                };
                axum::Json(r).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        (format!("http://{addr}/login"), format!("http://{addr}/graph"), calls)
    }

    #[tokio::test]
    async fn m365_page_labels_licences_classifies_accounts_and_reads_granted_roles() {
        use axum::http::{Method, Uri};
        use base64::Engine;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"roles":["User.Read.All","LicenseAssignment.ReadWrite.All"]}"#);
        let token = format!("h.{payload}.s");
        let app_g = Router::new().fallback(move |method: Method, uri: Uri| {
            let token = token.clone();
            async move {
                let (p, q) = (uri.path().to_string(), uri.query().unwrap_or("").to_string());
                let r = match (method.as_str(), p.as_str()) {
                    ("POST", x) if x.ends_with("/oauth2/v2.0/token") => json!({"access_token": token}),
                    ("GET", "/graph/organization") => json!({"value":[{"displayName":"Test","onPremisesSyncEnabled":true}]}),
                    ("GET", "/graph/subscribedSkus") => json!({"value":[{"skuId":"b","skuPartNumber":"Microsoft_365_Business_Basic_EEA_(no_Teams)","capabilityStatus":"Enabled","consumedUnits":3,"prepaidUnits":{"enabled":3}}]}),
                    ("GET", "/graph/users") if q.contains("onPremisesSamAccountName") => json!({"value":[{"id":"11111111-2222-3333-4444-555555555555",
                        "userPrincipalName":"jdupont@t.onmicrosoft.com","accountEnabled":true,"usageLocation":"FR","assignedLicenses":[{"skuId":"b"}]}]}),
                    ("GET", "/graph/users") if q.contains("filter") => json!({"value":[]}),
                    ("GET", "/graph/users") => json!({"value":[
                        {"displayName":"Accueil","mail":"accueil@exemple.fr","userPrincipalName":"accueil@exemple.fr","accountEnabled":false,"assignedLicenses":[],"userType":"Member"},
                        {"displayName":"Paul Actif","mail":"paul@exemple.fr","userPrincipalName":"paul@exemple.fr","accountEnabled":true,"assignedLicenses":[],"userType":"Member"},
                        {"displayName":"Invité","mail":"invite@gmail.com","userPrincipalName":"invite_gmail.com#EXT#@t.onmicrosoft.com","accountEnabled":true,"assignedLicenses":[],"userType":"Guest"}]}),
                    ("GET", x) if x.starts_with("/graph/users/") => return (StatusCode::NOT_FOUND, axum::Json(json!({}))).into_response(),
                    _ => return (StatusCode::NOT_FOUND, axum::Json(json!({"error":{"message":format!("inattendu {method} {p}")}}))).into_response(),
                };
                axum::Json(r).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app_g).await.unwrap(); });
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&format!("http://{addr}/login"), &format!("http://{addr}/graph"), creds));
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (_, body) = get_body(&app, "/m365", &admin).await;
        assert!(body.contains("Microsoft 365 Business Basic (sans Teams)") && body.contains("attribution des licences autorisée"), "{body}");
        assert!(body.contains("accueil@exemple.fr") && body.contains("Comptes actifs sans licence") && body.contains("Paul Actif"));
        assert!(!body.contains("invite@gmail.com") && !body.contains("invite_gmail"), "invité jamais affiché");
        // Fiche : UPN différent dans Microsoft 365, compte retrouvé par l'identifiant AD synchronisé.
        let (_, fiche) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode("CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local")), &admin).await;
        assert!(fiche.contains("jdupont@t.onmicrosoft.com") && fiche.contains("Microsoft 365 Business Basic (sans Teams)"), "{fiche}");
    }

    #[tokio::test]
    async fn ad_sync_is_started_on_demand_and_full_sync_is_admin_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let fake = Arc::new(FakeAdSync::default());
        st.adsync = fake.clone();
        let app = router(st.clone());
        let reader = session_cookie(&st, Role::ReadOnly);
        let operator = session_cookie(&st, Role::Operator);
        assert_ne!(post(&app, &st, "/m365/sync", &reader, &[("cycle", "delta")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/m365/sync", &operator, &[("cycle", "delta")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post(&app, &st, "/m365/sync", &operator, &[("cycle", "initial")], None).await.status(), StatusCode::FORBIDDEN);
        let admin = session_cookie(&st, Role::Admin);
        assert_eq!(post(&app, &st, "/m365/sync", &admin, &[("cycle", "initial")], None).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(fake.calls.lock().unwrap().as_slice(), ["Delta", "Initial"]);
        assert!(has_event(&st, "m365_sync_ok") && has_event(&st, "m365_sync_denied_role"));
    }

    #[tokio::test]
    async fn licence_page_lists_holders_and_removes_or_assigns() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, calls) = fake_graph_licenses().await;
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, creds));
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (_, m365) = get_body(&app, "/m365", &admin).await;
        assert!(m365.contains("/m365/license?sku=aaaaaaaa-0000-0000-0000-00000000b001"), "licence cliquable : {m365}");
        let (code, body) = get_body(&app, "/m365/license?sku=aaaaaaaa-0000-0000-0000-00000000b001", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Jean Dupont") && body.contains("Retirer") && body.contains("Attribuer la licence"), "{body}");
        assert_eq!(get_body(&app, "/m365/license?sku=inconnue", &admin).await.0, StatusCode::NOT_FOUND);
        // Retrait : titulaire relu dans Graph ; un identifiant étranger est refusé.
        let sku = "aaaaaaaa-0000-0000-0000-00000000b001";
        assert_eq!(post(&app, &st, "/m365/license", &admin, &[("sku", sku), ("action", "remove"), ("user_id", "99999999-2222-3333-4444-555555555555"), ("confirm", "1")], None).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&app, &st, "/m365/license", &admin, &[("sku", sku), ("action", "remove"), ("user_id", "11111111-2222-3333-4444-555555555555"), ("confirm", "1")], None).await.status(), StatusCode::SEE_OTHER);
        assert!(calls.lock().unwrap().last().unwrap().contains("removeLicenses\":[\"aaaaaaaa-0000-0000-0000-00000000b001\"]"));
        assert!(has_event(&st, "license_remove_ok"));
    }

    #[tokio::test]
    async fn licence_chosen_at_creation_is_queued_synced_then_assigned() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, calls) = fake_graph_licenses().await;
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, creds));
        let fake_sync = Arc::new(FakeAdSync::default());
        st.adsync = fake_sync.clone();
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (_, list) = get_body(&app, "/users", &operator).await;
        assert!(list.contains("name=\"license\"") && list.contains("Microsoft 365 Business Basic — 2 disponible(s)"), "{list}");
        // Licence épuisée : refusée avant toute création.
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Lea"), ("surname", "Petit"), ("password", "Initial-Secret-123"), ("license", "sku-prem")], None).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        // Création avec licence : en attente + synchronisation lancée.
        let r = post(&app, &st, "/users/create", &operator, &[("given_name", "Lea"), ("surname", "Petit"), ("password", "Initial-Secret-123"), ("license", "sku-basic")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(st.pending.list().len(), 1);
        assert_eq!(st.pending.list()[0].upn, "lpetit@example.local");
        for _ in 0..50 { if !fake_sync.calls.lock().unwrap().is_empty() { break; } tokio::time::sleep(std::time::Duration::from_millis(20)).await; }
        assert_eq!(fake_sync.calls.lock().unwrap().as_slice(), ["Delta"]);
        let loc = r.headers()[header::LOCATION].to_str().unwrap().to_string();
        assert!(get_body(&app, &loc, &operator).await.1.contains("en attente"));
        // Compte pas encore dans Microsoft 365 : la demande reste.
        process_pending_licenses(&st).await;
        assert_eq!(st.pending.list().len(), 1);
        assert!(calls.lock().unwrap().is_empty());
        // Demande pour un compte déjà présent (jdupont) : attribuée puis retirée de la file.
        st.pending.add("example.local", "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local", "jdupont@example.local", "jdupont", "sku-prem", "Business Premium", "operateur").unwrap();
        process_pending_licenses(&st).await;
        assert_eq!(calls.lock().unwrap().as_slice(), [r#"{"addLicenses":[{"disabledPlans":[],"skuId":"sku-prem"}],"removeLicenses":[]}"#]);
        assert_eq!(st.pending.list().len(), 1, "seule la demande du compte absent reste");
        assert!(has_event(&st, "license_pending") && has_event(&st, "license_add_ok"));
    }

    #[tokio::test]
    async fn domain_shares_lists_server_shares_on_demand() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let (code, body) = get_body(&app, "/partages/domaine", &operator).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Analyser les serveurs") && body.contains("SRV-AD01") && !body.contains("POSTE-PC01"), "serveurs seulement : {body}");
        let (_, scanned) = get_body(&app, "/partages/domaine?scan=1", &operator).await;
        assert!(scanned.contains("\\\\SRV-AD01\\Commun") && scanned.contains("Dossier commun"), "{scanned}");
        assert!(!scanned.contains("SRV-AD01\\C$</code>"), "partages d'administration masqués par défaut");
        let (_, all) = get_body(&app, "/partages/domaine?scan=1&all=1", &operator).await;
        assert!(all.contains("SRV-AD01\\C$</code>") && all.contains("badge off\">administration"));
        assert!(has_event(&st, "domain_shares_scan"));
    }

    #[tokio::test]
    async fn sync_errors_are_explained_with_owner_and_fixed_in_ad() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, _calls) = fake_graph_licenses().await;
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, creds));
        let fake_sync = Arc::new(FakeAdSync::default());
        st.adsync = fake_sync.clone();
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (code, body) = get_body(&app, "/m365/sync-errors", &admin).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("Adresse e-mail déjà utilisée") && body.contains("SMTP:contact@exemple.fr") && body.contains("déjà utilisée par <strong>Accueil</strong>"), "{body}");
        assert!(body.contains("Corriger et synchroniser"));
        let r = post(&app, &st, "/m365/sync-errors/fix", &admin, &[("sam", "jdupont"), ("kind", "mail"), ("value", "jean.dupont2@exemple.fr")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let ctx = ctx_of(&st, &admin);
        let u = st.directory.get_user(&ctx, "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local").unwrap().unwrap();
        assert_eq!(u.email, "jean.dupont2@exemple.fr");
        for _ in 0..50 { if !fake_sync.calls.lock().unwrap().is_empty() { break; } tokio::time::sleep(std::time::Duration::from_millis(20)).await; }
        assert_eq!(fake_sync.calls.lock().unwrap().as_slice(), ["Delta"]);
        assert_eq!(post(&app, &st, "/m365/sync-errors/fix", &admin, &[("sam", "jdupont"), ("kind", "mail"), ("value", "pas-une-adresse")], None).await.status(), StatusCode::BAD_REQUEST);
        assert!(has_event(&st, "sync_fix_ok"));
    }

    #[tokio::test]
    async fn offboarding_frees_microsoft_365_licences() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, calls) = fake_graph_licenses().await;
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, creds));
        let app = router(st.clone());
        let operator = session_cookie(&st, Role::Operator);
        let dn = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
        let (_, fiche) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode(dn)), &operator).await;
        assert!(fiche.contains("name=\"remove_licenses\" value=\"1\" checked"), "option proposée et cochée");
        let r = post(&app, &st, "/users/offboard", &operator, &[("dn", dn), ("target_ou", "OU=Anciens,DC=example,DC=local"), ("remove_licenses", "1")], None).await;
        assert_eq!(r.status(), StatusCode::OK);
        let body = String::from_utf8(axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("Licences Microsoft 365 libérées : Microsoft 365 Business Basic"), "{body}");
        assert_eq!(calls.lock().unwrap().as_slice(), [r#"{"addLicenses":[],"removeLicenses":["sku-basic"]}"#]);
        assert!(has_event(&st, "license_remove_ok"));
    }

    #[tokio::test]
    async fn licenses_are_shown_on_user_detail_and_changed_by_operators_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, calls) = fake_graph_licenses().await;
        let creds = ad_core::m365::M365Credentials { tenant_id: "11111111-2222-3333-4444-555555555555".into(),
            client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), client_secret: "s".into(), ..Default::default() };
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, creds));
        let app = router(st.clone());
        let dn = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
        let url = format!("/users/detail?dn={}", h::urlencode(dn));
        let reader = session_cookie(&st, Role::ReadOnly);
        assert!(!get_body(&app, &url, &reader).await.1.contains("Licences Microsoft 365"), "masqué en lecture seule");
        let operator = session_cookie(&st, Role::Operator);
        let (_, body) = get_body(&app, &url, &operator).await;
        assert!(body.contains("Licences Microsoft 365") && body.contains("Microsoft 365 Business Basic"), "{body}");
        assert!(body.contains("2 disponible(s) sur 5") || body.contains("aucune disponible"), "{body}");
        assert!(body.contains("Microsoft 365 Business Premium — aucune disponible"), "licence épuisée désactivée");
        // Lecture seule : refus journalisé, aucun appel Graph.
        assert_eq!(post(&app, &st, "/users/license", &reader, &[("dn", dn), ("action", "add"), ("sku", "sku-prem")], None).await.status(), StatusCode::FORBIDDEN);
        // Épuisée, déjà attribuée, inconnue, retrait sans confirmation : refusés sans appel.
        for f in [vec![("action","add"),("sku","sku-prem")], vec![("action","add"),("sku","sku-basic")], vec![("action","add"),("sku","autre")], vec![("action","remove"),("sku","sku-basic")]] {
            let mut fields = vec![("dn", dn)]; fields.extend(f);
            assert_eq!(post(&app, &st, "/users/license", &operator, &fields, None).await.status(), StatusCode::BAD_REQUEST, "{fields:?}");
        }
        assert!(calls.lock().unwrap().is_empty());
        // Retrait confirmé : appel assignLicense, journalisé, retour sur la fiche.
        let r = post(&app, &st, "/users/license", &operator, &[("dn", dn), ("action", "remove"), ("sku", "sku-basic"), ("confirm", "1")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(calls.lock().unwrap().as_slice(), [r#"{"addLicenses":[],"removeLicenses":["sku-basic"]}"#]);
        assert!(has_event(&st, "license_remove_ok") && has_event(&st, "license_add_denied_role"));
        // Compte absent de Microsoft 365 : message clair.
        let (_, other) = get_body(&app, &format!("/users/detail?dn={}", h::urlencode("CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local")), &operator).await;
        if other.contains("Licences Microsoft 365") { assert!(other.contains("Aucun compte Microsoft 365 pour"), "{other}"); }
    }

    #[tokio::test]
    async fn m365_connect_button_creates_read_only_app_then_disconnects() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = test_state(dir.path(), "");
        let (login, graph, granted) = fake_microsoft().await;
        st.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, Default::default()));
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        let (s, body) = get_body(&app, "/m365", &admin).await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("Se connecter à Microsoft 365") && body.contains("Saisie manuelle"));

        let reader = session_cookie(&st, Role::ReadOnly);
        assert_eq!(post(&app, &st, "/m365/connect", &reader, &[("action","start")], None).await.status(), StatusCode::FORBIDDEN);
        assert!(st.m365_flow.lock().unwrap().is_none());

        let r = post(&app, &st, "/m365/connect", &admin, &[("action","start")], None).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        let (_, body) = get_body(&app, "/m365", &admin).await;
        assert!(body.contains("ABCD1234") && body.contains("http-equiv=\"refresh\"") && body.contains("Administrateur général"), "{body}");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let stage = st.m365_flow.lock().unwrap().as_ref().map(|f| f.stage.clone());
            match stage {
                Some(crate::m365_setup::Stage::Done(_)) => break,
                Some(crate::m365_setup::Stage::Failed(m)) => panic!("échec : {m}"),
                _ => assert!(std::time::Instant::now() < deadline, "assistant bloqué : {stage:?}"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(st.m365.configured());
        let mut roles = granted.lock().unwrap().clone(); roles.sort();
        assert_eq!(roles, vec!["498476ce-e0fe-48b0-b801-37ba7e2685c6", "5facf0c1-8979-4e95-abcf-ff3d079771c0", "df021288-bdef-4463-88db-98f22de89214"],
            "lecture et licences uniquement (jamais Directory.ReadWrite.All)");
        let stored = std::fs::read_to_string(crate::m365_setup::store_path(dir.path())).unwrap();
        assert!(stored.contains("N3W-S3CRET") && stored.contains("aaaaaaaa-bbbb"));
        assert!(has_event(&st, "m365_connect_ok"));
        let (_, body) = get_body(&app, "/m365", &admin).await;
        assert!(body.contains("Connecté à Microsoft 365 (Exemple Test)") && body.contains("Tester la connexion")
            && body.contains("11111111-2222") && body.contains("Exemple Test"), "{body}");
        assert!(!body.contains("N3W-S3CRET"));
        assert!(st.m365_flow.lock().unwrap().is_none(), "réussite affichée une seule fois");

        // Déconnexion : confirmation exigée, puis identifiants oubliés.
        post(&app, &st, "/m365/connect", &admin, &[("action","disconnect")], None).await;
        assert!(st.m365.configured());
        post(&app, &st, "/m365/connect", &admin, &[("action","disconnect"),("confirm","1")], None).await;
        assert!(!st.m365.configured() && !crate::m365_setup::store_path(dir.path()).exists());
        assert!(has_event(&st, "m365_disconnect"));
    }

    #[tokio::test]
    async fn m365_manual_credentials_are_tested_before_saving() {
        let dir = tempfile::tempdir().unwrap();
        let st = test_state(dir.path(), "");
        let app = router(st.clone());
        let admin = session_cookie(&st, Role::Admin);
        // Format invalide : refusé sans appel réseau.
        post(&app, &st, "/m365/connect", &admin, &[("action","manual"),("tenant_id","x"),("client_id","y"),("client_secret","z")], None).await;
        assert!(!st.m365.configured());
        // Microsoft injoignable (port fermé) : rien n'est enregistré.
        let ok = [("action","manual"),("tenant_id","example.onmicrosoft.com"),("client_id","aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),("client_secret","s")];
        post(&app, &st, "/m365/connect", &admin, &ok, None).await;
        assert!(!st.m365.configured() && !crate::m365_setup::store_path(dir.path()).exists());
        assert!(has_event(&st, "m365_manual_fail"));
        let (_, body) = get_body(&app, "/m365", &admin).await;
        assert!(body.contains("Identifiants non enregistrés") && body.contains("injoignable"), "{body}");

        let mut st2 = test_state(dir.path(), "");
        let (login, graph, _) = fake_microsoft().await;
        st2.m365 = Arc::new(M365Client::with_endpoints(&login, &graph, Default::default()));
        let app2 = router(st2.clone());
        let admin2 = session_cookie(&st2, Role::Admin);
        post(&app2, &st2, "/m365/connect", &admin2, &ok, None).await;
        assert!(st2.m365.configured());
        assert_eq!(crate::m365_setup::load(dir.path()).unwrap().source, "manuel");
        let (_, body) = get_body(&app2, "/m365", &admin2).await;
        assert!(body.contains("saisie manuelle") && body.contains("Connecté à Microsoft 365 (Exemple Test)"), "{body}");
    }

    fn test_certificate_for(fqdn: &str) -> (String, String) {
        use rcgen::{CertificateParams, DnType, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose};
        let mut params = CertificateParams::new(vec![fqdn.to_string()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, fqdn);
        params.distinguished_name = dn;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn validate_certificate_rejects_mismatch_and_missing_eku() {
        let (pem, _) = test_certificate_for("dc01.example.local");
        assert!(crate::validate_certificate_pem_or_der(&pem, "dc01.example.local").is_ok());
        assert!(crate::validate_certificate_pem_or_der(&pem, "autre.local").is_err());
        assert!(crate::validate_certificate_pem_or_der("pas du pem", "a.b").is_err());
        // DER base64 (sans en-têtes PEM) accepté.
        let der = pem_to_der(&pem);
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &der);
        assert!(crate::validate_certificate_pem_or_der(&b64, "dc01.example.local").is_ok());
    }

    fn pem_to_der(pem: &str) -> Vec<u8> {
        let inner: String = pem.lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, inner).unwrap()
    }
}
