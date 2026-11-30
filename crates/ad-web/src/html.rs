//! Rendu HTML : functions pures, échappement systématique de toute donnée annuaire.

use ad_core::models::{Computer, Finding, Group, OrganizationalUnit, Page, SearchHit, SecuritySnapshot, User, UserSearch, UserState};
use ad_core::offboarding::{OffboardReport, StepRecord};
use ad_core::security::{escape_html as e, sanitize_css};
use serde_json::Value;

const CSS: &str = include_str!("../static/app.css");
pub const FAVICON_ICO: &[u8] = include_bytes!("../static/favicon.ico");
pub const FAVICON_SVG: &str = include_str!("../static/favicon.svg");
pub const NAMING_JS: &str = include_str!("../static/naming.js");
pub const TOUCH_ICON: &[u8] = include_bytes!("../static/apple-touch-icon.png");

/// Version du binaire, affichée en pied de page et sur le tableau de bord.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Contexte de la page en cours (compte, domaine, rôle, thème, message) : posé par un middleware pour
/// chaque requête (`PAGE.scope`), lu par la mise en page. Hors requête (tests unitaires) : valeurs vides.
#[derive(Clone, Debug, Default)]
pub struct PageCtx {
    /// Vide = pas de session complète (connexion, MFA) : mise en page sans navigation.
    pub user: String,
    pub domain: String,
    /// 0 = lecture seule, 1 = Operator, 2 = Admin.
    pub rank: u8,
    /// `auto` | `light` | `dark`.
    pub theme: String,
    /// Message de confirmation de l'action précédente : (niveau, texte).
    pub flash: Option<(String, String)>,
}

tokio::task_local! {
    pub static PAGE: PageCtx;
}

fn page_ctx() -> PageCtx { PAGE.try_with(Clone::clone).unwrap_or_default() }

/// Sections de navigation : (titre, [(URL, libellé, icône, rang minimal)]). Une entrée n'apparaît
/// qu'aux rôles qui peuvent l'ouvrir ; l'état actif est posé via `aria-current`.
const NAV_GROUPS: &[(&str, &[(&str, &str, &str, u8)])] = &[
    ("Pilotage", &[
        ("/dashboard", "Tableau de bord", "📊", 0), ("/search", "Recherche", "🔎", 0),
        ("/reports/accounts", "Rapports de comptes", "📋", 0), ("/alerts", "Alertes", "🔔", 0),
    ]),
    ("Annuaire", &[
        ("/users", "Utilisateurs", "👤", 0), ("/groups", "Groupes", "👥", 0), ("/computers", "Ordinateurs", "💻", 0),
        ("/ous", "Unités d'organisation", "📁", 0), ("/gpo", "Stratégies (GPO)", "📜", 0), ("/templates", "Modèles de comptes", "🧩", 1),
    ]),
    ("Comptes", &[
        ("/verrouilles", "Comptes verrouillés", "🔒", 0), ("/corbeille", "Corbeille AD", "🗑️", 0),
        ("/users/offboard/reports", "Départs", "🚪", 1), ("/laps", "LAPS", "🔑", 2), ("/bitlocker", "BitLocker", "🔐", 2),
        ("/tools/password", "Générateur de mots de passe", "🎲", 0),
    ]),
    ("Partages & M365", &[
        ("/partages", "Partages du serveur", "🗂️", 0), ("/partages/domaine", "Partages du domaine", "🗄️", 1), ("/m365", "Microsoft 365", "☁️", 2),
    ]),
    ("Sécurité", &[
        ("/security", "Sécurité", "🛡️", 2), ("/password-audit", "Audit des mots de passe", "🔍", 2),
        ("/password-policy", "Stratégie de mot de passe", "📏", 2), ("/history", "Journal des changements", "🕰️", 2),
        ("/audit", "Journal d'audit", "📒", 2), ("/rapports", "Exports", "📤", 2),
    ]),
    ("Administration", &[
        ("/domains", "Domaines", "🌐", 0), ("/diagnostic", "Diagnostic", "🩺", 2), ("/logs", "Journal du service", "🧾", 2), ("/settings/roles", "Rôles et droits", "🎚️", 2), ("/update", "Mise à jour", "⬆️", 2),
        ("/setup/https", "Configuration HTTPS", "🔏", 2), ("/certificats", "Certificats", "📜", 2),
        ("/sites", "Sites locaux", "🔀", 2), ("/api-docs", "API", "🔌", 1),
    ]),
];

fn nav_html(active: &str, rank: u8) -> String {
    NAV_GROUPS.iter().filter_map(|(label, links)| {
        let items: String = links.iter().filter(|l| l.3 <= rank).map(|(href, text, ico, _)| {
            let cur = if *href == active { " aria-current=\"page\"" } else { "" };
            format!("<a href=\"{href}\"{cur}><span class=\"nav-ico\" aria-hidden=\"true\">{ico}</span>{text}</a>",
                href = e(href), cur = cur, ico = ico, text = e(text))
        }).collect();
        (!items.is_empty()).then(|| format!("<div class=\"nav-group\"><span class=\"nav-title\">{l}</span>{items}</div>", l = e(label), items = items))
    }).collect()
}

pub fn layout(title: &str, csrf: &str, body: &str) -> String {
    layout_at("", title, csrf, body)
}

const HEAD: &str = "<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"theme-color\" content=\"#0f1f38\">\
<meta name=\"description\" content=\"Interface d'administration Active Directory\"><link rel=\"stylesheet\" href=\"/static/app.css\">\
<link rel=\"icon\" href=\"/static/favicon.svg\" type=\"image/svg+xml\"><link rel=\"icon\" href=\"/favicon.ico\" sizes=\"any\"><link rel=\"apple-touch-icon\" href=\"/static/apple-touch-icon.png\">";

fn flash_html(flash: &Option<(String, String)>) -> String {
    flash.as_ref().map(|(lvl, msg)| {
        let lvl = match lvl.as_str() { "warn" => "warn", "bad" => "bad", _ => "ok" };
        let ico = match lvl { "warn" => "⚠️", "bad" => "⛔", _ => "✅" };
        format!("<div class=\"flash {lvl}\" role=\"status\"><span aria-hidden=\"true\">{ico}</span><span>{}</span></div>", e(msg))
    }).unwrap_or_default()
}

/// `path` = chemin de la route active (pour l'état `aria-current` de la navigation).
pub fn layout_at(path: &str, title: &str, csrf: &str, body: &str) -> String {
    let ctx = page_ctx();
    let theme = match ctx.theme.as_str() { "light" | "dark" => ctx.theme.as_str(), _ => "auto" };
    let theme_attr = if theme == "auto" { String::new() } else { format!(" data-theme=\"{theme}\"") };
    let title_e = e(title);
    if ctx.user.is_empty() {
        // Connexion / second facteur : écran centré, sans navigation ni information de session.
        return format!("<!doctype html>\n<html lang=\"fr\"{theme_attr}><head>{HEAD}<title>{title_e} · AD Web</title></head>\
<body><a class=\"skip-link\" href=\"#main\">Aller au contenu</a><div class=\"login-wrap\"><main id=\"main\">\
<div class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\">AD</span><span>AD Web<small>Administration Active Directory</small></span></div>\
<h1 class=\"sr-only\">{title_e}</h1>{flash}{body}</main></div></body></html>",
            flash = flash_html(&ctx.flash));
    }
    let role = match ctx.rank { 2 => "<span class=\"role admin\">Admin</span>", 1 => "<span class=\"role\">Operator</span>", _ => "<span class=\"role\">Lecture seule</span>" };
    let back = if path.is_empty() { "/dashboard" } else { path };
    let theme_btn = |value: &str, label: &str, title: &str| format!(
        "<button name=\"theme\" value=\"{value}\" title=\"{title}\" aria-pressed=\"{p}\">{label}</button>",
        p = if theme == value { "true" } else { "false" });
    format!("<!doctype html>\n<html lang=\"fr\"{theme_attr}><head>{HEAD}<title>{title_e} · AD Web</title></head><body>\
<a class=\"skip-link\" href=\"#main\">Aller au contenu</a>\
<input type=\"checkbox\" id=\"nav-toggle\" class=\"nav-toggle\" aria-label=\"Afficher le menu\">\
<div class=\"shell\"><aside class=\"sidebar\" aria-label=\"Navigation\">\
<a class=\"brand\" href=\"/dashboard\"><span class=\"brand-mark\" aria-hidden=\"true\">AD</span><span>AD Web<small>Active Directory</small></span></a>\
<nav aria-label=\"Navigation principale\">{nav}</nav>\
<div class=\"side-foot\">v{ver} · <a href=\"/api/health\">état du service</a></div></aside>\
<div class=\"main-col\"><header class=\"topbar\">\
<label for=\"nav-toggle\" class=\"menu-btn\" title=\"Menu\">☰</label>\
<form class=\"qsearch\" method=\"get\" action=\"/search\" role=\"search\"><input name=\"q\" placeholder=\"Rechercher un compte, un groupe, un poste…\" aria-label=\"Recherche rapide\"></form>\
<div class=\"ctx\"><a class=\"chip\" href=\"/domains\" title=\"Domaine actif\">🌐 {domain}</a>{role}<span class=\"chip\" title=\"Compte connecté\">👤 {user}</span>\
<form method=\"post\" action=\"/theme\" class=\"theme-switch\" aria-label=\"Thème\"><input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\"><input type=\"hidden\" name=\"back\" value=\"{back}\">{t_auto}{t_light}{t_dark}</form>\
<form method=\"post\" action=\"/logout\" class=\"logout\"><input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\"><button class=\"btn secondary\">Déconnexion</button></form></div>\
</header><main id=\"main\"><div class=\"page-head\"><h1>{title_e}</h1></div>{flash}{body}</main>\
<footer>AD Web Rust v{ver} — interface d'administration Active Directory</footer></div></div>\
<label for=\"nav-toggle\" class=\"nav-backdrop\" title=\"Fermer le menu\"></label></body></html>",
        nav = nav_html(path, ctx.rank), ver = VERSION, domain = e(&ctx.domain), user = e(&ctx.user), csrf = e(csrf), back = e(back),
        t_auto = theme_btn("auto", "Auto", "Suivre le système"), t_light = theme_btn("light", "☀", "Thème clair"),
        t_dark = theme_btn("dark", "☾", "Thème sombre"), flash = flash_html(&ctx.flash))
}

/// Domaine détecté et paramètres de connexion figés par la configuration (affichés, non modifiables).
#[derive(Clone, Debug, Default)]
pub struct LoginInfo {
    pub domain: String,
    pub dc: String,
    pub port: u16,
    pub tls: String,
    pub encrypted: bool,
    /// Le contrôleur a répondu à la détection (RootDSE).
    pub reachable: bool,
}

pub fn login_page(csrf: &str, error: Option<&str>, info: &LoginInfo) -> String {
    let alert = error.map(|m| format!("<div class=\"alert\" role=\"alert\">{}</div>", e(m))).unwrap_or_default();
    let domain = if info.domain.is_empty() { "non détecté".to_string() } else { info.domain.clone() };
    let state = if info.reachable { "<span class=\"badge ok\">joignable</span>" } else { "<span class=\"badge bad\">injoignable</span>" };
    let tls = if info.encrypted { format!("<span class=\"badge ok\">🔒 {}</span>", e(&info.tls)) }
        else { format!("<span class=\"badge warn\">{}</span>", e(&info.tls)) };
    let netbios = info.domain.split('.').next().unwrap_or("").to_ascii_uppercase();
    let hint = if info.domain.is_empty() { "Identifiant du domaine.".to_string() }
        else { format!("<code>prenom.nom</code>, <code>prenom.nom@{d}</code> ou <code>{n}\\prenom.nom</code>", d = e(&info.domain), n = e(&netbios)) };
    let body = format!(r#"{alert}<form method="post" action="/login" class="card">
<input type="hidden" name="csrf_token" value="{c}">
<dl class="props"><dt>Domaine</dt><dd><strong>{domain}</strong></dd>
<dt>Contrôleur</dt><dd>{dc}:{port} {state}</dd><dt>Connexion</dt><dd>{tls}</dd></dl>
<label>Utilisateur<input name="username" required autofocus autocomplete="username" autocapitalize="none" spellcheck="false"></label>
<p class="hint">{hint}</p>
<label>Mot de passe<input name="password" type="password" required autocomplete="current-password"></label>
<button type="submit">Se connecter</button></form>"#,
        c = e(csrf), domain = e(&domain), dc = e(&info.dc), port = info.port);
    layout("Connexion", csrf, &body)
}

/// Données du tableau de bord (toutes facultatives : une source indisponible n'empêche pas l'affichage).
pub struct DashboardView<'a> {
    pub domain: &'a str,
    pub stats: Option<&'a ad_core::models::AccountStats>,
    pub stats_error: Option<&'a str>,
    pub score: Option<u8>,
    pub audit: &'a [Value],
    pub admin: bool,
    pub writer: bool,
    pub update: Option<String>,
    pub last_pw_audit: Option<ad_core::password_audit::AuditReport>,
    pub snapshot_today: Option<bool>,
    pub favorites: Vec<ad_core::favorites::Favorite>,
    /// Synthèse de la dernière vérification des certificats (administrateurs, `None` si pas encore faite).
    pub certs: Option<crate::certs::Summary>,
    /// Problèmes des sites locaux (administrateurs).
    pub sites: Vec<String>,
}

fn report_url(kind: &str) -> String { format!("/reports/accounts?kind={kind}") }

/// Jauge circulaire SVG (attributs de présentation uniquement : compatible CSP sans style en ligne).
fn gauge_svg(score: u8) -> String {
    let c = 2.0 * std::f64::consts::PI * 42.0;
    let len = c * f64::from(score.min(100)) / 100.0;
    let cls = if score >= 80 { "g-ok" } else if score >= 50 { "g-warn" } else { "g-bad" };
    format!(r#"<svg width="112" height="112" viewBox="0 0 112 112" role="img" aria-label="Note de sécurité {score} sur 100"><circle class="g-track" cx="56" cy="56" r="42" fill="none" stroke-width="11"/><circle class="{cls}" cx="56" cy="56" r="42" fill="none" stroke-width="11" stroke-linecap="round" stroke-dasharray="{len:.1} {c:.1}" transform="rotate(-90 56 56)"/><text x="56" y="62" text-anchor="middle" font-size="24">{score}</text></svg>"#)
}

/// Barre horizontale SVG : `part` sur `total`.
fn bar_svg(part: usize, total: usize, class: &str) -> String {
    let pct = if total == 0 { 0.0 } else { (part as f64 * 100.0 / total as f64).min(100.0) };
    format!(r#"<svg viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true"><rect class="b-track" width="100" height="12" rx="6"/><rect class="{class}" width="{pct:.1}" height="12" rx="6"/></svg>"#)
}

pub fn dashboard_page(csrf:&str, v:&DashboardView) -> String {
    let n = |x: usize| x.to_string();
    let notice = v.update.as_ref().map(|ver| format!(r#"<div class="flash warn" role="status"><span aria-hidden="true">⬆️</span><span>Mise à jour disponible : version {} (installée : {VERSION}). <a href="/update">Voir et installer</a></span></div>"#, e(ver))).unwrap_or_default();
    let (kpis, bars, todo_dir) = match v.stats {
        None => (format!("<div class=\"alert error\">Statistiques indisponibles : {}</div>", e(v.stats_error.unwrap_or("annuaire injoignable"))), String::new(), String::new()),
        Some(s) => {
            let tile = |href: &str, value: usize, label: &str, sub: &str, cls: &str| format!(
                r#"<a class="kpi {cls}" href="{href}"><span class="kpi-n">{value}</span><span class="kpi-l">{label}</span><span class="kpi-s">{sub}</span></a>"#,
                href = e(href), label = e(label), sub = e(sub));
            let warn_if = |x: usize, cls: &'static str| if x > 0 { cls } else { "" };
            let kpis = format!("<div class=\"kpis\">{}{}{}{}{}{}{}{}</div>{}",
                tile("/users", s.users_total, "Utilisateurs", &format!("{} actifs", s.users_enabled), ""),
                tile(&report_url("disabled"), s.users_disabled, "Désactivés", "comptes personnes", ""),
                tile(&report_url("locked"), s.users_locked, "Verrouillés", "à vérifier", warn_if(s.users_locked, "bad")),
                tile(&report_url("expiring"), s.users_expiring, "Expirent sous 30 j", "comptes actifs", warn_if(s.users_expiring, "warn")),
                tile(&report_url("inactive"), s.users_inactive, "Inactifs 90 j", "comptes actifs", warn_if(s.users_inactive, "warn")),
                tile("/groups", s.groups_total, "Groupes", &format!("{} vides", s.groups_empty), ""),
                tile("/computers", s.computers_total, "Ordinateurs", &format!("{} inactifs 90 j", s.computers_inactive), ""),
                tile("/ous", s.ous_total, "Unités d'organisation", "structure", ""),
                if s.truncated { TRUNC_NOTE } else { "" });
            let row = |label: &str, x: usize, class: &str, href: String| format!(
                r#"<li><a href="{href}">{label}</a>{bar}<span class="n">{x}</span></li>"#, href = e(&href), label = e(label), bar = bar_svg(x, s.users_total, class));
            let bars = format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Répartition des comptes</h2><span class="muted">{total} comptes personnes</span></div><ul class="bars">{}{}{}{}{}{}</ul></div>"#,
                row("Actifs", s.users_enabled, "b-1", "/users".into()), row("Désactivés", s.users_disabled, "b-2", report_url("disabled")),
                row("Inactifs 90 j", s.users_inactive, "b-3", report_url("inactive")), row("Jamais connectés", s.users_never_logged, "b-3", report_url("never-logged")),
                row("Mot de passe permanent", s.users_pwd_never_expires, "b-3", report_url("pwd-never-expires")),
                row("Privilégiés", s.users_privileged, "b-4", report_url("privileged")), total = s.users_total);
            let item = |x: usize, label: &str, href: String, bad: bool| {
                let cls = if x == 0 { "ok" } else if bad { "bad" } else { "warn" };
                format!(r#"<li><span class="n {cls}">{x}</span><a href="{href}">{label}</a></li>"#, href = e(&href), label = e(label))
            };
            let todo = format!("{}{}{}{}",
                item(s.users_locked, "comptes verrouillés", "/verrouilles".into(), true),
                item(s.users_expiring, "comptes expirant sous 30 jours", report_url("expiring"), false),
                item(s.users_inactive, "comptes actifs inactifs depuis 90 jours", report_url("inactive"), false),
                item(s.users_pwd_never_expires, "mots de passe qui n'expirent jamais", report_url("pwd-never-expires"), false));
            (kpis, bars, todo)
        }
    };
    let mut todo_admin = String::new();
    if v.admin {
        todo_admin.push_str(&match &v.last_pw_audit {
            Some(a) => format!(r#"<li><span class="n {cls}">{n}</span><a href="/password-audit/report?id={id}">constats ouverts au dernier audit des mots de passe (note {score}/100)</a></li>"#,
                cls = if a.open_findings() == 0 { "ok" } else if a.score < 50 { "bad" } else { "warn" }, n = a.open_findings(), id = e(&a.id), score = a.score),
            None => r#"<li><span class="n warn">!</span><a href="/password-audit">aucun audit des mots de passe : en lancer un</a></li>"#.to_string(),
        });
        if v.snapshot_today == Some(false) {
            todo_admin.push_str(r#"<li><span class="n warn">!</span><a href="/history">pas encore de photo du domaine aujourd'hui</a></li>"#);
        }
        if let Some(c) = v.certs.as_ref().filter(|c| c.problems() > 0) {
            todo_admin.push_str(&format!(r#"<li><span class="n {cls}">{n}</span><a href="/certificats">{txt}</a></li>"#,
                cls = if c.expired + c.unreachable > 0 { "bad" } else { "warn" }, n = c.problems(), txt = e(&cert_problem_text(c))));
        }
        if !v.sites.is_empty() {
            todo_admin.push_str(&format!(r#"<li><span class="n bad">{n}</span><a href="/sites">sites locaux : {txt}</a></li>"#,
                n = v.sites.len(), txt = e(&v.sites.iter().take(2).cloned().collect::<Vec<_>>().join(" ; "))));
        }
    }
    let security = match v.score {
        Some(score) => format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Sécurité</h2>{more}</div><div class="gauge">{g}<div><p class="muted">Note calculée sur les comptes à risque de l'annuaire.</p>{audit}</div></div></div>"#,
            g = gauge_svg(score), more = if v.admin { r#"<a class="more" href="/security">Détail</a>"# } else { "" },
            audit = if v.admin { r#"<a class="btn secondary" href="/password-audit">Audit des mots de passe</a>"# } else { "" }),
        None => String::new(),
    };
    let favs = if v.favorites.is_empty() {
        r#"<p class="muted">Aucun favori : utilisez le bouton ☆ sur la fiche d'un compte ou d'un groupe.</p>"#.to_string()
    } else {
        format!("<div class=\"chips\">{}</div>", v.favorites.iter().map(|f| format!("<a class=\"chip\" href=\"{}\">{} {}</a>",
            e(&f.href()), if f.kind == "group" { "👥" } else { "👤" }, e(if f.label.is_empty() { &f.dn } else { &f.label }))).collect::<String>())
    };
    let rows: String = v.audit.iter().rev().map(|x| format!("<li><time>{ts}</time><code>{ev}</code><span>{detail}</span></li>",
        ts = e(&fmt_date(x.get("ts").and_then(Value::as_str).unwrap_or(""))),
        ev = e(x.get("event").and_then(Value::as_str).unwrap_or("?")),
        detail = e(x.get("detail").and_then(Value::as_str).unwrap_or("")))).collect();
    let journal = if rows.is_empty() { "<p class=\"muted\">Journal vide.</p>".to_string() } else { format!("<ul class=\"log\">{rows}</ul>") };
    let quick_links: &[(&str, &str, &str, bool)] = &[
        ("/users", "👤", "Comptes", true), ("/groups", "👥", "Groupes", true), ("/verrouilles", "🔒", "Verrouillés", true),
        ("/reports/accounts", "📋", "Rapports", true), ("/users/offboard/reports", "🚪", "Départs", v.writer),
        ("/templates", "🧩", "Modèles", v.writer), ("/history", "🕰️", "Changements", v.admin), ("/diagnostic", "🩺", "Diagnostic", v.admin)];
    let quick: String = quick_links.iter().filter(|q| q.3).map(|(h, i, l, _)| format!("<a href=\"{h}\"><span aria-hidden=\"true\">{i}</span>{l}</a>")).collect();
    let body = format!(r#"{notice}{kpis}
<div class="grid-2"><div>{bars}<div class="card"><div class="card-header"><h2 class="card-title">Actions requises</h2></div><ul class="todo">{todo_dir}{todo_admin}</ul></div>
<div class="card"><div class="card-header"><h2 class="card-title">Activité récente</h2>{audit_more}</div>{journal}</div></div>
<div>{security}<div class="card"><div class="card-header"><h2 class="card-title">★ Favoris</h2></div>{favs}</div>
<div class="card"><div class="card-header"><h2 class="card-title">Accès rapide</h2></div><div class="quick">{quick}</div></div></div></div>"#,
        audit_more = if v.admin { r#"<a class="more" href="/audit">Journal complet</a>"# } else { "" });
    layout_at("/dashboard", &format!("Tableau de bord — {}", v.domain), csrf, &body)
}

/// `AAAA-MM-JJ…` -> `JJ/MM/AAAA` (date seule, pour les tableaux) ; « — » si absente.
fn fmt_day(raw: Option<&str>) -> String {
    match raw.and_then(|r| chrono::DateTime::parse_from_rfc3339(r).ok()) {
        Some(d) => d.format("%d/%m/%Y").to_string(),
        None => raw.filter(|r| !r.is_empty()).map(str::to_string).unwrap_or_else(|| "—".into()),
    }
}

pub fn account_reports_index(csrf:&str, stats:Option<&ad_core::models::AccountStats>) -> String {
    use ad_core::models::ReportKind;
    let count = |k: ReportKind| stats.map(|s| match k {
        ReportKind::Expiring => s.users_expiring, ReportKind::Inactive => s.users_inactive, ReportKind::NeverLogged => s.users_never_logged,
        ReportKind::PwdNeverExpires => s.users_pwd_never_expires, ReportKind::Privileged => s.users_privileged,
        ReportKind::Disabled => s.users_disabled, ReportKind::Locked => s.users_locked, ReportKind::InactiveComputers => s.computers_inactive,
    });
    let cards: String = ReportKind::ALL.iter().map(|k| {
        let days = if *k == ReportKind::Expiring { 30 } else { 90 };
        format!(r#"<a class="kpi" href="{href}"><span class="kpi-n">{n}</span><span class="kpi-l">{t}</span><span class="kpi-s">{a}</span></a>"#,
            href = e(&report_url(k.slug())), n = count(*k).map(|x| x.to_string()).unwrap_or_else(|| "—".into()), t = e(&k.title(days)), a = e(k.advice()))
    }).collect();
    layout_at("/reports/accounts", "Rapports de comptes", csrf, &format!(r#"<p class="muted">Listes exportables en CSV. Les dates de dernière connexion viennent de <code>lastLogonTimestamp</code>, répliqué avec un décalage pouvant atteindre 14 jours.</p><div class="kpis auto">{cards}</div>"#))
}

pub fn account_report_page(csrf:&str, kind:ad_core::models::ReportKind, days:u32, rows:&[ad_core::models::AccountRow], truncated:bool) -> String {
    let rows_html: String = rows.iter().map(|r| {
        let name = if r.computer { e(&r.display_name) } else { format!("<a href=\"/users/detail?dn={}\">{}</a>", urlencode(&r.dn), e(&r.display_name)) };
        format!("<tr><td data-label=\"Nom\">{name}</td><td data-label=\"Compte\">{}</td><td data-label=\"État\"><span class=\"badge {}\">{}</span></td><td data-label=\"Dernière connexion\">{}</td><td data-label=\"Expiration\">{}</td><td data-label=\"Mot de passe changé\">{}</td></tr>",
            e(&r.sam_account_name), if r.enabled {"ok"} else {"off"}, if r.enabled {"actif"} else {"désactivé"},
            e(&fmt_day(r.last_logon.as_deref())), e(&fmt_day(r.account_expires.as_deref())), e(&fmt_day(r.pwd_last_set.as_deref())))
    }).collect();
    let days_form = if kind.uses_days() { format!(r#"<form method="get" action="/reports/accounts" class="search"><input type="hidden" name="kind" value="{k}"><input name="days" type="number" min="1" max="3650" value="{days}" aria-label="Nombre de jours"><button>Appliquer</button></form>"#, k = kind.slug()) } else { String::new() };
    let empty = if rows.is_empty() { r#"<div class="empty-state"><p>Aucun compte concerné.</p></div>"# } else { "" };
    let body = format!(r#"<p class="muted">{advice}</p>
<div class="page-actions"><a class="btn secondary" href="/reports/accounts">← Tous les rapports</a><a class="btn" href="/reports/accounts?kind={k}&amp;days={days}&amp;format=csv">Exporter en CSV</a></div><p></p>
{days_form}{trunc}<div class="card"><div class="card-header"><h2 class="card-title">{n} résultat(s)</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Nom</th><th scope="col">Compte</th><th scope="col">État</th><th scope="col">Dernière connexion</th><th scope="col">Expiration</th><th scope="col">Mot de passe changé</th></tr></thead><tbody>{rows_html}</tbody></table></div>{empty}</div>"#,
        advice = e(kind.advice()), k = kind.slug(), n = rows.len(), trunc = if truncated { TRUNC_NOTE } else { "" });
    layout_at("/reports/accounts", &kind.title(days), csrf, &body)
}

fn pager(base: &str, page: usize, pages: usize) -> String {
    if pages <= 1 { return String::new(); }
    let prev = if page > 1 { format!("<a href=\"{}page={}\">« Précédent</a> ", e(base), page - 1) } else { String::new() };
    let next = if page < pages { format!(" <a href=\"{}page={}\">Suivant »</a>", e(base), page + 1) } else { String::new() };
    format!(r#"<nav class="pager" aria-label="Pagination">{prev}<span>Page {page}/{pages}</span>{next}</nav>"#)
}

const TRUNC_NOTE: &str = "<p class=\"alert\" role=\"status\">Résultats tronqués : la limite de lecture est atteinte, affinez le filtre.</p>";

/// Début d'URL de pagination (`/users?…&`) reprenant tous les critères non vides.
fn users_base(q: &UserSearch) -> String {
    let mut base = String::from("/users?");
    let mut add = |k: &str, v: &str| if !v.is_empty() { base.push_str(&format!("{k}={}&", urlencode(v))); };
    add("filter", &q.text);
    add("state", q.state.as_param());
    add("ou", &q.ou);
    add("group", &q.group);
    base
}

/// Règle de nommage du domaine et domaines disponibles pour l'UPN (formulaire de création, page Modèles).
#[derive(Clone, Debug, Default)]
pub struct NamingView {
    /// Licences Microsoft 365 proposées à la création : (skuId, nom, disponibles). Vide = champ masqué.
    pub licenses: Vec<(String, String, isize)>,
    pub rule: ad_core::naming::NamingRule,
    /// Domaine DNS de l'annuaire en premier, puis suffixes UPN de la forêt.
    pub suffixes: Vec<String>,
}

impl NamingView {
    /// Domaine proposé : celui de la règle s'il existe encore, sinon le domaine de l'annuaire.
    pub fn default_suffix(&self) -> String {
        let r = self.rule.upn_suffix.to_ascii_lowercase();
        if !r.is_empty() && self.suffixes.contains(&r) { r } else { self.suffixes.first().cloned().unwrap_or_default() }
    }
    fn suffix_options(&self) -> String {
        let d = self.default_suffix();
        self.suffixes.iter().map(|x| format!("<option value=\"{v}\"{sel}>@{v}</option>", v = e(x), sel = if *x == d { " selected" } else { "" })).collect()
    }
}

pub fn users_page(csrf:&str, page:&Page<User>, domain:&str, q:&UserSearch, base_dn:&str, can_write:bool, templates:&[ad_core::templates::UserTemplate], ous:&[OrganizationalUnit], naming:&NamingView) -> String {
    let users = &page.items;
    let rows: String = users.iter().map(|u| {
        let (cls, label) = if !u.enabled { ("off", "désactivé") } else if u.locked { ("warn", "verrouillé") } else { ("ok", "actif") };
        let name = if u.display_name.trim().is_empty() { &u.sam_account_name } else { &u.display_name };
        format!(r#"<tr><td data-label="Nom"><a href="/users/detail?dn={dn}">{name}</a><div class="sub">{sam}</div></td><td data-label="E-mail">{mail}</td><td data-label="Emplacement">{loc}</td><td data-label="État"><span class="badge {cls}">{label}</span></td><td data-label="Groupes">{grp}</td></tr>"#,
            dn=e(&urlencode(&u.dn)), name=e(name), sam=e(&u.sam_account_name),
            mail=if u.email.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&u.email) },
            loc=e(&location_of(&u.dn)), grp=group_tags(&u.groups, 3))
    }).collect();
    let filtered = !q.text.trim().is_empty() || !q.is_text_only();
    let empty = if !users.is_empty() { String::new() } else if filtered {
        r#"<div class="empty-state"><p>Aucun compte ne correspond à ces critères.</p><p class="muted"><a href="/users">Effacer les filtres</a> pour revoir tous les comptes.</p></div>"#.to_string()
    } else { r#"<div class="empty-state"><p>Aucun compte dans ce domaine.</p></div>"#.to_string() };
    let trunc = if page.truncated { TRUNC_NOTE } else { "" };
    let base = users_base(q);
    let sel = |v: UserState| if q.state == v { " selected" } else { "" };
    let mut where_first = vec![(String::new(), "Tous les emplacements".to_string())];
    where_first.extend(default_containers(base_dn).into_iter().take(1));
    let filters = format!(r#"<form method="get" action="/users" class="card filters" role="search" aria-label="Filtrer les comptes">
<label>Rechercher<input name="filter" value="{filter}" placeholder="Nom, identifiant ou e-mail"></label>
<label>État<select name="state"><option value=""{s0}>Tous</option><option value="locked"{s1}>Verrouillés</option><option value="disabled"{s2}>Désactivés</option></select></label>
<label>Emplacement<select name="ou">{ou_opts}</select></label>
<label>Membre du groupe<input name="group" value="{group}" placeholder="ex. Direction"></label>
<div class="filter-actions"><button>Filtrer</button>{reset}</div></form>"#,
        filter=e(&q.text), group=e(&q.group), s0=sel(UserState::Any), s1=sel(UserState::Locked), s2=sel(UserState::Disabled),
        ou_opts=ou_options(ous, &where_first, &q.ou),
        reset=if filtered { r#"<a class="btn secondary" href="/users">Effacer</a>"# } else { "" });
    let create = if !can_write { String::new() } else {
        let options: String = templates.iter().map(|t| format!("<option value=\"{}\">{}</option>", e(&t.id), e(&t.name))).collect();
        let tpl = if templates.is_empty() {
            r#"<p class="hint">Astuce : un <a href="/templates">modèle de compte</a> pré-remplit l'emplacement, le service et les groupes.</p>"#.to_string()
        } else { format!(r#"<label>Modèle<select name="template"><option value="">Aucun</option>{options}</select><span class="hint">Applique l'emplacement, le service, la fonction et les groupes du modèle.</span></label>"#) };
        let auto = vec![(String::new(), "Automatique (celui du modèle, sinon Utilisateurs)".to_string())];
        let mut first = auto; first.extend(default_containers(base_dn).into_iter().take(1));
        let rule = &naming.rule;
        let domain_field = if naming.suffixes.len() > 1 {
            format!(r#"<label>Domaine<select name="upn_suffix">{}</select><span class="hint">Partie après @ de l'identifiant de connexion (UPN).</span></label>"#, naming.suffix_options())
        } else { format!(r#"<input type="hidden" name="upn_suffix" value="{}">"#, e(&naming.default_suffix())) };
        format!(r#"<details class="card create"><summary>＋ Créer un compte</summary><form method="post" action="/users/create" data-naming data-login="{lp}" data-display="{dp}" data-domain="{dom}">
<input type="hidden" name="csrf_token" value="{c}">
<div class="form-grid"><fieldset><legend>Identité</legend>
<label>Prénom<input name="given_name" autocomplete="off"></label>
<label>Nom<input name="surname" autocomplete="off"></label>
<label>Nom affiché<input name="display_name" autocomplete="off"><span class="hint">Rempli automatiquement (« {dex} »), modifiable.</span></label>
<label>E-mail<input name="email" type="email" autocomplete="off"></label></fieldset>
<fieldset><legend>Connexion</legend>
<label>Identifiant de connexion<input name="sam" maxlength="20" placeholder="ex. {lex}" autocomplete="off"><span class="hint">Proposé selon la <a href="/templates#nommage">règle de nommage</a> ({lex}), modifiable. 20 caractères max. : lettres, chiffres, point, tiret.</span></label>
{domain_field}<p class="hint" data-upn-preview aria-live="polite"></p>
<label>Mot de passe initial<input name="password" type="password" minlength="12" required autocomplete="new-password"><span class="hint">12 caractères minimum, à communiquer à la personne.</span></label></fieldset>
<fieldset><legend>Rattachement</legend>{tpl}
<label>Emplacement (OU)<select name="target_ou">{where}</select></label>
<label>Mêmes groupes qu'un collègue<input name="copy_from" maxlength="64" placeholder="identifiant, ex. jdupont" autocomplete="off"><span class="hint">Facultatif : le nouveau compte reçoit ses groupes (en plus de ceux du modèle).</span></label>{lic}</fieldset></div>
<button>Créer le compte</button></form></details><script src="/static/naming.js" defer></script>"#, c=e(csrf), tpl=tpl, where=ou_options(ous, &first, ""),
            lp=rule.login.code(), dp=rule.display.code(), lex=rule.login.example(), dex=rule.display.example(), dom=e(&naming.default_suffix()),
            lic=if naming.licenses.is_empty() { String::new() } else {
                format!(r#"<label>Licence Microsoft 365<select name="license"><option value="">Aucune</option>{}</select><span class="hint">Attribuée automatiquement dès que le compte arrive dans Microsoft 365 (synchronisation lancée à la création, 1 à 2 minutes).</span></label>"#,
                    naming.licenses.iter().map(|(id, label, avail)| format!("<option value=\"{}\"{}>{} — {}</option>", e(id), if *avail <= 0 { " disabled" } else { "" }, e(label),
                        if *avail <= 0 { "aucune disponible".to_string() } else { format!("{avail} disponible(s)") })).collect::<String>()) })
    };
    let body=format!(r#"{intro}{filters}{create}{trunc}<div class="card"><div class="card-header"><h2 class="card-title">{total} compte(s){plus}</h2><span class="muted">domaine {domain}</span></div>
<div class="table-wrap"><table><thead><tr><th scope="col">Nom / identifiant</th><th scope="col">E-mail</th><th scope="col">Emplacement</th><th scope="col">État</th><th scope="col">Groupes</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>{pager}"#,
        intro=intro("Les comptes des personnes qui se connectent au domaine. Cliquez sur un nom pour ouvrir sa fiche : mot de passe, groupes, désactivation, départ d'un collaborateur."),
        domain=e(domain), total=page.total, plus=if page.truncated {" au moins"} else {""},
        rows=rows, trunc=trunc, pager=pager(&base, page.page, page.pages()), create=create, empty=empty, filters=filters);
    layout_at("/users", "Utilisateurs", csrf, &body)
}

pub fn user_detail_page(csrf:&str, u:&User, plan:&[String], can_write:bool, can_delete:bool, favorite:bool, ous:&[OrganizationalUnit], base_dn:&str) -> String {
    user_detail_full(csrf, u, plan, can_write, can_delete, favorite, ous, base_dn, None, None, &[])
}

/// Carte « Ajouter à des groupes » : cases à cocher (groupes dont le compte n'est pas déjà membre).
fn groups_card(csrf:&str, u:&User, all:&[Group]) -> String {
    let member = |g: &Group| u.groups.iter().any(|m| m.eq_ignore_ascii_case(&g.name) || m.eq_ignore_ascii_case(&g.dn));
    let mut available: Vec<&Group> = all.iter().filter(|g| !member(g)).collect();
    available.sort_by_key(|g| g.name.to_lowercase());
    let copy = format!(r#"<form method="post" action="/users/groups/copy" class="copy-groups"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Mêmes groupes qu'un collègue<input name="from" required maxlength="64" placeholder="identifiant, ex. jdupont" autocomplete="off"><span class="hint">Ajoute tous ses groupes (les groupes d'administration sont ignorés pour le rôle Opérateur).</span></label><button class="btn secondary">Copier ses groupes</button></form>"#, c=e(csrf), dn=e(&u.dn));
    if available.is_empty() { return format!(r#"<details class="card" id="groupes"><summary>Ajouter à des groupes</summary>{copy}</details>"#); }
    let items: String = available.iter().map(|g| format!(
        r#"<label class="check"><input type="checkbox" name="group" value="{dn}"> <strong>{n}</strong>{d}</label>"#,
        dn=e(&g.dn), n=e(&g.name), d=if g.description.is_empty() { String::new() } else { format!(" <span class=\"muted\">— {}</span>", e(&g.description)) })).collect();
    format!(r#"<details class="card" id="groupes"><summary>Ajouter à des groupes</summary><form method="post" action="/users/groups">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<div class="checklist">{items}</div>
<p class="hint">Cochez un ou plusieurs groupes. Les groupes d'administration (Admins du domaine…) sont réservés au rôle Admin : la demande entière est alors refusée.</p>
<button>Ajouter aux groupes cochés</button></form>{copy}</details>"#, c=e(csrf), dn=e(&u.dn))
}

/// Carte « Renommer » : prénom, nom, nom affiché ; identifiant et e-mail en option.
fn rename_card(csrf:&str, u:&User, p:Option<&ad_core::models::UserProfile>) -> String {
    let (given, surname, upn) = p.map(|p| (p.given_name.as_str(), p.surname.as_str(), p.upn.as_str())).unwrap_or(("", "", ""));
    format!(r#"<details class="card" id="renommer"><summary>Renommer (mariage, erreur de saisie…)</summary><form method="post" action="/users/rename">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<div class="form-grid"><fieldset><legend>Nom</legend>
<label>Prénom<input name="given_name" value="{g}" maxlength="64"></label>
<label>Nom<input name="surname" value="{s}" maxlength="64" required></label>
<label>Nom affiché<input name="display_name" value="" maxlength="64" placeholder="{dn_now}"><span class="hint">Vide : construit selon la règle de nommage du domaine. Le nom de l'objet dans l'annuaire suit le nom affiché.</span></label></fieldset>
<fieldset><legend>Connexion et messagerie (facultatif)</legend>
<label><input type="checkbox" name="change_login" value="1"> Changer aussi l'identifiant de connexion</label>
<label>Nouvel identifiant<input name="sam" maxlength="20" placeholder="{sam}"><span class="hint">Vide : proposé par la règle de nommage à partir du nouveau nom. Actuel : <code>{sam}</code> / <code>{upn}</code>.</span></label>
<label>Nouvelle adresse e-mail<input name="email" type="email" maxlength="254" placeholder="{mail}"><span class="hint">Vide : inchangée.</span></label></fieldset></div>
<p class="hint">Si l'identifiant change, la personne se connecte avec le nouveau dès maintenant ; son compte Microsoft 365 suit à la prochaine synchronisation. Son dossier de base et son profil Windows ne sont pas renommés.</p>
<button>Renommer</button></form></details>"#,
        c=e(csrf), dn=e(&u.dn), g=e(given), s=e(surname), dn_now=e(&u.display_name), sam=e(&u.sam_account_name),
        upn=e(if upn.is_empty() { "—" } else { upn }), mail=e(if u.email.is_empty() { "—" } else { &u.email }))
}

/// Détail d'une licence Microsoft 365 : stock, titulaires et actions.
pub fn m365_license_page(csrf:&str, sku:&ad_core::m365::Sku, holders:&Result<(Vec<ad_core::m365::CloudUser>, bool), String>,
                         candidates:&[(String, String)], can_act:bool) -> String {
    let remove = |u: &ad_core::m365::CloudUser| if !can_act { String::new() } else { format!(
        r#"<form method="post" action="/m365/license" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="sku" value="{s}"><input type="hidden" name="action" value="remove"><input type="hidden" name="user_id" value="{id}"><label><input type="checkbox" name="confirm" value="1" required> confirmer</label><button class="danger">Retirer</button></form>"#,
        c=e(csrf), s=e(&sku.id), id=e(&u.id)) };
    let list = match holders {
        Err(m) => format!("<p class=\"alert\">{}</p>", e(m)),
        Ok((users, _)) if users.is_empty() => "<div class=\"empty-state\"><p>Personne n'a cette licence.</p></div>".to_string(),
        Ok((users, truncated)) => {
            let blocked = users.iter().filter(|u| !u.account_enabled).count();
            let rows: String = users.iter().map(|u| format!(
                r#"<tr><td data-label="Compte"><strong>{n}</strong><div class="sub">{upn}</div></td><td data-label="État">{st}</td><td data-label="Actions"><a class="btn secondary" href="/search?q={q}">Fiche AD</a> {rm}</td></tr>"#,
                n=e(if u.display_name.is_empty() { &u.upn } else { &u.display_name }), upn=e(&u.upn), q=urlencode(u.upn.split('@').next().unwrap_or("")),
                st=if u.account_enabled { "<span class=\"badge ok\">actif</span>" } else { "<span class=\"badge warn\">connexion bloquée</span><div class=\"sub\">licence gaspillée ?</div>" },
                rm=remove(u))).collect();
            format!(r#"{warn}<div class="table-wrap"><table><thead><tr><th scope="col">Compte</th><th scope="col">État</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></div>{t}"#,
                warn=if blocked > 0 { format!("<p class=\"alert\" role=\"status\"><strong>{blocked}</strong> compte(s) à la connexion bloquée gardent cette licence : la retirer libère une place.</p>") } else { String::new() },
                t=if *truncated { "<p class=\"hint\">Liste tronquée (plus de 999 comptes).</p>" } else { "" })
        }
    };
    let add = if !can_act { String::new() } else if sku.available() <= 0 {
        "<div class=\"card\"><h2>Attribuer</h2><p class=\"muted\">Aucune licence disponible : retirez-en une ou achetez-en.</p></div>".to_string()
    } else {
        let opts: String = candidates.iter().map(|(n, u)| format!("<option value=\"{}\">{} ({})</option>", e(u), e(n), e(u))).collect();
        format!(r#"<div class="card"><h2>Attribuer</h2><form method="post" action="/m365/license"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="sku" value="{s}"><input type="hidden" name="action" value="add">
<label>Compte<input name="upn" list="sans-licence" required maxlength="256" placeholder="prenom.nom@domaine.fr" autocomplete="off"><datalist id="sans-licence">{opts}</datalist><span class="hint">Identifiant Microsoft 365 ; la liste propose les comptes actifs sans licence.</span></label>
<button>Attribuer la licence</button></form></div>"#, c=e(csrf), s=e(&sku.id)) };
    layout_at("/m365", &sku.label(), csrf, &format!(r#"<div class="kpis auto"><div class="kpi"><span class="kpi-n">{p}</span><span class="kpi-l">Achetées</span></div><div class="kpi"><span class="kpi-n">{u}</span><span class="kpi-l">Attribuées</span></div><div class="kpi"><span class="kpi-n">{a}</span><span class="kpi-l">Disponibles</span></div></div>
<div class="card"><div class="card-header"><h2 class="card-title">Titulaires</h2><span class="muted"><code>{part}</code></span></div>{list}</div>{add}
<p class="muted">Chaque modification est journalisée. <a href="/m365">← Retour à Microsoft 365</a></p>"#,
        p=sku.purchased, u=sku.consumed, a=sku.available(), part=e(&sku.part_number), list=list, add=add))
}

/// Licences Microsoft 365 d'un compte, pour la fiche utilisateur.
pub enum LicenseView {
    /// Licences demandées à la création, en attente de l'arrivée du compte dans Microsoft 365.
    WithPending(Box<LicenseView>, Vec<ad_core::pending_license::PendingLicense>),
    Error(String),
    NotFound(String),
    Found { user: ad_core::m365::CloudUser, skus: Vec<ad_core::m365::Sku> },
}

/// Carte « Licences Microsoft 365 » : licences du compte (retrait avec confirmation) et ajout d'une licence disponible.
fn license_card(csrf:&str, dn:&str, view:&LicenseView) -> String {
    let (view, pending) = match view { LicenseView::WithPending(v, p) => (v.as_ref(), p.as_slice()), v => (v, &[][..]) };
    let pending_html: String = pending.iter().map(|p| format!("<p class=\"alert\" role=\"status\">⏳ <strong>{}</strong> en attente : attribuée automatiquement dès que le compte arrive dans Microsoft 365 (demandée par {}).{}</p>",
        e(&p.sku_label), e(&p.requested_by),
        if p.last_error.is_empty() { String::new() } else { format!("<br><span class=\"muted\">Dernier essai : {}</span>", e(&p.last_error)) })).collect();
    let body = match view {
        LicenseView::WithPending(..) => String::new(),
        LicenseView::Error(m) => format!("<p class=\"muted\">Lecture impossible : {}</p>", e(m)),
        LicenseView::NotFound(upn) => format!("<p>Aucun compte Microsoft 365 pour <strong>{}</strong>.</p><p class=\"hint\">Le compte n'est peut-être pas encore synchronisé (Entra Connect, jusqu'à 30 min), ou son identifiant diffère dans Microsoft 365.</p>", e(upn)),
        LicenseView::Found { user, skus } => {
            let form = |action: &str, sku: &str, label: &str, danger: bool| format!(
                r#"<form method="post" action="/users/license" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><input type="hidden" name="action" value="{a}"><input type="hidden" name="sku" value="{s}">{cf}<button class="{cls}">{l}</button></form>"#,
                c=e(csrf), dn=e(dn), a=action, s=e(sku), l=e(label), cls=if danger { "danger" } else { "btn" },
                cf=if danger { "<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> confirmer</label>" } else { "" });
            let name_of = |id: &str| skus.iter().find(|s| s.id.eq_ignore_ascii_case(id)).map(|s| s.label()).unwrap_or_else(|| id.to_string());
            let current: String = if user.licenses.is_empty() { "<p class=\"muted\">Aucune licence attribuée.</p>".to_string() } else {
                format!("<ul class=\"plain\">{}</ul>", user.licenses.iter().map(|id| format!("<li><strong>{}</strong> {}</li>", e(&name_of(id)), form("remove", id, "Retirer", true))).collect::<String>()) };
            let options: String = skus.iter().filter(|s| !user.licenses.iter().any(|l| l.eq_ignore_ascii_case(&s.id))).map(|s| {
                let avail = s.available();
                format!("<option value=\"{}\"{}>{} — {}</option>", e(&s.id), if avail <= 0 { " disabled" } else { "" }, e(&s.label()),
                    if avail <= 0 { "aucune disponible".to_string() } else { format!("{avail} disponible(s) sur {}", s.purchased) })
            }).collect();
            let add = if options.is_empty() { String::new() } else {
                format!(r#"<form method="post" action="/users/license"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><input type="hidden" name="action" value="add"><label>Ajouter une licence<select name="sku" required><option value="">— Choisir —</option>{options}</select></label><button>Attribuer</button></form>"#, c=e(csrf), dn=e(dn)) };
            let warn = if user.usage_location.is_empty() { "<p class=\"hint\"><span class=\"badge warn\">pays d'utilisation absent</span> Microsoft refusera l'attribution tant que le pays n'est pas défini (attribut « c » dans l'AD, ex. FR).</p>" } else { "" };
            let state = if user.account_enabled { "" } else { " <span class=\"badge off\">connexion bloquée</span>" };
            format!("<p>Compte <strong>{}</strong>{state}</p>{current}{add}{warn}", e(&user.upn))
        }
    };
    format!(r#"<div class="card" id="licences"><h2>Licences Microsoft 365</h2>{pending_html}{body}<p class="muted">Chaque modification est journalisée. L'effet dans Microsoft 365 (boîte mail, applications) peut prendre quelques minutes.</p></div>"#)
}

/// Jours avant une date RFC 3339 (négatif si passée).
fn days_until(raw: Option<&str>) -> Option<i64> {
    raw.and_then(|r| chrono::DateTime::parse_from_rfc3339(r).ok())
        .map(|d| (d.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_days())
}

/// Cartes « Organisation », « Compte et mot de passe » et « Profil Windows » de la fiche détaillée.
fn profile_cards(p:&ad_core::models::UserProfile, password_never_expires:bool) -> String {
    let v = |s: &str| if s.trim().is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(s) };
    let manager = if p.manager.is_empty() { v("") } else { format!("<a href=\"/users/detail?dn={}\">{}</a>", urlencode(&p.manager), e(&rdn_value(&p.manager))) };
    let pwd_exp = if password_never_expires { "<span class=\"badge warn\">n'expire jamais</span>".to_string() } else {
        match (p.pwd_expires.as_deref(), days_until(p.pwd_expires.as_deref())) {
            (Some(d), Some(n)) if n < 0 => format!("<span class=\"badge bad\">expiré</span> le {}", e(&fmt_date(d))),
            (Some(d), Some(n)) if n <= 14 => format!("{} <span class=\"badge warn\">dans {n} j</span>", e(&fmt_date(d))),
            (Some(d), Some(n)) => format!("{} <span class=\"muted\">(dans {n} j)</span>", e(&fmt_date(d))),
            _ => "<span class=\"muted\">non calculée</span>".to_string(),
        }
    };
    let pwd_set = if p.must_change { "<span class=\"badge warn\">à changer à la prochaine connexion</span>".to_string() }
        else { e(&p.pwd_last_set.as_deref().map(fmt_date).unwrap_or_else(|| "—".into())) };
    let acc_exp = match (p.account_expires.as_deref(), days_until(p.account_expires.as_deref())) {
        (Some(d), Some(n)) if n < 0 => format!("<span class=\"badge bad\">expiré</span> le {}", e(&fmt_date(d))),
        (Some(d), Some(n)) if n <= 30 => format!("{} <span class=\"badge warn\">dans {n} j</span>", e(&fmt_date(d))),
        (Some(d), _) => e(&fmt_date(d)),
        _ => "jamais".to_string(),
    };
    let bad = if p.bad_pwd_count == 0 { "aucun".to_string() } else {
        format!("<span class=\"badge warn\">{}</span>{}", p.bad_pwd_count, p.last_bad_pwd.as_deref().map(|d| format!(" dernier le {}", e(&fmt_date(d)))).unwrap_or_default()) };
    let profile_rows: Vec<(&str, String)> = [("Dossier de base", if p.home_directory.is_empty() { String::new() } else { format!("{} {}", p.home_drive, p.home_directory).trim().to_string() }),
        ("Script de connexion", p.script_path.clone()), ("Profil itinérant", p.profile_path.clone())]
        .into_iter().filter(|(_, x)| !x.trim().is_empty()).collect();
    let profile = if profile_rows.is_empty() { String::new() } else {
        format!("<div class=\"card\"><h2>Profil Windows</h2><dl class=\"props\">{}</dl></div>",
            profile_rows.iter().map(|(k, x)| format!("<dt>{k}</dt><dd><code>{}</code></dd>", e(x))).collect::<String>()) };
    format!(r#"<div class="grid"><div class="card"><h2>Organisation</h2><dl class="props">
<dt>Service</dt><dd>{dep}</dd><dt>Fonction</dt><dd>{title}</dd><dt>Société</dt><dd>{comp}</dd><dt>Responsable</dt><dd>{manager}</dd>
<dt>Téléphone</dt><dd>{phone}</dd><dt>Mobile</dt><dd>{mobile}</dd><dt>Bureau</dt><dd>{office}</dd><dt>Matricule</dt><dd>{emp}</dd><dt>Description</dt><dd>{desc}</dd></dl></div>
<div class="card"><h2>Compte et mot de passe</h2><dl class="props">
<dt>Identifiant de connexion</dt><dd>{upn}</dd><dt>Créé le</dt><dd>{created}</dd><dt>Modifié le</dt><dd>{changed}</dd>
<dt>Mot de passe changé</dt><dd>{pwd_set}</dd><dt>Mot de passe expire</dt><dd>{pwd_exp}</dd><dt>Compte expire</dt><dd>{acc_exp}</dd>
<dt>Connexions</dt><dd>{logons}</dd><dt>Échecs de mot de passe</dt><dd>{bad}</dd></dl></div></div>{profile}"#,
        dep=v(&p.department), title=v(&p.title), comp=v(&p.company), manager=manager, phone=v(&p.phone), mobile=v(&p.mobile),
        office=v(&p.office), emp=v(&p.employee_id), desc=v(&p.description), upn=v(&p.upn),
        created=e(&p.created.as_deref().map(fmt_date).unwrap_or_else(|| "—".into())), changed=e(&p.changed.as_deref().map(fmt_date).unwrap_or_else(|| "—".into())),
        pwd_set=pwd_set, pwd_exp=pwd_exp, acc_exp=acc_exp, logons=p.logon_count, bad=bad, profile=profile)
}

#[allow(clippy::too_many_arguments)]
pub fn user_detail_full(csrf:&str, u:&User, plan:&[String], can_write:bool, can_delete:bool, favorite:bool, ous:&[OrganizationalUnit], base_dn:&str, profile:Option<&ad_core::models::UserProfile>, licenses:Option<&LicenseView>, all_groups:&[Group]) -> String {
    let steps: String = plan.iter().map(|s| format!("<li>{}</li>", e(s))).collect();
    let toggle = if u.enabled {
        format!(r#"<div class="card"><h2>Désactiver le compte</h2><p class="hint">La personne ne peut plus se connecter ; rien n'est supprimé et le compte se réactive à tout moment.</p><form method="post" action="/users/disable">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<button class="danger">Désactiver</button></form></div>"#, c=e(csrf), dn=e(&u.dn))
    } else {
        format!(r#"<div class="card"><h2>Réactiver le compte</h2><p class="hint">Le compte est désactivé : la personne ne peut pas se connecter.</p><form method="post" action="/users/enable">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<button>Réactiver</button></form></div>"#, c=e(csrf), dn=e(&u.dn))
    };
    // Cible de départ : l'OU « Anciens » si elle existe, sinon un choix explicite (jamais une OU devinée).
    let anciens = ous.iter().find(|o| o.name.eq_ignore_ascii_case("Anciens")).map(|o| o.dn.clone()).unwrap_or_default();
    let mut off_first = Vec::new();
    if anciens.is_empty() { off_first.push((String::new(), "— Choisir —".to_string())); }
    off_first.extend(default_containers(base_dn).into_iter().take(1));
    let mut move_first = vec![(String::new(), "— Choisir —".to_string())];
    move_first.extend(default_containers(base_dn).into_iter().take(1));
    let move_opts: String = move_options(ous, &move_first, &u.dn);
    let actions = if can_write {
        format!(r#"<div class="grid">{toggle}
<div class="card"><h2>Réinitialiser le mot de passe</h2><form method="post" action="/users/reset">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Nouveau mot de passe<input name="password" type="password" minlength="12" autocomplete="new-password"><span class="hint">Laissez vide pour en générer un, affiché une seule fois.</span></label>
<label>Confirmation<input name="confirm" type="password" autocomplete="new-password"></label>
<label><input type="checkbox" name="must_change" value="1" checked> L'utilisateur le change à sa prochaine connexion</label>
<button class="danger">Réinitialiser</button></form></div></div>
<div class="grid"><div class="card"><h2>Modifier les informations</h2><form method="post" action="/users/edit">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Nom affiché<input name="display_name" value="{dnsp}"></label> <label>Prénom<input name="given_name"></label>
<label>Nom<input name="surname"></label> <label>E-mail<input name="email" type="email" value="{mail}"></label>
<p class="hint">Un champ laissé vide n'est pas modifié.</p>
<button>Enregistrer</button></form></div>
<div class="card"><h2>Déplacer le compte</h2><p class="hint">Emplacement actuel : <strong>{loc}</strong>. Changer d'OU peut changer les stratégies (GPO) appliquées au compte.</p><form method="post" action="/users/move">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Nouvel emplacement<select name="target_ou" required>{move_opts}</select></label>
<button>Déplacer</button></form></div></div>
<div class="card"><h2>Départ d'un collaborateur</h2><p class="hint">À utiliser quand la personne quitte l'entreprise. Étapes appliquées :</p><ol>{steps}</ol>
<p class="muted">Un rapport est enregistré (emplacement et groupes d'origine) ; le départ s'annule depuis les <a href="/users/offboard/reports">rapports de départ</a>, sauf le changement de mot de passe.</p>
<form method="post" action="/users/offboard"><input type="hidden" name="csrf_token" value="{c}">
<input type="hidden" name="dn" value="{dn}"><label>Ranger le compte dans<select name="target_ou" required>{off_opts}</select>{off_hint}</label>
{lic_opt}<button class="danger">Appliquer le départ</button></form></div>{del}"#,
            toggle=toggle, c=e(csrf), dn=e(&u.dn), steps=steps, dnsp=e(&u.display_name), mail=e(&u.email),
            lic_opt=if licenses.is_some() { "<label><input type=\"checkbox\" name=\"remove_licenses\" value=\"1\" checked> Libérer ses licences Microsoft 365 (elles redeviennent disponibles pour un autre compte)</label>" } else { "" },
            loc=e(&location_of(&u.dn)), move_opts=move_opts, off_opts=ou_options(ous, &off_first, &anciens),
            off_hint=if anciens.is_empty() { "<span class=\"hint\">Astuce : créez une OU « Anciens » pour y ranger les comptes des personnes parties ; elle sera proposée par défaut.</span>" } else { "" },
            del=if can_delete { delete_card(csrf, "/users/delete", &u.dn, "Supprimer le compte",
                "Suppression définitive ; préférez « Désactiver » ou « Départ ». Restaurable depuis la corbeille AD seulement si elle est activée.") } else { String::new() })
    } else {
        "<div class=\"card\"><p class=\"muted\">Lecture seule : votre rôle ne permet pas de modifier ce compte.</p></div>".to_string()
    };
    let (bst, bsym) = if !u.enabled { ("off", "désactivé") } else if u.locked { ("warn", "verrouillé") } else { ("ok", "actif") };
    let body=format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2><span class="badge {bst}">{bsym}</span>{fav}</div>
<dl class="props">
<dt>Identifiant</dt><dd>{sam}</dd>
<dt>E-mail</dt><dd>{mail}</dd>
<dt>Emplacement</dt><dd>{loc}</dd>
<dt>Verrouillé</dt><dd>{lock}</dd>
<dt>Mot de passe</dt><dd>{pne}</dd>
<dt>Dernière connexion</dt><dd>{last}</dd>
<dt>Groupes</dt><dd>{grp}</dd>
<dt>Stratégies (GPO)</dt><dd><a href="/gpo/resultant?kind=user&amp;dn={dnu}">Voir les stratégies appliquées</a></dd>
</dl><details class="tech"><summary>Détails techniques</summary><p><code>{dn}</code></p></details></div>{prof}{actions}
<p><a href="/users">← Retour aux utilisateurs</a></p>"#,
        name=e(if u.display_name.trim().is_empty() { &u.sam_account_name } else { &u.display_name }), sam=e(&u.sam_account_name), dn=e(&u.dn),
        mail=if u.email.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&u.email) },
        loc=e(&location_of(&u.dn)), bst=bst, bsym=bsym,
        lock=if u.locked {"<span class=\"badge warn\">oui</span> trop d'essais de mot de passe ; débloquez-le depuis la page <a href=\"/verrouilles\">Comptes verrouillés</a>"} else {"non"},
        pne=if u.password_never_expires {"<span class=\"badge warn\">n'expire jamais</span>"} else {"expire selon la stratégie du domaine"},
        last=e(&u.last_logon.as_deref().map(fmt_date).unwrap_or_else(|| "jamais".into())),
        grp=group_tags(&u.groups, usize::MAX),
        actions=actions, fav=favorite_button(csrf, &u.dn, "user", &u.display_name, favorite), dnu=urlencode(&u.dn), prof=format!("{}{}{}", profile.map(|p| profile_cards(p, u.password_never_expires)).unwrap_or_default(),
            if can_write { format!("{}{}", groups_card(csrf, u, all_groups), rename_card(csrf, u, profile)) } else { String::new() }, licenses.map(|l| license_card(csrf, &u.dn, l)).unwrap_or_default()));
    layout_at("/users", "Fiche utilisateur", csrf, &body)
}

/// Valeur du premier RDN avec sa casse d'origine (`CN=Jean Dupont,OU=…` -> `Jean Dupont`).
fn rdn_value(dn: &str) -> String {
    let rdn = ad_core::offboarding::rdn_of(dn);
    rdn.split_once('=').map(|(_, v)| v.replace("\\,", ",")).unwrap_or_else(|| rdn.to_string())
}

/// Découpe un DN en RDN ; une virgule échappée (`\,`) ne coupe pas.
fn dn_parts(dn: &str) -> Vec<String> {
    let (mut out, mut cur, mut esc) = (Vec::new(), String::new(), false);
    for ch in dn.chars() {
        if esc { cur.push(ch); esc = false; continue; }
        match ch {
            '\\' => { cur.push(ch); esc = true; }
            ',' => { if !cur.trim().is_empty() { out.push(cur.trim().to_string()); } cur.clear(); }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

/// Chemin lisible d'un conteneur, du haut vers le bas (`OU=Paris,OU=Compta,DC=…` -> `Compta › Paris`) ;
/// vide pour la racine du domaine.
pub fn container_path(dn: &str) -> String {
    let names: Vec<String> = dn_parts(dn).iter().filter(|p| !p.to_ascii_uppercase().starts_with("DC="))
        .map(|p| p.split_once('=').map(|(_, v)| v.replace("\\,", ",")).unwrap_or_else(|| p.clone())).collect();
    names.into_iter().rev().collect::<Vec<_>>().join(" › ")
}

/// Emplacement lisible d'un objet (son conteneur parent).
fn location_of(dn: &str) -> String {
    let parts = dn_parts(dn);
    let p = container_path(&parts.get(1..).unwrap_or(&[]).join(","));
    if p.is_empty() { "Racine du domaine".into() } else { p }
}

/// Profondeur d'une OU sous la racine du domaine (0 = directement sous le domaine).
fn ou_depth(dn: &str) -> usize {
    dn_parts(dn).iter().filter(|p| !p.to_ascii_uppercase().starts_with("DC=")).count().saturating_sub(1)
}

/// Conteneurs par défaut créés par Windows (non-OU) proposés à côté des OU.
fn default_containers(base_dn: &str) -> Vec<(String, String)> {
    vec![(format!("CN=Users,{base_dn}"), "Users (conteneur par défaut)".into()),
         (format!("CN=Computers,{base_dn}"), "Computers (conteneur par défaut)".into())]
}

/// `<option>` des emplacements : `first` puis les OU triées par chemin. Une valeur `selected` absente
/// de la liste (lien ancien, DN saisi) reste proposée pour ne jamais perdre le choix courant.
/// `true` pour l'OU « Domain Controllers » ou un objet qu'elle contient.
pub fn is_dc_ou(dn: &str) -> bool {
    let u = dn.trim().to_ascii_uppercase();
    u.starts_with("OU=DOMAIN CONTROLLERS,") || u.contains(",OU=DOMAIN CONTROLLERS,")
}

/// Conteneur parent d'un objet (`CN=x,OU=A,DC=…` -> `OU=A,DC=…`), virgules échappées respectées.
fn parent_dn(dn: &str) -> String { dn_parts(dn).into_iter().skip(1).collect::<Vec<_>>().join(",") }

/// Destinations de déplacement : toutes sauf l'emplacement actuel de l'objet (déplacement sans effet).
fn move_options(ous: &[OrganizationalUnit], first: &[(String, String)], object_dn: &str) -> String {
    let here = parent_dn(object_dn);
    let keep = |dn: &str| here.is_empty() || !dn.eq_ignore_ascii_case(&here);
    let first: Vec<(String, String)> = first.iter().filter(|(d, _)| d.is_empty() || keep(d)).cloned().collect();
    let ous: Vec<OrganizationalUnit> = ous.iter().filter(|o| keep(&o.dn)).cloned().collect();
    ou_options(&ous, &first, "")
}

fn ou_options(ous: &[OrganizationalUnit], first: &[(String, String)], selected: &str) -> String {
    let mut items: Vec<(String, String)> = first.to_vec();
    // « Domain Controllers » n'accueille que des contrôleurs : jamais proposé comme destination.
    let mut sorted: Vec<(String, String)> = ous.iter().filter(|o| !is_dc_ou(&o.dn)).map(|o| (o.dn.clone(), container_path(&o.dn))).collect();
    sorted.sort_by_key(|(_, p)| p.to_lowercase());
    items.extend(sorted);
    let sel = selected.trim();
    if !sel.is_empty() && !items.iter().any(|(dn, _)| dn.eq_ignore_ascii_case(sel)) {
        let p = container_path(sel);
        items.push((sel.to_string(), if p.is_empty() { sel.to_string() } else { p }));
    }
    items.iter().map(|(dn, l)| format!("<option value=\"{}\"{}>{}</option>", e(dn),
        if dn.eq_ignore_ascii_case(sel) { " selected" } else { "" }, e(l))).collect()
}

/// Paragraphe d'introduction d'une page (texte statique, HTML autorisé).
fn intro(html: &str) -> String { format!("<p class=\"intro\">{html}</p>") }

/// Groupes en étiquettes cliquables, `max` au plus, puis « +n ».
fn group_tags(groups: &[String], max: usize) -> String {
    if groups.is_empty() { return "<span class=\"muted\">—</span>".into(); }
    let mut s: String = groups.iter().take(max).map(|g| if g.contains('=') {
        format!("<a class=\"tag\" href=\"/groups/detail?dn={}\">{}</a> ", urlencode(g), e(&rdn_value(g)))
    } else { format!("<span class=\"tag\">{}</span> ", e(g)) }).collect();
    if groups.len() > max { s.push_str(&format!("<span class=\"muted\">+{}</span>", groups.len() - max)); }
    s
}

/// Jours écoulés depuis une date RFC 3339 (`None` si absente ou illisible).
fn days_since(raw: Option<&str>) -> Option<i64> {
    raw.and_then(|r| chrono::DateTime::parse_from_rfc3339(r).ok())
        .map(|d| (chrono::Utc::now() - d.with_timezone(&chrono::Utc)).num_days())
}

/// Date AD lisible : RFC 3339 ou temps généralisé LDAP (`20261126101500.0Z`) -> `26/11/2026 10:15 UTC`.
fn fmt_when(raw: Option<&str>) -> String {
    let Some(r) = raw.filter(|r| !r.is_empty()) else { return "—".into() };
    if chrono::DateTime::parse_from_rfc3339(r).is_ok() { return fmt_date(r); }
    match (r.get(0..4), r.get(4..6), r.get(6..8), r.get(8..10), r.get(10..12)) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi)) if r[..12].chars().all(|c| c.is_ascii_digit()) => format!("{d}/{mo}/{y} {h}:{mi} UTC"),
        _ => r.to_string(),
    }
}

/// Seuil d'inactivité (jours) au-delà duquel un ordinateur est signalé.
const INACTIVE_DAYS: i64 = 90;

/// Bouton ☆/★ favori (formulaire, sans script).
fn favorite_button(csrf:&str, dn:&str, kind:&str, label:&str, on:bool) -> String {
    format!(r#"<form method="post" action="/favorites/toggle" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><input type="hidden" name="kind" value="{k}"><input type="hidden" name="label" value="{l}"><button title="{t}">{i}</button></form>"#,
        c=e(csrf), dn=e(dn), k=e(kind), l=e(label), t=if on {"Retirer des favoris"} else {"Ajouter aux favoris"}, i=if on {"★ Favori"} else {"☆ Favori"})
}

pub fn diagnostic_page(csrf:&str, checks:&[crate::diagnostic::Check]) -> String {
    use crate::diagnostic::Level;
    let count = |l: Level| checks.iter().filter(|c| c.level == l).count();
    let mut sections: Vec<&str> = Vec::new();
    for c in checks { if !sections.contains(&c.section) { sections.push(c.section); } }
    let cards: String = sections.iter().map(|sec| {
        let rows: String = checks.iter().filter(|c| c.section == *sec).map(|c| {
            let (cls, txt) = match c.level { Level::Good => ("ok", "OK"), Level::Info => ("off", "info"), Level::Warn => ("warn", "attention"), Level::Bad => ("bad", "problème") };
            format!("<tr><td data-label=\"État\"><span class=\"badge {cls}\">{txt}</span></td><td data-label=\"Contrôle\">{}</td><td data-label=\"Détail\">{}</td></tr>", e(&c.label), e(&c.detail))
        }).collect();
        format!(r#"<div class="card"><h2>{}</h2><div class="table-wrap"><table><thead><tr><th scope="col">État</th><th scope="col">Contrôle</th><th scope="col">Détail</th></tr></thead><tbody>{rows}</tbody></table></div></div>"#, e(sec))
    }).collect();
    let (bad, warn) = (count(Level::Bad), count(Level::Warn));
    let summary = if bad + warn == 0 { "<p class=\"alert\" role=\"status\">Aucun problème détecté.</p>".to_string() }
        else { format!("<p class=\"alert\" role=\"status\"><strong>{bad}</strong> problème(s), <strong>{warn}</strong> point(s) d'attention.</p>") };
    layout_at("/diagnostic", "Diagnostic", csrf, &format!("{summary}{cards}<p class=\"muted\">Lecture seule ; aucun secret n'est affiché. <a href=\"/diagnostic\">Relancer</a></p>"))
}

/// Journal du service : derniers messages en mémoire (`level` = `error`, `warn` ou `info`).
pub fn logs_page(csrf:&str, lines:&[crate::logbuf::LogLine], level:&str, counts:(usize, usize)) -> String {
    use tracing::Level;
    let tab = |v: &str, label: &str| format!("<a class=\"chip{}\" href=\"/logs?level={v}\">{label}</a>", if v == level { " active" } else { "" });
    let rows: String = lines.iter().map(|l| {
        let (cls, txt) = match l.level { Level::ERROR => ("bad", "erreur"), Level::WARN => ("warn", "attention"), _ => ("off", "info") };
        format!(r#"<tr><td data-label="Date">{when}</td><td data-label="Niveau"><span class="badge {cls}">{txt}</span></td><td data-label="Message">{m}<div class="sub">{t}</div></td></tr>"#,
            when=e(&fmt_when(Some(&l.time))), m=e(&l.message), t=e(&l.target))
    }).collect();
    let table = if lines.is_empty() { "<div class=\"empty-state\"><p>Aucun message à ce niveau depuis le démarrage du service.</p></div>".to_string() } else {
        format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">Date</th><th scope="col">Niveau</th><th scope="col">Message</th></tr></thead><tbody>{rows}</tbody></table></div>"#) };
    layout_at("/logs", "Journal du service", csrf, &format!(r#"{intro}<p>{a} {b} {c}</p>
<div class="card"><div class="card-header"><h2 class="card-title">{n} message(s)</h2><span class="muted">{err} erreur(s) · {warn} avertissement(s) depuis le démarrage</span></div>{table}</div>
<p class="muted">Conservés en mémoire ({cap} derniers messages), effacés au redémarrage du service. Le journal complet reste dans le dossier de journaux du service Windows (WinSW). Les actions des utilisateurs sont dans le <a href="/audit">journal d'audit</a>.</p>"#,
        intro=intro("Les derniers messages techniques du service AD Web : erreurs de connexion à l'annuaire, échecs de mise à jour, problèmes de certificat…"),
        a=tab("error", "Erreurs"), b=tab("warn", "Erreurs et avertissements"), c=tab("info", "Tout"),
        n=lines.len(), err=counts.0, warn=counts.1, cap=crate::logbuf::CAPACITY, table=table))
}

/// Outils de mot de passe : génération et test de robustesse (le mot de passe testé n'est jamais réaffiché).
pub fn password_tools_page(csrf:&str, generated:&[String], len:usize, result:Option<&ad_core::password_strength::Assessment>, policy:Option<&ad_core::models::PasswordPolicy>) -> String {
    let lens: String = [12usize, 16, 20, 24, 32].iter().map(|l| format!("<option value=\"{l}\"{}>{l} caractères</option>", if *l == len { " selected" } else { "" })).collect();
    let list: String = generated.iter().map(|p| format!("<li><code class=\"secret\">{}</code></li>", e(p))).collect();
    let policy_txt = match policy {
        Some(p) => format!("Stratégie du domaine : <strong>{} caractères</strong> au moins{}.", p.min_length, if p.complexity { ", 3 types de caractères (complexité)" } else { ", sans exigence de complexité" }),
        None => "Stratégie du domaine non lue : seule la robustesse est évaluée.".to_string(),
    };
    let verdict = match result {
        None => String::new(),
        Some(a) => {
            let cls = match a.score { 0 | 1 => "bad", 2 => "warn", _ => "ok" };
            let types = ["minuscules", "majuscules", "chiffres", "symboles"].iter().zip(a.classes).map(|(n, on)| format!("<span class=\"badge {}\">{n}</span>", if on { "ok" } else { "off" })).collect::<Vec<_>>().join(" ");
            let issues: String = if a.issues.is_empty() { "<p>Aucun point faible détecté.</p>".to_string() } else {
                format!("<ul>{}</ul>", a.issues.iter().map(|i| format!("<li>{}</li>", e(i))).collect::<String>()) };
            let pol = match a.policy_ok { Some(true) => "<span class=\"badge ok\">conforme à la stratégie du domaine</span>", Some(false) => "<span class=\"badge bad\">non conforme à la stratégie du domaine</span>", None => "" };
            format!(r#"<div class="card" id="resultat"><div class="card-header"><h2 class="card-title">Résultat : {label}</h2><span class="badge {cls}">{score}/4</span></div>
<progress max="4" value="{score}" aria-label="Robustesse">{score}/4</progress>
<p>{len} caractères · {types} · environ {bits} bits {pol}</p>{issues}</div>"#,
                label=e(a.label()), cls=cls, score=a.score, len=a.length, types=types, bits=a.entropy_bits, pol=pol, issues=issues)
        }
    };
    layout_at("/tools/password", "Générateur de mots de passe", csrf, &format!(r#"{intro}<div class="grid">
<div class="card"><h2>Générer</h2><form method="get" action="/tools/password"><label>Longueur<select name="len">{lens}</select></label><button>Générer 5 mots de passe</button></form>
{gen}<p class="hint">Sans caractères ambigus (0/O, 1/l/I). Générés pour vous seul, jamais enregistrés.</p></div>
<div class="card"><h2>Tester un mot de passe</h2><form method="post" action="/tools/password#resultat"><input type="hidden" name="csrf_token" value="{c}">
<label>Mot de passe<input name="password" type="password" autocomplete="off" required maxlength="256"></label><button>Tester</button></form>
<p class="hint">{policy_txt} Le mot de passe testé n'est ni enregistré, ni journalisé, ni réaffiché.</p></div></div>{verdict}"#,
        intro=intro("Créez un mot de passe solide à communiquer à un utilisateur, ou vérifiez qu'un mot de passe respecte la stratégie du domaine."),
        lens=lens, gen=if list.is_empty() { String::new() } else { format!("<ol>{list}</ol>") }, c=e(csrf), policy_txt=policy_txt, verdict=verdict))
}

/// Rôles : groupes AD ajoutés aux rôles Opérateur et Admin, et matrice des droits par rôle.
pub fn roles_page(csrf:&str, map:&ad_core::role_map::RoleMap, error:Option<&str>) -> String {
    use ad_core::models::{Permission, Role};
    let yes = "<span class=\"badge ok\">oui</span>"; let no = "<span class=\"badge off\">non</span>";
    let rows: String = Permission::ALL.iter().map(|p| format!(
        "<tr><td data-label=\"Droit\">{}</td><td data-label=\"Lecture seule\">{}</td><td data-label=\"Opérateur\">{}</td><td data-label=\"Admin\">{}</td></tr>",
        e(p.label()), if Role::ReadOnly.allows(*p) { yes } else { no }, if Role::Operator.allows(*p) { yes } else { no }, if Role::Admin.allows(*p) { yes } else { no })).collect();
    let err = error.map(|m| format!("<p class=\"alert\" role=\"alert\">Réglage enregistré illisible ({}) : seuls les groupes intégrés donnent des droits. Enregistrer remplace le fichier.</p>", e(m))).unwrap_or_default();
    layout_at("/settings/roles", "Rôles et droits", csrf, &format!(r#"{intro}{err}
<form method="post" action="/settings/roles" class="card"><input type="hidden" name="csrf_token" value="{c}"><h2>Groupes qui donnent un rôle</h2>
<div class="form-grid"><label>Rôle Opérateur<textarea name="operator" rows="6" placeholder="Un groupe par ligne, ex. :&#10;Support informatique">{op}</textarea><span class="hint">Gestion courante des comptes : création, mot de passe, déverrouillage, départ.</span></label>
<label>Rôle Admin<textarea name="admin" rows="6" placeholder="Un groupe par ligne">{ad}</textarea><span class="hint">Tous les droits, y compris suppressions, GPO, LAPS, BitLocker et mise à jour.</span></label></div>
<p class="hint">Nom exact du groupe (CN), un par ligne, {max} au plus par rôle. L'appartenance doit être <strong>directe</strong> (les groupes imbriqués ne sont pas suivis). S'applique aux connexions suivantes : une session déjà ouverte garde son rôle jusqu'à la déconnexion.</p>
<button>Enregistrer</button></form>
<div class="card"><h2>Groupes intégrés (toujours actifs)</h2><p><strong>Admin</strong> : Admins du domaine / Domain Admins, Administrateurs de l'entreprise / Enterprise Admins, Administrateurs du schéma / Schema Admins, Administrateurs / Administrators.<br><strong>Opérateur</strong> : Server Operators / Operateurs serveur, IT Support, Helpdesk.<br>Tout autre compte : <strong>lecture seule</strong>.</p>
<p class="muted">Les groupes ajoutés ici ne retirent jamais de droit : le rôle retenu est le plus élevé.</p></div>
<div class="card"><h2>Ce que permet chaque rôle</h2><div class="table-wrap"><table><thead><tr><th scope="col">Droit</th><th scope="col">Lecture seule</th><th scope="col">Opérateur</th><th scope="col">Admin</th></tr></thead><tbody>{rows}</tbody></table></div></div>"#,
        intro=intro("Choisissez quels groupes Active Directory donnent accès aux actions d'AD Web, sans mettre vos techniciens dans « Admins du domaine »."),
        err=err, c=e(csrf), op=e(&map.operator.join("\n")), ad=e(&map.admin.join("\n")), max=ad_core::role_map::MAX_GROUPS, rows=rows))
}

/// Carte de suppression (Admin) : confirmation explicite par case à cocher, sans JavaScript.
fn delete_card(csrf:&str, action:&str, dn:&str, title:&str, note:&str) -> String {
    format!(r#"<div class="card"><h2>{t}</h2><p class="muted">{n}</p><form method="post" action="{a}">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label><input type="checkbox" name="confirm" value="1" required> Je confirme la suppression</label>
<button class="danger">Supprimer</button></form></div>"#, t=e(title), n=e(note), a=e(action), c=e(csrf), dn=e(dn))
}

pub fn groups_page(csrf:&str, groups:&[Group], truncated:bool, can_write:bool, base_dn:&str, ous:&[OrganizationalUnit], q:&str, total:usize) -> String {
    let rows: String = groups.iter().map(|g| format!(r#"<tr><td data-label="Groupe"><a href="/groups/detail?dn={dn}">{name}</a></td><td data-label="Description">{desc}</td><td data-label="Emplacement">{loc}</td><td data-label="Membres">{n}</td></tr>"#,
        dn=urlencode(&g.dn), name=e(&g.name),
        desc=if g.description.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&g.description) },
        loc=e(&location_of(&g.dn)),
        n=if g.member_count == 0 { "<span class=\"muted\">aucun</span>".to_string() } else { g.member_count.to_string() })).collect();
    let empty = if !groups.is_empty() { String::new() } else if !q.trim().is_empty() {
        r#"<div class="empty-state"><p>Aucun groupe ne correspond à cette recherche.</p><p class="muted"><a href="/groups">Effacer la recherche</a></p></div>"#.to_string()
    } else { r#"<div class="empty-state"><p>Aucun groupe dans ce domaine.</p></div>"#.to_string() };
    let create = if can_write {
        let users_cn = format!("CN=Users,{base_dn}");
        format!(r#"<details class="card create"><summary>＋ Créer un groupe</summary><form method="post" action="/groups/create">
<input type="hidden" name="csrf_token" value="{c}"><div class="form-grid"><div>
<label>Nom<input name="name" required maxlength="63" placeholder="ex. Comptabilité"></label>
<label>Description<input name="description" maxlength="256" placeholder="À quoi sert ce groupe ?"></label>
<label>Emplacement (OU)<select name="ou" required>{ous}</select></label></div><div>
<label>Usage<select name="kind"><option value="security">Sécurité : donner des droits</option><option value="distribution">Distribution : liste d'e-mails seulement</option></select>
<span class="hint">« Sécurité » sert aux droits sur les partages, applications et GPO. « Distribution » ne donne aucun droit.</span></label>
<label>Portée<select name="scope"><option value="global">Globale (recommandé)</option><option value="domainlocal">Domaine local</option><option value="universal">Universelle</option></select>
<span class="hint">Gardez « Globale » sauf besoin particulier : multi-domaines (Universelle) ou droits sur une ressource locale (Domaine local).</span></label></div></div>
<button>Créer le groupe</button></form></details>"#, c=e(csrf), ous=ou_options(ous, &default_containers(base_dn)[..1], &users_cn))
    } else { String::new() };
    let count = if q.trim().is_empty() { format!("{} groupe(s)", groups.len()) } else { format!("{} groupe(s) sur {total}", groups.len()) };
    layout_at("/groups", "Groupes", csrf, &format!(r#"{intro}<form method="get" action="/groups" class="card filters" role="search" aria-label="Rechercher un groupe">
<label>Rechercher<input name="q" value="{qv}" placeholder="Nom ou description"></label><div class="filter-actions"><button>Rechercher</button>{reset}</div></form>
{create}{trunc}<div class="card"><div class="card-header"><h2 class="card-title">{count}</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Groupe</th><th scope="col">Description</th><th scope="col">Emplacement</th><th scope="col">Membres</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        intro=intro("Un groupe rassemble des comptes pour leur donner les mêmes droits (un partage, une application…) ou leur écrire en une fois. Ouvrez un groupe pour voir, ajouter ou retirer ses membres."),
        qv=e(q), reset=if q.trim().is_empty() { "" } else { r#"<a class="btn secondary" href="/groups">Effacer</a>"# },
        rows=rows, trunc=if truncated { TRUNC_NOTE } else { "" }, empty=empty, create=create, count=count))
}

pub fn group_detail_page(csrf:&str, g:&ad_core::models::GroupDetail, can_write:bool, favorite:bool, can_delete:bool) -> String {
    let rows: String = g.members.iter().map(|m| {
        let action = if can_write {
            format!(r#"<td data-label="Action"><form method="post" action="/groups/remove" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{g}"><input type="hidden" name="member" value="{m}"><button class="secondary-danger" title="Retire ce membre du groupe (le compte n'est pas supprimé)">Retirer du groupe</button></form></td>"#,
                c=e(csrf), g=e(&g.dn), m=e(m))
        } else { String::new() };
        let is_group = m.to_ascii_uppercase().contains("CN=") && g.nested_groups.iter().any(|n| n.eq_ignore_ascii_case(m));
        let name = if is_group { format!("<a href=\"/groups/detail?dn={}\">{}</a> <span class=\"badge off\">groupe</span>", urlencode(m), e(&rdn_value(m))) }
            else { format!("<a href=\"/users/detail?dn={}\">{}</a>", urlencode(m), e(&rdn_value(m))) };
        format!("<tr><td data-label=\"Membre\">{name}</td><td data-label=\"Emplacement\">{}</td>{action}</tr>", e(&location_of(m)))
    }).collect();
    let empty = if g.members.is_empty() { r#"<div class="empty-state"><p>Ce groupe n'a aucun membre direct.</p></div>"# } else { "" };
    let add = if can_write { format!(r#"<div class="card"><h2>Ajouter un membre</h2><form method="post" action="/groups/add" class="inline-form">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Identifiant du compte ou nom du groupe<input name="member" required placeholder="ex. jdupont"></label>
<button>Ajouter</button></form></div>"#, c=e(csrf), dn=e(&g.dn)) } else { String::new() };
    let del = if can_delete && !g.privileged {
        delete_card(csrf, "/groups/delete", &g.dn, "Supprimer le groupe", "Les comptes membres ne sont pas supprimés : ils perdent seulement les droits donnés par ce groupe.")
    } else { String::new() };
    let glinks = |v: &[String]| if v.is_empty() { "<span class=\"muted\">aucun</span>".to_string() } else {
        v.iter().map(|d| format!("<a class=\"tag\" href=\"/groups/detail?dn={}\">{}</a>", urlencode(d), e(&rdn_value(d)))).collect::<Vec<_>>().join(" ") };
    let edit = if can_write && !g.privileged || can_delete { format!(r#"<div class="card"><h2>Description</h2><form method="post" action="/groups/edit" class="inline-form">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Description<input name="description" value="{d}" maxlength="256"></label><button>Enregistrer</button></form></div>"#,
        c=e(csrf), dn=e(&g.dn), d=e(&g.description)) } else { String::new() };
    let head_action = if can_write { "<th scope=\"col\">Action</th>" } else { "" };
    let body = format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2>{priv}{fav}</div>
<dl class="props"><dt>Description</dt><dd>{desc}</dd><dt>Emplacement</dt><dd>{loc}</dd><dt>Membres directs</dt><dd>{n}</dd>
<dt>Fait partie de</dt><dd>{mof}<div class="hint">Les membres de ce groupe reçoivent aussi les droits de ces groupes.</div></dd><dt>Contient les groupes</dt><dd>{nested}</dd></dl>
<details class="tech"><summary>Détails techniques</summary><p><code>{dn}</code></p></details></div>
{privnote}{add}{trunc}<div class="card"><div class="card-header"><h2 class="card-title">Membres ({n})</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Membre</th><th scope="col">Emplacement</th>{head_action}</tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>{edit}{del}
<p><a href="/groups">← Retour aux groupes</a></p>"#,
        name=e(&g.name), dn=e(&g.dn), loc=e(&location_of(&g.dn)),
        desc=if g.description.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&g.description) }, n=g.members.len(),
        priv=if g.privileged { "<span class=\"badge warn\">groupe à privilèges</span>" } else { "" },
        privnote=if g.privileged { "<p class=\"alert\" role=\"note\">Groupe à privilèges : ses membres administrent tout ou partie du domaine. Gardez-le aussi réduit que possible.</p>" } else { "" },
        trunc=if g.truncated { TRUNC_NOTE } else { "" }, add=add, rows=rows, empty=empty, del=del, head_action=head_action,
        mof=glinks(&g.member_of), nested=glinks(&g.nested_groups), edit=edit,
        fav=favorite_button(csrf, &g.dn, "group", &g.name, favorite));
    layout_at("/groups", "Détail du groupe", csrf, &body)
}

/// Nature d'un ordinateur déduite de son emplacement et de son système.
fn computer_kind(c: &Computer) -> (&'static str, bool) {
    let dn = c.dn.to_ascii_uppercase();
    if c.is_dc || dn.contains("OU=DOMAIN CONTROLLERS,") { ("Contrôleur de domaine", true) }
    else if c.os.to_ascii_lowercase().contains("server") { ("Serveur", false) }
    else if c.os.trim().is_empty() { ("Inconnu", false) }
    else { ("Poste de travail", false) }
}

pub fn computers_page(csrf:&str, computers:&[Computer], truncated:bool, can_write:bool, can_delete:bool, ous:&[OrganizationalUnit], base_dn:&str, q:&str, total:usize) -> String {
    let mut move_first = vec![(String::new(), "— Choisir —".to_string())];
    move_first.extend(default_containers(base_dn).into_iter().skip(1));

    let (mut servers, mut stations, mut stale) = (0, 0, 0);
    let rows: String = computers.iter().map(|c| {
        let (kind, is_dc) = computer_kind(c);
        if is_dc || kind == "Serveur" { servers += 1 } else { stations += 1 }
        let age = days_since(c.last_logon.as_deref());
        let inactive = c.enabled && age.is_none_or(|d| d > INACTIVE_DAYS);
        if inactive { stale += 1 }
        let state = if !c.enabled { "<span class=\"badge off\">désactivé</span>".to_string() }
            else if inactive { format!("<span class=\"badge warn\" title=\"Aucune connexion depuis plus de {INACTIVE_DAYS} jours\">inactif</span>") }
            else { "<span class=\"badge ok\">actif</span>".to_string() };
        let last = match (c.last_logon.as_deref(), age) {
            (Some(d), Some(n)) => format!("{}<div class=\"sub\">il y a {}</div>", e(&fmt_day(Some(d))), if n <= 0 { "moins d'un jour".to_string() } else { format!("{n} j") }),
            _ => "<span class=\"muted\">jamais</span>".to_string(),
        };
        let actions = if !can_write { String::new() } else if is_dc {
            "<td data-label=\"Actions\"><span class=\"muted\" title=\"Les contrôleurs de domaine se gèrent sur le serveur lui-même\">protégé</span></td>".to_string()
        } else {
            let toggle = format!(r#"<form method="post" action="/computers/toggle"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><input type="hidden" name="enable" value="{v}"><p class="hint">{why}</p><button{cls}>{l}</button></form>"#,
                t=e(csrf), dn=e(&c.dn), v=if c.enabled {"0"} else {"1"}, cls=if c.enabled {" class=\"danger\""} else {""},
                l=if c.enabled {"Désactiver"} else {"Réactiver"},
                why=if c.enabled {"Désactiver : la machine ne peut plus ouvrir de session sur le domaine."} else {"Réactiver : la machine peut de nouveau ouvrir une session sur le domaine."});
            let mv = format!(r#"<form method="post" action="/computers/move"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><label>Déplacer vers<select name="target_ou" required>{opts}</select></label><button>Déplacer</button></form>"#,
                t=e(csrf), dn=e(&c.dn), opts=move_options(ous, &move_first, &c.dn));
            let del = if can_delete { format!(r#"<form method="post" action="/computers/delete"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><p class="hint">Supprimer : la machine devra être réintégrée au domaine pour fonctionner.</p><label><input type="checkbox" name="confirm" value="1" required> Je confirme la suppression</label><button class="danger">Supprimer</button></form>"#,
                t=e(csrf), dn=e(&c.dn)) } else { String::new() };
            format!("<td data-label=\"Actions\"><details class=\"row-actions\"><summary>Gérer</summary><div class=\"row-panel\">{toggle}{mv}{del}</div></details></td>")
        };
        format!(r#"<tr><td data-label="Nom"><strong>{name}</strong><div class="sub">{loc} · <a href="/gpo/resultant?kind=computer&amp;dn={cdn}">GPO appliquées</a></div></td><td data-label="Type">{kind}</td><td data-label="Système">{os}</td><td data-label="Dernière connexion">{last}</td><td data-label="État">{state}</td>{actions}</tr>"#,
            name=e(&c.name), loc=e(&location_of(&c.dn)), kind=kind, cdn=urlencode(&c.dn),
            os=if c.os.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&c.os) })
    }).collect();
    let empty = if !computers.is_empty() { String::new() } else if !q.trim().is_empty() {
        r#"<div class="empty-state"><p>Aucun ordinateur ne correspond à cette recherche.</p><p class="muted"><a href="/computers">Effacer la recherche</a></p></div>"#.to_string()
    } else { r#"<div class="empty-state"><p>Aucun ordinateur dans ce domaine.</p></div>"#.to_string() };
    let head_actions = if can_write { "<th scope=\"col\">Actions</th>" } else { "" };
    let count = if q.trim().is_empty() { format!("{} ordinateur(s)", computers.len()) } else { format!("{} ordinateur(s) sur {total}", computers.len()) };
    let summary = format!("{servers} serveur(s) · {stations} poste(s){}", if stale > 0 { format!(" · <a href=\"/reports/accounts?kind=inactive-computers\">{stale} inactif(s) depuis plus de {INACTIVE_DAYS} jours</a>") } else { String::new() });
    layout_at("/computers", "Ordinateurs", csrf, &format!(r#"{intro}<form method="get" action="/computers" class="card filters" role="search" aria-label="Rechercher un ordinateur">
<label>Rechercher<input name="q" value="{qv}" placeholder="Nom ou système (ex. Windows 11)"></label><div class="filter-actions"><button>Rechercher</button>{reset}</div></form>
{trunc}<div class="card"><div class="card-header"><h2 class="card-title">{count}</h2><span class="muted">{summary}</span></div><div class="table-wrap"><table><thead><tr><th scope="col">Nom / emplacement</th><th scope="col">Type</th><th scope="col">Système</th><th scope="col">Dernière connexion</th><th scope="col">État</th>{ha}</tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>
<p class="muted">« Inactif » : aucune connexion au domaine depuis plus de {INACTIVE_DAYS} jours (machine éteinte, perdue ou remplacée ?). La date de connexion peut avoir jusqu'à 14 jours de retard (réplication AD). Les contrôleurs de domaine ne sont jamais modifiables d'ici.</p>"#,
        intro=intro("Les postes et serveurs joints au domaine. Repérez les machines inactives et utilisez « Gérer » pour désactiver, déplacer ou supprimer une machine."),
        qv=e(q), reset=if q.trim().is_empty() { "" } else { r#"<a class="btn secondary" href="/computers">Effacer</a>"# },
        rows=rows, trunc=if truncated { TRUNC_NOTE } else { "" }, empty=empty, ha=head_actions, count=count, summary=summary))
}

pub fn search_page(csrf:&str, query:&str, hits:&[SearchHit]) -> String {
    let rows: String = hits.iter().map(|h| format!("<tr><td data-label=\"Type\"><span class=\"badge off\">{}</span></td><td data-label=\"Nom\">{}</td><td data-label=\"Détail\">{}</td><td data-label=\"Domaine\">{}</td></tr>",
        e(&format!("{:?}", h.kind)), e(&h.label), e(&h.subtitle), e(&h.domain))).collect();
    let empty = if hits.is_empty() && !query.is_empty() { format!(r#"<div class="empty-state"><p>Aucun résultat pour « {q} ».</p><p class="muted">Essayez une partie du nom, un surnom (samAccountName) ou un DN.</p></div>"#, q = e(query)) } else { String::new() };
    layout_at("/search", "Recherche", csrf, &format!(r#"<form method="get" action="/search" class="search"><input name="q" value="{q}" placeholder="Compte, groupe, machine…" aria-label="Recherche"><button>Rechercher</button></form>
<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Type</th><th scope="col">Nom</th><th scope="col">Détail</th><th scope="col">Domaine</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        q=e(query), rows=rows, empty=empty))
}

/// Lectures du domaine actif pour la page Domaines (chacune peut échouer seule).
pub type DomainDetails = (
    std::result::Result<ad_core::forest::ForestSnapshot, String>,
    std::result::Result<Vec<ad_core::models::FsmoRole>, String>,
    std::result::Result<Vec<Computer>, String>,
);

pub fn domains_page(csrf:&str, connected:&[ad_core::models::AuthContext], active:&str, details:Option<&DomainDetails>) -> String {
    let role = |r: ad_core::models::Role| match r { ad_core::models::Role::Admin => "Admin", ad_core::models::Role::Operator => "Opérateur", ad_core::models::Role::ReadOnly => "Lecture seule" };
    let rows: String = connected.iter().map(|c| {
        let is_active = c.domain == active;
        let tls = if c.ssl { "LDAPS" } else if c.start_tls { "StartTLS" } else { "non chiffrée" };
        let actions = format!(r#"{use_}<form method="post" action="/domains/disconnect" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="domain" value="{d}"><button class="btn secondary">Déconnecter</button></form>"#,
            use_=if is_active { String::new() } else { format!(r#"<form method="post" action="/domains/switch" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="domain" value="{d}"><button>Utiliser</button></form> "#, c=e(csrf), d=e(&c.domain)) },
            c=e(csrf), d=e(&c.domain));
        format!(r#"<tr><td data-label="Domaine"><strong>{d}</strong>{act}</td><td data-label="Compte">{u}<div class="sub">{r}</div></td><td data-label="Connexion">{srv}:{port}<div class="sub"><span class="badge {tc}">{tls}</span></div></td><td data-label="Actions">{actions}</td></tr>"#,
            d=e(&c.domain), act=if is_active { " <span class=\"badge ok\">actif</span>" } else { "" }, u=e(&c.username), r=role(c.role),
            srv=e(&c.server), port=c.port, tc=if c.ssl || c.start_tls { "ok" } else { "warn" }, tls=tls, actions=actions)
    }).collect();
    let err_card = |title: &str, msg: &str| format!("<div class=\"card\"><h2>{}</h2><p class=\"muted\">Lecture impossible : {}</p></div>", e(title), e(msg));
    let detail_cards = match details {
        None => String::new(),
        Some((forest, fsmo, dcs)) => {
            let forest_card = match forest {
                Ok(f) => {
                    let li = |v: &[String], empty: &str| if v.is_empty() { format!("<span class=\"muted\">{empty}</span>") } else { format!("<ul>{}</ul>", v.iter().map(|x| format!("<li>{}</li>", e(x))).collect::<String>()) };
                    format!(r#"<div class="card"><h2>Forêt</h2><dl class="props"><dt>Domaines de la forêt</dt><dd>{d}{t}</dd><dt>Niveaux fonctionnels</dt><dd>{l}</dd><dt>Approbations</dt><dd>{tr}</dd></dl></div>"#,
                        d=li(&f.domains, "aucun"), t=if f.truncated { "<p class=\"hint\">Liste tronquée.</p>" } else { "" },
                        l=li(&f.functional_levels, "non lus"), tr=li(&f.trusts, "aucune approbation"))
                }
                Err(m) => err_card("Forêt", m),
            };
            let fsmo_card = match fsmo {
                Ok(roles) => {
                    let servers: Vec<&str> = roles.iter().filter(|r| r.error.is_none()).map(|r| r.server.as_str()).collect();
                    let single = !servers.is_empty() && servers.iter().all(|s| s.eq_ignore_ascii_case(servers[0]));
                    let rows: String = roles.iter().map(|r| format!("<tr><td data-label=\"Rôle\">{}</td><td data-label=\"Titulaire\">{}</td></tr>", e(&r.role),
                        match &r.error { None => format!("<strong>{}</strong><div class=\"sub\">{}</div>", e(&r.server), e(&r.site)), Some(m) => format!("<span class=\"badge warn\">non lu</span> <span class=\"muted\">{}</span>", e(m)) })).collect();
                    format!(r#"<div class="card"><h2>Maîtres d'opérations (FSMO)</h2><div class="table-wrap"><table><thead><tr><th scope="col">Rôle</th><th scope="col">Titulaire</th></tr></thead><tbody>{rows}</tbody></table></div><p class="hint">{note}</p></div>"#,
                        note=if single { "Tous les rôles sont sur le même contrôleur : avant de le retirer ou de le réinstaller, transférez-les (ntdsutil ou Move-ADDirectoryServerOperationMasterRole)." } else { "Rôles répartis sur plusieurs contrôleurs." })
                }
                Err(m) => err_card("Maîtres d'opérations (FSMO)", m),
            };
            let dc_card = match dcs {
                Ok(list) if list.is_empty() => "<div class=\"card\"><h2>Contrôleurs de domaine</h2><p class=\"muted\">Aucun contrôleur trouvé dans la liste des ordinateurs.</p></div>".to_string(),
                Ok(list) => {
                    let rows: String = list.iter().map(|c| format!("<tr><td data-label=\"Nom\"><strong>{}</strong><div class=\"sub\">{}</div></td><td data-label=\"Système\">{}</td><td data-label=\"Dernière connexion\">{}</td></tr>",
                        e(&c.name), e(&location_of(&c.dn)), e(&c.os), e(&fmt_day(c.last_logon.as_deref())))).collect();
                    format!(r#"<div class="card"><h2>Contrôleurs de domaine ({n})</h2><div class="table-wrap"><table><thead><tr><th scope="col">Nom</th><th scope="col">Système</th><th scope="col">Dernière connexion</th></tr></thead><tbody>{rows}</tbody></table></div>{warn}</div>"#,
                        n=list.len(), warn=if list.len() == 1 { "<p class=\"hint\">Un seul contrôleur : s'il tombe, plus personne ne peut ouvrir de session. Un second contrôleur est recommandé.</p>" } else { "" })
                }
                Err(m) => err_card("Contrôleurs de domaine", m),
            };
            format!("<h2 class=\"section\">Domaine actif : {}</h2><div class=\"grid\">{forest_card}{fsmo_card}</div>{dc_card}", e(active))
        }
    };
    let body=format!(r#"{intro}<div class="card"><div class="card-header"><h2 class="card-title">Domaines connectés</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Domaine</th><th scope="col">Compte</th><th scope="col">Connexion</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></div></div>
{detail_cards}
<details class="card"><summary>Connecter un autre compte</summary><form method="post" action="/domains/connect">
<input type="hidden" name="csrf_token" value="{c}">
<p class="hint">Contrôleur et chiffrement fixés par la configuration du service : seul le compte change.</p>
<label>Utilisateur<input name="username" required autocomplete="username"></label>
<label>Mot de passe<input name="password" type="password" required autocomplete="current-password"></label>
<button>Connecter</button></form></details>"#,
        intro=intro("Les domaines ouverts dans cette session, la structure de la forêt et les contrôleurs qui la font tourner."),
        rows=rows, detail_cards=detail_cards, c=e(csrf));
    layout_at("/domains", "Domaines", csrf, &body)
}

pub fn security_page(csrf:&str, r:&ad_core::security_audit::SecurityReport, can_fix:bool) -> String {
    use ad_core::models::Severity;
    let open: Vec<_> = r.findings.iter().filter(|f| f.open()).collect();
    let count = |s: Severity| open.iter().filter(|f| f.severity == s).count();
    let failed: Vec<_> = r.findings.iter().filter(|f| f.error.is_some()).collect();
    let ok: Vec<_> = r.findings.iter().filter(|f| !f.open() && f.error.is_none()).collect();
    let head = format!(r#"<div class="card"><div class="gauge">{g}<div><h2>Audit de sécurité du domaine</h2>
<p class="muted">{n} contrôles · {o} constat(s) ouvert(s) : <strong>{c}</strong> critique(s), <strong>{hi}</strong> élevé(s), <strong>{m}</strong> moyen(s), <strong>{l}</strong> faible(s){nv}.</p>
<p class="muted">Calculé le {date} (cache 5 min). <a href="/security?refresh=1">Relancer l'audit</a></p></div></div></div>"#,
        g = gauge_svg(r.score), n = r.findings.len(), o = open.len(), c = count(Severity::Critical), hi = count(Severity::High),
        m = count(Severity::Medium), l = count(Severity::Low), date = e(&fmt_date(&r.created)),
        nv = if failed.is_empty() { String::new() } else { format!(", {} non vérifié(s)", failed.len()) });
    let cards: String = open.iter().map(|f| {
        let items: String = f.items.iter().map(|it| {
            let act = match (can_fix, f.fix) {
                (true, Some(fix)) => format!(r#"<form method="post" action="/security/fix" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="check" value="{id}"><input type="hidden" name="dn" value="{dn}">{cf}<button{cls}>{l}</button></form>"#,
                    c = e(csrf), id = e(&f.id), dn = e(&it.dn), l = e(fix.label()),
                    cls = if fix.destructive() { " class=\"danger\"" } else { "" },
                    cf = if fix.destructive() { "<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> confirmer</label>" } else { "" }),
                _ => String::new(),
            };
            let link = if it.dn.to_ascii_uppercase().starts_with("CN=") && !it.dn.eq_ignore_ascii_case(&it.label) {
                format!("<a href=\"/users/detail?dn={}\">{}</a>", urlencode(&it.dn), e(&it.label))
            } else { e(&it.label) };
            format!("<tr><td data-label=\"Objet\">{link}</td><td data-label=\"Détail\">{}</td><td data-label=\"Action\">{act}</td></tr>", e(&it.detail))
        }).collect();
        let more = if f.count > f.items.len() { format!("<p class=\"muted\">… et {} autre(s) (liste limitée à {}).</p>", f.count - f.items.len(), f.items.len()) } else { String::new() };
        let bulk = match (can_fix, f.fix) {
            (true, Some(fix)) if f.items.len() > 1 => format!(r#"<form method="post" action="/security/fix" class="bulk"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="check" value="{id}"><input type="hidden" name="all" value="1"><label><input type="checkbox" name="confirm" value="1" required> confirmer pour les {n} objets listés</label><button{cls}>{l} — tous</button></form>"#,
                c = e(csrf), id = e(&f.id), n = f.items.len(), l = e(fix.label()), cls = if fix.destructive() { " class=\"danger\"" } else { "" }),
            _ => String::new(),
        };
        let table = if f.items.is_empty() { String::new() } else {
            format!(r#"<details{open}><summary>{n} objet(s) concerné(s)</summary><div class="table-wrap"><table><thead><tr><th scope="col">Objet</th><th scope="col">Détail</th><th scope="col">Action</th></tr></thead><tbody>{items}</tbody></table></div>{more}{bulk}</details>"#,
                open = if f.items.len() <= 10 { " open" } else { "" }, n = f.count) };
        format!(r#"<div class="card finding" id="{id}"><div class="card-header">{sev}<span class="chip">{cat}</span><h3 class="card-title">{t}</h3><span class="more"><strong>{n}</strong></span></div>
<p><strong>Risque :</strong> {why}</p><p><strong>Correction :</strong> {rem}</p>{table}</div>"#,
            id = e(&f.id), sev = sev_badge(f.severity), cat = e(&f.category), t = e(&f.title), n = f.count, why = e(&f.why), rem = e(&f.remediation))
    }).collect();
    let failed_html = if failed.is_empty() { String::new() } else {
        format!(r#"<div class="card"><h2>Contrôles non vérifiés</h2><ul>{}</ul><p class="muted">Ces contrôles n'ont pas pu s'exécuter : ils ne sont pas comptés comme conformes.</p></div>"#,
            failed.iter().map(|f| format!("<li><strong>{}</strong> : {}</li>", e(&f.title), e(f.error.as_deref().unwrap_or("")))).collect::<String>()) };
    let ok_html = if ok.is_empty() { String::new() } else {
        format!(r#"<details class="card"><summary>{} contrôle(s) conforme(s)</summary><ul class="todo">{}</ul></details>"#, ok.len(),
            ok.iter().map(|f| format!("<li><span class=\"n ok\">✓</span>{} <span class=\"chip\">{}</span></li>", e(&f.title), e(&f.category))).collect::<String>()) };
    let fixes = if can_fix { "" } else { r#"<p class="muted">Les corrections en un clic sont réservées au rôle Admin.</p>"# };
    layout_at("/security", "Sécurité", csrf, &format!("{head}{fixes}{cards}{failed_html}{ok_html}"))
}


/// Données de la carte « Connexion » de `/m365`.
pub struct M365View {
    /// Identifiants en service, secret masqué.
    pub creds: ad_core::m365::M365Credentials,
    pub configured: bool,
    pub can_manage: bool,
    /// Issue du dernier assistant (réussite affichée une fois, échec jusqu'à fermeture).
    pub flow: Option<crate::m365_setup::Stage>,
    /// Nom de l'application qui sera créée dans Entra ID.
    pub app_name: String,
    /// Permission `LicenseAssignment.ReadWrite.All` lue dans le jeton : `None` = non vérifiée.
    pub license_write: Option<bool>,
}

fn m365_action(csrf: &str, action: &str, label: &str, class: &str) -> String {
    format!(r#"<form method="post" action="/m365/connect" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="{a}"><button type="submit"{cls}>{l}</button></form>"#,
        c = e(csrf), a = action, l = e(label), cls = if class.is_empty() { String::new() } else { format!(" class=\"{class}\"") })
}

/// Carte de connexion : bouton « Se connecter », état de la connexion, test, déconnexion.
pub fn m365_connection_card(csrf: &str, v: &M365View) -> String {
    use crate::m365_setup::Stage;
    let outcome = match &v.flow {
        Some(Stage::Done(msg)) => format!("<div class=\"flash ok\" role=\"status\"><span aria-hidden=\"true\">✓</span><span>{}</span></div>", e(msg)),
        Some(Stage::Failed(msg)) => format!("<div class=\"alert error\"><p><strong>La connexion n'a pas abouti</strong> : {}</p>{}</div>",
            e(msg), if v.can_manage { m365_action(csrf, "cancel", "Fermer", "btn secondary") } else { String::new() }),
        _ => String::new(),
    };
    let start = m365_action(csrf, "start", "Se connecter à Microsoft 365", "");
    if !v.configured {
        if !v.can_manage {
            return format!(r#"{outcome}<div class="card"><h2>Microsoft 365 non connecté</h2><p>Un administrateur d'AD Web (rôle Admin) peut connecter le tenant Microsoft 365 depuis cette page.</p></div>"#);
        }
        return format!(r#"{outcome}<div class="card"><h2>Connecter Microsoft 365</h2>
<p>AD Web affiche alors les licences, les boîtes partagées, l'état de la synchronisation et les écarts de comptes entre l'annuaire et Microsoft 365, et permet d'<strong>attribuer ou retirer les licences</strong> depuis la fiche de chaque utilisateur. Aucun autre droit d'écriture sur Microsoft 365.</p>
<p>{start}</p>
<p class="hint">Un code s'affiche : le saisir sur la page Microsoft avec un compte <strong>Administrateur général</strong> du tenant (une seule fois). AD Web crée ensuite l'application « {app} » limitée aux permissions <code>Organization.Read.All</code> et <code>User.Read.All</code>, et génère son secret. Le mot de passe Microsoft n'est jamais saisi ni conservé ici.</p>
{manual}</div>"#, app = e(&v.app_name), manual = m365_manual_form(csrf));
    }
    let c = &v.creds;
    let source = match c.source.as_str() {
        "assistant" => "assistant de connexion", "manuel" => "saisie manuelle", "environnement" => "variables M365_* du service", _ => "—",
    };
    let app = if c.app_name.is_empty() { format!("<code>{}</code>", e(&c.client_id)) } else { format!("{} <span class=\"muted\">(<code>{}</code>)</span>", e(&c.app_name), e(&c.client_id)) };
    let expiry = match c.secret_days_left() {
        Some(d) if d < 0 => "<span class=\"badge bad\">secret expiré : relancer la connexion</span>".to_string(),
        Some(d) if d <= 30 => format!("<span class=\"badge warn\">expire dans {d} jour(s) : renouveler</span>"),
        Some(d) => format!("<span class=\"badge ok\">valide encore {d} jours</span>"),
        None => "<span class=\"muted\">inconnue</span>".to_string(),
    };
    let when = if c.connected_at.is_empty() { String::new() } else {
        format!("<dt>Connecté le</dt><dd><time datetime=\"{t}\">{t}</time>{by}</dd>", t = e(c.connected_at.get(..16).unwrap_or(&c.connected_at)),
            by = if c.connected_by.is_empty() { String::new() } else { format!(" par {}", e(&c.connected_by)) }) };
    let actions = if !v.can_manage { String::new() } else {
        let renew = if c.source == "environnement" { String::new() } else { m365_action(csrf, "start", "Renouveler le secret", "btn secondary") };
        let disconnect = if c.source == "environnement" { "<p class=\"hint\">Connexion définie par les variables M365_* du service : la modifier dans sa configuration, ou utiliser « Se connecter » pour la remplacer.</p>".to_string() } else {
            format!(r#"<details><summary>Déconnecter</summary><form method="post" action="/m365/connect"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="disconnect">
<p class="hint">AD Web oublie les identifiants. L'application reste dans Entra ID : la supprimer là-bas pour révoquer l'accès.</p>
<label><input type="checkbox" name="confirm" value="1" required> confirmer</label> <button type="submit" class="danger">Déconnecter Microsoft 365</button></form></details>"#, c = e(csrf)) };
        let replace = if c.source == "environnement" { format!("<p>{start}</p>{}", m365_manual_form(csrf)) } else { String::new() };
        let lic = match (v.license_write, c.source == "environnement") {
            (Some(true), _) => "<p><span class=\"badge ok\">attribution des licences autorisée</span> <span class=\"muted\">depuis la fiche de chaque utilisateur</span></p>".to_string(),
            (Some(false), true) => "<p><span class=\"badge warn\">attribution des licences non autorisée</span> Ajoutez la permission d'application <code>LicenseAssignment.ReadWrite.All</code> (consentement administrateur) à l'application déclarée dans M365_CLIENT_ID.</p>".to_string(),
            (Some(false), false) => "<p><span class=\"badge warn\">attribution des licences non autorisée</span> Cliquez « Renouveler le secret » avec un compte Administrateur général pour ajouter la permission <code>LicenseAssignment.ReadWrite.All</code>.</p>".to_string(),
            (None, _) => String::new(),
        };
        format!("<p>{} {}</p>{lic}{}{}", m365_action(csrf, "test", "Tester la connexion", ""), renew, replace, disconnect)
    };
    format!(r#"{outcome}<div class="card"><div class="card-header"><h2 class="card-title">Connexion</h2><span class="badge ok">Connecté</span></div>
<dl class="props"><dt>Tenant</dt><dd><code>{tenant}</code></dd><dt>Application</dt><dd>{app}</dd><dt>Configurée par</dt><dd>{source}</dd>{when}<dt>Secret</dt><dd>{expiry}</dd></dl>{actions}</div>"#,
        tenant = e(&c.tenant_id))
}

fn m365_manual_form(csrf: &str) -> String {
    format!(r#"<details id="manuel"><summary>Saisie manuelle (application déjà créée dans Entra ID)</summary>
<ol class="hint"><li>Entra ID → Inscriptions d'applications → Nouvelle inscription (compte de cette organisation uniquement).</li>
<li>Autorisations d'API → Microsoft Graph → <em>Autorisations d'application</em> : <code>Organization.Read.All</code>, <code>User.Read.All</code> et <code>LicenseAssignment.ReadWrite.All</code> (attribution des licences), puis « Accorder un consentement d'administrateur ».</li>
<li>Certificats &amp; secrets → Nouveau secret client : copier sa <strong>valeur</strong>.</li></ol>
<form method="post" action="/m365/connect" autocomplete="off"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="manual">
<label>ID de l'annuaire (tenant)<input name="tenant_id" required maxlength="128" placeholder="00000000-0000-0000-0000-000000000000 ou contoso.onmicrosoft.com" spellcheck="false"></label>
<label>ID d'application (client)<input name="client_id" required maxlength="36" placeholder="00000000-0000-0000-0000-000000000000" spellcheck="false"></label>
<label>Valeur du secret client<input type="password" name="client_secret" required maxlength="256" autocomplete="new-password"></label>
<button type="submit">Vérifier et enregistrer</button></form>
<p class="hint">La connexion est testée avant l'enregistrement. Le secret est conservé sur ce serveur, lisible seulement par le service et les administrateurs, et n'est jamais réaffiché.</p></details>"#, c = e(csrf))
}

/// Assistant en cours : code à saisir chez Microsoft, puis avancement (rafraîchissement automatique).
pub fn m365_flow_page(csrf: &str, stage: &crate::m365_setup::Stage, can_manage: bool) -> String {
    use crate::m365_setup::{STEPS, Stage, step_index};
    let current = step_index(stage);
    let head = match stage {
        Stage::Waiting { user_code, uri } => format!(r#"<div class="card"><h2>Validez la connexion chez Microsoft</h2><ol>
<li>Ouvrir <a href="{u}" target="_blank" rel="noopener noreferrer"><strong>{u}</strong></a></li>
<li>Saisir le code <strong class="code" style="font-size:1.6em;letter-spacing:.12em;font-family:monospace">{code}</strong></li>
<li>Se connecter avec un compte <strong>Administrateur général</strong> du tenant et accepter les autorisations demandées.</li></ol>
<p class="hint">Les droits demandés servent uniquement à créer l'application AD Web (lecture, et attribution des licences) ; ils ne sont pas conservés. Le code expire au bout de 15 minutes.</p></div>"#,
            u = e(uri), code = e(user_code)),
        Stage::Working(step) => format!("<div class=\"card\"><p>{} en cours…</p></div>", e(step)),
        _ => String::new(),
    };
    let card = progress_card("Connexion à Microsoft 365", None, &STEPS, current, "Cette page se met à jour toute seule.");
    let cancel = if can_manage && matches!(stage, Stage::Waiting { .. }) { format!("<p>{}</p>", m365_action(csrf, "cancel", "Annuler", "btn secondary")) } else { String::new() };
    with_refresh(layout_at("/m365", "Microsoft 365", csrf, &format!("{head}{card}{cancel}")), 4, "/m365")
}

/// Page `/m365` : connexion puis, si connecté, données Graph (organisation, licences, boîtes, UPN).
pub fn m365_page(csrf:&str, conn:&str, data: Option<(&str, &str, &str, &str, &str)>)->String {
    let data = match data {
        None => String::new(),
        Some((org, licenses, mailboxes, upn, unlicensed)) => format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Organisation & synchronisation</h2></div>{org}</div>
<div class="card"><div class="card-header"><h2 class="card-title">Licences</h2></div>{licenses}</div><div class="card"><div class="card-header"><h2 class="card-title">Boîtes partagées</h2></div>{mailboxes}</div>
{unlicensed}<div class="card"><div class="card-header"><h2 class="card-title">Rapprochement AD / Microsoft 365</h2></div>{upn}</div>"#),
    };
    layout_at("/m365", "Microsoft 365", csrf, &format!("{conn}{data}"))
}

pub fn audit_page(csrf:&str, page:&ad_core::audit::AuditPage, event:&str) -> String {
    let field = |v: &Value, k: &str| e(v.get(k).and_then(Value::as_str).unwrap_or("")).to_string();
    let rows: String = page.entries.iter().map(|v| {
        let ok = match v.get("ok").and_then(Value::as_bool) { Some(true) => "ok", Some(false) => "échec", None => "" };
        format!("<tr><td data-label=\"Date\"><time datetime=\"{ts}\">{ts}</time></td><td data-label=\"Événement\"><code>{ev}</code></td><td data-label=\"Acteur\">{actor}</td><td data-label=\"Domaine\">{dom}</td><td data-label=\"IP\">{ip}</td><td data-label=\"Résultat\">{ok}</td><td data-label=\"Détail\">{detail}</td></tr>",
            ts=field(v, "ts"), ev=field(v, "event"), actor=field(v, "actor"), dom=field(v, "domain"), ip=field(v, "ip"), ok=ok, detail=field(v, "detail"))
    }).collect();
    let empty = if page.entries.is_empty() { r#"<div class="empty-state"><p>Aucun événement d'audit.</p><p class="muted">Les écritures (connexions, déverrouillages, départs) apparaîtront ici.</p></div>"#.to_string() } else { String::new() };
    let base = if event.is_empty() { "/audit?".to_string() } else { format!("/audit?event={}&", urlencode(event)) };
    let body = format!(r#"<form method="get" action="/audit" class="search"><input name="event" value="{ev}" placeholder="Événement (ex. login, user_disable)"><button>Filtrer</button></form>
<p class="muted">{total} événement(s) — journal courant uniquement (les archives tournées ne sont pas parcourues).</p>
<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Date</th><th scope="col">Événement</th><th scope="col">Acteur</th><th scope="col">Domaine</th><th scope="col">IP</th><th scope="col">Résultat</th><th scope="col">Détail</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>{pager}"#,
        ev=e(event), total=page.total, rows=rows, pager=pager(&base, page.page, page.pages()), empty=empty);
    layout_at("/audit", "Audit", csrf, &body)
}

fn step_rows(steps: &[StepRecord]) -> String {
    steps.iter().map(|s| format!("<li>{} <code>{}</code> — {}</li>",
        if s.ok { "✔" } else { "✘" }, e(&s.action), e(&s.detail))).collect()
}

fn undo_form(csrf: &str, r: &OffboardReport) -> String {
    if !r.undoable() { return String::new(); }
    format!(r#"<form method="post" action="/users/offboard/undo" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="report_id" value="{id}"><button class="danger">Annuler le départ</button></form>"#,
        c=e(csrf), id=e(&r.id))
}

/// Résultat d'un départ ou d'une annulation : étapes, statut, bouton d'annulation si possible.
pub fn offboard_report_page(csrf:&str, r:&OffboardReport, can_write:bool) -> String {
    let undo = if r.undo.is_empty() { String::new() } else { format!("<h3>Annulation</h3><ul>{}</ul>", step_rows(&r.undo)) };
    let form = if can_write { undo_form(csrf, r) } else { String::new() };
    let body = format!(r#"<div class="card"><p><strong>{name}</strong> ({sam}) — statut : <strong>{status}</strong></p>
<p>OU d'origine : <code>{ou}</code><br>DN actuel : <code>{cur}</code></p>
<p>Groupes d'origine : {groups}</p><ul>{steps}</ul>{undo}
<p class="muted">Le mot de passe a été remplacé par un secret aléatoire : cette étape n'est pas annulable. Rapport : <code>{id}</code></p>{form}
<p><a href="/users/offboard/reports">Tous les rapports</a></p></div>"#,
        name=e(&r.display_name), sam=e(&r.sam_account_name), status=e(r.status.label()),
        ou=e(&r.original_ou), cur=e(&r.current_dn), groups=e(&r.original_groups.join(", ")),
        steps=step_rows(&r.steps), undo=undo, id=e(&r.id), form=form);
    layout_at("/users", "Rapport de départ", csrf, &body)
}

pub fn offboard_reports_page(csrf:&str, reports:&[OffboardReport]) -> String {
    let rows: String = reports.iter().map(|r| format!(
        "<tr><td data-label=\"Date\">{}</td><td data-label=\"Compte\">{}</td><td data-label=\"Opérateur\">{}</td><td data-label=\"Statut\">{}</td><td data-label=\"Actions\"><a href=\"/users/offboard/report?id={}\">Détail</a> {}</td></tr>",
        e(&r.created), e(&r.sam_account_name), e(&r.actor), e(r.status.label()), e(&r.id), undo_form(csrf, r))).collect();
    let empty = if reports.is_empty() { r#"<div class="empty-state"><p>Aucun rapport de départ.</p><p class="muted">Lancez un départ depuis la fiche d'un utilisateur.</p></div>"# } else { "" };
    layout_at("/users", "Rapports de départ", csrf, &format!(r#"<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Date</th><th scope="col">Compte</th><th scope="col">Opérateur</th><th scope="col">Statut</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty))
}

pub fn message_page(csrf:&str, title:&str, message:&str)->String {
    layout(title, csrf, &format!("<div class=\"card\"><p>{}</p><a href=\"/dashboard\">Retour</a></div>", e(message)))
}

pub fn ous_page(csrf:&str, ous:&[OrganizationalUnit], can_manage:bool, base_dn:&str, can_gpo:bool) -> String {
    let mut sorted: Vec<&OrganizationalUnit> = ous.iter().collect();
    sorted.sort_by_key(|o| container_path(&o.dn).to_lowercase());
    let rows: String = sorted.iter().map(|o| {
        let depth = ou_depth(&o.dn).min(5);
        let parent = location_of(&o.dn);
        let inherit = if o.block_inheritance { "<span class=\"badge warn\">héritage bloqué</span><div class=\"sub\">seules ses propres GPO (et les GPO imposées) s'appliquent</div>" }
            else { "<span class=\"badge ok\">héritées</span><div class=\"sub\">reçoit aussi les GPO du niveau supérieur</div>" };
        let mut panel = String::new();
        if can_manage {
            panel.push_str(&format!(r#"<form method="post" action="/ous/edit"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><label>Description<input name="description" value="{d}" maxlength="256"></label><button>Enregistrer</button></form>"#,
                c=e(csrf), dn=e(&o.dn), d=e(&o.description)));
        }
        if can_gpo {
            panel.push_str(&format!(r#"<form method="post" action="/gpo/inheritance"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="target" value="{dn}"><input type="hidden" name="block" value="{v}"><p class="hint">{why}</p><button class="{cls}">{l}</button></form>"#,
                c=e(csrf), dn=e(&o.dn), v=if o.block_inheritance {"0"} else {"1"},
                l=if o.block_inheritance {"Rétablir l'héritage"} else {"Bloquer l'héritage"}, cls=if o.block_inheritance {"btn"} else {"btn secondary"},
                why=if o.block_inheritance {"Rétablir : les GPO liées au domaine et aux OU parentes s'appliqueront de nouveau ici."}
                    else {"Bloquer : les GPO liées plus haut (domaine, OU parentes) ne s'appliqueront plus ici, sauf celles marquées « imposée »."}));
        }
        if can_manage {
            panel.push_str(&format!(r#"<form method="post" action="/ous/delete"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><p class="hint">Supprimer : possible seulement si l'OU est vide.</p><label><input type="checkbox" name="confirm" value="1" required> Je confirme la suppression</label><button class="danger">Supprimer l'OU</button></form>"#,
                c=e(csrf), dn=e(&o.dn)));
        }
        let manage = if can_manage || can_gpo {
            format!("<td data-label=\"Actions\"><details class=\"row-actions\"><summary>Gérer</summary><div class=\"row-panel\">{panel}<p class=\"hint\">DN : <code>{}</code></p></div></details></td>", e(&o.dn))
        } else { String::new() };
        format!(r#"<tr><td data-label="Unité"><div class="tree d{depth}"><strong>{name}</strong><div class="sub">dans {parent}</div></div></td><td data-label="Description">{desc}</td><td data-label="Contenu"><a href="/users?ou={u}">Voir les comptes</a></td><td data-label="Stratégies (GPO)">{inherit}<div class="sub"><a href="/gpo/resultant?kind=ou&amp;dn={u}">Stratégies appliquées</a></div></td>{manage}</tr>"#,
            name=e(&o.name), parent=e(&parent), u=urlencode(&o.dn),
            desc=if o.description.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&o.description) })
    }).collect();
    let empty = if ous.is_empty() { r#"<div class="empty-state"><p>Aucune unité d'organisation : tout est rangé dans les conteneurs par défaut.</p></div>"# } else { "" };
    let create = if can_manage { format!(r#"<details class="card create"><summary>＋ Créer une OU</summary><form method="post" action="/ous/create">
<input type="hidden" name="csrf_token" value="{c}"><div class="form-grid"><div>
<label>Nom<input name="name" required maxlength="64" placeholder="ex. Comptabilité"></label>
<label>Description<input name="description" maxlength="256"></label></div><div>
<label>Créer dans<select name="parent" required>{opts}</select><span class="hint">« Racine du domaine » pour une OU de premier niveau.</span></label></div></div>
<button>Créer l'OU</button></form></details>"#, c=e(csrf), opts=ou_options(ous, &[(base_dn.to_string(), "Racine du domaine".to_string())], base_dn)) } else { String::new() };
    let ha = if can_manage || can_gpo { "<th scope=\"col\">Actions</th>" } else { "" };
    layout_at("/ous", "Unités d'organisation", csrf, &format!(r#"{intro}
<details class="card help"><summary>Comprendre l'héritage des stratégies (GPO)</summary>
<p>Une stratégie de groupe (GPO) liée au domaine ou à une OU s'applique aux comptes et ordinateurs qu'elle contient, <strong>et à toutes ses sous-OU</strong> : c'est l'héritage.</p>
<ul><li><span class="badge ok">héritées</span> : l'OU reçoit les GPO de son parent en plus des siennes (cas normal).</li>
<li><span class="badge warn">héritage bloqué</span> : seules les GPO liées directement à l'OU s'appliquent, plus celles marquées « imposée » plus haut.</li></ul>
<p class="muted">Les liens eux-mêmes se gèrent depuis <a href="/gpo">Stratégies (GPO)</a>.</p></details>
{create}<div class="card"><div class="card-header"><h2 class="card-title">{n} unité(s) d'organisation</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Unité</th><th scope="col">Description</th><th scope="col">Contenu</th><th scope="col">Stratégies (GPO)</th>{ha}</tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>
<p class="muted">Seule une OU vide peut être supprimée. Une OU protégée contre la suppression accidentelle doit d'abord être déprotégée dans « Utilisateurs et ordinateurs Active Directory ».</p>"#,
        intro=intro("Les unités d'organisation (OU) sont les dossiers de l'annuaire : elles rangent comptes, groupes et ordinateurs, par service ou par site, et déterminent quelles stratégies (GPO) leur sont appliquées."),
        n=ous.len(), rows=rows, empty=empty, create=create, ha=ha))
}

pub fn password_policy_page(csrf:&str, p:&ad_core::models::PasswordPolicy) -> String { password_policy_page_full(csrf, p, false) }

/// Formulaire de modification (Admin) pré-rempli avec la stratégie actuelle.
fn password_policy_form(csrf:&str, p:&ad_core::models::PasswordPolicy) -> String {
    let v = ad_core::pwd_policy::PolicyEdit::from_policy(p);
    let num = |name: &str, label: &str, value: u32, min: u32, max: u32, hint: &str| format!(
        r#"<label>{label}<input type="number" name="{name}" value="{value}" min="{min}" max="{max}" required><span class="hint">{hint}</span></label>"#);
    format!(r#"<details class="card" id="modifier"><summary>Modifier la stratégie</summary><form method="post" action="/password-policy">
<input type="hidden" name="csrf_token" value="{c}"><div class="form-grid"><fieldset><legend>Mots de passe</legend>{a}{b}{d}{f}
<label><input type="checkbox" name="complexity" value="1"{cx}> Exiger la complexité (3 types de caractères parmi minuscules, majuscules, chiffres, symboles)</label></fieldset>
<fieldset><legend>Verrouillage du compte</legend>{g}{h}{i}</fieldset></div>
<p class="hint">Enregistré dans la GPO « Default Domain Policy » (sauvegardée automatiquement avant la modification, voir <a href="/gpo/backups">Sauvegardes des GPO</a>) et appliqué immédiatement au domaine. Les comptes gardent leur mot de passe actuel : la nouvelle stratégie s'applique au prochain changement.</p>
<label><input type="checkbox" name="confirm" value="1" required> Je confirme : la stratégie s'applique à tous les comptes du domaine</label>
<button class="danger">Enregistrer la stratégie</button></form></details>"#,
        c=e(csrf),
        a=num("min_length", "Longueur minimale", v.min_length, 0, 14, "0 à 14 caractères (12 recommandés). Au-delà, utilisez une stratégie affinée."),
        b=num("history", "Historique", v.history, 0, 24, "Nombre d'anciens mots de passe interdits (24 recommandés)."),
        d=num("max_age_days", "Durée de vie maximale (jours)", v.max_age_days, 0, 999, "0 = n'expire jamais (recommandé avec des mots de passe longs)."),
        f=num("min_age_days", "Durée de vie minimale (jours)", v.min_age_days, 0, 998, "Empêche de revenir aussitôt à l'ancien (1 recommandé)."),
        cx=if v.complexity { " checked" } else { "" },
        g=num("lockout_threshold", "Seuil (tentatives)", v.lockout_threshold, 0, 999, "0 = jamais de verrouillage (déconseillé). 10 recommandé."),
        h=num("lockout_duration_min", "Durée de verrouillage (minutes)", v.lockout_duration_min, 0, 99999, "0 = jusqu'au déverrouillage par un administrateur."),
        i=num("lockout_window_min", "Fenêtre d'observation (minutes)", v.lockout_window_min, 0, 99999, "Durée après laquelle le compteur d'échecs repart à zéro."))
}

pub fn password_policy_page_full(csrf:&str, p:&ad_core::models::PasswordPolicy, can_edit:bool) -> String {
    let opt = |v: Option<u64>, unit: &str, none: &str| v.map(|n| format!("{n} {unit}")).unwrap_or_else(|| none.to_string());
    let findings: String = p.findings().iter().map(|f| format!("<li>{}</li>", e(f))).collect();
    let findings = if findings.is_empty() { "<p class=\"muted\">Aucun écart aux recommandations courantes.</p>".to_string() } else { format!("<ul>{findings}</ul>") };
    let psos: String = p.fine_grained.iter().map(|(n, prec, len)| format!("<tr><td data-label=\"PSO\">{}</td><td data-label=\"Précédence\">{prec}</td><td data-label=\"Longueur min.\">{len}</td></tr>", e(n))).collect();
    let psos = if p.fine_grained.is_empty() { "<p class=\"muted\">Aucune stratégie affinée lisible (absente ou droits insuffisants).</p>".to_string() }
        else { format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">PSO</th><th scope="col">Précédence</th><th scope="col">Longueur min.</th></tr></thead><tbody>{psos}</tbody></table></div>"#) };
    let yn = |b: bool| if b { "oui" } else { "non" };
    let body = format!(r#"<div class="card"><h2>Stratégie du domaine</h2><dl class="props">
<dt>Longueur minimale</dt><dd>{min} caractères</dd><dt>Historique</dt><dd>{hist} mots de passe</dd>
<dt>Durée de vie maximale</dt><dd>{max}</dd><dt>Durée de vie minimale</dt><dd>{mina} jour(s)</dd>
<dt>Complexité</dt><dd>{cx}</dd><dt>Chiffrement réversible</dt><dd>{rev}</dd>
<dt>Seuil de verrouillage</dt><dd>{thr}</dd><dt>Durée de verrouillage</dt><dd>{dur}</dd><dt>Fenêtre d'observation</dt><dd>{win} min</dd>
</dl></div><div class="card"><h2>Constats</h2>{findings}</div><div class="card"><h2>Stratégies affinées (PSO)</h2>{psos}</div>"#,
        min=p.min_length, hist=p.history, max=opt(p.max_age_days, "jours", "jamais"), mina=p.min_age_days,
        cx=yn(p.complexity), rev=yn(p.reversible),
        thr=if p.lockout_threshold == 0 { "aucun".to_string() } else { format!("{} tentatives", p.lockout_threshold) },
        dur=opt(p.lockout_duration_min, "min", "jusqu'au déverrouillage manuel"), win=p.lockout_window_min,
        findings=findings, psos=psos);
    let body = if can_edit { format!("{body}{}", password_policy_form(csrf, p)) } else { body };
    layout_at("/password-policy", "Stratégie de mot de passe", csrf, &body)
}

/// Badge d'état d'une GPO selon ses flags (0 = active, 1/2 = partiellement, 3 = désactivée).
fn gpo_state_badge(flags: i32) -> String {
    let cls = match flags { 0 => "ok", 3 => "off", _ => "warn" };
    format!("<span class=\"badge {cls}\">{}</span>", e(ad_core::gplink::status_label(flags)))
}

pub fn gpos_page(csrf:&str, gpos:&[ad_core::models::Gpo]) -> String {
    let mut sorted: Vec<&ad_core::models::Gpo> = gpos.iter().collect();
    sorted.sort_by_key(|g| g.name.to_lowercase());
    let rows: String = sorted.iter().map(|g| format!(
        r#"<tr><td data-label="Stratégie"><a href="/gpo/detail?guid={guid}">{name}</a></td><td data-label="État">{state}</td><td data-label="Dernière modification">{when}</td></tr>"#,
        guid=urlencode(&g.guid), name=e(&g.name), state=gpo_state_badge(g.flags), when=e(&fmt_when(g.modified.as_deref())))).collect();
    let empty = if gpos.is_empty() { r#"<div class="empty-state"><p>Aucune stratégie de groupe dans ce domaine.</p></div>"# } else { "" };
    let off = gpos.iter().filter(|g| g.flags == 3).count();
    layout_at("/gpo", "Stratégies de groupe (GPO)", csrf, &format!(r#"{intro}<div class="card"><div class="card-header"><h2 class="card-title">{n} stratégie(s)</h2><span class="muted">{off}</span></div><div class="table-wrap"><table><thead><tr><th scope="col">Stratégie</th><th scope="col">État</th><th scope="col">Dernière modification</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>
<p class="muted">Une GPO ne fait effet que si elle est <strong>liée</strong> au domaine ou à une OU. Ouvrez-la pour voir où elle s'applique, la lier ou la désactiver. Le contenu des paramètres se modifie dans la console « Gestion des stratégies de groupe » (GPMC).</p>"#,
        intro=intro("Les stratégies de groupe (GPO) appliquent automatiquement des réglages aux comptes et ordinateurs : mot de passe, fond d'écran, lecteurs réseau, sécurité…"),
        n=gpos.len(), off=if off > 0 { format!("dont {off} désactivée(s)") } else { String::new() }, rows=rows, empty=empty))
}

/// Sauvegardes des GPO (copie SYSVOL + attributs), avec la marche à suivre pour restaurer.
pub fn gpo_backups_page(csrf:&str, list:&[ad_core::gpo_backup::BackupInfo], sysvol_root:Option<&std::path::Path>) -> String {
    let rows: String = list.iter().map(|b| format!(
        r#"<tr><td data-label="Stratégie"><a href="/gpo/detail?guid={gu}">{name}</a><div class="sub">{state}</div></td><td data-label="Date">{when}<div class="sub">par {actor}</div></td><td data-label="Contenu">{files} fichier(s) · {size}</td><td data-label="Emplacement"><code>{id}</code></td>
<td data-label="Actions"><details class="row-actions"><summary>Supprimer</summary><div class="row-panel"><form method="post" action="/gpo/backups/delete"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}"><label><input type="checkbox" name="confirm" value="1" required> Je confirme</label><button class="danger">Supprimer la sauvegarde</button></form></div></details></td></tr>"#,
        gu=urlencode(&b.detail.gpo.guid), name=e(&b.detail.gpo.name), state=gpo_state_badge(b.detail.gpo.flags), when=e(&fmt_when(Some(&b.created))),
        actor=e(&b.actor), files=b.files, size=e(&human_size(b.bytes as usize)), id=e(&b.id), c=e(csrf))).collect();
    let table = if list.is_empty() {
        r#"<div class="empty-state"><p>Aucune sauvegarde pour l'instant.</p><p class="muted">Ouvrez une stratégie depuis la liste des GPO et cliquez sur « Sauvegarder ».</p></div>"#.to_string()
    } else {
        format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">Stratégie</th><th scope="col">Date</th><th scope="col">Contenu</th><th scope="col">Dossier</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></div>"#)
    };
    let source = match sysvol_root {
        Some(p) => format!("dossier SYSVOL local <code>{}</code>", e(&p.display().to_string())),
        None => "chemin réseau SYSVOL de chaque stratégie (<code>\\\\domaine\\SysVol\\…</code>)".to_string(),
    };
    layout_at("/gpo", "Sauvegardes des GPO", csrf, &format!(r#"{intro}<form method="post" action="/gpo/backup-all" class="card"><input type="hidden" name="csrf_token" value="{c}"><p class="hint">Avant une intervention importante (migration, nettoyage), sauvegardez toutes les stratégies d'un coup.</p><button>Sauvegarder toutes les stratégies</button></form>
<div class="card"><div class="card-header"><h2 class="card-title">{n} sauvegarde(s)</h2></div>{table}</div>
<div class="card"><h2>Restaurer une stratégie</h2><ol>
<li>Dans le dossier de données d'AD Web, ouvrez <code>gpo-backups\&lt;dossier&gt;\sysvol</code>.</li>
<li>Recopiez son contenu dans <code>\\&lt;domaine&gt;\SysVol\&lt;domaine&gt;\Policies\{{GUID}}</code> (le GUID est dans <code>gpo.json</code>).</li>
<li>Dans GPMC, modifiez puis refermez la stratégie (ou augmentez <code>Version</code> dans <code>GPT.INI</code>) pour que les postes la relisent.</li>
</ol><p class="muted">La restauration n'est pas faite depuis le navigateur : réécrire SYSVOL sans contrôle de la réplication pourrait propager une stratégie incohérente à tous les postes.</p></div>
<p class="muted">Source : {source}. Les liens et l'état de la stratégie au moment de la sauvegarde sont conservés dans <code>gpo.json</code>.</p>
<p><a href="/gpo">← Retour aux stratégies</a></p>"#,
        intro=intro("Copie des paramètres d'une stratégie de groupe (dossier SYSVOL) avant une modification risquée, pour pouvoir revenir en arrière."),
        n=list.len(), table=table, source=source, c=e(csrf)))
}

/// Résultat d'une sauvegarde de toutes les GPO avec au moins un échec.
pub fn gpo_backup_all_page(csrf:&str, summary:&str, failures:&[(String, String)]) -> String {
    let li: String = failures.iter().map(|(n, r)| format!("<li><strong>{}</strong> : {}</li>", e(n), e(r))).collect();
    layout_at("/gpo", "Sauvegarde incomplète", csrf, &format!(r#"<div class="card"><p class="alert" role="status">{s}.</p><ul>{li}</ul>
<p class="muted">Les autres stratégies sont sauvegardées. Cause fréquente : dossier SYSVOL illisible par le compte du service (voir <a href="/diagnostic">Diagnostic</a>).</p></div>
<p><a href="/gpo/backups">Voir les sauvegardes</a></p>"#, s=e(summary)))
}

/// Stratégies résultantes d'un objet (calcul à partir des liens du domaine et des OU parentes).
pub fn gpo_resultant_page(csrf:&str, dn:&str, chain:&[ad_core::gpo_rsop::ContainerLinks],
                          results:&[(ad_core::gpo_rsop::Side, Vec<ad_core::gpo_rsop::AppliedGpo>)], back:(&str, &str)) -> String {
    let where_ = |d: &str| { let p = container_path(d); if p.is_empty() { "Domaine entier".to_string() } else { p } };
    let steps: String = chain.iter().map(|c| {
        let n = ad_core::gplink::parse(&c.gplink).len();
        format!("<li><strong>{w}</strong> <span class=\"muted\">· {n} lien(s)</span>{b}</li>", w=e(&where_(&c.dn)),
            b=if c.block { " <span class=\"badge warn\">bloque l'héritage</span>" } else { "" })
    }).collect();
    let sections: String = results.iter().map(|(side, list)| {
        let applied: Vec<_> = list.iter().filter(|a| a.excluded.is_none()).collect();
        let skipped: Vec<_> = list.iter().filter(|a| a.excluded.is_some()).collect();
        let notes = |a: &ad_core::gpo_rsop::AppliedGpo| {
            let mut v = Vec::new();
            if a.enforced { v.push("<span class=\"badge warn\">imposée</span>"); }
            if a.security_filtered { v.push("<span class=\"badge off\" title=\"La GPO ne cible que certains groupes : vérifiez l'appartenance avec gpresult\">filtrage de sécurité</span>"); }
            if a.wmi_filter { v.push("<span class=\"badge off\" title=\"Condition WMI évaluée sur le poste, non vérifiée ici\">filtre WMI</span>"); }
            v.join(" ")
        };
        let link = |a: &ad_core::gpo_rsop::AppliedGpo| format!("<a href=\"/gpo/detail?guid={}\">{}</a>", urlencode(&a.guid), e(&a.name));
        let rows: String = applied.iter().map(|a| format!(
            r#"<tr><td data-label="Priorité"><strong>{p}</strong></td><td data-label="Stratégie">{l}</td><td data-label="Liée à">{w}</td><td data-label="Remarques">{n}</td></tr>"#,
            p=a.precedence, l=link(a), w=e(&where_(&a.via)), n=notes(a))).collect();
        let table = if applied.is_empty() { "<div class=\"empty-state\"><p>Aucune stratégie de groupe ne s'applique à cette partie.</p></div>".to_string() } else {
            format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">Priorité</th><th scope="col">Stratégie</th><th scope="col">Liée à</th><th scope="col">Remarques</th></tr></thead><tbody>{rows}</tbody></table></div>"#) };
        let skipped_html = if skipped.is_empty() { String::new() } else {
            let li: String = skipped.iter().map(|a| format!("<li>{l} <span class=\"muted\">({w}) : {r}</span></li>", l=link(a), w=e(&where_(&a.via)),
                r=e(&a.excluded.as_ref().map(|x| { let s = x.label(); match x { ad_core::gpo_rsop::Excluded::BlockedBy(d) => format!("héritage bloqué par {}", where_(d)), _ => s } }).unwrap_or_default()))).collect();
            format!("<details><summary>{} lien(s) écarté(s)</summary><ul>{li}</ul></details>", skipped.len())
        };
        format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{t}</h2><span class="muted">{n} stratégie(s)</span></div>{table}{skipped_html}</div>"#,
            t=e(side.label()), n=applied.len())
    }).collect();
    layout_at("/gpo", "Stratégies appliquées", csrf, &format!(r#"{intro}<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2></div>
<p>Emplacement : <strong>{loc}</strong></p><p class="hint">Conteneurs parcourus, du domaine vers l'objet :</p><ol>{steps}</ol>
<details class="tech"><summary>Détails techniques</summary><p><code>{dn}</code></p></details></div>{sections}
<p class="muted">Priorité 1 = l'emporte en cas de réglages contradictoires. Calcul fait à partir des liens de l'annuaire : les liens de <strong>site</strong>, le filtrage de sécurité par groupe, les filtres WMI et le mode « loopback » ne sont pas évalués. Pour le résultat exact sur un poste, utilisez <code>gpresult /r</code>.</p>
<p><a href="{bu}">{bl}</a></p>"#,
        intro=intro("Quelles stratégies de groupe (GPO) s'appliquent à cet objet, et laquelle l'emporte en cas de conflit."),
        name=e(&rdn_value(dn)), loc=e(&location_of(dn)), steps=steps, dn=e(dn), sections=sections, bu=e(back.0), bl=e(back.1)))
}

/// `targets` : conteneurs proposés pour un nouveau lien (domaine + OU) ; `None` = lecture seule.
pub fn gpo_detail_page(csrf:&str, d:&ad_core::models::GpoDetail, targets:Option<&[(String, String)]>) -> String {
    let guid = &d.gpo.guid;
    let act = |target: &str, action: &str, label: &str, title: &str, danger: bool, confirm: bool| format!(
        r#"<form method="post" action="/gpo/link"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}"><input type="hidden" name="target" value="{t}"><input type="hidden" name="action" value="{a}">{cf}<button title="{ti}"{cls}>{l}</button></form>"#,
        c=e(csrf), g=e(guid), t=e(target), a=e(action), l=e(label), ti=e(title), cls=if danger { " class=\"danger\"" } else { " class=\"btn secondary\"" },
        cf=if confirm { "<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> Je confirme</label>" } else { "" });
    let target_name = |dn: &str| { let p = container_path(dn); if p.is_empty() { "Domaine entier".to_string() } else { p } };
    let links: String = if d.links.is_empty() {
        "<div class=\"empty-state\"><p>Cette stratégie n'est liée nulle part : elle ne s'applique à personne.</p></div>".to_string()
    } else {
        let head_act = if targets.is_some() { "<th scope=\"col\">Actions</th>" } else { "" };
        let rows: String = d.links.iter().map(|l| {
            let actions = if targets.is_some() {
                format!("<td data-label=\"Actions\"><details class=\"row-actions\"><summary>Gérer</summary><div class=\"row-panel\"><div class=\"btn-row\">{}{}{}{}</div>{}</div></details></td>",
                    if l.enabled { act(&l.target_dn, "disable", "Désactiver le lien", "Le lien est conservé mais ne s'applique plus", false, false) } else { act(&l.target_dn, "enable", "Activer le lien", "", false, false) },
                    if l.enforced { act(&l.target_dn, "unenforce", "Ne plus imposer", "Un blocage d'héritage s'appliquera de nouveau", false, false) } else { act(&l.target_dn, "enforce", "Imposer", "S'applique même aux OU qui bloquent l'héritage, et gagne en cas de conflit", false, false) },
                    act(&l.target_dn, "up", "↑ Plus prioritaire", "", false, false), act(&l.target_dn, "down", "↓ Moins prioritaire", "", false, false),
                    act(&l.target_dn, "remove", "Supprimer le lien", "La GPO n'est pas supprimée, seulement détachée de ce conteneur", true, true))
            } else { String::new() };
            format!(r#"<tr><td data-label="Appliquée à"><strong>{name}</strong><div class="sub">{applies}</div></td><td data-label="Lien"><span class="badge {lc}">{ll}</span></td><td data-label="Imposée">{enf}</td>{actions}</tr>"#,
                name=e(&target_name(&l.target_dn)), applies=e(&l.applies_to), lc=if l.enabled {"ok"} else {"off"}, ll=if l.enabled {"actif"} else {"désactivé"},
                enf=if l.enforced {"<span class=\"badge warn\">oui</span>"} else {"non"}, actions=actions)
        }).collect();
        format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">Appliquée à</th><th scope="col">Lien</th><th scope="col">Imposée</th>{head_act}</tr></thead><tbody>{rows}</tbody></table></div>
<p class="hint">« Imposée » : la GPO s'applique même aux OU qui bloquent l'héritage et l'emporte en cas de réglages contradictoires.</p>"#)
    };
    let manage = match targets {
        None => String::new(),
        Some(t) => {
            let linked: Vec<String> = d.links.iter().map(|l| l.target_dn.to_ascii_lowercase()).collect();
            let opts: String = t.iter().filter(|(dn, _)| !linked.contains(&dn.to_ascii_lowercase()))
                .map(|(dn, label)| format!("<option value=\"{}\">{}</option>", e(dn), e(label))).collect();
            let link_form = if opts.is_empty() { "<p class=\"muted\">Déjà liée à tous les conteneurs disponibles.</p>".to_string() } else {
                format!(r#"<form method="post" action="/gpo/link"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}"><input type="hidden" name="action" value="add">
<label>Appliquer aussi à<select name="target">{opts}</select><span class="hint">La stratégie s'appliquera aux comptes et ordinateurs de ce conteneur et de ses sous-OU.</span></label><button>Lier</button></form>"#, c=e(csrf), g=e(guid)) };
            let status_opts: String = (0..=3).map(|f| format!("<option value=\"{f}\"{s}>{l}</option>", s=if f == d.gpo.flags { " selected" } else { "" },
                l=e(ad_core::gplink::status_label(f)))).collect();
            format!(r#"<div class="grid"><div class="card"><h2>Lier à un conteneur</h2>{link_form}</div>
<div class="card"><h2>Activer ou désactiver</h2><form method="post" action="/gpo/status"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}">
<label>État<select name="flags">{status_opts}</select><span class="hint">Désactiver une partie évite de supprimer la GPO pour un essai.</span></label><button>Appliquer</button></form></div></div>
<div class="card"><h2>Sauvegarder</h2><p class="hint">Copie le dossier SYSVOL de la stratégie (ses paramètres) avant une modification dans GPMC.</p><form method="post" action="/gpo/backup"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}"><button class="btn secondary">Sauvegarder maintenant</button></form><p class="muted"><a href="/gpo/backups">Voir les sauvegardes</a></p></div>
<p class="muted">Chaque modification est journalisée. Les paramètres de la stratégie (SYSVOL) se modifient dans la console GPMC.</p>"#,
                link_form=link_form, c=e(csrf), g=e(guid), status_opts=status_opts)
        }
    };
    let part = |on: bool| if on { "<span class=\"badge ok\">appliquée</span>" } else { "<span class=\"badge off\">désactivée</span>" };
    layout_at("/gpo", "Stratégie de groupe", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2>{state}</div>
<dl class="props">
<dt>Dernière modification</dt><dd>{when}</dd>
<dt>Paramètres « ordinateur »</dt><dd>{cc}</dd>
<dt>Paramètres « utilisateur »</dt><dd>{uc}</dd>
</dl><details class="tech"><summary>Détails techniques</summary><dl class="props"><dt>GUID</dt><dd><code>{guid}</code></dd><dt>Chemin SYSVOL</dt><dd><code>{path}</code></dd></dl></details></div>
<div class="card"><div class="card-header"><h2 class="card-title">Où s'applique-t-elle ?</h2></div>{links}</div>{manage}
<p><a href="/gpo">← Retour aux stratégies</a></p>"#,
        name=e(&d.gpo.name), state=gpo_state_badge(d.gpo.flags), guid=e(&d.gpo.guid),
        when=e(&fmt_when(d.gpo.modified.as_deref())), path=e(&d.file_sys_path),
        uc=part(d.user_config_enabled), cc=part(d.computer_config_enabled), links=links, manage=manage))
}

pub fn templates_page(csrf:&str, templates:&[ad_core::templates::UserTemplate], base_dn:&str, editing:Option<&ad_core::templates::UserTemplate>, ous:&[OrganizationalUnit], naming:&NamingView, can_edit_rule:bool) -> String {
    let rows: String = templates.iter().map(|t| {
        let job = [t.department.as_str(), t.title.as_str()].iter().filter(|s| !s.trim().is_empty()).copied().collect::<Vec<_>>().join(" · ");
        format!(r#"<tr><td data-label="Modèle"><strong>{n}</strong><div class="sub">{d}</div></td><td data-label="Emplacement">{ou}</td><td data-label="Service · fonction">{job}</td><td data-label="Groupes ajoutés">{g}</td><td data-label="Actions"><a class="btn secondary" href="/templates?id={idu}">Modifier</a>
<details class="row-actions"><summary>Supprimer</summary><div class="row-panel"><form method="post" action="/templates/delete"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}"><p class="hint">Les comptes déjà créés avec ce modèle ne sont pas modifiés.</p><label><input type="checkbox" name="confirm" value="1" required> Je confirme</label><button class="danger">Supprimer le modèle</button></form></div></details></td></tr>"#,
            id=e(&t.id), idu=urlencode(&t.id), n=e(&t.name), d=e(&t.description), c=e(csrf),
            ou=if t.ou.trim().is_empty() { "<span class=\"muted\">Utilisateurs (par défaut)</span>".to_string() } else { e(&container_path(&t.ou)) },
            job=if job.is_empty() { "<span class=\"muted\">—</span>".to_string() } else { e(&job) },
            g=group_tags(&t.groups, 4))
    }).collect();
    let empty = if templates.is_empty() { r#"<div class="empty-state"><p>Aucun modèle pour l'instant.</p><p class="muted">Créez-en un par profil de poste qui revient souvent (ex. « Comptable », « Commercial », « Stagiaire »).</p></div>"# } else { "" };
    let blank = ad_core::templates::UserTemplate::default();
    let t = editing.unwrap_or(&blank);
    let first = vec![(String::new(), "Par défaut (OU Utilisateurs)".to_string()), default_containers(base_dn)[0].clone()];
    let fields = format!(r#"<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}">
<div class="form-grid"><fieldset><legend>Le modèle</legend>
<label>Nom du modèle<input name="name" value="{n}" required maxlength="64" placeholder="ex. Comptable"></label>
<label>Description<input name="description" value="{d}" maxlength="256" placeholder="Pour qui ? (aide au choix)"></label></fieldset>
<fieldset><legend>Appliqué au nouveau compte</legend>
<label>Emplacement (OU)<select name="ou">{ous}</select></label>
<label>Service<input name="department" value="{dep}" maxlength="64" placeholder="ex. Comptabilité"></label>
<label>Fonction<input name="title" value="{ti}" maxlength="64" placeholder="ex. Assistant comptable"></label>
<label>Description du compte<input name="user_description" value="{ud}" maxlength="256"></label></fieldset>
<fieldset><legend>Groupes</legend><label>Groupes ajoutés au compte<textarea name="groups" rows="5" placeholder="Un groupe par ligne, ex. :&#10;Comptabilité&#10;Partage-Finances">{g}</textarea><span class="hint">Un nom de groupe par ligne.</span></label></fieldset></div>"#,
        c=e(csrf), id=e(&t.id), n=e(&t.name), d=e(&t.description), ous=ou_options(ous, &first, &t.ou),
        dep=e(&t.department), ti=e(&t.title), ud=e(&t.user_description), g=e(&t.groups.join("\n")));
    let form = match editing {
        Some(t) => format!(r#"<div class="card"><h2>Modifier le modèle « {n} »</h2><form method="post" action="/templates/save">{fields}<div class="btn-row"><button>Enregistrer</button><a class="btn secondary" href="/templates">Annuler</a></div></form></div>"#, n=e(&t.name)),
        None => format!(r#"<details class="card create"{open}><summary>＋ Nouveau modèle</summary><form method="post" action="/templates/save">{fields}<button>Créer le modèle</button></form></details>"#,
            open=if templates.is_empty() { " open" } else { "" }),
    };
    let list = format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{n} modèle(s)</h2></div><div class="table-wrap"><table><thead><tr><th scope="col">Modèle</th><th scope="col">Emplacement</th><th scope="col">Service · fonction</th><th scope="col">Groupes ajoutés</th><th scope="col">Actions</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, n=templates.len());
    let body = if editing.is_some() { format!("{form}{list}") } else { format!("{list}{form}") };
    let body = format!("{}{body}", naming_card(csrf, naming, can_edit_rule));
    layout_at("/templates", "Modèles de comptes", csrf, &format!("{}{body}",
        intro("Un modèle pré-remplit la création d'un compte (Utilisateurs → « Créer un compte ») : emplacement, service, fonction et groupes. Idéal pour les arrivées sur un même profil de poste.")))
}

/// Carte « Règle de nommage » (page Modèles) : modifiable par un administrateur, en lecture pour les autres.
fn naming_card(csrf: &str, n: &NamingView, can_edit: bool) -> String {
    use ad_core::naming::{DisplayPattern, LoginPattern};
    let r = &n.rule;
    let summary = format!("Identifiant <code>{}</code> · nom affiché « {} » · domaine <code>@{}</code>",
        e(r.login.example()), e(r.display.example()), e(&n.default_suffix()));
    let body = if !can_edit {
        format!("<p>{summary}</p><p class=\"hint\">Modifiable par un administrateur.</p>")
    } else {
        let lo: String = LoginPattern::ALL.iter().map(|p| format!("<option value=\"{}\"{}>{}</option>", p.code(),
            if *p == r.login { " selected" } else { "" }, e(&format!("{} (Marc Dupont → {})", login_label(*p), p.example())))).collect();
        let dop: String = DisplayPattern::ALL.iter().map(|p| format!("<option value=\"{}\"{}>{}</option>", p.code(),
            if *p == r.display { " selected" } else { "" }, e(p.example()))).collect();
        format!(r#"<p>{summary}</p><form method="post" action="/naming/save"><input type="hidden" name="csrf_token" value="{c}">
<div class="form-grid"><fieldset><legend>Format</legend>
<label>Identifiant de connexion<select name="login">{lo}</select></label>
<label>Nom affiché<select name="display">{dop}</select></label></fieldset>
<fieldset><legend>Domaine</legend><label>Domaine proposé par défaut<select name="upn_suffix">{so}</select><span class="hint">Pour ajouter un domaine (ex. le domaine public de l'entreprise) : suffixes UPN de « Domaines et approbations Active Directory ».</span></label></fieldset></div>
<button>Enregistrer la règle</button></form>
<p class="hint">Appliquée aux comptes créés ensuite, jamais aux comptes existants. Accents, espaces et apostrophes sont retirés de l'identifiant.</p>"#,
            c = e(csrf), so = n.suffix_options())
    };
    format!(r#"<div class="card" id="nommage"><div class="card-header"><h2 class="card-title">Règle de nommage des comptes</h2></div>{body}</div>"#)
}

fn login_label(p: ad_core::naming::LoginPattern) -> &'static str {
    use ad_core::naming::LoginPattern as L;
    match p {
        L::InitialSurname => "Initiale du prénom + nom", L::InitialDotSurname => "Initiale du prénom . nom",
        L::FirstDotSurname => "Prénom . nom", L::FirstSurname => "Prénom + nom",
        L::SurnameInitial => "Nom + initiale du prénom", L::SurnameDotFirst => "Nom . prénom",
    }
}

/// Résultat d'une réinitialisation : un mot de passe **généré** est affiché une seule fois (page `no-store`).
pub fn password_reset_done_page(csrf:&str, sam:&str, generated:Option<&str>, must_change:bool) -> String {
    let secret = match generated {
        Some(p) => format!(r#"<p>Mot de passe généré, à transmettre par un canal sûr. Il ne sera plus affiché et n'est pas journalisé :</p><p><code class="secret">{}</code></p>"#, e(p)),
        None => "<p>Le mot de passe saisi a été appliqué. Il n'est pas journalisé.</p>".to_string(),
    };
    let mc = if must_change { "L'utilisateur devra le changer à sa prochaine connexion." } else { "Aucun changement obligatoire n'a été imposé." };
    layout_at("/users", "Mot de passe réinitialisé", csrf, &format!(r#"<div class="card"><h2>{sam}</h2>{secret}<p class="muted">{mc}</p><a href="/users">Retour aux comptes</a></div>"#,
        sam=e(sam), secret=secret, mc=e(mc)))
}

fn sev_badge(s: ad_core::models::Severity) -> &'static str {
    use ad_core::models::Severity::*;
    match s { Critical => "<span class=\"badge bad\">critique</span>", High => "<span class=\"badge off\">élevée</span>",
              Medium => "<span class=\"badge warn\">moyenne</span>", Low => "<span class=\"badge off\">faible</span>" }
}

pub fn password_audit_page(csrf:&str, history:&[ad_core::password_audit::AuditReport], can_run:bool) -> String {
    let run = if can_run { format!(r#"<div class="card"><h2>Lancer un audit</h2><form method="post" action="/password-audit/run">
<input type="hidden" name="csrf_token" value="{c}"><label>Ancienneté maximale des mots de passe (jours)<input name="days" type="number" min="30" max="3650" value="90"></label>
<button>Lancer</button></form><p class="muted">Lecture seule : filtres LDAP sur les attributs des comptes, aucun mot de passe ni hash n'est lu.</p></div>"#, c=e(csrf)) } else { String::new() };
    let rows: String = history.iter().map(|r| format!(
        r#"<tr><td data-label="Date"><a href="/password-audit/report?id={id}">{d}</a></td><td data-label="Note">{s} / 100</td><td data-label="Constats">{n}</td><td data-label="Par">{a}</td></tr>"#,
        id=e(&r.id), d=e(&fmt_date(&r.created)), s=r.score, n=r.open_findings(), a=e(&r.actor))).collect();
    let empty = if history.is_empty() { r#"<div class="empty-state"><p>Aucun audit enregistré pour ce domaine.</p></div>"# } else { "" };
    layout_at("/password-audit", "Audit des mots de passe", csrf, &format!(r#"{run}<div class="card"><h2>Historique</h2><div class="table-wrap"><table><thead><tr><th scope="col">Date</th><th scope="col">Note</th><th scope="col">Constats ouverts</th><th scope="col">Par</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        run=run, rows=rows, empty=empty))
}

pub fn audit_report_page(csrf:&str, r:&ad_core::password_audit::AuditReport, previous:Option<(&ad_core::password_audit::AuditReport, &[ad_core::password_audit::Delta])>, can_delete:bool) -> String {
    let findings: String = r.findings.iter().map(|f| {
        let accounts = if f.accounts.is_empty() { String::new() } else {
            let more = if f.count > f.accounts.len() { format!(" … (+{})", f.count - f.accounts.len()) } else { String::new() };
            format!("<p><code>{}</code>{}</p>", e(&f.accounts.join(", ")), e(&more)) };
        let status = if f.count == 0 { "<span class=\"badge ok\">conforme ✓</span>".to_string() } else { format!("{} <strong>{}</strong>", sev_badge(f.severity), f.count) };
        format!(r#"<div class="card"><div class="card-header"><h3 class="card-title">{t}</h3>{st}</div>{acc}{rem}</div>"#,
            t=e(&f.title), st=status, acc=accounts,
            rem=if f.count == 0 { String::new() } else { format!("<p class=\"muted\">{}</p>", e(&f.remediation)) })
    }).collect();
    let cmp = match previous {
        None => "<p class=\"muted\">Premier audit : aucune comparaison possible.</p>".to_string(),
        Some((p, deltas)) if deltas.is_empty() => format!("<p class=\"muted\">Aucune évolution depuis l'audit du {} (note {} → {}).</p>", e(&fmt_date(&p.created)), p.score, r.score),
        Some((p, deltas)) => {
            let rows: String = deltas.iter().map(|d| format!("<tr><td data-label=\"Contrôle\">{}</td><td data-label=\"Avant\">{}</td><td data-label=\"Après\">{}</td><td data-label=\"Nouveaux\">{}</td><td data-label=\"Corrigés\">{}</td></tr>",
                e(&d.title), d.before, d.after, e(&d.new_accounts.join(", ")), e(&d.fixed_accounts.join(", ")))).collect();
            format!(r#"<p class="muted">Depuis l'audit du {} : note {} → {}.</p><div class="table-wrap"><table><thead><tr><th scope="col">Contrôle</th><th scope="col">Avant</th><th scope="col">Après</th><th scope="col">Nouveaux</th><th scope="col">Corrigés</th></tr></thead><tbody>{rows}</tbody></table></div>"#,
                e(&fmt_date(&p.created)), p.score, r.score)
        }
    };
    let del = if can_delete { format!(r#"<form method="post" action="/password-audit/delete"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}"><label><input type="checkbox" name="confirm" value="1" required> confirmer</label><button class="danger">Supprimer cet audit</button></form>"#, c=e(csrf), id=e(&r.id)) } else { String::new() };
    let cls = if r.score >= 80 { "ok" } else if r.score >= 50 { "warn" } else { "bad" };
    layout_at("/password-audit", "Rapport d'audit des mots de passe", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Note {score} / 100</h2><span class="badge {cls}">{open} constat(s) ouvert(s)</span></div>
<p class="muted">{date} · {domain} · par {actor} · seuil d'ancienneté {days} j · <a href="/password-audit/export?id={id}&amp;format=csv">CSV</a> · <a href="/password-audit/export?id={id}&amp;format=json">JSON</a></p></div>
<div class="card"><h2>Évolution</h2>{cmp}</div>{findings}{del}<p><a href="/password-audit">← Historique</a></p>"#,
        score=r.score, cls=cls, open=r.open_findings(), date=e(&fmt_date(&r.created)), domain=e(&r.domain), actor=e(&r.actor), days=r.max_age_days,
        id=e(&r.id), cmp=cmp, findings=findings, del=del))
}

/// Date RFC 3339 lisible (`28/11/2026 21:54 UTC`) ; valeur brute si illisible.
fn fmt_date(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw).map(|d| d.with_timezone(&chrono::Utc).format("%d/%m/%Y %H:%M UTC").to_string())
        .unwrap_or_else(|_| raw.to_string())
}

/// `AAAAMMJJ-HHMMSS` -> `JJ/MM/AAAA HH:MM:SS` (nom brut si format inattendu).
fn snapshot_label(n: &str) -> String {
    match (n.get(0..4), n.get(4..6), n.get(6..8), n.get(9..11), n.get(11..13), n.get(13..15)) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) => format!("{d}/{mo}/{y} {h}:{mi}:{se}"),
        _ => n.to_string(),
    }
}

/// Chronologie des photos du domaine.
pub fn history_page(csrf:&str, snaps:&[ad_core::history::SnapshotInfo], busy:bool, auto_daily:bool) -> String {
    let rows: String = snaps.iter().enumerate().map(|(i, s)| {
        let cmp = if i + 1 < snaps.len() { format!(r#"<a href="/history/diff?new={n}">changements depuis la précédente</a>"#, n=e(&s.name)) } else { "<span class=\"muted\">première photo</span>".to_string() };
        let notes = if s.notes > 0 { format!(" <span class=\"badge warn\">{} note(s)</span>", s.notes) } else { String::new() };
        format!(r#"<tr><td data-label="Photo">{c}{notes}</td><td data-label="Par">{by}</td><td data-label="Objets">{u} comptes · {g} groupes · {p} ordinateurs</td><td data-label="Comparer">{cmp}</td></tr>"#,
            c=e(&fmt_date(&s.created)), notes=notes, by=e(&s.by), u=s.users, g=s.groups, p=s.computers, cmp=cmp)
    }).collect();
    let empty = if snaps.is_empty() { r#"<div class="empty-state"><p>Aucune photo du domaine.</p><p class="muted">Prenez une première photo : les suivantes seront comparées à elle.</p></div>"# } else { "" };
    let action = if busy { "<p class=\"alert\" role=\"status\">Photo en cours… rechargez la page dans quelques instants.</p>".to_string() } else {
        format!(r#"<form method="post" action="/history/snapshot"><input type="hidden" name="csrf_token" value="{c}"><button>Prendre une photo maintenant</button></form>"#, c=e(csrf)) };
    let auto = if auto_daily { "Une photo est prise automatiquement à la première visite du jour d'un administrateur." } else { "Photo quotidienne automatique désactivée (AD_HISTORY_AUTO=false)." };
    layout_at("/history", "Journal des changements", csrf, &format!(r#"<div class="card"><p>Une photo enregistre comptes, groupes et membres, ordinateurs, OU, liens et état des GPO. Deux photos comparées montrent ce qui a changé entre elles, y compris hors de cette interface (ADUC, PowerShell…).</p>
<p class="muted">{auto} {max} photos conservées par domaine.</p>{action}</div>
<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Photo</th><th scope="col">Par</th><th scope="col">Contenu</th><th scope="col">Comparer</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        auto=e(auto), max=ad_core::history::MAX_SNAPSHOTS, action=action, rows=rows, empty=empty))
}

pub struct DiffView<'a> {
    pub old: &'a ad_core::history::Snapshot,
    pub new: &'a ad_core::history::Snapshot,
    pub names: &'a [String],
    pub events: &'a [ad_core::history::ChangeEvent],
    pub reverts: &'a std::collections::BTreeMap<String, ad_core::history::RevertRecord>,
    pub can_revert: bool,
}

pub fn history_diff_page(csrf:&str, v:&DiffView) -> String {
    let opt = |sel: &str| v.names.iter().map(|n| format!("<option value=\"{n}\"{s}>{l}</option>",
        n=e(n), l=e(&snapshot_label(n)), s=if n == sel { " selected" } else { "" })).collect::<String>();
    let picker = format!(r#"<form method="get" action="/history/diff" class="search adv"><label>De<select name="old">{o}</select></label><label>À<select name="new">{n}</select></label><button>Comparer</button></form>"#,
        o=opt(&v.old.name), n=opt(&v.new.name));
    let rows: String = v.events.iter().map(|ev| {
        let key = ad_core::history::revert_key(&v.old.name, &v.new.name, &ev.id);
        let action = match (&ev.revert, v.reverts.get(&key)) {
            (_, Some(r)) => format!("<span class=\"badge ok\">annulé par {} le {}</span>", e(&r.by), e(&fmt_date(&r.at))),
            (Some(rv), None) if v.can_revert => format!(r#"<form method="post" action="/history/revert" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="old" value="{o}"><input type="hidden" name="new" value="{n}"><input type="hidden" name="event" value="{id}"><button class="danger">{l}</button></form>"#,
                c=e(csrf), o=e(&v.old.name), n=e(&v.new.name), id=e(&ev.id), l=e(rv.label())),
            _ => String::new(),
        };
        format!(r#"<tr><td data-label="Gravité">{sev}</td><td data-label="Domaine">{sec}</td><td data-label="Changement"><strong>{t}</strong><br><span class="muted">{d}</span></td><td data-label="Action">{a}</td></tr>"#,
            sev=sev_badge(ev.severity), sec=e(ad_core::history::section_label(&ev.section)), t=e(&ev.title), d=e(&ev.detail), a=action)
    }).collect();
    let crit = v.events.iter().filter(|x| x.severity == ad_core::models::Severity::Critical).count();
    let summary = if v.events.is_empty() { "<div class=\"empty-state\"><p>Aucun changement entre ces deux photos.</p></div>".to_string() }
        else { format!("<p>{} changement(s), dont <strong>{crit}</strong> critique(s).</p>", v.events.len()) };
    let notes: String = v.old.data.notes.iter().chain(v.new.data.notes.iter()).map(|n| format!("<li>{}</li>", e(n))).collect();
    let notes = if notes.is_empty() { String::new() } else { format!("<div class=\"card\"><h2>Photos incomplètes</h2><ul>{notes}</ul><p class=\"muted\">Les objets non lus peuvent apparaître à tort comme créés ou supprimés.</p></div>") };
    let note_revert = "<p class=\"muted\">L'annulation est recalculée côté serveur à partir des deux photos et journalisée. Elle applique l'état de la photo de départ ; vérifiez qu'aucun changement plus récent n'a eu lieu.</p>";
    layout_at("/history", "Changements du domaine", csrf, &format!(r#"<div class="card">{picker}<p class="muted">Du {oc} (par {ob}) au {nc} (par {nb}).</p>{summary}{nr}</div>{notes}
<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Gravité</th><th scope="col">Domaine</th><th scope="col">Changement</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div></div>
<p><a href="/history">← Chronologie</a></p>"#,
        picker=picker, oc=e(&fmt_date(&v.old.created)), ob=e(&v.old.by), nc=e(&fmt_date(&v.new.created)), nb=e(&v.new.by), summary=summary,
        nr=if v.events.iter().any(|x| x.revert.is_some()) && v.can_revert { note_revert } else { "" }, notes=notes, rows=rows))
}

pub struct UpdateView<'a> {
    pub current: &'a str,
    pub target: &'a str,
    pub repo: &'a str,
    /// Nombre de clés publiques valides (0 = installation impossible).
    pub signing_keys: usize,
    pub pubkey_set: bool,
    pub release: &'a Result<ad_core::update::ReleaseInfo, String>,
    pub newer: bool,
    /// Releases postérieures à la version installée (notes de chaque version intermédiaire).
    pub newer_releases: &'a [ad_core::update::ReleaseInfo],
    pub check_hours: u64,
    pub state: &'a ad_core::update::UpdateState,
    pub has_previous: bool,
    pub exe: Option<&'a std::path::Path>,
    /// Téléchargement en cours ou terminé depuis le démarrage.
    pub progress: Option<crate::updater::UpdateProgress>,
    /// Cette version vient d'être installée et attend son contrôle de santé.
    pub current_is_pending: bool,
}

/// Ajoute une actualisation automatique (meta refresh : aucun script, compatible CSP).
fn with_refresh(page: String, secs: u32, url: &str) -> String {
    page.replacen("</title>", &format!("</title><meta http-equiv=\"refresh\" content=\"{secs};url={}\">", e(url)), 1)
}

/// Carte d'avancement : barre `<progress>` native, pourcentage, étapes.
fn progress_card(title: &str, value: Option<u8>, steps: &[&str], current: usize, note: &str) -> String {
    let bar = match value {
        Some(v) => format!(r#"<progress class="upd" max="100" value="{v}" aria-label="Avancement {v} %">{v} %</progress><p class="pct">{v} %</p>"#),
        None => r#"<progress class="upd" aria-label="En cours">en cours</progress>"#.to_string(),
    };
    let items: String = steps.iter().enumerate().map(|(i, st)| {
        let (cls, ico) = if i + 1 < current { ("done", "✓") } else if i + 1 == current { ("cur", "●") } else { ("todo", "○") };
        format!(r#"<li class="{cls}"><span aria-hidden="true">{ico}</span> {}</li>"#, e(st))
    }).collect();
    format!(r#"<div class="card progress-card" role="status" aria-live="polite"><h2>{t}</h2>{bar}<ol class="steps">{items}</ol><p class="muted">{n}</p></div>"#,
        t = e(title), n = e(note))
}

/// Données de la page `/setup/https`.
pub struct HttpsView {
    /// Écoute HTTPS en service.
    pub active: bool,
    pub port: u16,
    /// Certificat servi (ou installé, en attente de redémarrage) ; `None` si aucun fichier.
    pub cert: Option<Result<crate::https_setup::CertInfo, String>>,
    pub pending: Option<crate::https_setup::Pending>,
    /// Autorité d'entreprise trouvée dans l'annuaire (`serveur\autorité`).
    pub ca: Option<String>,
    /// Nom proposé pour le certificat.
    pub fqdn: String,
    pub template: String,
    /// Le certificat peut être remplacé sans redémarrage.
    pub hot_reload: bool,
}

pub fn https_page(csrf: &str, v: &HttpsView) -> String {
    let c = e(csrf);
    let state = if v.active { format!("<span class=\"badge ok\">🔒 Actif (port {})</span>", v.port) }
        else { "<span class=\"badge warn\">Inactif : le site est servi en HTTP non chiffré</span>".to_string() };
    let cert_rows = match &v.cert {
        None => "<dt>Certificat</dt><dd class=\"muted\">aucun</dd>".to_string(),
        Some(Err(err)) => format!("<dt>Certificat</dt><dd><span class=\"badge bad\">illisible</span> {}</dd>", e(err)),
        Some(Ok(i)) => {
            let (cls, txt) = if i.days < 0 { ("bad", "expiré".to_string()) }
                else if i.days <= 30 { ("warn", format!("dans {} jour(s) : à renouveler", i.days)) }
                else { ("ok", format!("dans {} jours", i.days)) };
            let names = if i.sans.is_empty() { i.cn.clone() } else { i.sans.join(", ") };
            format!("<dt>Certificat pour</dt><dd>{}</dd><dt>Délivré par</dt><dd>{}</dd><dt>Expire le</dt><dd>{} <span class=\"badge {cls}\">{}</span></dd>",
                e(&names), e(&i.issuer), e(&i.not_after), e(&txt))
        }
    };
    let ca = match &v.ca {
        Some(ca) => format!("<code>{}</code>", e(ca)),
        None => "<span class=\"badge warn\">aucune trouvée</span> <span class=\"hint\">certificat à obtenir à la main, ou auto-signé</span>".to_string(),
    };
    let waiting = if !v.active && matches!(v.cert, Some(Ok(_))) {
        "<div class=\"alert\">Un certificat est installé : HTTPS démarrera au prochain redémarrage du service.</div>"
    } else { "" };
    let expiring = matches!(&v.cert, Some(Ok(i)) if i.days <= 30);
    let (button, explain) = if v.pending.is_some() {
        ("Recommencer la demande", "Abandonne la demande en cours et en soumet une nouvelle à l'autorité.")
    } else if v.active {
        ("Renouveler le certificat", if v.hot_reload {
            "Demande un nouveau certificat à l'autorité de l'annuaire et le met en service immédiatement, sans coupure. L'ancien est conservé en copie de sauvegarde."
        } else { "Demande un nouveau certificat à l'autorité de l'annuaire ; il sera utilisé au prochain redémarrage du service." })
    } else {
        ("Activer HTTPS", "Demande un certificat à l'autorité de l'annuaire, l'installe puis redémarre le service une fois (quelques secondes) : la page s'ouvrira ensuite en https://.")
    };
    let btn_class = if v.active && !expiring && v.pending.is_none() { " class=\"btn secondary\"" } else { "" };
    let main = format!(r#"<div class="card"><h2>État</h2>{waiting}<dl class="props"><dt>HTTPS</dt><dd>{state}</dd>{cert_rows}<dt>Autorité de certification</dt><dd>{ca}</dd></dl>
<form method="post" action="/setup/https"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="request">
<p><button type="submit"{btn_class}>{button}</button></p><p class="hint">{explain}</p>
<details><summary>Options avancées</summary>
<label>Nom du serveur dans le certificat<input name="fqdn" value="{fqdn}" required></label><p class="hint">Nom complet utilisé dans l'adresse du site (par défaut, celui de ce serveur).</p>
<label>Modèle de certificat<input name="template" value="{tpl}"></label><p class="hint">Modèle de l'autorité à utiliser en premier ; DomainController et Machine sont essayés ensuite.</p>
</details></form></div>"#,
        fqdn = e(&v.fqdn), tpl = e(&v.template));
    let pending = match &v.pending {
        None => String::new(),
        Some(p) => {
            let reason = if p.error.is_empty() { String::new() } else { format!("<div class=\"alert error\">{}</div>", e(&p.error)) };
            let retrieve = if p.request_id.is_empty() { String::new() } else { format!(
                r#"<form method="post" action="/setup/https"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="retrieve"><button type="submit">Vérifier si le certificat est délivré</button></form><p class="hint">Une fois la demande n° {} approuvée sur l'autorité.</p>"#, e(&p.request_id)) };
            format!(r#"<div class="card"><h2>Demande en cours</h2>{reason}
<p>Certificat demandé pour <strong>{fqdn}</strong> le {created}{via}.</p>{retrieve}
<h3>Terminer à la main</h3><ol>
<li><a href="/setup/https/csr" download>Télécharger la demande</a> (fichier .csr).</li>
<li>La faire signer par l'autorité, par exemple sur le serveur de certificats : <code>certreq -submit -attrib "CertificateTemplate:WebServer" ad-web-request.csr cert.cer</code></li>
<li>Coller ci-dessous le contenu du certificat obtenu.</li></ol>
<form method="post" action="/setup/https"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="install">
<label>Certificat (texte commençant par -----BEGIN CERTIFICATE-----)<textarea name="cert" rows="8" required></textarea></label>
<button type="submit">Installer le certificat</button></form>
<h3>Sans autorité de certification</h3><form method="post" action="/setup/https"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="selfsigned"><button type="submit" class="btn secondary">Utiliser un certificat auto-signé</button></form>
<p class="hint">Chiffre la connexion tout de suite, mais les navigateurs afficheront une alerte tant que le certificat n'est pas approuvé sur les postes. À remplacer dès qu'une autorité est disponible (bouton Renouveler).</p>
<form method="post" action="/setup/https"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="action" value="cancel"><p><button type="submit" class="btn secondary">Annuler la demande</button></p></form></div>"#,
                fqdn = e(&p.fqdn), created = e(&p.created),
                via = if p.ca.is_empty() { String::new() } else { format!(" auprès de <code>{}</code>{}", e(&p.ca),
                    if p.template.is_empty() { String::new() } else { format!(" (modèle {})", e(&p.template)) }) })
        }
    };
    layout_at("/setup/https", "Configuration HTTPS", csrf, &format!("{main}{pending}"))
}

/// Après la première installation : redémarrage puis ouverture de la page en HTTPS.
pub fn https_restart_page(csrf: &str, url: &str) -> String {
    let card = progress_card("Activation de HTTPS", None,
        &["Certificat obtenu et vérifié", "Redémarrage du service", "Ouverture en HTTPS"], 2,
        "Cette page s'ouvre en HTTPS dans 20 s. Si elle ne répond pas, utiliser le lien ci-dessous.");
    with_refresh(layout_at("/setup/https", "Activation de HTTPS", csrf, &format!(
        "<div class=\"flash ok\" role=\"status\"><span>Certificat installé. Le service redémarre pour activer HTTPS.</span></div>{card}<p><a href=\"{u}\">{u}</a></p>",
        u = e(url))), 20, url)
}

/// Page de redémarrage : revient seule sur /update (meta refresh, aucun script).
pub fn restart_page(csrf:&str, message:&str) -> String {
    let card = progress_card("Redémarrage du service", None,
        &["Binaire vérifié et installé", "Arrêt et relance par WinSW", "Contrôle de santé (HTTP et HTTPS)"], 2,
        "Cette page revient sur Mise à jour dans 20 s ; le service est brièvement indisponible pendant la relance.");
    with_refresh(layout_at("/update", "Redémarrage en cours", csrf, &format!("<div class=\"flash ok\" role=\"status\"><span>{}</span></div>{card}", e(message))), 20, "/update")
}

pub fn update_page(csrf:&str, v:&UpdateView) -> String {
    let (progress, refresh) = if v.current_is_pending {
        let boots = v.state.pending.as_ref().map(|p| p.boots).unwrap_or(0);
        (progress_card("Contrôle de santé de la nouvelle version", None,
            &["Binaire vérifié et installé", "Service relancé", "Contrôle de santé (HTTP et HTTPS)", "Installation confirmée"], 3,
            &format!("Démarrage n° {boots} sur {} autorisés. Confirmation environ 45 s après le démarrage ; en cas d'échec, retour automatique à la version précédente.",
                ad_core::update::MAX_UNCONFIRMED_BOOTS)), Some(5))
    } else {
        match &v.progress {
            Some(p) if p.running => (progress_card(&format!("Téléchargement de {}", if p.version.is_empty() { "la mise à jour" } else { &p.version }),
                Some(p.percent()), &crate::updater::STEPS, p.step,
                &match (p.step, p.total) { (3, Some(t)) => format!("{} / {}", human_size(p.done), human_size(t)), _ => "Mise à jour de l'avancement toutes les 2 s.".into() }), Some(2)),
            Some(p) if p.error.is_some() => (format!(r#"<div class="flash bad" role="status"><span>Téléchargement interrompu : {}</span></div>"#, e(p.error.as_deref().unwrap_or(""))), None),
            _ => (String::new(), None),
        }
    };
    let form = |action: &str, label: &str, danger: bool, confirm: bool| format!(
        r#"<form method="post" action="{a}" class="inline"><input type="hidden" name="csrf_token" value="{c}">{cf}<button{cls}>{l}</button></form>"#,
        a=e(action), c=e(csrf), l=e(label), cls=if danger { " class=\"danger\"" } else { "" },
        cf=if confirm { "<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> confirmer</label> " } else { "" });
    let signing_ready = v.signing_keys > 0;
    let key = if signing_ready { format!("<span class=\"badge ok\">configurée ✓</span>{}", if v.signing_keys > 1 { format!(" ({} clés : rotation en cours)", v.signing_keys) } else { String::new() }) }
        else if v.pubkey_set { "<span class=\"badge bad\">invalide ✘</span> (32 octets en base64 attendus)".to_string() }
        else { "<span class=\"badge bad\">absente ✘</span> — consultation seule, installation impossible".to_string() };
    let release = match v.release {
        Err(m) => format!("<p class=\"alert\" role=\"status\">Dernière release illisible : {}</p>", e(m)),
        Ok(r) => {
            let status = if v.newer { "<span class=\"badge warn\">nouvelle version disponible</span>" } else { "<span class=\"badge ok\">à jour ✓</span>" };
            let missing: Vec<&str> = [(r.binary_url.is_none(), r.binary_name.as_str()), (r.manifest_url.is_none(), ad_core::update::MANIFEST_ASSET),
                (r.signature_url.is_none(), ad_core::update::SIGNATURE_ASSET)].into_iter().filter(|(m, _)| *m).map(|(_, n)| n).collect();
            let assets = if missing.is_empty() { String::new() } else { format!("<p class=\"alert\">Fichiers absents de la release : {}</p>", e(&missing.join(", "))) };
            let notes: String = if v.newer_releases.is_empty() {
                if r.notes.trim().is_empty() { String::new() } else { format!("<details><summary>Notes de version {}</summary><pre class=\"notes\">{}</pre></details>", e(&r.tag), e(&r.notes)) }
            } else {
                v.newer_releases.iter().enumerate().map(|(i, x)| format!("<details{}><summary>Notes de version {} ({})</summary><pre class=\"notes\">{}</pre></details>",
                    if i == 0 { " open" } else { "" }, e(&x.tag), e(&x.published_at), e(if x.notes.trim().is_empty() { "(aucune note)" } else { &x.notes }))).collect()
            };
            let behind = if v.newer_releases.len() > 1 { format!("<p class=\"muted\">{} versions publiées depuis la vôtre ; l'installation passe directement à la plus récente.</p>", v.newer_releases.len()) } else { String::new() };
            let notes = behind + &notes;
            let running = v.progress.as_ref().is_some_and(|p| p.running);
            let dl = if v.newer && signing_ready && missing.is_empty() && !running && v.state.staged.is_none() { form("/update/download", "Télécharger et vérifier", false, false) } else { String::new() };
            format!(r#"<dl class="props"><dt>Dernière release</dt><dd><a href="{url}" rel="noreferrer">{tag}</a> {status}</dd><dt>Publiée</dt><dd>{date}</dd></dl>{assets}{notes}{dl}"#,
                url=e(&r.html_url), tag=e(&r.tag), status=status, date=e(&r.published_at), assets=assets, notes=notes, dl=dl)
        }
    };
    let staged = match &v.state.staged {
        Some(m) => format!(r#"<div class="card"><h2>Prête à installer : {ver}</h2><p>Signature Ed25519 et SHA-256 vérifiés (<code>{sha}</code>), téléchargée par {by}.</p>
<p class="muted">L'installation relance une vérification, exécute un auto-test du nouveau binaire, remplace l'exécutable (l'actuel est gardé en <code>.old</code>) puis redémarre le service. Les sessions ouvertes sont fermées.</p>{f}</div>"#,
            ver=e(&m.version), sha=e(&m.sha256), by=e(&v.state.staged_by), f=form("/update/apply", "Installer et redémarrer", true, true)),
        None => String::new(),
    };
    let pending = v.state.pending.as_ref().map(|p| format!("<p class=\"alert\" role=\"status\">Opération en attente de redémarrage ({} par {}).</p>", e(&p.kind), e(&p.by))).unwrap_or_default();
    let last = if v.state.last_result.is_empty() { String::new() } else { format!("<p><strong>Dernier résultat :</strong> {}</p>", e(&v.state.last_result)) };
    let rollback = if v.has_previous { format!(r#"<div class="card"><h2>Retour arrière</h2><p>La version précédente est conservée à côté de l'exécutable.</p>{}</div>"#,
        form("/update/rollback", "Revenir à la version précédente", true, true)) } else { String::new() };
    let page = layout_at("/update", "Mise à jour", csrf, &format!(r#"{progress}<div class="card"><dl class="props">
<dt>Version installée</dt><dd>{cur} ({target})</dd><dt>Exécutable</dt><dd><code>{exe}</code></dd><dt>Dépôt</dt><dd><code>{repo}</code></dd><dt>Clé de signature</dt><dd>{key}</dd></dl>
{pending}{last}</div><div class="card"><h2>Release GitHub</h2>{release}<p><a href="/update?refresh=1">Vérifier maintenant</a></p></div>{staged}{rollback}
<div class="card"><h2>Fonctionnement</h2><ul>
<li>Seul un binaire dont le manifeste est signé par la clé de release (AD_UPDATE_PUBKEY) et dont l'empreinte SHA-256 correspond est installé.</li>
<li>Une version inférieure ou égale à la version installée est refusée.</li>
<li>Après redémarrage, un contrôle de santé (HTTP et HTTPS) confirme l'installation ; en cas d'échec, ou après {max} démarrages sans confirmation, la version précédente est remise automatiquement.</li>
<li>Vérification automatique des releases : {check}.</li>
<li>Rotation de clé : AD_UPDATE_PUBKEY accepte plusieurs clés séparées par des virgules.</li>
<li>Le redémarrage repose sur le gestionnaire de service (WinSW <code>&lt;onfailure action="restart"/&gt;</code>).</li>
<li>Accès sortant requis : api.github.com et l'hôte de téléchargement des fichiers de release GitHub.</li></ul></div>"#,
        cur=e(v.current), target=e(v.target), exe=e(&v.exe.map(|p| p.display().to_string()).unwrap_or_else(|| "inconnu".into())),
        repo=e(v.repo), key=key, pending=pending, last=last, release=release, staged=staged, rollback=rollback,
        max=ad_core::update::MAX_UNCONFIRMED_BOOTS,
        check=if v.check_hours == 0 { "désactivée (AD_UPDATE_CHECK_HOURS=0)".to_string() } else { format!("toutes les {} h, bandeau sur le tableau de bord des Admin", v.check_hours) },
        progress=progress));
    match refresh { Some(secs) => with_refresh(page, secs, "/update"), None => page }
}

fn human_size(n: usize) -> String {
    if n >= 1 << 20 { format!("{:.1} Mo", n as f64 / (1u64 << 20) as f64) } else { format!("{} Ko", n / 1024) }
}

pub fn bitlocker_page(csrf:&str, rows:&[ad_core::models::BitlockerKey]) -> String {
    let lines: String = rows.iter().map(|r| format!(
        "<tr><td data-label=\"Ordinateur\">{}</td><td data-label=\"GUID\"><code>{}</code></td><td data-label=\"Créée\">{}</td><td data-label=\"Clé (masquée)\"><code>{}</code></td></tr>",
        e(&r.computer), e(&r.recovery_guid), e(r.created.as_deref().unwrap_or("—")), e(&r.key_masked))).collect();
    let empty = if rows.is_empty() { r#"<div class="empty-state"><p>Aucune clé BitLocker relevée.</p></div>"# } else { "" };
    layout_at("/computers", "BitLocker", csrf, &format!(r#"<div class="card"><p class="muted">Inventaire en lecture seule : les clés de récupération sont masquées (dernier bloc seul visible), la clé complète est donnée ci-dessous pour la saisie.</p>
<div class="table-wrap"><table><thead><tr><th scope="col">Ordinateur</th><th scope="col">GUID</th><th scope="col">Créée</th><th scope="col">Clé (masquée)</th></tr></thead><tbody>{lines}</tbody></table></div>{empty}</div>"#, lines=lines, empty=empty))
}

pub fn own_password_page(csrf:&str, error:Option<&str>)->String {
    let err = error.map(|m| format!("<p class=\"alert\" role=\"alert\">{}</p>", e(m))).unwrap_or_default();
    layout_at("/account/password", "Mon mot de passe", csrf, &format!(r#"<div class="card">{err}
<form method="post" action="/account/password">
<label>Ancien mot de passe<input type="password" name="old_password" autocomplete="off"></label>
<label>Nouveau mot de passe<input type="password" name="new_password" autocomplete="off"></label>
<label>Confirmer le nouveau mot de passe<input type="password" name="confirm_password" autocomplete="off"></label>
<input type="hidden" name="csrf_token" value="{c}">
<button>Changer mon mot de passe</button></form>
<p class="muted">12 à 128 caractères, sans caractère de contrôle. LDAPS exigé.</p></div>"#, err=err, c=e(csrf)))
}

pub fn alerts_page(csrf:&str, a:&ad_core::models::AccountAlerts, certs:&[crate::certs::CertStatus], sites:&[String]) -> String {
    let ul = |v:&[String]| if v.is_empty() { "<p class=\"muted\">(aucun)</p>".to_string() }
        else { format!("<ul>{}</ul>", v.iter().map(|s|format!("<li>{}</li>", e(s))).collect::<String>()) };
    let bad: Vec<&crate::certs::CertStatus> = certs.iter().filter(|c| c.level() != crate::certs::Level::Good).collect();
    let cert_card = if bad.is_empty() { String::new() } else {
        format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Certificats à traiter</h2><a class="more" href="/certificats">Détail</a></div><ul>{}</ul></div>"#,
            bad.iter().map(|c| format!("<li><span class=\"badge {}\">{}</span> {}</li>", cert_badge(c).0, e(&cert_badge(c).1), e(&cert_name(c)))).collect::<String>())
    };
    let sites_card = if sites.is_empty() { String::new() } else {
        format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Sites locaux à traiter</h2><a class="more" href="/sites">Détail</a></div><ul>{}</ul></div>"#,
            sites.iter().map(|s| format!("<li>{}</li>", e(s))).collect::<String>())
    };
    layout_at("/users", "Alertes de comptes", csrf, &format!(r#"{cert_card}{sites_card}<div class="card"><div class="card-header"><h2 class="card-title">Comptes désactivés</h2></div>{d}
<div class="card-header"><h2 class="card-title">Comptes verrouillés</h2></div>{l}
<div class="card-header"><h2 class="card-title">Expirations proches</h2></div>{x}
<p class="muted">{s} · <a href="/alerts/export?format=csv">Exporter en CSV</a></p></div>"#,
        d=ul(&a.disabled), l=ul(&a.locked), x=ul(&a.expiring), s=e(&a.summary())))
}

fn cert_problem_text(c: &crate::certs::Summary) -> String {
    let mut parts = Vec::new();
    if c.expired > 0 { parts.push(format!("{} expiré(s)", c.expired)); }
    if c.expiring > 0 { parts.push(format!("{} expire(nt) sous {} jours", c.expiring, crate::certs::WARN_DAYS)); }
    if c.unreachable > 0 { parts.push(format!("{} injoignable(s)", c.unreachable)); }
    if c.name_mismatch > 0 { parts.push(format!("{} au nom incorrect", c.name_mismatch)); }
    format!("certificats : {}", parts.join(", "))
}

fn cert_name(c: &crate::certs::CertStatus) -> String {
    let host = c.addr.rsplit_once(':').map(|x| x.0).unwrap_or("");
    if c.addr.is_empty() { c.label.clone() } else if c.label.is_empty() || c.label == host { c.addr.clone() } else { format!("{} ({})", c.label, c.addr) }
}

/// Classe et texte du badge d'état d'un certificat.
fn cert_badge(c: &crate::certs::CertStatus) -> (&'static str, String) {
    if c.error.is_some() { ("bad", "injoignable".into()) }
    else if c.days < 0 { ("bad", format!("expiré depuis {} j", -c.days)) }
    else if c.days <= crate::certs::WARN_DAYS { ("warn", format!("expire dans {} j", c.days)) }
    else if !c.name_ok { ("warn", "nom absent du certificat".into()) }
    else { ("ok", format!("{} j", c.days)) }
}

/// Page `/certificats` : liste en lecture seule, ajout/retrait de cibles pour les administrateurs.
pub fn certs_page(csrf: &str, list: &[crate::certs::CertStatus], age_secs: u64, can_edit: bool) -> String {
    let c = e(csrf);
    let rows: String = list.iter().map(|s| {
        let (cls, txt) = cert_badge(s);
        let names = if s.sans.is_empty() { s.cn.clone() } else { s.sans.join(", ") };
        let detail = match &s.error {
            Some(err) => format!("<td data-label=\"Détail\" colspan=\"3\" class=\"muted\">{}</td>", e(err)),
            None => format!("<td data-label=\"Noms\">{}</td><td data-label=\"Émetteur\">{}{}</td><td data-label=\"Expire le\">{}</td>",
                e(&names), e(&s.issuer), if s.self_signed { " <span class=\"badge warn\">auto-signé</span>" } else { "" }, e(&s.not_after)),
        };
        let action = if s.addr.is_empty() && s.label.starts_with("AD Web") {
            r#"<a href="/setup/https">Renouveler…</a>"#.to_string()
        } else if s.custom && can_edit {
            format!(r#"<form method="post" action="/certificats/remove" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="addr" value="{a}"><button class="btn secondary">Retirer</button></form>"#, a = e(&s.addr))
        } else { String::new() };
        format!(r#"<tr><td data-label="Service"><strong>{label}</strong>{auto}<br><span class="muted">{addr}</span></td><td data-label="État"><span class="badge {cls}">{txt}</span>{name}</td>{detail}<td data-label="Action">{action}</td></tr>"#,
            label = e(&s.label), auto = if s.auto { " <span class=\"badge\">détecté</span>" } else { "" }, addr = e(if s.addr.is_empty() { "fichier local" } else { &s.addr }), txt = e(&txt),
            name = if s.error.is_none() && !s.name_ok && s.days <= crate::certs::WARN_DAYS { " <span class=\"badge warn\">nom absent du certificat</span>" } else { "" })
    }).collect();
    let empty = if list.is_empty() { r#"<div class="empty-state"><p>Aucun certificat suivi.</p><p class="muted">Ajoutez les services HTTPS à surveiller ci-dessous.</p></div>"# } else { "" };
    let when = if age_secs < 60 { "à l'instant".to_string() } else { format!("il y a {} min", age_secs / 60) };
    let sum = crate::certs::Summary::of(list);
    let banner = if sum.problems() == 0 { String::new() } else { format!("<div class=\"alert\">{}</div>", e(&cert_problem_text(&sum))) };
    let add = if can_edit { format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Ajouter des services</h2></div>
<form method="post" action="/certificats/add"><input type="hidden" name="csrf_token" value="{c}">
<label>Un service par ligne : <code>nom[:port] libellé</code> (port 443 par défaut)<textarea name="targets" rows="5" required placeholder="truenas.selest.local:444 Interface TrueNAS&#10;www.exemple.fr Site public"></textarea></label>
<button type="submit">Ajouter</button></form>
<p class="hint">AD Web se connecte au service et lit le certificat présenté, sans l'approuver ni envoyer de données. Le certificat du contrôleur (LDAPS) et celui d'AD Web sont suivis d'office.</p>
<form method="post" action="/certificats/discover"><input type="hidden" name="csrf_token" value="{c}"><button type="submit" class="btn secondary">Détecter les services</button></form>
<p class="hint">Essaie les noms des zones DNS de l'annuaire et des ordinateurs du domaine sur les ports {ports} ; les services qui répondent en TLS sont ajoutés (2 s au plus par essai, jusqu'à 300 noms). Retirez ensuite ceux qui ne vous intéressent pas.</p></div>"#,
        ports = crate::certs::DISCOVERY_PORTS.map(|p| p.to_string()).join(", ")) } else { String::new() };
    layout_at("/certificats", "Certificats", csrf, &format!(r#"{banner}<div class="card"><div class="card-header"><h2 class="card-title">Certificats suivis</h2>
<form method="post" action="/certificats/refresh" class="inline"><input type="hidden" name="csrf_token" value="{c}"><button class="btn secondary">Vérifier maintenant</button></form></div>
<div class="table-wrap"><table><thead><tr><th scope="col">Service</th><th scope="col">État</th><th scope="col">Noms</th><th scope="col">Émetteur</th><th scope="col">Expire le</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}
<p class="muted">Dernière vérification {when} · contrôle automatique toutes les 6 h · alerte {w} jours avant l'expiration.</p></div>{add}"#, w = crate::certs::WARN_DAYS))
}

pub struct SiteRow {
    pub site: crate::sites::Site,
    /// Jours restants et date d'expiration du certificat installé.
    pub cert: Option<(i64, String)>,
    /// Contrôle de connexion au service interne (durée en ms ou erreur ; `None` : non contrôlé).
    pub probe: Option<Result<u128, String>>,
    pub traffic: crate::sites::Traffic,
}

pub struct SitesView {
    pub rows: Vec<SiteRow>,
    pub status: crate::sites::ListenStatus,
    pub port: u16,
    /// Adresse IPv4 de ce serveur, proposée pour l'enregistrement DNS.
    pub default_ip: String,
    pub domain: String,
    /// Ports du relais sans écoute, et ce qui les occupe sur ce serveur.
    pub ports_down: Vec<u16>,
    pub holders: Vec<String>,
    /// Ports libérés (ou rendus) par AD Web.
    pub released: Option<crate::ports::Released>,
    /// Compte d'ordinateur de ce serveur (`SRVDC2022$`).
    pub computer: String,
    /// Dernières requêtes relayées.
    pub recent: Vec<crate::sites::Access>,
}

/// Page `/sites` : services internes publiés en HTTPS (certificat de l'autorité, enregistrement DNS, relais).
pub fn sites_page(csrf: &str, v: &SitesView, can_edit: bool) -> String {
    let c = e(csrf);
    let port = if v.port == 443 { String::new() } else { format!(":{}", v.port) };
    let rows: String = v.rows.iter().map(|r| {
        let s = &r.site;
        let cert = match (&r.cert, s.error.is_empty()) {
            (Some((d, until)), true) if *d < 0 => format!(r#"<span class="badge bad">expiré le {}</span>"#, e(until)),
            (Some((d, until)), true) if *d <= crate::sites::RENEW_DAYS => format!(r#"<span class="badge warn">expire le {} ({d} j)</span>"#, e(until)),
            (Some((_, until)), true) => format!(r#"<span class="badge ok">valide jusqu'au {}</span>"#, e(until)),
            (cur, false) => format!(r#"{}<span class="badge {}">{}</span><br><span class="muted">{}</span>"#,
                cur.as_ref().map(|(_, u)| format!("<span class=\"badge ok\">valide jusqu'au {}</span> ", e(u))).unwrap_or_default(),
                if s.request_id.is_empty() { "bad" } else { "warn" },
                if s.request_id.is_empty() { "non obtenu" } else { "en attente d'approbation" }, e(&s.error)),
            (None, true) => r#"<span class="badge warn">aucun certificat</span>"#.to_string(),
        };
        let dns = if s.dns_ip.is_empty() { r#"<span class="muted">non géré ici</span>"#.to_string() } else { format!("A {} <span class=\"muted\">(créé par AD Web)</span>", e(&s.dns_ip)) };
        let probe = match &r.probe {
            Some(Ok(ms)) => format!(r#"<span class="badge ok">joignable</span> <span class="muted">{ms} ms</span>"#),
            Some(Err(err)) => format!(r#"<span class="badge bad">injoignable</span><br><span class="muted">{}</span>"#, e(err)),
            None => String::new(),
        };
        let t = &r.traffic;
        let traffic = if t.requests == 0 { r#"<br><span class="muted">aucune requête depuis le démarrage</span>"#.to_string() } else {
            format!(r#"<br><span class="muted">{} requête{} relayée{}, dernière le {}{}</span>{}"#, t.requests,
                if t.requests > 1 { "s" } else { "" }, if t.requests > 1 { "s" } else { "" },
                e(t.last_request.as_deref().unwrap_or("")),
                if t.errors > 0 { format!(" · {} en échec", t.errors) } else { String::new() },
                t.last_error.as_ref().map(|(w, m)| format!(r#"<br><span class="muted">Dernière erreur ({}) : {}</span>"#, e(w), e(m))).unwrap_or_default())
        };
        let edit = if can_edit {
            format!(r#"<details><summary class="muted">Modifier</summary><form method="post" action="/sites/edit"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="name" value="{n}"><label>Nouvelle adresse interne<input name="upstream" required value="{u}" autocomplete="off"></label><button class="btn secondary">Enregistrer</button></form></details>"#,
                n = e(&s.name), u = e(&s.upstream))
        } else { String::new() };
        let actions = if can_edit {
            let n = e(&s.name);
            let grant = if s.error.contains("0x80094012") {
                format!(r#"<form method="post" action="/sites/grant" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="name" value="{n}"><button class="btn">Accorder le droit et réessayer</button></form>
"#)
            } else { String::new() };
            format!(r#"{grant}<form method="post" action="/sites/renew" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="name" value="{n}"><button class="btn secondary">{t}</button></form>
<form method="post" action="/sites/remove" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="name" value="{n}"><button class="btn secondary">Retirer</button></form>"#,
                t = if r.cert.is_some() && s.error.is_empty() { "Renouveler" } else { "Obtenir le certificat" })
        } else { String::new() };
        format!(r#"<tr><td data-label="Site"><a href="https://{n}{port}/" target="_blank" rel="noopener"><strong>{n}</strong></a></td><td data-label="Adresse interne"><code>{u}</code><br>{probe}{traffic}{edit}</td><td data-label="Certificat">{cert}</td><td data-label="DNS">{dns}</td><td data-label="Action">{actions}</td></tr>"#,
            n = e(&s.name), u = e(&s.upstream))
    }).collect();
    let empty = if v.rows.is_empty() { r#"<div class="empty-state"><p>Aucun site publié.</p><p class="muted">Ajoutez un service interne ci-dessous : AD Web lui donne un nom en HTTPS avec un certificat de l'autorité du domaine.</p></div>"# } else { "" };
    let status = match &v.status.https {
        Some(Ok(addr)) => {
            let http = match &v.status.http {
                Some(Ok(_)) => " · redirection HTTP → HTTPS active".to_string(),
                Some(Err(err)) => format!(" · pas de redirection HTTP ({})", e(err)),
                None => String::new(),
            };
            format!(r#"<p class="muted">Relais en service sur {}{http}.</p>"#, e(addr))
        }
        Some(Err(err)) => format!(r#"<div class="alert">Relais HTTPS arrêté : {}</div>"#, e(err)),
        None => r#"<p class="muted">Le relais démarre avec le premier site.</p>"#.to_string(),
    };
    let paused = v.released.as_ref().is_some_and(|r| r.returned);
    let ports_list = |p: &[u16]| p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" et ");
    // Ports occupés (IIS, passerelle Bureau à distance…) : AD Web peut les libérer lui-même.
    let release = if can_edit && !v.rows.is_empty() && (paused || !v.ports_down.is_empty()) {
        let who = if v.holders.is_empty() { String::new() } else {
            format!("<p>Occupé par : {}.</p>", v.holders.iter().map(|h| e(h)).collect::<Vec<_>>().join(" ; "))
        };
        let gw = v.holders.iter().any(|h| h.contains("TSGateway"));
        format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{title}</h2></div>{who}
<form method="post" action="/sites/ports/release"><input type="hidden" name="csrf_token" value="{c}">
<p class="hint">AD Web retire les liaisons IIS de ces ports{gw_txt} puis démarre le relais. Ce qui utilisait ces ports dans IIS (page d'accueil, <code>/rpc/</code>…) n'est plus joignable sur ces ports. Tout est noté pour être rendu à l'identique.</p>
<label class="check"><input type="checkbox" name="dns" value="1" required> Je confirme</label>
<button class="danger">Libérer les ports {ports} pour AD Web</button></form></div>"#,
            title = if paused { "Relais arrêté : ports rendus à IIS".to_string() } else { format!("Port{} {} occupé{}", if v.ports_down.len() > 1 { "s" } else { "" }, ports_list(&v.ports_down), if v.ports_down.len() > 1 { "s" } else { "" }) },
            gw_txt = if gw || v.holders.iter().any(|h| h.contains("KPSSVC")) { " et arrête les services Windows qui gardent le port (passerelle Bureau à distance, proxy KDC)" } else { " (et arrête la passerelle Bureau à distance ou le proxy KDC s'ils gardent le port)" },
            ports = if paused { "443 et 80".to_string() } else { ports_list(&v.ports_down) })
    } else { String::new() };
    let restore = match &v.released {
        Some(r) if !r.returned && can_edit => {
            let what: Vec<String> = r.bindings.iter().map(|b| e(&b.describe())).chain(r.stopped().iter().map(|s| e(crate::ports::service_label(&s.name)))).collect();
            format!(r#"<form method="post" action="/sites/ports/restore" class="inline"><input type="hidden" name="csrf_token" value="{c}"><span class="muted">Ports libérés par AD Web le {} ({}). </span><button class="btn secondary">Arrêter le relais et rendre les ports à IIS</button></form>"#,
                e(&r.when), if what.is_empty() { "rien à rendre".into() } else { what.join(", ") })
        }
        _ => String::new(),
    };
    let journal = if v.recent.is_empty() { String::new() } else {
        let rows: String = v.recent.iter().map(|a| format!(
            r#"<tr><td data-label="Date">{}</td><td data-label="Site">{}</td><td data-label="Client">{}</td><td data-label="Requête"><code>{} {}</code></td><td data-label="Réponse"><span class="badge {}">{}</span></td><td data-label="Durée">{} ms</td></tr>"#,
            e(&a.when), e(&a.site), e(&a.ip), e(&a.method), e(&a.path),
            if a.status >= 500 { "bad" } else if a.status >= 400 { "warn" } else { "ok" }, a.status, a.ms)).collect();
        format!(r#"<div class="card"><details><summary class="card-title">Dernières requêtes relayées ({n})</summary>
<div class="table-wrap"><table><thead><tr><th scope="col">Date</th><th scope="col">Site</th><th scope="col">Client</th><th scope="col">Requête</th><th scope="col">Réponse</th><th scope="col">Durée</th></tr></thead><tbody>{rows}</tbody></table></div>
<p class="muted">Conservées en mémoire ({max} au plus, vidées au redémarrage) ; la chaîne de requête (après « ? ») n'est pas notée.</p></details></div>"#,
            n = v.recent.len(), max = crate::sites::RECENT_MAX)
    };
    let add = if can_edit { format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Publier un service</h2></div>
<form method="post" action="/sites/add"><input type="hidden" name="csrf_token" value="{c}">
<label>Nom du site<input name="name" required placeholder="os.{d}" autocomplete="off"></label>
<label>Adresse interne<input name="upstream" required placeholder="http://192.0.2.7:8770/" autocomplete="off"></label>
<label class="check"><input type="checkbox" name="dns" value="1" checked> Créer l'enregistrement DNS (zone de l'annuaire) vers ce serveur :</label>
<label>Adresse IPv4 de ce serveur<input name="ip" value="{ip}" placeholder="192.0.2.252" autocomplete="off"></label>
<button type="submit">Publier</button></form>
<p class="hint">AD Web demande un certificat à l'autorité du domaine (modèle WebServer) : il est approuvé par les postes du domaine et renouvelé automatiquement 30 jours avant l'expiration. Le compte de ce serveur{acct} doit avoir le droit « Inscrire » sur ce modèle (bouton « Accorder le droit et réessayer » si besoin). Les requêtes reçues sur le port {p} pour ce nom sont relayées vers l'adresse interne (WebSocket compris) ; un service interne en HTTPS est contacté sans vérifier son certificat.</p></div>"#,
        d = e(&v.domain), ip = e(&v.default_ip), p = v.port,
        acct = if v.computer.is_empty() { String::new() } else { format!(" ({})", e(&v.computer)) }) } else { String::new() };
    layout_at("/sites", "Sites locaux", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Sites publiés</h2></div>{status}
<div class="table-wrap"><table><thead><tr><th scope="col">Site</th><th scope="col">Adresse interne</th><th scope="col">Certificat</th><th scope="col">DNS</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}{restore}</div>{release}{journal}{add}"#))
}

pub fn locked_page(csrf:&str, users:&[ad_core::models::User], can_write:bool) -> String {
    let rows: String = users.iter().map(|u| {
        let action = if can_write {
            format!(r#"<form method="post" action="/verrouilles/unlock" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><button>Déverrouiller</button></form>"#, c=e(csrf), dn=e(&u.dn))
        } else { String::new() };
        format!("<tr><td data-label=\"Nom\">{}</td><td data-label=\"Compte\">{}</td><td data-label=\"Dernière connexion\">{}</td><td data-label=\"Action\">{}</td></tr>", e(&u.display_name), e(&u.sam_account_name), e(&u.last_logon.as_deref().map(|d| fmt_day(Some(d))).unwrap_or_else(|| "jamais".into())), action)
    }).collect();
    let empty = if users.is_empty() { r#"<div class="empty-state"><p>Aucun compte verrouillé.</p><p class="muted">Tous les comptes répondent.</p></div>"# } else { "" };
    let all = if can_write && users.len() > 1 { format!(r#"<form method="post" action="/verrouilles/unlock-all"><input type="hidden" name="csrf_token" value="{c}"><button>Tout déverrouiller ({n})</button></form>"#, c=e(csrf), n=users.len()) } else { String::new() };
    layout_at("/verrouilles", "Comptes verrouillés", csrf, &format!(r#"{all}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Nom</th><th scope="col">Compte</th><th scope="col">Dernière connexion</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty, all=all))
}

pub fn laps_page(csrf:&str, rows:&[ad_core::models::LapsEntry], can_write:bool) -> String {
    let lines: String = rows.iter().map(|r| format!("<tr><td data-label=\"Ordinateur\">{}</td><td data-label=\"Type\">{}</td><td data-label=\"Mot de passe\">{}</td><td data-label=\"Dernier réglage\">{}</td><td data-label=\"Expiration\">{}</td></tr>",
        e(&r.computer), e(&r.kind), if r.has_password {"présent ✓"} else {"absent ✘"},
        e(r.last_password_set.as_deref().unwrap_or("—")), e(r.expires.as_deref().unwrap_or("—")))).collect();
    let with_pw = rows.iter().filter(|r| r.has_password).count();
    let gpo = rows.first().map(|r| if r.gpo_present { "présente" } else { "absente" }).unwrap_or("inconnue");
    let actions = if can_write {
        format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Maintenance LAPS</h2></div>
<form method="post" action="/laps/configure" class="inline"><input type="hidden" name="csrf_token" value="{c}"><button>Installer le schéma LAPS</button></form>
<form method="post" action="/laps/refresh" class="inline"><input type="hidden" name="csrf_token" value="{c}"><button>Relancer le traitement des stratégies</button></form>
<p class="form-hint">Actions réservées aux administrateurs, journalisées. Aucun mot de passe n'est révélé.</p></div>"#, c=e(csrf))
    } else { String::new() };
    let empty = if rows.is_empty() { r#"<div class="empty-state"><p>Aucune entrée LAPS.</p></div>"# } else { "" };
    layout_at("/laps", "LAPS", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">État LAPS</h2></div>
<p>GPO LAPS : <span class="badge {gpo_cls}">{gpo}</span> · Ordinateurs avec mot de passe : <strong>{with_pw}/{total}</strong></p>
<p class="muted">Inventaire uniquement : aucun mot de passe n'est affiché ni journalisé.</p>
<div class="table-wrap"><table><thead><tr><th scope="col">Ordinateur</th><th scope="col">Type</th><th scope="col">Mot de passe</th><th scope="col">Dernier réglage</th><th scope="col">Expiration</th></tr></thead><tbody>{lines}</tbody></table></div>{empty}</div>{actions}"#,
        lines=lines, empty=empty, with_pw=with_pw, total=rows.len(), gpo=gpo,
        gpo_cls=if gpo == "présente" { "ok" } else { "warn" }, actions=actions))
}
pub fn recycle_page(csrf:&str, objects:&[ad_core::models::DeletedObject], can_write:bool) -> String {
    let rows: String = objects.iter().map(|o| {
        let action = if can_write {
            format!(r#"<form method="post" action="/corbeille/restore" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><button>Restaurer</button></form>"#, c=e(csrf), dn=e(&o.dn))
        } else { String::new() };
        format!("<tr><td data-label=\"Objet\">{}</td><td data-label=\"Type\">{}</td><td data-label=\"Supprimé\">{}</td><td data-label=\"Emplacement d'origine\">{}</td><td data-label=\"Action\">{}</td></tr>", e(&o.name), e(&o.kind), e(o.deleted_at.as_deref().unwrap_or("—")), e(&o.parent), action)
    }).collect();
    let empty = if objects.is_empty() { r#"<div class="empty-state"><p>Corbeille vide ou non lisible avec ce compte.</p></div>"# } else { "" };
    layout_at("/corbeille", "Corbeille AD", csrf, &format!(r#"<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Objet</th><th scope="col">Type</th><th scope="col">Supprimé</th><th scope="col">Emplacement d'origine</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty))
}

pub fn shares_page(csrf:&str, shares:&[ad_core::models::Share]) -> String {
    let rows: String = shares.iter().map(|s| format!("<tr><td data-label=\"Partage\">{}</td><td data-label=\"Chemin\"><code>{}</code></td><td data-label=\"Commentaire\">{}</td></tr>", e(&s.name), e(&s.path), e(&s.remark))).collect();
    let empty = if shares.is_empty() { r#"<div class="empty-state"><p>Aucun partage enumerable.</p></div>"# } else { "" };
    layout_at("/partages", "Partages", csrf, &format!(r#"<div class="card"><p class="muted">Inventaire des partages exposes par l'hote. <a href="/partages/domaine">Partages publies dans l'annuaire</a>.</p><div class="table-wrap"><table><thead><tr><th scope="col">Partage</th><th scope="col">Chemin</th><th scope="col">Commentaire</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty))
}

/// F9 : partages déclarés dans l'annuaire (objectClass=volume).
pub fn domain_shares_page(csrf:&str, shares:&[ad_core::models::Share]) -> String {
    let rows: String = shares.iter().map(|s| format!("<tr><td data-label=\"Partage\">{}</td><td data-label=\"Chemin UNC\"><code>{}</code></td><td data-label=\"Hôte / description\">{}</td></tr>", e(&s.name), e(&s.path), e(&s.remark))).collect();
    let empty = if shares.is_empty() { r#"<div class="empty-state"><p>Aucun partage publié dans l'annuaire.</p></div>"# } else { "" };
    layout_at("/partages", "Partages du domaine", csrf, &format!(r#"<div class="card"><p class="muted">Partages publiés dans l'annuaire (lecture seule), distincts des partages exposés par l'hôte.</p>
<p><a href="/partages">Voir les partages de l'hôte</a></p>
<div class="table-wrap"><table><thead><tr><th scope="col">Partage</th><th scope="col">Chemin UNC</th><th scope="col">Hôte / description</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty))
}

/// Erreurs de synchronisation AD → Microsoft 365, avec correction directe.
pub fn sync_errors_page(csrf:&str, errors:&Result<Vec<ad_core::m365::SyncError>, String>, owners:&[Option<(String, String)>],
                        runs:&Result<Vec<crate::adsync::SyncRun>, String>, can_fix:bool) -> String {
    use ad_core::m365::FixKind;
    let runs_card = match runs {
        Ok(v) if !v.is_empty() => {
            let bad = v.iter().filter(|r| !r.ok()).count();
            let rows: String = v.iter().map(|r| format!("<tr><td data-label=\"Début\">{}</td><td data-label=\"Étape\">{}<div class=\"sub\">{}</div></td><td data-label=\"Résultat\"><span class=\"badge {}\">{}</span></td></tr>",
                e(&r.start.replace('T', " ")), e(&r.profile), e(&r.connector), if r.ok() { "ok" } else { "warn" }, e(&r.label()))).collect();
            format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Dernières exécutions d'Entra Connect</h2><span class="muted">{bad} en erreur</span></div><div class="table-wrap"><table><thead><tr><th scope="col">Début</th><th scope="col">Étape</th><th scope="col">Résultat</th></tr></thead><tbody>{rows}</tbody></table></div>
<p class="hint">Le détail objet par objet d'une erreur d'export se lit dans « Synchronization Service Manager » sur ce serveur ; les conflits d'attributs apparaissent ci-dessous.</p></div>"#)
        }
        Ok(_) => String::new(),
        Err(_) => "<div class=\"card\"><p class=\"muted\">Historique d'Entra Connect non lisible ici (Entra Connect est installé sur un autre serveur, ou le compte du service n'a pas les droits ADSync).</p></div>".to_string(),
    };
    let errors_card = match errors {
        Err(m) => format!("<div class=\"card\"><p class=\"alert\">{}</p></div>", e(m)),
        Ok(list) if list.is_empty() => "<div class=\"card\"><h2>Conflits signalés par Microsoft 365</h2><div class=\"empty-state\"><p>✅ Aucune erreur de synchronisation sur les comptes.</p></div></div>".to_string(),
        Ok(list) => {
            let rows: String = list.iter().enumerate().map(|(i, x)| {
                let (why, fix) = x.explain();
                let owner = owners.get(i).cloned().flatten().map(|(n, u)| format!("<div class=\"sub\">déjà utilisée par <strong>{}</strong> ({})</div>", e(&n), e(&u))).unwrap_or_default();
                let action = match (can_fix, fix, x.sam.is_empty()) {
                    (true, Some(k), false) => {
                        let (kind, label, ph, ty) = match k { FixKind::Mail => ("mail", "Nouvelle adresse e-mail", "prenom.nom2@domaine.fr", "email"), FixKind::Upn => ("upn", "Nouvel identifiant (UPN)", "prenom.nom2@domaine.fr", "text") };
                        format!(r#"<form method="post" action="/m365/sync-errors/fix"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="sam" value="{sam}"><input type="hidden" name="kind" value="{kind}"><label>{label}<input name="value" type="{ty}" required maxlength="254" placeholder="{ph}"></label><button>Corriger et synchroniser</button></form>"#,
                            c=e(csrf), sam=e(&x.sam))
                    }
                    _ => String::new(),
                };
                let fiche = if x.sam.is_empty() { String::new() } else { format!("<a href=\"/search?q={}\">Fiche AD</a>", urlencode(&x.sam)) };
                format!(r#"<tr><td data-label="Compte"><strong>{n}</strong><div class="sub">{upn}{sam}</div>{fiche}</td><td data-label="Problème">{why}<div class="sub">{prop} · {when}</div></td><td data-label="Valeur en conflit"><code>{val}</code>{owner}</td><td data-label="Correction">{action}</td></tr>"#,
                    n=e(&x.display_name), upn=e(&x.upn), sam=if x.sam.is_empty() { String::new() } else { format!(" · AD : {}", e(&x.sam)) },
                    why=e(why), prop=e(&x.property), when=e(&fmt_when(Some(&x.occurred))), val=e(&x.value), owner=owner, action=action, fiche=fiche)
            }).collect();
            format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Conflits signalés par Microsoft 365</h2><span class="muted">{n} erreur(s)</span></div><div class="table-wrap"><table><thead><tr><th scope="col">Compte</th><th scope="col">Problème</th><th scope="col">Valeur en conflit</th><th scope="col">Correction</th></tr></thead><tbody>{rows}</tbody></table></div>
<p class="hint">La correction modifie le compte dans l'AD (source de la synchronisation), puis relance une synchronisation. Si l'adresse figure aussi dans l'attribut « proxyAddresses » du compte, corrigez-la aussi depuis « Utilisateurs et ordinateurs AD ».</p></div>"#, n=list.len())
        }
    };
    layout_at("/m365", "Erreurs de synchronisation", csrf, &format!(r#"{intro}{errors_card}{runs_card}
<form method="post" action="/m365/sync" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="cycle" value="delta"><button class="btn secondary">Synchroniser maintenant</button></form>
<p class="muted"><a href="/m365">← Retour à Microsoft 365</a></p>"#,
        intro=intro("Les comptes que la synchronisation AD → Microsoft 365 n'arrive pas à envoyer correctement, et comment les corriger."), c=e(csrf)))
}

/// Partages du domaine : par serveur (si analysés) puis publiés dans l'annuaire.
pub fn domain_shares_full(csrf:&str, published:&[ad_core::models::Share], servers:&[String],
                          scanned:Option<&[(String, Result<Vec<ad_core::smb_scan::ServerShare>, String>)]>, show_admin:bool) -> String {
    let scan_link = |all: bool, label: &str| format!("<a class=\"btn{}\" href=\"/partages/domaine?scan=1{}\">{}</a>", if all { " secondary" } else { "" }, if all { "&amp;all=1" } else { "" }, e(label));
    let servers_card = match scanned {
        None => format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Partages des serveurs</h2><span class="muted">{n} serveur(s) dans l'annuaire</span></div>
<p>Liste les dossiers et imprimantes partagés par chaque serveur du domaine ({names}).</p><p>{btn}</p><p class="hint">Quelques secondes par serveur ; un serveur éteint ou injoignable est signalé sans bloquer les autres.</p></div>"#,
            n=servers.len(), names=e(&servers.iter().take(8).cloned().collect::<Vec<_>>().join(", ")) + if servers.len() > 8 { "…" } else { "" }, btn=scan_link(false, "Analyser les serveurs")),
        Some(results) => {
            let total: usize = results.iter().map(|(_, r)| r.as_ref().map(|v| v.iter().filter(|s| show_admin || !s.administrative()).count()).unwrap_or(0)).sum();
            let blocks: String = results.iter().map(|(host, r)| match r {
                Err(m) => format!("<tr><td data-label=\"Partage\"><strong>{}</strong></td><td data-label=\"Chemin\" colspan=\"3\"><span class=\"badge warn\">{}</span></td></tr>", e(host), e(m)),
                Ok(list) => {
                    let shown: Vec<_> = list.iter().filter(|s| show_admin || !s.administrative()).collect();
                    if shown.is_empty() { return format!("<tr><td data-label=\"Partage\"><strong>{}</strong></td><td data-label=\"Chemin\" colspan=\"3\"><span class=\"muted\">aucun partage{}</span></td></tr>", e(host), if show_admin { "" } else { " (hors partages d'administration)" }); }
                    shown.iter().map(|s| format!("<tr><td data-label=\"Partage\"><strong>{n}</strong>{adm}</td><td data-label=\"Chemin\"><code>\\\\{h}\\{n}</code></td><td data-label=\"Type\">{k}</td><td data-label=\"Commentaire\">{c}</td></tr>",
                        n=e(&s.name), h=e(host), k=e(&s.kind), c=e(&s.comment), adm=if s.administrative() { " <span class=\"badge off\">administration</span>" } else { "" })).collect::<String>()
                }
            }).collect();
            format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Partages des serveurs</h2><span class="muted">{total} partage(s) sur {n} serveur(s)</span></div>
<div class="table-wrap"><table><thead><tr><th scope="col">Partage</th><th scope="col">Chemin</th><th scope="col">Type</th><th scope="col">Commentaire</th></tr></thead><tbody>{blocks}</tbody></table></div>
<p>{again} {toggle}</p></div>"#, n=results.len(), again=scan_link(false, "Relancer l'analyse"),
                toggle=if show_admin { "<a href=\"/partages/domaine?scan=1\">Masquer les partages d'administration</a>".to_string() } else { "<a href=\"/partages/domaine?scan=1&amp;all=1\">Afficher aussi les partages d'administration (C$, ADMIN$…)</a>".to_string() })
        }
    };
    let rows: String = published.iter().map(|s| format!("<tr><td data-label=\"Partage\">{}</td><td data-label=\"Chemin UNC\"><code>{}</code></td><td data-label=\"Hôte / description\">{}</td></tr>", e(&s.name), e(&s.path), e(&s.remark))).collect();
    let published_card = if published.is_empty() {
        "<div class=\"card\"><h2>Publiés dans l'annuaire</h2><p class=\"muted\">Aucun partage publié dans l'annuaire (rarement utilisé : publication manuelle depuis « Utilisateurs et ordinateurs AD »).</p></div>".to_string()
    } else { format!(r#"<div class="card"><h2>Publiés dans l'annuaire</h2><div class="table-wrap"><table><thead><tr><th scope="col">Partage</th><th scope="col">Chemin UNC</th><th scope="col">Hôte / description</th></tr></thead><tbody>{rows}</tbody></table></div></div>"#) };
    layout_at("/partages/domaine", "Partages du domaine", csrf, &format!(r#"{intro}{servers_card}{published_card}<p class="muted">Lecture seule, avec le compte du service AD Web. <a href="/partages">Partages de ce serveur</a></p>"#,
        intro=intro("Les dossiers et imprimantes partagés sur les serveurs du domaine.")))
}

/// Documentation de l'API (lisible sans session).
pub fn api_docs_page(routes:&[(&str, &str, &str, &str, &str)]) -> String {
    let rows = |pred: &dyn Fn(&str, &str) -> bool| routes.iter().filter(|(m, p, ..)| pred(m, p)).map(|(m, p, perm, d, params)| format!(
        "<tr><td data-label=\"Route\"><code>{} {}</code></td><td data-label=\"Rôle\">{}</td><td data-label=\"Description\">{}{}</td></tr>",
        e(m), e(p), e(perm), e(d), if params.is_empty() { String::new() } else { format!("<div class=\"sub\">{}</div>", e(params)) })).collect::<String>();
    let table = |r: String| format!("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Route</th><th scope=\"col\">Rôle minimal</th><th scope=\"col\">Description et paramètres</th></tr></thead><tbody>{r}</tbody></table></div>");
    let read = table(rows(&|m, p| m == "GET" || p.starts_with("/api/v1/log")));
    let write = table(rows(&|m, p| m == "POST" && !p.starts_with("/api/")));
    layout_at("/api-docs", "API", "", &format!(r##"{intro}
<div class="card"><h2>1. Se connecter</h2><p>Avec un compte de l'annuaire (mêmes droits que dans le navigateur ; limitation des tentatives et journal identiques) :</p>
<pre><code>curl -s https://SERVEUR:5443/api/v1/login -H "Content-Type: application/json" \
  -d '{{"username":"MONDOMAINE\\technicien","password":"…","otp":"123456"}}'</code></pre>
<p>Réponse : <code>{{"token":"…","csrf_token":"…","domain":"…","role":"Operator","idle_timeout_s":1800,"max_age_s":28800}}</code>. Le champ <code>otp</code> n'est requis que si la double authentification est active pour le compte.</p></div>
<div class="card"><h2>2. Lire</h2><p>Jeton dans l'en-tête <code>Authorization</code> ; réponses en JSON (<code>format=csv</code> quand c'est indiqué).</p>
<pre><code>curl -s https://SERVEUR:5443/api/v1/users?q=dupont -H "Authorization: Bearer TOKEN"</code></pre>{read}</div>
<div class="card"><h2>3. Agir</h2><p>Les actions de l'interface s'appellent avec un formulaire (<code>application/x-www-form-urlencoded</code>), le jeton <strong>et</strong> le <code>csrf_token</code> obtenu à la connexion. Succès : réponse <code>303</code> (redirection) ; refus : <code>400</code>, <code>403</code> ou <code>404</code> avec un message.</p>
<pre><code>curl -s -o /dev/null -w "%{{http_code}}" https://SERVEUR:5443/users/disable -H "Authorization: Bearer TOKEN" \
  --data-urlencode "csrf_token=CSRF" --data-urlencode "dn=CN=Jean Dupont,OU=Utilisateurs,DC=exemple,DC=local"</code></pre>{write}</div>
<div class="card"><h2>4. Se déconnecter</h2><pre><code>curl -s -X POST https://SERVEUR:5443/api/v1/logout -H "Authorization: Bearer TOKEN"</code></pre>
<p class="hint">La session expire aussi seule après la durée d'inactivité. Chaque action est journalisée au nom du compte connecté, comme dans l'interface. La liste des routes en JSON : <a href="/api-docs?format=json">/api-docs?format=json</a>.</p></div>"##,
        intro=intro("Automatiser AD Web depuis un script (PowerShell, Bash, Python) : connexion avec un compte AD, lecture en JSON, actions avec les mêmes contrôles que l'interface."),
        read=read, write=write))
}

/// Saisie du second facteur.
pub fn mfa_page(csrf:&str, error:Option<&str>) -> String {
    let err = error.map(|x| format!("<p class=\"alert\" role=\"alert\">{}</p>", e(x))).unwrap_or_default();
    layout_at("/mfa", "Second facteur", csrf, &format!(r#"<div class="card"><h1>Second facteur</h1>{err}
<form method="post" action="/mfa"><input type="hidden" name="csrf_token" value="{c}">
<label>Code TOTP ou code de secours<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label>
<button>Vérifier</button></form></div>"#, c=e(csrf), err=err))
}

/// Enrôlement TOTP : le secret et l'URI ne sont affichés que sur cette page.
pub fn mfa_enroll_page(csrf:&str, secret:&str, uri:&str, error:Option<&str>) -> String {
    let err = error.map(|x| format!("<p class=\"alert\" role=\"alert\">{}</p>", e(x))).unwrap_or_default();
    layout_at("/mfa", "Enrôlement MFA", csrf, &format!(r#"<div class="card"><h1>Enrôlement du second facteur</h1>{err}
<p>Ajoutez cette URI dans votre application TOTP, puis saisissez un code à 6 chiffres pour valider.</p>
<p><code>{uri}</code></p>
<p class="muted">Secret : <code>{secret}</code> — ne le partagez pas.</p>
<form method="post" action="/mfa/enroll"><input type="hidden" name="csrf_token" value="{c}">
<input type="hidden" name="secret" value="{secret}"><label>Code TOTP<input name="code" inputmode="numeric" autocomplete="one-time-code" required></label>
<button>Valider l'enrôlement</button></form></div>"#, c=e(csrf), uri=e(uri), secret=e(secret), err=err))
}

pub fn reports_page(csrf:&str, domain:&str) -> String {
    layout_at("/rapports", "Rapports", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Export JSON — domaine {domain}</h2></div><ul>
<li><a href="/api/v1/users">Utilisateurs</a></li><li><a href="/api/v1/groups">Groupes</a></li>
<li><a href="/api/v1/computers">Ordinateurs</a></li><li><a href="/api/v1/ous">Unités d'organisation</a></li>
<li><a href="/api/v1/gpos">GPO</a></li><li><a href="/api/v1/laps">LAPS (sans secrets)</a></li>
<li><a href="/api/v1/locked">Comptes verrouillés</a></li><li><a href="/api/v1/deleted">Corbeille</a></li>
<li><a href="/api/v1/shares">Partages</a></li></ul></div>
<div class="card"><h2>Journal d'audit</h2><p>Les écritures sont journalisées dans <code>data/audit.jsonl</code> : connexions, déverrouillages, départs, restaurations.</p><a href="/audit">Consulter</a></div>"#, domain=e(domain)))
}

pub fn css() -> &'static str { CSS }

pub fn urlencode(value:&str)->String {
    let mut out=String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z'|b'a'..=b'z'|b'0'..=b'9'|b'-'|b'_'|b'.'|b'~'=>out.push(b as char),
            _=>out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn custom_css(value:&str)->String { sanitize_css(value) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_form_escapes_csrf() {
        let page = login_page("<x>", Some("<script>"), &LoginInfo::default());
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;x&gt;"));
    }

    fn sample_user(enabled: bool) -> User {
        User { dn: "CN=A,DC=x".into(), sam_account_name: "a".into(), display_name: "A".into(), email: String::new(),
            enabled, locked: false, password_never_expires: false, last_logon: None, groups: vec![] }
    }

    #[test]
    fn users_page_shows_total_truncation_and_pager() {
        let page = Page { items: vec![sample_user(true)], total: 20_000, truncated: true, page: 2, per_page: 50 };
        let text = |t: &str| UserSearch { text: t.into(), ..Default::default() };
        let html = users_page("t", &page, "d", &text("a&b"), "DC=d", true, &[], &[], &NamingView::default());
        assert!(html.contains("20000 compte(s) au moins"));
        assert!(html.contains("Résultats tronqués"));
        assert!(html.contains("filter=a%26b&amp;page=1") && html.contains("filter=a%26b&amp;page=3"));
        let single = Page { items: vec![sample_user(true)], total: 1, truncated: false, page: 1, per_page: 50 };
        let html = users_page("t", &single, "d", &text(""), "DC=d", true, &[], &[], &NamingView::default());
        assert!(!html.contains("Résultats tronqués") && !html.contains("Suivant"));
    }

    #[test]
    fn users_page_keeps_advanced_criteria_in_form_and_pager() {
        let page = Page { items: vec![sample_user(true)], total: 120, truncated: false, page: 2, per_page: 50 };
        let q = UserSearch { text: String::new(), state: UserState::Locked,
            ou: "OU=A\"><b>,DC=x".into(), group: "Compta & Paie".into() };
        let html = users_page("t", &page, "d", &q, "DC=d", true, &[], &[], &NamingView::default());
        assert!(html.contains("state=locked&amp;ou=OU%3DA%22%3E%3Cb%3E%2CDC%3Dx&amp;group=Compta%20%26%20Paie&amp;page=3"), "{html}");
        assert!(html.contains("<option value=\"locked\" selected>"));
        assert!(!html.contains("<b>") && html.contains("OU=A&quot;&gt;&lt;b&gt;,DC=x"));
    }

    #[test]
    fn directory_paths_are_readable_without_dn_jargon() {
        assert_eq!(container_path("OU=Paris,OU=Compta,DC=selest,DC=local"), "Compta › Paris");
        assert_eq!(container_path("DC=selest,DC=local"), "");
        assert_eq!(location_of("CN=Dupont\\, Jean,OU=Compta,DC=x"), "Compta");
        assert_eq!(location_of("CN=Users,DC=x"), "Racine du domaine");
        assert_eq!(ou_depth("OU=Paris,OU=Compta,DC=x"), 1);
        assert_eq!(fmt_when(Some("20261126101500.0Z")), "26/11/2026 10:15 UTC");
        assert_eq!(fmt_when(Some("2026-11-20T10:00:00Z")), "20/11/2026 10:00 UTC");
        assert_eq!(fmt_when(None), "—");
    }

    #[test]
    fn ou_select_keeps_unknown_current_value_and_escapes() {
        let ou = |n: &str| OrganizationalUnit { dn: format!("OU={n},DC=x"), name: n.into(), description: String::new(), block_inheritance: false };
        let ous = vec![ou("B"), ou("A")];
        let html = ou_options(&ous, &[], "OU=Z\"><i>,DC=x");
        assert!(html.find(">A<").unwrap() < html.find(">B<").unwrap(), "triées par chemin : {html}");
        assert!(html.contains("selected") && !html.contains("<i>"));
    }

    #[test]
    fn offboard_target_is_never_guessed_and_dc_ou_is_never_offered() {
        let ou = |n: &str| OrganizationalUnit { dn: format!("OU={n},DC=x"), name: n.into(), description: String::new(), block_inheritance: false };
        let card = |ous: &[OrganizationalUnit]| { let h = user_detail_page("t", &sample_user(true), &[], true, false, false, ous, "DC=x");
            let i = h.find("action=\"/users/offboard\"").unwrap(); h[i..i + h[i..].find("</form>").unwrap()].to_string() };
        let sans = card(&[ou("Stagiaires"), ou("Domain Controllers")]);
        assert!(!sans.contains("OU=Anciens") && sans.contains("<option value=\"\" selected>— Choisir —") && sans.contains("required"), "{sans}");
        assert!(!sans.contains("Domain Controllers"), "{sans}");
        let avec = card(&[ou("Anciens")]);
        assert!(avec.contains("<option value=\"OU=Anciens,DC=x\" selected>") && !avec.contains("— Choisir —"), "{avec}");
    }

    #[test]
    fn computers_page_protects_domain_controllers_and_flags_inactive() {
        let c = |name: &str, dn: &str, os: &str, last: Option<&str>| Computer { dn: dn.into(), name: name.into(), enabled: true, os: os.into(), last_logon: last.map(Into::into), is_dc: false };
        let list = vec![c("DC1", "CN=DC1,OU=Domain Controllers,DC=x", "Windows Server 2022", Some(&chrono::Utc::now().to_rfc3339())),
                        c("PC-OLD", "CN=PC-OLD,OU=Postes,DC=x", "Windows 10 Pro", Some("2020-01-01T00:00:00Z"))];
        let html = computers_page("t", &list, false, true, true, &[], "DC=x", "", 2);
        assert!(html.contains("Contrôleur de domaine") && html.contains("protégé"));
        assert_eq!(html.matches("<summary>Gérer</summary>").count(), 1, "pas d'action sur le DC");
        assert!(html.contains("badge warn") && html.contains("inactif"));
        assert!(!html.contains("OU=Postes") || html.contains("value=\"CN=PC-OLD,OU=Postes,DC=x\""));
    }

    #[test]
    fn dc_flag_protects_and_move_never_offers_current_location() {
        let ou = |n: &str| OrganizationalUnit { dn: format!("OU={n},DC=x"), name: n.into(), description: String::new(), block_inheritance: false };
        let ous = vec![ou("Postes"), ou("Serveurs")];
        // Contrôleur rangé hors de « Domain Controllers » : reconnu par userAccountControl.
        let dc = Computer { dn: "CN=AD2,OU=Serveurs,DC=x".into(), name: "AD2".into(), enabled: true, os: "Windows Server 2022".into(), last_logon: None, is_dc: true };
        let pc = Computer { dn: "CN=PC1,OU=Postes,DC=x".into(), name: "PC1".into(), enabled: true, os: "Windows 11".into(), last_logon: None, is_dc: false };
        let html = computers_page("t", &[dc, pc], false, true, true, &ous, "DC=x", "", 2);
        assert!(html.contains("protégé") && html.matches("<summary>Gérer</summary>").count() == 1, "{html}");
        let i = html.find("action=\"/computers/move\"").unwrap(); let f = &html[i..i + html[i..].find("</form>").unwrap()];
        assert!(!f.contains("value=\"OU=Postes,DC=x\"") && f.contains("value=\"OU=Serveurs,DC=x\""), "{f}");
        // Fiche utilisateur : même règle, virgule échappée comprise.
        let mut u = sample_user(true); u.dn = r"CN=Dupont\, Jean,OU=Postes,DC=x".into();
        let h = user_detail_page("t", &u, &[], true, false, false, &ous, "DC=x");
        let i = h.find("action=\"/users/move\"").unwrap(); let f = &h[i..i + h[i..].find("</form>").unwrap()];
        assert!(!f.contains("value=\"OU=Postes,DC=x\"") && f.contains("CN=Users,DC=x"), "{f}");
    }

    #[test]
    fn profile_cards_flag_expired_and_must_change() {
        let p = ad_core::models::UserProfile { must_change: true, pwd_expires: Some("2020-01-01T00:00:00Z".into()),
            account_expires: Some("2020-02-01T00:00:00Z".into()), bad_pwd_count: 3, manager: "CN=Chef\\, Paul,OU=X,DC=x".into(), ..Default::default() };
        let h = profile_cards(&p, false);
        assert!(h.contains("à changer à la prochaine connexion") && h.matches("badge bad\">expiré").count() == 2, "{h}");
        assert!(h.contains(">Chef, Paul</a>") && !h.contains("Profil Windows"));
        assert!(profile_cards(&p, true).contains("n'expire jamais"));
    }

    #[test]
    fn domains_page_offers_disconnect_per_domain() {
        let ctx = |d: &str| ad_core::models::AuthContext { id: d.into(), server: "srv".into(), port: 636, ssl: true, start_tls: false,
            base_dn: "DC=x".into(), bind_dn: "u".into(), domain: d.into(), username: "u".into(), role: ad_core::models::Role::Operator, groups: vec![] };
        let html = domains_page("tok", &[ctx("a.local"), ctx("b<x>.local")], "a.local", None);
        assert_eq!(html.matches("action=\"/domains/disconnect\"").count(), 2);
        assert_eq!(html.matches("action=\"/domains/switch\"").count(), 1, "pas de bouton Utiliser sur le domaine actif");
        assert!(!html.contains("b<x>") && html.contains("b&lt;x&gt;.local") && html.contains("LDAPS"));
        // Une lecture en échec n'empêche pas les autres cartes.
        let details: DomainDetails = (Err("refus <x>".into()), Ok(vec![ad_core::models::FsmoRole { role: "Émulateur PDC".into(), server: "SRVDC2022".into(), site: "Site".into(), error: None }]), Ok(vec![]));
        let full = domains_page("tok", &[ctx("a.local")], "a.local", Some(&details));
        assert!(full.contains("Lecture impossible : refus &lt;x&gt;") && full.contains("SRVDC2022") && full.contains("Aucun contrôleur"));
    }

    #[test]
    fn detail_offers_enable_for_disabled_and_disable_for_active_without_fake_option() {
        let off = user_detail_page("t", &sample_user(false), &[], true, false, false, &[], "DC=x");
        assert!(off.contains("/users/enable") && !off.contains("/users/disable"));
        let on = user_detail_page("t", &sample_user(true), &[], true, false, false, &[], "DC=x");
        assert!(on.contains("/users/disable") && !on.contains("/users/enable"));
        assert!(!on.contains("shared_mailbox") && !on.contains("partagée"));
        let ro = user_detail_page("t", &sample_user(false), &[], false, false, false, &[], "DC=x");
        assert!(!ro.contains("/users/enable"));
    }

    #[test]
    fn update_page_shows_progress_and_refreshes_only_while_working() {
        use crate::updater::UpdateProgress;
        let release: Result<ad_core::update::ReleaseInfo, String> = Err("hors ligne".into());
        let state = ad_core::update::UpdateState::default();
        let base = |progress: Option<UpdateProgress>, pending: bool| UpdateView { current: "1.8.0", target: "linux-x86_64", repo: "o/r",
            signing_keys: 1, pubkey_set: true, release: &release, newer: false, newer_releases: &[], check_hours: 6, state: &state,
            has_previous: false, exe: None, progress, current_is_pending: pending };
        let running = UpdateProgress { step: 3, done: 7 << 20, total: Some(14 << 20), running: true, version: "v1.9.0".into(), ..Default::default() };
        assert_eq!(running.percent(), 53);
        let html = update_page("t", &base(Some(running), false));
        assert!(html.contains(r#"<meta http-equiv="refresh" content="2;url=/update">"#));
        assert!(html.contains(r#"<progress class="upd" max="100" value="53""#) && html.contains("7.0 Mo / 14.0 Mo") && html.contains("Téléchargement de v1.9.0"));
        assert!(html.contains(r#"<li class="done">"#) && html.contains(r#"<li class="cur">"#));
        let health = update_page("t", &base(None, true));
        assert!(health.contains(r#"content="5;url=/update""#) && health.contains("Contrôle de santé de la nouvelle version"));
        let idle = update_page("t", &base(None, false));
        assert!(!idle.contains("http-equiv=\"refresh\"") && !idle.contains("<progress"));
        assert!(restart_page("t", "ok").contains(r#"content="20;url=/update""#));
        assert_eq!(UpdateProgress { step: 5, ..Default::default() }.percent(), 100);
    }

    #[test]
    fn dashboard_shows_tiles_gauge_and_role_specific_actions() {
        let stats = ad_core::models::AccountStats { users_total: 120, users_enabled: 100, users_disabled: 20, users_locked: 2,
            users_expiring: 3, groups_total: 40, groups_empty: 5, truncated: true, ..Default::default() };
        let base = |admin: bool| DashboardView { domain: "<d>", stats: Some(&stats), stats_error: None, score: Some(72), audit: &[],
            admin, writer: admin, update: None, last_pw_audit: None, snapshot_today: Some(false), favorites: Vec::new(), certs: None, sites: Vec::new() };
        let html = dashboard_page("t", &base(true));
        assert!(html.contains("&lt;d&gt;") && !html.contains("<d>"));
        assert!(html.contains(r#"<span class="kpi-n">120</span>"#) && html.contains("100 actifs") && html.contains("5 vides"));
        assert!(html.contains("kpi bad") && html.contains("kpi warn"), "verrouillés et expirants mis en évidence");
        assert!(html.contains("Résultats tronqués") && html.contains("aria-label=\"Note de sécurité 72 sur 100\""));
        assert!(html.contains("aucun audit des mots de passe") && html.contains("photo du domaine"));
        let reader = dashboard_page("t", &base(false));
        assert!(!reader.contains("aucun audit des mots de passe") && !reader.contains("/diagnostic"));
        let down = dashboard_page("t", &DashboardView { stats: None, stats_error: Some("<ldap>"), ..base(false) });
        assert!(down.contains("Statistiques indisponibles : &lt;ldap&gt;"));
    }

    #[test]
    fn audit_page_renders_columns_and_filter() {
        let page = ad_core::audit::AuditPage {
            entries: vec![serde_json::json!({"ts":"t","event":"login","actor":"<a>","domain":"d","ip":"203.0.113.9","ok":false,"detail":"x"})],
            total: 120, page: 1, per_page: 50 };
        let html = audit_page("t", &page, "login");
        assert!(html.contains("203.0.113.9") && html.contains("échec") && html.contains("&lt;a&gt;"));
        assert!(html.contains("/audit?event=login&amp;page=2"));
    }

    #[test]
    fn urlencode_encodes_dn_separators() {
        assert_eq!(urlencode("CN=Dupont,DC=selest"), "CN%3DDupont%2CDC%3Dselest");
    }
}
