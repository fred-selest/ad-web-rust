//! Rendu HTML : functions pures, échappement systématique de toute donnée annuaire.

use ad_core::models::{Computer, Finding, Group, Page, SearchHit, SecuritySnapshot, User, UserSearch, UserState};
use ad_core::offboarding::{OffboardReport, StepRecord};
use ad_core::security::{escape_html as e, sanitize_css};
use serde_json::Value;

const CSS: &str = include_str!("../static/app.css");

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
    ]),
    ("Partages & M365", &[
        ("/partages", "Partages du serveur", "🗂️", 0), ("/partages/domaine", "Partages publiés", "🗄️", 1), ("/m365", "Microsoft 365", "☁️", 2),
    ]),
    ("Sécurité", &[
        ("/security", "Sécurité", "🛡️", 2), ("/password-audit", "Audit des mots de passe", "🔍", 2),
        ("/password-policy", "Stratégie de mot de passe", "📏", 2), ("/history", "Journal des changements", "🕰️", 2),
        ("/audit", "Journal d'audit", "📒", 2), ("/rapports", "Exports", "📤", 2),
    ]),
    ("Administration", &[
        ("/domains", "Domaines", "🌐", 0), ("/diagnostic", "Diagnostic", "🩺", 2), ("/update", "Mise à jour", "⬆️", 2),
        ("/setup/https", "Configuration HTTPS", "🔏", 2),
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
<meta name=\"description\" content=\"Interface d'administration Active Directory\"><link rel=\"stylesheet\" href=\"/static/app.css\">";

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

pub fn users_page(csrf:&str, page:&Page<User>, domain:&str, q:&UserSearch, base_dn:&str, can_write:bool, templates:&[ad_core::templates::UserTemplate]) -> String {
    let users = &page.items;
    let rows: String = users.iter().map(|u| format!(
        "<tr><td data-label=\"Nom\"><a href=\"/users/detail?dn={}\">{}</a></td><td data-label=\"Compte\">{}</td><td data-label=\"Email\">{}</td><td data-label=\"État\"><span class=\"badge {}\">{}</span></td><td data-label=\"Groupes\">{}</td></tr>",
        e(&urlencode(&u.dn)), e(&u.display_name), e(&u.sam_account_name), e(&u.email),
        if u.enabled {"ok"} else {"off"}, if u.enabled {"actif ✓"} else {"désactivé ✘"},
        e(&u.groups.iter().map(|g| rdn_value(g)).collect::<Vec<_>>().join(", ")))).collect();
    let empty = if users.is_empty() { r#"<div class="empty-state"><p>Aucun compte ne correspond aux critères.</p><p class="muted">Élargissez le filtre ou videz les champs.</p></div>"# } else { "" };
    let trunc = if page.truncated { TRUNC_NOTE } else { "" };
    let base = users_base(q);
    let sel = |v: UserState| if q.state == v { " selected" } else { "" };
    let options: String = templates.iter().map(|t| format!("<option value=\"{}\">{}</option>", e(&t.id), e(&t.name))).collect();
    let tpl = if templates.is_empty() { String::new() } else {
        format!(r#"<label>Modèle<select name="template"><option value="">(aucun)</option>{options}</select></label> "#) };
    let create = if !can_write { String::new() } else { format!(r#"<details class="card"><summary>Créer un compte</summary><form method="post" action="/users/create">
<input type="hidden" name="csrf_token" value="{c}">{tpl}
<label>Compte<input name="sam" required></label> <label>Nom<input name="surname"></label> <label>Prénom<input name="given_name"></label>
<label>Nom affiché<input name="display_name"></label> <label>Email<input name="email" type="email"></label>
<label>OU de destination<input name="target_ou" placeholder="OU=Utilisateurs,{bdn}"></label>
<label>Mot de passe initial<input name="password" type="password" minlength="12" required autocomplete="new-password"></label>
<p class="muted">OU vide : celle du modèle, sinon OU=Utilisateurs. Les groupes du modèle sont ajoutés après la création.</p>
<button>Créer</button></form></details>"#, c=e(csrf), bdn=e(base_dn), tpl=tpl) };
    let body=format!(r#"<p class="muted">Domaine : {domain} · {total} compte(s){plus}</p>
{create}<form method="get" action="/users" class="search adv"><input name="filter" value="{filter}" placeholder="Filtrer les comptes" aria-label="Texte">
<select name="state" aria-label="État"><option value=""{s0}>Tous les états</option><option value="locked"{s1}>Verrouillés</option><option value="disabled"{s2}>Désactivés</option></select>
<input name="ou" value="{ou}" placeholder="OU (DN, ex. OU=Compta,DC=…)" aria-label="OU">
<input name="group" value="{group}" placeholder="Groupe (nom ou DN)" aria-label="Groupe"><button>Filtrer</button></form>
{trunc}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Nom</th><th scope="col">Compte</th><th scope="col">Email</th><th scope="col">État</th><th scope="col">Groupes</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>{pager}"#,
        domain=e(domain), total=page.total, plus=if page.truncated {" au moins"} else {""},
        filter=e(&q.text), ou=e(&q.ou), group=e(&q.group),
        s0=sel(UserState::Any), s1=sel(UserState::Locked), s2=sel(UserState::Disabled),
        rows=rows, trunc=trunc, pager=pager(&base, page.page, page.pages()), create=create, empty=empty);
    layout_at("/users", "Utilisateurs", csrf, &body)
}

pub fn user_detail_page(csrf:&str, u:&User, plan:&[String], can_write:bool, can_delete:bool, favorite:bool) -> String {
    let steps: String = plan.iter().map(|s| format!("<li>{}</li>", e(s))).collect();
    let toggle = if u.enabled {
        format!(r#"<div class="card"><h2>Désactiver le compte</h2><form method="post" action="/users/disable">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<button class="danger">Désactiver</button></form></div>"#, c=e(csrf), dn=e(&u.dn))
    } else {
        format!(r#"<div class="card"><h2>Réactiver le compte</h2><form method="post" action="/users/enable">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<button>Réactiver</button></form></div>"#, c=e(csrf), dn=e(&u.dn))
    };
    let actions = if can_write {
        format!(r#"{toggle}<div class="card"><h2>Départ d'un collaborateur</h2><ol>{steps}</ol>
<p class="muted">Un rapport est enregistré (OU et groupes d'origine) ; le départ est annulable depuis les <a href="/users/offboard/reports">rapports de départ</a>, sauf le changement de mot de passe.</p>
<form method="post" action="/users/offboard"><input type="hidden" name="csrf_token" value="{c}">
<input type="hidden" name="dn" value="{dn}"><label>OU de destination<input name="target_ou" value="{ou}"></label>
<button class="danger">Appliquer le départ</button></form></div>
{edit}{reset}"#, toggle=toggle, c=e(csrf), dn=e(&u.dn), steps=steps,
            ou=e(&format!("OU=Anciens,{}", u.dn.to_ascii_uppercase().find("DC=").map(|i| &u.dn[i..]).unwrap_or(""))),
            edit=format!(r#"<div class="card"><h2>Modifier le compte</h2><form method="post" action="/users/edit">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Nom affiché<input name="display_name" value="{dnsp}"></label> <label>Prénom<input name="given_name"></label>
<label>Nom<input name="surname"></label> <label>Email<input name="email" type="email" value="{mail}"></label>
<button>Enregistrer</button></form></div>"#, c=e(csrf), dn=e(&u.dn), dnsp=e(&u.display_name), mail=e(&u.email)),
            reset=format!(r#"<div class="card"><h2>Réinitialiser le mot de passe</h2><form method="post" action="/users/reset">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Nouveau mot de passe (vide = généré)<input name="password" type="password" minlength="12" autocomplete="new-password"></label>
<label>Confirmation<input name="confirm" type="password" autocomplete="new-password"></label>
<label><input type="checkbox" name="must_change" value="1" checked> Changer à la prochaine connexion</label>
<button class="danger">Réinitialiser</button></form></div>
<div class="card"><h2>Déplacer le compte</h2><form method="post" action="/users/move">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>OU de destination (DN)<input name="target_ou" required placeholder="OU=Utilisateurs,DC=…"></label>
<button>Déplacer</button></form></div>{del}"#, c=e(csrf), dn=e(&u.dn),
            del=if can_delete { delete_card(csrf, "/users/delete", &u.dn, "Supprimer le compte",
                "Suppression définitive (restaurable depuis la corbeille AD si elle est activée).") } else { String::new() }))
    } else {
        "<div class=\"card\"><p class=\"muted\">Lecture seule : aucune action d'écriture autorisée.</p></div>".to_string()
    };
    let body=format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2><span class="muted">{sam}</span>{fav}</div>
<dl class="props">
<dt>DN</dt><dd><code>{dn}</code></dd>
<dt>Email</dt><dd>{mail}</dd>
<dt>État</dt><dd><span class="badge {bst}">{bsym}</span></dd>
<dt>Verrouillé</dt><dd>{lock}</dd>
<dt>Mot de passe non expirable</dt><dd>{pne}</dd>
<dt>Dernière connexion</dt><dd>{last}</dd>
<dt>Groupes</dt><dd>{grp}</dd>
</dl></div>{actions}"#,
        name=e(&u.display_name), sam=e(&u.sam_account_name), dn=e(&u.dn), mail=e(&u.email),
        bst=if u.enabled {"ok"} else {"off"}, bsym=if u.enabled {"actif ✓"} else {"inactif ✘"},
        lock=if u.locked {"oui ✘"} else {"non ✓"},
        pne=if u.password_never_expires {"oui"} else {"non"},
        last=e(&u.last_logon.as_deref().map(fmt_date).unwrap_or_else(|| "jamais".into())),
        grp=if u.groups.is_empty() { "<span class=\"muted\">aucun</span>".to_string() } else { u.groups.iter().map(|g| if g.contains('=') {
            format!("<a href=\"/groups/detail?dn={}\">{}</a>", urlencode(g), e(&rdn_value(g))) } else { e(g) }).collect::<Vec<_>>().join(", ") },
        actions=actions, fav=favorite_button(csrf, &u.dn, "user", &u.display_name, favorite));
    layout_at("/users", "Fiche utilisateur", csrf, &body)
}

/// Valeur du premier RDN avec sa casse d'origine (`CN=Jean Dupont,OU=…` -> `Jean Dupont`).
fn rdn_value(dn: &str) -> String {
    let rdn = ad_core::offboarding::rdn_of(dn);
    rdn.split_once('=').map(|(_, v)| v.replace("\\,", ",")).unwrap_or_else(|| rdn.to_string())
}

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

/// Carte de suppression (Admin) : confirmation explicite par case à cocher, sans JavaScript.
fn delete_card(csrf:&str, action:&str, dn:&str, title:&str, note:&str) -> String {
    format!(r#"<div class="card"><h2>{t}</h2><p class="muted">{n}</p><form method="post" action="{a}">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label><input type="checkbox" name="confirm" value="1" required> Je confirme la suppression</label>
<button class="danger">Supprimer</button></form></div>"#, t=e(title), n=e(note), a=e(action), c=e(csrf), dn=e(dn))
}

pub fn groups_page(csrf:&str, groups:&[Group], truncated:bool, can_write:bool, default_ou:&str) -> String {
    let rows: String = groups.iter().map(|g| format!("<tr><td data-label=\"Groupe\"><a href=\"/groups/detail?dn={}\">{}</a></td><td data-label=\"Description\">{}</td><td data-label=\"Membres\">{}</td></tr>",
        urlencode(&g.dn), e(&g.name), e(&g.description), g.member_count)).collect();
    let empty = if groups.is_empty() { r#"<div class="empty-state"><p>Aucun groupe dans ce domaine.</p></div>"# } else { "" };
    let create = if can_write { format!(r#"<details class="card"><summary>Créer un groupe</summary><form method="post" action="/groups/create">
<input type="hidden" name="csrf_token" value="{c}">
<label>Nom<input name="name" required maxlength="63"></label>
<label>Description<input name="description" maxlength="256"></label>
<label>Étendue<select name="scope"><option value="global">Globale</option><option value="domainlocal">Domaine local</option><option value="universal">Universelle</option></select></label>
<label>Type<select name="kind"><option value="security">Sécurité</option><option value="distribution">Distribution</option></select></label>
<label>OU (DN)<input name="ou" value="{ou}" required></label>
<button>Créer</button></form></details>"#, c=e(csrf), ou=e(default_ou)) } else { String::new() };
    layout_at("/groups", "Groupes", csrf, &format!(r#"{create}{trunc}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Groupe</th><th scope="col">Description</th><th scope="col">Membres</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        rows=rows, trunc=if truncated { TRUNC_NOTE } else { "" }, empty=empty, create=create))
}

pub fn group_detail_page(csrf:&str, g:&ad_core::models::GroupDetail, can_write:bool, favorite:bool, can_delete:bool) -> String {
    let rows: String = g.members.iter().map(|m| {
        let action = if can_write {
            format!(r#"<form method="post" action="/groups/remove" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{g}"><input type="hidden" name="member" value="{m}"><button class="danger">Retirer</button></form>"#,
                c=e(csrf), g=e(&g.dn), m=e(m))
        } else { String::new() };
        format!("<tr><td data-label=\"Membre\">{}</td><td data-label=\"DN\"><code>{}</code></td><td data-label=\"Action\">{}</td></tr>",
            e(&rdn_value(m)), e(m), action)
    }).collect();
    let empty = if g.members.is_empty() { r#"<div class="empty-state"><p>Aucun membre direct.</p></div>"# } else { "" };
    let add = if can_write { format!(r#"<div class="card"><h2>Ajouter un membre</h2><form method="post" action="/groups/add">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Compte (identifiant ou DN)<input name="member" required placeholder="jdupont"></label>
<button>Ajouter</button></form></div>"#, c=e(csrf), dn=e(&g.dn)) } else { String::new() };
    let del = if can_delete && !g.privileged {
        delete_card(csrf, "/groups/delete", &g.dn, "Supprimer le groupe", "Les membres ne sont pas supprimés, seule leur appartenance disparaît.")
    } else { String::new() };
    let glinks = |v: &[String]| if v.is_empty() { "<span class=\"muted\">(aucun)</span>".to_string() } else {
        v.iter().map(|d| format!("<a href=\"/groups/detail?dn={}\">{}</a>", urlencode(d), e(&rdn_value(d)))).collect::<Vec<_>>().join(", ") };
    let edit = if can_write && !g.privileged || can_delete { format!(r#"<div class="card"><h2>Description</h2><form method="post" action="/groups/edit">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}">
<label>Description<input name="description" value="{d}" maxlength="256"></label><button>Enregistrer</button></form></div>"#,
        c=e(csrf), dn=e(&g.dn), d=e(&g.description)) } else { String::new() };
    let body = format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{name}</h2>{priv}{fav}</div>
<dl class="props"><dt>DN</dt><dd><code>{dn}</code></dd><dt>Description</dt><dd>{desc}</dd><dt>Membres directs</dt><dd>{n}</dd>
<dt>Membre de</dt><dd>{mof}</dd><dt>Groupes imbriqués</dt><dd>{nested}</dd></dl></div>
{edit}{trunc}{add}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Membre</th><th scope="col">DN</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>{del}
<p><a href="/groups">← Retour aux groupes</a></p>"#,
        name=e(&g.name), dn=e(&g.dn), desc=e(&g.description), n=g.members.len(),
        priv=if g.privileged { "<span class=\"badge off\">privilégié</span>" } else { "" },
        trunc=if g.truncated { TRUNC_NOTE } else { "" }, add=add, rows=rows, empty=empty, del=del,
        mof=glinks(&g.member_of), nested=glinks(&g.nested_groups), edit=edit,
        fav=favorite_button(csrf, &g.dn, "group", &g.name, favorite));
    layout_at("/groups", "Détail du groupe", csrf, &body)
}

pub fn computers_page(csrf:&str, computers:&[Computer], truncated:bool, can_write:bool, can_delete:bool) -> String {
    let rows: String = computers.iter().map(|c| {
        let actions = if can_write {
            let toggle = format!(r#"<form method="post" action="/computers/toggle" class="inline"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><input type="hidden" name="enable" value="{v}"><button{cls}>{l}</button></form>"#,
                t=e(csrf), dn=e(&c.dn), v=if c.enabled {"0"} else {"1"}, cls=if c.enabled {" class=\"danger\""} else {""},
                l=if c.enabled {"Désactiver"} else {"Activer"});
            let mv = format!(r#"<form method="post" action="/computers/move" class="inline"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><input name="target_ou" required placeholder="OU=…" aria-label="OU de destination"><button>Déplacer</button></form>"#,
                t=e(csrf), dn=e(&c.dn));
            let del = if can_delete { format!(r#"<form method="post" action="/computers/delete" class="inline"><input type="hidden" name="csrf_token" value="{t}"><input type="hidden" name="dn" value="{dn}"><label><input type="checkbox" name="confirm" value="1" required> confirmer</label><button class="danger">Supprimer</button></form>"#,
                t=e(csrf), dn=e(&c.dn)) } else { String::new() };
            format!("<td data-label=\"Actions\">{toggle}{mv}{del}</td>")
        } else { String::new() };
        format!("<tr><td data-label=\"Nom\">{}</td><td data-label=\"État\"><span class=\"badge {}\">{}</span></td><td data-label=\"Système\">{}</td><td data-label=\"Dernière connexion\">{}</td>{}</tr>",
            e(&c.name), if c.enabled {"ok"} else {"off"}, if c.enabled {"actif ✓"} else {"désactivé ✘"}, e(&c.os), e(&c.last_logon.as_deref().map(|d| fmt_day(Some(d))).unwrap_or_else(|| "jamais".into())), actions)
    }).collect();
    let empty = if computers.is_empty() { r#"<div class="empty-state"><p>Aucun ordinateur dans ce domaine.</p></div>"# } else { "" };
    let head_actions = if can_write { "<th scope=\"col\">Actions</th>" } else { "" };
    layout_at("/computers", "Ordinateurs", csrf, &format!(r#"{trunc}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Nom</th><th scope="col">État</th><th scope="col">Système</th><th scope="col">Dernière connexion</th>{ha}</tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>
<p class="muted">Les contrôleurs de domaine sont toujours refusés (désactivation, déplacement, suppression).</p>"#,
        rows=rows, trunc=if truncated { TRUNC_NOTE } else { "" }, empty=empty, ha=head_actions))
}

pub fn search_page(csrf:&str, query:&str, hits:&[SearchHit]) -> String {
    let rows: String = hits.iter().map(|h| format!("<tr><td data-label=\"Type\"><span class=\"badge off\">{}</span></td><td data-label=\"Nom\">{}</td><td data-label=\"Détail\">{}</td><td data-label=\"Domaine\">{}</td></tr>",
        e(&format!("{:?}", h.kind)), e(&h.label), e(&h.subtitle), e(&h.domain))).collect();
    let empty = if hits.is_empty() && !query.is_empty() { format!(r#"<div class="empty-state"><p>Aucun résultat pour « {q} ».</p><p class="muted">Essayez une partie du nom, un surnom (samAccountName) ou un DN.</p></div>"#, q = e(query)) } else { String::new() };
    layout_at("/search", "Recherche", csrf, &format!(r#"<form method="get" action="/search" class="search"><input name="q" value="{q}" placeholder="Compte, groupe, machine…" aria-label="Recherche"><button>Rechercher</button></form>
<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Type</th><th scope="col">Nom</th><th scope="col">Détail</th><th scope="col">Domaine</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        q=e(query), rows=rows, empty=empty))
}

pub fn domains_page(csrf:&str, domains:&[String], active:&str) -> String {
    let items: String = domains.iter().map(|d| {
        let sel = if d == active { " (actif)" } else { "" };
        format!("<li>{name}<form method=\"post\" action=\"/domains/switch\" class=\"inline\"><input type=\"hidden\" name=\"csrf_token\" value=\"{c}\"><input type=\"hidden\" name=\"domain\" value=\"{d}\"><button>Utiliser</button></form> \
<form method=\"post\" action=\"/domains/disconnect\" class=\"inline\"><input type=\"hidden\" name=\"csrf_token\" value=\"{c}\"><input type=\"hidden\" name=\"domain\" value=\"{d}\"><button class=\"danger\">Déconnecter</button></form></li>",
            name=e(&format!("{d}{sel}")), c=e(csrf), d=e(d))
    }).collect();
    let body=format!(r#"<div class="card"><h2>Domaines connectés</h2><ul>{items}</ul></div>
<div class="card"><h2>Connecter un domaine</h2><form method="post" action="/domains/connect">
<input type="hidden" name="csrf_token" value="{c}">
<p class="hint">Contrôleur et chiffrement fixés par la configuration du service : seul le compte change.</p>
<label>Utilisateur<input name="username" required autocomplete="username"></label>
<label>Mot de passe<input name="password" type="password" required autocomplete="current-password"></label>
<button>Connecter</button></form></div>"#, items=items, c=e(csrf));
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
<p>AD Web affiche alors les licences, les boîtes partagées, l'état de la synchronisation et les écarts de comptes entre l'annuaire et Microsoft 365. Accès en <strong>lecture seule</strong>.</p>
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
        format!("<p>{} {}</p>{}{}", m365_action(csrf, "test", "Tester la connexion", ""), renew, replace, disconnect)
    };
    format!(r#"{outcome}<div class="card"><div class="card-header"><h2 class="card-title">Connexion</h2><span class="badge ok">Connecté</span></div>
<dl class="props"><dt>Tenant</dt><dd><code>{tenant}</code></dd><dt>Application</dt><dd>{app}</dd><dt>Configurée par</dt><dd>{source}</dd>{when}<dt>Secret</dt><dd>{expiry}</dd></dl>{actions}</div>"#,
        tenant = e(&c.tenant_id))
}

fn m365_manual_form(csrf: &str) -> String {
    format!(r#"<details id="manuel"><summary>Saisie manuelle (application déjà créée dans Entra ID)</summary>
<ol class="hint"><li>Entra ID → Inscriptions d'applications → Nouvelle inscription (compte de cette organisation uniquement).</li>
<li>Autorisations d'API → Microsoft Graph → <em>Autorisations d'application</em> : <code>Organization.Read.All</code> et <code>User.Read.All</code>, puis « Accorder un consentement d'administrateur ».</li>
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
<p class="hint">Les droits demandés servent uniquement à créer l'application AD Web en lecture seule ; ils ne sont pas conservés. Le code expire au bout de 15 minutes.</p></div>"#,
            u = e(uri), code = e(user_code)),
        Stage::Working(step) => format!("<div class=\"card\"><p>{} en cours…</p></div>", e(step)),
        _ => String::new(),
    };
    let card = progress_card("Connexion à Microsoft 365", None, &STEPS, current, "Cette page se met à jour toute seule.");
    let cancel = if can_manage && matches!(stage, Stage::Waiting { .. }) { format!("<p>{}</p>", m365_action(csrf, "cancel", "Annuler", "btn secondary")) } else { String::new() };
    with_refresh(layout_at("/m365", "Microsoft 365", csrf, &format!("{head}{card}{cancel}")), 4, "/m365")
}

/// Page `/m365` : connexion puis, si connecté, données Graph (organisation, licences, boîtes, UPN).
pub fn m365_page(csrf:&str, conn:&str, data: Option<(&str, &str, &str, &str)>)->String {
    let data = match data {
        None => String::new(),
        Some((org, licenses, mailboxes, upn)) => format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Organisation & synchronisation</h2></div>{org}</div>
<div class="card"><div class="card-header"><h2 class="card-title">Licences</h2></div>{licenses}</div><div class="card"><div class="card-header"><h2 class="card-title">Boîtes partagées</h2></div>{mailboxes}</div>
<div class="card"><div class="card-header"><h2 class="card-title">Rapprochement UPN AD / Graph</h2></div>{upn}</div>"#),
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

pub fn ous_page(csrf:&str, ous:&[ad_core::models::OrganizationalUnit], can_manage:bool, base_dn:&str, can_gpo:bool) -> String {
    let rows: String = ous.iter().map(|o| {
        let del = if can_manage { format!(r#"<td data-label="Action"><form method="post" action="/ous/edit" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><input name="description" value="{d}" aria-label="Description" maxlength="256"><button>Enregistrer</button></form>
<form method="post" action="/ous/delete" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="dn" value="{dn}"><label><input type="checkbox" name="confirm" value="1" required> confirmer</label><button class="danger">Supprimer</button></form></td>"#,
            c=e(csrf), dn=e(&o.dn), d=e(&o.description)) } else { String::new() };
        let inherit = if can_gpo { format!(r#"<td data-label="Héritage GPO"><form method="post" action="/gpo/inheritance" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="target" value="{dn}"><input type="hidden" name="block" value="{v}">{state} <button>{l}</button></form></td>"#,
            c=e(csrf), dn=e(&o.dn), v=if o.block_inheritance {"0"} else {"1"}, l=if o.block_inheritance {"Rétablir"} else {"Bloquer"},
            state=if o.block_inheritance {"<span class=\"badge warn\">bloqué</span>"} else {"<span class=\"badge ok\">hérité</span>"}) } else { String::new() };
        format!("<tr><td data-label=\"OU\"><a href=\"/users?ou={}\">{}</a></td><td data-label=\"Description\">{}</td><td data-label=\"DN\"><code>{}</code></td>{}{}</tr>",
            urlencode(&o.dn), e(&o.name), e(&o.description), e(&o.dn), inherit, del)
    }).collect();
    let empty = if ous.is_empty() { r#"<div class="empty-state"><p>Aucune unité d'organisation.</p></div>"# } else { "" };
    let create = if can_manage { format!(r#"<details class="card"><summary>Créer une OU</summary><form method="post" action="/ous/create">
<input type="hidden" name="csrf_token" value="{c}">
<label>Nom<input name="name" required maxlength="64"></label>
<label>Description<input name="description" maxlength="256"></label>
<label>Parent (DN)<input name="parent" value="{b}" required></label>
<button>Créer</button></form></details>"#, c=e(csrf), b=e(base_dn)) } else { String::new() };
    let ha = format!("{}{}", if can_gpo { "<th scope=\"col\">Héritage GPO</th>" } else { "" }, if can_manage { "<th scope=\"col\">Action</th>" } else { "" });
    layout_at("/ous", "Unités d'organisation", csrf, &format!(r#"{create}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">OU</th><th scope="col">Description</th><th scope="col">DN</th>{ha}</tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>
<p class="muted">Seule une OU vide peut être supprimée ; une OU protégée contre la suppression accidentelle doit d'abord être déprotégée dans ADUC.</p>"#, rows=rows, empty=empty, create=create, ha=ha))
}

pub fn password_policy_page(csrf:&str, p:&ad_core::models::PasswordPolicy) -> String {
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
    layout_at("/password-policy", "Stratégie de mot de passe", csrf, &body)
}

pub fn gpos_page(csrf:&str, gpos:&[ad_core::models::Gpo]) -> String {
    let rows: String = gpos.iter().map(|g| format!(
        "<tr><td data-label=\"Stratégie\">{}</td><td data-label=\"État\">{}</td><td data-label=\"GUID\"><code>{}</code></td><td data-label=\"Modifiée\">{}</td><td data-label=\"DN\">{}</td><td data-label=\"\"><a href=\"/gpo/detail?guid={}\">détail</a></td></tr>",
        e(&g.name), e(&g.status), e(&g.guid), e(g.modified.as_deref().unwrap_or("—")), e(&g.dn), urlencode(&g.guid))).collect();
    let empty = if gpos.is_empty() { r#"<div class="empty-state"><p>Aucune stratégie de groupe.</p></div>"# } else { "" };
    layout_at("/gpo", "GPO", csrf, &format!(r#"<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Stratégie</th><th scope="col">État</th><th scope="col">GUID</th><th scope="col">Modifiée</th><th scope="col">DN</th><th scope="col"></th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#, rows=rows, empty=empty))
}

/// `targets` : conteneurs proposés pour un nouveau lien (domaine + OU) ; `None` = lecture seule.
pub fn gpo_detail_page(csrf:&str, d:&ad_core::models::GpoDetail, targets:Option<&[(String, String)]>) -> String {
    let guid = &d.gpo.guid;
    let act = |target: &str, action: &str, label: &str, danger: bool, confirm: bool| format!(
        r#"<form method="post" action="/gpo/link" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}"><input type="hidden" name="target" value="{t}"><input type="hidden" name="action" value="{a}">{cf}<button{cls}>{l}</button></form>"#,
        c=e(csrf), g=e(guid), t=e(target), a=e(action), l=e(label), cls=if danger { " class=\"danger\"" } else { "" },
        cf=if confirm { "<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> confirmer</label>" } else { "" });
    let links: String = if d.links.is_empty() {
        "<p class=\"muted\">Aucun lien gPLink trouvé dans le domaine actif.</p>".to_string()
    } else {
        let head_act = if targets.is_some() { "<th scope=\"col\">Actions</th>" } else { "" };
        let rows: String = d.links.iter().map(|l| {
            let actions = if targets.is_some() {
                format!("<td data-label=\"Actions\">{}{}{}{}{}</td>",
                    if l.enabled { act(&l.target_dn, "disable", "Désactiver", false, false) } else { act(&l.target_dn, "enable", "Activer", false, false) },
                    if l.enforced { act(&l.target_dn, "unenforce", "Ne plus imposer", false, false) } else { act(&l.target_dn, "enforce", "Imposer", false, false) },
                    act(&l.target_dn, "up", "↑ Priorité", false, false), act(&l.target_dn, "down", "↓ Priorité", false, false),
                    act(&l.target_dn, "remove", "Supprimer le lien", true, true))
            } else { String::new() };
            format!("<tr><td data-label=\"Cible\"><code>{}</code></td><td data-label=\"Portée\">{}</td><td data-label=\"Lien\"><span class=\"badge {}\">{}</span></td><td data-label=\"Imposé\">{}</td>{}</tr>",
                e(&l.target_dn), e(&l.applies_to), if l.enabled {"ok"} else {"off"}, if l.enabled {"activé"} else {"désactivé"},
                if l.enforced {"oui"} else {"non"}, actions)
        }).collect();
        format!(r#"<div class="table-wrap"><table><thead><tr><th scope="col">Cible</th><th scope="col">Portée</th><th scope="col">Lien</th><th scope="col">Imposé</th>{head_act}</tr></thead><tbody>{rows}</tbody></table></div>"#)
    };
    let manage = match targets {
        None => String::new(),
        Some(t) => {
            let linked: Vec<String> = d.links.iter().map(|l| l.target_dn.to_ascii_lowercase()).collect();
            let opts: String = t.iter().filter(|(dn, _)| !linked.contains(&dn.to_ascii_lowercase()))
                .map(|(dn, label)| format!("<option value=\"{}\">{}</option>", e(dn), e(label))).collect();
            let link_form = if opts.is_empty() { "<p class=\"muted\">Liée à tous les conteneurs proposés.</p>".to_string() } else {
                format!(r#"<form method="post" action="/gpo/link"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}"><input type="hidden" name="action" value="add">
<label>Cible<select name="target">{opts}</select></label><button>Lier (priorité 1)</button></form>"#, c=e(csrf), g=e(guid)) };
            let status_opts: String = (0..=3).map(|f| format!("<option value=\"{f}\"{s}>{l}</option>", s=if f == d.gpo.flags { " selected" } else { "" },
                l=e(ad_core::gplink::status_label(f)))).collect();
            format!(r#"<div class="card"><h2>Lier à un conteneur</h2>{link_form}</div>
<div class="card"><h2>État de la stratégie</h2><form method="post" action="/gpo/status"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="guid" value="{g}">
<label>État<select name="flags">{status_opts}</select></label><button>Appliquer</button></form>
<p class="muted">Chaque modification est journalisée et apparaît dans le journal des changements. Les paramètres de la stratégie (SYSVOL) et leur sauvegarde/restauration se gèrent dans GPMC.</p></div>"#,
                link_form=link_form, c=e(csrf), g=e(guid), status_opts=status_opts)
        }
    };
    layout_at("/gpo", "Stratégie de groupe", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">{}</h2></div>
<dl class="props">
<dt>GUID</dt><dd><code>{}</code></dd>
<dt>État</dt><dd>{}</dd>
<dt>Flags</dt><dd>{}</dd>
<dt>Modifiée</dt><dd>{}</dd>
<dt>Chemin SysVol</dt><dd><code>{}</code></dd>
<dt>Configuration utilisateur</dt><dd>{}</dd>
<dt>Configuration ordinateur</dt><dd>{}</dd>
</dl></div>
<div class="card"><div class="card-header"><h2 class="card-title">Liens (gPLink)</h2></div>{links}</div>{manage}"#,
        e(&d.gpo.name), e(&d.gpo.guid), e(&d.gpo.status), d.gpo.flags,
        e(d.gpo.modified.as_deref().unwrap_or("—")), e(&d.file_sys_path),
        if d.user_config_enabled {"activée"} else {"désactivée"},
        if d.computer_config_enabled {"activée"} else {"désactivée"}, links=links, manage=manage))
}

pub fn templates_page(csrf:&str, templates:&[ad_core::templates::UserTemplate], base_dn:&str, editing:Option<&ad_core::templates::UserTemplate>) -> String {
    let rows: String = templates.iter().map(|t| format!(
        r#"<tr><td data-label="Modèle"><a href="/templates?id={id}">{n}</a></td><td data-label="Description">{d}</td><td data-label="OU"><code>{ou}</code></td><td data-label="Groupes">{g}</td><td data-label="Action"><form method="post" action="/templates/delete" class="inline"><input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}"><label><input type="checkbox" name="confirm" value="1" required> confirmer</label><button class="danger">Supprimer</button></form></td></tr>"#,
        id=e(&t.id), n=e(&t.name), d=e(&t.description), ou=e(&t.ou), g=e(&t.groups.join(", ")), c=e(csrf))).collect();
    let empty = if templates.is_empty() { r#"<div class="empty-state"><p>Aucun modèle.</p><p class="muted">Un modèle pré-remplit l'OU, le service, la fonction et les groupes d'un nouveau compte.</p></div>"# } else { "" };
    let blank = ad_core::templates::UserTemplate::default();
    let t = editing.unwrap_or(&blank);
    let title = if editing.is_some() { "Modifier le modèle" } else { "Nouveau modèle" };
    let form = format!(r#"<div class="card"><h2>{title}</h2><form method="post" action="/templates/save">
<input type="hidden" name="csrf_token" value="{c}"><input type="hidden" name="id" value="{id}">
<label>Nom<input name="name" value="{n}" required maxlength="64"></label>
<label>Description<input name="description" value="{d}" maxlength="256"></label>
<label>OU (DN)<input name="ou" value="{ou}" placeholder="OU=Utilisateurs,{b}"></label>
<label>Service<input name="department" value="{dep}" maxlength="64"></label>
<label>Fonction<input name="title" value="{ti}" maxlength="64"></label>
<label>Description du compte<input name="user_description" value="{ud}" maxlength="256"></label>
<label>Groupes (un par ligne, nom ou DN)<textarea name="groups" rows="4">{g}</textarea></label>
<button>Enregistrer</button></form></div>"#,
        title=title, c=e(csrf), id=e(&t.id), n=e(&t.name), d=e(&t.description), ou=e(&t.ou), b=e(base_dn),
        dep=e(&t.department), ti=e(&t.title), ud=e(&t.user_description), g=e(&t.groups.join("\n")));
    layout_at("/templates", "Modèles de création", csrf, &format!(r#"{form}<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">Modèle</th><th scope="col">Description</th><th scope="col">OU</th><th scope="col">Groupes</th><th scope="col">Action</th></tr></thead><tbody>{rows}</tbody></table></div>{empty}</div>"#,
        form=form, rows=rows, empty=empty))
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

pub fn alerts_page(csrf:&str, a:&ad_core::models::AccountAlerts) -> String {
    let ul = |v:&[String]| if v.is_empty() { "<p class=\"muted\">(aucun)</p>".to_string() }
        else { format!("<ul>{}</ul>", v.iter().map(|s|format!("<li>{}</li>", e(s))).collect::<String>()) };
    layout_at("/users", "Alertes de comptes", csrf, &format!(r#"<div class="card"><div class="card-header"><h2 class="card-title">Comptes désactivés</h2></div>{d}
<div class="card-header"><h2 class="card-title">Comptes verrouillés</h2></div>{l}
<div class="card-header"><h2 class="card-title">Expirations proches</h2></div>{x}
<p class="muted">{s} · <a href="/alerts/export?format=csv">Exporter en CSV</a></p></div>"#,
        d=ul(&a.disabled), l=ul(&a.locked), x=ul(&a.expiring), s=e(&a.summary())))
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
        let html = users_page("t", &page, "d", &text("a&b"), "DC=d", true, &[]);
        assert!(html.contains("20000 compte(s) au moins"));
        assert!(html.contains("Résultats tronqués"));
        assert!(html.contains("filter=a%26b&amp;page=1") && html.contains("filter=a%26b&amp;page=3"));
        let single = Page { items: vec![sample_user(true)], total: 1, truncated: false, page: 1, per_page: 50 };
        let html = users_page("t", &single, "d", &text(""), "DC=d", true, &[]);
        assert!(!html.contains("Résultats tronqués") && !html.contains("Suivant"));
    }

    #[test]
    fn users_page_keeps_advanced_criteria_in_form_and_pager() {
        let page = Page { items: vec![sample_user(true)], total: 120, truncated: false, page: 2, per_page: 50 };
        let q = UserSearch { text: String::new(), state: UserState::Locked,
            ou: "OU=A\"><b>,DC=x".into(), group: "Compta & Paie".into() };
        let html = users_page("t", &page, "d", &q, "DC=d", true, &[]);
        assert!(html.contains("state=locked&amp;ou=OU%3DA%22%3E%3Cb%3E%2CDC%3Dx&amp;group=Compta%20%26%20Paie&amp;page=3"), "{html}");
        assert!(html.contains("<option value=\"locked\" selected>"));
        assert!(!html.contains("<b>") && html.contains("OU=A&quot;&gt;&lt;b&gt;,DC=x"));
    }

    #[test]
    fn domains_page_offers_disconnect_per_domain() {
        let html = domains_page("tok", &["a.local".into(), "b<x>.local".into()], "a.local");
        assert_eq!(html.matches("action=\"/domains/disconnect\"").count(), 2);
        assert!(!html.contains("b<x>") && html.contains("b&lt;x&gt;.local"));
    }

    #[test]
    fn detail_offers_enable_for_disabled_and_disable_for_active_without_fake_option() {
        let off = user_detail_page("t", &sample_user(false), &[], true, false, false);
        assert!(off.contains("/users/enable") && !off.contains("/users/disable"));
        let on = user_detail_page("t", &sample_user(true), &[], true, false, false);
        assert!(on.contains("/users/disable") && !on.contains("/users/enable"));
        assert!(!on.contains("shared_mailbox") && !on.contains("partagée"));
        let ro = user_detail_page("t", &sample_user(false), &[], false, false, false);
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
            admin, writer: admin, update: None, last_pw_audit: None, snapshot_today: Some(false), favorites: Vec::new() };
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
