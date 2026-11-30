//! Annuaire Active Directory réel, via le client pure-Rust ldap3.
//! Les connexions liées restent côté serveur, jamais dans un cookie.

use crate::forest::{read_forest, ForestSnapshot};
use crate::{
    AdError, Result,
    directory::Directory,
    models::{group_is_privileged, mask_recovery_key, normalize_guid, page_window, parse_gplink, unix_to_filetime,
             AccountAlerts, AuthContext, BitlockerKey, Computer, Count, DeletedObject, Finding, Gpo, GpoDetail, GpoLink, Group,
             GroupDetail, HitKind, LapsEntry, NewGroup, NewUser, PasswordPolicy, ObjectKind, OrganizationalUnit, Page, Role, SearchHit, SecuritySnapshot,
             Severity, Share, UpnList, User, UserEdit, UserSearch, UserState, MAX_SCAN},
    offboarding::{parent_dn, rdn_of},
    password_audit::{AuditFinding, FILTER_CHECKS},
    search::rank_hits,
    security::{dn_within, domain_key, escape_dn_value, escape_ldap_filter, unicode_pwd},
};
use ldap3::{adapters::{Adapter, EntriesOnly, PagedResults}, controls::RawControl, LdapConn, LdapConnSettings, Mod, ResultEntry, Scope, SearchEntry};
use std::{collections::{HashMap, HashSet}, path::Path, sync::{Arc, Mutex, MutexGuard}, time::Duration};

type SharedConn = Arc<Mutex<LdapConn>>;

/// Entrées demandées par aller-retour LDAP (en dessous de MaxPageSize AD = 1000).
const PAGE_SIZE: i32 = 500;

const USER_ATTRS: [&str; 8] = ["cn", "displayName", "sAMAccountName", "mail", "userAccountControl",
    "lockoutTime", "lastLogonTimestamp", "memberOf"];

/// Comptes personnes uniquement (`objectClass=user` seul inclut aussi les ordinateurs).
const USERS_BASE_FILTER: &str = "(&(objectCategory=person)(objectClass=user))";

/// Filtre de la liste des comptes, texte libre échappé.
fn users_filter(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() { return USERS_BASE_FILTER.to_string(); }
    let e = escape_ldap_filter(raw);
    format!("(&{USERS_BASE_FILTER}(|(cn=*{e}*)(sAMAccountName=*{e}*)(mail=*{e}*)))")
}

/// Filtre de la recherche avancée : texte libre + état + appartenance directe à un groupe.
/// Toute valeur issue de l'utilisateur passe par `escape_ldap_filter`.
fn users_search_filter(text: &str, state: UserState, group_dn: Option<&str>) -> String {
    let base = users_filter(text);
    let mut extra = String::new();
    match state {
        UserState::Any => {}
        UserState::Locked => extra.push_str("(lockoutTime>=1)"),
        // Bit ACCOUNTDISABLE (2) via la règle de correspondance bit à bit AD.
        UserState::Disabled => extra.push_str("(userAccountControl:1.2.840.113556.1.4.803:=2)"),
    }
    if let Some(g) = group_dn {
        extra.push_str(&format!("(memberOf={})", escape_ldap_filter(g)));
    }
    if extra.is_empty() { base } else { format!("(&{base}{extra})") }
}

pub struct LdapDirectory {
    /// Un verrou par connexion : la table n'est tenue que le temps de cloner l'`Arc`.
    conns: Mutex<HashMap<String, SharedConn>>,
    contexts: Mutex<HashMap<String, AuthContext>>,
    timeout: Duration,
    /// Délai maximal d'une opération LDAP (recherche, modification).
    op_timeout: Duration,
    /// Configuration TLS avec CA interne (AD_LDAP_CA_FILE) ; `None` = validation par défaut de la crate.
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

/// Magasin système + CA interne : la validation complète (chaîne, nom, validité) reste active.
fn tls_config_with_ca(ca_file: &Path) -> Result<Arc<rustls::ClientConfig>> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let mut added = 0usize;
    let certs = CertificateDer::pem_file_iter(ca_file)
        .map_err(|e| AdError::Config(format!("AD_LDAP_CA_FILE illisible : {e}")))?;
    for cert in certs {
        let cert = cert.map_err(|e| AdError::Config(format!("AD_LDAP_CA_FILE : PEM invalide : {e}")))?;
        roots.add(cert).map_err(|e| AdError::Config(format!("AD_LDAP_CA_FILE : certificat refusé : {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(AdError::Config("AD_LDAP_CA_FILE ne contient aucun certificat PEM".into()));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AdError::Config(format!("TLS : {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

impl LdapDirectory {
    pub fn new(timeout: Duration) -> Self {
        let op_timeout = (timeout * 4).max(Duration::from_secs(20));
        Self { conns: Mutex::new(HashMap::new()), contexts: Mutex::new(HashMap::new()), timeout, op_timeout, tls_config: None }
    }

    /// Variante avec CA interne optionnelle ; échoue au démarrage si le fichier est inutilisable.
    pub fn with_ca_file(timeout: Duration, ca_file: Option<&Path>) -> Result<Self> {
        let mut dir = Self::new(timeout);
        if let Some(path) = ca_file {
            dir.tls_config = Some(tls_config_with_ca(path)?);
        }
        Ok(dir)
    }

    fn conn(&self, id: &str) -> Result<SharedConn> {
        self.conns.lock().map_err(|_| AdError::Directory("verrou LDAP empoisonne".into()))?
            .get(id).cloned().ok_or(AdError::Session)
    }

    fn lock_conn(c: &SharedConn) -> Result<MutexGuard<'_, LdapConn>> {
        c.lock().map_err(|_| AdError::Directory("connexion LDAP indisponible".into()))
    }

    fn context(&self, id: &str) -> Result<AuthContext> {
        // Les métadonnées sont recopiées dans chaque contexte par authenticate().
        self.contexts.lock().map_err(|_| AdError::Session)?
            .get(id).cloned().ok_or(AdError::Session)
    }

    pub fn contexts(&self) -> &Mutex<HashMap<String, AuthContext>> {
        &self.contexts
    }

    /// Zones DNS intégrées à l'AD (nom, DN) : partitions DomainDnsZones et ForestDnsZones, puis CN=System.
    fn dns_zones(&self, ctx: &AuthContext) -> Vec<(String, String)> {
        let forest_root = self.search_entries(ctx, "", Scope::Base, "(objectClass=*)", &["rootDomainNamingContext"], 1)
            .ok().and_then(|v| v.first().map(|e| attr(e, "rootDomainNamingContext"))).filter(|c| !c.is_empty())
            .unwrap_or_else(|| ctx.base_dn.clone());
        let mut out = Vec::new();
        for root in [format!("CN=MicrosoftDNS,DC=DomainDnsZones,{}", ctx.base_dn), format!("CN=MicrosoftDNS,DC=ForestDnsZones,{forest_root}"),
                     format!("CN=MicrosoftDNS,CN=System,{}", ctx.base_dn)] {
            let Ok(zones) = self.search_entries(ctx, &root, Scope::OneLevel, "(objectClass=dnsZone)", &["name"], 50) else { continue };
            for z in zones {
                let name = attr(&z, "name").to_ascii_lowercase();
                if name.is_empty() || name.starts_with('_') || name.starts_with("..") || name.ends_with(".arpa") || name == "rootdnsservers" { continue; }
                if !out.iter().any(|(n, _): &(String, String)| *n == name) { out.push((name, z.dn.clone())); }
            }
        }
        out
    }

    /// Nœud DNS de `fqdn` : DN, état actuel (supprimé ?, enregistrements bruts) s'il existe, série de la zone.
    #[allow(clippy::type_complexity)]
    fn dns_node(&self, ctx: &AuthContext, fqdn: &str) -> Result<(String, Option<(bool, Vec<Vec<u8>>)>, u32)> {
        let zones = self.dns_zones(ctx);
        let names: Vec<String> = zones.iter().map(|(n, _)| n.clone()).collect();
        let (zone, node) = crate::dns::split_zone(fqdn, &names)
            .ok_or_else(|| AdError::NotFound(format!("aucune zone DNS de l'annuaire ne contient {fqdn}")))?;
        if node == "@" || !node.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            return Err(AdError::Directory(format!("nom DNS non modifiable ici : {fqdn}")));
        }
        let zone_dn = zones.iter().find(|(n, _)| n == zone).map(|(_, d)| d.clone()).unwrap_or_default();
        let read = |dn: &str| -> Option<(bool, Vec<Vec<u8>>)> {
            let shared = self.conn(&ctx.id).ok()?;
            let mut conn = Self::lock_conn(&shared).ok()?;
            let (entries, _) = conn.with_timeout(self.op_timeout).search(dn, Scope::Base, "(objectClass=dnsNode)", vec!["dnsRecord", "dNSTombstoned"]).ok()?.success().ok()?;
            let e = SearchEntry::construct(entries.into_iter().next()?);
            let mut recs: Vec<Vec<u8>> = e.bin_attrs.get("dnsRecord").cloned().unwrap_or_default();
            recs.extend(e.attrs.get("dnsRecord").cloned().unwrap_or_default().into_iter().map(String::into_bytes));
            Some((attr(&e, "dNSTombstoned").eq_ignore_ascii_case("TRUE"), recs))
        };
        let serial = read(&format!("DC=@,{zone_dn}")).and_then(|(_, r)| r.iter().filter_map(|x| crate::dns::decode(x)).find_map(|x| x.soa_serial())).unwrap_or(1);
        let dn = format!("DC={node},{zone_dn}");
        Ok((dn.clone(), read(&dn), serial))
    }

    pub fn search_entries(
        &self,
        ctx: &AuthContext,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[&str],
        limit: usize,
    ) -> Result<Vec<SearchEntry>> {
        // Lecture d'un objet précis : une recherche simple suffit (pas de pagination utile).
        if matches!(scope, Scope::Base) {
            let shared = self.conn(&ctx.id)?;
            let mut conn = Self::lock_conn(&shared)?;
            let (entries, _) = conn.with_timeout(self.op_timeout).search(base, scope, filter, attrs)?.success()?;
            return Ok(entries.into_iter().take(limit).map(SearchEntry::construct).collect());
        }
        let mut out = Vec::new();
        self.scan_paged(ctx, base, scope, filter, attrs, limit, |_, e| out.push(SearchEntry::construct(e)))?;
        Ok(out)
    }

    /// Recherche paginée (contrôle Paged Results, `PAGE_SIZE` entrées par aller-retour) : appelle
    /// `visit(index, entrée)` pour chaque entrée jusqu'à `max_scan`. Renvoie `(lues, tronqué)` ;
    /// `tronqué` si le plafond client est atteint ou si le serveur a coupé (sizeLimitExceeded).
    fn scan_paged<F>(
        &self,
        ctx: &AuthContext,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[&str],
        max_scan: usize,
        mut visit: F,
    ) -> Result<(usize, bool)>
    where
        F: FnMut(usize, ResultEntry),
    {
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
            Box::new(EntriesOnly::new()),
            Box::new(PagedResults::new(PAGE_SIZE)),
        ];
        let mut stream = conn.with_timeout(self.op_timeout).streaming_search_with(
            adapters, base, scope, filter, attrs)?;
        let mut seen = 0usize;
        let mut truncated = false;
        while let Some(entry) = stream.next()? {
            if seen >= max_scan {
                truncated = true;
                break;
            }
            visit(seen, entry);
            seen += 1;
        }
        if truncated {
            // Lecture interrompue : on abandonne la recherche en cours côté serveur (au mieux).
            let id = stream.last_id();
            drop(stream);
            let _ = conn.abandon(id);
        } else {
            let res = stream.result();
            match res.rc {
                0 => {}
                4 => truncated = true, // sizeLimitExceeded : limite côté serveur atteinte
                _ => { res.success()?; }
            }
        }
        Ok((seen, truncated))
    }

    /// DN d'un groupe saisi par nom (CN) ou par DN ; `None` si aucun groupe ne correspond.
    fn resolve_group(&self, ctx: &AuthContext, group: &str) -> Result<Option<String>> {
        if group.contains('=') {
            if !dn_within(group, &ctx.base_dn) {
                return Err(AdError::Directory("groupe hors du domaine actif".into()));
            }
            return Ok(Some(group.to_string()));
        }
        let filter = format!("(&(objectClass=group)(cn={}))", escape_ldap_filter(group));
        Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter, &["1.1"], 1)?
            .into_iter().next().map(|e| e.dn))
    }

    /// `sAMAccountName` des objets du filtre (au plus `MAX_ACCOUNTS`) et total exact (au plus `MAX_SCAN`).
    fn audit_names(&self, ctx: &AuthContext, filter: &str) -> Result<(Vec<String>, usize)> {
        let mut names = Vec::new();
        let (count, _) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, filter, &["sAMAccountName"], MAX_SCAN, |i, e| {
            if i < crate::password_audit::MAX_ACCOUNTS {
                let e = SearchEntry::construct(e);
                let n = attr(&e, "sAMAccountName");
                names.push(if n.is_empty() { e.dn } else { n });
            }
        })?;
        Ok((names, count))
    }

    /// Charge un ordinateur cible et applique `check_computer_entry`.
    fn load_computer(&self, ctx: &AuthContext, dn: &str) -> Result<SearchEntry> {
        if !dn_within(dn, &ctx.base_dn) {
            return Err(AdError::Directory("ordinateur hors du domaine actif".into()));
        }
        let e = self.search_entries(ctx, dn, Scope::Base, "(objectClass=*)",
            &["objectClass", "userAccountControl", "isCriticalSystemObject"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        check_computer_entry(&e)?;
        Ok(e)
    }

    /// Charge la cible d'une écriture et applique les garde-fous (voir `Directory::check_write_target`).
    fn load_target(&self, ctx: &AuthContext, dn: &str, forbid_self: bool) -> Result<SearchEntry> {
        let entries = self.search_entries(ctx, dn, Scope::Base, "(objectClass=*)",
            &["objectClass", "adminCount", "userAccountControl", "sAMAccountName"], 1)?;
        let e = entries.into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        check_target_entry(&e, ctx, forbid_self)?;
        Ok(e)
    }
}

/// Partie `compte` d'un identifiant `DOMAINE\\compte`, `compte@domaine` ou `compte`, en minuscules.
fn sam_of(username: &str) -> String {
    let u = username.rsplit('\\').next().unwrap_or(username);
    u.split('@').next().unwrap_or(u).trim().to_ascii_lowercase()
}

fn check_target_entry(e: &SearchEntry, ctx: &AuthContext, forbid_self: bool) -> Result<()> {
    let classes: Vec<String> = e.attrs.get("objectClass").cloned().unwrap_or_default()
        .into_iter().map(|c| c.to_ascii_lowercase()).collect();
    if !classes.iter().any(|c| c == "user") || classes.iter().any(|c| c == "computer") {
        return Err(AdError::Directory("cible refusée : ce n'est pas un compte utilisateur".into()));
    }
    if forbid_self && sam_of(&attr(e, "sAMAccountName")) == sam_of(&ctx.username) {
        return Err(AdError::Directory("cible refusée : vous ne pouvez pas agir sur votre propre compte".into()));
    }
    if attr(e, "adminCount").trim() == "1" && ctx.role != Role::Admin {
        return Err(AdError::Directory("cible refusée : compte privilégié (réservé au rôle Admin)".into()));
    }
    Ok(())
}

/// Ordinateur (2e RDN) et GUID de récupération (entre accolades du 1er RDN) d'un objet
/// `msFVE-RecoveryInformation` : `CN=<date>{GUID},CN=PC01,OU=…`.
fn bitlocker_names(dn: &str) -> (String, String) {
    let value = |rdn: &str| rdn.split_once('=').map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let first = rdn_of(dn);
    let guid = first.split_once('{').and_then(|(_, r)| r.split_once('}')).map(|(g, _)| g.to_ascii_uppercase()).unwrap_or_default();
    let computer = parent_dn(dn).map(|p| value(rdn_of(p))).unwrap_or_default();
    (computer, guid)
}

/// Comptes dont `accountExpires` tombe entre maintenant et maintenant + `days` jours.
fn expiring_filter(now_unix: i64, days: u32) -> String {
    let from = unix_to_filetime(now_unix);
    let to = unix_to_filetime(now_unix + i64::from(days) * 86_400);
    format!("(&{USERS_BASE_FILTER}(accountExpires>={from})(accountExpires<={to}))")
}

/// Tronque `items` à `limit` et signale si la liste dépassait la limite.
pub fn truncated_page<T>(items: Vec<T>, limit: usize) -> (Vec<T>, bool) {
    let truncated = items.len() > limit;
    let mut items = items;
    items.truncate(limit);
    (items, truncated)
}

/// `nTSecurityDescriptor` (SDDL) -> SID autorisés (S:) et refusés (D:). Simple, sans parser AD complet.
fn parse_sddl_sids(sddl: &str) -> (Vec<String>, Vec<String>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for segment in sddl.split(';') {
        if let Some(rest) = segment.strip_prefix("S:") {
            allow = rest.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
        } else if let Some(rest) = segment.strip_prefix("D:") {
            deny = rest.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
        }
    }
    // Forme compacte AD : (A;;...;;;SID)(D;;...;;;SID) — un segment par parenthèse.
    if allow.is_empty() && deny.is_empty() {
        for chunk in sddl.split(['(', ')']) {
            let chunk = chunk.trim();
            if chunk.is_empty() { continue; }
            let sid = chunk.rsplit(';').next().unwrap_or("").trim();
            if sid.is_empty() { continue; }
            if chunk.starts_with("A;") { allow.push(sid.to_string()); }
            else if chunk.starts_with("D;") { deny.push(sid.to_string()); }
        }
    }
    (allow, deny)
}

/// Construit un `Gpo` depuis une entrée `groupPolicyContainer` (attrs lus par list_gpos/get_gpo).
fn gpo_from_entry(e: &SearchEntry) -> Gpo {
    let flags: i32 = attr(e, "flags").parse().unwrap_or(0);
    let changed = attr(e, "whenChanged");
    // versionNumber AD : "user;computer" ou entier unique ; sinon même valeur des deux côtés.
    let version = attr(e, "versionNumber");
    let (user_version, computer_version) = match version.split_once(';') {
        Some((u, c)) => ((!u.is_empty()).then_some(u.to_string()), (!c.is_empty()).then_some(c.to_string())),
        None => (None, (!version.is_empty()).then_some(version.clone())),
    };
    let (allow_sids, deny_sids) = parse_sddl_sids(&attr(e, "nTSecurityDescriptor"));
    Gpo {
        dn: e.dn.clone(),
        name: { let v = attr(e, "displayName"); if v.is_empty() { attr(e, "cn") } else { v } },
        guid: attr(e, "name"),
        status: if flags & 3 == 3 { "Désactivée".into() } else { "Activée".into() },
        flags,
        modified: (!changed.is_empty()).then_some(changed),
        user_version,
        computer_version,
        wmi_filter: attr(e, "gPCWQLFilter"),
        allow_sids,
        deny_sids,
    }
}

/// Attribut sans tenir compte de la casse du nom (AD renvoie la casse du schéma).
fn attr_ci(entry: &SearchEntry, name: &str) -> String {
    entry.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).and_then(|(_, v)| v.first()).cloned().unwrap_or_default()
}

fn profile_from_entry(e: &SearchEntry) -> crate::models::UserProfile {
    use crate::models::{filetime_to_iso, generalized_to_iso};
    let a = |n: &str| attr_ci(e, n);
    let pwd = a("pwdLastSet");
    crate::models::UserProfile {
        upn: a("userPrincipalName"), given_name: a("givenName"), surname: a("sn"),
        created: generalized_to_iso(&a("whenCreated")), changed: generalized_to_iso(&a("whenChanged")),
        must_change: pwd.trim() == "0", pwd_last_set: filetime_to_iso(&pwd),
        pwd_expires: filetime_to_iso(&a("msDS-UserPasswordExpiryTimeComputed")),
        account_expires: filetime_to_iso(&a("accountExpires")),
        logon_count: a("logonCount").trim().parse().unwrap_or(0), bad_pwd_count: a("badPwdCount").trim().parse().unwrap_or(0),
        last_bad_pwd: filetime_to_iso(&a("badPasswordTime")),
        description: a("description"), department: a("department"), title: a("title"), company: a("company"),
        manager: a("manager"), phone: a("telephoneNumber"), mobile: a("mobile"), office: a("physicalDeliveryOfficeName"),
        employee_id: a("employeeID"), home_directory: a("homeDirectory"), home_drive: a("homeDrive"),
        script_path: a("scriptPath"), profile_path: a("profilePath"),
    }
}

fn attr(entry: &SearchEntry, name: &str) -> String {
    entry.attrs.get(name).and_then(|v| v.first()).cloned().unwrap_or_default()
}

/// AD renvoie les objets supprimés sous la forme `Nom\0DEL:guid` (parfois littéral).
fn clean_deleted_name(raw: &str) -> String {
    let mut name = raw;
    for sep in ["\0", "\\0", "\n", "\r", " DEL:"] {
        if let Some((left, _)) = name.split_once(sep) {
            name = left;
        }
    }
    name.trim().to_string()
}


/// `net share` écrit dans le codepage OEM (850 sur Windows français).
static CP850: [char; 128] = [
'\u{C7}', '\u{FC}', '\u{E9}', '\u{E2}', '\u{E4}', '\u{E0}', '\u{E5}', '\u{E7}', '\u{EA}', '\u{EB}', '\u{E8}', '\u{EF}', '\u{EE}', '\u{EC}', '\u{C4}', '\u{C5}', '\u{C9}', '\u{E6}', '\u{C6}', '\u{F4}', '\u{F6}', '\u{F2}', '\u{FB}', '\u{F9}', '\u{FF}', '\u{D6}', '\u{DC}', '\u{F8}', '\u{A3}', '\u{D8}', '\u{D7}', '\u{192}', '\u{E1}', '\u{ED}', '\u{F3}', '\u{FA}', '\u{F1}', '\u{D1}', '\u{AA}', '\u{BA}', '\u{BF}', '\u{AE}', '\u{AC}', '\u{BD}', '\u{BC}', '\u{A1}', '\u{AB}', '\u{BB}', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{C1}', '\u{C2}', '\u{C0}', '\u{A9}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{A2}', '\u{A5}', '\u{2510}', '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{E3}', '\u{C3}', '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{A4}', '\u{F0}', '\u{D0}', '\u{CA}', '\u{CB}', '\u{C8}', '\u{131}', '\u{CD}', '\u{CE}', '\u{CF}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{A6}', '\u{CC}', '\u{2580}', '\u{D3}', '\u{DF}', '\u{D4}', '\u{D2}', '\u{F5}', '\u{D5}', '\u{B5}', '\u{FE}', '\u{DE}', '\u{DA}', '\u{DB}', '\u{D9}', '\u{FD}', '\u{DD}', '\u{AF}', '\u{B4}', '\u{AD}', '\u{B1}', '\u{2017}', '\u{BE}', '\u{B6}', '\u{A7}', '\u{F7}', '\u{B8}', '\u{B0}', '\u{A8}', '\u{B7}', '\u{B9}', '\u{B3}', '\u{B2}', '\u{25A0}', '\u{A0}'
];

pub fn decode_cp850(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b < 0x80 { out.push(b as char); } else { out.push(CP850[(b - 0x80) as usize]); }
    }
    out
}

/// `net share` sépare ses colonnes par au moins deux espaces (les commentaires
/// peuvent eux-mêmes contenir un seul espace).
fn share_columns(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut cols = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b' ' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            cols.push(line[start..i].trim().to_string());
            while i < bytes.len() && bytes[i] == b' ' { i += 1; }
            start = i;
        } else { i += 1; }
    }
    if start < line.len() { cols.push(line[start..].trim().to_string()); }
    cols
}

fn user_from_entry(entry: &SearchEntry) -> User {
    let uac: u32 = attr(entry, "userAccountControl").parse().unwrap_or(512);
    let lockout: i64 = attr(entry, "lockoutTime").parse().unwrap_or(0);
    User {
        dn: entry.dn.clone(),
        sam_account_name: attr(entry, "sAMAccountName"),
        display_name: { let n = attr(entry, "displayName"); if n.is_empty() { attr(entry, "cn") } else { n } },
        email: attr(entry, "mail"),
        enabled: uac & 2 == 0,
        locked: lockout > 0,
        password_never_expires: uac & 0x10000 != 0,
        last_logon: crate::models::filetime_to_iso(&attr(entry, "lastLogonTimestamp")),
        groups: entry.attrs.get("memberOf").cloned().unwrap_or_default(),
    }
}

impl Directory for LdapDirectory {
    fn authenticate(
        &self, server: &str, port: u16, ssl: bool, start_tls: bool,
        base_dn: &str, bind_dn: &str, password: &str,
    ) -> Result<AuthContext> {
        if password.is_empty() {
            return Err(AdError::Auth("mot de passe vide".into()));
        }
        let scheme = if ssl { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{server}:{port}");
        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(self.timeout)
            .set_starttls(start_tls);
        if let Some(cfg) = &self.tls_config {
            settings = settings.set_config(cfg.clone());
        }
        let mut conn = LdapConn::with_settings(settings, &url)
            .map_err(|e| {
                tracing::warn!(%url, error = %e, "connexion LDAP impossible");
                AdError::Directory("connexion à l'annuaire impossible".into())
            })?;
        let domain = domain_key(base_dn);
        let username = if bind_dn.is_empty() { "admin".to_string() } else { bind_dn.to_string() };
        let bind = if username.contains('\\') || username.contains('@') {
            username.clone()
        } else {
            format!("{username}@{domain}")
        };
        conn.simple_bind(&bind, password)
            .map_err(|e| { tracing::warn!(error = %e, "bind LDAP en erreur"); AdError::Auth("identifiants invalides".into()) })?
            .success()
            .map_err(|e| { tracing::warn!(error = %e, "bind LDAP refusé"); AdError::Auth("identifiants invalides".into()) })?;

        // L'identifiant saisi peut être `DOMAINE\\jean` ou `jean@domaine` : ni l'un ni l'autre ne correspond à
        // sAMAccountName, ce qui laissait la liste des groupes (donc les rôles configurés) vide.
        let sam = escape_ldap_filter(&sam_of(&username));
        let escaped = escape_ldap_filter(&username);
        let filter = format!("(&(objectClass=user)(|(sAMAccountName={sam})(userPrincipalName={escaped})))");
        let groups: Vec<String> = match conn.search(base_dn, Scope::Subtree, &filter,
            &["memberOf", "distinguishedName"]) {
            Ok(result) => match result.success() {
                Ok((entries, _)) => entries.into_iter().take(1).next().map(|entry| {
                    SearchEntry::construct(entry.clone())
                        .attrs.get("memberOf").cloned().unwrap_or_default()
                }).unwrap_or_default(),
                Err(_) => Vec::new(),
            },
            Err(_) => Vec::new(),
        };

        let ctx = AuthContext {
            id: uuid::Uuid::new_v4().to_string(),
            server: server.to_string(), port, ssl, start_tls,
            base_dn: base_dn.to_string(), bind_dn: bind,
            domain, username, role: Role::from_groups(&groups), groups,
        };
        self.contexts.lock().map_err(|_| AdError::Session)?
            .insert(ctx.id.clone(), ctx.clone());
        self.conns.lock().map_err(|_| AdError::Session)?
            .insert(ctx.id.clone(), Arc::new(Mutex::new(conn)));
        Ok(ctx)
    }

    fn discover(&self, server: &str, port: u16, ssl: bool, start_tls: bool) -> Result<crate::models::DomainInfo> {
        let url = format!("{}://{server}:{port}", if ssl { "ldaps" } else { "ldap" });
        let mut settings = LdapConnSettings::new().set_conn_timeout(self.timeout).set_starttls(start_tls);
        if let Some(cfg) = &self.tls_config { settings = settings.set_config(cfg.clone()); }
        let mut conn = LdapConn::with_settings(settings, &url).map_err(|e| {
            tracing::warn!(%url, error = %e, "détection du domaine : connexion impossible");
            AdError::Directory("contrôleur de domaine injoignable".into())
        })?;
        let _ = conn.with_timeout(self.timeout);
        // RootDSE : lisible sans authentification sur Active Directory (aucun mot de passe envoyé).
        let found = conn.search("", Scope::Base, "(objectClass=*)",
            &["defaultNamingContext", "dnsHostName", "domainFunctionality"])
            .and_then(|r| r.success())
            .map_err(|e| { tracing::warn!(error = %e, "détection du domaine : RootDSE illisible"); AdError::Directory("RootDSE illisible".into()) })?;
        let _ = conn.unbind();
        let entry = found.0.into_iter().next().map(SearchEntry::construct)
            .ok_or_else(|| AdError::Directory("RootDSE vide".into()))?;
        let get = |k: &str| entry.attrs.iter().find(|(a, _)| a.eq_ignore_ascii_case(k))
            .and_then(|(_, v)| v.first()).cloned().unwrap_or_default();
        let base_dn = get("defaultNamingContext");
        let dns_domain = crate::models::dns_from_base_dn(&base_dn).to_ascii_lowercase();
        if dns_domain.is_empty() { return Err(AdError::Directory("defaultNamingContext absent".into())); }
        let level = get("domainFunctionality");
        Ok(crate::models::DomainInfo { dns_domain, base_dn, dc_host: get("dnsHostName").to_ascii_lowercase(),
            functional_level: if level.is_empty() { String::new() } else { crate::forest::behavior_label(&level) } })
    }

    fn disconnect(&self, ctx_id: &str) {
        let shared = self.conns.lock().ok().and_then(|mut m| m.remove(ctx_id));
        if let Ok(mut c) = self.contexts.lock() { c.remove(ctx_id); }
        if let Some(shared) = shared {
            if let Ok(mut conn) = shared.lock() { let _ = conn.unbind(); }
        }
    }

    fn check_write_target(&self, ctx: &AuthContext, dn: &str, forbid_self: bool) -> Result<()> {
        self.load_target(ctx, dn, forbid_self).map(|_| ())
    }

    fn list_users(&self, ctx: &AuthContext, filter: Option<&str>, limit: usize) -> Result<Vec<User>> {
        let filter = users_filter(filter.unwrap_or(""));
        Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter, &USER_ATTRS, limit)?
            .iter().map(user_from_entry).collect())
    }

    fn list_users_page(&self, ctx: &AuthContext, filter: Option<&str>, page: usize, per_page: usize) -> Result<Page<User>> {
        let filter = users_filter(filter.unwrap_or(""));
        let (page, per_page, start, end) = page_window(page, per_page);
        let mut items = Vec::new();
        // Une seule passe : seules les entrées de la fenêtre sont converties, toutes sont comptées.
        let (total, truncated) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, &filter, &USER_ATTRS, MAX_SCAN, |i, e| {
            if i >= start && i < end { items.push(user_from_entry(&SearchEntry::construct(e))); }
        })?;
        Ok(Page { items, total, truncated, page, per_page })
    }

    fn search_users_page(&self, ctx: &AuthContext, q: &UserSearch, page: usize, per_page: usize) -> Result<Page<User>> {
        let (page, per_page, start, end) = page_window(page, per_page);
        let ou = q.ou.trim();
        let base = if ou.is_empty() {
            ctx.base_dn.clone()
        } else if dn_within(ou, &ctx.base_dn) {
            ou.to_string()
        } else {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        };
        let group = q.group.trim();
        let group_dn = if group.is_empty() { None } else {
            match self.resolve_group(ctx, group)? {
                Some(dn) => Some(dn),
                None => return Ok(Page { items: Vec::new(), total: 0, truncated: false, page, per_page }),
            }
        };
        let filter = users_search_filter(&q.text, q.state, group_dn.as_deref());
        let mut items = Vec::new();
        let (total, truncated) = self.scan_paged(ctx, &base, Scope::Subtree, &filter, &USER_ATTRS, MAX_SCAN, |i, e| {
            if i >= start && i < end { items.push(user_from_entry(&SearchEntry::construct(e))); }
        })?;
        Ok(Page { items, total, truncated, page, per_page })
    }

    fn count_objects(&self, ctx: &AuthContext, kind: ObjectKind) -> Result<Count> {
        let filter = match kind {
            ObjectKind::User => USERS_BASE_FILTER,
            ObjectKind::Group => "(objectClass=group)",
            ObjectKind::Computer => "(objectClass=computer)",
        };
        let (total, truncated) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, filter, &["1.1"], MAX_SCAN, |_, _| {})?;
        Ok(Count { total, truncated })
    }

    fn enable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let target = self.load_target(ctx, dn, true)?;
        // Même exigence que disable_user : jamais deviner la valeur d'userAccountControl.
        let uac: u32 = attr(&target, "userAccountControl").trim().parse()
            .map_err(|_| AdError::Directory("userAccountControl illisible, abandon".into()))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let uac_value = (uac & !2).to_string();
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("userAccountControl", HashSet::from([uac_value.as_str()]))])?
            .success()?;
        Ok(())
    }

    fn add_to_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()> {
        // Les DN de groupes viennent d'un rapport stocké sur disque : on les revalide.
        if let Some(bad) = groups.iter().find(|g| !dn_within(g, &ctx.base_dn)) {
            return Err(AdError::Directory(format!("groupe hors du domaine actif : {bad}")));
        }
        self.load_target(ctx, dn, true)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        for group in groups {
            let res = conn.with_timeout(self.op_timeout).modify(group, vec![Mod::Add("member", HashSet::from([dn]))])?;
            // 20 / 68 : déjà membre (attributeOrValueExists / entryAlreadyExists) = état voulu.
            if res.rc != 20 && res.rc != 68 { res.success()?; }
        }
        Ok(())
    }

    fn get_user(&self, ctx: &AuthContext, dn: &str) -> Result<Option<User>> {
        Ok(self.search_entries(ctx, dn, Scope::Base, "(objectClass=user)",
            &["cn", "displayName", "sAMAccountName", "mail", "userAccountControl", "lockoutTime", "lastLogonTimestamp", "memberOf"], 1)?
            .first().map(user_from_entry))
    }

    fn list_groups(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Group>> {
        Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, "(objectClass=group)",
            &["cn", "description", "member"], limit)?
            .iter().map(|e| Group {
                dn: e.dn.clone(), name: attr(e, "cn"), description: attr(e, "description"),
                member_count: e.attrs.get("member").map(|v| v.len()).unwrap_or(0),
            }).collect())
    }

    fn list_computers(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Computer>> {
        Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, "(objectClass=computer)",
            &["cn", "userAccountControl", "operatingSystem", "lastLogonTimestamp"], limit)?
            .iter().map(|e| {
                let uac: u32 = attr(e, "userAccountControl").parse().unwrap_or(0);
                Computer { dn: e.dn.clone(), name: attr(e, "cn"), enabled: uac & 2 == 0,
                    os: attr(e, "operatingSystem"), last_logon: crate::models::filetime_to_iso(&attr(e, "lastLogonTimestamp")),
                    is_dc: uac & (crate::security_audit::uac::SERVER_TRUST_ACCOUNT | crate::security_audit::uac::PARTIAL_SECRETS_ACCOUNT) != 0 }
            }).collect())
    }

    fn quick_search(&self, ctx: &AuthContext, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let e = escape_ldap_filter(query);
        let filter = format!("(&(|(objectClass=user)(objectClass=group)(objectClass=computer))(|(cn=*{e}*)(sAMAccountName=*{e}*)(description=*{e}*)))");
        let entries = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter,
            &["cn", "sAMAccountName", "description", "objectClass"], limit * 2)?;
        let hits = entries.into_iter().map(|e| {
            let classes = e.attrs.get("objectClass").cloned().unwrap_or_default();
            let lower: Vec<String> = classes.iter().map(|c| c.to_ascii_lowercase()).collect();
            let kind = if lower.iter().any(|c| c == "user") { HitKind::User }
                else if lower.iter().any(|c| c == "computer") { HitKind::Computer }
                else { HitKind::Group };
            let label = { let n = attr(&e, "cn"); if n.is_empty() { attr(&e, "sAMAccountName") } else { n } };
            SearchHit { kind, id: e.dn.clone(), label, subtitle: attr(&e, "description"), domain: ctx.domain.clone() }
        }).collect();
        Ok(rank_hits(query, hits).into_iter().take(limit).collect())
    }

    fn list_deleted(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<DeletedObject>> {
        let deleted_dn = format!("CN=Deleted Objects,{}", ctx.base_dn);
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let ctrl = RawControl { ctype: "1.2.840.113556.1.4.417".into(), crit: true, val: None };
        let result = conn.with_timeout(self.op_timeout).with_controls(vec![ctrl]).search(&deleted_dn, Scope::Subtree,
            "(isDeleted=TRUE)", &["cn", "objectClass", "whenChanged", "lastKnownParent"])?;
        let (entries, _) = result.success()?;
        let mapped: Vec<DeletedObject> = entries.into_iter().map(SearchEntry::construct).map(|e| {
            let name = clean_deleted_name(&attr(&e, "cn"));
            let classes: Vec<String> = e.attrs.get("objectClass").cloned().unwrap_or_default()
                .into_iter().map(|c| c.to_ascii_lowercase()).collect();
            let kind = if classes.iter().any(|c| c == "computer") { "Ordinateur" }
                else if classes.iter().any(|c| c == "user") { "Utilisateur" }
                else if classes.iter().any(|c| c == "group") { "Groupe" }
                else if classes.iter().any(|c| c == "organizationalunit") { "OU" }
                else { "Autre" }.to_string();
            let changed = attr(&e, "whenChanged");
            DeletedObject { name, dn: e.dn.clone(), kind,
                deleted_at: (!changed.is_empty()).then_some(changed),
                parent: attr(&e, "lastKnownParent") }
        }).filter(|o| !o.parent.is_empty() && !o.name.eq_ignore_ascii_case("Deleted Objects")).collect();
        let (out, _trunc) = truncated_page(mapped, limit);
        Ok(out)
    }

    fn restore_deleted(&self, ctx: &AuthContext, dn: &str) -> Result<String> {
        // L'objet doit se trouver dans la corbeille du domaine actif.
        let low = dn.to_ascii_lowercase();
        if !low.contains(",cn=deleted objects,") || !dn_within(dn, &ctx.base_dn) {
            return Err(AdError::Directory("DN hors de la corbeille du domaine".into()));
        }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let ctrl = RawControl { ctype: "1.2.840.113556.1.4.417".into(), crit: true, val: None };
        let result = conn.with_timeout(self.op_timeout).with_controls(vec![ctrl.clone()]).search(dn, Scope::Base,
            "(isDeleted=TRUE)", &["cn", "lastKnownParent", "objectClass", "adminCount"])?;
        let (entries, _) = result.success()?;
        let e = entries.into_iter().next().map(SearchEntry::construct).ok_or_else(|| AdError::NotFound(dn.into()))?;
        let name = clean_deleted_name(&attr(&e, "cn"));
        let parent = attr(&e, "lastKnownParent");
        if name.is_empty() || parent.is_empty() {
            return Err(AdError::Directory("emplacement d'origine inconnu".into()));
        }
        // lastKnownParent vient de l'objet supprimé : on le revalide.
        if !dn_within(&parent, &ctx.base_dn) {
            return Err(AdError::Directory("emplacement d'origine hors du domaine actif".into()));
        }
        // Seuls les comptes utilisateur/ordinateur non privilégiés sont restaurables par un Operator.
        let classes: Vec<String> = e.attrs.get("objectClass").cloned().unwrap_or_default()
            .into_iter().map(|c| c.to_ascii_lowercase()).collect();
        let simple = classes.iter().any(|c| c == "user" || c == "computer") && !classes.iter().any(|c| c == "group");
        let privileged = attr(&e, "adminCount").trim() == "1";
        if ctx.role != Role::Admin && (!simple || privileged) {
            return Err(AdError::Directory("restauration réservée au rôle Admin (groupe, OU, objet privilégié ou autre classe)".into()));
        }
        // Le parent doit exister encore, et la destination doit être libre.
        let ldap3::SearchResult(_, pres) = conn.with_timeout(self.op_timeout)
            .search(&parent, Scope::Base, "(objectClass=*)", vec!["1.1"])?;
        if pres.rc == 32 {
            return Err(AdError::Directory("le conteneur d'origine n'existe plus".into()));
        }
        pres.success()?;
        let target = format!("CN={},{parent}", crate::security::escape_dn_value(&name));
        let ldap3::SearchResult(_, tres) = conn.with_timeout(self.op_timeout)
            .search(&target, Scope::Base, "(objectClass=*)", vec!["1.1"])?;
        match tres.rc {
            32 => {}
            0 => return Err(AdError::Directory("un objet existe déjà à l'emplacement de restauration".into())),
            _ => { tres.success()?; }
        }
        let target_ref = target.as_str();
        conn.with_timeout(self.op_timeout).with_controls(vec![ctrl]).modify(dn, vec![
            Mod::Delete("isDeleted", std::collections::HashSet::new()),
            Mod::Replace("distinguishedName", std::collections::HashSet::from([target_ref])),
        ])?.success()?;
        Ok(target)
    }

    fn list_shares(&self, _ctx: &AuthContext, limit: usize) -> Result<Vec<Share>> {
        #[cfg(windows)]
        {
            // PowerShell renvoie du JSON UTF-8 : évite le codepage OEM de `net share`.
            let ps = r#"$j=@(Get-SmbShare | Select-Object Name,Path,Description) | ConvertTo-Json -Compress; [regex]::Replace($j,'[^\x00-\x7F]',{param($m) '\u' + ([int][char]$m.Value).ToString('X4')})"#;
            let ps_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            if let Ok(out) = std::process::Command::new(ps_exe)
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps]).output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let json = text.find('{').zip(text.rfind('}')).map(|(a,b)| &text[a..=b]).unwrap_or("");
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(json) {
                    let mut shares = Vec::new();
                    for item in value.as_array().into_iter().flatten() {
                        shares.push(Share {
                            name: item.get("Name").and_then(serde_json::Value::as_str).unwrap_or("").into(),
                            path: item.get("Path").and_then(serde_json::Value::as_str).unwrap_or("").into(),
                            remark: item.get("Description").and_then(serde_json::Value::as_str).unwrap_or("").into(),
                        });
                    }
                    shares.truncate(limit);
                    return Ok(shares);
                }
            }
            let out = std::process::Command::new("net").args(["share"]).output()?;
            let text = decode_cp850(&out.stdout);
            let mut shares = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.contains("----")
                    || trimmed.to_ascii_lowercase().starts_with("nom partage")
                    || trimmed.to_ascii_lowercase().starts_with("share name")
                    || trimmed.to_ascii_lowercase().starts_with("la commande")
                    || trimmed.to_ascii_lowercase().starts_with("the command") { continue; }
                let cols = share_columns(trimmed);
                if cols.len() < 2 { continue; }
                let path = &cols[1];
                if !path.contains('\\') && !path.eq_ignore_ascii_case("IPC") { continue; }
                shares.push(Share { name: cols[0].clone(), path: path.clone(), remark: cols[2..].join(" ") });
            }
            shares.truncate(limit);
            Ok(shares)
        }
        #[cfg(not(windows))]
        {
            let _ = (self, limit);
            Ok(Vec::new())
        }
    }

    fn list_laps(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<LapsEntry>> {
        // Présence de la GPO LAPS : lecture de CN=Policies (le contenu n'est pas exposé).
        let policies = format!("CN=Policies,CN=System,{}", ctx.base_dn);
        let gpo_present = self.search_entries(ctx, &policies, Scope::Subtree,
            "(objectClass=groupPolicyContainer)", &["cn"], 1)
            .map(|v| !v.is_empty()).unwrap_or(false);
        let (items, _trunc) = truncated_page(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(objectClass=computer)",
            &["cn", "whenChanged", "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime",
              "msLAPS-Password", "msLAPS-PasswordExpirationTime", "msLAPS-EncryptedPassword"], limit)?, limit);
        Ok(items.iter().map(|e| {
            let legacy = attr(e, "ms-Mcs-AdmPwd");
            let modern = attr(e, "msLAPS-Password");
            let encrypted = attr(e, "msLAPS-EncryptedPassword");
            let expires = { let v = attr(e, "ms-Mcs-AdmPwdExpirationTime");
                if v.is_empty() { let w = attr(e, "msLAPS-PasswordExpirationTime"); (!w.is_empty()).then_some(w) }
                else { Some(v) } };
            let changed = attr(e, "whenChanged");
            LapsEntry {
                computer: attr(e, "cn"),
                kind: if !legacy.is_empty() { "legacy" }
                      else if !modern.is_empty() { "windows" }
                      else if !encrypted.is_empty() { "encrypted" }
                      else { "aucun" }.into(),
                // Le mot de passe n'est jamais renvoyé au navigateur : seule la présence est indiquée.
                has_password: !legacy.is_empty() || !modern.is_empty() || !encrypted.is_empty(),
                expires,
                last_password_set: (!changed.is_empty()).then_some(changed),
                gpo_present,
            }
        }).collect())
    }

    fn list_ous(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<OrganizationalUnit>> {
        let (found, _trunc) = truncated_page(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(objectClass=organizationalUnit)",
            &["ou", "description", "gPOptions"], limit)?, limit);
        Ok(found.iter().map(|e| OrganizationalUnit {
                dn: e.dn.clone(),
                name: { let v = attr(e, "ou"); if v.is_empty() { attr(e, "cn") } else { v } },
                description: attr(e, "description"),
                block_inheritance: attr(e, "gPOptions").trim().parse::<u32>().unwrap_or(0) & 1 == 1,
            }).collect())
    }

    fn list_gpos(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Gpo>> {
        let policies = format!("CN=Policies,CN=System,{}", ctx.base_dn);
        let (items, _trunc) = truncated_page(self.search_entries(ctx, &policies, Scope::Subtree,
            "(objectClass=groupPolicyContainer)",
            &["displayName", "cn", "name", "flags", "whenChanged",
              "versionNumber", "gPCWQLFilter", "nTSecurityDescriptor"], limit)?, limit);
        Ok(items.iter().map(gpo_from_entry).collect())
    }

    fn list_locked_users(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<User>> {
        let (found, _trunc) = truncated_page(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(&(objectClass=user)(objectCategory=person)(lockoutTime>=1))",
            &["cn", "displayName", "sAMAccountName", "mail", "userAccountControl", "lockoutTime", "lastLogonTimestamp", "memberOf"], limit)?, limit);
        Ok(found.iter().map(user_from_entry).filter(|u| u.locked).collect())
    }

    fn unlock_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        self.load_target(ctx, dn, false)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("lockoutTime", HashSet::from(["0"]))])?.success()?;
        Ok(())
    }

    fn disable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let target = self.load_target(ctx, dn, true)?;
        // Échec franc si userAccountControl est illisible : ne jamais deviner (écraserait les flags).
        let uac: u32 = attr(&target, "userAccountControl").trim().parse()
            .map_err(|_| AdError::Directory("userAccountControl illisible, abandon".into()))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let uac_value = (uac | 2).to_string();
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("userAccountControl", HashSet::from([uac_value.as_str()]))])?
            .success()?;
        Ok(())
    }

    fn reset_password(&self, ctx: &AuthContext, dn: &str, new_password: &str) -> Result<()> {
        // AD exige unicodePwd en UTF-16LE, valeur entre guillemets, sur LDAPS/StartTLS.
        if !ctx.ssl && !ctx.start_tls {
            return Err(AdError::Directory("changement de mot de passe impossible sans TLS".into()));
        }
        let mods: Vec<Mod<Vec<u8>>> = vec![Mod::Replace(b"unicodePwd".to_vec(), HashSet::from([unicode_pwd(new_password)]))];
        self.load_target(ctx, dn, true)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, mods)?.success()?;
        Ok(())
    }

    fn remove_from_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()> {
        self.load_target(ctx, dn, true)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        for group in groups {
            conn.with_timeout(self.op_timeout).modify(group, vec![Mod::Delete("member", HashSet::from([dn]))])?
                .success()?;
        }
        Ok(())
    }

    fn move_user(&self, ctx: &AuthContext, dn: &str, target_ou: &str) -> Result<()> {
        self.load_target(ctx, dn, true)?;
        // RDN complet, virgules échappées (`CN=Dupont\, Jean`) comprises.
        let rdn = rdn_of(dn);
        if rdn.is_empty() { return Err(AdError::Directory("DN invalide".into())); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modifydn(dn, rdn, true, Some(target_ou))?.success()?;
        Ok(())
    }

    fn check_group_target(&self, ctx: &AuthContext, group_dn: &str) -> Result<()> {
        if !dn_within(group_dn, &ctx.base_dn) {
            return Err(AdError::Directory("groupe hors du domaine actif".into()));
        }
        let e = self.search_entries(ctx, group_dn, Scope::Base, "(objectClass=*)", &["objectClass", "adminCount"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(group_dn.into()))?;
        let is_group = e.attrs.get("objectClass").is_some_and(|c| c.iter().any(|c| c.eq_ignore_ascii_case("group")));
        if !is_group {
            return Err(AdError::Directory("cible refusée : ce n'est pas un groupe".into()));
        }
        if ctx.role != Role::Admin && group_is_privileged(group_dn, attr(&e, "adminCount").trim() == "1") {
            return Err(AdError::Directory("cible refusée : groupe privilégié (réservé au rôle Admin)".into()));
        }
        Ok(())
    }

    fn get_group(&self, ctx: &AuthContext, dn: &str, limit: usize) -> Result<Option<GroupDetail>> {
        if !dn_within(dn, &ctx.base_dn) {
            return Err(AdError::Directory("groupe hors du domaine actif".into()));
        }
        let Some(e) = self.search_entries(ctx, dn, Scope::Base, "(objectClass=group)",
            &["cn", "description", "member", "adminCount", "memberOf"], 1)?.into_iter().next() else {
            return Ok(None);
        };
        // AD découpe les grands groupes (`member;range=0-1499`) : on lit ce qui est renvoyé et on signale.
        let mut ranged = false;
        let mut members: Vec<String> = Vec::new();
        for (k, v) in &e.attrs {
            if k.eq_ignore_ascii_case("member") || k.to_ascii_lowercase().starts_with("member;range=") {
                ranged |= k.contains(';');
                members.extend(v.iter().cloned());
            }
        }
        members.sort_by_key(|m| m.to_ascii_lowercase());
        let truncated = ranged || members.len() > limit;
        members.truncate(limit);
        let mut member_of = e.attrs.get("memberOf").cloned().unwrap_or_default();
        member_of.sort_by_key(|m| m.to_ascii_lowercase());
        let nested_groups: Vec<String> = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            &format!("(&(objectClass=group)(memberOf={}))", escape_ldap_filter(&e.dn)), &["1.1"], limit)?
            .into_iter().map(|g| g.dn).collect();
        Ok(Some(GroupDetail { member_of, nested_groups,
            dn: e.dn.clone(), name: attr(&e, "cn"), description: attr(&e, "description"), members,
            privileged: group_is_privileged(&e.dn, attr(&e, "adminCount").trim() == "1"), truncated,
        }))
    }

    fn create_user(&self, ctx: &AuthContext, user: &NewUser, ou: &str, password: &str) -> Result<String> {
        if !ctx.ssl && !ctx.start_tls {
            return Err(AdError::Directory("création de compte impossible sans TLS".into()));
        }
        if !dn_within(ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let sam = escape_ldap_filter(&user.sam);
        let taken = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            &format!("(sAMAccountName={sam})"), &["1.1"], 1)?;
        if !taken.is_empty() {
            return Err(AdError::Directory("cet identifiant existe déjà".into()));
        }
        let dn = format!("CN={},{ou}", escape_dn_value(&user.display_name));
        let suffix = if user.upn_suffix.is_empty() { ctx.domain.as_str() } else { user.upn_suffix.as_str() };
        let upn = format!("{}@{suffix}", user.sam);
        let mut attrs: Vec<(&str, HashSet<&str>)> = vec![
            ("objectClass", HashSet::from(["top", "person", "organizationalPerson", "user"])),
            ("sAMAccountName", HashSet::from([user.sam.as_str()])),
            ("userPrincipalName", HashSet::from([upn.as_str()])),
            ("displayName", HashSet::from([user.display_name.as_str()])),
            // 514 = NORMAL_ACCOUNT | ACCOUNTDISABLE : désactivé tant que le mot de passe n'est pas posé.
            ("userAccountControl", HashSet::from(["514"])),
        ];
        if !user.given_name.is_empty() { attrs.push(("givenName", HashSet::from([user.given_name.as_str()]))); }
        if !user.surname.is_empty() { attrs.push(("sn", HashSet::from([user.surname.as_str()]))); }
        if !user.email.is_empty() { attrs.push(("mail", HashSet::from([user.email.as_str()]))); }
        if !user.department.is_empty() { attrs.push(("department", HashSet::from([user.department.as_str()]))); }
        if !user.title.is_empty() { attrs.push(("title", HashSet::from([user.title.as_str()]))); }
        if !user.description.is_empty() { attrs.push(("description", HashSet::from([user.description.as_str()]))); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).add(&dn, attrs)?.success()?;
        let finish = |conn: &mut LdapConn| -> Result<()> {
            let pwd: Vec<Mod<Vec<u8>>> = vec![Mod::Replace(b"unicodePwd".to_vec(), HashSet::from([unicode_pwd(password)]))];
            conn.with_timeout(self.op_timeout).modify(&dn, pwd)?.success()?;
            conn.with_timeout(self.op_timeout).modify(&dn, vec![
                Mod::Replace("userAccountControl", HashSet::from(["512"])),
                Mod::Replace("pwdLastSet", HashSet::from(["0"])),
            ])?.success()?;
            Ok(())
        };
        if let Err(e) = finish(&mut *conn) {
            // Rollback au mieux : ne jamais laisser un compte sans mot de passe valide.
            let _ = conn.with_timeout(self.op_timeout).delete(&dn);
            return Err(e);
        }
        Ok(dn)
    }

    fn update_user(&self, ctx: &AuthContext, dn: &str, edit: &UserEdit) -> Result<()> {
        self.load_target(ctx, dn, true)?;
        let mut mods: Vec<Mod<&str>> = Vec::new();
        for (name, value) in [("displayName", &edit.display_name), ("givenName", &edit.given_name),
                              ("sn", &edit.surname), ("mail", &edit.email)] {
            if !value.is_empty() { mods.push(Mod::Replace(name, HashSet::from([value.as_str()]))); }
        }
        if mods.is_empty() { return Ok(()); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, mods)?.success()?;
        Ok(())
    }

    fn rename_user(&self, ctx: &AuthContext, dn: &str, r: &crate::models::UserRename) -> Result<String> {
        let current = self.load_target(ctx, dn, true)?;
        let current_sam = attr(&current, "sAMAccountName");
        // Unicité vérifiée avant toute écriture : identifiant et UPN ne doivent désigner aucun autre objet.
        let taken = |filter: String| -> Result<bool> {
            Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter, &["1.1"], 2)?
                .iter().any(|e| !e.dn.eq_ignore_ascii_case(dn)))
        };
        if !r.sam.is_empty() && !r.sam.eq_ignore_ascii_case(&current_sam)
            && taken(format!("(sAMAccountName={})", escape_ldap_filter(&r.sam)))? {
            return Err(AdError::Directory(format!("l'identifiant {} est déjà utilisé", r.sam)));
        }
        if !r.upn.is_empty() && taken(format!("(userPrincipalName={})", escape_ldap_filter(&r.upn)))? {
            return Err(AdError::Directory(format!("l'identifiant de connexion {} est déjà utilisé", r.upn)));
        }
        let mut mods: Vec<Mod<&str>> = vec![Mod::Replace("displayName", HashSet::from([r.display_name.as_str()]))];
        for (name, value) in [("givenName", &r.given_name), ("sn", &r.surname)] {
            mods.push(if value.is_empty() { Mod::Replace(name, HashSet::new()) } else { Mod::Replace(name, HashSet::from([value.as_str()])) });
        }
        for (name, value) in [("sAMAccountName", &r.sam), ("userPrincipalName", &r.upn), ("mail", &r.email)] {
            if !value.is_empty() { mods.push(Mod::Replace(name, HashSet::from([value.as_str()]))); }
        }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, mods)?.success()?;
        // Nom de l'objet (CN) : renommé dans la même OU s'il change.
        let new_rdn = format!("CN={}", escape_dn_value(&r.display_name));
        if new_rdn.eq_ignore_ascii_case(rdn_of(dn)) { return Ok(dn.to_string()); }
        let parent = crate::offboarding::parent_dn(dn).ok_or_else(|| AdError::Directory("DN invalide".into()))?;
        match conn.with_timeout(self.op_timeout).modifydn(dn, &new_rdn, true, None)?.success() {
            Ok(_) => Ok(format!("{new_rdn},{parent}")),
            Err(e) if e.to_string().contains("entryAlreadyExists") || e.to_string().contains("rc=68") =>
                Err(AdError::Directory(format!("noms et identifiant modifiés, mais un objet « {} » existe déjà dans cette OU : le nom de l'objet (CN) est inchangé", r.display_name))),
            Err(e) => Err(AdError::Directory(format!("noms et identifiant modifiés, mais le renommage de l'objet a échoué : {e}"))),
        }
    }

    fn force_password_change(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        self.load_target(ctx, dn, true)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("pwdLastSet", HashSet::from(["0"]))])?.success()?;
        Ok(())
    }

    fn change_own_password(&self, ctx: &AuthContext, old_password: &str, new_password: &str) -> Result<()> {
        if !ctx.ssl && !ctx.start_tls {
            return Err(AdError::Directory("changement de mot de passe impossible sans TLS".into()));
        }
        let sam = escape_ldap_filter(&sam_of(&ctx.username));
        let filter = format!("(&{USERS_BASE_FILTER}(sAMAccountName={sam}))");
        let me = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter, &["1.1"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound("compte connecté".into()))?;
        // Changement (et non réinitialisation) : suppression de l'ancienne valeur + ajout de la nouvelle.
        let mods: Vec<Mod<Vec<u8>>> = vec![
            Mod::Delete(b"unicodePwd".to_vec(), HashSet::from([unicode_pwd(old_password)])),
            Mod::Add(b"unicodePwd".to_vec(), HashSet::from([unicode_pwd(new_password)])),
        ];
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(&me.dn, mods)?.success()?;
        Ok(())
    }

    fn get_gpo(&self, ctx: &AuthContext, guid: &str) -> Result<Option<GpoDetail>> {
        let guid = normalize_guid(guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
        let policies = format!("CN=Policies,CN=System,{}", ctx.base_dn);
        let filter = format!("(&(objectClass=groupPolicyContainer)(cn={}))", escape_ldap_filter(&guid));
        let Some(e) = self.search_entries(ctx, &policies, Scope::Subtree, &filter,
            &["displayName", "cn", "name", "flags", "whenChanged", "gPCFileSysPath",
              "versionNumber", "gPCWQLFilter", "nTSecurityDescriptor"], 1)?.into_iter().next() else {
            return Ok(None);
        };
        let flags: i32 = attr(&e, "flags").parse().unwrap_or(0);
        let gpo = gpo_from_entry(&e);
        // Liens : domaine et OU de la base active (les sites, dans la partition Configuration, ne sont pas lus).
        let link_filter = format!("(gPLink=*{}*)", escape_ldap_filter(&guid));
        let links = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &link_filter, &["gPLink"], 200)?
            .iter().filter_map(|t| parse_gplink(&attr(t, "gPLink"), &guid)
                .map(|(enabled, enforced)| GpoLink {
                    target_dn: t.dn.clone(), enabled, enforced,
                    applies_to: if t.dn.eq_ignore_ascii_case(&ctx.base_dn) { "domain".to_string() } else { "ou".to_string() },
                }))
            .collect();
        Ok(Some(GpoDetail {
            gpo, file_sys_path: attr(&e, "gPCFileSysPath"), links,
            user_config_enabled: flags & 1 == 0, computer_config_enabled: flags & 2 == 0,
        }))
    }

    fn list_bitlocker(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<BitlockerKey>> {
        let (found, _trunc) = truncated_page(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(objectClass=msFVE-RecoveryInformation)",
            &["msFVE-RecoveryPassword", "whenCreated"], limit)?, limit);
        Ok(found.iter().map(|e| {
                let (computer, recovery_guid) = bitlocker_names(&e.dn);
                let created = attr(e, "whenCreated");
                // La clé n'est lue que pour être masquée aussitôt : elle ne quitte pas cette fonction.
                BitlockerKey { computer, recovery_guid, created: (!created.is_empty()).then_some(created),
                    key_masked: mask_recovery_key(&attr(e, "msFVE-RecoveryPassword")) }
            }).collect())
    }

    fn list_upns(&self, ctx: &AuthContext, limit: usize) -> Result<UpnList> {
        let found = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, USERS_BASE_FILTER,
            &["userPrincipalName"], limit.saturating_add(1))?;
        let truncated = found.len() > limit;
        let upns = found.iter().map(|e| attr(e, "userPrincipalName")).filter(|u| !u.is_empty()).take(limit).collect();
        Ok(UpnList { upns, truncated })
    }

    /// F9 : partages déclarés dans l'annuaire. `objectClass=volume` porte les attributs
    /// `cn`/`name`, `uNCName` (chemin), `description`, `hostComputer` (lecture seule).
    fn user_profile(&self, ctx: &AuthContext, dn: &str) -> Result<Option<crate::models::UserProfile>> {
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("compte hors du domaine actif".into())); }
        let found = self.search_entries(ctx, dn, Scope::Base, "(objectClass=user)", &[
            "userPrincipalName", "givenName", "sn", "whenCreated", "whenChanged", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed",
            "accountExpires", "logonCount", "badPwdCount", "badPasswordTime", "description", "department", "title",
            "company", "manager", "telephoneNumber", "mobile", "physicalDeliveryOfficeName", "employeeID",
            "homeDirectory", "homeDrive", "scriptPath", "profilePath"], 1)?;
        Ok(found.first().map(profile_from_entry))
    }

    fn fsmo_roles(&self, ctx: &AuthContext) -> Result<Vec<crate::models::FsmoRole>> {
        self.context(&ctx.id)?;
        Ok(crate::forest::read_fsmo(ctx, self))
    }

    fn forest_snapshot(&self, ctx: &AuthContext, limit: usize) -> Result<crate::forest::ForestSnapshot> {
        crate::forest::read_forest(ctx, self, limit)
    }

    fn dns_add_a(&self, ctx: &AuthContext, fqdn: &str, ip: std::net::Ipv4Addr) -> Result<crate::dns::Change> {
        use crate::dns;
        let (dn, existing, serial) = self.dns_node(ctx, fqdn)?;
        let ours = dns::encode_a(ip, dns::DEFAULT_TTL, serial);
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        match existing {
            None => {
                let attrs: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = vec![
                    (b"objectClass".to_vec(), HashSet::from([b"top".to_vec(), b"dnsNode".to_vec()])),
                    (b"dnsRecord".to_vec(), HashSet::from([ours])),
                ];
                conn.with_timeout(self.op_timeout).add(&dn, attrs)?.success()?;
                Ok(dns::Change::Created)
            }
            Some((tombstoned, records)) => {
                let live: Vec<dns::Record> = if tombstoned { Vec::new() } else { records.iter().filter_map(|r| dns::decode(r)).filter(|r| r.rtype != 0).collect() };
                if live.iter().any(|r| r.ipv4() == Some(ip)) { return Ok(dns::Change::Present); }
                if !live.is_empty() { return Ok(dns::Change::Conflict(live.iter().map(dns::Record::describe).collect())); }
                // Nœud vide ou supprimé (tombstone) : il est réutilisé.
                conn.with_timeout(self.op_timeout).modify(&dn, vec![
                    Mod::Replace(b"dnsRecord".to_vec(), HashSet::from([ours])),
                    Mod::Replace(b"dNSTombstoned".to_vec(), HashSet::from([b"FALSE".to_vec()])),
                ])?.success()?;
                Ok(dns::Change::Created)
            }
        }
    }

    fn dns_remove_a(&self, ctx: &AuthContext, fqdn: &str, ip: std::net::Ipv4Addr) -> Result<bool> {
        use crate::dns;
        let (dn, existing, _) = self.dns_node(ctx, fqdn)?;
        let Some((false, records)) = existing else { return Ok(false) };
        let live: Vec<dns::Record> = records.iter().filter_map(|r| dns::decode(r)).collect();
        if live.len() != 1 || live[0].ipv4() != Some(ip) { return Ok(false); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).delete(&dn)?.success()?;
        Ok(true)
    }

    fn grant_template_enroll(&self, ctx: &AuthContext, template: &str, computer: &str) -> Result<bool> {
        use crate::sd;
        if template.is_empty() || !template.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(AdError::Directory(format!("nom de modèle invalide : {template}")));
        }
        let sam = computer.trim();
        if !sam.ends_with('$') || sam.len() > 21 || !sam[..sam.len() - 1].chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(AdError::Directory(format!("compte d'ordinateur invalide : {computer}")));
        }
        let computers = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            &format!("(&(objectClass=computer)(sAMAccountName={sam}))"), &["objectSid"], 1)?;
        let sid = computers.first().and_then(|e| e.bin_attrs.get("objectSid")).and_then(|v| v.first()).cloned()
            .ok_or_else(|| AdError::NotFound(format!("compte d'ordinateur {sam} introuvable dans {}", ctx.domain)))?;
        let config_nc = self.search_entries(ctx, "", Scope::Base, "(objectClass=*)", &["configurationNamingContext"], 1)
            .ok().and_then(|v| v.first().map(|e| attr(e, "configurationNamingContext")))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| format!("CN=Configuration,{}", ctx.base_dn));
        let dn = format!("CN={template},CN=Certificate Templates,CN=Public Key Services,CN=Services,{config_nc}");
        let ctrl = || RawControl { ctype: sd::SD_FLAGS_OID.into(), crit: true, val: Some(sd::SD_FLAGS_DACL.to_vec()) };
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let (entries, _) = conn.with_timeout(self.op_timeout).with_controls(vec![ctrl()])
            .search(&dn, Scope::Base, "(objectClass=pKICertificateTemplate)", vec!["nTSecurityDescriptor"])?.success()?;
        let e = SearchEntry::construct(entries.into_iter().next()
            .ok_or_else(|| AdError::NotFound(format!("modèle de certificat {template} introuvable")))?);
        let current = e.bin_attrs.get("nTSecurityDescriptor").and_then(|v| v.first()).cloned()
            .or_else(|| e.attrs.get("nTSecurityDescriptor").and_then(|v| v.first()).map(|s| s.clone().into_bytes()))
            .ok_or_else(|| AdError::Directory(format!("sécurité du modèle {template} illisible avec ce compte")))?;
        if sd::grants_enroll(&current, &sid) { return Ok(false); }
        let new = sd::with_enroll(&current, &sid).map_err(AdError::Directory)?;
        conn.with_timeout(self.op_timeout).with_controls(vec![ctrl()])
            .modify(&dn, vec![Mod::Replace(b"nTSecurityDescriptor".to_vec(), HashSet::from([new]))])?.success()?;
        Ok(true)
    }

    fn host_names(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        let push = |n: String, out: &mut Vec<String>| {
            let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
            if crate::naming::valid_suffix(&n) && n.contains('.') && !out.contains(&n) { out.push(n); }
        };
        // Zones DNS intégrées à l'AD (partition DomainDnsZones, puis emplacement historique sous CN=System).
        for root in [format!("CN=MicrosoftDNS,DC=DomainDnsZones,{}", ctx.base_dn), format!("CN=MicrosoftDNS,CN=System,{}", ctx.base_dn)] {
            let Ok(zones) = self.search_entries(ctx, &root, Scope::OneLevel, "(objectClass=dnsZone)", &["name"], 50) else { continue };
            for z in zones {
                let zone = attr(&z, "name").to_ascii_lowercase();
                if zone.is_empty() || zone.starts_with('_') || zone.starts_with("..") || zone.ends_with(".arpa") || zone == "rootdnsservers" { continue; }
                let Ok(nodes) = self.search_entries(ctx, &z.dn, Scope::OneLevel,
                    "(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))", &["name"], limit) else { continue };
                for n in nodes {
                    let name = attr(&n, "name");
                    if name.is_empty() || name.starts_with('_') || name.contains("DnsZones") { continue; }
                    let fqdn = if name == "@" { zone.clone() } else { format!("{name}.{zone}") };
                    push(fqdn, &mut out);
                    if out.len() >= limit { return Ok(out); }
                }
            }
        }
        // Ordinateurs du domaine (machines jointes absentes du DNS intégré).
        if let Ok(found) = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(&(objectClass=computer)(dNSHostName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", &["dNSHostName"], limit) {
            for e in found { push(attr(&e, "dNSHostName"), &mut out); if out.len() >= limit { break; } }
        }
        Ok(out)
    }

    fn upn_suffixes(&self, ctx: &AuthContext) -> Result<Vec<String>> {
        let config_nc = self.search_entries(ctx, "", Scope::Base, "(objectClass=*)", &["configurationNamingContext"], 1)
            .ok().and_then(|v| v.first().map(|e| attr(e, "configurationNamingContext")))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| format!("CN=Configuration,{}", ctx.base_dn));
        let mut out = vec![ctx.domain.to_ascii_lowercase()];
        let found = self.search_entries(ctx, &format!("CN=Partitions,{config_nc}"), Scope::Base, "(objectClass=*)", &["uPNSuffixes"], 1)?;
        for s in found.first().and_then(|e| e.attrs.get("uPNSuffixes")).cloned().unwrap_or_default() {
            let s = s.trim().to_ascii_lowercase();
            if crate::naming::valid_suffix(&s) && !out.contains(&s) { out.push(s); }
        }
        Ok(out)
    }

    fn enrollment_services(&self, ctx: &AuthContext) -> Result<Vec<crate::models::CertAuthority>> {
        // Partition de configuration lue sur la RootDSE : correcte aussi dans un domaine enfant de la forêt.
        let config_nc = self.search_entries(ctx, "", Scope::Base, "(objectClass=*)", &["configurationNamingContext"], 1)
            .ok().and_then(|v| v.first().map(|e| attr(e, "configurationNamingContext")))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| format!("CN=Configuration,{}", ctx.base_dn));
        let base = format!("CN=Enrollment Services,CN=Public Key Services,CN=Services,{config_nc}");
        let found = self.search_entries(ctx, &base, Scope::OneLevel, "(objectClass=pKIEnrollmentService)",
            &["cn", "dNSHostName", "certificateTemplates"], 20)?;
        Ok(found.iter().map(|e| crate::models::CertAuthority {
            name: attr(e, "cn"), host: attr(e, "dNSHostName").to_ascii_lowercase(),
            templates: e.attrs.get("certificateTemplates").cloned().unwrap_or_default(),
        }).filter(|c| !c.name.is_empty() && !c.host.is_empty()).collect())
    }

    fn list_domain_shares(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Share>> {
        let found = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(objectClass=volume)", &["cn", "name", "uNCName", "description", "hostComputer"], limit)?;
        let mut shares: Vec<Share> = Vec::new();
        for e in found {
            let name = {
                let c = attr(&e, "cn");
                if !c.is_empty() { c } else { attr(&e, "name") }
            };
            if name.is_empty() { continue; }
            let share = Share {
                name,
                path: attr(&e, "uNCName"),
                remark: {
                    let d = attr(&e, "description");
                    let h = attr(&e, "hostComputer");
                    [d, h].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | ")
                },
            };
            // Déduplication par nom (l'annuaire peut déclarer le même partage deux fois).
            if !shares.iter().any(|s| s.name.eq_ignore_ascii_case(&share.name)) {
                shares.push(share);
            }
            if shares.len() >= limit { break; }
        }
        Ok(shares)
    }

    fn account_alerts(&self, ctx: &AuthContext, soon_days: u32, limit: usize) -> Result<AccountAlerts> {
        let now = chrono::Utc::now().timestamp();
        let names = |filter: String| -> Result<Vec<String>> {
            Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &filter, &["sAMAccountName"], limit)?
                .iter().map(|e| attr(e, "sAMAccountName")).filter(|s| !s.is_empty()).collect())
        };
        Ok(AccountAlerts {
            disabled: names(format!("(&{USERS_BASE_FILTER}(userAccountControl:1.2.840.113556.1.4.803:=2))"))?,
            locked: names(format!("(&{USERS_BASE_FILTER}(lockoutTime>=1))"))?,
            expiring: names(expiring_filter(now, soon_days))?,
        })
    }

    fn security_snapshot(&self, ctx: &AuthContext) -> Result<SecuritySnapshot> {
        let never = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))",
            &["sAMAccountName"], 500)?;
        let admins = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(&(objectClass=user)(adminCount=1))", &["sAMAccountName"], 500)?;
        let mut findings = Vec::new();
        if !never.is_empty() {
            findings.push(Finding { title: format!("{} compte(s) avec mot de passe non expirable", never.len()),
                severity: Severity::High,
                why: "Un secret volé reste valable indéfiniment sur ces comptes.".into(),
                action: "Réactiver l'expiration et remplacer les mots de passe de service.".into() });
        }
        if admins.len() > 2 {
            findings.push(Finding { title: format!("{} comptes privilégiés", admins.len()),
                severity: Severity::Medium,
                why: "Une administration trop large augmente le chemin vers les droits.".into(),
                action: "Réduire l'appartenance à Domain Admins.".into() });
        }
        let penalty: u16 = findings.iter().map(|f| match f.severity {
            Severity::Critical => 30, Severity::High => 15, Severity::Medium => 8, Severity::Low => 3,
        }).sum();
        Ok(SecuritySnapshot { score: (100u16.saturating_sub(penalty)) as u8, findings })
    }

    fn delete_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        self.load_target(ctx, dn, true)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        // Tree Delete : un compte peut porter des objets enfants (périphériques ActiveSync, etc.).
        conn.with_timeout(self.op_timeout).with_controls(vec![tree_delete()]).delete(dn)?.success()?;
        Ok(())
    }

    fn create_group(&self, ctx: &AuthContext, group: &NewGroup, ou: &str) -> Result<String> {
        if !dn_within(ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let taken = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            &format!("(sAMAccountName={})", escape_ldap_filter(&group.name)), &["1.1"], 1)?;
        if !taken.is_empty() {
            return Err(AdError::Directory("ce nom est déjà utilisé dans le domaine".into()));
        }
        let dn = format!("CN={},{ou}", escape_dn_value(&group.name));
        let gt = group.group_type().to_string();
        let mut attrs: Vec<(&str, HashSet<&str>)> = vec![
            ("objectClass", HashSet::from(["top", "group"])),
            ("sAMAccountName", HashSet::from([group.name.as_str()])),
            ("groupType", HashSet::from([gt.as_str()])),
        ];
        if !group.description.is_empty() { attrs.push(("description", HashSet::from([group.description.as_str()]))); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).add(&dn, attrs)?.success()?;
        Ok(dn)
    }

    fn delete_group(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        if !dn_within(dn, &ctx.base_dn) {
            return Err(AdError::Directory("groupe hors du domaine actif".into()));
        }
        let e = self.search_entries(ctx, dn, Scope::Base, "(objectClass=group)",
            &["adminCount", "isCriticalSystemObject"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        if group_is_privileged(&e.dn, attr(&e, "adminCount").trim() == "1")
            || attr(&e, "isCriticalSystemObject").eq_ignore_ascii_case("TRUE") {
            return Err(AdError::Directory("cible refusée : groupe système ou privilégié, suppression interdite".into()));
        }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).delete(dn)?.success()?;
        Ok(())
    }

    fn set_computer_enabled(&self, ctx: &AuthContext, dn: &str, enabled: bool) -> Result<()> {
        let e = self.load_computer(ctx, dn)?;
        let uac: u32 = attr(&e, "userAccountControl").trim().parse()
            .map_err(|_| AdError::Directory("userAccountControl illisible, abandon".into()))?;
        let value = if enabled { uac & !2 } else { uac | 2 }.to_string();
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("userAccountControl", HashSet::from([value.as_str()]))])?
            .success()?;
        Ok(())
    }

    fn move_computer(&self, ctx: &AuthContext, dn: &str, target_ou: &str) -> Result<()> {
        self.load_computer(ctx, dn)?;
        if !dn_within(target_ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let rdn = rdn_of(dn);
        if rdn.is_empty() { return Err(AdError::Directory("DN invalide".into())); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modifydn(dn, rdn, true, Some(target_ou))?.success()?;
        Ok(())
    }

    fn delete_computer(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        self.load_computer(ctx, dn)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        // Tree Delete : les objets BitLocker/LAPS/Hyper-V sont des enfants de l'ordinateur.
        conn.with_timeout(self.op_timeout).with_controls(vec![tree_delete()]).delete(dn)?.success()?;
        Ok(())
    }

    fn create_ou(&self, ctx: &AuthContext, name: &str, description: &str, parent: &str) -> Result<String> {
        if !dn_within(parent, &ctx.base_dn) {
            return Err(AdError::Directory("conteneur parent hors du domaine actif".into()));
        }
        let dn = format!("OU={},{parent}", escape_dn_value(name));
        let mut attrs: Vec<(&str, HashSet<&str>)> = vec![
            ("objectClass", HashSet::from(["top", "organizationalUnit"])),
            ("ou", HashSet::from([name])),
        ];
        if !description.is_empty() { attrs.push(("description", HashSet::from([description]))); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).add(&dn, attrs)?.success()?;
        Ok(dn)
    }

    fn delete_ou(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        if !dn_within(dn, &ctx.base_dn) || dn.trim().eq_ignore_ascii_case(ctx.base_dn.trim()) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let e = self.search_entries(ctx, dn, Scope::Base, "(objectClass=organizationalUnit)",
            &["isCriticalSystemObject"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        if attr(&e, "isCriticalSystemObject").eq_ignore_ascii_case("TRUE") || ou_is_protected_name(dn) {
            return Err(AdError::Directory("cible refusée : OU système".into()));
        }
        let children = self.search_entries(ctx, dn, Scope::OneLevel, "(objectClass=*)", &["1.1"], 1)?;
        if !children.is_empty() {
            return Err(AdError::Directory("OU non vide : déplacez ou supprimez d'abord son contenu".into()));
        }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let res = conn.with_timeout(self.op_timeout).delete(dn)?;
        // 50 = insufficientAccessRights : cas typique d'une OU « protégée contre la suppression accidentelle ».
        if res.rc == 50 {
            return Err(AdError::Directory("suppression refusée par AD : OU protégée contre la suppression accidentelle (décocher la protection dans ADUC)".into()));
        }
        res.success()?;
        Ok(())
    }

    fn password_policy(&self, ctx: &AuthContext) -> Result<PasswordPolicy> {
        let e = self.search_entries(ctx, &ctx.base_dn, Scope::Base, "(objectClass=*)",
            &["minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties",
              "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(ctx.base_dn.clone()))?;
        let mut policy = policy_from_entry(&e);
        // PSO : lisibles seulement avec des droits suffisants ; un refus n'est pas une erreur.
        let pso_base = format!("CN=Password Settings Container,CN=System,{}", ctx.base_dn);
        if let Ok(psos) = self.search_entries(ctx, &pso_base, Scope::OneLevel, "(objectClass=msDS-PasswordSettings)",
            &["cn", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength"], 50) {
            policy.fine_grained = psos.iter().map(|p| (attr(p, "cn"),
                attr(p, "msDS-PasswordSettingsPrecedence").parse().unwrap_or(0),
                attr(p, "msDS-MinimumPasswordLength").parse().unwrap_or(0))).collect();
            policy.fine_grained.sort_by_key(|p| p.1);
        }
        Ok(policy)
    }

    fn security_audit(&self, ctx: &AuthContext) -> Result<Vec<crate::security_audit::SecFinding>> {
        use crate::security_audit::{obsolete_os, rid, sid_rid, uac as U, Fix, SecFinding, SecItem};
        use Severity::*;
        let now = chrono::Utc::now().timestamp();
        let days_ago = |d: i64| unix_to_filetime(now - d * 86_400);
        let p = USERS_BASE_FILTER;
        let active = format!("(!{DISABLED})");
        let bit = |b: u32| format!("(userAccountControl:1.2.840.113556.1.4.803:={b})");
        let not_dc = format!("(!{})", bit(U::SERVER_TRUST_ACCOUNT));
        // Objets d'un filtre : (éléments listés, total exact).
        let query = |filter: &str, computer: bool| -> Result<(Vec<SecItem>, usize)> {
            let mut items = Vec::new();
            let (n, _) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, filter,
                &["sAMAccountName", "displayName", "cn", "operatingSystem", "lastLogonTimestamp"], MAX_SCAN, |i, e| {
                    if i < crate::security_audit::MAX_ITEMS {
                        let e = SearchEntry::construct(e);
                        let label = if computer { attr(&e, "cn") } else {
                            let d = attr(&e, "displayName"); let s = attr(&e, "sAMAccountName");
                            if d.is_empty() { s } else { format!("{d} ({s})") } };
                        let detail = if computer { attr(&e, "operatingSystem") } else {
                            crate::models::filetime_to_iso(&attr(&e, "lastLogonTimestamp")).map(|d| format!("dernière connexion {}", &d[..10])).unwrap_or_default() };
                        items.push(SecItem { dn: e.dn.clone(), label, detail });
                    }
                })?;
            Ok((items, n))
        };
        let mut out: Vec<SecFinding> = Vec::new();
        // Contrôle à partir d'un filtre ; une erreur LDAP devient « non vérifié » au lieu d'interrompre l'audit.
        #[allow(clippy::too_many_arguments)]
        let mut check = |out: &mut Vec<SecFinding>, id: &str, cat: &str, title: &str, sev: Severity, filter: String, computer: bool,
                         why: &str, fix_txt: &str, fix: Option<Fix>| {
            match query(&filter, computer) {
                Ok((items, n)) => out.push(SecFinding::new(id, cat, title, sev, items, n, why, fix_txt, fix)),
                Err(e) => out.push(SecFinding::failed(id, cat, title, sev, &e.to_string())),
            }
        };

        // ---- Groupes sensibles par RID (indépendant de la langue).
        let mut priv_groups: Vec<(u32, String, usize)> = Vec::new();
        let groups = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            "(&(objectClass=group)(isCriticalSystemObject=TRUE))", &["objectSid", "member", "cn"], 500).unwrap_or_default();
        for g in &groups {
            let sid = g.bin_attrs.get("objectSid").and_then(|v| v.first()).cloned()
                .or_else(|| g.attrs.get("objectSid").and_then(|v| v.first()).map(|s| s.as_bytes().to_vec())).unwrap_or_default();
            if let Some(r) = sid_rid(&sid) {
                priv_groups.push((r, g.dn.clone(), g.attrs.get("member").map(|m| m.len()).unwrap_or(0)));
            }
        }
        let dn_of = |r: u32| priv_groups.iter().find(|g| g.0 == r).map(|g| g.1.clone());
        let chain = |dn: &str| format!("(memberOf:1.2.840.113556.1.4.1941:={})", escape_ldap_filter(dn));
        if let Some(da) = dn_of(rid::DOMAIN_ADMINS) {
            match query(&format!("(&{p}{})", chain(&da)), false) {
                Ok((items, n)) => {
                    let sev = if n > 5 { High } else { Low };
                    let shown = if n > 5 { n } else { 0 };
                    out.push(SecFinding::new("domain_admins", "Privilèges", &format!("{n} membre(s) effectif(s) de Domain Admins"), sev,
                        if shown > 0 { items } else { Vec::new() }, shown,
                        "Chaque administrateur du domaine est une cible prioritaire : au-delà de 5, la surface d'attaque devient difficile à maîtriser.",
                        "Retirer les comptes non indispensables, utiliser des comptes d'administration dédiés et la délégation par OU.", None));
                }
                Err(e) => out.push(SecFinding::failed("domain_admins", "Privilèges", "Membres de Domain Admins", High, &e.to_string())),
            }
        }
        for (r, id, title, sev) in [(rid::SCHEMA_ADMINS, "schema_admins", "Schema Admins peuplé", Medium),
                                    (rid::ENTERPRISE_ADMINS, "enterprise_admins", "Enterprise Admins peuplé", Medium),
                                    (rid::ACCOUNT_OPERATORS, "account_operators", "Opérateurs de compte peuplé", Medium),
                                    (rid::SERVER_OPERATORS, "server_operators", "Opérateurs de serveur peuplé", Medium),
                                    (rid::PRINT_OPERATORS, "print_operators", "Opérateurs d'impression peuplé", Low),
                                    (rid::BACKUP_OPERATORS, "backup_operators", "Opérateurs de sauvegarde peuplé", Medium)] {
            if let Some(dn) = dn_of(r) {
                check(&mut out, id, "Privilèges", title, sev, format!("(&(|(objectClass=user)(objectClass=group))(memberOf={}))", escape_ldap_filter(&dn)), false,
                    "Ces groupes donnent un accès de niveau domaine (contrôleurs de domaine, schéma, sauvegardes) : ils devraient rester vides hors intervention.",
                    "Vider le groupe et n'y ajouter un compte que le temps d'une intervention.", None);
            }
        }
        if let Some((_, dn, n)) = priv_groups.iter().find(|g| g.0 == rid::PROTECTED_USERS) {
            let empty = *n == 0;
            out.push(SecFinding::new("protected_users", "Privilèges", "Groupe Protected Users vide", High,
                if empty { vec![SecItem { dn: dn.clone(), label: "Protected Users".into(), detail: String::new() }] } else { Vec::new() },
                usize::from(empty),
                "Protected Users interdit NTLM, la délégation et le cache d'identifiants pour ses membres : protection gratuite des comptes d'administration.",
                "Y ajouter les comptes d'administration (après test : plus de NTLM ni de délégation pour eux).", None));
        }
        let priv_rids = [rid::DOMAIN_ADMINS, rid::SCHEMA_ADMINS, rid::ENTERPRISE_ADMINS, rid::ADMINISTRATORS,
                         rid::ACCOUNT_OPERATORS, rid::SERVER_OPERATORS, rid::PRINT_OPERATORS, rid::BACKUP_OPERATORS];
        let in_priv: String = priv_groups.iter().filter(|g| priv_rids.contains(&g.0)).map(|g| chain(&g.1)).collect();
        if !in_priv.is_empty() {
            check(&mut out, "orphan_admincount", "Privilèges", "adminCount=1 sans appartenance privilégiée", Low,
                format!("(&{p}(adminCount=1)(!(sAMAccountName=krbtgt))(!(|{in_priv})))"), false,
                "Ces comptes ont été privilégiés : AdminSDHolder a figé leurs droits et coupé l'héritage, même après leur retrait.",
                "Remettre adminCount à 0 et réactiver l'héritage des autorisations (onglet Sécurité › Avancé).", None);
        }

        // ---- Kerberos et délégation.
        check(&mut out, "unconstrained_delegation", "Kerberos", "Délégation sans contrainte (hors contrôleurs de domaine)", High,
            format!("(&(objectClass=user){}{not_dc}{active})", bit(U::TRUSTED_FOR_DELEGATION)), false,
            "Un service à délégation sans contrainte reçoit le TGT de chaque utilisateur qui s'y connecte : sa compromission vaut celle des administrateurs.",
            "Retirer la délégation ou la remplacer par une délégation contrainte (KCD) ou basée sur les ressources.", Some(Fix::ClearUac(U::TRUSTED_FOR_DELEGATION)));
        check(&mut out, "no_preauth", "Kerberos", "Pré-authentification Kerberos désactivée (AS-REP roasting)", High,
            format!("(&{p}{active}{})", bit(U::DONT_REQ_PREAUTH)), false,
            "N'importe qui peut obtenir une réponse chiffrée avec le mot de passe de ces comptes et la casser hors ligne.",
            "Exiger la pré-authentification Kerberos.", Some(Fix::ClearUac(U::DONT_REQ_PREAUTH)));
        check(&mut out, "des_only", "Kerberos", "Chiffrement DES uniquement", Medium,
            format!("(&(objectClass=user){active}{})", bit(U::USE_DES_KEY_ONLY)), false,
            "DES est cassable en quelques heures ; il est désactivé par défaut depuis Windows 7 / 2008 R2.",
            "Retirer l'option et laisser AES.", Some(Fix::ClearUac(U::USE_DES_KEY_ONLY)));
        check(&mut out, "kerberoastable_admin", "Kerberos", "Compte privilégié avec SPN (Kerberoasting)", Critical,
            format!("(&{p}{active}(adminCount=1)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))"), false,
            "Tout utilisateur du domaine peut demander un ticket de service et casser hors ligne le mot de passe de ce compte privilégié.",
            "Retirer le SPN ou remplacer le compte par un gMSA ; à défaut, mot de passe de 25 caractères aléatoires.", None);
        check(&mut out, "krbtgt_old", "Kerberos", "Mot de passe krbtgt de plus de 180 jours", High,
            format!("(&(sAMAccountName=krbtgt)(pwdLastSet<={}))", days_ago(180)), false,
            "Un hash krbtgt volé permet de forger des tickets d'or tant que ce mot de passe n'a pas été changé deux fois.",
            "Renouveler le mot de passe krbtgt deux fois (script New-KrbtgtKeys), à 10 h d'intervalle au moins.", None);

        // ---- Mots de passe.
        check(&mut out, "passwd_notreqd", "Mots de passe", "Mot de passe non requis (PASSWD_NOTREQD)", Critical,
            format!("(&{p}{active}{})", bit(U::PASSWD_NOTREQD)), false,
            "Ces comptes peuvent avoir un mot de passe vide malgré la stratégie du domaine.",
            "Exiger un mot de passe puis le réinitialiser.", Some(Fix::ClearUac(U::PASSWD_NOTREQD)));
        check(&mut out, "reversible", "Mots de passe", "Chiffrement réversible autorisé", Critical,
            format!("(&{p}{active}{})", bit(U::ENCRYPTED_TEXT_PWD_ALLOWED)), false,
            "Le mot de passe est stocké de façon récupérable en clair par quiconque lit la base AD.",
            "Interdire le chiffrement réversible puis faire changer le mot de passe.", Some(Fix::ClearUac(U::ENCRYPTED_TEXT_PWD_ALLOWED)));
        check(&mut out, "admin_pwd_never_expires", "Mots de passe", "Compte privilégié dont le mot de passe n'expire jamais", Critical,
            format!("(&{p}{active}(adminCount=1){})", bit(U::DONT_EXPIRE_PASSWORD)), false,
            "Un mot de passe d'administration volé reste valable indéfiniment.",
            "Activer l'expiration ou placer ces comptes sous une stratégie affinée (PSO).", Some(Fix::ClearUac(U::DONT_EXPIRE_PASSWORD)));
        check(&mut out, "pwd_never_expires", "Mots de passe", "Mot de passe qui n'expire jamais", Medium,
            format!("(&{p}{active}(!(adminCount=1)){})", bit(U::DONT_EXPIRE_PASSWORD)), false,
            "Un mot de passe divulgué reste utilisable sans limite de temps.",
            "Activer l'expiration ; pour les comptes de service, préférer un gMSA.", Some(Fix::ClearUac(U::DONT_EXPIRE_PASSWORD)));
        match self.password_policy(ctx) {
            Ok(pol) => {
                let issues = pol.findings();
                let n = issues.len();
                out.push(SecFinding::new("password_policy", "Mots de passe", "Stratégie de mot de passe du domaine insuffisante", Medium,
                    issues.into_iter().map(|t| SecItem { dn: ctx.base_dn.clone(), label: t, detail: String::new() }).collect(), n,
                    "La stratégie par défaut s'applique à tous les comptes sans PSO.",
                    "Longueur minimale 12, complexité, verrouillage après 5 à 10 essais (GPO Default Domain Policy).", None));
            }
            Err(e) => out.push(SecFinding::failed("password_policy", "Mots de passe", "Stratégie de mot de passe du domaine", Medium, &e.to_string())),
        }

        // ---- Comptes.
        check(&mut out, "inactive_users", "Comptes", "Comptes actifs inutilisés depuis 90 jours", Medium,
            format!("(&{p}{active}(lastLogonTimestamp<={}))", days_ago(90)), false,
            "Un compte oublié n'est surveillé par personne : c'est une porte d'entrée discrète.",
            "Désactiver les comptes qui ne sont plus utilisés (restaurables à tout moment).", Some(Fix::DisableAccount));
        let created_before = (chrono::Utc::now() - chrono::Duration::days(30)).format("%Y%m%d%H%M%S.0Z").to_string();
        check(&mut out, "never_logged", "Comptes", "Comptes actifs créés il y a plus de 30 jours et jamais utilisés", Low,
            format!("(&{p}{active}(!(lastLogonTimestamp=*))(whenCreated<={created_before}))"), false,
            "Souvent des comptes créés « au cas où », avec un mot de passe initial connu de plusieurs personnes.",
            "Désactiver ou supprimer ces comptes.", Some(Fix::DisableAccount));
        check(&mut out, "no_manager", "Comptes", "Comptes actifs sans responsable (manager)", Low,
            format!("(&{p}{active}(!(manager=*))(!(adminCount=1)))"), false,
            "Sans responsable, personne ne valide les départs ni les droits de ces comptes.",
            "Renseigner l'attribut Manager (onglet Organisation) lors de la création des comptes.", None);
        let guests: Vec<SecItem> = self.search_entries(ctx, &ctx.base_dn, Scope::Subtree,
            &format!("(&{p}(isCriticalSystemObject=TRUE){active})"), &["objectSid", "sAMAccountName"], 50).unwrap_or_default()
            .into_iter().filter(|e| e.bin_attrs.get("objectSid").and_then(|v| v.first()).and_then(|s| sid_rid(s)) == Some(rid::GUEST))
            .map(|e| SecItem { label: attr(&e, "sAMAccountName"), dn: e.dn, detail: String::new() }).collect();
        let n = guests.len();
        out.push(SecFinding::new("guest_enabled", "Comptes", "Compte Invité activé", High, guests, n,
            "Le compte Invité permet un accès sans identité nominative.", "Désactiver le compte Invité.", Some(Fix::DisableAccount)));

        // ---- Groupes.
        check(&mut out, "empty_groups", "Groupes", "Groupes de sécurité vides", Low,
            "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(!(member=*))(!(isCriticalSystemObject=TRUE)))".into(), false,
            "Des groupes inutilisés encombrent l'annuaire et peuvent recevoir des droits sans que personne ne s'en aperçoive.",
            "Supprimer les groupes devenus inutiles (restaurables depuis la corbeille AD si elle est activée).", Some(Fix::DeleteEmptyGroup));

        // ---- Postes et serveurs.
        let computers = format!("(&(objectCategory=computer){active}{not_dc}");
        check(&mut out, "inactive_computers", "Postes", "Ordinateurs inutilisés depuis 90 jours", Medium,
            format!("{computers}(lastLogonTimestamp<={}))", days_ago(90)), true,
            "Un compte ordinateur abandonné garde un mot de passe valide et peut être réutilisé.",
            "Désactiver puis supprimer les postes disparus du parc.", Some(Fix::DisableComputer));
        match query(&format!("{computers}(operatingSystem=*))"), true) {
            Ok((items, _)) => {
                let old: Vec<SecItem> = items.into_iter().filter(|i| obsolete_os(&i.detail)).collect();
                let n = old.len();
                out.push(SecFinding::new("obsolete_os", "Postes", "Systèmes sans support éditeur", High, old, n,
                    "Plus aucun correctif de sécurité n'est publié pour ces systèmes.", "Migrer ou isoler ces machines.", None));
            }
            Err(e) => out.push(SecFinding::failed("obsolete_os", "Postes", "Systèmes sans support éditeur", High, &e.to_string())),
        }
        check(&mut out, "laps_missing", "Postes", "Ordinateurs sans mot de passe LAPS", Medium,
            format!("{computers}(!(ms-LAPS-PasswordExpirationTime=*))(!(ms-Mcs-AdmPwdExpirationTime=*)))"), true,
            "Sans LAPS, le mot de passe administrateur local est souvent identique sur tous les postes : un poste compromis les ouvre tous.",
            "Déployer Windows LAPS par GPO sur les OU de postes et de serveurs.", None);

        // ---- Domaine.
        match self.search_entries(ctx, &ctx.base_dn, Scope::Base, "(objectClass=*)", &["ms-DS-MachineAccountQuota"], 1) {
            Ok(v) => {
                let quota: i64 = v.first().map(|e| attr(e, "ms-DS-MachineAccountQuota")).and_then(|q| q.trim().parse().ok()).unwrap_or(0);
                let open = quota > 0;
                out.push(SecFinding::new("machine_quota", "Domaine", &format!("Tout utilisateur peut joindre {quota} machine(s) au domaine"), Medium,
                    if open { vec![SecItem { dn: ctx.base_dn.clone(), label: format!("ms-DS-MachineAccountQuota = {quota}"), detail: String::new() }] } else { Vec::new() },
                    usize::from(open),
                    "Un compte ordinaire peut créer des comptes ordinateurs, base de plusieurs attaques (RBCD, relais).",
                    "Passer le quota à 0 et déléguer la jonction au domaine à un groupe dédié.", Some(Fix::MachineQuotaZero)));
            }
            Err(e) => out.push(SecFinding::failed("machine_quota", "Domaine", "Quota de jonction des machines", Medium, &e.to_string())),
        }
        Ok(out)
    }

    fn security_fix(&self, ctx: &AuthContext, fix: crate::security_audit::Fix, dn: &str) -> Result<()> {
        use crate::security_audit::{uac as U, Fix};
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("objet hors du domaine actif".into())); }
        match fix {
            Fix::ClearUac(mask) => {
                let e = self.search_entries(ctx, dn, Scope::Base, "(objectClass=user)", &["userAccountControl"], 1)?
                    .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
                let v: u32 = attr(&e, "userAccountControl").trim().parse()
                    .map_err(|_| AdError::Directory("userAccountControl illisible, abandon".into()))?;
                if v & (U::SERVER_TRUST_ACCOUNT | U::PARTIAL_SECRETS_ACCOUNT) != 0 {
                    return Err(AdError::Directory("cible refusée : contrôleur de domaine".into()));
                }
                if v & mask == 0 { return Ok(()); }
                let new = (v & !mask).to_string();
                let shared = self.conn(&ctx.id)?;
                let mut conn = Self::lock_conn(&shared)?;
                conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("userAccountControl", HashSet::from([new.as_str()]))])?.success()?;
                Ok(())
            }
            Fix::DisableAccount => self.disable_user(ctx, dn),
            Fix::DisableComputer => self.set_computer_enabled(ctx, dn, false),
            Fix::DeleteEmptyGroup => {
                let e = self.search_entries(ctx, dn, Scope::Base, "(objectClass=group)", &["member"], 1)?
                    .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
                if e.attrs.get("member").is_some_and(|m| !m.is_empty()) {
                    return Err(AdError::Directory("le groupe n'est plus vide : suppression annulée".into()));
                }
                self.delete_group(ctx, dn)
            }
            Fix::MachineQuotaZero => {
                if !dn.eq_ignore_ascii_case(&ctx.base_dn) { return Err(AdError::Directory("le quota se règle sur la racine du domaine".into())); }
                let shared = self.conn(&ctx.id)?;
                let mut conn = Self::lock_conn(&shared)?;
                conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("ms-DS-MachineAccountQuota", HashSet::from(["0"]))])?.success()?;
                Ok(())
            }
        }
    }

    fn account_stats(&self, ctx: &AuthContext) -> Result<crate::models::AccountStats> {
        use crate::models::ReportKind::*;
        let now = chrono::Utc::now().timestamp();
        let mut truncated = false;
        let mut count = |filter: &str| -> Result<usize> {
            let (n, t) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, filter, &["1.1"], MAX_SCAN, |_, _| {})?;
            truncated |= t;
            Ok(n)
        };
        let users_total = count(USERS_BASE_FILTER)?;
        let users_disabled = count(&report_filter(Disabled, 0, now))?;
        let s = crate::models::AccountStats {
            users_total, users_disabled, users_enabled: users_total.saturating_sub(users_disabled),
            users_locked: count(&report_filter(Locked, 0, now))?,
            users_expiring: count(&report_filter(Expiring, 30, now))?,
            users_inactive: count(&report_filter(Inactive, 90, now))?,
            users_never_logged: count(&report_filter(NeverLogged, 0, now))?,
            users_pwd_never_expires: count(&report_filter(PwdNeverExpires, 0, now))?,
            users_privileged: count(&report_filter(Privileged, 0, now))?,
            groups_total: count("(objectClass=group)")?,
            groups_empty: count("(&(objectClass=group)(!(member=*))(!(isCriticalSystemObject=TRUE)))")?,
            computers_total: count("(objectCategory=computer)")?,
            computers_inactive: count(&report_filter(InactiveComputers, 90, now))?,
            ous_total: count("(objectClass=organizationalUnit)")?,
            truncated: false,
        };
        Ok(crate::models::AccountStats { truncated, ..s })
    }

    fn account_report(&self, ctx: &AuthContext, kind: crate::models::ReportKind, days: u32, limit: usize)
        -> Result<(Vec<crate::models::AccountRow>, bool)> {
        let filter = report_filter(kind, days, chrono::Utc::now().timestamp());
        let mut rows = Vec::new();
        let (_, truncated) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, &filter,
            &["sAMAccountName", "displayName", "cn", "userAccountControl", "lastLogonTimestamp", "accountExpires", "pwdLastSet", "objectClass"],
            limit, |_, e| rows.push(account_row(&SearchEntry::construct(e))))?;
        rows.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
        Ok((rows, truncated))
    }

    fn snapshot(&self, ctx: &AuthContext) -> Result<crate::history::SnapshotData> {
        use crate::history::{SnapComputer, SnapGpo, SnapGroup, SnapOu, SnapUser, SnapshotData};
        let mut d = SnapshotData { base_dn: ctx.base_dn.clone(), ..Default::default() };
        let note_trunc = |what: &str, t: bool, notes: &mut Vec<String>| if t {
            notes.push(format!("{what} : lecture interrompue à {MAX_SCAN} objets, photo incomplète."));
        };
        let mut users = Vec::new();
        let (_, t) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, USERS_BASE_FILTER,
            &["objectGUID", "sAMAccountName", "userPrincipalName", "mail", "userAccountControl", "adminCount"], MAX_SCAN,
            |_, e| users.push(SearchEntry::construct(e)))?;
        note_trunc("Utilisateurs", t, &mut d.notes);
        for e in &users {
            let uac: u32 = attr(e, "userAccountControl").parse().unwrap_or(0);
            d.users.insert(guid_key(e), SnapUser { dn: e.dn.clone(), name: attr(e, "sAMAccountName"), upn: attr(e, "userPrincipalName"),
                mail: attr(e, "mail"), enabled: uac & 2 == 0, pwd_never_expires: uac & 0x1_0000 != 0, admin: attr(e, "adminCount").trim() == "1" });
        }
        let mut groups = Vec::new();
        let (_, t) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, "(objectClass=group)",
            &["objectGUID", "sAMAccountName", "cn", "member", "adminCount"], MAX_SCAN, |_, e| groups.push(SearchEntry::construct(e)))?;
        note_trunc("Groupes", t, &mut d.notes);
        let mut ranged = 0usize;
        for e in &groups {
            let mut members: Vec<String> = Vec::new();
            for (k, v) in &e.attrs {
                if k.eq_ignore_ascii_case("member") || k.to_ascii_lowercase().starts_with("member;range=") {
                    if k.contains(';') { ranged += 1; }
                    members.extend(v.iter().cloned());
                }
            }
            members.sort_by_key(|m| m.to_ascii_lowercase());
            let name = { let s = attr(e, "sAMAccountName"); if s.is_empty() { attr(e, "cn") } else { s } };
            d.groups.insert(guid_key(e), SnapGroup { dn: e.dn.clone(), privileged: group_is_privileged(&e.dn, attr(e, "adminCount").trim() == "1"),
                name, members });
        }
        if ranged > 0 { d.notes.push(format!("{ranged} groupe(s) de plus de 1500 membres : membres partiellement lus.")); }
        let mut computers = Vec::new();
        let (_, t) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, "(objectCategory=computer)",
            &["objectGUID", "cn", "operatingSystem", "userAccountControl"], MAX_SCAN, |_, e| computers.push(SearchEntry::construct(e)))?;
        note_trunc("Ordinateurs", t, &mut d.notes);
        for e in &computers {
            let uac: u32 = attr(e, "userAccountControl").parse().unwrap_or(0);
            d.computers.insert(guid_key(e), SnapComputer { dn: e.dn.clone(), name: attr(e, "cn"), os: attr(e, "operatingSystem"), enabled: uac & 2 == 0 });
        }
        let mut ous = Vec::new();
        let (_, t) = self.scan_paged(ctx, &ctx.base_dn, Scope::Subtree, "(|(objectClass=organizationalUnit)(objectClass=domainDNS))",
            &["objectGUID", "name", "gPLink", "gPOptions"], MAX_SCAN, |_, e| ous.push(SearchEntry::construct(e)))?;
        note_trunc("Unités d'organisation", t, &mut d.notes);
        for e in &ous {
            d.ous.insert(guid_key(e), SnapOu { dn: e.dn.clone(), name: attr(e, "name"), gplink: attr(e, "gPLink").trim().to_string(),
                block: attr(e, "gPOptions").trim().parse::<u32>().unwrap_or(0) & 1 == 1 });
        }
        match self.list_gpos(ctx, MAX_SCAN) {
            Ok(gpos) => for g in gpos {
                d.gpos.insert(g.guid.to_ascii_uppercase(), SnapGpo { name: g.name, flags: g.flags, user_version: g.user_version, computer_version: g.computer_version });
            },
            Err(e) => d.notes.push(format!("Stratégies de groupe illisibles : {e}")),
        }
        Ok(d)
    }

    fn set_gplink(&self, ctx: &AuthContext, dn: &str, value: &str) -> Result<()> {
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("conteneur hors du domaine actif".into())); }
        if value.len() > 8192 || value.contains(['\0', '\r', '\n']) { return Err(AdError::Directory("gPLink invalide".into())); }
        self.search_entries(ctx, dn, Scope::Base, "(|(objectClass=organizationalUnit)(objectClass=domainDNS))", &["1.1"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let values: HashSet<&str> = if value.is_empty() { HashSet::new() } else { HashSet::from([value]) };
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("gPLink", values)])?.success()?;
        Ok(())
    }

    fn gp_container(&self, ctx: &AuthContext, dn: &str) -> Result<(String, bool)> {
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("cible hors du domaine actif".into())); }
        let e = self.search_entries(ctx, dn, Scope::Base, "(|(objectClass=organizationalUnit)(objectClass=domainDNS))",
            &["gPLink", "gPOptions"], 1)?.into_iter().next()
            .ok_or_else(|| AdError::Directory("la cible doit être une unité d'organisation ou la racine du domaine".into()))?;
        Ok((attr(&e, "gPLink"), attr(&e, "gPOptions").trim().parse::<u32>().unwrap_or(0) & 1 == 1))
    }

    fn update_gplink(&self, ctx: &AuthContext, dn: &str, expected: &str, new: &str) -> Result<()> {
        self.gp_container(ctx, dn)?;
        if new.len() > 8192 || new.contains(['\0', '\r', '\n']) { return Err(AdError::Directory("gPLink invalide".into())); }
        let mut mods: Vec<Mod<&str>> = Vec::new();
        if !expected.is_empty() { mods.push(Mod::Delete("gPLink", HashSet::from([expected]))); }
        if !new.is_empty() { mods.push(Mod::Add("gPLink", HashSet::from([new]))); }
        if mods.is_empty() { return Ok(()); }
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let res = conn.with_timeout(self.op_timeout).modify(dn, mods)?;
        // 16 noSuchAttribute / 19 constraintViolation / 20 attributeOrValueExists : valeur changée entre-temps.
        if matches!(res.rc, 16 | 19 | 20) {
            return Err(AdError::Directory("les liens ont été modifiés entre-temps (GPMC ?) : rechargez la page et recommencez".into()));
        }
        res.success()?;
        Ok(())
    }

    fn set_domain_password_policy(&self, ctx: &AuthContext, p: &crate::pwd_policy::PolicyEdit) -> Result<()> {
        p.validate().map_err(AdError::Directory)?;
        let e = self.search_entries(ctx, &ctx.base_dn, Scope::Base, "(objectClass=domainDNS)", &["pwdProperties"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(ctx.base_dn.clone()))?;
        let props = p.pwd_properties(attr(&e, "pwdProperties").trim().parse().unwrap_or(0)).to_string();
        let mut values = p.domain_attributes();
        values.push(("pwdProperties", props));
        let mods: Vec<Mod<&str>> = values.iter().map(|(k, v)| Mod::Replace(*k, HashSet::from([v.as_str()]))).collect();
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(&ctx.base_dn, mods)?.success()?;
        Ok(())
    }

    fn set_gpo_version(&self, ctx: &AuthContext, guid: &str, version: u32) -> Result<()> {
        let guid = normalize_guid(guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
        let policies = format!("CN=Policies,CN=System,{}", ctx.base_dn);
        let e = self.search_entries(ctx, &policies, Scope::OneLevel,
            &format!("(&(objectClass=groupPolicyContainer)(cn={}))", escape_ldap_filter(&guid)), &["1.1"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(format!("GPO {guid}")))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let v = version.to_string();
        conn.with_timeout(self.op_timeout).modify(&e.dn, vec![Mod::Replace("versionNumber", HashSet::from([v.as_str()]))])?.success()?;
        Ok(())
    }

    fn set_gpo_flags(&self, ctx: &AuthContext, guid: &str, flags: i32) -> Result<()> {
        if !(0..=3).contains(&flags) { return Err(AdError::Directory("état de GPO invalide".into())); }
        let guid = normalize_guid(guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
        let policies = format!("CN=Policies,CN=System,{}", ctx.base_dn);
        let e = self.search_entries(ctx, &policies, Scope::OneLevel,
            &format!("(&(objectClass=groupPolicyContainer)(cn={}))", escape_ldap_filter(&guid)), &["1.1"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(format!("GPO {guid}")))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let v = flags.to_string();
        conn.with_timeout(self.op_timeout).modify(&e.dn, vec![Mod::Replace("flags", HashSet::from([v.as_str()]))])?.success()?;
        Ok(())
    }

    fn set_gpo_block(&self, ctx: &AuthContext, dn: &str, block: bool) -> Result<()> {
        self.gp_container(ctx, dn)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("gPOptions", HashSet::from([if block { "1" } else { "0" }]))])?.success()?;
        Ok(())
    }

    fn update_group_description(&self, ctx: &AuthContext, dn: &str, description: &str) -> Result<()> {
        self.check_group_target(ctx, dn)?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let values: HashSet<&str> = if description.is_empty() { HashSet::new() } else { HashSet::from([description]) };
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("description", values)])?.success()?;
        Ok(())
    }

    fn update_ou_description(&self, ctx: &AuthContext, dn: &str, description: &str) -> Result<()> {
        if !dn_within(dn, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        self.search_entries(ctx, dn, Scope::Base, "(objectClass=organizationalUnit)", &["1.1"], 1)?
            .into_iter().next().ok_or_else(|| AdError::NotFound(dn.into()))?;
        let shared = self.conn(&ctx.id)?;
        let mut conn = Self::lock_conn(&shared)?;
        let values: HashSet<&str> = if description.is_empty() { HashSet::new() } else { HashSet::from([description]) };
        conn.with_timeout(self.op_timeout).modify(dn, vec![Mod::Replace("description", values)])?.success()?;
        Ok(())
    }

    fn password_audit(&self, ctx: &AuthContext, max_age_days: u32) -> Result<Vec<AuditFinding>> {
        let mut out = Vec::new();
        for c in FILTER_CHECKS {
            let (names, count) = self.audit_names(ctx, c.filter)?;
            out.push(AuditFinding::new(c.id, c.title, c.severity, names, count, c.remediation));
        }
        let now = chrono::Utc::now().timestamp();
        let (names, count) = self.audit_names(ctx, &old_password_filter(now, max_age_days))?;
        out.push(AuditFinding::new("old_password", &format!("Mot de passe inchangé depuis plus de {max_age_days} jours"),
            Severity::Medium, names, count, "Forcer le changement à la prochaine ouverture de session (pwdLastSet=0)."));
        let (names, count) = self.audit_names(ctx, &format!("(&(sAMAccountName=krbtgt)(pwdLastSet<={}))",
            unix_to_filetime(now - 180 * 86_400)))?;
        out.push(AuditFinding::new("krbtgt_age", "Mot de passe krbtgt de plus de 180 jours", Severity::High, names, count,
            "Renouveler le mot de passe krbtgt deux fois (script New-KrbtgtKeys), à 10 h d'intervalle au moins."));
        // Groupes : Protected Users vide, groupes d'administration de forêt peuplés en permanence.
        let group_members = |cn: &str| -> Result<Option<Vec<String>>> {
            let f = format!("(&(objectClass=group)(cn={}))", escape_ldap_filter(cn));
            Ok(self.search_entries(ctx, &ctx.base_dn, Scope::Subtree, &f, &["member"], 1)?.into_iter().next()
                .map(|g| g.attrs.get("member").cloned().unwrap_or_default()))
        };
        if let Some(m) = group_members("Protected Users")? {
            let names = if m.is_empty() { vec!["Protected Users".to_string()] } else { Vec::new() };
            let n = names.len();
            out.push(AuditFinding::new("protected_users_empty", "Groupe Protected Users vide", Severity::High, names, n,
                "Ajouter les comptes d'administration (après test : plus de NTLM ni de délégation pour eux)."));
        }
        for (id, cn) in [("schema_admins", "Schema Admins"), ("enterprise_admins", "Enterprise Admins")] {
            if let Some(m) = group_members(cn)? {
                let names: Vec<String> = m.iter().map(|d| crate::models::group_cn(d)).collect();
                let n = names.len();
                out.push(AuditFinding::new(id, &format!("Membres permanents de {cn}"), Severity::Low, names, n,
                    "Laisser ce groupe vide hors intervention planifiée (accès juste-à-temps)."));
            }
        }
        Ok(out)
    }
}

/// objectGUID en hexadécimal (binaire, ou texte si ldap3 l'a jugé UTF-8 valide) ; DN minuscule à défaut.
fn guid_key(e: &SearchEntry) -> String {
    let bytes: Option<Vec<u8>> = e.bin_attrs.get("objectGUID").and_then(|v| v.first().cloned())
        .or_else(|| e.attrs.get("objectGUID").and_then(|v| v.first()).map(|s| s.as_bytes().to_vec()));
    match bytes {
        Some(b) if !b.is_empty() => b.iter().map(|x| format!("{x:02x}")).collect(),
        _ => format!("dn:{}", e.dn.to_ascii_lowercase()),
    }
}

const DISABLED: &str = "(userAccountControl:1.2.840.113556.1.4.803:=2)";

/// Filtre LDAP d'un rapport de comptes (`now` en secondes Unix).
fn report_filter(kind: crate::models::ReportKind, days: u32, now: i64) -> String {
    use crate::models::ReportKind::*;
    let before = unix_to_filetime(now - i64::from(days) * 86_400);
    let active = format!("(!{DISABLED})");
    match kind {
        Expiring => format!("(&{}{active})", &expiring_filter(now, days)[2..expiring_filter(now, days).len() - 1]),
        Inactive => format!("(&{USERS_BASE_FILTER}{active}(lastLogonTimestamp<={before}))"),
        NeverLogged => format!("(&{USERS_BASE_FILTER}{active}(!(lastLogonTimestamp=*)))"),
        PwdNeverExpires => format!("(&{USERS_BASE_FILTER}{active}(userAccountControl:1.2.840.113556.1.4.803:=65536))"),
        Privileged => format!("(&{USERS_BASE_FILTER}(adminCount=1))"),
        Disabled => format!("(&{USERS_BASE_FILTER}{DISABLED})"),
        Locked => format!("(&{USERS_BASE_FILTER}(lockoutTime>=1))"),
        InactiveComputers => format!("(&(objectCategory=computer){active}(lastLogonTimestamp<={before}))"),
    }
}

fn account_row(e: &SearchEntry) -> crate::models::AccountRow {
    use crate::models::filetime_to_iso;
    let uac: u32 = attr(e, "userAccountControl").parse().unwrap_or(0);
    let classes = e.attrs.get("objectClass").cloned().unwrap_or_default();
    crate::models::AccountRow {
        dn: e.dn.clone(), sam_account_name: attr(e, "sAMAccountName"),
        display_name: { let n = attr(e, "displayName"); if n.is_empty() { attr(e, "cn") } else { n } },
        enabled: uac & 2 == 0,
        last_logon: filetime_to_iso(&attr(e, "lastLogonTimestamp")),
        account_expires: filetime_to_iso(&attr(e, "accountExpires")),
        pwd_last_set: filetime_to_iso(&attr(e, "pwdLastSet")),
        computer: classes.iter().any(|c| c.eq_ignore_ascii_case("computer")),
    }
}

/// Comptes actifs dont le mot de passe est plus ancien que `days` (hors « n'expire jamais » et hors pwdLastSet=0).
fn old_password_filter(now_unix: i64, days: u32) -> String {
    let limit = unix_to_filetime(now_unix - i64::from(days) * 86_400);
    format!("(&{USERS_BASE_FILTER}(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(userAccountControl:1.2.840.113556.1.4.803:=65536))(pwdLastSet>=1)(pwdLastSet<={limit}))")
}

/// Contrôle LDAP « Tree Delete » (suppression d'un objet et de ses enfants).
fn tree_delete() -> RawControl {
    RawControl { ctype: "1.2.840.113556.1.4.805".into(), crit: true, val: None }
}

/// OU que l'outil refuse toujours de supprimer, quel que soit le rôle.
fn ou_is_protected_name(dn: &str) -> bool {
    rdn_of(dn).eq_ignore_ascii_case("OU=Domain Controllers")
}

/// Garde-fou ordinateur : objet `computer`, jamais un contrôleur de domaine (SERVER_TRUST_ACCOUNT
/// 0x2000 ou PARTIAL_SECRETS_ACCOUNT 0x4000000 pour un RODC).
fn check_computer_entry(e: &SearchEntry) -> Result<()> {
    let is_computer = e.attrs.get("objectClass").is_some_and(|c| c.iter().any(|c| c.eq_ignore_ascii_case("computer")));
    if !is_computer {
        return Err(AdError::Directory("cible refusée : ce n'est pas un ordinateur".into()));
    }
    let uac: u32 = attr(e, "userAccountControl").trim().parse().unwrap_or(0);
    if uac & 0x2000 != 0 || uac & 0x0400_0000 != 0 || attr(e, "isCriticalSystemObject").eq_ignore_ascii_case("TRUE") {
        return Err(AdError::Directory("cible refusée : contrôleur de domaine".into()));
    }
    Ok(())
}

fn policy_from_entry(e: &SearchEntry) -> PasswordPolicy {
    let num = |n: &str| attr(e, n).trim().parse::<u32>().unwrap_or(0);
    let props = num("pwdProperties");
    PasswordPolicy {
        min_length: num("minPwdLength"),
        history: num("pwdHistoryLength"),
        max_age_days: PasswordPolicy::interval_minutes(&attr(e, "maxPwdAge")).map(|m| m / 1440),
        min_age_days: PasswordPolicy::interval_minutes(&attr(e, "minPwdAge")).unwrap_or(0) / 1440,
        complexity: props & 1 != 0,
        reversible: props & 16 != 0,
        lockout_threshold: num("lockoutThreshold"),
        lockout_duration_min: PasswordPolicy::interval_minutes(&attr(e, "lockoutDuration")),
        lockout_window_min: PasswordPolicy::interval_minutes(&attr(e, "lockOutObservationWindow")).unwrap_or(0),
        fine_grained: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_file_missing_or_without_certificate_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.pem");
        assert!(LdapDirectory::with_ca_file(Duration::from_secs(1), Some(&missing)).is_err());
        let empty = dir.path().join("vide.pem");
        std::fs::write(&empty, "pas un certificat\n").unwrap();
        assert!(LdapDirectory::with_ca_file(Duration::from_secs(1), Some(&empty)).is_err());
        assert!(LdapDirectory::with_ca_file(Duration::from_secs(1), None).is_ok());
    }

    #[test]
    fn deleted_object_name_is_cleaned() {
        assert_eq!(clean_deleted_name("Atelier\0DEL:1234"), "Atelier");
        assert_eq!(clean_deleted_name("Atelier\\0DEL:1234"), "Atelier");
        assert_eq!(clean_deleted_name("Atelier DEL:1234"), "Atelier");
        assert_eq!(clean_deleted_name("Atelier\nDEL:1234"), "Atelier");
    }

    fn entry(attrs: &[(&str, &[&str])]) -> SearchEntry {
        SearchEntry {
            dn: "CN=X,DC=example,DC=local".into(),
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect())).collect(),
            bin_attrs: HashMap::new(),
        }
    }

    fn actor(role: Role) -> AuthContext {
        AuthContext { id: "c".into(), server: "s".into(), port: 389, ssl: false, start_tls: false,
            base_dn: "DC=example,DC=local".into(), bind_dn: "EXAMPLE\\jean".into(), domain: "example.local".into(),
            username: "jean".into(), role, groups: vec![] }
    }

    #[test]
    fn computer_guard_rejects_domain_controllers_and_non_computers() {
        let pc = entry(&[("objectClass", &["top", "user", "computer"]), ("userAccountControl", &["4096"])]);
        assert!(check_computer_entry(&pc).is_ok());
        let dc = entry(&[("objectClass", &["computer"]), ("userAccountControl", &["532480"])]);
        assert!(check_computer_entry(&dc).is_err());
        let rodc = entry(&[("objectClass", &["computer"]), ("userAccountControl", &["83890176"])]);
        assert!(check_computer_entry(&rodc).is_err());
        let user = entry(&[("objectClass", &["user"]), ("userAccountControl", &["512"])]);
        assert!(check_computer_entry(&user).is_err());
        assert!(ou_is_protected_name("OU=Domain Controllers,DC=example,DC=local"));
        assert!(!ou_is_protected_name("OU=Postes,DC=example,DC=local"));
    }

    #[test]
    fn report_filters_are_balanced_and_exclude_disabled_where_relevant() {
        use crate::models::ReportKind;
        for k in ReportKind::ALL {
            let f = report_filter(k, 30, 1_800_000_000);
            assert_eq!(f.matches('(').count(), f.matches(')').count(), "{k:?} : {f}");
            assert!(f.starts_with("(&"), "{k:?} : {f}");
        }
        assert!(report_filter(ReportKind::Inactive, 90, 1_800_000_000).contains("(!(userAccountControl:1.2.840.113556.1.4.803:=2))"));
        assert!(report_filter(ReportKind::Expiring, 30, 1_800_000_000).contains("accountExpires>="));
        assert_eq!(crate::models::filetime_to_iso("133000000000000000").as_deref(), Some("2022-06-18T04:26:40Z"));
        assert_eq!(crate::models::filetime_to_iso("0"), None);
        assert_eq!(crate::models::filetime_to_iso("9223372036854775807"), None);
        assert_eq!(crate::models::filetime_to_iso("2026-11-25T09:12:00Z").as_deref(), Some("2026-11-25T09:12:00Z"));
    }

    #[test]
    fn old_password_filter_excludes_disabled_never_expiring_and_must_change() {
        let f = old_password_filter(1_800_000_000, 90);
        assert!(f.contains(&format!("(pwdLastSet<={})", unix_to_filetime(1_800_000_000 - 90 * 86_400))));
        assert!(f.contains("(pwdLastSet>=1)") && f.contains(":=65536))") && f.contains(":=2))"));
    }

    #[test]
    fn password_policy_is_decoded_from_domain_root() {
        let e = entry(&[("minPwdLength", &["7"]), ("pwdHistoryLength", &["24"]),
            ("maxPwdAge", &["-36288000000000"]), ("minPwdAge", &["-864000000000"]), ("pwdProperties", &["1"]),
            ("lockoutThreshold", &["0"]), ("lockoutDuration", &["-18000000000"]), ("lockOutObservationWindow", &["-18000000000"])]);
        let p = policy_from_entry(&e);
        assert_eq!((p.min_length, p.history, p.max_age_days, p.min_age_days), (7, 24, Some(42), 1));
        assert!(p.complexity && !p.reversible);
        assert_eq!((p.lockout_duration_min, p.lockout_window_min), (Some(30), 30));
        let never = entry(&[("maxPwdAge", &["-9223372036854775808"])]);
        assert_eq!(policy_from_entry(&never).max_age_days, None);
        let f = p.findings();
        assert!(f.iter().any(|x| x.contains("Longueur")) && f.iter().any(|x| x.contains("verrouillage")));
    }

    #[test]
    fn write_target_rejects_computers_self_and_privileged() {
        let user = entry(&[("objectClass", &["top", "person", "user"]), ("sAMAccountName", &["bob"])]);
        assert!(check_target_entry(&user, &actor(Role::Operator), true).is_ok());

        let computer = entry(&[("objectClass", &["top", "user", "computer"]), ("sAMAccountName", &["SRV$"])]);
        assert!(check_target_entry(&computer, &actor(Role::Admin), false).is_err());

        let me = entry(&[("objectClass", &["user"]), ("sAMAccountName", &["Jean"])]);
        assert!(check_target_entry(&me, &actor(Role::Admin), true).is_err());
        assert!(check_target_entry(&me, &actor(Role::Admin), false).is_ok());

        let admin = entry(&[("objectClass", &["user"]), ("sAMAccountName", &["adm"]), ("adminCount", &["1"])]);
        assert!(check_target_entry(&admin, &actor(Role::Operator), true).is_err());
        assert!(check_target_entry(&admin, &actor(Role::Admin), true).is_ok());
    }

    #[test]
    fn users_filter_targets_persons_and_escapes_input() {
        assert_eq!(users_filter("  "), USERS_BASE_FILTER);
        let f = users_filter("a)(uid=*");
        assert!(f.starts_with("(&(&(objectCategory=person)(objectClass=user))(|"));
        assert!(!f.contains("a)(uid=*"), "{f}");
        assert!(f.contains("\\29"));
    }

    #[test]
    fn users_search_filter_combines_state_and_group_with_escaping() {
        assert_eq!(users_search_filter("", UserState::Any, None), USERS_BASE_FILTER);
        let locked = users_search_filter("", UserState::Locked, None);
        assert_eq!(locked, format!("(&{USERS_BASE_FILTER}(lockoutTime>=1))"));
        let disabled = users_search_filter("", UserState::Disabled, None);
        assert!(disabled.contains("(userAccountControl:1.2.840.113556.1.4.803:=2)"));
        // DN de groupe hostile : parenthèses, étoile et antislash neutralisés.
        let f = users_search_filter("jean", UserState::Any, Some("CN=a)(uid=*)\\,x,DC=example,DC=local"));
        assert!(f.contains("(memberOf=CN=a\\29\\28uid=\\2a\\29\\5c,x,DC=example,DC=local)"), "{f}");
        assert!(!f.contains("(uid=*)"), "{f}");
        // Le texte libre reste échappé dans le filtre combiné.
        let f = users_search_filter("x)(a=*", UserState::Locked, None);
        assert!(!f.contains("x)(a=*") && f.ends_with("(lockoutTime>=1))"), "{f}");
    }

    #[test]
    fn bitlocker_dn_yields_computer_and_guid() {
        let (pc, g) = bitlocker_names("CN=2026-01-02T03:04:05+01:00{ab12-cd},CN=PC-01,OU=Postes,DC=example,DC=local");
        assert_eq!((pc.as_str(), g.as_str()), ("PC-01", "AB12-CD"));
        assert_eq!(bitlocker_names("CN=seul"), (String::new(), String::new()));
    }

    #[test]
    fn expiring_filter_bounds_the_window() {
        let f = expiring_filter(1_800_000_000, 14);
        let from = unix_to_filetime(1_800_000_000);
        let to = unix_to_filetime(1_800_000_000 + 14 * 86_400);
        assert!(f.contains(&format!("(accountExpires>={from})(accountExpires<={to})")), "{f}");
        assert!(to > from);
    }

    #[test]
    fn truncated_page_flags_overflow() {
        let (items, trunc) = truncated_page(vec![1, 2, 3], 2);
        assert_eq!(items, vec![1, 2]);
        assert!(trunc);
        let (items, trunc) = truncated_page(vec![1, 2], 2);
        assert_eq!(items, vec![1, 2]);
        assert!(!trunc);
        let (items, trunc) = truncated_page(Vec::<u8>::new(), 3);
        assert!(items.is_empty() && !trunc);
    }

    #[test]
    fn gpo_entry_extracts_versions_wmi_and_sids() {
        let e = entry(&[
            ("displayName", &["Stratégie LAPS"]),
            ("cn", &["{31B2F340-016D-11D2-945F-00C04FB984F9}"]),
            ("name", &["{31B2F340-016D-11D2-945F-00C04FB984F9}"]),
            ("flags", &["0"]),
            ("whenChanged", &["20261120100000.0Z"]),
            ("versionNumber", &["4;7"]),
            ("gPCWQLFilter", &["OSVersion=\"10.0\""]),
            ("nTSecurityDescriptor", &["O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1-512)(D;;CC;;;S-1-5-21-1-513)"]),
        ]);
        let g = gpo_from_entry(&e);
        assert_eq!(g.user_version.as_deref(), Some("4"));
        assert_eq!(g.computer_version.as_deref(), Some("7"));
        assert_eq!(g.wmi_filter, "OSVersion=\"10.0\"");
        assert_eq!(g.allow_sids, vec!["S-1-5-21-1-512".to_string()]);
        assert_eq!(g.deny_sids, vec!["S-1-5-21-1-513".to_string()]);
        assert_eq!(g.status, "Activée");
        // versionNumber simple : côté ordinateur uniquement.
        let e2 = entry(&[("name", &["x"]), ("flags", &["3"]), ("versionNumber", &["5"])]);
        let g2 = gpo_from_entry(&e2);
        assert_eq!(g2.user_version, None);
        assert_eq!(g2.computer_version.as_deref(), Some("5"));
        assert_eq!(g2.status, "Désactivée");
    }

    #[test]
    fn sam_of_normalizes_login_forms() {
        assert_eq!(sam_of("EXAMPLE\\Jean"), "jean");
        assert_eq!(sam_of("jean@example.local"), "jean");
        assert_eq!(sam_of("Jean"), "jean");
    }

    #[test]
    fn net_share_oem_accents_are_decoded() {
        assert_eq!(decode_cp850(&[b'd', 0x82, b'f', b'a', b'u', b't']), "défaut");
    }

    #[test]
    fn net_share_columns_keep_remarks_with_spaces() {
        let cols = share_columns("C$          C:\\             Partage par defaut");
        assert_eq!(cols[0], "C$");
        assert_eq!(cols[1], "C:\\");
        assert_eq!(cols[2..].join(" "), "Partage par defaut");
    }

    #[test]
    fn domain_shares_are_normalized_and_deduplicated() {
        let dir = LdapDirectory::with_ca_file(Duration::from_secs(1), None).unwrap();
        let a = actor(Role::Operator);
        let found = vec![
            entry(&[("cn", &["PUBLIC"]), ("uNCName", [r"\\srv\PUBLIC"][..].to_vec().as_slice()),
                    ("description", &["Documents"]), ("hostComputer", &["SRV"])]),
            entry(&[("name", &["SCAN"]), ("uNCName", [r"\\srv\SCAN"][..].to_vec().as_slice())]),
            entry(&[("cn", &["public"]), ("uNCName", [r"\\srv\PUBLIC"][..].to_vec().as_slice())]),
            entry(&[]),
        ];
        let mut shares: Vec<Share> = Vec::new();
        for e in found {
            let name = { let c = attr(&e, "cn"); if !c.is_empty() { c } else { attr(&e, "name") } };
            if name.is_empty() { continue; }
            let s = Share { name, path: attr(&e, "uNCName"),
                remark: [attr(&e, "description"), attr(&e, "hostComputer")]
                    .into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" | ") };
            if !shares.iter().any(|x| x.name.eq_ignore_ascii_case(&s.name)) { shares.push(s); }
        }
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].remark, "Documents | SRV");
        let _ = a;
    }
}
