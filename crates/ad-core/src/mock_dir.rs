//! Backend de démonstration : mêmes comportements que l'annuaire, sans AD.
//! Il permet de vérifier l'interface de bout en bout en local.

use crate::{
    AdError, Result,
    directory::Directory,
    models::{group_cn, group_is_privileged, mask_recovery_key, normalize_guid, page_window, AccountAlerts, AuthContext, BitlockerKey,
             Computer, Count, DeletedObject, Finding, Gpo, GpoDetail, GpoLink, Group, GroupDetail, HitKind, LapsEntry, NewGroup, NewUser, PasswordPolicy,
             ObjectKind, OrganizationalUnit, Page, Role, SearchHit, SecuritySnapshot, Severity, Share, UpnList, User, UserEdit,
             UserSearch, UserState},
    search::rank_hits,
    security::{dn_within, domain_key},
};
use std::{collections::HashMap, sync::Mutex};

/// GUID de démonstration (format AD valide, requis par la page de détail GPO).
pub const MOCK_GPO1: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";
pub const MOCK_GPO2: &str = "{6AC1786C-016F-11D2-945F-00C04FB984F9}";
/// Clé factice du mock : sert à vérifier que l'inventaire BitLocker ne l'expose jamais en clair.
pub const MOCK_RECOVERY_KEY: &str = "111111-222222-333333-444444-555555-666666-777777-888888";

struct State {
    contexts: HashMap<String, AuthContext>,
    users: HashMap<String, Vec<User>>,
    groups: HashMap<String, Vec<Group>>,
    computers: HashMap<String, Vec<Computer>>,
    ous: HashMap<String, Vec<OrganizationalUnit>>,
    gpos: HashMap<String, Vec<Gpo>>,
    /// gPLink et blocage d'héritage par DN de conteneur (minuscules), pour le journal des changements.
    gp_links: HashMap<String, (String, bool)>,
    /// ms-DS-MachineAccountQuota de démonstration (valeur AD par défaut : 10).
    machine_quota: i64,
    /// Stratégie de mot de passe modifiée (démonstration) et versions de GPO écrites.
    pwd_policy: Option<crate::pwd_policy::PolicyEdit>,
    gpo_versions: HashMap<String, u32>,
}

pub struct MockDirectory {
    state: Mutex<State>,
    /// Identifiants de contextes libérés via `disconnect` (vérifiable dans les tests).
    disconnected: Mutex<Vec<String>>,
    /// Zone DNS de démonstration `example.local` : nom → adresses A.
    dns: Mutex<HashMap<String, Vec<std::net::Ipv4Addr>>>,
    /// Droits d'inscription accordés (modèle, compte).
    pub enroll_grants: Mutex<Vec<(String, String)>>,
}

impl Default for MockDirectory {
    fn default() -> Self {
        Self {
            disconnected: Mutex::new(Vec::new()),
            dns: Mutex::new(HashMap::from([("intranet.example.local".to_string(), vec![std::net::Ipv4Addr::new(192, 0, 2, 20)])])),
            enroll_grants: Mutex::new(Vec::new()),
            state: Mutex::new(State {
                contexts: HashMap::new(),
                users: HashMap::new(),
                groups: HashMap::new(),
                computers: HashMap::new(),
                ous: HashMap::new(),
                gpos: HashMap::new(),
                gp_links: HashMap::new(),
                machine_quota: 10,
                pwd_policy: None,
                gpo_versions: HashMap::new(),
            }),
        }
    }
}

impl MockDirectory {
    /// Contextes dont la connexion a été libérée (ordre chronologique).
    pub fn disconnected_ids(&self) -> Vec<String> {
        self.disconnected.lock().map(|d| d.clone()).unwrap_or_default()
    }

    fn state(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| AdError::Directory("verrou annuaire empoisonne".into()))
    }

    fn context(&self, id: &str) -> Result<AuthContext> {
        self.state()?.contexts.get(id).cloned().ok_or(AdError::Session)
    }

    fn seed(&self, domain: &str, base_dn: &str) {
        let mut state = self.state().expect("seed");
        if state.users.contains_key(domain) {
            return;
        }
        let suffix = base_dn.to_string();
        let users = vec![
            User {
                dn: format!("CN=Jean Dupont,OU=Utilisateurs,{suffix}"),
                sam_account_name: "jdupont".into(), display_name: "Jean Dupont".into(),
                email: "jean.dupont@exemple.fr".into(), enabled: true, locked: false,
                password_never_expires: false, last_logon: Some("2026-11-25T09:12:00Z".into()),
                groups: vec!["Domain Admins".into(), "Direction".into()],
            },
            User {
                dn: format!("CN=Marie Martin,OU=Utilisateurs,{suffix}"),
                sam_account_name: "mmartin".into(), display_name: "Marie Martin".into(),
                email: "marie.martin@exemple.fr".into(), enabled: false, locked: true,
                password_never_expires: false, last_logon: Some("2026-10-02T14:30:00Z".into()),
                groups: vec!["Utilisateurs du Domaine".into()],
            },
            User {
                dn: format!("CN=Service Sauvegarde,OU=Comptes de service,{suffix}"),
                sam_account_name: "svc_backup".into(), display_name: "Service Sauvegarde".into(),
                email: "backup@exemple.fr".into(), enabled: true, locked: false,
                password_never_expires: true, last_logon: None,
                groups: vec!["Backup Operators".into()],
            },
        ];
        let groups = vec![
            Group { dn: format!("CN=Domain Admins,CN=Users,{suffix}"), name: "Domain Admins".into(), description: "Administrateurs du domaine".into(), member_count: 2 },
            Group { dn: format!("CN=Utilisateurs du Domaine,CN=Users,{suffix}"), name: "Utilisateurs du Domaine".into(), description: "Tous les utilisateurs".into(), member_count: 12 },
            Group { dn: format!("CN=Direction,CN=Users,{suffix}"), name: "Direction".into(), description: "Direction générale".into(), member_count: 3 },
        ];
        let computers = vec![
            Computer { dn: format!("CN=SRV-AD01,OU=Serveurs,{suffix}"), name: "SRV-AD01".into(), enabled: true, os: "Windows Server 2022".into(), last_logon: Some("2026-11-26T07:00:00Z".into()), is_dc: false },
            Computer { dn: format!("CN=POSTE-PC01,OU=Postes,{suffix}"), name: "POSTE-PC01".into(), enabled: true, os: "Windows 11 Pro".into(), last_logon: Some("2026-11-26T08:41:00Z".into()), is_dc: false },
        ];
        state.users.insert(domain.to_string(), users);
        state.groups.insert(domain.to_string(), groups);
        state.computers.insert(domain.to_string(), computers);
        state.ous.insert(domain.to_string(), vec![
            OrganizationalUnit { dn: format!("OU=Utilisateurs,{suffix}"), name: "Utilisateurs".into(), description: "Comptes utilisateurs".into(), block_inheritance: false },
            OrganizationalUnit { dn: format!("OU=Serveurs,{suffix}"), name: "Serveurs".into(), description: "Serveurs membres".into(), block_inheritance: false },
            OrganizationalUnit { dn: format!("OU=Anciens,{suffix}"), name: "Anciens".into(), description: "Collaborateurs sortis".into(), block_inheritance: false },
        ]);
        let link = |opts: u32| format!("[LDAP://cn={MOCK_GPO1},cn=policies,cn=system,{suffix};{opts}]");
        state.gp_links.insert(suffix.to_ascii_lowercase(), (link(2), false));
        state.gp_links.insert(format!("ou=serveurs,{suffix}").to_ascii_lowercase(), (link(1), false));
        state.gpos.insert(domain.to_string(), vec![
            Gpo { dn: format!("CN={MOCK_GPO1},CN=Policies,CN=System,{suffix}"), name: "Politique mot de passe".into(),
                  guid: MOCK_GPO1.into(), flags: 0, status: "Activée".into(), modified: Some("2026-11-20T10:00:00Z".into()),
                  user_version: Some("2".into()), computer_version: Some("3".into()), wmi_filter: String::new(),
                  allow_sids: vec!["S-1-5-21-DOMAIN-512".into()], deny_sids: Vec::new() },
            Gpo { dn: format!("CN={MOCK_GPO2},CN=Policies,CN=System,{suffix}"), name: "Ancienne stratégie".into(),
                  guid: MOCK_GPO2.into(), flags: 3, status: "Désactivée".into(), modified: Some("2025-04-11T08:00:00Z".into()),
                  user_version: None, computer_version: Some("1".into()), wmi_filter: "OSVersion=\"10.0\"".into(),
                  allow_sids: Vec::new(), deny_sids: vec!["S-1-5-21-DOMAIN-513".into()] },
        ]);
    }
}

impl MockDirectory {
    /// Adresses A du nom dans la zone de démonstration.
    pub fn dns_a(&self, fqdn: &str) -> Vec<std::net::Ipv4Addr> {
        self.dns.lock().map(|d| d.get(&fqdn.to_ascii_lowercase()).cloned().unwrap_or_default()).unwrap_or_default()
    }
}

impl Directory for MockDirectory {
    fn dns_add_a(&self, ctx: &AuthContext, fqdn: &str, ip: std::net::Ipv4Addr) -> Result<crate::dns::Change> {
        self.context(&ctx.id)?;
        let f = fqdn.to_ascii_lowercase();
        if crate::dns::split_zone(&f, &["example.local".to_string()]).is_none() {
            return Err(AdError::NotFound(format!("aucune zone DNS de l'annuaire ne contient {f}")));
        }
        let mut d = self.dns.lock().map_err(|_| AdError::Directory("verrou".into()))?;
        let cur = d.entry(f).or_default();
        Ok(if cur.contains(&ip) { crate::dns::Change::Present }
            else if !cur.is_empty() { crate::dns::Change::Conflict(cur.iter().map(|i| format!("A {i}")).collect()) }
            else { cur.push(ip); crate::dns::Change::Created })
    }
    fn dns_remove_a(&self, ctx: &AuthContext, fqdn: &str, ip: std::net::Ipv4Addr) -> Result<bool> {
        self.context(&ctx.id)?;
        let mut d = self.dns.lock().map_err(|_| AdError::Directory("verrou".into()))?;
        let f = fqdn.to_ascii_lowercase();
        if d.get(&f) == Some(&vec![ip]) { d.remove(&f); return Ok(true); }
        Ok(false)
    }
    fn grant_template_enroll(&self, ctx: &AuthContext, template: &str, computer: &str) -> Result<bool> {
        self.context(&ctx.id)?;
        if !computer.ends_with('$') { return Err(AdError::NotFound(format!("compte d'ordinateur introuvable : {computer}"))); }
        let mut g = self.enroll_grants.lock().map_err(|_| AdError::Directory("verrou".into()))?;
        let key = (template.to_string(), computer.to_ascii_uppercase());
        if g.contains(&key) { return Ok(false); }
        g.push(key);
        Ok(true)
    }
    fn upn_suffixes(&self, ctx: &AuthContext) -> Result<Vec<String>> {
        Ok(vec![ctx.domain.to_ascii_lowercase(), "demo.example.com".into()])
    }
    fn enrollment_services(&self, _ctx: &AuthContext) -> Result<Vec<crate::models::CertAuthority>> {
        Ok(vec![crate::models::CertAuthority { name: "EXAMPLE-DEMO-CA".into(), host: "dc-demo.example.local".into(),
            templates: vec!["WebServer".into(), "Machine".into()] }])
    }
    fn discover(&self, server: &str, _port: u16, _ssl: bool, _start_tls: bool) -> Result<crate::models::DomainInfo> {
        Ok(crate::models::DomainInfo { dns_domain: "example.local".into(), base_dn: "DC=example,DC=local".into(),
            dc_host: if server == "localhost" { "dc-demo.example.local".into() } else { server.to_string() },
            functional_level: "Windows Server 2016".into() })
    }
    fn authenticate(
        &self, server: &str, port: u16, ssl: bool, start_tls: bool,
        base_dn: &str, bind_dn: &str, password: &str,
    ) -> Result<AuthContext> {
        if password.is_empty() || password.eq_ignore_ascii_case("mauvais") {
            return Err(AdError::Auth("identifiants invalides".into()));
        }
        let username = if bind_dn.is_empty() { "admin".to_string() } else { bind_dn.to_string() };
        let domain = domain_key(base_dn);
        if domain.is_empty() {
            return Err(AdError::Config("base DN invalide".into()));
        }
        self.seed(&domain, base_dn);
        let groups = if username.to_ascii_lowercase().contains("admin") {
            vec!["Domain Admins".to_string()]
        } else {
            vec!["Utilisateurs du Domaine".to_string()]
        };
        let ctx = AuthContext {
            id: uuid::Uuid::new_v4().to_string(),
            server: server.to_string(), port, ssl, start_tls,
            base_dn: base_dn.to_string(), bind_dn: username.clone(),
            domain: domain.clone(), username,
            role: Role::from_groups(&groups), groups,
        };
        self.state()?.contexts.insert(ctx.id.clone(), ctx.clone());
        Ok(ctx)
    }

    fn disconnect(&self, ctx_id: &str) {
        if let Ok(mut st) = self.state() { st.contexts.remove(ctx_id); }
        if let Ok(mut d) = self.disconnected.lock() { d.push(ctx_id.to_string()); }
    }

    fn list_users(&self, ctx: &AuthContext, filter: Option<&str>, limit: usize) -> Result<Vec<User>> {
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let needle = filter.unwrap_or_default().to_ascii_lowercase();
        Ok(users.iter()
            .filter(|u| needle.is_empty()
                || u.display_name.to_ascii_lowercase().contains(&needle)
                || u.sam_account_name.to_ascii_lowercase().contains(&needle)
                || u.email.to_ascii_lowercase().contains(&needle))
            .take(limit).cloned().collect())
    }

    fn get_user(&self, ctx: &AuthContext, dn: &str) -> Result<Option<User>> {
        Ok(self.state()?.users.get(&ctx.domain).and_then(|v| v.iter().find(|u| u.dn == dn)).cloned())
    }

    fn list_groups(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Group>> {
        Ok(self.state()?.groups.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().take(limit).cloned().collect())
    }

    fn list_computers(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Computer>> {
        Ok(self.state()?.computers.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().take(limit).cloned().collect())
    }

    fn quick_search(&self, ctx: &AuthContext, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let st = self.state()?;
        let mut hits = Vec::new();
        for u in st.users.get(&ctx.domain).into_iter().flatten() {
            hits.push(SearchHit { kind: HitKind::User, id: u.dn.clone(), label: u.display_name.clone(), subtitle: u.sam_account_name.clone(), domain: ctx.domain.clone() });
        }
        for g in st.groups.get(&ctx.domain).into_iter().flatten() {
            hits.push(SearchHit { kind: HitKind::Group, id: g.dn.clone(), label: g.name.clone(), subtitle: g.description.clone(), domain: ctx.domain.clone() });
        }
        for c in st.computers.get(&ctx.domain).into_iter().flatten() {
            hits.push(SearchHit { kind: HitKind::Computer, id: c.dn.clone(), label: c.name.clone(), subtitle: c.os.clone(), domain: ctx.domain.clone() });
        }
        Ok(rank_hits(query, hits).into_iter().take(limit).collect())
    }

    fn list_deleted(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<DeletedObject>> {
        let suffix = &ctx.base_dn;
        Ok(vec![DeletedObject {
            name: "AncienPC".into(),
            dn: format!("CN=AncienPC\0DEL:1234,CN=Deleted Objects,{suffix}"),
            kind: "Ordinateur".into(),
            deleted_at: Some("2026-11-20T09:00:00Z".into()),
            parent: format!("OU=PC exemple,{suffix}"),
        }].into_iter().take(limit).collect())
    }

    fn restore_deleted(&self, _ctx: &AuthContext, dn: &str) -> Result<String> { Ok(dn.to_string()) }

    fn list_shares(&self, _ctx: &AuthContext, limit: usize) -> Result<Vec<Share>> {
        Ok(vec![
            Share { name: "Partage".into(), path: r"C:\Partage".into(), remark: "Tous".into() },
            Share { name: "ADMIN$".into(), path: r"C:\Windows".into(), remark: "Admin distant".into() },
        ].into_iter().take(limit).collect())
    }

    fn list_domain_shares(&self, _ctx: &AuthContext, limit: usize) -> Result<Vec<Share>> {
        // Mock cohérent avec l'annuaire de démonstration (mêmes hôtes que les partages locaux).
        Ok(vec![
            Share { name: "PUBLIC".into(), path: r"\\dc01\PUBLIC".into(), remark: "Documents partagés".into() },
            Share { name: "SCAN".into(), path: r"\\dc01\SCAN".into(), remark: "Scans du copieur".into() },
        ].into_iter().take(limit).collect())
    }

    fn list_laps(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<LapsEntry>> {
        Ok(self.state()?.computers.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().take(limit).enumerate().map(|(i, c)| LapsEntry {
                computer: c.name.clone(),
                kind: if i % 2 == 0 { "legacy".into() } else { "windows".into() },
                has_password: i % 2 == 0,
                expires: (i % 2 == 0).then_some("2026-12-01T00:00:00Z".into()),
                last_password_set: Some("2026-11-25T08:00:00Z".into()),
                gpo_present: true,
            }).collect())
    }

    fn list_ous(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<OrganizationalUnit>> {
        let st = self.state()?;
        Ok(st.ous.get(&ctx.domain).ok_or(AdError::Session)?.iter().take(limit).cloned().map(|mut o| {
            o.block_inheritance = st.gp_links.get(&o.dn.to_ascii_lowercase()).is_some_and(|(_, b)| *b);
            o
        }).collect())
    }

    fn list_gpos(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Gpo>> {
        Ok(self.state()?.gpos.get(&ctx.domain).ok_or(AdError::Session)?.iter().take(limit).cloned().collect())
    }

    fn list_locked_users(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<User>> {
        Ok(self.state()?.users.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().filter(|u| u.locked).take(limit).cloned().collect())
    }

    fn unlock_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let u = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.locked = false;
        Ok(())
    }

    fn disable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.enabled = false;
        Ok(())
    }

    fn enable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.enabled = true;
        Ok(())
    }

    fn list_users_page(&self, ctx: &AuthContext, filter: Option<&str>, page: usize, per_page: usize) -> Result<Page<User>> {
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let needle = filter.unwrap_or_default().trim().to_ascii_lowercase();
        let matching: Vec<&User> = users.iter()
            .filter(|u| needle.is_empty()
                || u.display_name.to_ascii_lowercase().contains(&needle)
                || u.sam_account_name.to_ascii_lowercase().contains(&needle)
                || u.email.to_ascii_lowercase().contains(&needle))
            .collect();
        let (page, per_page, start, end) = page_window(page, per_page);
        Ok(Page {
            total: matching.len(), truncated: false, page, per_page,
            items: matching.into_iter().skip(start).take(end - start).cloned().collect(),
        })
    }

    fn search_users_page(&self, ctx: &AuthContext, q: &UserSearch, page: usize, per_page: usize) -> Result<Page<User>> {
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let needle = q.text.trim().to_ascii_lowercase();
        let ou = q.ou.trim().to_ascii_lowercase();
        if !ou.is_empty() && !dn_within(&ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let group = q.group.trim();
        let group_cn = (!group.is_empty()).then(|| crate::models::group_cn(group));
        let matching: Vec<&User> = users.iter()
            .filter(|u| needle.is_empty()
                || u.display_name.to_ascii_lowercase().contains(&needle)
                || u.sam_account_name.to_ascii_lowercase().contains(&needle)
                || u.email.to_ascii_lowercase().contains(&needle))
            .filter(|u| match q.state {
                UserState::Any => true,
                UserState::Locked => u.locked,
                UserState::Disabled => !u.enabled,
            })
            .filter(|u| ou.is_empty() || u.dn.to_ascii_lowercase().ends_with(&format!(",{ou}")))
            .filter(|u| group_cn.as_ref().map_or(true, |g| u.groups.iter().any(|ug| crate::models::group_cn(ug) == *g)))
            .collect();
        let (page, per_page, start, end) = page_window(page, per_page);
        Ok(Page {
            total: matching.len(), truncated: false, page, per_page,
            items: matching.into_iter().skip(start).take(end - start).cloned().collect(),
        })
    }

    fn count_objects(&self, ctx: &AuthContext, kind: ObjectKind) -> Result<Count> {
        let st = self.state()?;
        let total = match kind {
            ObjectKind::User => st.users.get(&ctx.domain).map(Vec::len),
            ObjectKind::Group => st.groups.get(&ctx.domain).map(Vec::len),
            ObjectKind::Computer => st.computers.get(&ctx.domain).map(Vec::len),
        }.ok_or(AdError::Session)?;
        Ok(Count { total, truncated: false })
    }

    fn add_to_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        for g in groups {
            // Le mock stocke des noms ; un DN de groupe est comparé par son CN.
            let cn = group_cn(g);
            if !u.groups.iter().any(|x| group_cn(x) == cn) { u.groups.push(g.clone()); }
        }
        Ok(())
    }

    fn reset_password(&self, ctx: &AuthContext, dn: &str, _new_password: &str) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.locked = false;
        Ok(())
    }

    fn remove_from_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.groups.retain(|g| !groups.iter().any(|x| group_cn(x) == group_cn(g)));
        Ok(())
    }

    fn check_group_target(&self, ctx: &AuthContext, group_dn: &str) -> Result<()> {
        if !dn_within(group_dn, &ctx.base_dn) {
            return Err(AdError::Directory("groupe hors du domaine actif".into()));
        }
        let st = self.state()?;
        let g = st.groups.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().find(|g| g.dn.eq_ignore_ascii_case(group_dn)).ok_or_else(|| AdError::NotFound(group_dn.into()))?;
        if ctx.role != Role::Admin && group_is_privileged(&g.dn, false) {
            return Err(AdError::Directory("cible refusée : groupe privilégié (réservé au rôle Admin)".into()));
        }
        Ok(())
    }

    fn get_group(&self, ctx: &AuthContext, dn: &str, limit: usize) -> Result<Option<GroupDetail>> {
        let st = self.state()?;
        let Some(g) = st.groups.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().find(|g| g.dn.eq_ignore_ascii_case(dn)) else { return Ok(None) };
        let cn = group_cn(&g.dn);
        let all: Vec<String> = st.users.get(&ctx.domain).into_iter().flatten()
            .filter(|u| u.groups.iter().any(|ug| group_cn(ug) == cn)).map(|u| u.dn.clone()).collect();
        // Démo d'imbrication : « Direction » est membre de « Utilisateurs du Domaine ».
        let member_of = if cn == "DIRECTION" { vec![format!("CN=Utilisateurs du Domaine,CN=Users,{}", ctx.base_dn)] } else { Vec::new() };
        let nested_groups = if cn == "UTILISATEURS DU DOMAINE" { vec![format!("CN=Direction,CN=Users,{}", ctx.base_dn)] } else { Vec::new() };
        Ok(Some(GroupDetail { member_of, nested_groups,
            dn: g.dn.clone(), name: g.name.clone(), description: g.description.clone(),
            truncated: all.len() > limit, members: all.into_iter().take(limit).collect(),
            privileged: group_is_privileged(&g.dn, false),
        }))
    }

    fn create_user(&self, ctx: &AuthContext, user: &NewUser, ou: &str, _password: &str) -> Result<String> {
        if !dn_within(ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        if users.iter().any(|u| u.sam_account_name.eq_ignore_ascii_case(&user.sam)) {
            return Err(AdError::Directory("cet identifiant existe déjà".into()));
        }
        let dn = format!("CN={},{ou}", crate::security::escape_dn_value(&user.display_name));
        users.push(User {
            dn: dn.clone(), sam_account_name: user.sam.clone(), display_name: user.display_name.clone(),
            email: user.email.clone(), enabled: true, locked: false, password_never_expires: false,
            last_logon: None, groups: vec!["Utilisateurs du Domaine".into()],
        });
        Ok(dn)
    }

    fn update_user(&self, ctx: &AuthContext, dn: &str, edit: &UserEdit) -> Result<()> {
        let mut st = self.state()?;
        let u = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        if !edit.display_name.is_empty() { u.display_name = edit.display_name.clone(); }
        if !edit.email.is_empty() { u.email = edit.email.clone(); }
        Ok(())
    }

    fn force_password_change(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        self.get_user(ctx, dn)?.map(|_| ()).ok_or_else(|| AdError::NotFound(dn.into()))
    }

    fn change_own_password(&self, ctx: &AuthContext, _old: &str, _new: &str) -> Result<()> {
        self.context(&ctx.id).map(|_| ())
    }

    fn get_gpo(&self, ctx: &AuthContext, guid: &str) -> Result<Option<GpoDetail>> {
        let guid = normalize_guid(guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
        let st = self.state()?;
        let Some(g) = st.gpos.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().find(|g| g.guid.eq_ignore_ascii_case(&guid)) else { return Ok(None) };
        let mut targets: Vec<(String, String)> = std::iter::once(ctx.base_dn.clone())
            .chain(st.ous.get(&ctx.domain).into_iter().flatten().map(|o| o.dn.clone()))
            .filter_map(|dn| st.gp_links.get(&dn.to_ascii_lowercase()).map(|(l, _)| (dn, l.clone()))).collect();
        targets.sort_by_key(|(dn, _)| dn.len());
        let links = targets.into_iter().filter_map(|(dn, raw)| crate::models::parse_gplink(&raw, &g.guid).map(|(enabled, enforced)| GpoLink {
            applies_to: if dn.eq_ignore_ascii_case(&ctx.base_dn) { "domain".into() } else { "ou".into() },
            target_dn: dn, enabled, enforced })).collect();
        Ok(Some(GpoDetail {
            file_sys_path: format!("\\\\{0}\\SysVol\\{0}\\Policies\\{1}", ctx.domain, g.guid),
            user_config_enabled: g.flags & 1 == 0, computer_config_enabled: g.flags & 2 == 0,
            gpo: g.clone(), links,
        }))
    }

    fn list_bitlocker(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<BitlockerKey>> {
        Ok(self.state()?.computers.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().take(limit).enumerate().map(|(i, c)| BitlockerKey {
                computer: c.name.clone(),
                recovery_guid: format!("0000000{i}-AAAA-BBBB-CCCC-DDDDDDDDDDDD"),
                created: Some("20261101080000.0Z".into()),
                key_masked: mask_recovery_key(MOCK_RECOVERY_KEY),
            }).collect())
    }

    fn list_upns(&self, ctx: &AuthContext, limit: usize) -> Result<UpnList> {
        let st = self.state()?;
        let all: Vec<String> = st.users.get(&ctx.domain).ok_or(AdError::Session)?
            .iter().map(|u| format!("{}@{}", u.sam_account_name, ctx.domain)).collect();
        Ok(UpnList { truncated: all.len() > limit, upns: all.into_iter().take(limit).collect() })
    }

    fn account_alerts(&self, ctx: &AuthContext, soon_days: u32, limit: usize) -> Result<AccountAlerts> {
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let pick = |f: &dyn Fn(&User) -> bool| -> Vec<String> {
            users.iter().filter(|u| f(u)).map(|u| u.sam_account_name.clone()).take(limit).collect()
        };
        Ok(AccountAlerts { disabled: pick(&|u| !u.enabled), locked: pick(&|u| u.locked), expiring: Vec::new() })
    }


    fn delete_user(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let before = users.len();
        users.retain(|u| u.dn != dn);
        if users.len() == before { return Err(AdError::NotFound(dn.into())); }
        Ok(())
    }

    fn create_group(&self, ctx: &AuthContext, group: &NewGroup, ou: &str) -> Result<String> {
        if !dn_within(ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let mut st = self.state()?;
        let groups = st.groups.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        if groups.iter().any(|g| g.name.eq_ignore_ascii_case(&group.name)) {
            return Err(AdError::Directory("ce nom est déjà utilisé dans le domaine".into()));
        }
        let dn = format!("CN={},{ou}", crate::security::escape_dn_value(&group.name));
        groups.push(Group { dn: dn.clone(), name: group.name.clone(), description: group.description.clone(), member_count: 0 });
        Ok(dn)
    }

    fn delete_group(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let groups = st.groups.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let g = groups.iter().find(|g| g.dn.eq_ignore_ascii_case(dn)).ok_or_else(|| AdError::NotFound(dn.into()))?;
        if group_is_privileged(&g.dn, false) {
            return Err(AdError::Directory("cible refusée : groupe système ou privilégié, suppression interdite".into()));
        }
        groups.retain(|g| !g.dn.eq_ignore_ascii_case(dn));
        Ok(())
    }

    fn set_computer_enabled(&self, ctx: &AuthContext, dn: &str, enabled: bool) -> Result<()> {
        let mut st = self.state()?;
        let c = st.computers.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|c| c.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        c.enabled = enabled;
        Ok(())
    }

    fn move_computer(&self, ctx: &AuthContext, dn: &str, target_ou: &str) -> Result<()> {
        if !dn_within(target_ou, &ctx.base_dn) {
            return Err(AdError::Directory("OU hors du domaine actif".into()));
        }
        let mut st = self.state()?;
        let c = st.computers.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|c| c.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        c.dn = format!("{},{target_ou}", crate::offboarding::rdn_of(&c.dn));
        Ok(())
    }

    fn delete_computer(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let computers = st.computers.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let before = computers.len();
        computers.retain(|c| c.dn != dn);
        if computers.len() == before { return Err(AdError::NotFound(dn.into())); }
        Ok(())
    }

    fn create_ou(&self, ctx: &AuthContext, name: &str, description: &str, parent: &str) -> Result<String> {
        if !dn_within(parent, &ctx.base_dn) {
            return Err(AdError::Directory("conteneur parent hors du domaine actif".into()));
        }
        let dn = format!("OU={},{parent}", crate::security::escape_dn_value(name));
        let mut st = self.state()?;
        let ous = st.ous.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        if ous.iter().any(|o| o.dn.eq_ignore_ascii_case(&dn)) {
            return Err(AdError::Directory("cette OU existe déjà".into()));
        }
        ous.push(OrganizationalUnit { dn: dn.clone(), name: name.to_string(), description: description.to_string(), block_inheritance: false });
        Ok(dn)
    }

    fn delete_ou(&self, ctx: &AuthContext, dn: &str) -> Result<()> {
        let mut st = self.state()?;
        let suffix = format!(",{}", dn.to_ascii_lowercase());
        let inside = |d: &str| d.to_ascii_lowercase().ends_with(&suffix);
        let non_empty = st.users.get(&ctx.domain).into_iter().flatten().any(|u| inside(&u.dn))
            || st.groups.get(&ctx.domain).into_iter().flatten().any(|g| inside(&g.dn))
            || st.computers.get(&ctx.domain).into_iter().flatten().any(|c| inside(&c.dn))
            || st.ous.get(&ctx.domain).into_iter().flatten().any(|o| inside(&o.dn));
        if non_empty {
            return Err(AdError::Directory("OU non vide : déplacez ou supprimez d'abord son contenu".into()));
        }
        let ous = st.ous.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let before = ous.len();
        ous.retain(|o| !o.dn.eq_ignore_ascii_case(dn));
        if ous.len() == before { return Err(AdError::NotFound(dn.into())); }
        Ok(())
    }

    fn password_policy(&self, ctx: &AuthContext) -> Result<PasswordPolicy> {
        self.context(&ctx.id)?;
        let mut p = PasswordPolicy {
            min_length: 8, history: 24, max_age_days: Some(90), min_age_days: 1, complexity: true, reversible: false,
            lockout_threshold: 5, lockout_duration_min: Some(30), lockout_window_min: 30,
            fine_grained: vec![("PSO-Administrateurs".into(), 10, 16)],
        };
        if let Some(e) = self.state()?.pwd_policy.clone() {
            let opt = |v: u32| if v == 0 { None } else { Some(u64::from(v)) };
            p.min_length = e.min_length; p.history = e.history; p.max_age_days = opt(e.max_age_days); p.min_age_days = e.min_age_days.into();
            p.complexity = e.complexity; p.lockout_threshold = e.lockout_threshold; p.lockout_duration_min = opt(e.lockout_duration_min);
            p.lockout_window_min = e.lockout_window_min.into();
        }
        Ok(p)
    }

    fn set_domain_password_policy(&self, ctx: &AuthContext, p: &crate::pwd_policy::PolicyEdit) -> Result<()> {
        self.context(&ctx.id)?;
        p.validate().map_err(AdError::Directory)?;
        self.state()?.pwd_policy = Some(p.clone());
        Ok(())
    }

    fn set_gpo_version(&self, ctx: &AuthContext, guid: &str, version: u32) -> Result<()> {
        self.context(&ctx.id)?;
        self.state()?.gpo_versions.insert(guid.to_ascii_uppercase(), version);
        Ok(())
    }

    fn security_audit(&self, ctx: &AuthContext) -> Result<Vec<crate::security_audit::SecFinding>> {
        use crate::security_audit::{uac as U, Fix, SecFinding, SecItem};
        use Severity::*;
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let item = |u: &User| SecItem { dn: u.dn.clone(), label: format!("{} ({})", u.display_name, u.sam_account_name), detail: String::new() };
        let privileged = |u: &User| u.groups.iter().any(|g| group_is_privileged(g, false));
        let pick = |f: &dyn Fn(&User) -> bool| -> Vec<SecItem> { users.iter().filter(|u| f(u)).map(item).collect() };
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(90)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut out = Vec::new();
        let mut push = |id: &str, cat: &str, title: &str, sev: Severity, items: Vec<SecItem>, fix: Option<Fix>| {
            let n = items.len();
            out.push(SecFinding::new(id, cat, title, sev, items, n, "Constat de démonstration.", "Voir la documentation Microsoft.", fix));
        };
        push("admin_pwd_never_expires", "Mots de passe", "Compte privilégié dont le mot de passe n'expire jamais", Critical,
            pick(&|u| u.enabled && u.password_never_expires && privileged(u)), Some(Fix::ClearUac(U::DONT_EXPIRE_PASSWORD)));
        push("pwd_never_expires", "Mots de passe", "Mot de passe qui n'expire jamais", Medium,
            pick(&|u| u.enabled && u.password_never_expires && !privileged(u)), Some(Fix::ClearUac(U::DONT_EXPIRE_PASSWORD)));
        push("inactive_users", "Comptes", "Comptes actifs inutilisés depuis 90 jours", Medium,
            pick(&|u| u.enabled && u.last_logon.as_ref().is_some_and(|d| *d <= cutoff)), Some(Fix::DisableAccount));
        push("never_logged", "Comptes", "Comptes actifs jamais utilisés", Low, pick(&|u| u.enabled && u.last_logon.is_none()), Some(Fix::DisableAccount));
        let empty: Vec<SecItem> = st.groups.get(&ctx.domain).into_iter().flatten()
            .filter(|g| !group_is_privileged(&g.dn, false) && !users.iter().any(|u| u.groups.iter().any(|ug| group_cn(ug) == group_cn(&g.dn))))
            .map(|g| SecItem { dn: g.dn.clone(), label: g.name.clone(), detail: String::new() }).collect();
        push("empty_groups", "Groupes", "Groupes de sécurité vides", Low, empty, Some(Fix::DeleteEmptyGroup));
        let old_pc: Vec<SecItem> = st.computers.get(&ctx.domain).into_iter().flatten()
            .filter(|c| c.enabled && c.last_logon.as_ref().is_some_and(|d| *d <= cutoff))
            .map(|c| SecItem { dn: c.dn.clone(), label: c.name.clone(), detail: c.os.clone() }).collect();
        push("inactive_computers", "Postes", "Ordinateurs inutilisés depuis 90 jours", Medium, old_pc, Some(Fix::DisableComputer));
        push("unconstrained_delegation", "Kerberos", "Délégation sans contrainte (hors contrôleurs de domaine)", High, Vec::new(), Some(Fix::ClearUac(U::TRUSTED_FOR_DELEGATION)));
        let quota = st.machine_quota;
        push("machine_quota", "Domaine", &format!("Tout utilisateur peut joindre {quota} machine(s) au domaine"), Medium,
            if quota > 0 { vec![SecItem { dn: ctx.base_dn.clone(), label: format!("ms-DS-MachineAccountQuota = {quota}"), detail: String::new() }] } else { Vec::new() },
            Some(Fix::MachineQuotaZero));
        out.push(SecFinding::failed("laps_missing", "Postes", "Ordinateurs sans mot de passe LAPS", Medium, "attribut LAPS absent du schéma (démonstration)"));
        Ok(out)
    }

    fn security_fix(&self, ctx: &AuthContext, fix: crate::security_audit::Fix, dn: &str) -> Result<()> {
        use crate::security_audit::{uac as U, Fix};
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("objet hors du domaine actif".into())); }
        match fix {
            Fix::ClearUac(mask) => {
                let mut st = self.state()?;
                let u = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?.iter_mut().find(|u| u.dn == dn)
                    .ok_or_else(|| AdError::NotFound(dn.into()))?;
                if mask & U::DONT_EXPIRE_PASSWORD != 0 { u.password_never_expires = false; }
                Ok(())
            }
            Fix::DisableAccount => self.disable_user(ctx, dn),
            Fix::DisableComputer => self.set_computer_enabled(ctx, dn, false),
            Fix::DeleteEmptyGroup => self.delete_group(ctx, dn),
            Fix::MachineQuotaZero => {
                if !dn.eq_ignore_ascii_case(&ctx.base_dn) { return Err(AdError::Directory("le quota se règle sur la racine du domaine".into())); }
                self.state()?.machine_quota = 0;
                Ok(())
            }
        }
    }

    fn account_stats(&self, ctx: &AuthContext) -> Result<crate::models::AccountStats> {
        use crate::models::ReportKind::*;
        let n = |k| self.account_report(ctx, k, if k == InactiveComputers || k == Inactive { 90 } else { 30 }, 100_000).map(|(r, _)| r.len());
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let groups = st.groups.get(&ctx.domain).into_iter().flatten().count();
        let empty = st.groups.get(&ctx.domain).into_iter().flatten()
            .filter(|g| !users.iter().any(|u| u.groups.iter().any(|ug| group_cn(ug) == group_cn(&g.dn)))).count();
        let (total, disabled) = (users.len(), users.iter().filter(|u| !u.enabled).count());
        let (computers, ous) = (st.computers.get(&ctx.domain).map(Vec::len).unwrap_or(0), st.ous.get(&ctx.domain).map(Vec::len).unwrap_or(0));
        drop(st);
        Ok(crate::models::AccountStats {
            users_total: total, users_enabled: total - disabled, users_disabled: disabled,
            users_locked: n(Locked)?, users_expiring: n(Expiring)?, users_inactive: n(Inactive)?, users_never_logged: n(NeverLogged)?,
            users_pwd_never_expires: n(PwdNeverExpires)?, users_privileged: n(Privileged)?,
            groups_total: groups, groups_empty: empty, computers_total: computers, computers_inactive: n(InactiveComputers)?,
            ous_total: ous, truncated: false,
        })
    }

    fn account_report(&self, ctx: &AuthContext, kind: crate::models::ReportKind, days: u32, limit: usize)
        -> Result<(Vec<crate::models::AccountRow>, bool)> {
        use crate::models::{AccountRow, ReportKind::*};
        let st = self.state()?;
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(i64::from(days))).format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let old = |l: &Option<String>| l.as_ref().is_some_and(|d| *d <= cutoff);
        let mut rows: Vec<AccountRow> = if kind == InactiveComputers {
            st.computers.get(&ctx.domain).into_iter().flatten().filter(|c| c.enabled && old(&c.last_logon)).map(|c| AccountRow {
                dn: c.dn.clone(), sam_account_name: format!("{}$", c.name), display_name: c.name.clone(), enabled: c.enabled,
                last_logon: c.last_logon.clone(), computer: true, ..Default::default() }).collect()
        } else {
            st.users.get(&ctx.domain).ok_or(AdError::Session)?.iter().filter(|u| match kind {
                Expiring => false,
                Inactive => u.enabled && old(&u.last_logon),
                NeverLogged => u.enabled && u.last_logon.is_none(),
                PwdNeverExpires => u.enabled && u.password_never_expires,
                Privileged => u.groups.iter().any(|g| group_is_privileged(g, false)),
                Disabled => !u.enabled,
                Locked => u.locked,
                InactiveComputers => false,
            }).map(|u| AccountRow { dn: u.dn.clone(), sam_account_name: u.sam_account_name.clone(), display_name: u.display_name.clone(),
                enabled: u.enabled, last_logon: u.last_logon.clone(), ..Default::default() }).collect()
        };
        rows.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
        let truncated = rows.len() > limit;
        rows.truncate(limit);
        Ok((rows, truncated))
    }

    fn snapshot(&self, ctx: &AuthContext) -> Result<crate::history::SnapshotData> {
        use crate::history::{SnapComputer, SnapGpo, SnapGroup, SnapOu, SnapUser, SnapshotData};
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let mut d = SnapshotData { base_dn: ctx.base_dn.clone(), ..Default::default() };
        // Clés stables du mock (pas d'objectGUID) : identifiant, insensible aux déplacements.
        for u in users {
            d.users.insert(format!("u:{}", u.sam_account_name.to_ascii_lowercase()), SnapUser { dn: u.dn.clone(), name: u.sam_account_name.clone(),
                upn: format!("{}@{}", u.sam_account_name, ctx.domain), mail: u.email.clone(), enabled: u.enabled,
                pwd_never_expires: u.password_never_expires, admin: u.groups.iter().any(|g| group_is_privileged(g, false)) });
        }
        for g in st.groups.get(&ctx.domain).into_iter().flatten() {
            let cn = group_cn(&g.dn);
            let mut members: Vec<String> = users.iter().filter(|u| u.groups.iter().any(|ug| group_cn(ug) == cn)).map(|u| u.dn.clone()).collect();
            members.sort_by_key(|m| m.to_ascii_lowercase());
            d.groups.insert(format!("g:{}", g.name.to_ascii_lowercase()), SnapGroup { dn: g.dn.clone(), name: g.name.clone(),
                privileged: group_is_privileged(&g.dn, false), members });
        }
        for c in st.computers.get(&ctx.domain).into_iter().flatten() {
            d.computers.insert(format!("c:{}", c.name.to_ascii_lowercase()), SnapComputer { dn: c.dn.clone(), name: c.name.clone(), os: c.os.clone(), enabled: c.enabled });
        }
        for o in st.ous.get(&ctx.domain).into_iter().flatten() {
            let (gplink, block) = st.gp_links.get(&o.dn.to_ascii_lowercase()).cloned().unwrap_or_default();
            d.ous.insert(format!("o:{}", o.dn.to_ascii_lowercase()), SnapOu { dn: o.dn.clone(), name: o.name.clone(), gplink, block });
        }
        for g in st.gpos.get(&ctx.domain).into_iter().flatten() {
            d.gpos.insert(g.guid.to_ascii_uppercase(), SnapGpo { name: g.name.clone(), flags: g.flags,
                user_version: g.user_version.clone(), computer_version: g.computer_version.clone() });
        }
        Ok(d)
    }

    fn set_gplink(&self, ctx: &AuthContext, dn: &str, value: &str) -> Result<()> {
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("conteneur hors du domaine actif".into())); }
        let mut st = self.state()?;
        st.gp_links.entry(dn.to_ascii_lowercase()).or_default().0 = value.to_string();
        Ok(())
    }

    fn forest_snapshot(&self, ctx: &AuthContext, _limit: usize) -> Result<crate::forest::ForestSnapshot> {
        self.state()?.users.get(&ctx.domain).ok_or(AdError::Session)?;
        Ok(crate::forest::ForestSnapshot { root_dn: format!("CN=Configuration,{}", ctx.base_dn), domains: vec![ctx.domain.clone()],
            functional_levels: vec!["Forêt : Windows Server 2016".into(), "Domaine : Windows Server 2016".into()], trusts: Vec::new(), truncated: false })
    }

    fn rename_user(&self, ctx: &AuthContext, dn: &str, r: &crate::models::UserRename) -> Result<String> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        if !r.sam.is_empty() && users.iter().any(|u| !u.dn.eq_ignore_ascii_case(dn) && u.sam_account_name.eq_ignore_ascii_case(&r.sam)) {
            return Err(AdError::Directory(format!("l'identifiant {} est déjà utilisé", r.sam)));
        }
        let parent = crate::offboarding::parent_dn(dn).ok_or_else(|| AdError::Directory("DN invalide".into()))?.to_string();
        let new_dn = format!("CN={},{parent}", crate::security::escape_dn_value(&r.display_name));
        if users.iter().any(|u| !u.dn.eq_ignore_ascii_case(dn) && u.dn.eq_ignore_ascii_case(&new_dn)) {
            return Err(AdError::Directory(format!("un objet « {} » existe déjà dans cette OU", r.display_name)));
        }
        let u = users.iter_mut().find(|u| u.dn.eq_ignore_ascii_case(dn)).ok_or_else(|| AdError::NotFound(dn.into()))?;
        u.display_name = r.display_name.clone();
        if !r.sam.is_empty() { u.sam_account_name = r.sam.clone(); }
        if !r.email.is_empty() { u.email = r.email.clone(); }
        u.dn = new_dn.clone();
        Ok(new_dn)
    }

    fn user_profile(&self, ctx: &AuthContext, dn: &str) -> Result<Option<crate::models::UserProfile>> {
        let st = self.state()?;
        let Some(u) = st.users.get(&ctx.domain).ok_or(AdError::Session)?.iter().find(|u| u.dn.eq_ignore_ascii_case(dn)) else { return Ok(None) };
        let expires = if u.password_never_expires { None } else { Some((chrono::Utc::now() + chrono::Duration::days(9)).format("%Y-%m-%dT%H:%M:%SZ").to_string()) };
        Ok(Some(crate::models::UserProfile {
            upn: format!("{}@{}", u.sam_account_name, ctx.domain),
            given_name: u.display_name.split_whitespace().next().unwrap_or("").into(),
            surname: u.display_name.split_whitespace().skip(1).collect::<Vec<_>>().join(" "), created: Some("2023-03-01T08:00:00Z".into()),
            changed: Some("2026-11-20T09:00:00Z".into()), pwd_last_set: Some("2026-09-01T08:00:00Z".into()), must_change: false,
            pwd_expires: expires, account_expires: None, logon_count: 412, bad_pwd_count: u32::from(u.locked) * 5,
            last_bad_pwd: None, description: String::new(), department: "Comptabilité".into(), title: "Assistant comptable".into(),
            company: "Exemple".into(), manager: format!("CN=Direction,CN=Users,{}", ctx.base_dn), phone: "01 23 45 67 89".into(),
            mobile: String::new(), office: "Paris".into(), employee_id: String::new(),
            home_directory: format!("\\\\srv-fichiers\\perso$\\{}", u.sam_account_name), home_drive: "H:".into(),
            script_path: String::new(), profile_path: String::new(),
        }))
    }

    fn fsmo_roles(&self, ctx: &AuthContext) -> Result<Vec<crate::models::FsmoRole>> {
        self.state()?.users.get(&ctx.domain).ok_or(AdError::Session)?;
        Ok(crate::forest::fsmo_objects(&ctx.base_dn).into_iter().map(|(role, _)| crate::models::FsmoRole {
            role: role.into(), server: "SRV-AD01".into(), site: "Default-First-Site-Name".into(), error: None }).collect())
    }

    fn gp_container(&self, ctx: &AuthContext, dn: &str) -> Result<(String, bool)> {
        if !dn_within(dn, &ctx.base_dn) { return Err(AdError::Directory("cible hors du domaine actif".into())); }
        let st = self.state()?;
        let known = dn.eq_ignore_ascii_case(&ctx.base_dn)
            || st.ous.get(&ctx.domain).into_iter().flatten().any(|o| o.dn.eq_ignore_ascii_case(dn));
        if !known { return Err(AdError::Directory("la cible doit être une unité d'organisation ou la racine du domaine".into())); }
        Ok(st.gp_links.get(&dn.to_ascii_lowercase()).cloned().unwrap_or_default())
    }

    fn update_gplink(&self, ctx: &AuthContext, dn: &str, expected: &str, new: &str) -> Result<()> {
        let (current, _) = self.gp_container(ctx, dn)?;
        if current != expected {
            return Err(AdError::Directory("les liens ont été modifiés entre-temps (GPMC ?) : rechargez la page et recommencez".into()));
        }
        self.state()?.gp_links.entry(dn.to_ascii_lowercase()).or_default().0 = new.to_string();
        Ok(())
    }

    fn set_gpo_flags(&self, ctx: &AuthContext, guid: &str, flags: i32) -> Result<()> {
        if !(0..=3).contains(&flags) { return Err(AdError::Directory("état de GPO invalide".into())); }
        let guid = normalize_guid(guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
        let mut st = self.state()?;
        let g = st.gpos.get_mut(&ctx.domain).ok_or(AdError::Session)?.iter_mut().find(|g| g.guid.eq_ignore_ascii_case(&guid))
            .ok_or_else(|| AdError::NotFound(format!("GPO {guid}")))?;
        g.flags = flags;
        g.status = crate::gplink::status_label(flags).to_string();
        Ok(())
    }

    fn set_gpo_block(&self, ctx: &AuthContext, dn: &str, block: bool) -> Result<()> {
        self.gp_container(ctx, dn)?;
        self.state()?.gp_links.entry(dn.to_ascii_lowercase()).or_default().1 = block;
        Ok(())
    }

    fn update_group_description(&self, ctx: &AuthContext, dn: &str, description: &str) -> Result<()> {
        self.check_group_target(ctx, dn)?;
        let mut st = self.state()?;
        let g = st.groups.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|g| g.dn.eq_ignore_ascii_case(dn)).ok_or_else(|| AdError::NotFound(dn.into()))?;
        g.description = description.to_string();
        Ok(())
    }

    fn update_ou_description(&self, ctx: &AuthContext, dn: &str, description: &str) -> Result<()> {
        let mut st = self.state()?;
        let o = st.ous.get_mut(&ctx.domain).ok_or(AdError::Session)?
            .iter_mut().find(|o| o.dn.eq_ignore_ascii_case(dn)).ok_or_else(|| AdError::NotFound(dn.into()))?;
        o.description = description.to_string();
        Ok(())
    }

    fn password_audit(&self, ctx: &AuthContext, max_age_days: u32) -> Result<Vec<crate::password_audit::AuditFinding>> {
        use crate::password_audit::{AuditFinding, FILTER_CHECKS};
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let pick = |f: &dyn Fn(&User) -> bool| -> Vec<String> {
            users.iter().filter(|u| u.enabled && f(u)).map(|u| u.sam_account_name.clone()).collect()
        };
        let mut out: Vec<AuditFinding> = FILTER_CHECKS.iter().map(|c| {
            let names = match c.id {
                "never_expires" => pick(&|u| u.password_never_expires),
                "admin_never_expires" => pick(&|u| u.password_never_expires && u.groups.iter().any(|g| group_is_privileged(g, false))),
                _ => Vec::new(),
            };
            let n = names.len();
            AuditFinding::new(c.id, c.title, c.severity, names, n, c.remediation)
        }).collect();
        out.push(AuditFinding::new("old_password", &format!("Mot de passe inchangé depuis plus de {max_age_days} jours"),
            Severity::Medium, vec!["jdupont".into()], 1, "Forcer le changement à la prochaine ouverture de session (pwdLastSet=0)."));
        Ok(out)
    }

    fn move_user(&self, ctx: &AuthContext, dn: &str, target_ou: &str) -> Result<()> {
        let mut st = self.state()?;
        let users = st.users.get_mut(&ctx.domain).ok_or(AdError::Session)?;
        let u = users.iter_mut().find(|u| u.dn == dn).ok_or_else(|| AdError::NotFound(dn.into()))?;
        let rdn = crate::offboarding::rdn_of(&u.dn).to_string();
        u.dn = format!("{rdn},{target_ou}");
        Ok(())
    }

    fn security_snapshot(&self, ctx: &AuthContext) -> Result<SecuritySnapshot> {
        let st = self.state()?;
        let users = st.users.get(&ctx.domain).ok_or(AdError::Session)?;
        let mut findings = Vec::new();
        let never_expire: Vec<&User> = users.iter().filter(|u| u.password_never_expires && u.enabled).collect();
        if !never_expire.is_empty() {
            findings.push(Finding {
                title: format!("{} compte(s) avec mot de passe non expirable", never_expire.len()),
                severity: Severity::High,
                why: "Un secret compromis reste valable durablement sur ce compte.".into(),
                action: "Activer l'expiration et remplacer le mot de passe de service.".into(),
            });
        }
        let admins: Vec<&User> = users.iter().filter(|u| u.groups.iter().any(|g| g.eq_ignore_ascii_case("Domain Admins"))).collect();
        if admins.len() > 1 {
            findings.push(Finding {
                title: format!("{} comptes administrateurs", admins.len()),
                severity: Severity::Medium,
                why: "Chaque compte admin élargit la surface d'attaque.".into(),
                action: "Limiter le nombre de comptes dans Domain Admins.".into(),
            });
        }
        let penalty: u16 = findings.iter().map(|f| match f.severity { Severity::Critical => 30, Severity::High => 15, Severity::Medium => 8, Severity::Low => 3 }).sum();
        Ok(SecuritySnapshot { score: (100u16.saturating_sub(penalty)) as u8, findings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(d: &MockDirectory) -> AuthContext {
        d.authenticate("localhost", 389, false, false, "DC=example,DC=local", "admin", "secret").unwrap()
    }

    #[test]
    fn auth_and_role_are_domain_scoped() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        assert_eq!(c.domain, "example.local");
        assert_eq!(c.role, Role::Admin);
        assert!(d.authenticate("localhost", 389, false, false, "DC=example,DC=local", "admin", "").is_err());
    }

    #[test]
    fn mutations_are_persisted_in_memory() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        d.disable_user(&c, "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local").unwrap();
        let u = d.get_user(&c, "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local").unwrap().unwrap();
        assert!(!u.enabled);
        d.remove_from_groups(&c, &u.dn, &["Direction".into()]).unwrap();
        let u = d.get_user(&c, &u.dn).unwrap().unwrap();
        assert!(!u.groups.iter().any(|g| g == "Direction"));
    }

    #[test]
    fn enable_is_the_inverse_of_disable() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let dn = "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local";
        assert!(!d.get_user(&c, dn).unwrap().unwrap().enabled);
        d.enable_user(&c, dn).unwrap();
        assert!(d.get_user(&c, dn).unwrap().unwrap().enabled);
        d.disable_user(&c, dn).unwrap();
        assert!(!d.get_user(&c, dn).unwrap().unwrap().enabled);
        assert!(d.enable_user(&c, "CN=Absent,DC=example,DC=local").is_err());
    }

    #[test]
    fn add_to_groups_restores_membership_without_duplicates() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let dn = "CN=Jean Dupont,OU=Utilisateurs,DC=example,DC=local";
        d.remove_from_groups(&c, dn, &["Direction".into()]).unwrap();
        d.add_to_groups(&c, dn, &["Direction".into()]).unwrap();
        d.add_to_groups(&c, dn, &["direction".into()]).unwrap();
        let u = d.get_user(&c, dn).unwrap().unwrap();
        assert_eq!(u.groups.iter().filter(|g| g.eq_ignore_ascii_case("Direction")).count(), 1);
    }

    #[test]
    fn users_are_paginated_with_exact_total() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let p1 = d.list_users_page(&c, None, 1, 2).unwrap();
        assert_eq!((p1.items.len(), p1.total, p1.truncated), (2, 3, false));
        let p2 = d.list_users_page(&c, None, 2, 2).unwrap();
        assert_eq!((p2.items.len(), p2.total, p2.pages()), (1, 3, 2));
        assert!(d.list_users_page(&c, None, 9, 2).unwrap().items.is_empty());
        let f = d.list_users_page(&c, Some("martin"), 1, 50).unwrap();
        assert_eq!(f.total, 1);
        assert_eq!(d.count_objects(&c, ObjectKind::User).unwrap(), Count { total: 3, truncated: false });
        assert_eq!(d.count_objects(&c, ObjectKind::Group).unwrap().total, 3);
        assert_eq!(d.count_objects(&c, ObjectKind::Computer).unwrap().total, 2);
    }

    #[test]
    fn advanced_search_filters_by_state_ou_and_group() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let run = |q: UserSearch| d.search_users_page(&c, &q, 1, 50).unwrap();
        let s = |state, ou: &str, group: &str| UserSearch { text: String::new(), state, ou: ou.into(), group: group.into() };
        assert_eq!(run(s(UserState::Any, "", "")).total, 3);
        let locked = run(s(UserState::Locked, "", ""));
        assert_eq!(locked.items.iter().map(|u| u.sam_account_name.as_str()).collect::<Vec<_>>(), ["mmartin"]);
        assert_eq!(run(s(UserState::Disabled, "", "")).total, 1);
        // OU : sous-arbre uniquement (le compte de service est dans une autre OU).
        assert_eq!(run(s(UserState::Any, "OU=Utilisateurs,DC=example,DC=local", "")).total, 2);
        // Groupe par nom ou par DN, insensible à la casse.
        assert_eq!(run(s(UserState::Any, "", "backup operators")).total, 1);
        assert_eq!(run(s(UserState::Any, "", "CN=Direction,CN=Users,DC=example,DC=local")).total, 1);
        // Combinaison : verrouillé ET dans le groupe Direction = aucun.
        assert_eq!(run(s(UserState::Locked, "", "Direction")).total, 0);
        // Texte + pagination conservée.
        let p = d.search_users_page(&c, &s(UserState::Any, "OU=Utilisateurs,DC=example,DC=local", ""), 2, 1).unwrap();
        assert_eq!((p.items.len(), p.total, p.page, p.pages()), (1, 2, 2, 2));
        // OU hors domaine : refusée.
        assert!(d.search_users_page(&c, &s(UserState::Any, "OU=X,DC=autre,DC=org", ""), 1, 50).is_err());
    }

    #[test]
    fn group_computer_and_ou_writes() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let ou = format!("OU=Projets,{}", c.base_dn);
        assert_eq!(d.create_ou(&c, "Projets", "", &c.base_dn).unwrap(), ou);
        let g = d.create_group(&c, &NewGroup { name: "Projet X".into(), ..Default::default() }, &ou).unwrap();
        assert!(d.create_group(&c, &NewGroup { name: "projet x".into(), ..Default::default() }, &ou).is_err());
        assert!(d.delete_ou(&c, &ou).is_err(), "OU non vide");
        d.delete_group(&c, &g).unwrap();
        d.delete_ou(&c, &ou).unwrap();
        let admins = format!("CN=Domain Admins,CN=Users,{}", c.base_dn);
        assert!(d.delete_group(&c, &admins).is_err());
        let pc = format!("CN=POSTE-PC01,OU=Postes,{}", c.base_dn);
        d.set_computer_enabled(&c, &pc, false).unwrap();
        assert!(!d.list_computers(&c, 10).unwrap().iter().find(|x| x.dn == pc).unwrap().enabled);
        let target = format!("OU=Anciens,{}", c.base_dn);
        d.move_computer(&c, &pc, &target).unwrap();
        let moved = format!("CN=POSTE-PC01,{target}");
        d.delete_computer(&c, &moved).unwrap();
        assert!(d.list_computers(&c, 10).unwrap().iter().all(|x| x.name != "POSTE-PC01"));
        assert_eq!(d.password_policy(&c).unwrap().lockout_threshold, 5);
    }

    #[test]
    fn disconnect_is_recorded() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        d.disconnect(&c.id);
        assert_eq!(d.disconnected_ids(), vec![c.id.clone()]);
    }

    #[test]
    fn ou_gpo_and_unlock_flow() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        assert_eq!(d.list_ous(&c, 10).unwrap().len(), 3);
        let gpos = d.list_gpos(&c, 10).unwrap();
        assert_eq!(gpos.len(), 2);
        assert!(gpos.iter().any(|g| g.flags == 3));
        assert_eq!(d.list_locked_users(&c, 10).unwrap().len(), 1);
        d.unlock_user(&c, "CN=Marie Martin,OU=Utilisateurs,DC=example,DC=local").unwrap();
        assert!(d.list_locked_users(&c, 10).unwrap().is_empty());
    }

    #[test]
    fn laps_inventory_never_exposes_passwords() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let rows = d.list_laps(&c, 10).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| r.has_password));
    }

    #[test]
    fn security_snapshot_returns_actionable_findings() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let s = d.security_snapshot(&c).unwrap();
        assert!(s.score < 100);
        assert!(s.findings.iter().any(|f| !f.action.is_empty()));
    }

    #[test]
    fn gpo_detail_exposes_path_links_and_state() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let det = d.get_gpo(&c, "31b2f340-016d-11d2-945f-00c04fb984f9").unwrap().unwrap();
        assert!(det.file_sys_path.contains("SysVol"));
        assert!(det.user_config_enabled && det.computer_config_enabled);
        // Liens : le domaine (imposé) et une OU désactivée, avec le type de conteneur.
        assert_eq!(det.links.len(), 2);
        assert!(det.links.iter().any(|l| l.applies_to == "domain" && l.enforced && l.enabled));
        assert!(det.links.iter().any(|l| l.applies_to == "ou" && !l.enabled));
        // GPO désactivée (flags = 3) : les deux configurations sont éteintes, aucun lien.
        let off = d.get_gpo(&c, MOCK_GPO2).unwrap().unwrap();
        assert_eq!(off.gpo.status, "Désactivée");
        assert!(!off.user_config_enabled && !off.computer_config_enabled && off.links.is_empty());
        assert!(d.get_gpo(&c, "invalide").is_err());
    }

    #[test]
    fn upn_comparison_between_ad_and_graph() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let ad = d.list_upns(&c, 10).unwrap();
        assert!(ad.upns.iter().any(|u| u.starts_with("jdupont@")));
        assert!(!ad.truncated);
        let graph = vec!["jdupont@example.local".to_string(), "orphelin@example.local".to_string()];
        let diff = crate::m365::compare_upns(&ad.upns, &graph);
        assert!(diff.only_graph.iter().any(|u| u == "orphelin@example.local"));
        assert!(diff.common >= 1);
    }

    #[test]
    fn account_alerts_lists_each_category() {
        let d = MockDirectory::default();
        let c = ctx(&d);
        let a = d.account_alerts(&c, 14, 50).unwrap();
        assert!(a.disabled.iter().any(|s| s == "mmartin") || a.locked.iter().any(|s| s == "mmartin"));
    }
}
