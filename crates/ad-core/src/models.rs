//! Types métier partagés entre le noyau, le serveur web et les clients API.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub dn: String,
    pub sam_account_name: String,
    pub display_name: String,
    pub email: String,
    pub enabled: bool,
    pub locked: bool,
    pub password_never_expires: bool,
    pub last_logon: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Group {
    pub dn: String,
    pub name: String,
    pub description: String,
    pub member_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Computer {
    pub dn: String,
    pub name: String,
    pub enabled: bool,
    pub os: String,
    pub last_logon: Option<String>,
    /// Contrôleur de domaine (RW ou RODC) d'après `userAccountControl`, même règle que le garde-fou d'écriture.
    #[serde(default)]
    pub is_dc: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeletedObject {
    pub name: String,
    pub dn: String,
    pub kind: String,
    pub deleted_at: Option<String>,
    pub parent: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub path: String,
    pub remark: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LapsEntry {
    pub computer: String,
    /// Source du mot de passe : `legacy` (ms-Mcs-AdmPwd), `windows` (msLAPS-Password)
    /// ou `encrypted` (msLAPS-EncryptedPassword, norme V2). Jamais le secret lui-même.
    pub kind: String,
    pub has_password: bool,
    pub expires: Option<String>,
    /// `whenChanged` du compte ordinateur : dernier réglage connu du mot de passe.
    pub last_password_set: Option<String>,
    /// Présence d'une GPO LAPS (CN=Policies) pour le domaine du contexte.
    pub gpo_present: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrganizationalUnit {
    pub dn: String,
    pub name: String,
    pub description: String,
    /// gPOptions bit 0 : héritage des stratégies bloqué.
    #[serde(default)]
    pub block_inheritance: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gpo {
    pub dn: String,
    pub name: String,
    pub guid: String,
    pub flags: i32,
    pub status: String,
    pub modified: Option<String>,
    /// `versionNumber` de la config utilisateur (gPCExtensionAttribute).
    pub user_version: Option<String>,
    /// `versionNumber` de la config ordinateur (gPCMachineExtensionNames côté version).
    pub computer_version: Option<String>,
    /// Filtre WMI `gPCWQLFilter` (vide si absent).
    pub wmi_filter: String,
    /// SID autorisés (`nTSecurityDescriptor`) ; vide si absent.
    pub allow_sids: Vec<String>,
    /// SID refusés (`nTSecurityDescriptor`) ; vide si absent.
    pub deny_sids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "lowercase")]
pub enum HitKind {
    User,
    #[default]
    Group,
    Computer,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchHit {
    pub kind: HitKind,
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub domain: String,
}

/// Plafond de lecture d'une recherche paginée : au-delà, le résultat est marqué « tronqué ».
pub const MAX_SCAN: usize = 20_000;

/// Taille de page de l'interface (utilisateurs).
pub const PER_PAGE: usize = 50;

/// Page de résultats : `total` est exact sauf si `truncated` (alors minorant, plafonné à `MAX_SCAN`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub truncated: bool,
    pub page: usize,
    pub per_page: usize,
}

impl<T> Page<T> {
    pub fn pages(&self) -> usize {
        self.total.div_ceil(self.per_page.max(1)).max(1)
    }
}

/// Fenêtre `[début, fin)` d'une page (1-indexée) ; `page`/`per_page` sont bornés.
pub fn page_window(page: usize, per_page: usize) -> (usize, usize, usize, usize) {
    let page = page.max(1);
    let per_page = per_page.clamp(1, 200);
    let start = (page - 1).saturating_mul(per_page);
    (page, per_page, start, start.saturating_add(per_page))
}

/// Nature d'objet pour les compteurs du tableau de bord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    User,
    Group,
    Computer,
}

/// Compteur exact, ou minorant si `truncated`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Count {
    pub total: usize,
    pub truncated: bool,
}

impl Count {
    pub fn label(&self) -> String {
        if self.truncated { format!("plus de {} (tronqué)", self.total) } else { self.total.to_string() }
    }
}

/// Filtre d'état de la recherche avancée de comptes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UserState {
    #[default]
    Any,
    Locked,
    Disabled,
}

impl UserState {
    /// Valeur de formulaire ; toute valeur inconnue donne `Any` (pas de filtre).
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "locked" => UserState::Locked,
            "disabled" => UserState::Disabled,
            _ => UserState::Any,
        }
    }

    pub fn as_param(self) -> &'static str {
        match self {
            UserState::Any => "",
            UserState::Locked => "locked",
            UserState::Disabled => "disabled",
        }
    }
}

/// Critères de la recherche avancée de comptes (texte libre, état, OU, groupe).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserSearch {
    pub text: String,
    pub state: UserState,
    /// DN d'une OU (ou conteneur) : la recherche est limitée à ce sous-arbre.
    pub ou: String,
    /// DN ou nom (CN) d'un groupe : seuls ses membres directs sont retournés.
    pub group: String,
}

impl UserSearch {
    /// Vrai si seul le texte libre est renseigné (chemin historique `list_users_page`).
    pub fn is_text_only(&self) -> bool {
        self.state == UserState::Any && self.ou.trim().is_empty() && self.group.trim().is_empty()
    }
}

/// CN (majuscules) du premier RDN d'un DN de groupe ; accepte aussi un simple nom sans `CN=`.
/// Les virgules échappées (`\,`) ne coupent pas le RDN.
pub fn group_cn(dn: &str) -> String {
    let b = dn.as_bytes();
    let mut end = b.len();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' { i += 2; continue; }
        if b[i] == b',' { end = i; break; }
        i += 1;
    }
    let rdn = dn[..end.min(dn.len())].trim();
    let value = match rdn.split_once('=') {
        Some((k, v)) if k.trim().eq_ignore_ascii_case("cn") => v,
        Some(_) => return String::new(),
        None => rdn,
    };
    value.trim().to_uppercase()
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Operator,
    #[default]
    ReadOnly,
}

impl Role {
    /// Rôle déduit du CN **exact** de chaque groupe (pas de sous-chaîne, pas d'OU).
    /// Les groupes imbriqués ne sont pas résolus : échec fermé (rôle sous-évalué).
    pub fn from_groups(groups: &[String]) -> Self {
        const ADMIN_CNS: [&str; 10] = [
            "DOMAIN ADMINS", "ADMINISTRATEURS DU DOMAINE", "ADMINISTRATEURS DE L'ENTREPRISE",
            "ENTERPRISE ADMINS", "ADMINS DU DOMAINE", "ADMINISTRATEURS DU SCHEMA",
            "ADMINISTRATEURS DU SCHÉMA", "SCHEMA ADMINS", "ADMINISTRATEURS", "ADMINISTRATORS",
        ];
        const OPERATOR_CNS: [&str; 7] = [
            "SERVER OPERATORS", "OPERATEURS SERVEUR", "OPÉRATEURS SERVEUR",
            "OPERATEURS DE SERVEUR", "OPÉRATEURS DE SERVEUR", "IT SUPPORT", "HELPDESK",
        ];
        let cns: Vec<String> = groups.iter().map(|g| group_cn(g)).collect();
        if cns.iter().any(|c| ADMIN_CNS.contains(&c.as_str())) {
            Role::Admin
        } else if cns.iter().any(|c| OPERATOR_CNS.contains(&c.as_str())) {
            Role::Operator
        } else {
            Role::ReadOnly
        }
    }
    pub fn can_write(self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    /// Autorisation d'une permission pour ce rôle (refus par défaut pour tout rôle inférieur).
    pub fn allows(self, perm: Permission) -> bool {
        match perm.min_role() {
            Role::ReadOnly => true,
            Role::Operator => matches!(self, Role::Admin | Role::Operator),
            Role::Admin => self == Role::Admin,
        }
    }
}

/// Titulaire d'un rôle FSMO (maître d'opérations).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsmoRole {
    pub role: String,
    pub server: String,
    pub site: String,
    /// Rôle non lu (droits, attribut absent) : jamais présenté comme connu.
    pub error: Option<String>,
}

/// Permissions applicatives, chacune rattachée à un rôle minimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Pages HTML d'annuaire (utilisateurs, groupes, ordinateurs, OU, GPO, corbeille, partages, recherche).
    DirectoryRead,
    /// Écritures (désactivation, départ, déverrouillage, restauration).
    DirectoryWrite,
    /// API JSON `/api/v1/*` hors données sensibles.
    ApiRead,
    ViewAudit,
    ViewSecurity,
    ViewM365,
    ViewReports,
    /// `/api/v1/deleted`.
    ApiDeleted,
    /// `/api/v1/shares`.
    ApiShares,
    /// LAPS (page et API).
    ViewLaps,
    /// Inventaire BitLocker (clés de récupération masquées).
    ViewBitlocker,
    /// F9 : partages déclarés dans l'annuaire (page et API `/api/v1/shares/domain`).
    DomainShares,
    /// Suppressions (comptes, groupes, ordinateurs, OU) : réservées Admin, récupérables via la corbeille AD.
    DirectoryDelete,
    /// Création/suppression d'unités d'organisation (structure de l'annuaire) : Admin.
    ManageOu,
    /// Journal des changements (photos du domaine, comparaison) : Admin.
    ViewHistory,
    /// Annulation d'un changement depuis le journal : Admin.
    RevertChanges,
    /// Mise à jour du binaire (téléchargement vérifié, installation, retour arrière) : Admin.
    ManageUpdates,
    /// Liens, état et héritage des GPO : Admin.
    ManageGpo,
    /// Corrections proposées par l'audit de sécurité : Admin.
    FixSecurity,
    /// Ajout et retrait de licences Microsoft 365 depuis la fiche d'un compte : Operator.
    ManageLicenses,
}

impl Permission {
    pub const ALL: [Permission; 20] = [
        Permission::DirectoryRead, Permission::DirectoryWrite, Permission::ApiRead, Permission::DomainShares,
        Permission::ViewAudit, Permission::ViewSecurity, Permission::ViewM365, Permission::ViewReports,
        Permission::ApiDeleted, Permission::ApiShares, Permission::ViewLaps, Permission::ViewBitlocker,
        Permission::DirectoryDelete, Permission::ManageOu, Permission::ViewHistory, Permission::RevertChanges,
        Permission::ManageUpdates, Permission::ManageGpo, Permission::FixSecurity, Permission::ManageLicenses,
    ];

    /// Libellé affiché dans la matrice des droits.
    pub fn label(self) -> &'static str {
        match self {
            Permission::DirectoryRead => "Consulter l'annuaire (comptes, groupes, ordinateurs, OU, GPO, corbeille)",
            Permission::DirectoryWrite => "Gérer les comptes (créer, modifier, désactiver, déverrouiller, mot de passe, départ)",
            Permission::ApiRead => "API JSON de lecture",
            Permission::DomainShares => "Partages publiés dans l'annuaire",
            Permission::ViewAudit => "Journal d'audit",
            Permission::ViewSecurity => "Sécurité, diagnostic, journal du service",
            Permission::ViewM365 => "Microsoft 365",
            Permission::ViewReports => "Exports et audit des mots de passe",
            Permission::ApiDeleted => "API : objets supprimés",
            Permission::ApiShares => "API : partages du serveur",
            Permission::ViewLaps => "Mots de passe LAPS",
            Permission::ViewBitlocker => "Clés BitLocker",
            Permission::DirectoryDelete => "Supprimer des objets",
            Permission::ManageOu => "Créer et supprimer des OU",
            Permission::ViewHistory => "Journal des changements",
            Permission::RevertChanges => "Annuler un changement",
            Permission::ManageUpdates => "Mettre à jour AD Web, régler les rôles",
            Permission::ManageGpo => "Gérer et sauvegarder les GPO",
            Permission::FixSecurity => "Corrections de l'audit de sécurité",
            Permission::ManageLicenses => "Attribuer et retirer les licences Microsoft 365",
        }
    }

    pub fn min_role(self) -> Role {
        match self {
            Permission::DirectoryRead => Role::ReadOnly,
            Permission::DirectoryWrite | Permission::ApiRead | Permission::DomainShares | Permission::ManageLicenses => Role::Operator,
            Permission::ViewAudit | Permission::ViewSecurity | Permission::ViewM365
            | Permission::ViewReports | Permission::ApiDeleted | Permission::ApiShares
            | Permission::ViewLaps | Permission::ViewBitlocker | Permission::DirectoryDelete | Permission::ManageOu
            | Permission::ViewHistory | Permission::RevertChanges | Permission::ManageUpdates | Permission::ManageGpo | Permission::FixSecurity => Role::Admin,
        }
    }
}

/// Connexion à un domaine, opaque pour le serveur web : le mot de passe n'est
/// jamais sérialisé ni journalisé.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthContext {
    pub id: String,
    pub server: String,
    pub port: u16,
    pub ssl: bool,
    pub start_tls: bool,
    pub base_dn: String,
    pub bind_dn: String,
    pub domain: String,
    pub username: String,
    pub role: Role,
    pub groups: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub title: String,
    pub severity: Severity,
    pub why: String,
    pub action: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecuritySnapshot {
    pub score: u8,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseUsage {
    pub sku: String,
    pub assigned: usize,
    pub purchased: usize,
    pub available: isize,
    pub wasted: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedMailbox {
    pub address: String,
    pub members: Vec<String>,
}

/// Un groupe est privilégié (réservé aux Admin) s'il porte adminCount=1 ou si son CN
/// donne un rôle applicatif (Admin/Operator) : empêche l'auto-promotion d'un Operator.
pub fn group_is_privileged(dn_or_name: &str, admin_count: bool) -> bool {
    admin_count || Role::from_groups(&[dn_or_name.to_string()]) != Role::ReadOnly
}

/// Détail d'un groupe : membres directs (DN), tronqués à la limite demandée.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupDetail {
    pub dn: String,
    pub name: String,
    pub description: String,
    pub members: Vec<String>,
    pub privileged: bool,
    pub truncated: bool,
    /// Groupes dont ce groupe est membre (`memberOf`).
    #[serde(default)]
    pub member_of: Vec<String>,
    /// Membres directs qui sont eux-mêmes des groupes (imbrication).
    #[serde(default)]
    pub nested_groups: Vec<String>,
}

/// Champs d'un nouveau compte (validés par `validate_new_user`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewUser {
    pub sam: String,
    pub given_name: String,
    pub surname: String,
    pub display_name: String,
    pub email: String,
    /// Attributs issus d'un modèle de création (vides = non posés).
    pub department: String,
    pub title: String,
    pub description: String,
    /// Domaine de l'UPN (`identifiant@domaine`) ; vide = domaine DNS de l'annuaire.
    pub upn_suffix: String,
}

/// Édition des attributs principaux ; une valeur vide = attribut inchangé (jamais d'effacement).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserEdit {
    pub display_name: String,
    pub given_name: String,
    pub surname: String,
    pub email: String,
}

fn clean_text(label: &str, v: &str, max: usize) -> Result<String, String> {
    let v = v.trim();
    if v.chars().count() > max { return Err(format!("{label} trop long (max {max})")); }
    if v.chars().any(char::is_control) { return Err(format!("{label} : caractères de contrôle interdits")); }
    Ok(v.to_string())
}

fn clean_email(v: &str) -> Result<String, String> {
    let v = clean_text("e-mail", v, 254)?;
    if v.is_empty() { return Ok(v); }
    let shape = v.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.')
        && !d.starts_with('.') && !d.ends_with('.') && !d.contains('@'));
    let clean = !v.contains(char::is_whitespace) && !v.contains(['(', ')', '*', '\\', ',', '"', '<', '>']);
    if shape && clean { Ok(v) } else { Err("e-mail invalide".into()) }
}

/// sAMAccountName : 1 à 20 caractères parmi `[A-Za-z0-9._-]`, sans point final.
pub fn validate_sam(sam: &str) -> Result<String, String> {
    let s = sam.trim();
    if s.is_empty() || s.chars().count() > 20 { return Err("identifiant : 1 à 20 caractères".into()); }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) || s.ends_with('.') {
        return Err("identifiant : lettres, chiffres, point, tiret et souligné uniquement".into());
    }
    Ok(s.to_string())
}

/// Renommage d'un compte : noms, nom de l'objet (CN) et, en option, identifiant de connexion et e-mail.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRename {
    pub given_name: String,
    pub surname: String,
    pub display_name: String,
    /// Nouveau sAMAccountName ; vide = inchangé.
    pub sam: String,
    /// Nouvel UPN complet (`login@domaine`) ; vide = inchangé.
    pub upn: String,
    /// Nouvelle adresse e-mail ; vide = inchangée.
    pub email: String,
}

/// Contrôle d'un renommage : noms nettoyés, nom affiché déduit si vide, identifiant, UPN et e-mail validés.
pub fn validate_user_rename(mut r: UserRename) -> Result<UserRename, String> {
    r.given_name = clean_text("prénom", &r.given_name, 64)?;
    r.surname = clean_text("nom", &r.surname, 64)?;
    r.display_name = clean_text("nom affiché", &r.display_name, 64)?;
    if r.display_name.is_empty() { r.display_name = format!("{} {}", r.given_name, r.surname).trim().to_string(); }
    if r.display_name.is_empty() { return Err("nom affiché, prénom ou nom requis".into()); }
    if !r.sam.trim().is_empty() { r.sam = validate_sam(&r.sam)?; } else { r.sam.clear(); }
    r.upn = r.upn.trim().to_string();
    if !r.upn.is_empty() {
        let ok = r.upn.split_once('@').is_some_and(|(l, d)| validate_sam(l).is_ok() && crate::naming::valid_suffix(d));
        if !ok { return Err("identifiant de connexion (UPN) invalide : forme identifiant@domaine".into()); }
    }
    r.email = clean_email(&r.email)?;
    Ok(r)
}

pub fn validate_new_user(mut u: NewUser) -> Result<NewUser, String> {
    u.sam = validate_sam(&u.sam)?;
    u.given_name = clean_text("prénom", &u.given_name, 64)?;
    u.surname = clean_text("nom", &u.surname, 64)?;
    u.display_name = clean_text("nom affiché", &u.display_name, 64)?;
    if u.display_name.is_empty() {
        u.display_name = format!("{} {}", u.given_name, u.surname).trim().to_string();
    }
    if u.display_name.is_empty() { return Err("nom affiché, prénom ou nom requis".into()); }
    u.email = clean_email(&u.email)?;
    u.department = clean_text("service", &u.department, 64)?;
    u.title = clean_text("fonction", &u.title, 64)?;
    u.description = clean_text("description", &u.description, 256)?;
    Ok(u)
}

/// Étendue d'un nouveau groupe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupScope { #[default] Global, DomainLocal, Universal }

impl GroupScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "global" => Some(Self::Global),
            "domainlocal" | "local" => Some(Self::DomainLocal),
            "universal" => Some(Self::Universal),
            _ => None,
        }
    }
}

/// Nouveau groupe (validé par `validate_new_group`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewGroup {
    pub name: String,
    pub description: String,
    pub scope: GroupScope,
    /// `true` = groupe de sécurité, `false` = liste de distribution.
    pub security: bool,
}

impl NewGroup {
    /// Valeur AD `groupType` (entier signé 32 bits, bit 0x80000000 = sécurité).
    pub fn group_type(&self) -> i32 {
        let scope: u32 = match self.scope { GroupScope::Global => 2, GroupScope::DomainLocal => 4, GroupScope::Universal => 8 };
        (if self.security { scope | 0x8000_0000 } else { scope }) as i32
    }
}

/// Nom d'objet saisi (groupe, OU) : 1 à 64 caractères, sans contrôle ni caractères interdits par AD
/// pour `sAMAccountName` (`"[]:;|=+*?<>/\,`), sans point final.
pub fn validate_object_name(label: &str, raw: &str) -> Result<String, String> {
    let v = clean_text(label, raw, 64)?;
    if v.is_empty() { return Err(format!("{label} requis")); }
    if v.contains(['"', '[', ']', ':', ';', '|', '=', '+', '*', '?', '<', '>', '/', '\\', ',', '@', '#'])
        || v.ends_with('.') || v.starts_with(' ') {
        return Err(format!("{label} : caractères interdits"));
    }
    Ok(v)
}

pub fn validate_new_group(mut g: NewGroup) -> Result<NewGroup, String> {
    g.name = validate_object_name("nom du groupe", &g.name)?;
    if g.name.chars().count() > 63 { return Err("nom du groupe trop long (max 63)".into()); }
    g.description = clean_text("description", &g.description, 256)?;
    Ok(g)
}

/// Stratégie de mot de passe et de verrouillage du domaine (objet racine), en lecture seule.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub min_length: u32,
    pub history: u32,
    /// `None` = n'expire jamais.
    pub max_age_days: Option<u64>,
    pub min_age_days: u64,
    pub complexity: bool,
    pub reversible: bool,
    /// 0 = jamais de verrouillage.
    pub lockout_threshold: u32,
    /// `None` = jusqu'au déverrouillage par un administrateur.
    pub lockout_duration_min: Option<u64>,
    pub lockout_window_min: u64,
    /// Stratégies affinées (PSO) lisibles : (nom, précédence, longueur minimale).
    pub fine_grained: Vec<(String, u32, u32)>,
}

impl PasswordPolicy {
    /// Intervalle AD (négatif, en centaines de nanosecondes) → minutes ; `None` si « jamais »
    /// (0 ou `i64::MIN`) ou illisible.
    pub fn interval_minutes(raw: &str) -> Option<u64> {
        let v: i64 = raw.trim().parse().ok()?;
        if v == i64::MIN || v == 0 { return None; }
        Some(v.unsigned_abs() / 600_000_000)
    }

    /// Constats lisibles par un technicien (écarts aux recommandations ANSSI/CIS courantes).
    pub fn findings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.min_length < 12 { out.push(format!("Longueur minimale {} < 12 caractères recommandés.", self.min_length)); }
        if !self.complexity { out.push("Complexité désactivée.".into()); }
        if self.reversible { out.push("Chiffrement réversible activé : mots de passe récupérables en clair.".into()); }
        if self.history < 10 { out.push(format!("Historique {} < 10 mots de passe.", self.history)); }
        if self.lockout_threshold == 0 { out.push("Aucun seuil de verrouillage : attaques par force brute non freinées.".into()); }
        else if self.lockout_threshold > 10 { out.push(format!("Seuil de verrouillage élevé ({}).", self.lockout_threshold)); }
        out
    }
}

pub fn validate_user_edit(mut e: UserEdit) -> Result<UserEdit, String> {
    e.display_name = clean_text("nom affiché", &e.display_name, 64)?;
    e.given_name = clean_text("prénom", &e.given_name, 64)?;
    e.surname = clean_text("nom", &e.surname, 64)?;
    e.email = clean_email(&e.email)?;
    if e.display_name.is_empty() && e.given_name.is_empty() && e.surname.is_empty() && e.email.is_empty() {
        return Err("aucune modification".into());
    }
    Ok(e)
}

/// Lien de GPO (attribut gPLink d'un conteneur). `applies_to` précise le type de conteneur
/// qui porte le lien (`domain`, `ou` ou `site`), en lecture seule.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpoLink {
    pub target_dn: String,
    pub enabled: bool,
    pub enforced: bool,
    pub applies_to: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GpoDetail {
    pub gpo: Gpo,
    pub file_sys_path: String,
    pub links: Vec<GpoLink>,
    pub user_config_enabled: bool,
    pub computer_config_enabled: bool,
}

/// GUID de GPO normalisé `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (majuscules), accolades facultatives.
pub fn normalize_guid(raw: &str) -> Option<String> {
    let t = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if parts.len() != 5 || parts.iter().zip(lens).any(|(p, l)| p.len() != l || !p.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    Some(format!("{{{}}}", t.to_ascii_uppercase()))
}

/// Analyse d'un gPLink `[LDAP://cn={guid},cn=policies,...;opts]` : renvoie `(activé, imposé)` du lien
/// vers `guid` (options : bit0 = désactivé, bit1 = imposé), `None` si ce GPO n'est pas lié.
pub fn parse_gplink(gplink: &str, guid: &str) -> Option<(bool, bool)> {
    let want = guid.to_ascii_lowercase();
    for chunk in gplink.split('[').filter(|c| !c.is_empty()) {
        let chunk = chunk.trim_end_matches(']');
        let Some((uri, opts)) = chunk.rsplit_once(';') else { continue };
        let uri = uri.to_ascii_lowercase();
        let Some(rest) = uri.strip_prefix("ldap://") else { continue };
        let first = rest.split(',').next().unwrap_or("");
        if first.strip_prefix("cn=").is_some_and(|g| g == want) {
            let o: u32 = opts.trim().parse().unwrap_or(0);
            return Some((o & 1 == 0, o & 2 != 0));
        }
    }
    None
}

/// Clé de récupération BitLocker : jamais en clair, seul le dernier bloc est visible.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BitlockerKey {
    pub computer: String,
    pub recovery_guid: String,
    pub created: Option<String>,
    pub key_masked: String,
}

/// `123456-234567-...-999999` -> `******-******-...-999999` (dernier bloc seul conservé).
pub fn mask_recovery_key(key: &str) -> String {
    let key = key.trim();
    let parts: Vec<&str> = key.split('-').collect();
    if parts.len() < 2 { return "******".into(); }
    let last = parts[parts.len() - 1];
    let shown = if last.len() == 6 && last.chars().all(|c| c.is_ascii_digit()) { last } else { "******" };
    let mut out: Vec<&str> = parts[..parts.len() - 1].iter().map(|_| "******").collect();
    out.push(shown);
    out.join("-")
}

/// Alertes de comptes (lecture seule) : sAMAccountName de chaque catégorie.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountAlerts {
    pub disabled: Vec<String>,
    pub locked: Vec<String>,
    pub expiring: Vec<String>,
}

impl AccountAlerts {
    pub fn summary(&self) -> String {
        format!("désactivés={} verrouillés={} expirations_proches={}",
            self.disabled.len(), self.locked.len(), self.expiring.len())
    }
}

/// FILETIME (intervalles de 100 ns depuis 1601) -> secondes Unix ; `None` si 0 ou « jamais ».
pub fn filetime_to_unix(ft: i64) -> Option<i64> {
    if ft <= 0 || ft == i64::MAX { return None; }
    Some(ft / 10_000_000 - 11_644_473_600)
}

/// Date AD (FILETIME : centaines de ns depuis 1601, en texte) -> `AAAA-MM-JJTHH:MM:SSZ`.
/// `None` pour 0, « jamais » (`i64::MAX`) ou une valeur illisible. Une date déjà ISO est rendue telle quelle.
pub fn filetime_to_iso(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() { return None; }
    if t.contains('-') && t.contains('T') { return Some(t.to_string()); }
    let v: i64 = t.parse().ok()?;
    if v <= 0 || v == i64::MAX { return None; }
    let secs = v / 10_000_000 - 11_644_473_600;
    chrono::DateTime::from_timestamp(secs, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Date LDAP `GeneralizedTime` (`20240115103000.0Z`) en ISO 8601 ; `None` si illisible.
pub fn generalized_to_iso(raw: &str) -> Option<String> {
    let t = raw.trim();
    let d = t.get(..14)?;
    if !d.chars().all(|c| c.is_ascii_digit()) { return None; }
    Some(format!("{}-{}-{}T{}:{}:{}Z", &d[..4], &d[4..6], &d[6..8], &d[8..10], &d[10..12], &d[12..14]))
}

/// Fiche détaillée d'un compte (porté de `/users/<dn>/overview`) : attributs absents = vides.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserProfile {
    pub upn: String,
    pub given_name: String,
    pub surname: String,
    pub created: Option<String>,
    pub changed: Option<String>,
    /// Dernier changement de mot de passe ; `None` avec `must_change` = à changer à la prochaine connexion.
    pub pwd_last_set: Option<String>,
    pub must_change: bool,
    /// Expiration calculée par AD (`msDS-UserPasswordExpiryTimeComputed`) ; `None` = n'expire pas ou inconnu.
    pub pwd_expires: Option<String>,
    /// Expiration du compte (`accountExpires`) ; `None` = jamais.
    pub account_expires: Option<String>,
    pub logon_count: u32,
    pub bad_pwd_count: u32,
    pub last_bad_pwd: Option<String>,
    pub description: String,
    pub department: String,
    pub title: String,
    pub company: String,
    pub manager: String,
    pub phone: String,
    pub mobile: String,
    pub office: String,
    pub employee_id: String,
    pub home_directory: String,
    pub home_drive: String,
    pub script_path: String,
    pub profile_path: String,
}

/// Statistiques de comptes du tableau de bord (comptes personnes, groupes, ordinateurs, OU).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountStats {
    pub users_total: usize,
    pub users_enabled: usize,
    pub users_disabled: usize,
    pub users_locked: usize,
    /// Comptes actifs dont la date d'expiration tombe dans les 30 jours.
    pub users_expiring: usize,
    /// Comptes actifs sans connexion depuis 90 jours (lastLogonTimestamp, précision ~14 j).
    pub users_inactive: usize,
    pub users_never_logged: usize,
    pub users_pwd_never_expires: usize,
    /// Comptes personnes protégés (adminCount=1).
    pub users_privileged: usize,
    pub groups_total: usize,
    /// Groupes sans membre direct (hors objets système ; l'appartenance par groupe principal n'est pas comptée).
    pub groups_empty: usize,
    pub computers_total: usize,
    pub computers_inactive: usize,
    pub ous_total: usize,
    /// Au moins un compteur a atteint la limite de lecture.
    pub truncated: bool,
}

/// Rapports de comptes (listes cliquables du tableau de bord), avec export CSV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportKind { Expiring, Inactive, NeverLogged, PwdNeverExpires, Privileged, Disabled, Locked, InactiveComputers }

impl ReportKind {
    pub const ALL: [ReportKind; 8] = [ReportKind::Expiring, ReportKind::Inactive, ReportKind::NeverLogged, ReportKind::PwdNeverExpires,
        ReportKind::Privileged, ReportKind::Disabled, ReportKind::Locked, ReportKind::InactiveComputers];

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.slug() == raw.trim())
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Expiring => "expiring", Self::Inactive => "inactive", Self::NeverLogged => "never-logged",
            Self::PwdNeverExpires => "pwd-never-expires", Self::Privileged => "privileged", Self::Disabled => "disabled",
            Self::Locked => "locked", Self::InactiveComputers => "inactive-computers",
        }
    }

    pub fn title(self, days: u32) -> String {
        match self {
            Self::Expiring => format!("Comptes expirant sous {days} jours"),
            Self::Inactive => format!("Comptes actifs sans connexion depuis {days} jours"),
            Self::NeverLogged => "Comptes actifs jamais connectés".into(),
            Self::PwdNeverExpires => "Comptes dont le mot de passe n'expire jamais".into(),
            Self::Privileged => "Comptes privilégiés (adminCount=1)".into(),
            Self::Disabled => "Comptes désactivés".into(),
            Self::Locked => "Comptes verrouillés".into(),
            Self::InactiveComputers => format!("Ordinateurs sans connexion depuis {days} jours"),
        }
    }

    /// Le paramètre « jours » a-t-il un sens pour ce rapport ?
    pub fn uses_days(self) -> bool { matches!(self, Self::Expiring | Self::Inactive | Self::InactiveComputers) }

    /// Conseil affiché sous le rapport.
    pub fn advice(self) -> &'static str {
        match self {
            Self::Expiring => "Prolonger les contrats concernés ou préparer les départs.",
            Self::Inactive => "Désactiver les comptes qui ne sont plus utilisés : ils restent des portes d'entrée.",
            Self::NeverLogged => "Comptes créés mais jamais utilisés : vérifier qu'ils sont toujours nécessaires.",
            Self::PwdNeverExpires => "Réserver cette option aux comptes de service, idéalement remplacés par des gMSA.",
            Self::Privileged => "Limiter au strict nécessaire ; adminCount reste à 1 après un retrait de groupe privilégié.",
            Self::Disabled => "Supprimer les comptes désactivés depuis longtemps (restaurables depuis la corbeille AD).",
            Self::Locked => "Déverrouiller depuis la page Comptes verrouillés après vérification avec l'utilisateur.",
            Self::InactiveComputers => "Désactiver puis supprimer les postes disparus du parc.",
        }
    }
}

/// Ligne d'un rapport de comptes : dates déjà converties en ISO 8601.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRow {
    pub dn: String,
    pub sam_account_name: String,
    pub display_name: String,
    pub enabled: bool,
    pub last_logon: Option<String>,
    pub account_expires: Option<String>,
    pub pwd_last_set: Option<String>,
    /// Ordinateur plutôt que compte personne.
    #[serde(default)] pub computer: bool,
}

pub fn unix_to_filetime(secs: i64) -> i64 {
    (secs + 11_644_473_600) * 10_000_000
}

/// UPN des comptes AD (rapprochement avec Microsoft 365) ; `truncated` si la limite est atteinte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpnList {
    pub upns: Vec<String>,
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_user_validation() {
        let ok = |sam: &str| validate_new_user(NewUser { sam: sam.into(), given_name: "Anne".into(), surname: "Roy".into(), ..Default::default() });
        assert_eq!(ok("a.roy").unwrap().display_name, "Anne Roy");
        assert!(ok("").is_err() && ok("a b").is_err() && ok("a)(x").is_err() && ok(&"x".repeat(21)).is_err() && ok("abc.").is_err());
        let mail = |m: &str| validate_new_user(NewUser { sam: "x".into(), display_name: "X".into(), email: m.into(), ..Default::default() });
        assert!(mail("a@b.fr").is_ok() && mail("").is_ok());
        assert!(mail("a@b").is_err() && mail("a b@c.fr").is_err() && mail("a*@c.fr").is_err());
        assert!(validate_new_user(NewUser { sam: "x".into(), display_name: "A\nB".into(), ..Default::default() }).is_err());
        assert!(validate_user_edit(UserEdit::default()).is_err());
        assert!(validate_user_edit(UserEdit { email: "a@b.fr".into(), ..Default::default() }).is_ok());
    }

    #[test]
    fn privileged_groups_include_role_groups() {
        assert!(group_is_privileged("CN=Domain Admins,CN=Users,DC=a", false));
        assert!(group_is_privileged("Helpdesk", false));
        assert!(group_is_privileged("Compta", true));
        assert!(!group_is_privileged("CN=Compta,OU=G,DC=a", false));
    }

    #[test]
    fn guid_and_gplink_parsing() {
        assert_eq!(normalize_guid("31b2f340-016d-11d2-945f-00c04fb984f9").unwrap(), "{31B2F340-016D-11D2-945F-00C04FB984F9}");
        assert!(normalize_guid("A1B2C3D4").is_none() && normalize_guid("{*)(x}").is_none());
        let g = "{31B2F340-016D-11D2-945F-00C04FB984F9}";
        let l = "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=a;2][LDAP://cn={AAAAAAAA-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=a;1]";
        assert_eq!(parse_gplink(l, g), Some((true, true)));
        assert_eq!(parse_gplink(l, "{AAAAAAAA-016D-11D2-945F-00C04FB984F9}"), Some((false, false)));
        assert_eq!(parse_gplink(l, "{BBBBBBBB-016D-11D2-945F-00C04FB984F9}"), None);
    }

    #[test]
    fn rename_is_validated_and_display_name_deduced() {
        let r = validate_user_rename(UserRename { given_name: " Jeanne ".into(), surname: "Durand".into(), ..Default::default() }).unwrap();
        assert_eq!((r.display_name.as_str(), r.sam.as_str(), r.upn.as_str()), ("Jeanne Durand", "", ""));
        let ok = validate_user_rename(UserRename { given_name: "Jeanne".into(), surname: "Durand".into(), sam: "jdurand".into(),
            upn: "jdurand@example.fr".into(), email: "jeanne.durand@example.fr".into(), ..Default::default() }).unwrap();
        assert_eq!(ok.upn, "jdurand@example.fr");
        for bad in [UserRename { display_name: "x".into(), sam: "j durand".into(), ..Default::default() },
                    UserRename { display_name: "x".into(), upn: "jdurand".into(), ..Default::default() },
                    UserRename { display_name: "x".into(), upn: "j*@example.fr".into(), ..Default::default() },
                    UserRename { display_name: "x".into(), email: "pas-un-mail".into(), ..Default::default() },
                    UserRename::default()] {
            assert!(validate_user_rename(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn generalized_time_is_converted() {
        assert_eq!(generalized_to_iso("20240115103005.0Z").as_deref(), Some("2024-01-15T10:30:05Z"));
        assert_eq!(generalized_to_iso("2024"), None);
        assert_eq!(generalized_to_iso("2024011510300x.0Z"), None);
    }

    #[test]
    fn gpo_link_carries_container_kind() {
        let l = GpoLink { target_dn: "OU=Serveurs,DC=a".into(), enabled: true, enforced: false, applies_to: "ou".into() };
        assert_eq!(l.applies_to, "ou");
        let d = GpoLink { target_dn: "DC=a".into(), enabled: false, enforced: true, applies_to: "domain".into() };
        assert!(!d.enabled && d.enforced);
    }

    #[test]
    fn account_alerts_summary_counts_each_category() {
        let a = AccountAlerts { disabled: vec!["u1".into()], locked: vec!["u2".into(), "u3".into()], expiring: vec![] };
        let s = a.summary();
        assert!(s.contains("désactivés=1") && s.contains("verrouillés=2") && s.contains("expirations_proches=0"));
    }

    #[test]
    fn recovery_key_is_masked() {
        let m = mask_recovery_key("123456-234567-345678-456789-567891-678912-789123-891234");
        assert_eq!(m, "******-******-******-******-******-******-******-891234");
        assert!(!m.contains("123456"));
        assert_eq!(mask_recovery_key(""), "******");
        assert_eq!(mask_recovery_key("abc"), "******");
    }

    #[test]
    fn filetime_round_trip() {
        let t = 1_800_000_000;
        assert_eq!(filetime_to_unix(unix_to_filetime(t)), Some(t));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(filetime_to_unix(i64::MAX), None);
    }

    #[test]
    fn page_window_is_bounded_and_one_indexed() {
        assert_eq!(page_window(0, 50), (1, 50, 0, 50));
        assert_eq!(page_window(3, 50), (3, 50, 100, 150));
        assert_eq!(page_window(2, 0), (2, 1, 1, 2));
        assert_eq!(page_window(usize::MAX, 200).3, usize::MAX);
    }

    #[test]
    fn page_count_and_labels() {
        let p = Page::<u8> { items: vec![], total: 101, truncated: false, page: 1, per_page: 50 };
        assert_eq!(p.pages(), 3);
        let empty = Page::<u8> { items: vec![], total: 0, truncated: false, page: 1, per_page: 50 };
        assert_eq!(empty.pages(), 1);
        assert_eq!(Count { total: 42, truncated: false }.label(), "42");
        assert!(Count { total: 20_000, truncated: true }.label().contains("tronqué"));
    }

    #[test]
    fn role_mapping_matches_production_admin_groups() {
        assert_eq!(Role::from_groups(&["Administrateurs de l'entreprise".into()]), Role::Admin);
        assert_eq!(Role::from_groups(&["CN=Opérateurs de serveur,CN=Builtin,DC=x,DC=local".into()]), Role::Operator);
        assert_eq!(Role::from_groups(&["Domain Admins".into()]), Role::Admin);
        assert_eq!(Role::from_groups(&["Helpdesk".into()]), Role::Operator);
        assert_eq!(Role::from_groups(&["Utilisateurs du Domaine".into()]), Role::ReadOnly);
    }

    #[test]
    fn permissions_follow_role_hierarchy() {
        use Permission::*;
        for p in [DirectoryRead] {
            assert!(Role::ReadOnly.allows(p) && Role::Operator.allows(p) && Role::Admin.allows(p));
        }
        for p in [DirectoryWrite, ApiRead] {
            assert!(!Role::ReadOnly.allows(p) && Role::Operator.allows(p) && Role::Admin.allows(p));
        }
        for p in [ViewAudit, ViewSecurity, ViewM365, ViewReports, ApiDeleted, ApiShares, ViewLaps, ViewBitlocker] {
            assert!(!Role::ReadOnly.allows(p) && !Role::Operator.allows(p) && Role::Admin.allows(p));
        }
    }

    #[test]
    fn real_admin_groups_still_allow_everything() {
        let role = Role::from_groups(&["CN=Administrateurs de l'entreprise,CN=Users,DC=example,DC=local".into()]);
        assert!(role.allows(Permission::ViewAudit) && role.allows(Permission::ViewLaps) && role.can_write());
    }

    #[test]
    fn role_uses_exact_cn_of_full_dn() {
        let dn = |s: &str| vec![s.to_string()];
        assert_eq!(Role::from_groups(&dn("CN=Domain Admins,CN=Users,DC=example,DC=local")), Role::Admin);
        assert_eq!(Role::from_groups(&dn("CN=Helpdesk,OU=Groupes,DC=example,DC=local")), Role::Operator);
        assert_eq!(Role::from_groups(&dn("CN=Administrateurs du Schéma,CN=Users,DC=example,DC=local")), Role::Admin);
    }

    #[test]
    fn role_rejects_substring_and_ou_matches() {
        let dn = |s: &str| vec![s.to_string()];
        assert_eq!(Role::from_groups(&dn("CN=Helpdesk-Lecture,OU=Groupes,DC=example,DC=local")), Role::ReadOnly);
        assert_eq!(Role::from_groups(&dn("CN=Administrateurs-Hyper-V,OU=Groupes,DC=example,DC=local")), Role::ReadOnly);
        assert_eq!(Role::from_groups(&dn("CN=Compta,OU=Administrateurs-Locaux,DC=example,DC=local")), Role::ReadOnly);
        assert_eq!(Role::from_groups(&dn("CN=Domain Admins Delegues,DC=example,DC=local")), Role::ReadOnly);
    }
}

/// Autorité de certification d'entreprise publiée dans l'annuaire (`pKIEnrollmentService`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertAuthority {
    /// Nom de l'autorité (`cn`, ex. `EXAMPLE-DC01-CA`).
    pub name: String,
    /// Serveur qui l'héberge (`dNSHostName`).
    pub host: String,
    /// Modèles de certificats proposés (`certificateTemplates`).
    pub templates: Vec<String>,
}

impl CertAuthority {
    /// Chaîne `-config` attendue par `certreq` : `serveur\autorité`.
    pub fn config_string(&self) -> String { format!("{}\\{}", self.host, self.name) }
    pub fn offers(&self, template: &str) -> bool { self.templates.iter().any(|t| t.eq_ignore_ascii_case(template)) }
}

/// Domaine détecté sur le contrôleur configuré (RootDSE, lecture anonyme sans mot de passe).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainInfo {
    /// Nom DNS du domaine (ex. `example.local`), déduit de `defaultNamingContext`.
    pub dns_domain: String,
    /// DN racine du domaine (`defaultNamingContext`).
    pub base_dn: String,
    /// Nom DNS du contrôleur qui a répondu (`dnsHostName`).
    pub dc_host: String,
    /// Niveau fonctionnel du domaine (`domainFunctionality`), vide si absent.
    pub functional_level: String,
}

/// `DC=example,DC=local` → `example.local` (composants DC seulement, ordre conservé).
pub fn dns_from_base_dn(base_dn: &str) -> String {
    base_dn.split(',').filter_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        k.trim().eq_ignore_ascii_case("dc").then(|| v.trim().to_string())
    }).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(".")
}

#[cfg(test)]
mod domain_info_tests {
    use super::dns_from_base_dn;
    #[test]
    fn dns_from_base_dn_keeps_dc_components() {
        assert_eq!(dns_from_base_dn("DC=example,DC=local"), "example.local");
        assert_eq!(dns_from_base_dn("dc=Corp, dc=Example ,DC=fr"), "Corp.Example.fr");
        assert_eq!(dns_from_base_dn("OU=x,DC=a,DC=b"), "a.b");
        assert_eq!(dns_from_base_dn(""), "");
    }
}
