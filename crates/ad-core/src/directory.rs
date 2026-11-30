//! Abstraction de l'annuaire : l'implémentation LDAP réelle et le backend de
//! démonstration partagent exactement la même interface.

use crate::{
    models::{AccountAlerts, AuthContext, BitlockerKey, Computer, Count, DeletedObject, Gpo, GpoDetail, Group, GroupDetail, LapsEntry, NewGroup, NewUser, PasswordPolicy, ObjectKind, OrganizationalUnit, Page, SearchHit, SecuritySnapshot, Share, UpnList, User, UserEdit, UserSearch},
    AdError, Result,
};

pub trait Directory: Send + Sync {
    fn authenticate(
        &self,
        server: &str,
        port: u16,
        ssl: bool,
        start_tls: bool,
        base_dn: &str,
        bind_dn: &str,
        password: &str,
    ) -> Result<AuthContext>;

    fn list_users(&self, ctx: &AuthContext, filter: Option<&str>, limit: usize) -> Result<Vec<User>>;
    fn get_user(&self, ctx: &AuthContext, dn: &str) -> Result<Option<User>>;
    fn list_groups(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Group>>;
    fn list_computers(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Computer>>;
    fn quick_search(&self, ctx: &AuthContext, query: &str, limit: usize) -> Result<Vec<SearchHit>>;
    fn list_laps(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<LapsEntry>>;
    fn list_deleted(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<DeletedObject>>;
    /// Restaure un objet supprimé et renvoie le DN de destination.
    fn restore_deleted(&self, ctx: &AuthContext, dn: &str) -> Result<String>;
    /// Libère la connexion liée à un contexte (fin de session, remplacement de contexte).
    fn disconnect(&self, _ctx_id: &str) {}
    /// Garde-fou avant écriture : la cible doit être un utilisateur (pas un ordinateur),
    /// non privilégiée sauf pour un Admin, et différente de l'acteur si `forbid_self`.
    fn check_write_target(&self, _ctx: &AuthContext, _dn: &str, _forbid_self: bool) -> Result<()> { Ok(()) }
    fn list_shares(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Share>>;
    fn list_ous(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<OrganizationalUnit>>;
    fn list_gpos(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Gpo>>;
    fn list_locked_users(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<User>>;
    fn unlock_user(&self, ctx: &AuthContext, dn: &str) -> Result<()>;
    fn disable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()>;
    /// Inverse de `disable_user` : mêmes garde-fous de cible, seul le bit ACCOUNTDISABLE est effacé.
    fn enable_user(&self, ctx: &AuthContext, dn: &str) -> Result<()>;
    /// Page de comptes (`page` 1-indexée) avec total exact (plafonné à `MAX_SCAN`, alors `truncated`).
    fn list_users_page(&self, ctx: &AuthContext, filter: Option<&str>, page: usize, per_page: usize) -> Result<Page<User>>;
    /// Recherche avancée (état, OU, groupe en plus du texte), même pagination que `list_users_page`.
    fn search_users_page(&self, ctx: &AuthContext, q: &UserSearch, page: usize, per_page: usize) -> Result<Page<User>>;
    /// Compteur exact d'objets (sans charger leurs attributs).
    fn count_objects(&self, ctx: &AuthContext, kind: ObjectKind) -> Result<Count>;
    /// Ré-ajoute un compte à des groupes (annulation d'un départ) ; déjà membre = sans effet.
    fn add_to_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()>;
    fn reset_password(&self, ctx: &AuthContext, dn: &str, new_password: &str) -> Result<()>;
    fn remove_from_groups(&self, ctx: &AuthContext, dn: &str, groups: &[String]) -> Result<()>;
    fn move_user(&self, ctx: &AuthContext, dn: &str, target_ou: &str) -> Result<()>;
    fn security_snapshot(&self, ctx: &AuthContext) -> Result<SecuritySnapshot>;

    /// Garde-fou avant modification d'un groupe : un non-Admin ne touche pas aux groupes privilégiés.
    fn check_group_target(&self, _ctx: &AuthContext, _group_dn: &str) -> Result<()> { Ok(()) }
    /// Détecte le domaine servi par le contrôleur (RootDSE anonyme, sans mot de passe).
    fn discover(&self, _server: &str, _port: u16, _ssl: bool, _start_tls: bool) -> Result<crate::models::DomainInfo> {
        Err(crate::AdError::Directory("détection du domaine non disponible".into()))
    }
    /// Autorités de certification d'entreprise (services d'inscription publiés dans la configuration).
    fn enrollment_services(&self, _ctx: &AuthContext) -> Result<Vec<crate::models::CertAuthority>> { Ok(Vec::new()) }
    /// Noms d'hôtes connus de l'annuaire (enregistrements des zones DNS intégrées à l'AD et `dNSHostName`
    /// des ordinateurs), candidats à la détection des services HTTPS/TLS. Lecture seule.
    fn host_names(&self, _ctx: &AuthContext, _limit: usize) -> Result<Vec<String>> { Ok(Vec::new()) }
    /// Crée l'enregistrement A `fqdn` → `ip` dans la zone DNS intégrée à l'AD qui contient ce nom.
    /// Un nom qui porte déjà d'autres enregistrements n'est pas modifié (`Change::Conflict`).
    fn dns_add_a(&self, _ctx: &AuthContext, _fqdn: &str, _ip: std::net::Ipv4Addr) -> Result<crate::dns::Change> {
        Err(crate::AdError::Directory("écriture DNS non disponible".into()))
    }
    /// Retire l'enregistrement A `fqdn` → `ip` s'il est le seul du nom ; `false` si rien n'a été retiré.
    fn dns_remove_a(&self, _ctx: &AuthContext, _fqdn: &str, _ip: std::net::Ipv4Addr) -> Result<bool> { Ok(false) }
    /// Accorde « Lire » + « Inscrire » sur le modèle de certificat `template` au compte d'ordinateur `computer`
    /// (sAMAccountName, ex. `SRVDC2022$`) ; `Ok(false)` si le droit existait déjà. Écrit la DACL du modèle.
    fn grant_template_enroll(&self, _ctx: &AuthContext, _template: &str, _computer: &str) -> Result<bool> {
        Err(crate::AdError::Directory("modification des modèles de certificats non disponible".into()))
    }
    /// Domaines utilisables dans l'UPN des comptes : domaine DNS de l'annuaire puis suffixes UPN
    /// supplémentaires de la forêt (`uPNSuffixes` de `CN=Partitions`).
    fn upn_suffixes(&self, ctx: &AuthContext) -> Result<Vec<String>> { Ok(vec![ctx.domain.to_ascii_lowercase()]) }
    /// Vue forêt (domaines crossRef, niveaux fonctionnels, approbations). Lecture seule.
    /// Renomme un compte (noms, CN, et en option identifiant, UPN, e-mail) ; renvoie le nouveau DN.
    fn rename_user(&self, _ctx: &AuthContext, _dn: &str, _r: &crate::models::UserRename) -> Result<String> { Err(unsupported("renommage")) }
    /// Fiche détaillée d'un compte (dates, mot de passe, organisation, profil).
    fn user_profile(&self, _ctx: &AuthContext, _dn: &str) -> Result<Option<crate::models::UserProfile>> { Err(unsupported("fiche détaillée")) }
    /// Titulaires des cinq rôles FSMO.
    fn fsmo_roles(&self, _ctx: &AuthContext) -> Result<Vec<crate::models::FsmoRole>> { Err(unsupported("rôles FSMO")) }
    fn forest_snapshot(&self, _ctx: &AuthContext, _limit: usize) -> Result<crate::forest::ForestSnapshot> {
        Ok(crate::forest::ForestSnapshot::default())
    }
    /// Groupe et ses membres directs (au plus `limit`), `None` si absent.
    fn get_group(&self, ctx: &AuthContext, dn: &str, limit: usize) -> Result<Option<GroupDetail>>;
    /// Crée un compte **désactivé**, pose `password` (TLS requis) puis l'active avec changement
    /// obligatoire à la première connexion. Renvoie le DN. Rollback (suppression) si le mot de passe échoue.
    fn create_user(&self, ctx: &AuthContext, user: &NewUser, ou: &str, password: &str) -> Result<String>;
    /// Met à jour les attributs principaux non vides.
    fn update_user(&self, ctx: &AuthContext, dn: &str, edit: &UserEdit) -> Result<()>;
    /// Exige le changement de mot de passe à la prochaine ouverture de session (pwdLastSet=0).
    fn force_password_change(&self, ctx: &AuthContext, dn: &str) -> Result<()>;
    /// Changement par l'utilisateur lui-même (ancien mot de passe requis, TLS requis).
    fn change_own_password(&self, ctx: &AuthContext, old_password: &str, new_password: &str) -> Result<()>;
    /// Détail d'une GPO (GUID normalisé) : chemin SYSVOL, liens gPLink, état. Lecture seule.
    fn get_gpo(&self, ctx: &AuthContext, guid: &str) -> Result<Option<GpoDetail>>;
    /// Clés de récupération BitLocker, **déjà masquées**. Lecture seule.
    fn list_bitlocker(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<BitlockerKey>>;
    /// UPN des comptes personnes (au plus `limit`, `truncated` si davantage).
    fn list_upns(&self, ctx: &AuthContext, limit: usize) -> Result<UpnList>;
    /// Comptes désactivés, verrouillés et expirant dans `soon_days` jours (au plus `limit` chacun).
    fn account_alerts(&self, ctx: &AuthContext, soon_days: u32, limit: usize) -> Result<AccountAlerts>;
    /// F9 : partages déclarés dans l'annuaire (`objectClass=volume`), dédupliqués. Lecture seule.
    fn list_domain_shares(&self, ctx: &AuthContext, limit: usize) -> Result<Vec<Share>>;

    // ---- Écritures portées de l'interface Python (groupes, ordinateurs, OU, suppression) ----

    /// Supprime un compte utilisateur (mêmes garde-fous que `check_write_target`, soi-même interdit).
    /// L'objet reste restaurable depuis la corbeille AD si elle est activée.
    fn delete_user(&self, _ctx: &AuthContext, _dn: &str) -> Result<()> { Err(unsupported("suppression de compte")) }
    /// Crée un groupe dans `ou` et renvoie son DN.
    fn create_group(&self, _ctx: &AuthContext, _group: &NewGroup, _ou: &str) -> Result<String> { Err(unsupported("création de groupe")) }
    /// Supprime un groupe non critique (jamais un groupe privilégié ni `isCriticalSystemObject`).
    fn delete_group(&self, _ctx: &AuthContext, _dn: &str) -> Result<()> { Err(unsupported("suppression de groupe")) }
    /// Active/désactive un compte ordinateur (jamais un contrôleur de domaine).
    fn set_computer_enabled(&self, _ctx: &AuthContext, _dn: &str, _enabled: bool) -> Result<()> { Err(unsupported("activation d'ordinateur")) }
    /// Déplace un compte ordinateur vers `target_ou` (jamais un contrôleur de domaine).
    fn move_computer(&self, _ctx: &AuthContext, _dn: &str, _target_ou: &str) -> Result<()> { Err(unsupported("déplacement d'ordinateur")) }
    /// Supprime un compte ordinateur (jamais un contrôleur de domaine).
    fn delete_computer(&self, _ctx: &AuthContext, _dn: &str) -> Result<()> { Err(unsupported("suppression d'ordinateur")) }
    /// Crée une OU (protégée contre la suppression accidentelle côté AD si possible) et renvoie son DN.
    fn create_ou(&self, _ctx: &AuthContext, _name: &str, _description: &str, _parent: &str) -> Result<String> { Err(unsupported("création d'OU")) }
    /// Supprime une OU **vide** (refus si elle contient un objet).
    fn delete_ou(&self, _ctx: &AuthContext, _dn: &str) -> Result<()> { Err(unsupported("suppression d'OU")) }
    /// Stratégie de mot de passe et de verrouillage du domaine. Lecture seule.
    fn password_policy(&self, _ctx: &AuthContext) -> Result<PasswordPolicy> { Err(unsupported("stratégie de mot de passe")) }
    /// Modifie la description d'un groupe (mêmes garde-fous que `check_group_target`).
    fn update_group_description(&self, _ctx: &AuthContext, _dn: &str, _description: &str) -> Result<()> { Err(unsupported("modification de groupe")) }
    /// Modifie la description d'une OU.
    fn update_ou_description(&self, _ctx: &AuthContext, _dn: &str, _description: &str) -> Result<()> { Err(unsupported("modification d'OU")) }
    /// Audit des mots de passe et comptes à risque (lecture seule). `max_age_days` : seuil d'ancienneté.
    fn password_audit(&self, _ctx: &AuthContext, _max_age_days: u32) -> Result<Vec<crate::password_audit::AuditFinding>> {
        Err(unsupported("audit des mots de passe"))
    }
    /// Statistiques de comptes (compteurs par filtres LDAP, sans charger les attributs).
    fn account_stats(&self, _ctx: &AuthContext) -> Result<crate::models::AccountStats> { Err(unsupported("statistiques de comptes")) }
    /// Rapport de comptes (au plus `limit` lignes, `truncated` si davantage).
    fn account_report(&self, _ctx: &AuthContext, _kind: crate::models::ReportKind, _days: u32, _limit: usize)
        -> Result<(Vec<crate::models::AccountRow>, bool)> { Err(unsupported("rapports de comptes")) }
    /// Audit de sécurité complet (lecture seule).
    fn security_audit(&self, _ctx: &AuthContext) -> Result<Vec<crate::security_audit::SecFinding>> { Err(unsupported("audit de sécurité")) }
    /// Applique une correction de l'audit à un objet (`dn`), avec les garde-fous propres à chaque correction.
    fn security_fix(&self, _ctx: &AuthContext, _fix: crate::security_audit::Fix, _dn: &str) -> Result<()> { Err(unsupported("correction de sécurité")) }
    /// Photo de l'état du domaine pour le journal des changements (lecture seule).
    fn snapshot(&self, _ctx: &AuthContext) -> Result<crate::history::SnapshotData> { Err(unsupported("photo du domaine")) }
    /// Remplace le gPLink d'une OU ou du domaine (annulation d'un changement de liens). Vide = aucun lien.
    fn set_gplink(&self, _ctx: &AuthContext, _dn: &str, _value: &str) -> Result<()> { Err(unsupported("liens de GPO")) }
    /// Bloque (`true`) ou rétablit l'héritage des stratégies sur une OU (gPOptions).
    fn set_gpo_block(&self, _ctx: &AuthContext, _dn: &str, _block: bool) -> Result<()> { Err(unsupported("héritage des GPO")) }
    /// `(gPLink, héritage bloqué)` d'une OU ou de la racine du domaine ; erreur si `dn` n'est ni l'une ni l'autre.
    fn gp_container(&self, _ctx: &AuthContext, _dn: &str) -> Result<(String, bool)> { Err(unsupported("liens de GPO")) }
    /// Remplace `gPLink` **seulement s'il vaut encore `expected`** (suppression de l'ancienne valeur + ajout de
    /// la nouvelle dans la même opération LDAP) : une modification concurrente (GPMC) fait échouer l'écriture.
    fn update_gplink(&self, _ctx: &AuthContext, _dn: &str, _expected: &str, _new: &str) -> Result<()> { Err(unsupported("liens de GPO")) }
    /// Liens de GPO de la chaîne domaine → OU parentes d'un objet (et de l'objet lui-même s'il est une OU),
    /// pour le calcul des stratégies résultantes (`gpo_rsop::resultant`).
    fn gpo_chain(&self, ctx: &AuthContext, dn: &str) -> Result<Vec<crate::gpo_rsop::ContainerLinks>> {
        let chain = crate::gpo_rsop::ancestors(dn, &ctx.base_dn).ok_or_else(|| AdError::Directory("objet hors du domaine actif".into()))?;
        chain.into_iter().map(|c| {
            let (gplink, block) = self.gp_container(ctx, &c)?;
            Ok(crate::gpo_rsop::ContainerLinks { dn: c, gplink, block })
        }).collect()
    }
    /// Écrit la stratégie de mot de passe sur l'objet domaine (effet immédiat ; la GPO est modifiée à part).
    fn set_domain_password_policy(&self, _ctx: &AuthContext, _p: &crate::pwd_policy::PolicyEdit) -> Result<()> { Err(unsupported("stratégie de mot de passe")) }
    /// Version d'une GPO (`versionNumber`), à aligner sur `GPT.INI` après modification de SYSVOL.
    fn set_gpo_version(&self, _ctx: &AuthContext, _guid: &str, _version: u32) -> Result<()> { Err(unsupported("version de GPO")) }
    /// État d'une GPO (`flags` 0 à 3).
    fn set_gpo_flags(&self, _ctx: &AuthContext, _guid: &str, _flags: i32) -> Result<()> { Err(unsupported("état des GPO")) }
}

/// Erreur homogène pour une opération non prise en charge par un backend.
pub fn unsupported(what: &str) -> AdError {
    AdError::Directory(format!("{what} : non pris en charge"))
}
