//! Départ d'un collaborateur : plan d'actions non destructrices, rapport persistant et annulation.

use crate::{AdError, Result, models::User};
use serde::{Deserialize, Serialize};
use std::{io::Write, path::{Path, PathBuf}, sync::Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffboardStep {
    pub action: String,
    pub detail: String,
}

/// Plan d'un départ. Aucune étape factice : toute action listée est réellement exécutée.
pub fn build_offboard_plan(user: &User, target_ou: &str) -> Vec<OffboardStep> {
    vec![
        OffboardStep { action: "disable".into(), detail: format!("Désactiver {}", user.sam_account_name) },
        OffboardStep { action: "reset_password".into(), detail: "Remplacer le mot de passe par un secret aléatoire".into() },
        OffboardStep {
            action: "remove_groups".into(),
            detail: format!("Retirer {} des {} groupes", user.sam_account_name, user.groups.len()),
        },
        OffboardStep { action: "move".into(), detail: format!("Déplacer vers {target_ou}") },
    ]
}

/// Une annulation ne supprime rien : elle désactive les effets en sens inverse.
pub fn undo_steps(steps: &[OffboardStep]) -> Vec<OffboardStep> {
    steps
        .iter()
        .rev()
        .filter_map(|s| match s.action.as_str() {
            "disable" => Some(OffboardStep { action: "enable".into(), detail: "Réactiver le compte".into() }),
            "move" => Some(OffboardStep { action: "restore_ou".into(), detail: "Restaurer l'OU d'origine".into() }),
            "remove_groups" => Some(OffboardStep { action: "restore_groups".into(), detail: "Restaurer l'appartenance aux groupes".into() }),
            _ => None,
        })
        .collect()
}

/// Horodatage RFC 3339 (UTC) des rapports.
pub fn now_rfc3339() -> String { chrono::Utc::now().to_rfc3339() }

/// Position de la première virgule non échappée (`\,` ne sépare pas les RDN).
fn first_unescaped_comma(dn: &str) -> Option<usize> {
    let b = dn.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b',' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Premier RDN d'un DN (`CN=Dupont\, Jean`), virgules échappées comprises.
pub fn rdn_of(dn: &str) -> &str {
    match first_unescaped_comma(dn) {
        Some(i) => &dn[..i],
        None => dn,
    }
}

/// DN du conteneur parent (`OU=Utilisateurs,DC=…`), `None` si le DN n'a qu'un RDN.
pub fn parent_dn(dn: &str) -> Option<&str> {
    first_unescaped_comma(dn).map(|i| dn[i + 1..].trim_start()).filter(|p| !p.is_empty())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    /// Départ en cours d'exécution (ou interrompu brutalement).
    InProgress,
    Applied,
    /// Une étape a échoué : les étapes précédentes restent appliquées.
    Partial,
    /// Annulation en cours (verrou contre un double envoi).
    Undoing,
    Undone,
    UndoPartial,
}

impl ReportStatus {
    pub fn label(self) -> &'static str {
        match self {
            ReportStatus::InProgress => "en cours",
            ReportStatus::Applied => "appliqué",
            ReportStatus::Partial => "partiel",
            ReportStatus::Undoing => "annulation en cours",
            ReportStatus::Undone => "annulé",
            ReportStatus::UndoPartial => "annulation partielle",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StepRecord {
    pub action: String,
    pub ok: bool,
    pub detail: String,
}

/// Rapport de départ persisté dans `data/offboard/<id>.json` : état d'origine + étapes faites.
/// Il ne contient jamais de mot de passe.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OffboardReport {
    pub id: String,
    pub created: String,
    pub actor: String,
    pub domain: String,
    pub sam_account_name: String,
    pub display_name: String,
    pub original_dn: String,
    /// Conteneur d'origine (parent de `original_dn`).
    pub original_ou: String,
    pub original_groups: Vec<String>,
    /// Le compte était-il actif avant le départ ? Sinon l'annulation ne le réactive pas.
    pub original_enabled: bool,
    pub target_ou: String,
    /// DN actuel du compte (évolue après le déplacement et son annulation).
    pub current_dn: String,
    pub status: ReportStatus,
    pub steps: Vec<StepRecord>,
    #[serde(default)]
    pub undo: Vec<StepRecord>,
    #[serde(default)]
    pub undone_at: Option<String>,
    #[serde(default)]
    pub undone_by: Option<String>,
}

impl OffboardReport {
    pub fn new(actor: &str, domain: &str, user: &User, target_ou: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            created: chrono::Utc::now().to_rfc3339(),
            actor: actor.to_string(),
            domain: domain.to_string(),
            sam_account_name: user.sam_account_name.clone(),
            display_name: user.display_name.clone(),
            original_dn: user.dn.clone(),
            original_ou: parent_dn(&user.dn).unwrap_or_default().to_string(),
            original_groups: user.groups.clone(),
            original_enabled: user.enabled,
            target_ou: target_ou.to_string(),
            current_dn: user.dn.clone(),
            status: ReportStatus::InProgress,
            steps: Vec::new(),
            undo: Vec::new(),
            undone_at: None,
            undone_by: None,
        }
    }

    /// Étapes réellement effectuées (pour calculer l'annulation).
    pub fn completed_plan(&self) -> Vec<OffboardStep> {
        self.steps.iter().filter(|s| s.ok)
            .map(|s| OffboardStep { action: s.action.clone(), detail: s.detail.clone() }).collect()
    }

    /// Étapes d'annulation à appliquer : inverse des étapes faites, sans réactiver un compte
    /// déjà désactivé avant le départ, sans les étapes déjà réussies lors d'une annulation partielle.
    pub fn pending_undo(&self) -> Vec<OffboardStep> {
        undo_steps(&self.completed_plan()).into_iter()
            .filter(|s| !(s.action == "enable" && !self.original_enabled))
            .filter(|s| !(s.action == "restore_groups" && self.original_groups.is_empty()))
            .filter(|s| !self.undo.iter().any(|u| u.ok && u.action == s.action))
            .collect()
    }

    pub fn undoable(&self) -> bool {
        matches!(self.status, ReportStatus::Applied | ReportStatus::Partial | ReportStatus::UndoPartial)
    }
}

/// Stockage des rapports (un fichier JSON par départ), écritures atomiques et sérialisées.
pub struct OffboardStore {
    dir: PathBuf,
    lock: Mutex<()>,
}

/// Identifiant valide = 32 hexadécimaux minuscules (aucun séparateur de chemin possible).
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl OffboardStore {
    pub fn new(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir: dir.to_path_buf(), lock: Mutex::new(()) })
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock.lock().map_err(|_| AdError::Io(std::io::Error::other("verrou rapports empoisonne")))
    }

    fn path(&self, id: &str) -> Result<PathBuf> {
        if !valid_id(id) { return Err(AdError::NotFound("rapport de départ".into())); }
        Ok(self.dir.join(format!("{id}.json")))
    }

    fn write_locked(&self, r: &OffboardReport) -> Result<()> {
        let path = self.path(&r.id)?;
        let tmp = self.dir.join(format!("{}.json.tmp", r.id));
        let body = serde_json::to_vec_pretty(r).map_err(|e| AdError::Io(std::io::Error::other(e)))?;
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn read_locked(&self, id: &str) -> Result<OffboardReport> {
        let path = self.path(id)?;
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { AdError::NotFound("rapport de départ".into()) } else { e.into() })?;
        serde_json::from_str(&raw).map_err(|e| AdError::Directory(format!("rapport de départ illisible : {e}")))
    }

    pub fn save(&self, r: &OffboardReport) -> Result<()> {
        let _g = self.guard()?;
        self.write_locked(r)
    }

    pub fn load(&self, id: &str) -> Result<OffboardReport> {
        let _g = self.guard()?;
        self.read_locked(id)
    }

    /// Rapports d'un domaine, du plus récent au plus ancien (illisibles ignorés).
    pub fn list(&self, domain: &str, limit: usize) -> Result<Vec<OffboardReport>> {
        let _g = self.guard()?;
        let mut out: Vec<OffboardReport> = std::fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .filter_map(|raw| serde_json::from_str::<OffboardReport>(&raw).ok())
            .filter(|r| r.domain.eq_ignore_ascii_case(domain))
            .collect();
        out.sort_by(|a, b| b.created.cmp(&a.created));
        out.truncate(limit);
        Ok(out)
    }

    /// Réserve l'annulation (statut `Undoing`, persisté) : un second envoi simultané est refusé.
    pub fn begin_undo(&self, id: &str, domain: &str) -> Result<OffboardReport> {
        let _g = self.guard()?;
        let mut r = self.read_locked(id)?;
        if !r.domain.eq_ignore_ascii_case(domain) {
            return Err(AdError::Directory("rapport d'un autre domaine".into()));
        }
        if !r.undoable() {
            return Err(AdError::Directory(format!("annulation impossible : rapport {}", r.status.label())));
        }
        r.status = ReportStatus::Undoing;
        self.write_locked(&r)?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> User {
        User {
            dn: "CN=Jean,OU=Users,DC=example,DC=local".into(),
            sam_account_name: "jdupont".into(), display_name: "Jean Dupont".into(),
            email: "jean@exemple.fr".into(), enabled: true, locked: false,
            password_never_expires: false, last_logon: None,
            groups: vec!["Domain Admins".into(), "Direction".into()],
        }
    }

    #[test]
    fn plan_has_four_real_non_destructive_steps() {
        let plan = build_offboard_plan(&user(), "OU=Anciens,DC=example,DC=local");
        assert_eq!(plan.len(), 4);
        assert!(plan.iter().all(|s| !s.action.contains("delete") && s.action != "convert_mailbox"));
    }

    #[test]
    fn undo_is_reverse_and_skips_irreversible() {
        let plan = build_offboard_plan(&user(), "OU=Anciens");
        let undo = undo_steps(&plan);
        assert_eq!(undo.first().unwrap().action, "restore_ou");
        assert_eq!(undo.len(), 3);
        assert!(!undo.iter().any(|s| s.action == "reset_password"));
    }

    #[test]
    fn dn_helpers_respect_escaped_commas() {
        assert_eq!(rdn_of("CN=Dupont\\, Jean,OU=Users,DC=a"), "CN=Dupont\\, Jean");
        assert_eq!(parent_dn("CN=Dupont\\, Jean,OU=Users,DC=a"), Some("OU=Users,DC=a"));
        assert_eq!(parent_dn("CN=Seul"), None);
        assert_eq!(rdn_of("CN=Seul"), "CN=Seul");
    }

    fn report() -> OffboardReport {
        let mut r = OffboardReport::new("admin", "example.local", &user(), "OU=Anciens,DC=example,DC=local");
        r.steps = vec![
            StepRecord { action: "disable".into(), ok: true, detail: "d".into() },
            StepRecord { action: "reset_password".into(), ok: true, detail: "p".into() },
            StepRecord { action: "remove_groups".into(), ok: true, detail: "g".into() },
            StepRecord { action: "move".into(), ok: false, detail: "échec".into() },
        ];
        r
    }

    #[test]
    fn report_captures_origin_and_computes_undo_from_completed_steps_only() {
        let r = report();
        assert_eq!(r.original_ou, "OU=Users,DC=example,DC=local");
        assert_eq!(r.original_groups.len(), 2);
        let undo: Vec<String> = r.pending_undo().into_iter().map(|s| s.action).collect();
        // « move » a échoué : pas de restore_ou ; ordre inverse de l'exécution.
        assert_eq!(undo, vec!["restore_groups", "enable"]);
    }

    #[test]
    fn undo_does_not_reenable_an_account_disabled_before_the_departure() {
        let mut r = report();
        r.original_enabled = false;
        let undo: Vec<String> = r.pending_undo().into_iter().map(|s| s.action).collect();
        assert_eq!(undo, vec!["restore_groups"]);
    }

    #[test]
    fn partial_undo_retry_skips_steps_already_done() {
        let mut r = report();
        r.undo.push(StepRecord { action: "restore_groups".into(), ok: true, detail: String::new() });
        let undo: Vec<String> = r.pending_undo().into_iter().map(|s| s.action).collect();
        assert_eq!(undo, vec!["enable"]);
    }

    #[test]
    fn store_roundtrip_and_no_password_in_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = OffboardStore::new(&dir.path().join("offboard")).unwrap();
        let r = report();
        store.save(&r).unwrap();
        let path = dir.path().join("offboard").join(format!("{}.json", r.id));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("original_groups") && raw.contains("OU=Users,DC=example,DC=local"));
        assert!(!raw.to_ascii_lowercase().contains("new_password"));
        assert!(!raw.to_ascii_lowercase().contains("mot_de_passe"));
        assert_eq!(store.load(&r.id).unwrap(), r);
        assert!(!dir.path().join("offboard").join(format!("{}.json.tmp", r.id)).exists());
        assert_eq!(store.list("EXAMPLE.local", 10).unwrap().len(), 1);
        assert!(store.list("autre.local", 10).unwrap().is_empty());
    }

    #[test]
    fn store_rejects_path_traversal_ids() {
        let dir = tempfile::tempdir().unwrap();
        let store = OffboardStore::new(dir.path()).unwrap();
        for bad in ["../../etc/passwd", "", "ABCDEF0123456789ABCDEF0123456789", "a/b", "short"] {
            assert!(matches!(store.load(bad), Err(AdError::NotFound(_))), "{bad}");
        }
    }

    #[test]
    fn begin_undo_is_exclusive_domain_scoped_and_status_checked() {
        let dir = tempfile::tempdir().unwrap();
        let store = OffboardStore::new(dir.path()).unwrap();
        let mut r = report();
        r.status = ReportStatus::Partial;
        store.save(&r).unwrap();
        assert!(store.begin_undo(&r.id, "autre.local").is_err());
        let claimed = store.begin_undo(&r.id, "example.local").unwrap();
        assert_eq!(claimed.status, ReportStatus::Undoing);
        // Second envoi : refusé tant que l'annulation n'est pas terminée.
        assert!(store.begin_undo(&r.id, "example.local").is_err());
        let mut done = claimed;
        done.status = ReportStatus::Undone;
        store.save(&done).unwrap();
        assert!(store.begin_undo(&r.id, "example.local").is_err());
        // Un départ encore « en cours » n'est pas annulable.
        let fresh = OffboardReport::new("a", "example.local", &user(), "OU=X,DC=example,DC=local");
        store.save(&fresh).unwrap();
        assert!(store.begin_undo(&fresh.id, "example.local").is_err());
    }
}
