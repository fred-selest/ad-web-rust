//! Sauvegarde des stratégies de groupe (dossier SYSVOL + attributs de l'objet GPO), portée de
//! `routes/gpo/__init__.py` (backup).
//!
//! Copie brute, **lecture seule sur l'annuaire** : `data/gpo-backups/<id>/sysvol/` reçoit le dossier de la GPO
//! (`GPT.INI`, `Machine/`, `User/`…) et `gpo.json` décrit l'objet (nom, GUID, état, liens, versions) au moment
//! de la sauvegarde. La restauration se fait à la main (recopie du dossier, voir docs) : réécrire SYSVOL depuis
//! le web sans contrôle de réplication serait plus dangereux que la perte qu'on veut couvrir.
//!
//! Garde-fous : le chemin source doit être exactement `\\<domaine>\SysVol\<domaine>\Policies\{GUID}` de la GPO
//! (un `gPCFileSysPath` modifié ne fait pas copier un autre dossier du serveur), liens symboliques ignorés,
//! plafonds de fichiers et d'octets.

use crate::models::{normalize_guid, GpoDetail};
use crate::{AdError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_FILES: usize = 5_000;
pub const MAX_BYTES: u64 = 200 * 1024 * 1024;
const MANIFEST: &str = "gpo.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInfo {
    pub id: String,
    pub created: String,
    pub actor: String,
    pub domain: String,
    pub files: usize,
    pub bytes: u64,
    pub detail: GpoDetail,
}

/// Dossier SYSVOL de la GPO à copier. Avec `sysvol_root` (ex. `C:\Windows\SYSVOL\domain` sur le contrôleur
/// de domaine), le chemin est reconstruit à partir du GUID ; sinon `gPCFileSysPath` doit désigner exactement le
/// dossier attendu de ce domaine et de cette GPO.
pub fn source_dir(detail: &GpoDetail, domain: &str, sysvol_root: Option<&Path>) -> Result<PathBuf> {
    let guid = normalize_guid(&detail.gpo.guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
    if let Some(root) = sysvol_root { return Ok(root.join("Policies").join(&guid)); }
    let raw = detail.file_sys_path.trim();
    let expected = format!("\\\\{d}\\sysvol\\{d}\\policies\\{g}", d = domain.to_ascii_lowercase(), g = guid.to_ascii_lowercase());
    if raw.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase() != expected {
        return Err(AdError::Directory(format!("chemin SYSVOL inattendu ({raw}) : sauvegarde refusée")));
    }
    Ok(PathBuf::from(raw))
}

/// Racine SYSVOL locale du domaine `domain` sur ce serveur (contrôleur de domaine), sans réglage :
/// `forced` (AD_SYSVOL_ROOT) s'il est donné, sinon le chemin SYSVOL déclaré au service Netlogon (registre), puis
/// les emplacements standard (`%SystemRoot%\SYSVOL\domain`, `%SystemRoot%\SYSVOL\sysvol\<domaine>`).
/// Retenue seulement si elle contient `Policies`. `None` : chemin réseau `\\domaine\SysVol\…` de chaque GPO.
pub fn detect_sysvol_root(forced: Option<&Path>, domain: &str) -> Option<PathBuf> {
    if let Some(p) = forced { return Some(p.to_path_buf()); }
    pick_sysvol(&sysvol_candidates(domain), |p| p.join("Policies").is_dir())
}

/// Premier candidat valide (séparé pour les tests).
pub fn pick_sysvol(candidates: &[PathBuf], valid: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    candidates.iter().find(|p| valid(p)).cloned()
}

fn sysvol_candidates(domain: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        // Valeur « SysVol » de Netlogon, ex. C:\Windows\SYSVOL\sysvol (dossier qui contient un sous-dossier par domaine).
        if let Ok(o) = std::process::Command::new("reg")
            .args(["query", r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "/v", "SysVol"]).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            if let Some(v) = text.lines().find_map(|l| l.split_once("REG_SZ").map(|(_, v)| v.trim().to_string())).filter(|v| !v.is_empty()) {
                out.push(PathBuf::from(&v).join(domain));
                if let Some(parent) = Path::new(&v).parent() { out.push(parent.join("domain")); }
            }
        }
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        out.push(Path::new(&root).join("SYSVOL").join("domain"));
        out.push(Path::new(&root).join("SYSVOL").join("sysvol").join(domain));
    }
    #[cfg(not(windows))]
    let _ = domain;
    out
}

/// Identifiant de sauvegarde : `AAAAMMJJTHHMMSS-<GUID sans accolades>`, seul format accepté en lecture/suppression.
pub fn valid_id(id: &str) -> bool {
    let Some((ts, guid)) = id.split_once('-') else { return false };
    ts.len() == 15 && ts.as_bytes()[8] == b'T' && ts.chars().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit())
        && normalize_guid(guid).is_some_and(|g| g.trim_matches(['{', '}']) == guid)
}

/// Copie `src` dans `root/<id>/sysvol` et écrit le manifeste. En cas d'échec, rien ne reste sur le disque.
pub fn backup(root: &Path, src: &Path, detail: &GpoDetail, domain: &str, actor: &str) -> Result<BackupInfo> {
    if !src.is_dir() { return Err(AdError::Directory(format!("dossier SYSVOL inaccessible : {}", src.display()))); }
    let guid = normalize_guid(&detail.gpo.guid).ok_or_else(|| AdError::Directory("GUID de GPO invalide".into()))?;
    let now = chrono::Utc::now();
    let mut id = format!("{}-{}", now.format("%Y%m%dT%H%M%S"), guid.trim_matches(['{', '}']));
    let mut n = 1;
    while root.join(&id).exists() {
        n += 1;
        if n > 60 { return Err(AdError::Directory("trop de sauvegardes simultanées".into())); }
        id = format!("{}-{}", (now + chrono::Duration::seconds(n)).format("%Y%m%dT%H%M%S"), guid.trim_matches(['{', '}']));
    }
    let dir = root.join(&id);
    let tmp = root.join(format!(".{id}.partial"));
    let _ = fs::remove_dir_all(&tmp);
    let result = (|| {
        let mut count = (0usize, 0u64);
        copy_tree(src, &tmp.join("sysvol"), &mut count)?;
        let info = BackupInfo { id: id.clone(), created: now.to_rfc3339(), actor: actor.into(), domain: domain.into(),
                                files: count.0, bytes: count.1, detail: detail.clone() };
        let json = serde_json::to_vec_pretty(&info).map_err(|e| AdError::Directory(e.to_string()))?;
        fs::write(tmp.join(MANIFEST), json)?;
        fs::rename(&tmp, &dir)?;
        Ok(info)
    })();
    if result.is_err() { let _ = fs::remove_dir_all(&tmp); }
    result
}

fn copy_tree(src: &Path, dst: &Path, count: &mut (usize, u64)) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if kind.is_symlink() { continue; }
        if kind.is_dir() { copy_tree(&entry.path(), &target, count)?; continue; }
        if !kind.is_file() { continue; }
        count.0 += 1;
        count.1 += entry.metadata()?.len();
        if count.0 > MAX_FILES || count.1 > MAX_BYTES {
            return Err(AdError::Directory(format!("dossier trop volumineux (plus de {MAX_FILES} fichiers ou {} Mo)", MAX_BYTES / 1024 / 1024)));
        }
        fs::copy(entry.path(), &target)?;
    }
    Ok(())
}

/// Sauvegardes du domaine, plus récentes d'abord ; une entrée illisible est ignorée.
pub fn list(root: &Path, domain: &str) -> Vec<BackupInfo> {
    let Ok(rd) = fs::read_dir(root) else { return Vec::new() };
    let mut out: Vec<BackupInfo> = rd.flatten()
        .filter(|e| e.file_name().to_str().is_some_and(valid_id))
        .filter_map(|e| serde_json::from_slice::<BackupInfo>(&fs::read(e.path().join(MANIFEST)).ok()?).ok())
        .filter(|b| b.domain.eq_ignore_ascii_case(domain))
        .collect();
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

/// Supprime une sauvegarde du domaine ; `NotFound` si l'identifiant est invalide ou d'un autre domaine.
pub fn delete(root: &Path, domain: &str, id: &str) -> Result<BackupInfo> {
    if !valid_id(id) { return Err(AdError::NotFound(id.into())); }
    let info = list(root, domain).into_iter().find(|b| b.id == id).ok_or_else(|| AdError::NotFound(id.into()))?;
    fs::remove_dir_all(root.join(id))?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Gpo;

    const GUID: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";

    fn detail(path: &str) -> GpoDetail {
        GpoDetail {
            gpo: Gpo { dn: String::new(), name: "Défaut".into(), guid: GUID.into(), flags: 0, status: String::new(), modified: None,
                       user_version: None, computer_version: None, wmi_filter: String::new(), allow_sids: vec![], deny_sids: vec![] },
            file_sys_path: path.into(), links: vec![], user_config_enabled: true, computer_config_enabled: true,
        }
    }

    #[test]
    fn source_path_must_be_the_gpo_folder_of_this_domain() {
        let ok = format!("\\\\example.local\\SysVol\\example.local\\Policies\\{GUID}");
        assert_eq!(source_dir(&detail(&ok), "example.local", None).unwrap(), PathBuf::from(&ok));
        for bad in ["C:\\Windows\\System32", "\\\\evil\\share\\x", &format!("\\\\autre.local\\SysVol\\autre.local\\Policies\\{GUID}"),
                    "\\\\example.local\\SysVol\\example.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\..\\..\\scripts"] {
            assert!(source_dir(&detail(bad), "example.local", None).is_err(), "{bad}");
        }
        assert_eq!(source_dir(&detail("ignoré"), "example.local", Some(Path::new("/sysvol"))).unwrap(),
                   Path::new("/sysvol").join("Policies").join(GUID));
    }

    #[test]
    fn backup_copies_tree_lists_and_deletes() {
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("GPT.INI"), "[General]\r\nVersion=65538\r\n").unwrap();
        fs::create_dir_all(src.path().join("Machine/Microsoft/Windows NT/SecEdit")).unwrap();
        fs::write(src.path().join("Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"), "x").unwrap();
        let root = tempfile::tempdir().unwrap();
        let b = backup(root.path(), src.path(), &detail(""), "example.local", "admin").unwrap();
        assert!(valid_id(&b.id) && b.files == 2, "{b:?}");
        assert!(root.path().join(&b.id).join("sysvol/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf").is_file());
        let second = backup(root.path(), src.path(), &detail(""), "example.local", "admin").unwrap();
        assert_ne!(second.id, b.id, "deux sauvegardes dans la même seconde ne s'écrasent pas");
        assert_eq!(list(root.path(), "example.local").len(), 2);
        assert!(list(root.path(), "autre.local").is_empty(), "cloisonnement par domaine");
        assert!(delete(root.path(), "autre.local", &b.id).is_err());
        assert!(delete(root.path(), "example.local", "../etc").is_err());
        delete(root.path(), "example.local", &b.id).unwrap();
        assert_eq!(list(root.path(), "example.local").len(), 1);
        // Source absente : erreur, aucun reste sur le disque.
        assert!(backup(root.path(), &src.path().join("absent"), &detail(""), "example.local", "admin").is_err());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn sysvol_is_detected_without_setting() {
        let d = tempfile::tempdir().unwrap();
        let good = d.path().join("SYSVOL").join("domain");
        fs::create_dir_all(good.join("Policies")).unwrap();
        let cands = vec![d.path().join("absent"), good.clone()];
        assert_eq!(pick_sysvol(&cands, |p| p.join("Policies").is_dir()), Some(good));
        assert_eq!(detect_sysvol_root(Some(Path::new("/force")), "x"), Some(PathBuf::from("/force")), "réglage forcé prioritaire");
        assert!(pick_sysvol(&[d.path().join("absent")], |p| p.join("Policies").is_dir()).is_none());
    }

    #[test]
    fn ids_are_strictly_formatted() {
        assert!(valid_id("20261130T101500-31B2F340-016D-11D2-945F-00C04FB984F9"));
        for bad in ["", "..", "20261130T101500-{31B2F340-016D-11D2-945F-00C04FB984F9}", "20261130X101500-31B2F340-016D-11D2-945F-00C04FB984F9",
                    "20261130T101500-31b2f340-016d-11d2-945f-00c04fb984f9/..", ".20261130T101500-31B2F340-016D-11D2-945F-00C04FB984F9.partial"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }
}
