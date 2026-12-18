//! Journal d'audit JSONL, borné et sans secret.

use crate::Result;
use serde_json::json;
use std::{fs::OpenOptions, io::Write, path::Path, sync::Mutex};

/// Nombre d'archives conservées par défaut (voir `AD_AUDIT_RETENTION`).
pub const DEFAULT_RETENTION: usize = 20;

pub struct AuditLog {
    path: std::path::PathBuf,
    max_bytes: u64,
    /// Nombre d'archives `audit-<horodatage>-<id>.jsonl` conservées au plus (les plus récentes).
    retention: usize,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(dir: &Path, max_bytes: u64) -> Result<Self> {
        Self::with_retention(dir, max_bytes, DEFAULT_RETENTION)
    }

    /// `retention = 0` désactive la rétention (comportement historique : archives infinies).
    pub fn with_retention(dir: &Path, max_bytes: u64, retention: usize) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self { path: dir.join("audit.jsonl"), max_bytes, retention, lock: Mutex::new(()) })
    }

    /// Supprime les archives au-delà de la rétention (les plus anciennes d'abord).
    fn prune_archives(&self) {
        if self.retention == 0 { return; }
        let dir = match self.path.parent() { Some(d) => d, None => return };
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut archives: Vec<(String, std::path::PathBuf)> = rd.flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl")))
            .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
            .collect();
        // Nom `audit-<horodatage>-<id>.jsonl` : le tri lexicographique va du plus ancien au plus récent.
        archives.sort();
        let excess = archives.len().saturating_sub(self.retention);
        for (_, path) in archives.into_iter().take(excess) {
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!(error = %e, path = %path.display(), "archive d'audit non supprimée");
            }
        }
    }

    pub fn record(&self, event: &str, actor: &str, domain: &str, detail: &str) -> Result<()> {
        self.record_full(event, actor, domain, detail, None, None)
    }

    /// Variante avec IP source et résultat (`ok`) : les champs absents ne sont pas écrits.
    pub fn record_full(&self, event: &str, actor: &str, domain: &str, detail: &str,
                       ip: Option<&str>, ok: Option<bool>) -> Result<()> {
        let mut entry = json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "event": event,
            "actor": actor,
            "domain": domain,
            "detail": detail.chars().take(300).collect::<String>(),
        });
        if let Some(ip) = ip {
            entry["ip"] = json!(ip.chars().take(64).collect::<String>());
        }
        if let Some(ok) = ok {
            entry["ok"] = json!(ok);
        }
        let line = entry.to_string();
        // Verrou : écriture et rotation sérialisées entre requêtes concurrentes.
        let _guard = self.lock.lock().map_err(|_| std::io::Error::other("verrou audit empoisonne"))?;
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{line}")?;
        file.sync_data()?;
        drop(file);
        self.rotate()
    }

    /// Rotation par renommage : la ligne courante devient une archive `audit-<horodatage>-<id>.jsonl`.
    /// Les archives au-delà de la rétention (`retention`, 0 = illimitée) sont supprimées :
    /// le disque du contrôleur de domaine ne se remplit pas indéfiniment.
    fn rotate(&self) -> Result<()> {
        let size = std::fs::metadata(&self.path)?.len();
        if size <= self.max_bytes {
            return Ok(());
        }
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let uniq = uuid::Uuid::new_v4().simple().to_string();
        let archive = self.path.with_file_name(format!("audit-{stamp}-{}.jsonl", &uniq[..6]));
        std::fs::rename(&self.path, archive)?;
        self.prune_archives();
        Ok(())
    }

    pub fn tail(&self, n: usize) -> Result<Vec<serde_json::Value>> {
        if !self.path.exists() {
            return Ok(vec![]);
        }
        let content = std::fs::read_to_string(&self.path)?;
        Ok(content.lines().rev().take(n)
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    }

    /// Consultation filtrée et paginée du journal courant, du plus récent au plus ancien.
    /// `event` : nom exact ou préfixe de famille (`login` couvre `login_failed`, `login_throttled`).
    pub fn query(&self, event: Option<&str>, page: usize, per_page: usize) -> Result<AuditPage> {
        let per_page = per_page.clamp(1, 200);
        let page = page.max(1);
        let filter = event.map(normalize_event_filter).filter(|f| !f.is_empty());
        let content = if self.path.exists() { std::fs::read_to_string(&self.path)? } else { String::new() };
        let mut total = 0usize;
        let mut entries = Vec::new();
        let start = (page - 1).saturating_mul(per_page);
        for v in content.lines().rev().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()) {
            let name = v.get("event").and_then(|e| e.as_str()).unwrap_or("");
            if filter.as_deref().is_some_and(|f| !event_matches(name, f)) { continue; }
            if total >= start && entries.len() < per_page { entries.push(v); }
            total += 1;
        }
        Ok(AuditPage { entries, total, page, per_page })
    }

    pub fn count(&self) -> usize {
        std::fs::read_to_string(&self.path).map(|c| c.lines().count()).unwrap_or(0)
    }

    pub fn path(&self) -> &Path { &self.path }
}

/// Page du journal : `total` = nombre d'événements correspondant au filtre.
#[derive(Debug, Clone)]
pub struct AuditPage {
    pub entries: Vec<serde_json::Value>,
    pub total: usize,
    pub page: usize,
    pub per_page: usize,
}

impl AuditPage {
    pub fn pages(&self) -> usize { self.total.div_ceil(self.per_page.max(1)).max(1) }
}

/// Filtre saisi par l'utilisateur : minuscules, `[a-z0-9_]` uniquement, 64 caractères max.
pub fn normalize_event_filter(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect()
}

/// Égalité exacte, ou famille (`filtre_` en préfixe).
pub fn event_matches(event: &str, filter: &str) -> bool {
    let e = event.to_ascii_lowercase();
    e == filter || e.strip_prefix(filter).is_some_and(|rest| rest.starts_with('_'))
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog").field("path", &self.path).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_json_and_bounded() {
        let dir = std::env::temp_dir().join(format!("ad-audit-test-{}", uuid::Uuid::new_v4()));
        let log = AuditLog::new(&dir, 1000).unwrap();
        for i in 0..50 {
            log.record("login", "admin", "example.local", &format!("essai {i}")).unwrap();
        }
        let tail = log.tail(3).unwrap();
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0]["event"], "login");
        assert!(log.count() <= 50);
        // Rotation sans perte : courant + archives = 50 lignes.
        let total: usize = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path()).unwrap().lines().count()).sum();
        assert_eq!(total, 50);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn full_records_carry_ip_and_result_but_plain_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), 1_000_000).unwrap();
        log.record_full("login", "alice", "example.local", "ok", Some("203.0.113.9"), Some(true)).unwrap();
        log.record_full("login_failed", "bob", "", "refus", Some("198.51.100.1"), Some(false)).unwrap();
        log.record("user_disable_ok", "alice", "example.local", "CN=X").unwrap();
        // tail : du plus récent au plus ancien.
        let t = log.tail(3).unwrap();
        assert!(t[0].get("ip").is_none() && t[0].get("ok").is_none());
        assert_eq!(t[1]["ip"], "198.51.100.1");
        assert_eq!(t[1]["ok"], false);
        assert_eq!(t[2]["ok"], true);
    }

    #[test]
    fn query_filters_by_event_family_and_paginates_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), 1_000_000).unwrap();
        for i in 0..5 { log.record("login", "a", "d", &format!("l{i}")).unwrap(); }
        log.record("login_failed", "a", "d", "f").unwrap();
        log.record("logout", "a", "d", "o").unwrap();
        log.record("user_disable_ok", "a", "d", "x").unwrap();
        let all = log.query(None, 1, 50).unwrap();
        assert_eq!(all.total, 8);
        assert_eq!(all.entries[0]["event"], "user_disable_ok");
        // `login` couvre login et login_failed, mais pas logout.
        let logins = log.query(Some("LOGIN"), 1, 4).unwrap();
        assert_eq!((logins.total, logins.entries.len(), logins.pages()), (6, 4, 2));
        assert_eq!(logins.entries[0]["event"], "login_failed");
        let p2 = log.query(Some("login"), 2, 4).unwrap();
        assert_eq!(p2.entries.len(), 2);
        assert!(log.query(Some("login"), 3, 4).unwrap().entries.is_empty());
        assert_eq!(log.query(Some("logout"), 1, 10).unwrap().total, 1);
        assert_eq!(log.query(Some("inexistant"), 1, 10).unwrap().total, 0);
        // Un filtre sans aucun caractère utilisable équivaut à « pas de filtre ».
        assert_eq!(log.query(Some("%$*"), 1, 50).unwrap().total, 8);
    }

    #[test]
    fn event_filter_is_normalized_and_matches_families_only() {
        assert_eq!(normalize_event_filter(" Login-Failed! "), "loginfailed");
        assert!(event_matches("login_failed", "login"));
        assert!(event_matches("login", "login"));
        assert!(!event_matches("loginx", "login"));
        assert!(!event_matches("logout", "login"));
    }

    #[test]
    fn archives_are_pruned_to_retention() {
        let dir = tempfile::tempdir().unwrap();
        // max_bytes très bas : chaque ligne déclenche une rotation et une archive.
        let log = AuditLog::with_retention(dir.path(), 10, 3).unwrap();
        for i in 0..10 { log.record("login", "a", "d", &format!("essai {i}")).unwrap(); }
        let names: Vec<String> = std::fs::read_dir(dir.path()).unwrap().flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl")))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 3, "au plus 3 archives conservées : {names:?}");
        // Avec max_bytes=10, chaque enregistrement tourne : après le dernier, le courant
        // vient d'être renommé en archive (il sera recréé par l'enregistrement suivant).
        // Un enregistrement dans un journal sous le seuil de rotation laisse le courant en place.
        let dir3 = tempfile::tempdir().unwrap();
        let log3 = AuditLog::with_retention(dir3.path(), 1_000, 3).unwrap();
        log3.record("login", "a", "d", "sans rotation").unwrap();
        assert!(dir3.path().join("audit.jsonl").exists(), "sous le seuil : pas de rotation");
        assert!(std::fs::read_dir(dir3.path()).unwrap().flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("audit-"))).count() == 0);
        // Rétention 0 = historique (aucune suppression).
        let dir2 = tempfile::tempdir().unwrap();
        let log2 = AuditLog::with_retention(dir2.path(), 10, 0).unwrap();
        for i in 0..6 { log2.record("login", "a", "d", &format!("essai {i}")).unwrap(); }
        let count2 = std::fs::read_dir(dir2.path()).unwrap().flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("audit-")))
            .count();
        assert_eq!(count2, 6, "rétention 0 : archives toutes conservées");
        std::fs::remove_dir_all(dir).ok();
        std::fs::remove_dir_all(dir2).ok();
        std::fs::remove_dir_all(dir3).ok();
    }

    #[test]
    fn query_on_missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path(), 1000).unwrap();
        let p = log.query(None, 1, 10).unwrap();
        assert_eq!((p.total, p.entries.len(), p.pages()), (0, 0, 1));
    }
}
