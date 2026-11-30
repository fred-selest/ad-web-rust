//! Synchronisation AD → Microsoft 365 à la demande (Microsoft Entra Connect, module PowerShell `ADSync`).
//!
//! Commande fixe, sans aucune donnée saisie : `Start-ADSyncSyncCycle -PolicyType Delta` (ou `Initial`). Elle ne
//! fonctionne que sur le serveur où Entra Connect est installé ; ailleurs, le message l'explique.

/// Type de cycle : `Delta` (modifications seulement, quelques secondes) ou `Initial` (tout l'annuaire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cycle { Delta, Initial }

impl Cycle {
    pub fn parse(s: &str) -> Self { if s == "initial" { Cycle::Initial } else { Cycle::Delta } }
    pub fn policy(self) -> &'static str { match self { Cycle::Delta => "Delta", Cycle::Initial => "Initial" } }
    pub fn label(self) -> &'static str { match self { Cycle::Delta => "synchronisation des modifications", Cycle::Initial => "synchronisation complète" } }
}

/// Exécution d'un profil Entra Connect (`Get-ADSyncRunProfileResult`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct SyncRun {
    #[serde(rename = "RunProfileName", default)] pub profile: String,
    #[serde(rename = "ConnectorName", default)] pub connector: String,
    #[serde(rename = "Result", default)] pub result: String,
    #[serde(rename = "StartDate", default)] pub start: String,
    #[serde(rename = "EndDate", default)] pub end: String,
}

impl SyncRun {
    pub fn ok(&self) -> bool { self.result.eq_ignore_ascii_case("success") }
    /// Résultat en français (`completed-export-errors` → « terminé avec des erreurs d'export »…).
    pub fn label(&self) -> String {
        match self.result.to_ascii_lowercase().as_str() {
            "success" => "réussi".into(),
            "completed-export-errors" => "terminé avec des erreurs d'export (vers Microsoft 365)".into(),
            "completed-sync-errors" => "terminé avec des erreurs de synchronisation".into(),
            "completed-warnings" => "terminé avec des avertissements".into(),
            "stopped-connectivity" | "stopped-server-down" => "arrêté : connexion impossible".into(),
            "in-progress" => "en cours".into(),
            other => other.to_string(),
        }
    }
}

/// `ConvertTo-Json` renvoie un objet seul (pas de tableau) quand il n'y a qu'un résultat.
pub fn parse_runs(json: &str) -> Vec<SyncRun> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).unwrap_or_default();
    let items = match v { serde_json::Value::Array(a) => a, serde_json::Value::Object(_) => vec![v], _ => Vec::new() };
    items.into_iter().filter_map(|i| serde_json::from_value(i).ok()).collect()
}

pub trait AdSync: Send + Sync {
    /// Lance un cycle ; `Ok` = texte renvoyé par Entra Connect, `Err` = explication en français.
    fn start(&self, cycle: Cycle) -> Result<String, String>;
    /// Dernières exécutions d'Entra Connect (si installé sur ce serveur).
    fn runs(&self) -> Result<Vec<SyncRun>, String> { Err("historique indisponible".into()) }
}

pub struct RealAdSync;

/// Explication d'un échec de `Start-ADSyncSyncCycle`.
pub fn explain(stderr: &str) -> String {
    let low = stderr.to_lowercase();
    if low.contains("adsync") && (low.contains("not loaded") || low.contains("introuvable") || low.contains("was not loaded") || low.contains("n'a été trouvé")) {
        "Microsoft Entra Connect n'est pas installé sur ce serveur : la synchronisation se lance sur le serveur qui l'héberge.".into()
    } else if low.contains("busy") || low.contains("in progress") || low.contains("en cours") {
        "Une synchronisation est déjà en cours : réessayez dans une minute.".into()
    } else if low.contains("access") && low.contains("denied") || low.contains("accès refusé") {
        "Accès refusé : le compte du service AD Web doit être membre du groupe local « ADSyncOperators » (ou administrateur) sur ce serveur.".into()
    } else {
        let first = stderr.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("erreur inconnue");
        format!("Échec de la synchronisation : {}", first.chars().take(300).collect::<String>())
    }
}

impl AdSync for RealAdSync {
    #[cfg(windows)]
    fn start(&self, cycle: Cycle) -> Result<String, String> {
        let script = format!("Import-Module ADSync -ErrorAction Stop; (Start-ADSyncSyncCycle -PolicyType {} -ErrorAction Stop).Result", cycle.policy());
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script]).output()
            .map_err(|e| format!("PowerShell indisponible : {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && stdout.eq_ignore_ascii_case("Success") { Ok(stdout) }
        else { Err(explain(&format!("{}\n{stdout}", String::from_utf8_lossy(&out.stderr)))) }
    }

    #[cfg(windows)]
    fn runs(&self) -> Result<Vec<SyncRun>, String> {
        let script = "Import-Module ADSync -ErrorAction Stop; Get-ADSyncRunProfileResult -NumberRequested 10 | Select-Object RunProfileName,ConnectorName,Result,@{n='StartDate';e={$_.StartDate.ToString('s')}},@{n='EndDate';e={$_.EndDate.ToString('s')}} | ConvertTo-Json -Compress";
        let out = std::process::Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).output()
            .map_err(|e| format!("PowerShell indisponible : {e}"))?;
        if !out.status.success() { return Err(explain(&String::from_utf8_lossy(&out.stderr))); }
        Ok(parse_runs(&String::from_utf8_lossy(&out.stdout)))
    }

    #[cfg(not(windows))]
    fn start(&self, _cycle: Cycle) -> Result<String, String> {
        Err("Synchronisation disponible seulement sous Windows, sur le serveur Microsoft Entra Connect.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_history_is_parsed() {
        let one = r#"{"RunProfileName":"Export","ConnectorName":"x.onmicrosoft.com - AAD","Result":"completed-export-errors","StartDate":"2026-11-30T10:00:00","EndDate":"2026-11-30T10:00:05"}"#;
        let v = parse_runs(one);
        assert_eq!(v.len(), 1);
        assert!(!v[0].ok() && v[0].label().contains("erreurs d'export"));
        assert_eq!(parse_runs(&format!("[{one},{one}]")).len(), 2);
        assert!(parse_runs("").is_empty());
    }

    #[test]
    fn errors_are_explained() {
        assert!(explain("Import-Module : The specified module 'ADSync' was not loaded because no valid module file was found").contains("pas installé"));
        assert!(explain("System.InvalidOperationException: Connector: xxx is busy.").contains("déjà en cours"));
        assert!(explain("Access is denied.").contains("ADSyncOperators"));
        assert_eq!(Cycle::parse("initial"), Cycle::Initial);
        assert_eq!(Cycle::parse("n'importe quoi"), Cycle::Delta);
    }
}
