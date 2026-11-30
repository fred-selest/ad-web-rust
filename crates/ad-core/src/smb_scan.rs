//! Partages SMB des serveurs du domaine (lecture seule) : `net view \\serveur /all`, soit l'énumération
//! NetShareEnum avec le compte du service AD Web. Aucune écriture, aucun script distant.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerShare {
    pub name: String,
    /// `Disque`, `Impression`, `IPC`…
    pub kind: String,
    pub comment: String,
}

impl ServerShare {
    /// Partage d'administration ou système (`C$`, `ADMIN$`, `IPC$`, `print$`).
    pub fn administrative(&self) -> bool { self.name.ends_with('$') }
    pub fn printer(&self) -> bool { let k = self.kind.to_lowercase(); k.starts_with("impr") || k.starts_with("print") }
}

/// Nom d'hôte sûr à placer dans une ligne de commande (lettres, chiffres, point, tiret).
pub fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !host.starts_with('-') && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Colonnes séparées par au moins deux espaces.
fn columns(line: &str) -> Vec<String> {
    line.split("  ").map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

/// Sortie de `net view \\serveur /all` (français ou anglais) -> partages.
pub fn parse_net_view(text: &str) -> Vec<ServerShare> {
    let mut out = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let t = line.trim_end();
        if t.trim_start().starts_with("---") { in_table = true; continue; }
        if !in_table || t.trim().is_empty() { continue; }
        let low = t.to_lowercase();
        if low.contains("commande s'est termin") || low.contains("command completed") { break; }
        let cols = columns(t);
        let Some(name) = cols.first() else { continue };
        let kind = cols.get(1).cloned().unwrap_or_default();
        // « Utilisé comme » (lettre de lecteur locale) est rare ; le commentaire est la dernière colonne.
        let comment = if cols.len() >= 3 { cols[cols.len() - 1].clone() } else { String::new() };
        let comment = if cols.len() >= 3 && comment.len() == 2 && comment.ends_with(':') { String::new() } else { comment };
        out.push(ServerShare { name: name.clone(), kind, comment });
    }
    out
}

/// Partages d'un serveur, avec un délai maximal ; `Err` = message lisible (injoignable, accès refusé…).
#[cfg(windows)]
pub fn scan(host: &str, timeout: std::time::Duration) -> Result<Vec<ServerShare>, String> {
    if !valid_host(host) { return Err("nom de serveur invalide".into()); }
    let mut child = std::process::Command::new("net").args(["view", &format!("\\\\{host}"), "/all"])
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()
        .map_err(|e| format!("commande net indisponible : {e}"))?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > timeout => { let _ = child.kill(); return Err("serveur injoignable (délai dépassé)".into()); }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = crate::ldap_dir::decode_cp850(&out.stdout);
    if out.status.success() { return Ok(parse_net_view(&stdout)); }
    let err = crate::ldap_dir::decode_cp850(&out.stderr);
    let low = format!("{err}{stdout}").to_lowercase();
    Err(if low.contains("53") || low.contains("introuvable") || low.contains("not found") { "serveur injoignable".into() }
        else if low.contains(" 5") || low.contains("accès refusé") || low.contains("access is denied") { "accès refusé".into() }
        else { err.lines().find(|l| !l.trim().is_empty()).unwrap_or("erreur inconnue").trim().chars().take(200).collect() })
}

#[cfg(not(windows))]
pub fn scan(_host: &str, _timeout: std::time::Duration) -> Result<Vec<ServerShare>, String> {
    Err("énumération des partages disponible seulement sous Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_view_output_is_parsed_in_french_and_english() {
        let fr = "Ressources partagées de \\\\SRV-FICHIERS\r\n\r\nPartages de fichiers\r\n\r\nNom du partage  Type        Utilisé comme  Commentaire\r\n\r\n-------------------------------------------------------------------------------\r\nADMIN$          Disque                     Administration à distance\r\nCommun          Disque                     Dossier de l'équipe\r\nIPC$            IPC                        IPC distant\r\nNETLOGON        Disque                     Partage de serveur d'accès\r\nImprimante RDC  Impression                 Imprimante du rez-de-chaussée\r\nPerso$          Disque\r\nLa commande s'est terminée correctement.\r\n";
        let v = parse_net_view(fr);
        assert_eq!(v.len(), 6, "{v:?}");
        assert_eq!((v[1].name.as_str(), v[1].kind.as_str(), v[1].comment.as_str()), ("Commun", "Disque", "Dossier de l'équipe"));
        assert!(v[0].administrative() && !v[1].administrative() && v[4].printer());
        assert_eq!(v[4].name, "Imprimante RDC", "nom avec un espace");
        assert_eq!(v[5].comment, "");
        let en = "Shared resources at \\\\SRV\n\nShare name  Type  Used as  Comment\n\n-----------------------\nData        Disk           Company data\nThe command completed successfully.\n";
        assert_eq!(parse_net_view(en), [ServerShare { name: "Data".into(), kind: "Disk".into(), comment: "Company data".into() }]);
        assert!(valid_host("srv-fichiers.example.local") && !valid_host("a b") && !valid_host("x&calc") && !valid_host("-x"));
    }
}
