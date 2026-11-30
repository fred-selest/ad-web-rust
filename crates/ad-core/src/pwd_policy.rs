//! Modification de la stratégie de mot de passe et de verrouillage du domaine (porté de `/admin/password`).
//!
//! La stratégie du domaine est définie par la GPO « Default Domain Policy » : ses réglages de sécurité
//! (`Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`, section `[System Access]`) sont réappliqués par les
//! contrôleurs à chaque rafraîchissement. Modifier seulement les attributs de l'objet domaine serait donc annulé.
//! On modifie le fichier de la GPO, on incrémente sa version (`GPT.INI` + attribut `versionNumber`) pour que les
//! contrôleurs la relisent, et on écrit aussi les attributs du domaine pour un effet immédiat.

use crate::models::PasswordPolicy;
use serde::{Deserialize, Serialize};

/// GUID fixe de la « Default Domain Policy » (identique dans tous les domaines).
pub const DEFAULT_DOMAIN_POLICY: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";
/// Chemin du fichier de sécurité dans le dossier SYSVOL de la GPO.
pub const INF_PATH: [&str; 5] = ["Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"];

/// Nouvelle stratégie demandée. Durées en jours ou minutes ; 0 = « jamais » pour l'âge maximal et la durée de
/// verrouillage (déverrouillage par un administrateur).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEdit {
    pub min_length: u32,
    pub history: u32,
    pub max_age_days: u32,
    pub min_age_days: u32,
    pub complexity: bool,
    pub lockout_threshold: u32,
    pub lockout_duration_min: u32,
    pub lockout_window_min: u32,
}

impl PolicyEdit {
    /// Valeurs actuelles, pour pré-remplir le formulaire.
    pub fn from_policy(p: &PasswordPolicy) -> Self {
        Self { min_length: p.min_length, history: p.history, max_age_days: p.max_age_days.unwrap_or(0) as u32,
               min_age_days: p.min_age_days as u32, complexity: p.complexity, lockout_threshold: p.lockout_threshold,
               lockout_duration_min: p.lockout_duration_min.unwrap_or(0) as u32, lockout_window_min: p.lockout_window_min as u32 }
    }

    /// Bornes de Windows (console GPMC) et cohérence entre les valeurs.
    pub fn validate(&self) -> Result<(), String> {
        let range = |v: u32, lo: u32, hi: u32, what: &str| if v < lo || v > hi { Err(format!("{what} : entre {lo} et {hi}")) } else { Ok(()) };
        range(self.min_length, 0, 14, "longueur minimale (au-delà de 14, utilisez une stratégie affinée PSO)")?;
        range(self.history, 0, 24, "historique")?;
        range(self.max_age_days, 0, 999, "durée de vie maximale (jours, 0 = jamais)")?;
        range(self.min_age_days, 0, 998, "durée de vie minimale (jours)")?;
        if self.max_age_days > 0 && self.min_age_days >= self.max_age_days {
            return Err("la durée de vie minimale doit être inférieure à la durée maximale".into());
        }
        range(self.lockout_threshold, 0, 999, "seuil de verrouillage (0 = jamais)")?;
        if self.lockout_threshold > 0 {
            range(self.lockout_window_min, 1, 99_999, "fenêtre d'observation (minutes)")?;
            range(self.lockout_duration_min, 0, 99_999, "durée de verrouillage (minutes, 0 = déverrouillage manuel)")?;
            if self.lockout_duration_min > 0 && self.lockout_duration_min < self.lockout_window_min {
                return Err("la durée de verrouillage doit être au moins égale à la fenêtre d'observation".into());
            }
        }
        Ok(())
    }

    /// Lignes de la section `[System Access]` (format secedit). `-1` = jamais / manuel.
    pub fn inf_values(&self) -> Vec<(&'static str, String)> {
        let never = |v: u32| if v == 0 { "-1".to_string() } else { v.to_string() };
        let mut v = vec![
            ("MinimumPasswordAge", self.min_age_days.to_string()),
            ("MaximumPasswordAge", never(self.max_age_days)),
            ("MinimumPasswordLength", self.min_length.to_string()),
            ("PasswordComplexity", u32::from(self.complexity).to_string()),
            ("PasswordHistorySize", self.history.to_string()),
            ("LockoutBadCount", self.lockout_threshold.to_string()),
        ];
        if self.lockout_threshold > 0 {
            v.push(("ResetLockoutCount", self.lockout_window_min.to_string()));
            v.push(("LockoutDuration", never(self.lockout_duration_min)));
        }
        v
    }

    /// Attributs de l'objet domaine (durées en intervalles de 100 ns négatifs ; « jamais » = valeur minimale).
    pub fn domain_attributes(&self) -> Vec<(&'static str, String)> {
        const NEVER: &str = "-9223372036854775808";
        let ticks = |seconds: i64| (-seconds * 10_000_000).to_string();
        let mut v = vec![
            ("minPwdLength", self.min_length.to_string()),
            ("pwdHistoryLength", self.history.to_string()),
            ("maxPwdAge", if self.max_age_days == 0 { NEVER.to_string() } else { ticks(i64::from(self.max_age_days) * 86_400) }),
            ("minPwdAge", ticks(i64::from(self.min_age_days) * 86_400)),
            ("lockoutThreshold", self.lockout_threshold.to_string()),
        ];
        if self.lockout_threshold > 0 {
            v.push(("lockOutObservationWindow", ticks(i64::from(self.lockout_window_min) * 60)));
            v.push(("lockoutDuration", if self.lockout_duration_min == 0 { NEVER.to_string() } else { ticks(i64::from(self.lockout_duration_min) * 60) }));
        }
        v
    }

    /// `pwdProperties` : seul le bit de complexité (1) change, les autres options du domaine sont conservées.
    pub fn pwd_properties(&self, current: u32) -> u32 { if self.complexity { current | 1 } else { current & !1 } }

    /// Résumé lisible pour le journal.
    pub fn summary(&self) -> String {
        format!("longueur {} · historique {} · durée max {} j · durée min {} j · complexité {} · verrouillage {} essai(s) / {} min / fenêtre {} min",
            self.min_length, self.history, self.max_age_days, self.min_age_days, if self.complexity { "oui" } else { "non" },
            self.lockout_threshold, self.lockout_duration_min, self.lockout_window_min)
    }
}

/// Texte d'un fichier INF : UTF-16LE avec BOM (format de secedit) ou ANSI/UTF-8. Renvoie (texte, UTF-16 ?).
pub fn decode_inf(bytes: &[u8]) -> (String, bool) {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        (String::from_utf16_lossy(&units), true)
    } else {
        (String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)).into_owned(), false)
    }
}

pub fn encode_inf(text: &str, utf16: bool) -> Vec<u8> {
    if !utf16 { return text.as_bytes().to_vec(); }
    let mut out = vec![0xFF, 0xFE];
    out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    out
}

/// Remplace (ou ajoute) les clés de `[System Access]`, sans toucher au reste du fichier. Fichier vide = fichier
/// minimal valide pour secedit.
pub fn apply_to_inf(text: &str, values: &[(&str, String)]) -> String {
    let nl = if text.contains("\r\n") || text.is_empty() { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = if text.trim().is_empty() {
        vec!["[Unicode]".into(), "Unicode=yes".into(), "[Version]".into(), "signature=\"$CHICAGO$\"".into(), "Revision=1".into()]
    } else { text.lines().map(str::to_string).collect() };
    let is_section = |l: &str| l.trim_start().starts_with('[');
    let start = match lines.iter().position(|l| l.trim().eq_ignore_ascii_case("[System Access]")) {
        Some(i) => i,
        None => { lines.push("[System Access]".into()); lines.len() - 1 }
    };
    let end = lines.iter().enumerate().skip(start + 1).find(|(_, l)| is_section(l)).map(|(i, _)| i).unwrap_or(lines.len());
    let mut section: Vec<String> = lines[start + 1..end].to_vec();
    for (key, value) in values {
        let line = format!("{key} = {value}");
        match section.iter().position(|l| l.split('=').next().is_some_and(|k| k.trim().eq_ignore_ascii_case(key))) {
            Some(i) => section[i] = line,
            None => section.push(line),
        }
    }
    let mut out: Vec<String> = lines[..=start].to_vec();
    out.extend(section);
    out.extend(lines[end..].iter().cloned());
    let mut s = out.join(nl);
    s.push_str(nl);
    s
}

/// Nouvelle version de la GPO après une modification de la partie « ordinateur » (16 bits de poids faible).
pub fn bump_machine_version(version: u32) -> u32 {
    let (user, machine) = (version >> 16, version & 0xFFFF);
    (user << 16) | ((machine + 1) & 0xFFFF).max(1)
}

/// `GPT.INI` : lit et remplace `Version=` ; renvoie (nouveau texte, nouvelle version).
pub fn bump_gpt_ini(text: &str) -> (String, u32) {
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut version = 0u32;
    let mut found = false;
    let mut lines: Vec<String> = text.lines().map(|l| {
        if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("Version") {
                found = true;
                version = bump_machine_version(v.trim().parse().unwrap_or(0));
                return format!("Version={version}");
            }
        }
        l.to_string()
    }).collect();
    if !found {
        version = bump_machine_version(0);
        if !lines.iter().any(|l| l.trim().eq_ignore_ascii_case("[General]")) { lines.insert(0, "[General]".into()); }
        lines.push(format!("Version={version}"));
    }
    let mut s = lines.join(nl);
    s.push_str(nl);
    (s, version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit() -> PolicyEdit {
        PolicyEdit { min_length: 12, history: 24, max_age_days: 0, min_age_days: 1, complexity: true,
                     lockout_threshold: 10, lockout_duration_min: 15, lockout_window_min: 15 }
    }

    #[test]
    fn validation_follows_windows_bounds() {
        assert!(edit().validate().is_ok());
        for bad in [PolicyEdit { min_length: 15, ..edit() }, PolicyEdit { history: 25, ..edit() },
                    PolicyEdit { max_age_days: 30, min_age_days: 30, ..edit() },
                    PolicyEdit { lockout_duration_min: 5, lockout_window_min: 15, ..edit() },
                    PolicyEdit { lockout_window_min: 0, ..edit() }] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(PolicyEdit { lockout_threshold: 0, lockout_window_min: 0, ..edit() }.validate().is_ok(), "sans verrouillage, fenêtre libre");
    }

    #[test]
    fn inf_section_is_updated_in_place_and_keeps_other_settings() {
        let original = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordAge = 1\r\nMaximumPasswordAge = 42\r\nMinimumPasswordLength = 7\r\nLSAAnonymousNameLookup = 0\r\n[Kerberos Policy]\r\nMaxTicketAge = 10\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\n";
        let out = apply_to_inf(original, &edit().inf_values());
        assert!(out.contains("MaximumPasswordAge = -1\r\n") && out.contains("MinimumPasswordLength = 12\r\n"), "{out}");
        assert!(out.contains("LSAAnonymousNameLookup = 0") && out.contains("[Kerberos Policy]\r\nMaxTicketAge = 10"), "autres réglages conservés");
        assert!(out.contains("LockoutBadCount = 10\r\nResetLockoutCount = 15\r\nLockoutDuration = 15"));
        assert_eq!(out.matches("[System Access]").count(), 1);
        // Section absente : ajoutée.
        let added = apply_to_inf("[Version]\nRevision=1\n", &edit().inf_values());
        assert!(added.contains("[System Access]\nMinimumPasswordAge = 1"));
        // UTF-16 aller-retour.
        let bytes = encode_inf(&out, true);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        assert_eq!(decode_inf(&bytes), (out.clone(), true));
    }

    #[test]
    fn versions_and_domain_attributes() {
        assert_eq!(bump_machine_version(0x0003_0007), 0x0003_0008);
        assert_eq!(bump_machine_version(0x0001_FFFF), 0x0001_0001, "débordement : jamais 0");
        let (ini, v) = bump_gpt_ini("[General]\r\nVersion=65543\r\ndisplayName=Nouvel objet GPO\r\n");
        assert_eq!(v, 65544);
        assert!(ini.contains("Version=65544\r\n") && ini.contains("displayName="));
        let attrs: std::collections::HashMap<_, _> = edit().domain_attributes().into_iter().collect();
        assert_eq!(attrs["maxPwdAge"], "-9223372036854775808");
        assert_eq!(attrs["minPwdAge"], "-864000000000");
        assert_eq!(attrs["lockoutDuration"], "-9000000000");
        assert!(!attrs.contains_key("pwdProperties"));
        assert_eq!(edit().pwd_properties(16), 17, "chiffrement réversible conservé");
        assert_eq!(PolicyEdit { complexity: false, ..edit() }.pwd_properties(17), 16);
    }
}
