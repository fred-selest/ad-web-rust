//! Test de robustesse d'un mot de passe (porté de `/admin/check-password-strength` du Python), comparé à la
//! stratégie du domaine. Le mot de passe testé n'est jamais journalisé ni réaffiché.

use crate::models::PasswordPolicy;

/// Mots de passe et racines parmi les plus utilisés (francophones compris), comparés sans casse ni chiffres finaux.
const COMMON: &[&str] = &[
    "password", "motdepasse", "azerty", "qwerty", "123456", "admin", "administrateur", "bonjour", "soleil", "welcome",
    "letmein", "secret", "changeme", "loulou", "doudou", "chouchou", "marseille", "paris", "football", "iloveyou",
    "jetaime", "test", "user", "utilisateur", "default", "passw0rd", "p@ssw0rd", "p@ssword", "azertyuiop", "qwertyuiop",
    "abc123", "000000", "111111", "123123", "princesse", "nicolas", "julien", "camille", "dragon", "master",
];
const SEQUENCES: &[&str] = &["0123456789", "abcdefghijklmnopqrstuvwxyz", "azertyuiop", "qwertyuiop", "qsdfghjklm", "asdfghjkl", "wxcvbn", "zxcvbnm"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// 0 (très faible) à 4 (très robuste).
    pub score: u8,
    pub length: usize,
    /// Catégories présentes : minuscules, majuscules, chiffres, symboles.
    pub classes: [bool; 4],
    /// Estimation grossière (bits), pénalités comprises.
    pub entropy_bits: u32,
    /// Points faibles, en clair.
    pub issues: Vec<String>,
    /// Conformité à la stratégie du domaine (`None` : stratégie non lue).
    pub policy_ok: Option<bool>,
}

impl Assessment {
    pub fn label(&self) -> &'static str {
        match self.score { 0 => "très faible", 1 => "faible", 2 => "moyen", 3 => "robuste", _ => "très robuste" }
    }
}

/// `context` : mots à ne pas retrouver dans le mot de passe (identifiant, nom, domaine…), comparés sans casse.
pub fn assess(password: &str, policy: Option<&PasswordPolicy>, context: &[&str]) -> Assessment {
    let length = password.chars().count();
    let classes = [
        password.chars().any(|c| c.is_lowercase()),
        password.chars().any(|c| c.is_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ];
    let pool: u32 = [26, 26, 10, 33].iter().zip(classes).filter(|(_, on)| *on).map(|(n, _)| n).sum::<u32>().max(1);
    // Longueur utile : une suite du même caractère compte pour un seul (« aaaa » n'apporte rien).
    let mut useful: Vec<char> = password.chars().collect();
    useful.dedup();
    let mut bits = (useful.len() as f64 * f64::from(pool).log2()) as i64;
    let mut issues = Vec::new();
    let lower = password.to_lowercase();
    let core: String = lower.trim_end_matches(|c: char| c.is_ascii_digit() || !c.is_alphanumeric()).to_string();

    if length < 12 { issues.push(format!("trop court ({length} caractères) : visez au moins 12, idéalement 16")); }
    let n_classes = classes.iter().filter(|c| **c).count();
    if n_classes < 3 { issues.push("mélangez au moins 3 types de caractères (minuscules, majuscules, chiffres, symboles)".into()); }
    let leet: String = core.chars().map(|c| match c { '@' | '4' => 'a', '3' => 'e', '1' | '!' => 'i', '0' => 'o', '$' | '5' => 's', _ => c }).collect();
    if COMMON.iter().any(|w| core == *w || leet == *w || (w.len() >= 5 && (core.contains(w) || leet.contains(w)))) {
        issues.push("contient un mot de passe très courant".into());
        bits = bits.min(20);
    }
    for word in context.iter().map(|w| w.trim().to_lowercase()).filter(|w| w.chars().count() >= 3) {
        if lower.contains(&word) { issues.push("contient votre identifiant, votre nom ou le nom du domaine".into()); bits -= 20; break; }
    }
    if SEQUENCES.iter().any(|s| (0..s.len().saturating_sub(3)).any(|i| s.get(i..i + 4).is_some_and(|q| lower.contains(q)))) {
        issues.push("contient une suite de clavier ou d'alphabet (1234, abcd, azer…)".into());
        bits -= 10;
    }
    let chars: Vec<char> = password.chars().collect();
    if chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) { issues.push("contient un caractère répété 3 fois ou plus".into()); bits -= 8; }
    if (1990..=2035).any(|y| lower.contains(&y.to_string())) { issues.push("contient une année (facile à deviner)".into()); bits -= 8; }

    let policy_ok = policy.map(|p| {
        let mut ok = true;
        if (length as u32) < p.min_length { ok = false; issues.push(format!("non conforme : la stratégie du domaine exige {} caractères au moins", p.min_length)); }
        if p.complexity && n_classes < 3 { ok = false; issues.push("non conforme : la stratégie du domaine exige 3 types de caractères".into()); }
        ok
    });
    let bits = bits.max(0) as u32;
    let score = match bits { 0..=27 => 0, 28..=44 => 1, 45..=59 => 2, 60..=79 => 3, _ => 4 };
    Assessment { score, length, classes, entropy_bits: bits, issues, policy_ok }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(min: u32, complexity: bool) -> PasswordPolicy {
        PasswordPolicy { min_length: min, history: 24, max_age_days: None, min_age_days: 1, complexity, reversible: false,
                         lockout_threshold: 5, lockout_duration_min: Some(30), lockout_window_min: 30, fine_grained: vec![] }
    }

    #[test]
    fn weak_and_common_passwords_score_low() {
        for pw in ["azerty", "Password1", "P@ssw0rd2024!", "Soleil123!", "aaaaaaaaaaaa"] {
            let a = assess(pw, None, &[]);
            assert!(a.score <= 1, "{pw} -> {a:?}");
            assert!(!a.issues.is_empty());
        }
        assert!(assess("Jdupont-Mars!93", None, &["jdupont"]).issues.iter().any(|i| i.contains("identifiant")));
    }

    #[test]
    fn long_random_passwords_score_high_and_match_policy() {
        let generated = crate::security::generate_password(20);
        let a = assess(&generated, Some(&policy(12, true)), &[]);
        assert!(a.score >= 3 && a.policy_ok == Some(true), "{generated} -> {a:?}");
        let b = assess("Vk7#pQ2m!Lx9", Some(&policy(14, true)), &[]);
        assert_eq!(b.policy_ok, Some(false), "trop court pour la stratégie");
        assert!(b.issues.iter().any(|i| i.contains("14 caractères")));
        let c = assess("correcthorsebatterystaple", Some(&policy(8, true)), &[]);
        assert_eq!(c.policy_ok, Some(false), "complexité AD non respectée malgré la longueur");
        assert_eq!(assess("x", None, &[]).label(), "très faible");
    }
}
