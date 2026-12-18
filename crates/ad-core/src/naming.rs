//! Règle de nommage des nouveaux comptes : forme de l'identifiant (`mdupont`, `marc.dupont`…), forme du nom
//! affiché et domaine (suffixe UPN) proposé par défaut. Une règle par domaine, dans `nommage.json`.
//! Le formulaire de création applique la même règle côté navigateur (`static/app.js`) ; le serveur
//! la réapplique quand un champ arrive vide.

use crate::{jsonstore, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Path, PathBuf}};

/// Forme de l'identifiant de connexion (sAMAccountName et partie gauche de l'UPN).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginPattern {
    /// mdupont
    #[default]
    InitialSurname,
    /// m.dupont
    InitialDotSurname,
    /// marc.dupont
    FirstDotSurname,
    /// marcdupont
    FirstSurname,
    /// dupontm
    SurnameInitial,
    /// dupont.marc
    SurnameDotFirst,
}

impl LoginPattern {
    pub const ALL: [LoginPattern; 6] = [Self::InitialSurname, Self::InitialDotSurname, Self::FirstDotSurname,
        Self::FirstSurname, Self::SurnameInitial, Self::SurnameDotFirst];
    /// Code transmis au formulaire et au script.
    pub fn code(self) -> &'static str {
        match self {
            Self::InitialSurname => "initial_surname", Self::InitialDotSurname => "initial_dot_surname",
            Self::FirstDotSurname => "first_dot_surname", Self::FirstSurname => "first_surname",
            Self::SurnameInitial => "surname_initial", Self::SurnameDotFirst => "surname_dot_first",
        }
    }
    pub fn parse(s: &str) -> Option<Self> { Self::ALL.into_iter().find(|p| p.code() == s.trim()) }
    pub fn example(self) -> &'static str {
        match self {
            Self::InitialSurname => "mdupont", Self::InitialDotSurname => "m.dupont", Self::FirstDotSurname => "marc.dupont",
            Self::FirstSurname => "marcdupont", Self::SurnameInitial => "dupontm", Self::SurnameDotFirst => "dupont.marc",
        }
    }
}

/// Forme du nom affiché (et du nom de l'objet dans l'annuaire).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayPattern {
    /// Marc Dupont (tel que saisi)
    #[default]
    FirstSurname,
    /// Marc DUPONT
    FirstUpperSurname,
    /// DUPONT Marc
    UpperSurnameFirst,
    /// Dupont Marc
    SurnameFirst,
}

impl DisplayPattern {
    pub const ALL: [DisplayPattern; 4] = [Self::FirstSurname, Self::FirstUpperSurname, Self::UpperSurnameFirst, Self::SurnameFirst];
    pub fn code(self) -> &'static str {
        match self {
            Self::FirstSurname => "first_surname", Self::FirstUpperSurname => "first_upper_surname",
            Self::UpperSurnameFirst => "upper_surname_first", Self::SurnameFirst => "surname_first",
        }
    }
    pub fn parse(s: &str) -> Option<Self> { Self::ALL.into_iter().find(|p| p.code() == s.trim()) }
    pub fn example(self) -> &'static str {
        match self {
            Self::FirstSurname => "Marc Dupont", Self::FirstUpperSurname => "Marc DUPONT",
            Self::UpperSurnameFirst => "DUPONT Marc", Self::SurnameFirst => "Dupont Marc",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamingRule {
    #[serde(default)]
    pub login: LoginPattern,
    #[serde(default)]
    pub display: DisplayPattern,
    /// Domaine proposé par défaut pour l'UPN (vide = domaine DNS de l'annuaire).
    #[serde(default)]
    pub upn_suffix: String,
}

/// Minuscules ASCII sans accents ; seuls lettres, chiffres et tirets internes sont conservés
/// (« Jean-Pierre » → « jean-pierre », « D'Arc » → « darc », « Lætitia » → « laetitia »).
pub fn ascii_part(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().chars().flat_map(char::to_lowercase) {
        let rep: &str = match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => "a", 'ç' => "c", 'è' | 'é' | 'ê' | 'ë' => "e",
            'ì' | 'í' | 'î' | 'ï' => "i", 'ñ' => "n", 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' => "o",
            'ù' | 'ú' | 'û' | 'ü' => "u", 'ý' | 'ÿ' => "y", 'œ' => "oe", 'æ' => "ae", 'ß' => "ss",
            '-' => "-",
            c if c.is_ascii_alphanumeric() => { out.push(c); continue; }
            _ => "",
        };
        out.push_str(rep);
    }
    let mut cleaned = String::new();
    for c in out.chars() { if c != '-' || !(cleaned.is_empty() || cleaned.ends_with('-')) { cleaned.push(c); } }
    cleaned.trim_end_matches('-').to_string()
}

/// Identifiant proposé par la règle (20 caractères au plus, limite de sAMAccountName) ; vide si prénom et nom vides.
pub fn login(p: LoginPattern, given: &str, surname: &str) -> String {
    let (g, s) = (ascii_part(given), ascii_part(surname));
    let i: String = g.chars().take(1).collect();
    let join = |a: &str, sep: &str, b: &str| if a.is_empty() || b.is_empty() { format!("{a}{b}") } else { format!("{a}{sep}{b}") };
    let raw = match p {
        LoginPattern::InitialSurname => join(&i, "", &s),
        LoginPattern::InitialDotSurname => join(&i, ".", &s),
        LoginPattern::FirstDotSurname => join(&g, ".", &s),
        LoginPattern::FirstSurname => join(&g, "", &s),
        LoginPattern::SurnameInitial => join(&s, "", &i),
        LoginPattern::SurnameDotFirst => join(&s, ".", &g),
    };
    raw.chars().take(20).collect::<String>().trim_end_matches(['.', '-']).to_string()
}

/// Nom affiché proposé par la règle.
pub fn display(p: DisplayPattern, given: &str, surname: &str) -> String {
    let (g, s) = (given.split_whitespace().collect::<Vec<_>>().join(" "), surname.split_whitespace().collect::<Vec<_>>().join(" "));
    let up = s.to_uppercase();
    let (a, b) = match p {
        DisplayPattern::FirstSurname => (g, s),
        DisplayPattern::FirstUpperSurname => (g, up),
        DisplayPattern::UpperSurnameFirst => (up, g),
        DisplayPattern::SurnameFirst => (s, g),
    };
    format!("{a} {b}").trim().to_string()
}

/// Règles par domaine (clé : domaine DNS en minuscules).
pub fn path(data_dir: &Path) -> PathBuf { data_dir.join("nommage.json") }

pub fn load(data_dir: &Path, domain: &str) -> NamingRule {
    jsonstore::read::<BTreeMap<String, NamingRule>>(&path(data_dir)).ok().flatten()
        .and_then(|m| m.get(&domain.to_ascii_lowercase()).cloned()).unwrap_or_default()
}

pub fn save(data_dir: &Path, domain: &str, rule: &NamingRule) -> Result<()> {
    jsonstore::ensure_private_dir(data_dir)?;
    let mut all = jsonstore::read::<BTreeMap<String, NamingRule>>(&path(data_dir))?.unwrap_or_default();
    all.insert(domain.to_ascii_lowercase(), rule.clone());
    // Archivage avant réécriture : une règle de nommage erronée est réversible.
    jsonstore::backup_before_write(&path(data_dir), data_dir)?;
    jsonstore::write_atomic(&path(data_dir), &all)
}

/// Suffixe UPN valide : nom DNS (lettres, chiffres, `.`, `-`).
pub fn valid_suffix(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_patterns_strip_accents_and_respect_the_20_char_limit() {
        let cases = [(LoginPattern::InitialSurname, "mdupont"), (LoginPattern::InitialDotSurname, "m.dupont"),
            (LoginPattern::FirstDotSurname, "marc.dupont"), (LoginPattern::FirstSurname, "marcdupont"),
            (LoginPattern::SurnameInitial, "dupontm"), (LoginPattern::SurnameDotFirst, "dupont.marc")];
        for (p, want) in cases {
            assert_eq!(login(p, "Marc", "DUPONT"), want);
            assert_eq!(p.example(), want);
            assert_eq!(LoginPattern::parse(p.code()), Some(p));
        }
        assert_eq!(login(LoginPattern::InitialSurname, "Élodie", "Le Gall-Kervéan"), "elegall-kervean");
        assert_eq!(login(LoginPattern::FirstDotSurname, "Lætitia", "D'Arc"), "laetitia.darc");
        assert_eq!(login(LoginPattern::FirstDotSurname, "", "Dupont"), "dupont");
        assert_eq!(login(LoginPattern::FirstDotSurname, "Maximilien-Alexandre", "Dupont"), "maximilien-alexandre");
        assert!(login(LoginPattern::FirstSurname, "Anne", "Xxxxxxxxxxxxxxxxxxxxxxxxx").chars().count() <= 20);
        assert_eq!(login(LoginPattern::InitialSurname, "", ""), "");
    }

    #[test]
    fn display_patterns() {
        assert_eq!(display(DisplayPattern::FirstSurname, " Marc ", "Dupont"), "Marc Dupont");
        assert_eq!(display(DisplayPattern::FirstUpperSurname, "Marc", "Le Gall"), "Marc LE GALL");
        assert_eq!(display(DisplayPattern::UpperSurnameFirst, "Marc", "Dupont"), "DUPONT Marc");
        assert_eq!(display(DisplayPattern::SurnameFirst, "", "Dupont"), "Dupont");
        for p in DisplayPattern::ALL { assert_eq!(DisplayPattern::parse(p.code()), Some(p)); assert_eq!(display(p, "Marc", "Dupont"), p.example()); }
    }

    #[test]
    fn rules_are_stored_per_domain() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load(d.path(), "example.local"), NamingRule::default());
        let r = NamingRule { login: LoginPattern::FirstDotSurname, display: DisplayPattern::FirstUpperSurname, upn_suffix: "exemple.fr".into() };
        save(d.path(), "EXAMPLE.local", &r).unwrap();
        assert_eq!(load(d.path(), "example.local"), r);
        assert_eq!(load(d.path(), "autre.local"), NamingRule::default());
        assert!(valid_suffix("exemple.fr") && !valid_suffix("a..b") && !valid_suffix("x y") && !valid_suffix(""));
    }

    /// Sorties de `ad-web/static/naming.js` (générées avec node) : le navigateur et le serveur
    /// doivent proposer exactement le même identifiant et le même nom affiché.
    #[test]
    fn browser_script_and_server_agree() {
        for line in include_str!("naming_parity.txt").lines() {
            let f: Vec<&str> = line.split('|').collect();
            let got = match f[0] {
                "L" => login(LoginPattern::parse(f[1]).unwrap(), f[2], f[3]),
                _ => display(DisplayPattern::parse(f[1]).unwrap(), f[2], f[3]),
            };
            assert_eq!(got, f[4], "{line}");
        }
    }
}
