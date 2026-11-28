//! Primitives de sécurité, portées de core/security.py avec des tests.

use crate::{AdError, Result};
use hmac::{Hmac, Mac};
use rand::{Rng, distributions::Alphanumeric, seq::SliceRandom, thread_rng};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Échappement RFC 4515 des filtres LDAP (y compris '/' comme dans l'original Python).
pub fn escape_ldap_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            '/' => out.push_str("\\2f"),
            _ => out.push(c),
        }
    }
    out
}

/// Échappement d'une valeur de DN (RFC 4514).
pub fn escape_dn_value(value: &str) -> String {
    let len = value.chars().count();
    let mut out = String::with_capacity(value.len() + 4);
    for (i, c) in value.chars().enumerate() {
        match c {
            '\\' | ',' | '+' | '"' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\00"),
            ' ' if i == 0 || i + 1 == len => out.push_str("\\20"),
            '#' if i == 0 => out.push_str("\\23"),
            _ => out.push(c),
        }
    }
    out
}

/// « DC=laprovidence,DC=local » -> « laprovidence.local »
pub fn domain_key(base_dn: &str) -> String {
    base_dn
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            let (k, v) = part.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("dc") {
                Some(v.trim().to_ascii_lowercase())
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// « laprovidence.local » -> « DC=laprovidence,DC=local »
pub fn base_dn_of(dns_name: &str) -> String {
    dns_name
        .trim()
        .trim_matches('.')
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| format!("DC={p}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn netbios_of(username: &str) -> String {
    username
        .split_once('\\')
        .map(|(netbios, _)| netbios.to_ascii_uppercase())
        .unwrap_or_default()
}

/// Vérifie qu'un DN cible appartient bien au domaine (empêche l'injection de DN).
pub fn dn_within(dn: &str, base_dn: &str) -> bool {
    let d = dn.trim().to_ascii_lowercase();
    let b = base_dn.trim().to_ascii_lowercase();
    !d.is_empty() && !b.is_empty()
        && !d.contains(['(', ')', '*', '\0'])
        && (d == b || d.ends_with(&format!(",{b}")))
}

/// Valeur `unicodePwd` attendue par AD : mot de passe entre guillemets, UTF-16LE.
pub fn unicode_pwd(password: &str) -> Vec<u8> {
    format!("\"{password}\"").encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Contrôles du changement de mot de passe personnel (jamais journalisés) :
/// ancien présent, confirmation identique, nouveau différent, 12 à 128 caractères, sans contrôle.
pub fn validate_new_password(old: &str, new: &str, confirm: &str) -> std::result::Result<(), &'static str> {
    if old.is_empty() { return Err("ancien mot de passe requis"); }
    if new != confirm { return Err("la confirmation ne correspond pas"); }
    if new == old { return Err("le nouveau mot de passe doit différer de l'ancien"); }
    let n = new.chars().count();
    if !(12..=128).contains(&n) { return Err("le nouveau mot de passe doit faire 12 à 128 caractères"); }
    if new.chars().any(char::is_control) { return Err("caractères de contrôle interdits"); }
    Ok(())
}

#[cfg(test)]
mod pwd_tests {
    use super::*;

    #[test]
    fn unicode_pwd_is_quoted_utf16le() {
        assert_eq!(unicode_pwd("ab"), vec![b'"', 0, b'a', 0, b'b', 0, b'"', 0]);
        assert_eq!(unicode_pwd("é").len(), 6);
    }

    #[test]
    fn new_password_rules() {
        let good = "Nouveau-Secret-42";
        assert!(validate_new_password("ancien", good, good).is_ok());
        assert!(validate_new_password("", good, good).is_err());
        assert!(validate_new_password("ancien", good, "autre").is_err());
        assert!(validate_new_password(good, good, good).is_err());
        assert!(validate_new_password("ancien", "court", "court").is_err());
        assert!(validate_new_password("ancien", "Nouveau\nSecret42!", "Nouveau\nSecret42!").is_err());
    }
}

#[cfg(test)]
mod dn_tests {
    use super::*;

    #[test]
    fn dn_must_stay_inside_base() {
        assert!(dn_within("CN=Jean,OU=Users,DC=selest,DC=local", "DC=selest,DC=local"));
        assert!(dn_within("DC=selest,DC=local", "DC=selest,DC=local"));
        assert!(!dn_within("CN=Admin,DC=autre,DC=local", "DC=selest,DC=local"));
        assert!(!dn_within("CN=Jean,DC=selest,DC=local,DC=evil", "DC=selest,DC=local"));
        assert!(!dn_within("CN=*(objectClass=*),DC=selest,DC=local", "DC=selest,DC=local"));
    }
}

pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Neutralise le CSS personnalisé avant injection dans un bloc <style>.
pub fn sanitize_css(value: &str) -> String {
    let mut result = value.replace('<', "");
    loop {
        let mut changed = false;
        for pattern in ["javascript:", "expression(", "behavior:", "vbscript:"] {
            loop {
                let lower = result.to_ascii_lowercase();
                match lower.find(pattern) {
                    Some(pos) => {
                        result.replace_range(pos..pos + pattern.len(), "");
                        changed = true;
                    }
                    None => break,
                }
            }
        }
        if !changed {
            return result;
        }
    }
}

pub fn random_token(len: usize) -> String {
    thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// Mot de passe aléatoire contenant au moins une minuscule, majuscule, chiffre et symbole.
pub fn generate_password(len: usize) -> String {
    let len = len.clamp(12, 64);
    let lower: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    let upper: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    let digit: &[u8] = b"23456789";
    let symbol: &[u8] = b"!@#$%^&*-_=+?";
    let mut rng = thread_rng();
    let mut chars: Vec<char> = [lower, upper, digit, symbol]
        .iter()
        .map(|set| (*set.choose(&mut rng).unwrap_or(&b'a') as char))
        .collect();
    let all: Vec<u8> = [lower, upper, digit, symbol].concat();
    while chars.len() < len {
        chars.push(*all.choose(&mut rng).unwrap_or(&b'a') as char);
    }
    chars.shuffle(&mut rng);
    chars.into_iter().collect()
}

pub fn hmac_hex(secret: &str, data: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepte toute cle");
    mac.update(data.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Empreinte SHA-256 (hexadécimale) d'une valeur : pour les codes de secours MFA.
pub fn sha256_hex(value: &str) -> String {
    use sha2::Digest;
    hex_encode(&Sha256::digest(value.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn csrf_token(secret: &str, session_id: &str) -> String {
    hmac_hex(secret, &format!("csrf:{session_id}"))
}

pub fn verify_csrf(secret: &str, session_id: &str, presented: &str) -> Result<()> {
    let expected = csrf_token(secret, session_id);
    if expected.len() != presented.len()
        || expected
            .bytes()
            .zip(presented.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return Err(AdError::Csrf);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_filter_escapes_rfc4515() {
        assert_eq!(escape_ldap_filter(r"a*b(c)\d/e"), "a\\2ab\\28c\\29\\5cd\\2fe");
        assert_eq!(escape_ldap_filter(""), "");
    }

    #[test]
    fn dn_value_escapes_special_and_edges() {
        assert_eq!(escape_dn_value("Dupont, Jean"), "Dupont\\, Jean");
        assert_eq!(escape_dn_value(" lead "), "\\20lead\\20");
        assert_eq!(escape_dn_value("#ticket"), "\\23ticket");
    }

    #[test]
    fn domain_conversions_roundtrip() {
        assert_eq!(domain_key("DC=laprovidence,DC=local"), "laprovidence.local");
        assert_eq!(base_dn_of("laprovidence.local"), "DC=laprovidence,DC=local");
        assert_eq!(netbios_of("LAPROVIDENCE\\admin"), "LAPROVIDENCE");
    }

    #[test]
    fn html_escaping_blocks_injection() {
        assert_eq!(escape_html("<script>\"x\"</script>"), "&lt;script&gt;&quot;x&quot;&lt;/script&gt;");
    }

    #[test]
    fn css_sanitizer_removes_nested_vectors() {
        assert_eq!(sanitize_css("color:red;</style><script>"), "color:red;/style>script>");
        assert_eq!(sanitize_css("background: javajavascript:script:url(x)"), "background: url(x)");
    }

    #[test]
    fn generated_password_has_all_classes() {
        let p = generate_password(20);
        assert_eq!(p.len(), 20);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
    }

    #[test]
    fn csrf_token_is_bound_to_session_and_verified() {
        let token = csrf_token("secret-secret-secret", "session-1");
        assert!(verify_csrf("secret-secret-secret", "session-1", &token).is_ok());
        assert!(verify_csrf("secret-secret-secret", "session-2", &token).is_err());
        assert!(verify_csrf("secret-secret-secret", "session-1", "wrong").is_err());
    }
}
