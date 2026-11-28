//! MFA (TOTP RFC 6238) : seeds stockés dans `data/mfa/<hash>`, jamais dans le cookie ni l'audit.

use crate::{AdError, Result};
use std::{collections::HashMap, path::Path, time::{Duration, SystemTime, UNIX_EPOCH}};

/// Nombre maximal de tentatives de code avant que la session en attente soit reprise.
pub const MAX_MFA_ATTEMPTS: u8 = 5;

/// Graine TOTP + codes de secours (hachés) d'un compte, persistée dans `data/mfa/`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct MfaRecord {
    /// Secret base32 (RFC 4648, sans remplissage).
    pub secret: String,
    pub codes: Vec<String>,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn totp_of(secret_b32: &str) -> Result<totp_rs::TOTP> {
    let secret = totp_rs::Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|e| AdError::Config(format!("secret TOTP invalide : {e:?}")))?;
    totp_rs::TOTP::new(totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, String::new())
        .map_err(|e| AdError::Config(format!("TOTP : {e:?}")))
}

/// URI `otpauth://` à présenter UNE seule fois (après le bind LDAP, avant le code).
pub fn otpauth_uri(secret_b32: &str, account: &str) -> Result<String> {
    let totp = totp_of(secret_b32)?;
    Ok(totp.get_url())
}

/// Vérification d'un code (skew ±1 pas de 30 s).
pub fn verify_code(secret_b32: &str, code: &str) -> Result<bool> {
    let totp = totp_of(secret_b32)?;
    Ok(totp.check(code.trim(), now_secs()))
}

/// Clé de stockage d'un compte : empreinte SHA-256 du nom normalisé, jamais le nom en clair.
pub fn account_key(username: &str) -> String {
    crate::security::sha256_hex(&username.trim().to_ascii_lowercase())
}

/// Codes de secours : stockés hachés, comparés en temps constant.
pub fn verify_recovery(record: &MfaRecord, code: &str) -> bool {
    let presented = crate::security::sha256_hex(code.trim());
    record.codes.iter().any(|h| constant_time_eq(h, &presented))
}

/// Génère un secret base32 pour l'enrôlement.
pub fn generate_secret() -> String {
    match totp_rs::Secret::generate_secret().to_encoded() {
        totp_rs::Secret::Encoded(s) => s,
        _ => unreachable!("to_encoded renvoie toujours Encoded"),
    }
}

/// Comparaison en temps constant (codes de secours et codes TOTP).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

/// Store des graines MFA : un fichier JSON par empreinte de compte, dans `<data_dir>/mfa`.
pub struct MfaStore {
    dir: std::path::PathBuf,
    /// Empreintes déjà lues (le fichier ne change que par nos propres écritures).
    cached: std::sync::Mutex<HashMap<String, Option<MfaRecord>>>,
}

impl MfaStore {
    pub fn new(data_dir: &Path) -> Self {
        Self { dir: data_dir.join("mfa"), cached: std::sync::Mutex::new(HashMap::new()) }
    }

    fn path_for(&self, key: &str) -> std::path::PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    /// Lecture avec cache : une empreinte n'est lue qu'une fois depuis le disque.
    pub fn load(&self, key: &str) -> Result<Option<MfaRecord>> {
        if let Ok(guard) = self.cached.lock() {
            if let Some(hit) = guard.get(key) { return Ok(hit.clone()); }
        }
        let loaded = match std::fs::read(self.path_for(key)) {
            Ok(bytes) => Some(serde_json::from_slice::<MfaRecord>(&bytes)
                .map_err(|e| AdError::Config(format!("fichier MFA illisible : {e}")))?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(AdError::Io(e)),
        };
        if let Ok(mut guard) = self.cached.lock() { guard.insert(key.to_string(), loaded.clone()); }
        Ok(loaded)
    }

    pub fn save(&self, key: &str, record: &MfaRecord) -> Result<()> {
        std::fs::create_dir_all(&self.dir).map_err(AdError::Io)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| AdError::Config(e.to_string()))?;
        let path = self.path_for(key);
        std::fs::write(&path, bytes).map_err(AdError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(AdError::Io)?;
        }
        if let Ok(mut guard) = self.cached.lock() { guard.insert(key.to_string(), Some(record.clone())); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_round_trip_and_skew() {
        // Secret d'exemple RFC 6238 ("12345678901234567890" en base32, 20 octets).
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let totp = totp_of(secret).unwrap();
        let t = 1_800_000_000u64;
        let code = totp.generate(t);
        assert_eq!(code.len(), 6);
        assert!(totp.check(&code, t));
        // Un code faux est refusé au même instant.
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert!(!totp.check(wrong, t));
        // Le helper de production vérifie l'heure courante avec le même secret.
        let now_code = totp.generate(now_secs());
        assert!(verify_code(secret, &now_code).unwrap());
    }

    #[test]
    fn otpauth_uri_has_expected_shape() {
        let uri = otpauth_uri("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "jdupont").unwrap();
        assert!(uri.starts_with("otpauth://totp/"), "{uri}");
        assert!(uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "{uri}");
    }

    #[test]
    fn constant_time_eq_matches_len_and_bytes() {
        assert!(constant_time_eq("123456", "123456"));
        assert!(!constant_time_eq("123456", "1234567"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn store_round_trips_and_reports_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = MfaStore::new(dir.path());
        let rec = MfaRecord { secret: "JBSWY3DPEHPK3PXP".into(), codes: vec!["aaaa".into(), "bbbb".into()] };
        store.save("jean", &rec).unwrap();
        assert_eq!(store.load("jean").unwrap().as_ref(), Some(&rec));
        assert_eq!(store.load("inconnu").unwrap(), None);
        // Le fichier est bien sous data/mfa/.
        assert!(dir.path().join("mfa").join("jean.json").exists());
    }
}
