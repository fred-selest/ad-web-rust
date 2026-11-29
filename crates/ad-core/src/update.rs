//! Mise à jour signée du binaire depuis les releases GitHub.
//!
//! Chaîne de confiance : la release publie `ad-web.exe`, un manifeste JSON (version, cible, SHA-256,
//! taille) et sa signature Ed25519 (`.sig`, base64). Le serveur vérifie la signature avec la clé
//! publique configurée (`AD_UPDATE_PUBKEY`), puis l'empreinte du binaire téléchargé. Sans clé
//! publique, aucune installation n'est possible (consultation seule). Une version inférieure ou
//! égale à la version courante est refusée (pas de retour en arrière forcé par un tiers).

use crate::{jsonstore, AdError, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Taille maximale acceptée pour le binaire (le Rust statique fait ~10-20 Mo).
pub const MAX_BINARY_SIZE: usize = 100 * 1024 * 1024;
pub const MAX_MANIFEST_SIZE: usize = 16 * 1024;
pub const MANIFEST_ASSET: &str = "ad-web-update.json";
pub const SIGNATURE_ASSET: &str = "ad-web-update.json.sig";

/// Cible de ce binaire, comparée au champ `target` du manifeste.
pub fn current_target() -> String { format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH) }

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    /// `1.2.3` ou `v1.2.3` ; tout suffixe (`-rc1`) est refusé : seules les versions publiées sont installables.
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().trim_start_matches('v');
        let mut it = s.split('.');
        let n = |p: Option<&str>| p.filter(|x| !x.is_empty() && x.len() <= 6 && x.bytes().all(|b| b.is_ascii_digit()))?.parse().ok();
        let v = Version(n(it.next())?, n(it.next())?, n(it.next())?);
        it.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}.{}.{}", self.0, self.1, self.2) }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    pub target: String,
    pub file: String,
    pub sha256: String,
    pub size: usize,
    #[serde(default)] pub created: String,
}

/// Clés publiques séparées par des virgules (rotation : l'ancienne et la nouvelle clé pendant la transition).
pub fn parse_public_keys(raw: &str) -> std::result::Result<Vec<Vec<u8>>, String> {
    let keys: Vec<Vec<u8>> = raw.split(',').map(str::trim).filter(|k| !k.is_empty())
        .map(parse_public_key).collect::<std::result::Result<_, _>>()?;
    if keys.is_empty() { return Err("aucune clé publique".into()); }
    if keys.len() > 4 { return Err("4 clés publiques au maximum".into()); }
    Ok(keys)
}

/// Vérifie avec la première clé qui accepte la signature.
pub fn verify_manifest_any(manifest: &[u8], signature_b64: &[u8], keys: &[Vec<u8>], current: Version)
    -> std::result::Result<(UpdateManifest, Version), String> {
    let mut last = String::from("aucune clé publique");
    for k in keys {
        match verify_manifest(manifest, signature_b64, k, current) {
            Ok(v) => return Ok(v),
            // Signature valide mais contenu refusé (version, cible…) : inutile d'essayer les autres clés.
            Err(e) if !e.contains("INVALIDE") => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Clé publique Ed25519 brute (32 octets) encodée en base64.
pub fn parse_public_key(b64: &str) -> std::result::Result<Vec<u8>, String> {
    let k = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| "clé publique : base64 invalide".to_string())?;
    if k.len() != 32 { return Err(format!("clé publique : 32 octets attendus, {} reçus", k.len())); }
    Ok(k)
}

/// Vérifie la signature puis le contenu du manifeste. Les octets signés sont exactement ceux téléchargés.
pub fn verify_manifest(manifest: &[u8], signature_b64: &[u8], public_key: &[u8], current: Version)
    -> std::result::Result<(UpdateManifest, Version), String> {
    let sig_txt = std::str::from_utf8(signature_b64).map_err(|_| "signature illisible")?;
    let sig = base64::engine::general_purpose::STANDARD.decode(sig_txt.trim()).map_err(|_| "signature : base64 invalide")?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key).verify(manifest, &sig)
        .map_err(|_| "signature du manifeste INVALIDE : mise à jour refusée".to_string())?;
    let m: UpdateManifest = serde_json::from_slice(manifest).map_err(|e| format!("manifeste illisible : {e}"))?;
    let v = Version::parse(&m.version).ok_or("version du manifeste invalide")?;
    if v <= current { return Err(format!("version {v} non postérieure à la version installée {current}")); }
    if m.target != current_target() { return Err(format!("binaire pour {} : ce serveur est {}", m.target, current_target())); }
    if m.size == 0 || m.size > MAX_BINARY_SIZE { return Err("taille annoncée invalide".into()); }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("empreinte SHA-256 invalide".into()); }
    if m.file.is_empty() || m.file.contains(['/', '\\', ':']) || m.file.starts_with('.') { return Err("nom de fichier invalide".into()); }
    Ok((m, v))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_binary(data: &[u8], m: &UpdateManifest) -> std::result::Result<(), String> {
    if data.len() != m.size { return Err(format!("taille {} au lieu de {}", data.len(), m.size)); }
    if !sha256_bytes(data).eq_ignore_ascii_case(&m.sha256) { return Err("empreinte SHA-256 différente : binaire refusé".into()); }
    Ok(())
}

/// Dernière release lue sur GitHub (sans contenu exécutable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: Option<Version>,
    pub name: String,
    pub notes: String,
    pub published_at: String,
    pub html_url: String,
    /// URL API (`/releases/assets/<id>`) de chaque fichier attendu, téléchargées avec `Accept: application/octet-stream`.
    pub manifest_url: Option<String>,
    pub signature_url: Option<String>,
    pub binary_url: Option<String>,
    pub binary_name: String,
}

/// Lit `GET /repos/{repo}/releases` : releases publiées (ni brouillon ni pré-version) au numéro valide,
/// de la plus récente à la plus ancienne.
pub fn parse_releases(json: &[u8], api_base: &str) -> std::result::Result<Vec<ReleaseInfo>, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| format!("réponse GitHub illisible : {e}"))?;
    let arr = v.as_array().ok_or("réponse GitHub inattendue (liste attendue)")?;
    let mut out: Vec<ReleaseInfo> = arr.iter()
        .filter(|r| !r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter(|r| !r.get("prerelease").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter_map(|r| release_from_value(r, api_base).ok())
        .filter(|r| r.version.is_some())
        .collect();
    out.sort_by(|a, b| b.version.cmp(&a.version));
    Ok(out)
}

/// Releases strictement postérieures à `current` (les plus récentes d'abord).
pub fn newer_than(releases: &[ReleaseInfo], current: Version) -> Vec<&ReleaseInfo> {
    releases.iter().filter(|r| r.version.is_some_and(|v| v > current)).collect()
}

/// Lit la réponse de `GET /repos/{repo}/releases/latest`. Seules les URL d'assets de l'API GitHub sont retenues.
pub fn parse_release(json: &[u8], api_base: &str) -> std::result::Result<ReleaseInfo, String> {
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|e| format!("réponse GitHub illisible : {e}"))?;
    release_from_value(&v, api_base)
}

fn release_from_value(v: &serde_json::Value, api_base: &str) -> std::result::Result<ReleaseInfo, String> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let tag = s("tag_name");
    if tag.is_empty() { return Err("aucune release publiée".into()); }
    let assets = v.get("assets").and_then(|a| a.as_array()).cloned().unwrap_or_default();
    let find = |name: &str| assets.iter().find(|a| a.get("name").and_then(|n| n.as_str()) == Some(name))
        .and_then(|a| a.get("url").and_then(|u| u.as_str())).filter(|u| u.starts_with(api_base)).map(str::to_string);
    let binary_name = if cfg!(windows) { "ad-web.exe" } else { "ad-web" }.to_string();
    let mut notes = s("body");
    if notes.chars().count() > 20_000 { notes = notes.chars().take(20_000).collect(); }
    Ok(ReleaseInfo {
        version: Version::parse(&tag), name: s("name"), notes, published_at: s("published_at"), html_url: s("html_url"),
        manifest_url: find(MANIFEST_ASSET), signature_url: find(SIGNATURE_ASSET), binary_url: find(&binary_name),
        binary_name, tag,
    })
}

/// Dépôt `propriétaire/nom` (caractères GitHub autorisés uniquement).
pub fn valid_repo(repo: &str) -> bool {
    let ok = |p: &str| !p.is_empty() && p.len() <= 100 && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) && !p.starts_with('.');
    matches!(repo.split_once('/'), Some((o, n)) if ok(o) && ok(n) && !n.contains('/'))
}

/// Mise à jour vérifiée et prête à installer, ou installation en attente de confirmation au redémarrage.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateState {
    /// Manifeste vérifié du binaire présent dans `staged/`.
    #[serde(default)] pub staged: Option<UpdateManifest>,
    #[serde(default)] pub staged_by: String,
    /// Installation lancée : version attendue au prochain démarrage.
    #[serde(default)] pub pending: Option<PendingInstall>,
    /// Dernier résultat lisible (affiché sur la page).
    #[serde(default)] pub last_result: String,
    /// Dernière version signalée comme disponible (une seule trace d'audit par version).
    #[serde(default)] pub notified: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingInstall {
    pub from: String,
    pub to: String,
    pub by: String,
    pub at: String,
    /// `install`, `rollback` ou `auto_rollback`.
    pub kind: String,
    /// Démarrages de la nouvelle version sans confirmation de bon fonctionnement.
    #[serde(default)]
    pub boots: u32,
}

/// Au-delà de ce nombre de démarrages non confirmés, la version précédente est remise automatiquement.
pub const MAX_UNCONFIRMED_BOOTS: u32 = 3;

/// Décision prise au démarrage pour une installation en attente.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootDecision {
    /// Rien en attente.
    Nothing,
    /// Opération terminée (retour arrière, version inattendue) : message final, audit, `pending` effacé.
    Finished { event: &'static str, message: String, by: String },
    /// Nouvelle version démarrée : confirmer après contrôle de santé.
    AwaitConfirmation { from: String, to: String, by: String, boots: u32 },
    /// Trop de démarrages ratés : remettre la version précédente et redémarrer.
    AutoRollback { from: String, to: String, by: String, boots: u32 },
}

/// Calcule la décision et met à jour l'état (compteur de démarrages, `pending` effacé si terminé).
pub fn boot_decision(state: &mut UpdateState, running: &str) -> BootDecision {
    let Some(p) = state.pending.as_mut() else { return BootDecision::Nothing };
    let by = p.by.clone();
    let decision = match p.kind.as_str() {
        "rollback" => BootDecision::Finished { event: "update_rollback_done", by,
            message: format!("Retour à la version précédente effectué : {running} en service (depuis {}).", p.from) },
        "auto_rollback" => BootDecision::Finished { event: "update_auto_rollback_done", by,
            message: format!("Retour automatique effectué : la version {} n'a pas démarré correctement, {running} est remise en service.", p.from) },
        _ if p.to == running => {
            p.boots += 1;
            if p.boots > MAX_UNCONFIRMED_BOOTS {
                BootDecision::AutoRollback { from: p.from.clone(), to: p.to.clone(), by, boots: p.boots }
            } else {
                BootDecision::AwaitConfirmation { from: p.from.clone(), to: p.to.clone(), by, boots: p.boots }
            }
        }
        _ => BootDecision::Finished { event: "update_unexpected_version", by,
            message: format!("Version {} attendue après installation, {running} en service : vérifier le binaire.", p.to) },
    };
    if let BootDecision::Finished { message, .. } = &decision {
        state.last_result = message.clone();
        state.pending = None;
    }
    decision
}

pub struct UpdateStore {
    dir: PathBuf,
}

impl UpdateStore {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("updates");
        jsonstore::ensure_private_dir(&dir)?;
        jsonstore::ensure_private_dir(&dir.join("staged"))?;
        Ok(Self { dir })
    }

    pub fn staged_binary(&self) -> PathBuf { self.dir.join("staged").join(if cfg!(windows) { "ad-web.exe" } else { "ad-web" }) }

    pub fn state(&self) -> Result<UpdateState> { Ok(jsonstore::read(&self.dir.join("state.json"))?.unwrap_or_default()) }

    pub fn save_state(&self, s: &UpdateState) -> Result<()> { jsonstore::write_atomic(&self.dir.join("state.json"), s) }

    /// Écrit le binaire vérifié (fichier temporaire puis renommage) et mémorise son manifeste.
    pub fn stage(&self, data: &[u8], m: &UpdateManifest, by: &str) -> Result<()> {
        verify_binary(data, m).map_err(AdError::Directory)?;
        let dest = self.staged_binary();
        let tmp = dest.with_extension("part");
        std::fs::write(&tmp, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::rename(&tmp, &dest)?;
        let mut st = self.state()?;
        st.staged = Some(m.clone());
        st.staged_by = by.to_string();
        st.last_result = format!("Version {} téléchargée et vérifiée (signature + SHA-256).", m.version);
        self.save_state(&st)
    }

    /// Relit le binaire préparé et revérifie son empreinte juste avant l'installation.
    pub fn verified_staged(&self) -> Result<(PathBuf, UpdateManifest)> {
        let st = self.state()?;
        let m = st.staged.ok_or_else(|| AdError::NotFound("aucune mise à jour préparée".into()))?;
        let path = self.staged_binary();
        let data = std::fs::read(&path)?;
        verify_binary(&data, &m).map_err(AdError::Directory)?;
        Ok((path, m))
    }

    pub fn clear_staged(&self) -> Result<()> {
        let _ = std::fs::remove_file(self.staged_binary());
        let mut st = self.state()?;
        st.staged = None;
        st.staged_by.clear();
        self.save_state(&st)
    }
}

/// Remplace `exe` par `new_binary` : l'actuel est renommé en `.old` (autorisé sous Windows même en cours
/// d'exécution), le nouveau est copié. En cas d'échec de copie, l'ancien est remis en place.
pub fn swap_binary(exe: &Path, new_binary: &Path) -> std::result::Result<PathBuf, String> {
    let old = previous_binary(exe);
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).map_err(|e| format!("renommage du binaire courant impossible : {e}"))?;
    if let Err(e) = std::fs::copy(new_binary, exe) {
        let _ = std::fs::remove_file(exe);
        return Err(match std::fs::rename(&old, exe) {
            Ok(()) => format!("copie du nouveau binaire impossible ({e}) : ancien binaire remis en place"),
            Err(e2) => format!("copie impossible ({e}) ET restauration impossible ({e2}) : remettre {} manuellement", old.display()),
        });
    }
    Ok(old)
}

/// Retour à la version précédente : `.old` redevient le binaire, l'actuel est gardé en `.failed`.
pub fn rollback_binary(exe: &Path) -> std::result::Result<(), String> {
    let old = previous_binary(exe);
    if !old.exists() { return Err("aucune version précédente conservée".into()); }
    let failed = exe.with_extension(match exe.extension().and_then(|e| e.to_str()) { Some(x) => format!("{x}.failed"), None => "failed".into() });
    let _ = std::fs::remove_file(&failed);
    std::fs::rename(exe, &failed).map_err(|e| format!("renommage du binaire courant impossible : {e}"))?;
    if let Err(e) = std::fs::rename(&old, exe) {
        let _ = std::fs::rename(&failed, exe);
        return Err(format!("restauration impossible : {e}"));
    }
    Ok(())
}

pub fn previous_binary(exe: &Path) -> PathBuf {
    exe.with_extension(match exe.extension().and_then(|e| e.to_str()) { Some(x) => format!("{x}.old"), None => "old".into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vecteur produit par OpenSSL 3 exactement comme le workflow de release :
    // openssl genpkey -algorithm ed25519 ; openssl pkeyutl -sign -rawin ; base64.
    const PUB: &str = "kt9GJ4qmy5ww5NCd5bzEWSv7UX2wngZqdSrwI9fXYm8=";
    const SIG: &str = "9eDQH8MNpTbcv8+FYIKIsgq1RltP8E3px2qx/nxnL+wikfkSGCyPctNzOVdQOpfgun5yO7xwP3gd2J3PwIDKCA==";
    const MANIFEST: &str = r#"{"version":"9.9.9","target":"windows-x86_64","file":"ad-web.exe","sha256":"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae","size":3,"created":"2026-11-28T00:00:00Z"}"#;

    fn with_target(m: &str) -> String { m.replace("windows-x86_64", &current_target()) }

    #[test]
    fn versions_parse_and_order() {
        assert_eq!(Version::parse("v1.10.0"), Some(Version(1, 10, 0)));
        assert!(Version::parse("1.10.0").unwrap() > Version::parse("1.9.9").unwrap());
        for bad in ["1.2", "1.2.3.4", "1.2.3-rc1", "", "a.b.c", "1..2"] { assert!(Version::parse(bad).is_none(), "{bad}"); }
    }

    #[test]
    fn openssl_signature_is_accepted_and_tampering_rejected() {
        let key = parse_public_key(PUB).unwrap();
        // Signature valide (cible de la plateforme de build : on ne teste ici que la cryptographie).
        let sig = base64::engine::general_purpose::STANDARD.decode(SIG).unwrap();
        assert!(ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key).verify(MANIFEST.as_bytes(), &sig).is_ok());
        if current_target() == "windows-x86_64" {
            let (m, v) = verify_manifest(MANIFEST.as_bytes(), SIG.as_bytes(), &key, Version(1, 0, 0)).unwrap();
            assert_eq!((v, m.file.as_str()), (Version(9, 9, 9), "ad-web.exe"));
        }
        // Un octet modifié (version gonflée, autre cible…) invalide la signature.
        let forged = with_target(MANIFEST);
        let forged = if forged == MANIFEST { MANIFEST.replace("9.9.9", "9.9.8") } else { forged };
        let err = verify_manifest(forged.as_bytes(), SIG.as_bytes(), &key, Version(1, 0, 0)).unwrap_err();
        assert!(err.contains("INVALIDE"), "{err}");
        // Autre clé : refus.
        let other = vec![7u8; 32];
        assert!(verify_manifest(MANIFEST.as_bytes(), SIG.as_bytes(), &other, Version(1, 0, 0)).is_err());
        assert!(parse_public_key("AAAA").is_err());
    }

    #[test]
    fn binary_must_match_size_and_digest() {
        let m: UpdateManifest = serde_json::from_str(MANIFEST).unwrap();
        assert!(verify_binary(b"foo", &m).is_ok());
        assert!(verify_binary(b"fox", &m).is_err());
        assert!(verify_binary(b"fooo", &m).is_err());
    }

    #[test]
    fn release_parsing_keeps_only_api_asset_urls() {
        let api = "https://api.github.com/repos/o/r";
        let bin = if cfg!(windows) { "ad-web.exe" } else { "ad-web" };
        let json = format!(r#"{{"tag_name":"v1.4.0","name":"v1.4.0","body":"notes","published_at":"2026-11-28T00:00:00Z","html_url":"https://github.com/o/r/releases/tag/v1.4.0",
            "assets":[{{"name":"{bin}","url":"{api}/releases/assets/1"}},{{"name":"ad-web-update.json","url":"{api}/releases/assets/2"}},
                      {{"name":"ad-web-update.json.sig","url":"https://evil.example/sig"}}]}}"#);
        let r = parse_release(json.as_bytes(), api).unwrap();
        assert_eq!(r.version, Some(Version(1, 4, 0)));
        assert_eq!(r.binary_url.as_deref(), Some("https://api.github.com/repos/o/r/releases/assets/1"));
        assert!(r.signature_url.is_none(), "URL hors API refusée");
        assert!(valid_repo("fred-selest/ad-web-rust") && !valid_repo("a/b/c") && !valid_repo("../x") && !valid_repo("a"));
    }

    #[test]
    fn several_public_keys_allow_rotation() {
        let key = parse_public_key(PUB).unwrap();
        let keys = parse_public_keys(&format!("{}, {PUB}", "A".repeat(43) + "=")).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1], key);
        assert!(parse_public_keys("").is_err() && parse_public_keys("AAAA").is_err());
        // La signature est acceptée par la seconde clé (la première est fausse).
        let manifest = with_target(MANIFEST);
        if manifest == MANIFEST {
            assert!(verify_manifest_any(MANIFEST.as_bytes(), SIG.as_bytes(), &keys, Version(1, 0, 0)).is_ok());
        } else {
            let e = verify_manifest_any(MANIFEST.as_bytes(), SIG.as_bytes(), &keys, Version(1, 0, 0)).unwrap_err();
            assert!(e.contains("ce serveur est"), "signature acceptée puis cible refusée : {e}");
        }
    }

    #[test]
    fn release_list_skips_drafts_prereleases_and_sorts() {
        let api = "https://api.github.com/repos/o/r";
        let json = r#"[{"tag_name":"v1.5.1","draft":false,"prerelease":false},{"tag_name":"v1.6.0","draft":true},
            {"tag_name":"v1.7.0-rc1","prerelease":true},{"tag_name":"v1.5.2"},{"tag_name":"nimporte"},{"tag_name":"v1.4.0"}]"#;
        let r = parse_releases(json.as_bytes(), api).unwrap();
        assert_eq!(r.iter().map(|x| x.tag.as_str()).collect::<Vec<_>>(), ["v1.5.2", "v1.5.1", "v1.4.0"]);
        assert_eq!(newer_than(&r, Version(1, 5, 0)).len(), 2);
    }

    #[test]
    fn boot_decisions_confirm_count_and_roll_back() {
        let pending = |kind: &str, to: &str| UpdateState { pending: Some(PendingInstall { from: "1.5.0".into(), to: to.into(),
            by: "admin".into(), at: String::new(), kind: kind.into(), boots: 0 }), ..Default::default() };
        let mut st = pending("install", "1.5.1");
        for n in 1..=MAX_UNCONFIRMED_BOOTS {
            assert!(matches!(boot_decision(&mut st, "1.5.1"), BootDecision::AwaitConfirmation { boots, .. } if boots == n));
        }
        assert!(matches!(boot_decision(&mut st, "1.5.1"), BootDecision::AutoRollback { .. }));
        let mut st = pending("install", "1.5.1");
        assert!(matches!(boot_decision(&mut st, "1.5.0"), BootDecision::Finished { event: "update_unexpected_version", .. }));
        assert!(st.pending.is_none());
        let mut st = pending("auto_rollback", "");
        assert!(matches!(boot_decision(&mut st, "1.5.0"), BootDecision::Finished { event: "update_auto_rollback_done", .. }));
        assert_eq!(boot_decision(&mut UpdateState::default(), "1.5.0"), BootDecision::Nothing);
    }

    #[test]
    fn staging_swap_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let store = UpdateStore::new(dir.path()).unwrap();
        let m: UpdateManifest = serde_json::from_str(MANIFEST).unwrap();
        assert!(store.stage(b"bar", &m, "admin").is_err(), "empreinte fausse : rien n'est préparé");
        store.stage(b"foo", &m, "admin").unwrap();
        let (staged, _) = store.verified_staged().unwrap();
        let exe = dir.path().join("ad-web.exe");
        std::fs::write(&exe, b"ancien").unwrap();
        swap_binary(&exe, &staged).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"foo");
        assert_eq!(std::fs::read(previous_binary(&exe)).unwrap(), b"ancien");
        rollback_binary(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"ancien");
        assert!(rollback_binary(&exe).is_err(), "plus de version précédente");
        // Binaire préparé altéré sur disque : refus à l'installation.
        std::fs::write(store.staged_binary(), b"fo0").unwrap();
        assert!(store.verified_staged().is_err());
    }
}
