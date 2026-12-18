//! Doublon hors CI du garde « aucun fichier sensible suivi » (M2 de l'audit Rust).
//! Échoue si un fichier de données, un secret ou un certificat redevient suivi par git.

use std::process::Command;

fn tracked() -> Vec<String> {
    let out = Command::new("git")
        .args(["ls-files"])
        .output()
        .expect("git ls-files doit fonctionner dans le dépôt");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[test]
fn no_sensitive_file_is_tracked() {
    let bad: Vec<String> = tracked().into_iter().filter(|p| {
        let name = p.rsplit('/').next().unwrap_or(p);
        p.starts_with("data/") || p.starts_with("target/")
            || name.starts_with(".env")
            || name.ends_with(".pem") || name.ends_with(".key") || name.ends_with(".pfx")
            || name.ends_with(".p12") || name.ends_with(".csr") || name.ends_with(".log")
    }).collect();
    assert!(bad.is_empty(), "fichiers sensibles suivis par git : {bad:?}");
}

#[test]
fn guard_detects_a_leaked_env_file() {
    // Auto-test du motif : le détecteur attrape un chemin interdit.
    let leaks = ["data/audit.jsonl", "tls/cert.pem", ".env", "sub/.env.local", "x.key"];
    let clean = ["README.md", "Cargo.toml", "crates/ad-core/src/lib.rs", "docs/api.md"];
    let is_bad = |p: &str| {
        let name = p.rsplit('/').next().unwrap_or(p);
        p.starts_with("data/") || p.starts_with("target/") || name.starts_with(".env")
            || name.ends_with(".pem") || name.ends_with(".key") || name.ends_with(".pfx")
            || name.ends_with(".p12") || name.ends_with(".csr") || name.ends_with(".log")
    };
    assert!(leaks.iter().all(|p| is_bad(p)), "le garde doit détecter : {leaks:?}");
    assert!(clean.iter().all(|p| !is_bad(p)), "faux positif sur : {clean:?}");
}