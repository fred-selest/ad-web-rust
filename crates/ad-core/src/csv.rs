//! Export CSV (RFC 4180) avec neutralisation de l'injection de formules tableur.

use crate::models::{AccountAlerts, AccountRow, Computer, Group, User};

/// Neutralise une cellule interprétable comme formule (`=`, `+`, `-`, `@`, tabulation, retour chariot
/// en tête) en la préfixant d'une apostrophe, puis applique les guillemets CSV si nécessaire.
pub fn csv_field(value: &str) -> String {
    let mut v = value.to_string();
    if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        v.insert(0, '\'');
    }
    if v.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v
    }
}

fn row(fields: &[String]) -> String {
    let mut line = fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(",");
    line.push_str("\r\n");
    line
}

/// BOM UTF-8 en tête : Excel détecte ainsi l'encodage (accents des noms français).
const BOM: &str = "\u{feff}";

pub(crate) fn build(header: &[&str], rows: impl Iterator<Item = Vec<String>>) -> String {
    let mut out = String::from(BOM);
    out.push_str(&row(&header.iter().map(|h| h.to_string()).collect::<Vec<_>>()));
    for r in rows { out.push_str(&row(&r)); }
    out
}

fn yn(b: bool) -> String { (if b { "oui" } else { "non" }).to_string() }

pub fn users_csv(users: &[User]) -> String {
    build(&["dn", "compte", "nom", "email", "actif", "verrouille", "mdp_sans_expiration", "derniere_connexion", "groupes"],
        users.iter().map(|u| vec![
            u.dn.clone(), u.sam_account_name.clone(), u.display_name.clone(), u.email.clone(),
            yn(u.enabled), yn(u.locked), yn(u.password_never_expires),
            u.last_logon.clone().unwrap_or_default(), u.groups.join(";"),
        ]))
}

pub fn account_rows_csv(rows: &[AccountRow]) -> String {
    build(&["dn", "compte", "nom", "actif", "derniere_connexion", "expiration", "mot_de_passe_change"],
        rows.iter().map(|r| vec![r.dn.clone(), r.sam_account_name.clone(), r.display_name.clone(), yn(r.enabled),
            r.last_logon.clone().unwrap_or_default(), r.account_expires.clone().unwrap_or_default(), r.pwd_last_set.clone().unwrap_or_default()]))
}

pub fn alerts_csv(a: &AccountAlerts, soon_days: u32) -> String {
    let expiring = format!("expire_sous_{soon_days}_jours");
    let rows = a.disabled.iter().map(|s| vec!["desactive".to_string(), s.clone()])
        .chain(a.locked.iter().map(|s| vec!["verrouille".to_string(), s.clone()]))
        .chain(a.expiring.iter().map(|s| vec![expiring.clone(), s.clone()]));
    build(&["categorie", "compte"], rows)
}

pub fn groups_csv(groups: &[Group]) -> String {
    build(&["dn", "nom", "description", "membres"],
        groups.iter().map(|g| vec![g.dn.clone(), g.name.clone(), g.description.clone(), g.member_count.to_string()]))
}

pub fn computers_csv(computers: &[Computer]) -> String {
    build(&["dn", "nom", "actif", "systeme", "derniere_connexion"],
        computers.iter().map(|c| vec![
            c.dn.clone(), c.name.clone(), yn(c.enabled), c.os.clone(), c.last_logon.clone().unwrap_or_default(),
        ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_prefixes_are_neutralized() {
        for bad in ["=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"] {
            assert!(csv_field(bad).trim_matches('"').starts_with('\''), "{bad:?}");
        }
        assert_eq!(csv_field("=HYPERLINK(\"http://x\")"), "\"'=HYPERLINK(\"\"http://x\"\")\"");
        // Une formule au milieu du texte n'est pas dangereuse.
        assert_eq!(csv_field("a=b"), "a=b");
    }

    #[test]
    fn quoting_follows_rfc4180() {
        assert_eq!(csv_field("Dupont, Jean"), "\"Dupont, Jean\"");
        assert_eq!(csv_field("dit \"JD\""), "\"dit \"\"JD\"\"\"");
        assert_eq!(csv_field("a\nb"), "\"a\nb\"");
        assert_eq!(csv_field(""), "");
    }

    #[test]
    fn users_export_has_header_bom_and_escaped_rows() {
        let u = User { dn: "CN=A,DC=x".into(), sam_account_name: "a".into(), display_name: "=cmd|' /C calc'!A0".into(),
            email: "a@x".into(), enabled: true, locked: false, password_never_expires: false, last_logon: None,
            groups: vec!["G1".into(), "G2".into()] };
        let out = users_csv(&[u]);
        assert!(out.starts_with("\u{feff}dn,compte,nom,"));
        let lines: Vec<&str> = out.trim_end().split("\r\n").collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("'=cmd|' /C calc'!A0") && lines[1].ends_with("oui,non,non,,G1;G2"), "{}", lines[1]);
    }
}
