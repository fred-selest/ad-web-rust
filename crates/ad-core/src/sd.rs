//! Descripteurs de sécurité binaires (`nTSecurityDescriptor`, format auto-relatif de MS-DTYP §2.4.6) :
//! lecture des entrées de la DACL et ajout du droit « Inscrire » sur un modèle de certificat.
//! Seule la DACL est lue et réécrite (contrôle LDAP SD_FLAGS = DACL), propriétaire et SACL restent intacts.

/// Contrôle LDAP `LDAP_SERVER_SD_FLAGS_OID`.
pub const SD_FLAGS_OID: &str = "1.2.840.113556.1.4.801";
/// Valeur BER du contrôle : SEQUENCE { INTEGER 4 } = DACL_SECURITY_INFORMATION.
pub const SD_FLAGS_DACL: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x04];

/// Droit étendu « Certificate-Enrollment » (0e10c968-78fb-11d2-90d4-00c04f79dc55), ordre binaire.
pub const ENROLL_GUID: [u8; 16] = [0x68, 0xc9, 0x10, 0x0e, 0xfb, 0x78, 0xd2, 0x11, 0x90, 0xd4, 0x00, 0xc0, 0x4f, 0x79, 0xdc, 0x55];
/// « Lire » de l'onglet Sécurité des modèles : READ_CONTROL | LIST_CHILDREN | READ_PROPERTY | LIST_OBJECT.
pub const READ_MASK: u32 = 0x0002_0094;
/// ADS_RIGHT_DS_CONTROL_ACCESS (droits étendus).
pub const CONTROL_ACCESS: u32 = 0x100;
const GENERIC_ALL: u32 = 0x1000_0000;

const ACCESS_ALLOWED: u8 = 0x00;
const ACCESS_ALLOWED_OBJECT: u8 = 0x05;
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;
const SE_SACL_PRESENT: u16 = 0x0010;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_SELF_RELATIVE: u16 = 0x8000;

/// Entrée de contrôle d'accès décodée (types « autoriser » et « refuser », simples ou objet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    pub object_type: Option<[u8; 16]>,
    pub sid: Vec<u8>,
    raw: Vec<u8>,
}

/// SID binaire → `S-1-5-21-…`.
pub fn sid_to_string(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 { return None; }
    let n = b[1] as usize;
    if b.len() != 8 + 4 * n { return None; }
    let auth = b[2..8].iter().fold(0u64, |a, x| (a << 8) | *x as u64);
    let mut s = format!("S-1-{auth}");
    for i in 0..n {
        let o = 8 + 4 * i;
        s.push_str(&format!("-{}", u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])));
    }
    Some(s)
}

/// SID binaire du domaine + RID (ex. 516 = « Contrôleurs de domaine »).
pub fn sid_with_rid(domain_sid: &[u8], rid: u32) -> Option<Vec<u8>> {
    sid_to_string(domain_sid)?;
    let mut v = domain_sid.to_vec();
    v[1] = v[1].checked_add(1)?;
    v.extend_from_slice(&rid.to_le_bytes());
    Some(v)
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> { Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?])) }
fn u32_at(b: &[u8], o: usize) -> Option<u32> { Some(u32::from_le_bytes([*b.get(o)?, *b.get(o + 1)?, *b.get(o + 2)?, *b.get(o + 3)?])) }

/// Entrées de la DACL ; `None` si le descripteur est illisible, liste vide s'il n'a pas de DACL.
pub fn dacl(sd: &[u8]) -> Option<Vec<Ace>> {
    if sd.len() < 20 || sd[0] != 1 { return None; }
    let off = u32_at(sd, 16)? as usize;
    if off == 0 { return Some(Vec::new()); }
    let size = u16_at(sd, off + 2)? as usize;
    let count = u16_at(sd, off + 4)? as usize;
    let acl = sd.get(off..off + size)?;
    let mut out = Vec::with_capacity(count);
    let mut p = 8;
    for _ in 0..count {
        let (t, f, len) = (*acl.get(p)?, *acl.get(p + 1)?, u16_at(acl, p + 2)? as usize);
        if len < 8 { return None; }
        let raw = acl.get(p..p + len)?.to_vec();
        let mask = u32_at(&raw, 4)?;
        let (object_type, sid) = match t {
            0x05 | 0x06 => {
                let flags = u32_at(&raw, 8)?;
                let mut q = 12;
                let ot = if flags & 1 != 0 { let g: [u8; 16] = raw.get(q..q + 16)?.try_into().ok()?; q += 16; Some(g) } else { None };
                if flags & 2 != 0 { q += 16; }
                (ot, raw.get(q..)?.to_vec())
            }
            _ => (None, raw.get(8..)?.to_vec()),
        };
        out.push(Ace { ace_type: t, flags: f, mask, object_type, sid, raw });
        p += len;
    }
    Some(out)
}

/// Le SID reçoit-il le droit d'inscription (droit étendu ciblé, tous les droits étendus ou contrôle total) ?
pub fn grants_enroll(sd: &[u8], sid: &[u8]) -> bool {
    dacl(sd).unwrap_or_default().iter().any(|a| a.sid == sid && a.flags & INHERIT_ONLY == 0 && match a.ace_type {
        ACCESS_ALLOWED => a.mask & (CONTROL_ACCESS | GENERIC_ALL) != 0,
        ACCESS_ALLOWED_OBJECT => a.mask & CONTROL_ACCESS != 0 && a.object_type.is_none_or(|g| g == ENROLL_GUID),
        _ => false,
    })
}

fn ace_bytes(ace_type: u8, mask: u32, object: Option<&[u8; 16]>, sid: &[u8]) -> Vec<u8> {
    let mut body = mask.to_le_bytes().to_vec();
    if ace_type == ACCESS_ALLOWED_OBJECT {
        body.extend_from_slice(&(object.is_some() as u32).to_le_bytes());
        if let Some(g) = object { body.extend_from_slice(g); }
    }
    body.extend_from_slice(sid);
    let mut v = vec![ace_type, 0];
    v.extend_from_slice(&((body.len() + 4) as u16).to_le_bytes());
    v.extend(body);
    v
}

/// Descripteur (DACL seule) où `sid` reçoit « Lire » et « Inscrire ». Les nouvelles entrées sont placées
/// après les entrées explicites, avant les entrées héritées (ordre canonique conservé).
pub fn with_enroll(sd: &[u8], sid: &[u8]) -> Result<Vec<u8>, String> {
    sid_to_string(sid).ok_or("SID invalide")?;
    let aces = dacl(sd).ok_or("descripteur de sécurité illisible")?;
    if u32_at(sd, 16).unwrap_or(0) == 0 { return Err("le modèle n'a pas de DACL : modification refusée".into()); }
    let at = aces.iter().position(|a| a.flags & INHERITED != 0).unwrap_or(aces.len());
    let mut list: Vec<Vec<u8>> = aces.into_iter().map(|a| a.raw).collect();
    list.insert(at, ace_bytes(ACCESS_ALLOWED_OBJECT, CONTROL_ACCESS, Some(&ENROLL_GUID), sid));
    list.insert(at, ace_bytes(ACCESS_ALLOWED, READ_MASK, None, sid));
    let body: Vec<u8> = list.concat();
    let size = 8 + body.len();
    if size > u16::MAX as usize { return Err("DACL trop grande".into()); }
    let mut acl = vec![4u8, 0]; // ACL_REVISION_DS : entrées objet présentes
    acl.extend_from_slice(&(size as u16).to_le_bytes());
    acl.extend_from_slice(&(list.len() as u16).to_le_bytes());
    acl.extend_from_slice(&0u16.to_le_bytes());
    acl.extend(body);
    let control = (u16_at(sd, 2).unwrap_or(0) & !SE_SACL_PRESENT) | SE_DACL_PRESENT | SE_SELF_RELATIVE;
    let mut out = vec![1u8, 0];
    out.extend_from_slice(&control.to_le_bytes());
    out.extend_from_slice(&[0u8; 12]); // propriétaire, groupe, SACL : non transmis (SD_FLAGS = DACL)
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend(acl);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> Vec<u8> {
        let p: Vec<u64> = s.trim_start_matches("S-").split('-').map(|x| x.parse().unwrap()).collect();
        let mut v = vec![p[0] as u8, (p.len() - 2) as u8];
        v.extend_from_slice(&p[1].to_be_bytes()[2..]);
        for r in &p[2..] { v.extend_from_slice(&(*r as u32).to_le_bytes()); }
        v
    }

    /// DACL type d'un modèle : Utilisateurs authentifiés en lecture, Admins du domaine (explicites),
    /// puis une entrée héritée.
    fn template_sd(domain: &[u8]) -> Vec<u8> {
        let au = sid("S-1-5-11");
        let da = sid_with_rid(domain, 512).unwrap();
        let mut inh = ace_bytes(ACCESS_ALLOWED, 0x20094, None, &sid("S-1-5-18"));
        inh[1] = INHERITED;
        let aces = [ace_bytes(ACCESS_ALLOWED, READ_MASK, None, &au),
            ace_bytes(ACCESS_ALLOWED_OBJECT, CONTROL_ACCESS, Some(&ENROLL_GUID), &da), inh].concat();
        let mut acl = vec![4u8, 0];
        acl.extend_from_slice(&((8 + aces.len()) as u16).to_le_bytes());
        acl.extend_from_slice(&3u16.to_le_bytes());
        acl.extend_from_slice(&0u16.to_le_bytes());
        acl.extend(aces);
        let mut sd = vec![1u8, 0];
        sd.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT | 0x1000).to_le_bytes());
        sd.extend_from_slice(&[0u8; 12]);
        sd.extend_from_slice(&20u32.to_le_bytes());
        sd.extend(acl);
        sd
    }

    #[test]
    fn sid_helpers() {
        let d = sid("S-1-5-21-1004336348-1177238915-682003330");
        assert_eq!(sid_to_string(&d).unwrap(), "S-1-5-21-1004336348-1177238915-682003330");
        assert_eq!(sid_to_string(&sid_with_rid(&d, 516).unwrap()).unwrap(), "S-1-5-21-1004336348-1177238915-682003330-516");
        assert!(sid_to_string(&d[..9]).is_none());
        assert!(sid_with_rid(&[0, 1], 5).is_none());
    }

    #[test]
    fn enroll_is_added_once_before_inherited_entries() {
        let domain = sid("S-1-5-21-1-2-3");
        let sd = template_sd(&domain);
        let dc = sid_with_rid(&domain, 516).unwrap();
        let da = sid_with_rid(&domain, 512).unwrap();
        assert!(grants_enroll(&sd, &da));
        assert!(!grants_enroll(&sd, &dc));
        assert!(!grants_enroll(&sd, &sid("S-1-5-11")), "lecture seule ≠ inscription");
        let new = with_enroll(&sd, &dc).unwrap();
        assert!(grants_enroll(&new, &dc) && grants_enroll(&new, &da));
        let aces = dacl(&new).unwrap();
        assert_eq!(aces.len(), 5);
        assert_eq!((aces[2].ace_type, aces[2].mask, &aces[2].sid), (ACCESS_ALLOWED, READ_MASK, &dc));
        assert_eq!((aces[3].ace_type, aces[3].object_type), (ACCESS_ALLOWED_OBJECT, Some(ENROLL_GUID)));
        assert_eq!(aces[4].flags, INHERITED, "l'entrée héritée reste la dernière");
        // Taille de l'ACL et contrôle cohérents, entrées d'origine intactes.
        assert_eq!(u16::from_le_bytes([new[22], new[23]]) as usize, new.len() - 20);
        assert_eq!(u16::from_le_bytes([new[2], new[3]]) & (SE_SELF_RELATIVE | SE_DACL_PRESENT | 0x1000), SE_SELF_RELATIVE | SE_DACL_PRESENT | 0x1000);
        assert_eq!(dacl(&sd).unwrap()[..2], aces[..2]);
        // Une entrée « héritage seulement » ne compte pas.
        let mut io = ace_bytes(ACCESS_ALLOWED, GENERIC_ALL, None, &dc);
        io[1] = INHERIT_ONLY;
        let mut sd2 = template_sd(&domain);
        let n = sd2.len() - 20 + io.len();
        sd2[22..24].copy_from_slice(&(n as u16).to_le_bytes());
        sd2[24..26].copy_from_slice(&4u16.to_le_bytes());
        sd2.extend(io);
        assert_eq!(dacl(&sd2).unwrap().len(), 4);
        assert!(!grants_enroll(&sd2, &dc));
        assert!(dacl(&sd[..30]).is_none());
        assert!(with_enroll(&sd, &[1, 2]).is_err());
    }
}
