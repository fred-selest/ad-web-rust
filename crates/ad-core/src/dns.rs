//! Enregistrements DNS des zones intégrées à l'AD (attribut binaire `dnsRecord` des objets `dnsNode`,
//! format DNS_RPC_RECORD de MS-DNSP §2.3.2.2). Seuls les enregistrements A sont écrits.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
/// TTL des enregistrements créés.
pub const DEFAULT_TTL: u32 = 3600;

/// Enregistrement décodé (en-tête + données brutes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub rtype: u16,
    pub data: Vec<u8>,
}

impl Record {
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        (self.rtype == TYPE_A && self.data.len() == 4).then(|| Ipv4Addr::new(self.data[0], self.data[1], self.data[2], self.data[3]))
    }
    /// Numéro de série d'un SOA (premier champ, gros-boutiste).
    pub fn soa_serial(&self) -> Option<u32> {
        (self.rtype == TYPE_SOA && self.data.len() >= 4).then(|| u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]))
    }
    /// Description courte pour les messages (« A 192.168.10.7 », « CNAME », …).
    pub fn describe(&self) -> String {
        match (self.rtype, self.ipv4()) {
            (_, Some(ip)) => format!("A {ip}"),
            (TYPE_CNAME, _) => "CNAME".into(),
            (28, _) => "AAAA".into(),
            (t, _) => format!("type {t}"),
        }
    }
}

/// Enregistrement A statique (horodatage 0 : jamais nettoyé par le vieillissement).
pub fn encode_a(ip: Ipv4Addr, ttl: u32, serial: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(28);
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&TYPE_A.to_le_bytes());
    v.push(5); // version
    v.push(0xF0); // rang : zone faisant autorité
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&serial.to_le_bytes());
    v.extend_from_slice(&ttl.to_be_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&ip.octets());
    v
}

pub fn decode(raw: &[u8]) -> Option<Record> {
    if raw.len() < 24 { return None; }
    let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let rtype = u16::from_le_bytes([raw[2], raw[3]]);
    let data = raw.get(24..24 + len)?.to_vec();
    Some(Record { rtype, data })
}

/// Zone (la plus précise) qui contient `fqdn`, et nom du nœud dans cette zone (`@` = la zone elle-même).
pub fn split_zone<'a>(fqdn: &str, zones: &'a [String]) -> Option<(&'a str, String)> {
    let f = fqdn.to_ascii_lowercase();
    zones.iter().filter(|z| f == z.to_ascii_lowercase() || f.ends_with(&format!(".{}", z.to_ascii_lowercase())))
        .max_by_key(|z| z.len())
        .map(|z| (z.as_str(), if f.len() == z.len() { "@".to_string() } else { f[..f.len() - z.len() - 1].to_string() }))
}

/// Résultat d'une demande d'enregistrement A.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Created,
    /// L'enregistrement voulu existe déjà.
    Present,
    /// Le nom porte déjà d'autres enregistrements : rien n'est modifié.
    Conflict(Vec<String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_roundtrip_and_zone_split() {
        let raw = encode_a(Ipv4Addr::new(192, 168, 10, 252), 3600, 42);
        assert_eq!(raw.len(), 28);
        // TTL gros-boutiste à l'offset 12, série petit-boutiste à l'offset 8.
        assert_eq!(&raw[12..16], &3600u32.to_be_bytes());
        assert_eq!(&raw[8..12], &42u32.to_le_bytes());
        let r = decode(&raw).unwrap();
        assert_eq!(r.ipv4(), Some(Ipv4Addr::new(192, 168, 10, 252)));
        assert_eq!(r.describe(), "A 192.168.10.252");
        assert!(decode(&raw[..10]).is_none());
        let zones = vec!["selest.local".to_string(), "lab.selest.local".to_string()];
        assert_eq!(split_zone("os.selest.local", &zones), Some(("selest.local", "os".into())));
        assert_eq!(split_zone("a.b.lab.selest.local", &zones), Some(("lab.selest.local", "a.b".into())));
        assert_eq!(split_zone("selest.local", &zones), Some(("selest.local", "@".into())));
        assert_eq!(split_zone("os.selest.info", &zones), None);
        assert_eq!(split_zone("xselest.local", &zones), None);
    }
}
