//! Proxys de confiance et IP cliente (`X-Forwarded-For` lu uniquement si le pair est de confiance).

use crate::{AdError, Result};
use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<(IpAddr, u8)>,
}

impl TrustedProxies {
    /// Liste séparée par des virgules d'IP ou de CIDR (`10.0.0.1, 192.168.10.0/24, ::1`).
    pub fn parse(list: &str) -> Result<Self> {
        let mut nets = Vec::new();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let bad = || AdError::Config(format!("AD_TRUSTED_PROXIES : entrée invalide « {item} »"));
            let (addr, prefix) = match item.split_once('/') {
                Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().map_err(|_| bad())?)),
                None => (item, None),
            };
            let ip: IpAddr = addr.parse::<IpAddr>().map_err(|_| bad())?.to_canonical();
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = prefix.unwrap_or(max);
            if prefix > max { return Err(bad()); }
            nets.push((ip, prefix));
        }
        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool { self.nets.is_empty() }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.nets.iter().any(|(net, prefix)| in_net(ip, *net, *prefix))
    }

    /// IP cliente : l'adresse du pair, sauf si le pair est de confiance. Dans ce cas on
    /// remonte `X-Forwarded-For` de droite à gauche en sautant les proxys de confiance ;
    /// la première adresse non fiable est le client. Une valeur illisible arrête la
    /// remontée (on garde le dernier saut fiable plutôt qu'une donnée forgée).
    pub fn client_ip(&self, peer: IpAddr, xff: Option<&str>) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.contains(peer) { return peer; }
        let Some(xff) = xff else { return peer };
        let mut current = peer;
        for hop in xff.rsplit(',') {
            match hop.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    let ip = ip.to_canonical();
                    current = ip;
                    if !self.contains(ip) { return ip; }
                }
                Err(_) => return current,
            }
        }
        current
    }
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => mask_eq(&a.octets(), &b.octets(), prefix),
        (IpAddr::V6(a), IpAddr::V6(b)) => mask_eq(&a.octets(), &b.octets(), prefix),
        _ => false,
    }
}

fn mask_eq(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    let rem = prefix % 8;
    if a[..full] != b[..full] { return false; }
    rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

    #[test]
    fn parses_ip_and_cidr_and_rejects_garbage() {
        let p = TrustedProxies::parse("127.0.0.1, 10.1.0.0/16 ,::1").unwrap();
        assert!(p.contains(ip("127.0.0.1")) && p.contains(ip("10.1.200.3")) && p.contains(ip("::1")));
        assert!(!p.contains(ip("10.2.0.1")) && !p.contains(ip("127.0.0.2")));
        assert!(TrustedProxies::parse("").unwrap().is_empty());
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
        assert!(TrustedProxies::parse("pas-une-ip").is_err());
    }

    #[test]
    fn untrusted_peer_ignores_forwarded_header() {
        let p = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(p.client_ip(ip("203.0.113.9"), Some("1.2.3.4")), ip("203.0.113.9"));
        assert_eq!(TrustedProxies::default().client_ip(ip("127.0.0.1"), Some("1.2.3.4")), ip("127.0.0.1"));
    }

    #[test]
    fn trusted_peer_uses_forwarded_client() {
        let p = TrustedProxies::parse("10.0.0.0/8").unwrap();
        assert_eq!(p.client_ip(ip("10.0.0.1"), Some("198.51.100.7")), ip("198.51.100.7"));
        // Un client qui forge sa propre valeur reste à gauche de ce que le proxy a ajouté.
        assert_eq!(p.client_ip(ip("10.0.0.1"), Some("6.6.6.6, 198.51.100.7, 10.0.0.2")), ip("198.51.100.7"));
        assert_eq!(p.client_ip(ip("10.0.0.1"), None), ip("10.0.0.1"));
    }

    #[test]
    fn invalid_forwarded_value_falls_back_safely() {
        let p = TrustedProxies::parse("10.0.0.1").unwrap();
        assert_eq!(p.client_ip(ip("10.0.0.1"), Some("n'importe quoi")), ip("10.0.0.1"));
        assert_eq!(p.client_ip(ip("10.0.0.1"), Some("1.1.1.1, oups")), ip("10.0.0.1"));
    }

    #[test]
    fn ipv4_mapped_peer_matches_ipv4_rule() {
        let p = TrustedProxies::parse("10.0.0.1").unwrap();
        assert!(p.contains(ip("::ffff:10.0.0.1")));
    }
}
