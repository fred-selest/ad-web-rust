//! Ports du relais des sites locaux (443/80) tenus par IIS ou la passerelle Bureau à distance du serveur.
//!
//! « Libérer » retire les liaisons IIS de ces ports (le certificat associé dans http.sys est conservé)
//! puis, si le port reste pris, arrête et désactive les services Windows connus qui le tiennent dans http.sys
//! (passerelle Bureau à distance `TSGateway`, proxy KDC `KPSSVC`).
//! Tout ce qui est changé est noté dans `<data>/sites-ports.json` pour être rendu à l'identique.

// Inventaire et commandes : Windows seulement ; analyse testée partout.
#![cfg_attr(not(windows), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const GATEWAY_SERVICE: &str = "TSGateway";

/// Services Windows qui réservent 443/80 dans http.sys : (nom, libellé, motifs d'URL).
pub const SERVICES: &[(&str, &str, &[&str])] = &[
    (GATEWAY_SERVICE, "passerelle Bureau à distance", &["remotedesktopgateway", "/rpc"]),
    ("KPSSVC", "proxy KDC", &["kdcproxy"]),
];

pub fn service_label(name: &str) -> &str {
    SERVICES.iter().find(|s| s.0.eq_ignore_ascii_case(name)).map_or(name, |s| s.1)
}

/// Service arrêté par AD Web et son type de démarrage d'origine (`auto`, `demand`, `delayed-auto`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedService {
    pub name: String,
    pub start: String,
}

/// Liaison d'un site IIS (`bindingInformation` = `IP:port:nom d'hôte`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub site: String,
    pub protocol: String,
    pub info: String,
}

impl Binding {
    pub fn port(&self) -> Option<u16> {
        let rest = self.info.rsplit_once(':')?.0; // retire le nom d'hôte
        rest.rsplit_once(':')?.1.parse().ok()
    }
    pub fn describe(&self) -> String { format!("IIS « {} » ({} {})", self.site, self.protocol, self.info) }
}

/// Changements faits par AD Web pour libérer les ports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Released {
    pub bindings: Vec<Binding>,
    /// Ancien format (v1.15.0) : type de démarrage d'origine de la passerelle arrêtée par AD Web.
    #[serde(default, skip_serializing_if = "Option::is_none")] pub gateway_start: Option<String>,
    /// Services arrêtés et désactivés par AD Web.
    #[serde(default)] pub services: Vec<StoppedService>,
    pub when: String,
    /// Ports rendus à IIS : le relais reste arrêté jusqu'à une nouvelle libération.
    #[serde(default)] pub returned: bool,
}

pub fn state_path(data_dir: &Path) -> PathBuf { data_dir.join("sites-ports.json") }

pub fn load(data_dir: &Path) -> Option<Released> {
    ad_core::jsonstore::read::<Released>(&state_path(data_dir)).ok().flatten()
}

fn save(data_dir: &Path, r: &Released) -> Result<(), String> {
    ad_core::jsonstore::ensure_private_dir(data_dir).map_err(|e| e.to_string())?;
    ad_core::jsonstore::write_atomic(&state_path(data_dir), r).map_err(|e| e.to_string())
}

/// Relais suspendu (ports rendus à IIS) ?
pub fn paused(data_dir: &Path) -> bool { load(data_dir).is_some_and(|r| r.returned) }

impl Released {
    /// Services arrêtés, ancien format compris.
    pub fn stopped(&self) -> Vec<StoppedService> {
        let mut v = self.services.clone();
        if let Some(start) = &self.gateway_start {
            if !v.iter().any(|s| s.name.eq_ignore_ascii_case(GATEWAY_SERVICE)) {
                v.insert(0, StoppedService { name: GATEWAY_SERVICE.into(), start: start.clone() });
            }
        }
        v
    }
    fn note_stopped(&mut self, name: &str, start: String) {
        if let Some(g) = self.gateway_start.take() {
            if !self.services.iter().any(|s| s.name.eq_ignore_ascii_case(GATEWAY_SERVICE)) {
                self.services.insert(0, StoppedService { name: GATEWAY_SERVICE.into(), start: g });
            }
        }
        if !self.services.iter().any(|s| s.name.eq_ignore_ascii_case(name)) {
            self.services.push(StoppedService { name: name.into(), start });
        }
    }
}

/// Sortie de `appcmd list site` → liaisons http/https de chaque site.
/// Ligne type : `SITE "Default Web Site" (id:1,bindings:http/*:80:,https/*:443:,net.tcp/808:*,state:Started)`.
pub fn parse_appcmd_sites(out: &str) -> Vec<Binding> {
    let mut v = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("SITE \"") else { continue };
        let Some((site, rest)) = rest.split_once('"') else { continue };
        let Some(b) = rest.split_once("bindings:").map(|x| x.1) else { continue };
        let b = b.rsplit_once(",state:").map_or(b.trim_end_matches(')'), |x| x.0);
        for item in b.split(',') {
            let Some((proto, info)) = item.split_once('/') else { continue };
            if proto == "http" || proto == "https" {
                v.push(Binding { site: site.to_string(), protocol: proto.to_string(), info: info.to_string() });
            }
        }
    }
    v
}

/// Adresses enregistrées dans http.sys (`netsh http show servicestate`) sur l'un des ports.
pub fn parse_http_urls(out: &str, ports: &[u16]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for tok in out.split_whitespace() {
        let t = tok.to_ascii_lowercase();
        if !(t.starts_with("http://") || t.starts_with("https://")) { continue; }
        let host = t.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
        let port = host.rsplit_once(':').and_then(|x| x.1.parse::<u16>().ok()).unwrap_or(if t.starts_with("https") { 443 } else { 80 });
        if ports.contains(&port) && !v.contains(&t) { v.push(t); }
    }
    v
}

/// Ce qui occupe les ports sur ce serveur.
#[derive(Clone, Debug, Default)]
pub struct Holders {
    pub iis: Vec<Binding>,
    pub http_sys: Vec<String>,
    /// Services connus (`SERVICES`) en cours d'exécution.
    pub services: Vec<String>,
}

/// URL http.sys réservée par l'un des services connus ?
fn known_url(u: &str) -> bool { SERVICES.iter().any(|s| s.2.iter().any(|m| u.contains(m))) }

impl Holders {
    pub fn is_empty(&self) -> bool { self.iis.is_empty() && self.http_sys.is_empty() && self.services.is_empty() }
    pub fn describe(&self) -> Vec<String> {
        let mut v: Vec<String> = self.iis.iter().map(Binding::describe).collect();
        for s in &self.services {
            let label = service_label(s);
            let mut c = label.chars();
            let label = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
            v.push(format!("{label} (service {s})"));
        }
        let other: Vec<&String> = self.http_sys.iter().filter(|u| !known_url(u)).collect();
        if !other.is_empty() && self.iis.is_empty() {
            v.push(format!("http.sys : {}", other.iter().take(4).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        }
        v
    }
}

/// Le port est-il libre pour AD Web (essai d'écoute immédiatement relâché) ?
pub fn port_free(port: u16) -> bool { std::net::TcpListener::bind(("0.0.0.0", port)).is_ok() }

#[cfg(windows)]
mod win {
    use std::process::Command;

    pub fn appcmd() -> std::path::PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        std::path::Path::new(&root).join(r"System32\inetsrv\appcmd.exe")
    }

    pub fn run(cmd: &mut Command) -> Result<String, String> {
        use std::os::windows::process::CommandExt;
        let o = cmd.creation_flags(0x0800_0000).output().map_err(|e| e.to_string())?;
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        if o.status.success() { Ok(text) } else { Err(text.trim().chars().take(300).collect()) }
    }

    /// (installé, en service, type de démarrage)
    pub fn service(name: &str) -> (bool, bool, Option<String>) {
        let Ok(q) = run(Command::new("sc").args(["query", name])) else { return (false, false, None) };
        let start = run(Command::new("sc").args(["qc", name])).ok().map(|c| {
            if c.contains("DELAYED") { "delayed-auto" } else if c.contains("AUTO_START") { "auto" }
            else if c.contains("DISABLED") { "disabled" } else { "demand" }.to_string()
        });
        (true, q.contains("RUNNING"), start)
    }
}

/// Inventaire (Windows) ; vide ailleurs.
pub fn holders(ports: &[u16]) -> Holders {
    #[cfg(windows)]
    {
        use std::process::Command;
        let mut h = Holders::default();
        if win::appcmd().exists() {
            if let Ok(out) = win::run(Command::new(win::appcmd()).args(["list", "site"])) {
                h.iis = parse_appcmd_sites(&out).into_iter().filter(|b| b.port().is_some_and(|p| ports.contains(&p))).collect();
            }
        }
        if let Ok(out) = win::run(Command::new("netsh").args(["http", "show", "servicestate", "view=requestq"])) {
            h.http_sys = parse_http_urls(&out, ports);
        }
        h.services = SERVICES.iter().filter(|s| win::service(s.0).1).map(|s| s.0.to_string()).collect();
        h
    }
    #[cfg(not(windows))]
    { let _ = ports; Holders::default() }
}

fn wait_free(ports: &[u16], secs: u64) -> bool {
    for _ in 0..secs * 2 {
        if ports.iter().all(|p| port_free(*p)) { return true; }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    ports.iter().all(|p| port_free(*p))
}

/// Libère les ports (Windows) : liaisons IIS retirées, puis passerelle arrêtée si le port reste pris.
/// Renvoie le résumé des changements ; ce qui a été fait reste noté même en cas d'échec partiel.
pub fn release(data_dir: &Path, ports: &[u16]) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::process::Command;
        let mut state = load(data_dir).filter(|r| !r.returned).unwrap_or_default();
        state.returned = false;
        state.when = chrono::Local::now().format("%d/%m/%Y %H:%M").to_string();
        let mut done: Vec<String> = Vec::new();
        let h = holders(ports);
        for b in &h.iis {
            let arg = format!("/-bindings.[protocol='{}',bindingInformation='{}']", b.protocol, b.info);
            match win::run(Command::new(win::appcmd()).args(["set", "site", &b.site, &arg])) {
                Ok(_) => { done.push(format!("liaison retirée : {}", b.describe())); if !state.bindings.contains(b) { state.bindings.push(b.clone()); } }
                Err(e) => { save(data_dir, &state)?; return Err(format!("{} non retirée : {e}", b.describe())); }
            }
        }
        save(data_dir, &state)?;
        if !wait_free(ports, 6) {
            let urls = holders(ports).http_sys;
            for (name, label, pats) in SERVICES {
                // La passerelle est toujours visée (ses URL ne sont pas toujours listées) ; les autres si leur URL est réservée.
                if *name != GATEWAY_SERVICE && !urls.iter().any(|u| pats.iter().any(|m| u.contains(m))) { continue; }
                let (installed, running, start) = win::service(name);
                if !(installed && running) { continue; }
                state.note_stopped(name, start.filter(|s| s != "disabled").unwrap_or_else(|| "auto".into()));
                save(data_dir, &state)?;
                win::run(Command::new("sc").args(["config", name, "start=", "disabled"]))?;
                let _ = win::run(Command::new("sc").args(["stop", name]));
                done.push(format!("{label} ({name}) arrêté(e) et désactivé(e)"));
            }
        }
        if !wait_free(ports, 20) {
            let left = holders(ports);
            let who = left.describe();
            let busy: Vec<String> = ports.iter().filter(|p| !port_free(**p)).map(|p| p.to_string()).collect();
            return Err(format!("{}port(s) {} encore occupé(s){}", if done.is_empty() { String::new() } else { format!("{} ; ", done.join(" ; ")) },
                busy.join(", "), if who.is_empty() { String::new() } else { format!(" par : {}", who.join(", ")) }));
        }
        Ok(if done.is_empty() { "ports déjà libres".into() } else { done.join(" ; ") })
    }
    #[cfg(not(windows))]
    { let _ = (data_dir, ports); Err("libération des ports disponible seulement sur le serveur Windows".into()) }
}

/// Rend les ports : liaisons IIS remises, passerelle relancée avec son type de démarrage d'origine.
/// Le relais doit être arrêté avant (sinon IIS ne peut pas reprendre le port).
pub fn restore(data_dir: &Path) -> Result<String, String> {
    let Some(mut state) = load(data_dir).filter(|r| !r.returned) else { return Err("rien à rendre : AD Web n'a pas libéré de port".into()) };
    #[cfg(windows)]
    {
        use std::process::Command;
        let mut done = Vec::new();
        let mut errors = Vec::new();
        for b in &state.bindings {
            let arg = format!("/+bindings.[protocol='{}',bindingInformation='{}']", b.protocol, b.info);
            match win::run(Command::new(win::appcmd()).args(["set", "site", &b.site, &arg])) {
                Ok(_) => done.push(format!("liaison remise : {}", b.describe())),
                Err(e) if e.contains("duplicate") || e.contains("double") => done.push(format!("liaison déjà présente : {}", b.describe())),
                Err(e) => errors.push(format!("{} non remise : {e}", b.describe())),
            }
        }
        for s in state.stopped() {
            let label = service_label(&s.name);
            match win::run(Command::new("sc").args(["config", &s.name, "start=", &s.start])) {
                Ok(_) => { let _ = win::run(Command::new("sc").args(["start", &s.name])); done.push(format!("{label} ({}) relancé(e)", s.name)); }
                Err(e) => errors.push(format!("{label} ({}) non relancé(e) : {e}", s.name)),
            }
        }
        state.returned = true;
        state.when = chrono::Local::now().format("%d/%m/%Y %H:%M").to_string();
        save(data_dir, &state)?;
        if errors.is_empty() { Ok(done.join(" ; ")) } else { Err(errors.join(" ; ")) }
    }
    #[cfg(not(windows))]
    {
        state.returned = true;
        save(data_dir, &state)?;
        Ok("relais arrêté".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appcmd_and_netsh_parsing() {
        let out = "SITE \"Default Web Site\" (id:1,bindings:http/*:80:,net.tcp/808:*,net.pipe/*,https/*:443:,https/192.168.10.252:8443:os.selest.local,state:Started)\r\n\
                   SITE \"WSUS Administration\" (id:2,bindings:http/*:8530:,https/*:8531:,state:Started)\r\n";
        let b = parse_appcmd_sites(out);
        assert_eq!(b.len(), 5);
        assert_eq!(b[0], Binding { site: "Default Web Site".into(), protocol: "http".into(), info: "*:80:".into() });
        assert_eq!(b.iter().map(|x| x.port().unwrap()).collect::<Vec<_>>(), vec![80, 443, 8443, 8530, 8531]);
        assert_eq!(b[1].describe(), "IIS « Default Web Site » (https *:443:)");
        let v6 = Binding { site: "x".into(), protocol: "https".into(), info: "[::1]:443:".into() };
        assert_eq!(v6.port(), Some(443));

        let ns = "Request queue name: x\n    Registered URLs:\n        HTTPS://+:443/REMOTEDESKTOPGATEWAY/\n        HTTP://*:80/\n        HTTP://+:5985/WSMAN/\n        https://srv:443/rpc/\n        HTTPS://+:443/KdcProxy/\n";
        assert_eq!(parse_http_urls(ns, &[443, 80]), vec!["https://+:443/remotedesktopgateway/", "http://*:80/", "https://srv:443/rpc/", "https://+:443/kdcproxy/"]);
        let h = Holders { iis: vec![], http_sys: parse_http_urls(ns, &[443, 80]), services: vec!["TSGateway".into(), "KPSSVC".into()] };
        assert_eq!(h.describe(), vec!["Passerelle Bureau à distance (service TSGateway)".to_string(), "Proxy KDC (service KPSSVC)".into(), "http.sys : http://*:80/".into()]);
        assert!(Holders::default().is_empty());
    }

    #[test]
    #[cfg(not(windows))]
    fn restore_marks_relay_paused() {
        let d = tempfile::tempdir().unwrap();
        assert!(!paused(d.path()));
        assert!(restore(d.path()).is_err());
        save(d.path(), &Released { bindings: vec![], gateway_start: None, services: vec![], when: "x".into(), returned: false }).unwrap();
        assert!(!paused(d.path()));
        restore(d.path()).unwrap();
        assert!(paused(d.path()));
    }

    #[test]
    fn old_state_keeps_gateway() {
        let mut r: Released = serde_json::from_str(r#"{"bindings":[],"gateway_start":"auto","when":"x","returned":false}"#).unwrap();
        assert_eq!(r.stopped(), vec![StoppedService { name: "TSGateway".into(), start: "auto".into() }]);
        r.note_stopped("KPSSVC", "demand".into());
        r.note_stopped("TSGateway", "disabled".into());
        assert_eq!(r.gateway_start, None);
        assert_eq!(r.stopped(), vec![StoppedService { name: "TSGateway".into(), start: "auto".into() }, StoppedService { name: "KPSSVC".into(), start: "demand".into() }]);
        assert!(!serde_json::to_string(&r).unwrap().contains("gateway_start"));
    }
}
