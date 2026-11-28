//! Limitation des tentatives de connexion AVANT le bind LDAP.
//! Objectif : éviter le lockout-AD par force brute, sans jamais verrouiller un compte.

use std::{collections::HashMap, sync::Mutex, time::{Duration, Instant}};

#[derive(Debug)]
pub struct LoginGuard {
    by_user: Mutex<HashMap<String, Vec<Instant>>>,
    by_ip: Mutex<HashMap<String, Vec<Instant>>>,
    max_failures: usize,
    window: Duration,
    cooldown: Duration,
}

impl LoginGuard {
    pub fn new(max_failures: usize, window: Duration, cooldown: Duration) -> Self {
        Self { by_user: Mutex::new(HashMap::new()), by_ip: Mutex::new(HashMap::new()),
               max_failures, window, cooldown }
    }

    fn blocked(map: &mut HashMap<String, Vec<Instant>>, key: &str, max: usize,
               window: Duration, cooldown: Duration) -> Option<Duration> {
        let now = Instant::now();
        let entries = map.entry(key.to_string()).or_default();
        entries.retain(|t| now.duration_since(*t) < window);
        if entries.len() < max { return None; }
        let until = entries[0] + cooldown;
        if now >= until {
            entries.clear();
            return None;
        }
        Some(until - now)
    }

    /// `Ok` = tentative autorisée, `Err(durée)` = bloquée pour encore ce temps.
    pub fn check(&self, ip: &str, username: &str) -> std::result::Result<(), Duration> {
        let mut users = self.by_user.lock().expect("verrou login_guard");
        let mut ips = self.by_ip.lock().expect("verrou login_guard");
        let u = Self::blocked(&mut users, &username.to_ascii_lowercase(), self.max_failures,
                              self.window, self.cooldown);
        let i = Self::blocked(&mut ips, ip, self.max_failures * 3, self.window, self.cooldown);
        match (u, i) {
            (None, None) => Ok(()),
            (Some(a), Some(b)) => Err(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Err(a),
        }
    }

    pub fn record_failure(&self, ip: &str, username: &str) {
        let now = Instant::now();
        let mut users = self.by_user.lock().expect("verrou login_guard");
        let mut ips = self.by_ip.lock().expect("verrou login_guard");
        users.entry(username.to_ascii_lowercase()).or_default().push(now);
        ips.entry(ip.to_string()).or_default().push(now);
    }

    pub fn record_success(&self, ip: &str, username: &str) {
        self.by_user.lock().expect("verrou login_guard").remove(&username.to_ascii_lowercase());
        self.by_ip.lock().expect("verrou login_guard").remove(ip);
    }

    pub fn purge(&self) -> usize {
        let now = Instant::now();
        let mut n = 0;
        for map in [&self.by_user, &self.by_ip] {
            let mut guard = map.lock().expect("verrou login_guard");
            let before = guard.len();
            guard.retain(|_, v| { v.retain(|t| now.duration_since(*t) < self.cooldown); !v.is_empty() });
            n += before - guard.len();
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_max_failures_and_resets_on_success() {
        let g = LoginGuard::new(3, Duration::from_secs(300), Duration::from_secs(900));
        for _ in 0..3 { g.record_failure("10.0.0.1", "admin"); }
        assert!(g.check("10.0.0.1", "admin").is_err());
        assert!(g.check("10.0.0.1", "other").is_ok());
        g.record_success("10.0.0.1", "admin");
        assert!(g.check("10.0.0.1", "admin").is_ok());
    }

    #[test]
    fn cooldown_expires() {
        let g = LoginGuard::new(1, Duration::from_millis(10), Duration::from_millis(20));
        g.record_failure("10.0.0.2", "svc");
        assert!(g.check("10.0.0.2", "svc").is_err());
        std::thread::sleep(Duration::from_millis(40));
        assert!(g.check("10.0.0.2", "svc").is_ok());
        assert!(g.purge() >= 1);
    }

    #[test]
    fn ip_limit_is_wider_than_user_limit() {
        let g = LoginGuard::new(1, Duration::from_secs(300), Duration::from_secs(900));
        g.record_failure("10.0.0.3", "u1");
        assert!(g.check("10.0.0.3", "u2").is_ok());
        g.record_failure("10.0.0.3", "u2");
        assert!(g.check("10.0.0.3", "u3").is_ok());
        g.record_failure("10.0.0.3", "u3");
        assert!(g.check("10.0.0.3", "u4").is_err());
    }
}
