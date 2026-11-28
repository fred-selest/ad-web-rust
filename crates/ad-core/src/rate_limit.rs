//! Limitation de débit à fenêtre glissante, par clé (session ou IP).
//! Elle ralentit seulement : aucun verrouillage de compte, la clé redevient libre dès que
//! les anciennes requêtes sortent de la fenêtre.

use std::{collections::{HashMap, VecDeque}, sync::Mutex, time::{Duration, Instant}};

/// Nombre maximal de clés suivies : au-delà, les nouvelles clés sont refusées (mémoire bornée).
const MAX_KEYS: usize = 10_000;

#[derive(Debug)]
pub struct RateLimiter {
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(window: Duration) -> Self {
        Self { window, buckets: Mutex::new(HashMap::new()) }
    }

    /// `Ok` = requête admise (et comptée) ; `Err(durée)` = limite atteinte, à réessayer après ce délai.
    /// Les requêtes refusées ne sont pas comptées : cesser d'insister libère la clé.
    pub fn check(&self, key: &str, max: usize) -> Result<(), Duration> {
        let now = Instant::now();
        let mut map = self.buckets.lock().expect("verrou rate_limit");
        if !map.contains_key(key) && map.len() >= MAX_KEYS {
            Self::purge_locked(&mut map, now, self.window);
            if map.len() >= MAX_KEYS { return Err(self.window); }
        }
        let q = map.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= self.window) { q.pop_front(); }
        if q.len() >= max.max(1) {
            let retry = q.front().map(|t| self.window.saturating_sub(now.duration_since(*t))).unwrap_or(self.window);
            return Err(retry.max(Duration::from_secs(1)));
        }
        q.push_back(now);
        Ok(())
    }

    fn purge_locked(map: &mut HashMap<String, VecDeque<Instant>>, now: Instant, window: Duration) {
        map.retain(|_, q| { q.retain(|t| now.duration_since(*t) < window); !q.is_empty() });
    }

    /// Retire les clés sans requête récente ; renvoie le nombre de clés conservées.
    pub fn purge(&self) -> usize {
        let mut map = self.buckets.lock().expect("verrou rate_limit");
        Self::purge_locked(&mut map, Instant::now(), self.window);
        map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_over_limit_per_key_only() {
        let r = RateLimiter::new(Duration::from_secs(60));
        for _ in 0..3 { assert!(r.check("a", 3).is_ok()); }
        let wait = r.check("a", 3).unwrap_err();
        assert!(wait >= Duration::from_secs(1) && wait <= Duration::from_secs(60));
        assert!(r.check("b", 3).is_ok());
    }

    #[test]
    fn window_slides_and_refused_requests_are_not_counted() {
        let r = RateLimiter::new(Duration::from_millis(40));
        assert!(r.check("k", 1).is_ok());
        for _ in 0..5 { assert!(r.check("k", 1).is_err()); }
        std::thread::sleep(Duration::from_millis(60));
        assert!(r.check("k", 1).is_ok());
        assert_eq!(r.purge(), 1);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(r.purge(), 0);
    }
}
