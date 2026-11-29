//! Sessions serveur : le cookie ne porte qu'un identifiant opaque.

use crate::{AdError, Result, models::AuthContext, security};
use std::{collections::HashMap, sync::Mutex, time::{Duration, Instant}};

#[derive(Clone)]
pub struct Session {
    pub id: String,
    pub created: Instant,
    pub last_seen: Instant,
    pub username: String,
    pub csrf: String,
    pub domains: HashMap<String, AuthContext>,
    pub active: Option<String>,
    /// `true` dès que le second facteur (TOTP ou code de secours) a été vérifié.
    pub mfa_ok: bool,
    /// Tentatives de code MFA déjà consommées (max. `MAX_MFA_ATTEMPTS`).
    pub mfa_attempts: u8,
    /// Message de confirmation affiché une seule fois sur la page suivante : (niveau, texte).
    pub flash: Option<(String, String)>,
}

impl Session {
    pub fn active_context(&self) -> Option<&AuthContext> {
        self.domains.get(self.active.as_deref()?)
    }
    /// Expirée par inactivité (`ttl`) ou par âge absolu depuis la création (`max_age`).
    pub fn is_expired(&self, ttl: Duration, max_age: Duration) -> bool {
        self.last_seen.elapsed() > ttl || self.created.elapsed() > max_age
    }
}

/// Plafond absolu par défaut d'une session (8 h), indépendant de l'activité.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(8 * 3600);

pub struct SessionStore {
    ttl: Duration,
    max_age: Duration,
    sessions: Mutex<HashMap<String, Session>>,
    orphans: Mutex<Vec<String>>,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self::with_max_age(ttl, DEFAULT_MAX_AGE)
    }

    pub fn with_max_age(ttl: Duration, max_age: Duration) -> Self {
        Self { ttl, max_age, sessions: Mutex::new(HashMap::new()), orphans: Mutex::new(Vec::new()) }
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, Session>>> {
        self.sessions.lock().map_err(|_| AdError::Directory("verrou sessions empoisonne".into()))
    }

    pub fn create(&self, secret: &str, ctx: AuthContext) -> Result<(String, String)> {
        let id = security::random_token(32);
        let csrf = security::csrf_token(secret, &id);
        let mut s = Session {
            id: id.clone(), created: Instant::now(), last_seen: Instant::now(),
            username: ctx.username.clone(), csrf: csrf.clone(),
            domains: HashMap::new(), active: None, flash: None,
            mfa_ok: false, mfa_attempts: 0,
        };
        s.domains.insert(ctx.domain.clone(), ctx);
        s.active = Some(security::domain_key(&s.domains.values().next().unwrap().base_dn));
        self.guard()?.insert(id.clone(), s);
        Ok((id, csrf))
    }

    /// Second facteur vérifié : la session devient pleinement authentifiée.
    /// Message de confirmation pour la prochaine page affichée (`level` : ok | warn | bad).
    pub fn set_flash(&self, id: &str, level: &str, message: &str) {
        if let Ok(mut g) = self.guard() {
            if let Some(s) = g.get_mut(id) { s.flash = Some((level.to_string(), message.chars().take(500).collect())); }
        }
    }

    /// Lit et efface le message de confirmation.
    pub fn take_flash(&self, id: &str) -> Option<(String, String)> {
        self.guard().ok()?.get_mut(id)?.flash.take()
    }

    pub fn mark_mfa(&self, id: &str) -> Result<()> {
        let mut guard = self.guard()?;
        let s = guard.get_mut(id).ok_or(AdError::Session)?;
        s.mfa_ok = true;
        s.mfa_attempts = 0;
        Ok(())
    }

    /// Incrémente le compteur de tentatives MFA et renvoie le total consommé.
    pub fn fail_mfa(&self, id: &str, max: u8) -> Result<u8> {
        let mut guard = self.guard()?;
        let s = guard.get_mut(id).ok_or(AdError::Session)?;
        s.mfa_attempts = s.mfa_attempts.saturating_add(1);
        let count = s.mfa_attempts;
        if count >= max {
            let old = guard.remove(id).ok_or(AdError::Session)?;
            self.orphan(&old);
        }
        Ok(count)
    }

    /// Identifiants de connexions LDAP orphelins (sessions expirées) à fermer par l'appelant.
    pub fn take_orphans(&self) -> Vec<String> {
        self.orphans.lock().map(|mut o| std::mem::take(&mut *o)).unwrap_or_default()
    }

    fn orphan(&self, s: &Session) {
        if let Ok(mut o) = self.orphans.lock() {
            o.extend(s.domains.values().map(|c| c.id.clone()));
        }
    }

    pub fn get(&self, id: &str) -> Result<Session> {
        let mut guard = self.guard()?;
        let s = guard.get_mut(id).ok_or(AdError::Session)?;
        if s.is_expired(self.ttl, self.max_age) {
            if let Some(old) = guard.remove(id) { self.orphan(&old); }
            return Err(AdError::Session);
        }
        s.last_seen = Instant::now();
        Ok(s.clone())
    }

    pub fn save(&self, session: Session) -> Result<()> {
        let mut guard = self.guard()?;
        guard.insert(session.id.clone(), session);
        Ok(())
    }

    /// Détruit la session et renvoie les identifiants de connexion LDAP à fermer.
    pub fn destroy(&self, id: &str) -> Result<Vec<String>> {
        let removed = self.guard()?.remove(id);
        Ok(removed.map(|s| s.domains.values().map(|c| c.id.clone()).collect()).unwrap_or_default())
    }

    pub fn purge(&self) -> Result<usize> {
        let mut guard = self.guard()?;
        let before = guard.len();
        let expired: Vec<String> = guard.iter().filter(|(_, s)| s.is_expired(self.ttl, self.max_age)).map(|(k, _)| k.clone()).collect();
        for k in expired {
            if let Some(s) = guard.remove(&k) { self.orphan(&s); }
        }
        Ok(before - guard.len())
    }

    /// Un contexte par domaine parmi les sessions non expirées (tâche d'alertes, lecture seule).
    /// Ne touche pas `last_seen` : la tâche de fond ne prolonge jamais une session.
    pub fn active_contexts(&self) -> Vec<AuthContext> {
        let Ok(guard) = self.guard() else { return Vec::new() };
        let mut by_domain: HashMap<String, AuthContext> = HashMap::new();
        for s in guard.values().filter(|s| !s.is_expired(self.ttl, self.max_age)) {
            for c in s.domains.values() {
                by_domain.entry(c.domain.clone()).or_insert_with(|| c.clone());
            }
        }
        by_domain.into_values().collect()
    }

    pub fn count(&self) -> usize {
        self.guard().map(|g| g.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Role;

    fn ctx(domain: &str) -> AuthContext {
        AuthContext { id: "c".into(), server: "ldap".into(), port: 389, ssl: false, start_tls: false,
            base_dn: format!("DC={},DC=local", domain.split('.').next().unwrap()), bind_dn: "admin".into(),
            domain: domain.into(), username: "admin".into(), role: Role::Admin, groups: vec![] }
    }

    #[test]
    fn session_lifecycle_and_domain_switch() {
        let store = SessionStore::new(Duration::from_secs(60));
        let (id, csrf) = store.create("secret", ctx("a.local")).unwrap();
        assert_eq!(store.count(), 1);
        let mut s = store.get(&id).unwrap();
        assert_eq!(s.csrf, csrf);
        s.domains.insert("b.local".into(), ctx("b.local"));
        s.active = Some("b.local".into());
        store.save(s).unwrap();
        assert_eq!(store.get(&id).unwrap().active_context().unwrap().domain, "b.local");
        store.destroy(&id).unwrap();
        assert!(store.get(&id).is_err());
    }

    #[test]
    fn expired_session_is_removed() {
        let store = SessionStore::new(Duration::from_millis(1));
        let (id, _) = store.create("secret", ctx("a.local")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(store.get(&id).is_err());
        assert_eq!(store.count(), 0);
        assert_eq!(store.take_orphans(), vec!["c".to_string()]);
        assert!(store.take_orphans().is_empty());
    }

    #[test]
    fn absolute_max_age_expires_active_session() {
        // Inactivité large, mais plafond absolu court : une session active doit tomber.
        let store = SessionStore::with_max_age(Duration::from_secs(60), Duration::from_millis(60));
        let (id, _) = store.create("secret", ctx("a.local")).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(store.get(&id).is_ok()); // l'activité renouvelle last_seen
        std::thread::sleep(Duration::from_millis(50));
        assert!(store.get(&id).is_err());
        assert_eq!(store.count(), 0);
        assert_eq!(store.take_orphans(), vec!["c".to_string()]);
    }

    #[test]
    fn is_expired_checks_idle_and_age_independently() {
        let mut s = Session { id: "i".into(), created: Instant::now(), last_seen: Instant::now(),
            username: "u".into(), csrf: String::new(), domains: HashMap::new(), active: None,
            mfa_ok: false, mfa_attempts: 0, flash: None };
        let (idle, age) = (Duration::from_secs(1800), DEFAULT_MAX_AGE);
        assert!(!s.is_expired(idle, age));
        if let Some(t) = Instant::now().checked_sub(Duration::from_secs(1801)) { s.last_seen = t; }
        assert!(s.is_expired(idle, age));
        s.last_seen = Instant::now();
        if let Some(t) = Instant::now().checked_sub(DEFAULT_MAX_AGE + Duration::from_secs(1)) { s.created = t; }
        assert!(s.is_expired(idle, age));
    }

    #[test]
    fn destroy_and_purge_report_connections_to_close() {
        let store = SessionStore::new(Duration::from_millis(1));
        let (id, _) = store.create("secret", ctx("a.local")).unwrap();
        assert_eq!(store.destroy(&id).unwrap(), vec!["c".to_string()]);
        let _ = store.create("secret", ctx("b.local")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(store.purge().unwrap(), 1);
        assert_eq!(store.take_orphans().len(), 1);
    }
}
