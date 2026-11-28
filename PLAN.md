# Plan de portage Rust — phases

## Phase 1 (livrée, v0.1.0)

Socle compilable et testé : noyau indépendant du transport (`ad-core`), serveur HTTP (`ad-web`),
abstraction `Directory` avec backend LDAP réel et backend de démonstration, sessions, CSRF, audit,
recherche multi-domaines, départ de collaborateur, sécurité et Microsoft 365 (lecture Graph).

## Phase 2 (livrée, v0.6.0)

Durcissement complet : throttling avant bind LDAP, confinement des DN, RBAC par permission,
CSRF lié au navigateur, audit fail-closed avec IP et résultat, sessions 30 min + plafond 8 h,
LDAPS obligatoire avec certificat AC signé (`srvdc2022.selest.local:636`), cookie `Secure` par défaut.
Mise en production sur `srvdc2022.selest.local:5000` le 27/11/2026 (service WinSW conservé, backups et
rollback testés). Fonctions portées et validées en navigateur : OU, GPO (liste + détail), comptes
verrouillés, LAPS, corbeille avec restauration, partages, rapports, création/édition/reset de compte,
départ avec rapport et annulation, membres de groupes, M365, alertes et BitLocker en lecture seule.

## Phase 3 (livrée, v1.0.0)

1. F9 — inventaire des partages publiés dans l'annuaire (`objectClass=volume`), distinct des partages de l'hôte.
2. MFA TOTP — enrôlement et vérification, avec `AD_MFA_REQUIRED` défaut false pour ne pas verrouiller l'admin.
3. HTTPS natif : port 5443, certificat AD CS, `AD_INSECURE_COOKIE` retiré, cookie `Secure`, HTTP 5000 redirigé sauf `/api/health`.
4. Industrialisation : `install/install.ps1` automatise CSR, AC, LAPS, service, pare-feu et contrôle de santé.
5. Interface : assistant HTTPS 3 clics, refonte visuelle complète, LAPS norme, API forêt/M365/audit CSV.

## Hors périmètre assumé

- Exécution de scripts PowerShell distants et auto-update (refusés pour raison de sécurité).
- Génération PDF ([NON_VÉRIFIÉ]), non portée ; exports CSV disponibles.

## Décisions techniques

- `ldap3` en features `sync` + `tls-rustls-ring` : évite la dépendance OpenSSL native.
- Les appels LDAP bloquants passent par `tokio::task::spawn_blocking`.
- Aucun template engine : rendu `format!` + échappement explicite, pour supprimer la classe de bugs
  d'injection Jinja et garder un binaire unique sans dépendance de runtime.
- Le mot de passe AD n'est jamais sérialisé : il reste dans la connexion LDAP liée, côté serveur.
