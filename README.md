# AD Web — portage Rust

Portage Rust de `fred-selest/microsoft-active-directory` (interface web Flask d'administration Active Directory).

## Périmètre de cette version (v0.1.0)

Le dépôt d'origine compte **177 fichiers Python et 80 templates Jinja**. Cette première tranche
porte le **socle et les modules métier critiques**, pas l'intégralité des écrans :

| Python (source) | Rust (ce dépôt) | État |
|---|---|---|
| `app.py`, `config.py` | `crates/ad-web/src/app.rs`, `crates/ad-core/src/config.rs` | routeur axum, config env |
| `core/security.py` | `crates/ad-core/src/security.rs` | échappement LDAP/DN/HTML, CSRF HMAC, CSS sanitisé, générateur de mot de passe |
| `core/server_session.py`, `session_crypto.py` | `crates/ad-core/src/session.rs` | sessions serveur, cookie opaque, TTL |
| `core/domains.py` | `models::AuthContext` + `/domains` | multi-domaines dans une session |
| `core/ldap*`, `ldap3` | `crates/ad-core/src/ldap_dir.rs` | bind LDAP/LDAPS/StartTLS, recherche, disable, unicodePwd, modifydn |
| `core/offboarding.py` | `crates/ad-core/src/offboarding.rs` | plan de départ réversible, aucune suppression |
| `core/security_audit.py`, `resilience.py` | `ldap_dir::security_snapshot` | score /100 avec constats actionnables |
| `core/m365.py`, `routes/m365` | `crates/ad-core/src/m365.rs` | Graph : licences, boîtes partagées |
| `core/audit.py` | `crates/ad-core/src/audit.rs` | journal JSONL borné |
| `routes/api.py` | `/api/v1/*` | users, groups, computers, search (JSON) |
| templates Jinja | `crates/ad-web/src/html.rs` + `static/app.css` | rendu typé, échappement systématique, responsive |

**Non porté dans cette tranche** : les 80 templates Jinja, les installateurs/service Windows
(`.bat`/`nssm`), la génération PDF (reportlab), GPO, LAPS, dossiers partagés, corbeille, watcher
de mise à jour, et les scripts PowerShell de correction AD. Le client LDAP réel est implémenté mais
non testé contre un contrôleur de domaine ici (pas d'AD accessible depuis ce poste).

## Construction et tests

```bash
cd ad-web-rust
cargo build
cargo test          # 21 tests
```

## Démarrage (backend de démonstration, sans AD)

```bash
AD_MOCK=1 \
AD_SECRET_KEY=<openssl rand -hex 32> \
AD_BIND_ADDR=127.0.0.1:18089 \
AD_DATA_DIR=/tmp/adweb-rust \
cargo run -p ad-web
```

Connexion : serveur `localhost`, base `DC=example,DC=local`, utilisateur `admin`, mot de passe
n'importe quel secret non vide (`mauvais` est refusé). Les données de démonstration sont en mémoire.

## Démarrage contre un vrai Active Directory

```bash
AD_MOCK=0 \
AD_SECRET_KEY=<openssl rand -hex 32> \
AD_LDAP_HOST=srv-ad01.mon-domaine.local AD_LDAP_PORT=389 \
AD_LDAP_SSL=false AD_LDAP_STARTTLS=true \
AD_BASE_DN='DC=mon-domaine,DC=local' \
AD_BIND_ADDR=0.0.0.0:8080 AD_SECURE_COOKIE=true \
cargo run -p ad-web --release
```

Microsoft 365 : bouton « Se connecter à Microsoft 365 » sur `/m365` (Admin, compte Administrateur général du tenant une seule fois : l'application Entra en lecture seule est créée automatiquement). Repli : saisie manuelle sur la même page, ou variables `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET`.
Le changement de mot de passe AD exige LDAPS ou StartTLS (imposé dans `ldap_dir.rs`).

## Sécurité renforcée (v0.1.1)

- **Anti-force brute avant bind LDAP** : `LoginGuard` (par utilisateur et par IP), configurable via
  `AD_MAX_LOGIN_FAILURES` (défaut 5), `AD_LOGIN_WINDOW_S` (300) et `AD_LOGIN_COOLDOWN_S` (900).
  Les tentatives bloquées **n'atteignent jamais l'AD** : aucun risque de lockout-DoS sur un compte
  de service. Les échecs et les blocages sont journalisés (sans mot de passe).
- **DN confinés au domaine** : toute lecture/écriture par DN vérifie que le DN se termine par le
  `base_dn` actif ; l'OU de destination d'un départ doit elle aussi être dans le domaine.
- **Rôle en lecture seule** : les formulaires d'écriture ne sont plus rendus du tout pour un
  utilisateur sans droits, en plus du contrôle serveur existant.
- **`Cache-Control: no-store`** sur toutes les réponses (données d'annuaire non mises en cache).

Variables utiles pour un test rapide : `AD_MAX_LOGIN_FAILURES=3 AD_LOGIN_COOLDOWN_S=3`.

## Sécurité

- Sessions serveur ; le cookie ne contient qu'un identifiant opaque (`HttpOnly`, `SameSite=Strict`).
- CSRF HMAC lié à l'identifiant de session sur **toutes** les routes POST.
- En-têtes CSP, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, HSTS si cookie sécurisé.
- Échappement RFC 4515 des filtres LDAP et RFC 4514 des DN ; validation de l'OU de destination.
- Journal d'audit JSONL borné ; aucun mot de passe ni secret journalisé.
- `Config` implémente `Debug` en masquant les secrets.

## v0.1.3

- Correction RBAC : les groupes `Administrateurs de l'entreprise`, `Enterprise Admins`,
  `Admins du domaine`, `Helpdesk`/`IT Support` sont désormais reconnus. Vérifié dans le navigateur :
  le tableau de bord affiche **Rôle : Admin** au lieu de ReadOnly.
- `/laps` : inventaire LAPS (machine, type, présence, expiration) **sans jamais afficher ni
  journaliser le mot de passe**, accessible aux administrateurs seulement. Les machines du domaine
  remontent `aucun/absent` : les attributs LAPS ne sont pas lisibles avec le compte utilisé,
  malgré une GPO « Windows LAPS » active.

## Modules ajoutés en v0.1.2 (déployés)

- `/ous` : inventaire des unités d'organisation (`objectClass=organizationalUnit`).
- `/gpo` : inventaire des GPO (`objectClass=groupPolicyContainer` sous `CN=Policies,CN=System`), état activée/désactivée.
- `/verrouilles` : comptes verrouillés (`lockoutTime>=1`) et déverrouillage contrôlé
  (CSRF, rôle écriture, DN confiné au domaine, audit `unlock_user`).
- API JSON correspondantes : `/api/v1/ous`, `/api/v1/gpos`, `/api/v1/locked`.
- Vérifié en mode mock : 3 pages + 3 API -> 200 avec données attendues ; déverrouillage ->
  liste vide et entrée d'audit présente. `cargo test` : 26 tests réussis.

## Déploiement

Installation et mise à jour : `install/README.md` (script `install/install.ps1`) et `docs/mise-a-jour.md`
(mise à jour signée depuis la page `/update`). Recette sur un serveur : `docs/recette-v1.22.md`.
