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
cd /home/admin/workspace/ad-web-rust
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

Connexion : serveur `localhost`, base `DC=selest,DC=local`, utilisateur `admin`, mot de passe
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

## v0.1.3 (déployée et validée en navigateur Camofox)

- Correction RBAC : les groupes `Administrateurs de l'entreprise`, `Enterprise Admins`,
  `Admins du domaine`, `Helpdesk`/`IT Support` sont désormais reconnus. Vérifié dans le navigateur :
  le tableau de bord affiche **Rôle : Admin** au lieu de ReadOnly.
- `/laps` : inventaire LAPS (machine, type, présence, expiration) **sans jamais afficher ni
  journaliser le mot de passe**, accessible aux administrateurs seulement. Les machines du domaine
  remontent `aucun/absent` : les attributs LAPS ne sont pas lisibles avec le compte utilisé,
  malgré une GPO « Windows LAPS » active.
- Validation Camofox effectuée le 27/11/2026 : login UI -> dashboard Admin, `/ous` (5 OU réelles),
  `/gpo` (9 GPO réelles), `/verrouilles` (aucun compte verrouillé), `/laps` (capture visuelle
  conforme, notice de non-divulgation du mot de passe).

## Modules ajoutés en v0.1.2 (déployés)

- `/ous` : inventaire des unités d'organisation (`objectClass=organizationalUnit`).
- `/gpo` : inventaire des GPO (`objectClass=groupPolicyContainer` sous `CN=Policies,CN=System`), état activée/désactivée.
- `/verrouilles` : comptes verrouillés (`lockoutTime>=1`) et déverrouillage contrôlé
  (CSRF, rôle écriture, DN confiné au domaine, audit `unlock_user`).
- API JSON correspondantes : `/api/v1/ous`, `/api/v1/gpos`, `/api/v1/locked`.
- Vérifié en mode mock : 3 pages + 3 API -> 200 avec données attendues ; déverrouillage ->
  liste vide et entrée d'audit présente. `cargo test` : 26 tests réussis.

## Production (déployée le 27/11/2026)

- Version active en production : **1.0.1**. Version du dépôt : **1.0.1** (assistant HTTPS 3 clics, refonte visuelle, LAPS norme, API forêt/M365, non déployée sur `srvdc2022`). Backups incrémentaux `backup-ad-web-v0.1.1.exe` ... `backup-ad-web-v0.5.0.exe`.
- v1.0.0 — parcours HTTPS administrable depuis l’interface (`/setup/https`, Admin + CSRF) : générer CSR/clé, importer certificat PEM/DER validé (SAN/CN + EKU), activer avec backup WinSW, pare-feu et rollback. Refonte visuelle : design system complet (palette, KPI, badges sémantiques, tableaux responsive avec `data-label`, états vides, dark mode, skip-link, `:focus-visible`, `prefers-reduced-motion`), navbar groupée avec état actif. LAPS en norme : `msLAPS-EncryptedPassword`, synthèse GPO/couverture, actions Admin `/laps/configure` et `/laps/refresh`, schéma vérifié par l’installateur. API ajoutées : `/api/forest`, `/api/summary`, `/api/v1/m365/organization`, `/api/v1/audit?format=csv`, `/api-docs`. `cargo test` : 152 tests réussis (101 noyau + 51 web). Validation Camofox en local : design, navigation active, KPI, `/setup/https` (CSR générée via navigateur) et `/laps` (synthèse + actions).
- Installation automatisée (v0.9.0) : `install/install.ps1` + `install/README.md`. Le binaire sait générer clé + CSR (`ad-web.exe cert-request --fqdn … --outdir …`) ; le script découvre le domaine et l’AC, soumet la CSR avec `certreq`, écrit `cert.pem`/`key.pem`, génère le secret de session, configure WinSW et le pare-feu, redémarre le service et vérifie `/api/health` en HTTP et HTTPS, avec sauvegarde du XML. Validation réelle : CSR générée par le binaire Rust acceptée par l’AC `SELEST-SRVDC2022-CA` (modèle WebServer, ECDSA), certificat délivré dont la clé publique correspond à `key.pem`. `certreq` peut sortir du PEM ou du DER : le script gère les deux. `cargo test` : 136 tests réussis (95 noyau + 41 web).
- Ancien contrôle v0.8.0 : `/api/health` -> `{"backend":"ldap","platform":"windows","status":"healthy","version":"0.8.0"}` sur HTTP 5000 et HTTPS 5443. `https://srvdc2022.selest.local:5443/login` -> 200, login AD -> tableau de bord `Rôle : Admin`, `8 utilisateurs · 71 groupes · 16 ordinateurs`, score 77/100, cookie `__Host-adweb_session` avec attribut `Secure`. Version affichée en pied de page et sur le tableau de bord. `cargo test` : 135 tests réussis (95 noyau + 40 web).
- HTTPS : certificat AD CS `CN=srvdc2022.selest.local`, SAN identique, EKU serverAuth, valide 28/11/2026 -> 26/03/2028. PEM dans `C:\AD-WebInterfaced-web-rust	ls\` (clé en ACL SYSTEM seul). Règle pare-feu `AD Web Interface` ouverte sur 5000 et 5443. `http://...:5000` redirige en 308 vers HTTPS sauf `/api/health` (sonde). Certificat PEM + clé et secret de session dans Vaultwarden (items `98938fe8-943a-4f72-beae-d3d7c4e8625d` et `782a30dc-6fc4-4a7c-9c47-066d1e93a247`). Les machines du domaine font confiance à l'AC via AD ; un poste hors domaine doit importer l'AC interne, sinon `SEC_ERROR_UNKNOWN_ISSUER`. La validation navigateur Camofox depuis le DGX a été bloquée par cette AC non approuvée localement ; validation fonctionnelle faite par client HTTPS avec vérification désactivée.
- Ancien contrôle v0.7.0 : `/api/health` -> `version 0.7.0`, login AD -> `Rôle : Admin`, annuaire `8 utilisateurs · 71 groupes · 16 ordinateurs`, score `77/100`. Pages/API `/partages/domaine` et `/api/v1/shares/domain` -> 200 (annuaire réel : aucun objet `volume` publié). `cargo test` : 135 tests réussis (95 noyau + 40 web). MFA reste **désactivé en production** (`AD_MFA_REQUIRED` absent) : connexion inchangée. Le flux MFA a été validé en local avec mock : login -> `/mfa` -> `/mfa/enroll`, code TOTP généré puis enrôlement accepté, `/api/v1/users` refusé avant MFA puis 200 après, aucun code ni secret dans `audit.jsonl`, fichier de seed en 0600 sous Unix.
- MFA : `AD_MFA_REQUIRED` (défaut false), `AD_MFA_ENROLLMENT` (défaut true), `AD_MFA_RECOVERY_CODES` (codes séparés par des virgules, stockés hachés). Activer seulement après enrôlement de l'administrateur ; sans secret enrôlé, l'enrôlement est proposé avant tout accès.
- Ancien contrôle v0.6.0 : `/api/health` -> `version 0.6.0` et `status healthy`; login AD -> 200, `Rôle : Admin`. Pages `/users /groups /computers /gpo /gpo/detail /alerts /bitlocker /m365 /audit` et `/api/v1/users` -> 200. Détail GPO réel `{31B2F340-016D-11D2-945F-00C04FB984F9}` : état, SysVol, liens `gPLink` rendus. `/users` affiche le formulaire de création ; `/users/reset` refuse un DN hors domaine (403). `cargo test` : 130 tests réussis (90 noyau + 40 web).
- Vérifié le 27/11/2026 après bascule v0.5.0 : `/api/health` -> `version 0.5.0` et `status healthy`;
  login AD -> 200, `Rôle : Admin`, annuaire exact (`8 utilisateurs · 71 groupes · 16 ordinateurs`), score `77/100`.
  Pages/API -> 200 (`/users`, `/users?status=disabled`, `/groups`, `/computers`, `/corbeille`, `/partages`,
  `/audit?event=login`, `/security`, `/m365`, `/api/v1/*`, exports CSV). `cargo test` : 107 tests réussis (73 noyau + 34 web).
- v0.4.0 avait introduit une régression de comptage LDAP (pagination sans filtre `EntriesOnly`) : rollback immédiat vers v0.3.0,
  puis correctif livré en v0.4.1 (`EntriesOnly` + `PagedResults`). Aucune donnée AD modifiée.
- Vérifié le 27/11/2026 après bascule v0.3.0 : `/api/health` -> `version 0.3.0` et `status healthy`;
  login AD -> 200, `Rôle : Admin`, `24 utilisateurs · 71 groupes · 16 ordinateurs`, score `77/100`;
  pages et API (`/users`, `/groups`, `/computers`, `/ous`, `/gpo`, `/laps`, `/corbeille`, `/partages`,
  `/rapports`, `/audit`, `/security`, `/m365`, `/api/v1/*`) -> 200. Journal avec IP source (192.168.10.220).
  `cargo test` : 54 tests réussis (47 noyau + 7 web).
- LDAPS actif : `srvdc2022.selest.local:636`, certificat AC `SELEST-SRVDC2022-CA` (requête AC 13,
  thumbprint `CD4EF85DCFBCFB0D1B69D605680177EED7F42D37`, valide jusqu'au 26/03/2028), SAN DNS présent.
  `AD_REQUIRE_TLS=true`. Quatre anciens certificats auto-signés `CN=SELEST.local` ont été exportés
  (PFX + mot de passe dans Vaultwarden, élément `51e29ced-3bc9-4221-b0cc-01491e6ce8c4`) puis retirés de
  `LocalMachine\My` ; NTDS redémarré. Ancien certificat d'origine conservé dans `C:\AD-WebInterface\backup-ldaps-old-certs\`.

- Hôte : `srvdc2022.selest.local` (Windows Server, x64), service Windows `ADWebInterface`
  (`WinSW.exe` + `nssm/WinSW.xml`), port 5000, backend LDAP réel.
- Binaire : `C:\AD-WebInterface\ad-web-rust\ad-web.exe` (SHA256 `a09bb58dbb942a8652e19165f21f2254f7da5074ff78ecbb110f775c6c68ab78`).
- Backup pré-bascule : `C:\AD-WebInterface\backup-rust-20261127-081243\` (`.env`, `WinSW.xml`, `ADWebInterface.xml`, états du service).
- Rollback : copier `backup-rust-20261127-081243\WinSW.xml` vers `nssm\WinSW.xml`, puis `Restart-Service ADWebInterface`.
- Anciennes URL conservées : `/connect` -> `/login`, `/users/`, `/groups/`, `/computers/`, `/ous/`, `/update`.
- Variables ajoutées en v0.2.0/v0.3.0 (dans `nssm\WinSW.xml`) : `AD_INSECURE_COOKIE=true` (dérogation HTTP interne, cookie `Secure` par défaut), `AD_REQUIRE_TLS=true`, `AD_LDAP_HOST=srvdc2022.selest.local`, `AD_LDAP_PORT=636`, `AD_LDAP_SSL=true`. `AD_SECURE_COOKIE` n'est plus lue. `AD_LDAP_CA_FILE` (CA PEM) reste disponible si la racine d'entreprise n'est pas dans le magasin Windows.
- Lot sécurité P1 (S1-S4) : `AD_REQUIRE_TLS` vaut désormais `true` par défaut hors mock (un service sans LDAPS/StartTLS doit fixer `AD_REQUIRE_TLS=false` explicitement, avec avertissement au démarrage) ; `AD_LDAP_CA_FILE` (CA interne PEM, ajoutée aux autorités système) ; `AD_SESSION_TTL_S` = inactivité (défaut 1800) et `AD_SESSION_MAX_AGE_S` = plafond absolu (défaut 28800) ; `AD_TRUSTED_PROXIES` (IP/CIDR séparés par des virgules, défaut vide : `X-Forwarded-For` ignoré).
- v1.19.0 : `AD_SYSVOL_ROOT` (facultatif) — racine SYSVOL locale du domaine, ex. `C:\Windows\SYSVOL\domain` quand AD Web tourne sur le contrôleur de domaine ; utilisée par la sauvegarde des GPO. Sans elle, le chemin réseau `\\domaine\SysVol\…` de chaque GPO est utilisé (le compte du service doit pouvoir le lire).
- Cible LDAP figée côté serveur via `AD_LDAP_HOST`/`AD_LDAP_PORT`/`AD_BASE_DN` (alias `AD_SERVER`/`AD_PORT` acceptés). `AD_BASE_DN` est facultatif : vide, il est détecté sur le contrôleur (RootDSE `defaultNamingContext`, lecture anonyme). La page de connexion affiche le domaine détecté, le contrôleur et le chiffrement ; elle ne demande que l'identifiant et le mot de passe.
- HTTPS (v1.10.0) : `/setup/https` (Admin) obtient le certificat de l'AC d'entreprise en un bouton (`certreq`, modèles WebServer puis DomainController/Machine), l'installe et le recharge sans redémarrage. Sans `AD_TLS_*`, un certificat posé par l'assistant dans `<AD_DATA_DIR>/tls` active HTTPS sur `0.0.0.0:5443` avec redirection HTTP (désactivable par `AD_HTTP_REDIRECT=false`). Si l'AC refuse : CSR téléchargeable et certificat à coller.
- Rôles en v0.2.0 : comparaison stricte du CN du groupe. `Helpdesk-N1` n'est plus reconnu comme `Operator` (fail-closed).
- Vérifié après bascule : `/api/health` -> `{"platform":"windows","status":"healthy","version":"0.1.1"}`,
  login via compte du domaine -> 200, `/api/v1/users` -> données AD, `Cache-Control: no-store`.

## Vérification réelle effectuée

- `cargo build` : OK.
- `cargo test` : 21 tests réussis (19 noyau + 2 HTML).
- Serveur lancé en mode mock sur `127.0.0.1:18089` : `/health`, `/login`, `/dashboard`, `/users`,
  `/groups`, `/computers`, `/search`, `/domains`, `/security`, `/m365`, `/audit`,
  `/static/app.css`, `/api/v1/{users,groups,computers,search}` -> 200 avec données attendues ;
  POST `/users/disable` -> désactivation visible en relecture ; changement de domaine et déconnexion
  OK ; CSRF invalide -> 403 ; en-têtes de sécurité présents.
- Serveur lancé en mode LDAP contre `srvdc2022.selest.local:389` (compte de service lu dans
  Vaultwarden, secret jamais affiché) : bind réussi, `/api/health` -> 200,
  `/api/v1/users` -> 24 comptes, `/api/v1/groups` -> 71 groupes,
  `/api/v1/computers` -> 16 machines, `/api/v1/search?q=srvdc2022` -> 1 résultat.
  Aucune écriture AD effectuée pendant ce test.


## Données de production (contrôle du 28/11/2026)

- `/api/forest` renvoie les domaines DNS (`SELEST.local` et partitions `DomainDnsZones`/`ForestDnsZones`).
- `/laps` : GPO « Windows LAPS » présente et activée, mais **0 poste sur 16 remonte un mot de passe**. Vérification LDAP indépendante : 0/14 ordinateurs avec `msLAPS-Password`, `msLAPS-EncryptedPassword` ou `msLAPS-PasswordExpirationTime`. Cause non tranchée : stratégie pas encore appliquée/rotation pas effectuée par les postes, ou droits de lecture manquants. L’interface expose désormais la synthèse et les actions de maintenance ; elle ne révèle jamais de secret.
