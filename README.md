# AD Web — administration Active Directory en Rust

Interface web d'administration Active Directory écrite en Rust (axum / tokio). Application autonome :
un seul exécutable (`ad-web.exe` sous Windows, service WinSW), sans base de données — réglages et
journaux sont de simples fichiers dans le dossier de données (`AD_DATA_DIR`).

Elle remplace l'ancienne interface Flask [`microsoft-active-directory`](https://github.com/fred-selest/microsoft-active-directory)
(état de la parité : [`docs/claude-parity-audit.md`](docs/claude-parity-audit.md)).
Version courante : **1.28.1** — binaire Windows signé dans les [releases](https://github.com/fred-selest/ad-web-rust/releases).

## Fonctionnalités

Les écrans suivent le menu de l'application.

- **Pilotage** : tableau de bord, recherche rapide multi-domaines, rapports de comptes (export CSV),
  alertes (comptes désactivés, verrouillés, expirations proches).
- **Annuaire** : utilisateurs (création avec modèles de comptes et règle de nommage, modification,
  activation/désactivation, déplacement, renommage, réinitialisation du mot de passe, groupes, licence
  Microsoft 365), groupes, ordinateurs, unités d'organisation, stratégies de groupe (liens, héritage,
  stratégie résultante, sauvegarde SYSVOL).
- **Comptes** : comptes verrouillés (déverrouillage unitaire ou global), corbeille AD (restauration),
  départ d'un collaborateur (plan d'actions non destructrices, rapport, annulation), LAPS (inventaire,
  configuration, schéma), BitLocker, générateur de mots de passe.
- **Partages et Microsoft 365** : partages SMB des serveurs et du domaine (lecture seule) ; Microsoft 365
  (licences, organisation, erreurs de synchronisation, synchronisation Entra Connect à la demande).
  La connexion à Microsoft 365 se fait en un clic depuis `/m365` (flux « device code » : l'application
  Entra en lecture seule est créée automatiquement).
- **Sécurité** : audit de sécurité du domaine (score et constats, corrections ciblées), audit des mots de
  passe et des comptes à risque (historisé), stratégie de mot de passe et de verrouillage, journal des
  changements du domaine (photos comparables, annulation de certains événements), journal d'audit
  (JSONL, export CSV), exports.
- **Administration** : multi-domaines, diagnostic, journal du service, rôles et droits, mise à jour
  signée, assistant HTTPS, inventaire des certificats, sites locaux (publication en HTTPS de services
  internes avec un certificat de l'autorité d'entreprise), API JSON.

L'utilisateur s'authentifie avec son propre compte AD : la session garde sa connexion LDAP ouverte en
mémoire (aucun mot de passe stocké) et chaque écriture se fait avec ses droits AD. Le rôle applicatif
ne fait que débloquer l'interface.

### Rôles

Trois rôles : **Lecture seule**, **Opérateur**, **Admin**. Le rôle est déduit du nom exact (CN) des
groupes AD de l'utilisateur ; les groupes imbriqués ne sont pas résolus (en cas de doute, le rôle le
plus bas s'applique). Il s'ajuste depuis `/settings/roles` (fichier `roles.json`).

## Démarrage rapide (démonstration, sans AD)

```bash
AD_MOCK=1 AD_INSECURE_COOKIE=1 \
AD_BIND_ADDR=127.0.0.1:18089 AD_DATA_DIR=/tmp/adweb-demo \
cargo run -p ad-web
```

Ouvrir <http://127.0.0.1:18089> : identifiant `admin` et n'importe quel mot de passe non vide
(rôle Admin) ; tout autre identifiant donne le rôle Lecture seule. L'annuaire de démonstration est en
mémoire. `AD_INSECURE_COOKIE=1` n'est là que pour le HTTP clair de la démonstration.

> Par défaut `AD_MOCK` vaut `1` : sans `AD_MOCK=0`, l'application n'interroge aucun annuaire réel.

## Démarrage contre un vrai Active Directory

```bash
AD_MOCK=0 \
AD_SECRET_KEY="$(openssl rand -hex 32)" \
AD_LDAP_HOST=dc01.example.local AD_LDAP_PORT=636 AD_LDAP_SSL=true \
AD_LDAP_CA_FILE=/etc/ssl/ca-interne.pem \
AD_BIND_ADDR=0.0.0.0:8080 \
cargo run -p ad-web --release
```

- `AD_SECRET_KEY` (32 caractères minimum) signe les sessions : à fixer une fois dans la configuration du
  service, sinon les sessions sont perdues à chaque redémarrage.
- LDAPS ou StartTLS est imposé hors démonstration (`AD_REQUIRE_TLS`) ; `AD_LDAP_CA_FILE` ajoute une
  autorité interne aux autorités système sans désactiver la validation du certificat.
- `AD_BASE_DN` est facultatif : vide, la base est lue dans le RootDSE (`defaultNamingContext`).
- Le cookie de session est `Secure` : en production, activer HTTPS (ci-dessous) plutôt que
  `AD_INSECURE_COOKIE`.

## Production sur Windows

`install/install.ps1` installe ou reconfigure le service sur un serveur membre du domaine : certificat
de l'autorité AD CS (`ad-web.exe cert-request`), HTTPS natif (port 5443 par défaut), service WinSW,
pare-feu, vérification LAPS, contrôle de santé avec restauration de la configuration en cas d'échec.
Détails et prérequis : [`install/README.md`](install/README.md).

Une fois HTTPS actif, le port HTTP (5000 par défaut) ne sert plus que `/api/health` et redirige le reste
en 308. L'assistant `/setup/https` permet ensuite de renouveler le certificat depuis l'interface.

### Mise à jour signée

La page `/update` (Admin) installe une release publiée sur GitHub. Seul un binaire dont le manifeste
`ad-web-update.json` porte une signature Ed25519 valide (clé publique `AD_UPDATE_PUBKEY`) est installé :
le serveur vérifie aussi le SHA-256, lance un auto-test, garde l'ancien exécutable (`ad-web.exe.old`),
contrôle la santé 45 s après le redémarrage et revient seul en arrière en cas d'échec, y compris en cas de
redémarrages en boucle. Procédure complète : [`docs/mise-a-jour.md`](docs/mise-a-jour.md).

Une release est publiée par GitHub Actions (`release.yml`) quand la version du `Cargo.toml` n'a pas
encore de release (push sur `main`) ou sur un tag `vX.Y.Z`. Une version déjà publiée n'est jamais
republiée.

## Configuration

Uniquement des variables d'environnement, aucun secret écrit sur disque par la configuration
(`crates/ad-core/src/config.rs`). Les principales :

| Variable | Défaut | Rôle |
|---|---|---|
| `AD_MOCK` | `1` | annuaire de démonstration en mémoire ; `0` pour un vrai AD |
| `AD_SECRET_KEY` | — | clé de signature des sessions (≥ 32 caractères, obligatoire hors démonstration) |
| `AD_BIND_ADDR` | `127.0.0.1:8080` | écoute HTTP |
| `AD_DATA_DIR` | `data` (Windows : `C:\AD-WebInterface\ad-web-rust\data`) | dossier des réglages et journaux |
| `AD_LDAP_HOST`, `AD_LDAP_PORT` | `localhost`, `389` | contrôleur de domaine (anciens noms `AD_SERVER`, `AD_PORT`) |
| `AD_LDAP_SSL`, `AD_LDAP_STARTTLS` | `false` | LDAPS / StartTLS (ancien nom `AD_USE_SSL`) |
| `AD_REQUIRE_TLS` | vrai hors démonstration | refuse toute connexion LDAP sans LDAPS ou StartTLS |
| `AD_LDAP_CA_FILE` | — | autorité interne (PEM) ajoutée aux autorités système |
| `AD_BASE_DN` | RootDSE | base de recherche |
| `AD_TLS_BIND_ADDR`, `AD_TLS_CERT_FILE`, `AD_TLS_KEY_FILE` | — | HTTPS natif ; sans ces variables, HTTPS (port 5443) s'active si l'assistant `/setup/https` a posé un certificat dans `<data>/tls` |
| `AD_HTTP_REDIRECT` | `false` | redirige le HTTP vers HTTPS sauf `/api/health` (actif d'office avec le HTTPS par défaut) |
| `AD_INSECURE_COOKIE` | `false` | retire `Secure`/`__Host-` du cookie de session (HTTP clair, démonstration) |
| `AD_TRUSTED_PROXIES` | aucun | proxys dont l'en-tête `X-Forwarded-For` est cru |
| `AD_SESSION_TTL_S`, `AD_SESSION_MAX_AGE_S` | `1800`, `28800` | inactivité maximale, durée absolue d'une session |
| `AD_MAX_LOGIN_FAILURES`, `AD_LOGIN_WINDOW_S`, `AD_LOGIN_COOLDOWN_S` | `5`, `300`, `900` | anti-force brute avant le bind LDAP |
| `AD_RATE_LIMIT_WINDOW_S`, `AD_RATE_LIMIT_API`, `AD_RATE_LIMIT_WRITE` | `60`, `120`, `30` | limitation de débit par session (API, écritures) |
| `AD_MFA_REQUIRED`, `AD_MFA_ENROLLMENT` | `false`, `true` | second facteur TOTP obligatoire, inscription proposée |
| `AD_MFA_RECOVERY_CODES` | — | codes de secours (hachages SHA-256 séparés par des virgules) |
| `AD_ALERT_INTERVAL_S`, `AD_ALERT_EXPIRY_DAYS` | `3600`, `14` | tâche d'alertes de comptes (`0` = désactivée), horizon des expirations |
| `AD_HISTORY_AUTO` | `true` | photo quotidienne du domaine à la première visite d'un Admin |
| `AD_SYSVOL_ROOT` | — | racine SYSVOL locale pour la sauvegarde des GPO (sinon chemin UNC de chaque GPO) |
| `AD_SITES_BIND_ADDR`, `AD_SITES_HTTP_ADDR` | `0.0.0.0:443`, `0.0.0.0:80` | écoute des sites locaux (`off` = désactivée) |
| `AD_UPDATE_PUBKEY` | — | clé publique Ed25519 (base64) des releases ; vide = consultation seule |
| `AD_UPDATE_REPO`, `AD_UPDATE_CHECK_HOURS` | `fred-selest/ad-web-rust`, `6` | dépôt des releases, période de vérification (`0` = jamais) |
| `AD_UPDATE_TOKEN` | — | jeton GitHub en lecture, utile seulement si le dépôt des releases est privé |
| `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET` | — | Microsoft Graph (sinon connexion depuis `/m365`) |

## Sécurité

- LDAPS ou StartTLS obligatoire hors démonstration, certificat toujours validé.
- Sessions côté serveur : cookie opaque (`HttpOnly`, `SameSite=Strict`, `Secure` et préfixe `__Host-`
  par défaut), 30 min d'inactivité et 8 h au maximum.
- CSRF lié à la session sur toutes les routes POST ; en-têtes CSP, `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy`, HSTS ; `Cache-Control: no-store` (aucune donnée d'annuaire en cache).
- Anti-force brute avant le bind LDAP (par utilisateur et par IP) : une tentative bloquée n'atteint
  jamais l'AD, donc aucun verrouillage de compte provoqué à distance.
- Échappement RFC 4515 des filtres LDAP et RFC 4514 des DN ; tout DN lu ou écrit est confiné au domaine.
- Journal d'audit JSONL borné (utilisateur, IP, résultat), refus de l'action si l'écriture du journal
  échoue ; aucun mot de passe ni secret journalisé.
- MFA TOTP (RFC 6238), optionnel ou obligatoire, avec codes de secours hachés.
- Mises à jour signées (Ed25519 + SHA-256) avec retour automatique.

## API

Une API JSON (`/api/v1/*`) expose utilisateurs, groupes, ordinateurs, OU, GPO, comptes verrouillés,
corbeille, LAPS, partages, recherche, journal d'audit (CSV possible), stratégie de mot de passe et
Microsoft 365, avec les mêmes droits, limites et journal que l'interface. S'ajoutent `/api/health`,
`/api/forest` et `/api/summary`. Documentation : [`docs/api.md`](docs/api.md) et page `/api-docs` de
l'application.

## Organisation du dépôt

```
crates/ad-core/   noyau indépendant du transport : configuration, sécurité (CSRF, échappements), sessions,
                  MFA, audit, annuaire (trait Directory : LDAP réel ou démonstration), modules métier
crates/ad-web/    serveur axum : routes, rendu HTML typé, HTTPS (rustls), mise à jour, assistants
docs/             API, mise à jour signée, recette, revues
install/          installation Windows (install.ps1)
PLAN.md           phases du portage
```

## Compilation et tests

Rust récent (édition 2024).

```bash
cargo test --workspace      # plus de 300 tests
cargo build --release
```

Exécutable Windows compilé depuis Linux (MinGW) :

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-gnu
```

La CI (`.github/workflows/ci.yml`) exécute les tests et la compilation Windows sur chaque pull request.

## Documentation

- [`docs/api.md`](docs/api.md) — API JSON
- [`docs/mise-a-jour.md`](docs/mise-a-jour.md) — chaîne de confiance et mise à jour signée
- [`install/README.md`](install/README.md) — installation automatisée sur Windows
- [`docs/recette-v1.22.md`](docs/recette-v1.22.md) — recette sur un serveur
- [`docs/procedure-test-v1.5.1.md`](docs/procedure-test-v1.5.1.md) — première mise en service de la mise à jour signée
- [`docs/claude-parity-audit.md`](docs/claude-parity-audit.md) — parité avec l'interface Flask
- [`docs/claude-code-review.md`](docs/claude-code-review.md), [`docs/claude-design-review.md`](docs/claude-design-review.md) — revues de code et de design

## Licence

MIT (déclarée dans `Cargo.toml`).
