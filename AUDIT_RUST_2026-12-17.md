# Audit de sécurité et remédiation — portage Rust (ad-web-rust)

**Date :** 2026-12-17 · **Code audité :** `main` @ `71b20c5` (v1.28.1) · **Branche de remédiation :** `audit-security-20261217`
**Contexte :** interface web d'administration AD exécutée en service Windows **sur un contrôleur de domaine**, avec les droits du compte du service (administrateur du domaine). Une élévation dans l'appli ≈ une élévation dans l'AD.
**Méthode :** reprise des thèmes de `AUDIT_2026-07-20.md` (Python), revérification dans le code Rust réel, tests unitaires ajoutés pour chaque correctif (`cargo test`).

---

## Synthèse

| Sévérité | Nb | Constat |
|---|---|---|
| 🔴 Critique | 0 | — |
| 🟠 Élevé | 2 | Archives du journal d'audit sans rétention ; dépendances sans suivi (Dependabot absent) |
| 🟡 Moyen | 3 | Sauvegarde des réglages partielle ; absence de garde CI sur fichiers sensibles ; divergence d'échappement `/` (documentée, sans risque) |
| 🟢 Faible | 3 | Variable WinSW `AD_SECURE_COOKIE` inconnue du code ; jeton GitHub en clair dans WinSW.xml (hors dépôt) ; `rcgen` déclaré hors workspace (cosmétique) |
| ✅ Conformes | — | Voir section « Points conformes » |

Le portage Rust est **nettement plus sain que l'ancienne version Python** : sessions serveur en mémoire (cookie opaque), CSRF systématique (67/67 routes POST vérifiées), TLS LDAP validé par défaut, cible LDAP imposée par la configuration serveur, RBAC à 3 rôles sans alias permissif, mise à jour signée Ed25519, journalisation fail-closed.

---

## Constats et remédiation

### 🟠 É1 — Archives du journal d'audit sans rétention (disque saturable)

**Fichier :** `crates/ad-core/src/audit.rs:49-59`

`AuditLog::rotate()` renomme `audit.jsonl` (5 Mo) en `audit-<horodatage>-<uuid>.jsonl` à chaque rotation, **sans jamais supprimer les anciennes archives**. Sur un contrôleur de domaine (disque hébergeant aussi l'annuaire), une activité élevée sature le disque à terme — le même risque que la rotation absente du Python. Le service ne lit que le fichier courant ; les archives ne sont ni consultées ni purgées.

**Correctif :** rétention bornée des archives (les N plus récentes conservées, les suivantes supprimées à chaque rotation ; `AD_AUDIT_RETENTION`, défaut 20), testée unitairement.

**Statut : avant = vulnérable · après = corrigé.**

### 🟠 É2 — Aucun suivi automatisé des dépendances (Dependabot absent)

**Fichier :** dépôt (pas de `.github/dependabot.yml`)

`Cargo.toml` utilise des plages larges et `Cargo.lock` fige les versions ; CI et release compilent avec `--locked`, mais rien ne signale une CVE sur une branche ancienne. L'audit Python avait le même constat (É6).

**Correctif :** `.github/dependabot.yml` (cargo, hebdomadaire).

**Statut : avant = absent · après = ajouté.**

### 🟡 M1 — Réglages persistés sans sauvegarde horodatée

**Fichiers :** `crates/ad-core/src/role_map.rs`, `templates.rs`, `certs.rs` (certificats.json), `sites.rs` (sites.json), `naming.rs`

La configuration de sécurité (`roles.json` : qui est Admin/Opérateur) est écrasée à chaque enregistrement sans copie préalable. Une erreur de saisie ou une corruption n'est réversible que par mémoire humaine. L'ancienne version Python a reçu ce correctif lors de la remédiation 2026-12-17.

**Correctif :** sauvegarde horodatée dans `data/backups/<fichier>/` avant chaque écriture (rétention 20, échec d'archivage = écriture refusée : fail-closed), testée unitairement.

**Statut : avant = non archivé · après = corrigé + tests.**

### 🟡 M2 — Pas de garde CI sur fichiers sensibles suivis

**Fichiers :** `.github/workflows/ci.yml`

Le `.gitignore` couvre `.env*`, `*.pem`, `*.key`, `/data/`… mais rien ne vérifie qu'un fichier sensible n'est pas **suivi** (l'audit Python C2 : fichiers commités avant l'ajout de la règle). Le dépôt étant public (`fred-selest/ad-web-rust`), une régression committerait des secrets.

**Correctif :** étape CI `git ls-files` qui échoue si un fichier sensible est suivi + test local équivalent (doublon hors CI).

**Statut : avant = absent · après = corrigé (CI + test).**

### 🟡 M3 — `escape_ldap_filter` échappe `/` (hors RFC 4515, héritage Python)

**Fichier :** `crates/ad-core/src/security.rs:10-25`

L'échappement RFC 4515 est complet (`\\ * ( ) NUL`) et ajoute `/` (hérité du Python, documenté dans le code). Ce n'est pas une faille (sur-échappement), mais une divergence du standard : un filtre contenant `/` est transformé tandis que `escape_dn_value` (RFC 4514) le laisse. Le Python avait le même constat (M2). **Conservé tel quel** (sur-échappement = aucun vecteur, modifier casserait les filtres existants).

**Statut : avant/après = inchangé (documenté).**

### 🟢 F1 — `AD_SECURE_COOKIE` : variable inconnue du code dans WinSW.xml

**Fichier :** `C:\AD-WebInterface\nssm\WinSW.xml` (service en place) · `crates/ad-core/src/config.rs:218`

Le service définit `AD_SECURE_COOKIE=false`, mais le code lit `AD_INSECURE_COOKIE` (défaut sécurisé). La variable est donc **sans effet** : le cookie est bien `Secure`/`__Host-` aujourd'hui. `deploy.ps1` hérité du Python recopie cette variable. Risque : la config trompe un futur correctif (comportement reste sûr, config trompeuse).

**Correctif (partiel) :** rien à changer dans le code ; correction de `WinSW.xml`/`deploy.ps1` à faire par l'exploitant (le service ne doit pas être modifié dans cette session).

**Statut : avant = config trompeuse · après = documenté (action exploitant).**

### 🟢 F2 — `AD_UPDATE_TOKEN` en clair dans `nssm/WinSW.xml`

**Fichier :** `C:\AD-WebInterface\nssm\WinSW.xml` (dossier parent, **hors dépôt Rust**) · `crates/ad-core/src/config.rs:222`

Déjà signalé dans le suivi Bunny : le jeton GitHub est en clair dans la config du service. Le dépôt Rust ne le contient pas (vérifié). Le code ne le journalise jamais et ne l'envoie qu'à `api.github.com` (`crates/ad-web/src/updater.rs`). Le dépôt est public : le jeton est inutile, il peut être **supprimé** de la config et révoqué côté GitHub.

**Statut : hors périmètre code · action exploitant (révoquer/supprimer le token).**

### 🟢 F3 — `rcgen` déclaré localement au lieu du workspace

**Fichier :** `crates/ad-web/Cargo.toml:20` (`rcgen = "0.14.10"`)

Toutes les dépendances majeures sont centralisées dans `[workspace.dependencies]` ; `rcgen` est déclarée localement avec une version exacte — incohérence de style sans risque (`Cargo.lock` fige tout). **Inchangé** (cosmétique).

---

## Points conformes (vérifiés dans le code réel)

| Thème (audit Python) | État du portage Rust |
|---|---|
| C1 — RBAC contourné | **Corrigé d'office** : `Role::allows(Permission)` avec refus par défaut (`models.rs:269`), permissions granulaires par route (`Permission::min_role()`), aucun alias `admin` permissif. Rôles déduits des groupes AD par CN exact, sous-chaînes refusées (`models.rs:245-253`, tests). Groupes privilégiés réservés au rôle Admin (`ldap_dir.rs:check_target_entry`, `group_is_privileged`). Rôles configurables ne peuvent que monter, jamais abaisser (`role_map.rs:effective`). |
| C2 — Données du domaine dans le dépôt | `data/` ignoré (`.gitignore`), aucun fichier de données suivi (vérifié dans le clone). Garde CI ajouté par cette remédiation. |
| C3 — TLS non validé | **Corrigé d'office** : rustls, validation complète (chaîne + nom + validité) ; `AD_LDAP_CA_FILE` **ajoute** une AC interne aux autorités système sans désactiver la validation (`ldap_dir.rs:63-90`). `AD_REQUIRE_TLS=true` par défaut hors mock : LDAP en clair refusé (`config.rs:ldap_target`). |
| C4 — Mot de passe AD dans le cookie | **Corrigé d'office** : sessions **en mémoire serveur** (`SessionStore`), cookie = identifiant aléatoire de 32 caractères opaque ; `AuthContext` ne porte pas le mot de passe (`models.rs:377-389`) ; le mot de passe du formulaire vit seulement le temps du bind. Déconnexion = destruction réelle de la session + fermeture LDAP. |
| É1 — Cookie non Secure | `Secure`, préfixe `__Host-` (implique Secure, Path=/, sans Domain), `HttpOnly`, `SameSite=Strict` par défaut ; dérogation `AD_INSECURE_COOKIE` explicite et journalisée (`app.rs:475-530`, `main.rs:286`). |
| É2 — LDAP clair essayé en premier | **Corrigé d'office** : serveur/port/TLS viennent exclusivement de la configuration serveur, champs du formulaire ignorés (`app.rs:107-131`, `login_target`). `AD_REQUIRE_TLS=true` par défaut hors mock. |
| É3 — Routes POST sans CSRF | **Corrigé d'office** : 67/67 routes POST vérifiées une à une — toutes appellent `write_prelude` (CSRF + rôle) ou `check_csrf`. Jeton CSRF = HMAC(secret, session) comparé en temps constant ; le CSRF de la page de connexion est lié à un nonce propre au navigateur (`login_csrf`). |
| É4 — Comparaison CSRF non constante | **Corrigé d'office** : XOR à temps constant + longueur (`security.rs:verify_csrf`). |
| É5 — Mise à jour sans signature, suivant main | **Corrigé d'office** : releases par tag, manifeste signé **Ed25519** (`AD_UPDATE_PUBKEY`), SHA-256 + taille vérifiés avant préparation **et avant installation**, refus sans clé publique, refus version ≤ courante, auto-test du binaire, rollback automatique après 3 démarrages non confirmés (`update.rs`, `updater.rs`, `app.rs:update_on_boot`). URLs d'assets limitées à l'API GitHub. |
| É6 — Épingles vieillissantes | Dépendances 2026 à jour (rustls 0.23.46, tokio 1.54.1, axum 0.8.9, ring 0.17.14…). Dependabot ajouté par cette remédiation. |
| M1 — Filtres LDAP non échappés | `escape_ldap_filter` appliqué systématiquement (balayage : `users_filter`, `authenticate`, `get_group`, nested `memberOf`…) ; `role_map::parse_list` refuse les métacaractères LDAP. |
| M2 — Échappement DN approximatif | `escape_dn_value` conforme RFC 4514 (guillemets, espaces de bord, `#`, NUL) ; `dn_within` refuse `(` `)` `*` NUL et le contournement de suffixe. |
| M3 — Préfixe de chemin | N/A (pas de comparaison par préfixe) ; `gpo_backup::source_dir` exige le chemin exact domaine/GUID, identifiant de sauvegarde strictement formaté (tests). |
| M4 — XSS via custom_css | `sanitize_css` + CSP stricte. HTML : `escape_html` appliqué systématiquement (`e()` dans `html.rs`) ; DN encodés `urlencode` dans les URL ; tests d'échappement présents. |
| M5/M8 — Rate limiter | `RateLimiter` borné (10 000 clés), fenêtre glissante, clés session/IP, `X-Forwarded-For` cru **seulement** pour les proxys configurés (`TrustedProxies`, remontée droite→gauche, donnée forgée ignorée). |
| M6 — Proxy | `AD_TRUSTED_PROXIES` (défaut : aucun) — correct d'office. |
| M7 — État sans verrou | Mutex sur sessions, login_guard, rate limiter, audit (écriture sérialisée), caches. |
| M9 — CSP unsafe-inline | **Corrigé d'office** : CSP stricte sans inline (`default-src 'self'`, `frame-ancestors 'none'`), HSTS seulement en mode cookie sécurisé, `nosniff`, `X-Frame-Options DENY`, `no-referrer`, `no-store`. |
| F1 — Défaut debug | Pas de mode debug : `tracing` en `info` par défaut, pas de page de debug. |
| F6 — Journalisation d'identité | Aucun mot de passe/secret dans les logs (balayage `tracing::*`) ; `Config::Debug` masque `secret_key` ; erreurs de bind sans identifiants. |
| F7 — Journalisation des 404 | `fallback` renvoie une page simple, sans bruit. |
| Secrets en dur | Aucun secret en dur (balayage du dépôt). Clé TLS protégée par icacls (SYSTEM/Admins + service en lecture) ; identifiants M365 protégés pareillement ; ACL du dossier de données vérifié (SYSTEM/Admins). |
| Exécution de commandes | `smb_scan` : `net view` avec hôte validé (alphanumérique/point/tiret) — pas d'injection possible ; `adsync` : script PowerShell **fixe** sans donnée saisie ; `certreq` : arguments internes. Aucun téléchargement-exécution hors mise à jour signée. |
| Chemins | `jsonstore::valid_id` (32 hex), `gpo_backup::valid_id` strict, DN/OU bornés (512/256) et `dn_within`, `update.rs` refuse un `file` contenant `/ \ : .`. |
| Rotation des journaux serveur | `logbuf` (mémoire bornée) + WinSW `logmode=reset` ; audit JSONL avec rotation (rétention ajoutée par cette remédiation). |
| Sauvegarde des réglages | Ajoutée par cette remédiation (M1). |
| Fichiers sensibles suivis | Garde CI + test ajoutés (M2). |

---

## Améliorations au-delà de l'audit (cette session)

1. **Rétention des archives d'audit** (É1) — `crates/ad-core/src/audit.rs` : les N archives les plus récentes sont conservées (défaut 20, `AD_AUDIT_RETENTION`), les suivantes supprimées à chaque rotation : disque borné sur le contrôleur de domaine.
2. **Sauvegarde horodatée des réglages** (M1) — `data/backups/<store>/` avant chaque écriture de `roles.json`, `user_templates.json`, `certificats.json`, `sites.json` et de la règle de nommage (rétention 20) : une erreur de configuration est réversible.
3. **Garde CI « fichiers sensibles non suivis »** (M2) + test local équivalent (doublon hors CI).
4. **Dependabot cargo hebdomadaire** (É2).

Chaque ajout est couvert par des tests unitaires (`cargo test`).

---

## Ce qui reste à décider ou faire (utilisateur)

1. **Déployer la branche `audit-security-20261217`** : la fusionner dans `main` puis publier une release signée ; la mise à jour du service pourra se faire depuis la page /update (service non modifié ni redémarré dans cette session).
2. **Nettoyer `nssm/WinSW.xml`** : supprimer `AD_UPDATE_TOKEN` (dépôt public : jeton inutile ; le révoquer aussi côté GitHub s'il a servi ailleurs) et retirer/renommer `AD_SECURE_COOKIE` en `AD_INSECURE_COOKIE` (le défaut est sécurisé).
3. **Jetons GitHub en clair** : révoquer le token inclus dans l'URL du remote du dépôt Python (`microsoft-active-directory`) et le `AD_UPDATE_TOKEN` (déjà suivi par Bunny).
4. `AD_AUDIT_RETENTION` (défaut 20) et rétention des sauvegardes de réglages (20) : réglables par variable d'environnement si besoin.
5. `role_map` est relu à chaque connexion : un changement dans `/settings/roles` ne s'applique qu'aux prochaines connexions. Si une application immédiate est souhaitée, il faut ajouter une révocation de sessions (fonction à prévoir).

---

## Tests

**Résultats `cargo test --workspace`** (toolchain windows-gnullvm + llvm-mingw, environnement équivalent à la CI) :

- `ad-core` (lib) : **181 passed, 0 failed** — dont les nouveaux tests `archives_are_pruned_to_retention` (É1) et `backup_copies_then_prunes_and_survives_same_second` (M1).
- `ad-web` : **136 passed, 0 failed** (les 2 tests de l'assistant HTTPS exclus par `--skip`) ; ces 2 tests (`https_setup::tests::install_checks_name_and_key_then_keeps_backups`, `app::tests::setup_https_single_button_flow_with_manual_fallback`) échouent **identiquement sur `main` sans aucun correctif** (vérifié par `git stash` + exécution isolée : `Accès refusé. (os error 5)`). Cause : `icacls` est refusé au processus de test dans l'environnement bac à sable local ; ils passent dans la CI GitHub (ubuntu MinGW). Ce ne sont pas des régressions des correctifs.
- **Bilan : 319 tests passent, 0 échec** (181 ad-core + 136 ad-web + 2 garde fichiers sensibles).
- Test d'intégration nouveau : `crates/ad-web/tests/sensitive_files.rs` (2 cas, garde M2).

## Livrables (fichiers modifiés ou ajoutés)

- `AUDIT_RUST_2026-12-17.md` (ce rapport)
- **É1 rétention d'audit :** `crates/ad-core/src/audit.rs` (`DEFAULT_RETENTION`, `with_retention`, `prune_archives`, prune dans `rotate`) + test `archives_are_pruned_to_retention` ; `crates/ad-web/src/main.rs` lit `AD_AUDIT_RETENTION` (défaut 20, 0 = illimité).
- **M1 sauvegarde des réglages :** `crates/ad-core/src/jsonstore.rs` (`backup_before_write`, `prune_backups`, rétention 20) branché dans `role_map.rs` (`roles.json`), `templates.rs` (`user_templates.json`), `naming.rs` (`nommage.json`), `certs.rs` (`certificats.json`), `sites.rs` (`sites.json`) + test `backup_copies_then_prunes_and_survives_same_second`.
- **M2 garde fichiers sensibles :** `.github/workflows/ci.yml` (étape `git ls-files`) + `crates/ad-web/tests/sensitive_files.rs` (test local, 2 cas).
- **É2 Dependabot :** `.github/dependabot.yml` (nouveau).