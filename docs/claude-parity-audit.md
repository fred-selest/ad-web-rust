# Audit de parité Python (v1.62.2) → Rust (v0.2.0)

- Référence : `/home/admin/workspace/ad-web-rust-src` (Flask). Portage : `/home/admin/workspace/ad-web-rust` (`crates/ad-web/src/app.rs`, `crates/ad-core/src/*`).
- Méthode : lecture statique uniquement (aucun build, test, service ni accès réseau). Aucun secret lu.
- Chemins Python relatifs à `ad-web-rust-src/`, chemins Rust relatifs à `ad-web-rust/crates/`.
- Limites : je n'ai pas lu le détail de `core/watchdog.py`, `core/auto_alerts.py`, `core/backup.py`, `password_audit/*` ni des templates. Les lignes qui en dépendent sont marquées « non vérifié ». Le décompte « 57 permissions » est un comptage manuel de `core/granular_permissions.py:16-93`.

## 0. Périmètre réel du portage Rust

Routes déclarées dans `ad-web/src/app.rs:220-268` : 28 pages/actions + 12 endpoints JSON, soit 6 écritures (`/login`, `/logout`, `/users/disable`, `/users/offboard`, `/verrouilles/unlock`, `/corbeille/restore`) plus `/domains/connect` et `/domains/switch`. Python déclare environ 190 routes (`@*.route` dans `app.py` et `routes/**`, 17 blueprints enregistrés à `app.py:102-118`). Le Rust n'embarque aucun JavaScript (CSP `app.rs:205-207` sans `script-src`) : tout ce qui est asynchrone côté Python (jobs, autocomplétion) n'existe pas.

## 1. Routes / pages / API présentes en Python, absentes ou réduites en Rust

Légende : **Absent** = aucune route Rust équivalente. **Réduit** = route Rust existante mais fonctionnalité partielle.

| Domaine | Routes Python (fichier:ligne) | État Rust |
|---|---|---|
| Utilisateurs – création | `/users/create` GET/POST (`routes/users/create.py:158`), `/users/api/address-suggestion` (`:327`), `/users/settings/messagerie` (`:358`) | Absent |
| Utilisateurs – édition | `/users/<dn>/edit` (`users/update.py:106`) | Absent |
| Utilisateurs – activer/désactiver | `/users/<dn>/toggle` (`users/password.py:126`) | **Réduit** : `/users/disable` seul (`app.rs:235`), **aucune réactivation** |
| Utilisateurs – mot de passe | `/users/<dn>/reset-password` (`users/password.py:19`), `/send-credentials` (`:230`) | Absent (seul usage : reset aléatoire jeté dans le départ, `app.rs:448`) |
| Utilisateurs – déplacer/supprimer | `/users/<dn>/move` (`users/delete.py:86`), `/delete` (`:18`) | Absent |
| Utilisateurs – fiche | `/users/<dn>/overview` (`users/overview.py:102`) | **Réduit** : `/users/detail?dn=` (`app.rs:377`) |
| Utilisateurs – départ | `/users/<dn>/offboard` GET/POST (`overview.py:143`), `/users/offboarding/<id>` (`:189`), `/undo` (`:201`) | **Réduit** : POST seul (`app.rs:236`) ; ni rapport, ni annulation |
| Groupes | liste, détail, add/remove-member, delete, create, edit, nested (`routes/groups/__init__.py:19-504`) | **Réduit** : liste seule (`app.rs:237`) |
| Ordinateurs | liste + toggle/delete/move (`routes/computers/__init__.py:36-195`) | **Réduit** : liste seule (`app.rs:238`) |
| OU | liste, create, edit, delete (`routes/ous/__init__.py:19-266`) | **Réduit** : liste seule (`app.rs:239`) ; `/ous/` redirige vers `/domains` (`app.rs:227`, probable erreur) |
| GPO | liste, view, scope, applied, link, status, inheritance, backup, restore (`routes/gpo/__init__.py:47-241`) | **Réduit** : liste (`app.rs:240`) |
| Corbeille | `/tools/recycle-bin` + restore (`tools/accounts.py:29,86`) | Présent (`app.rs:244-245`), avec restrictions de rôle (`ldap_dir.rs:330-336`) |
| Comptes verrouillés | liste + unlock en masse + unlock unitaire (`accounts.py:137,195,237`) | **Réduit** : unlock unitaire (`app.rs:242`) |
| Comptes expirants | `/tools/expiring` + export PDF (`accounts.py:333,356`) | Absent |
| LAPS | liste, configure, refresh, configure-ldaps (`tools/laps.py:21,215,420,563`) | **Réduit** : liste admin (`app.rs:243`) |
| BitLocker | `/tools/bitlocker` (`tools/bitlocker.py:10`) | Absent |
| Partages / dossiers | `routes/folders/__init__.py:77-489` (grant/revoke/create/home/discover/access/overview) | **Réduit** : liste des partages de l'hôte (`app.rs:246`, `ldap_dir.rs:361-385`, `net share`/PowerShell) |
| Rapports / audit mdp | `/tools/password-audit` + export CSV/JSON/PDF, rapport, historique, comparaison, envoi mail (`tools/password.py:114-589`), `/tools/password-policy` (`:54`) | Absent ; `/rapports` = liens JSON (`html.rs:206-213`) |
| Journal d'audit | `/audit` (`routes/main.py:472`) | Présent (`app.rs:254`) mais voir §3 |
| Journal des changements | `/history` + snapshot/revert/settings (`routes/history/__init__.py:170-249`) | Absent |
| Multi-domaines | switch, disconnect, forget, forest, summary (`routes/domains/__init__.py:38-118`) | **Réduit** : connect + switch (`app.rs:250-251`) |
| M365 | `/m365` + api overview/user/mailboxes/start (`routes/m365/__init__.py:29-100`) | **Réduit** : licences + liste de boîtes partagées (`app.rs:573`, `m365.rs:68-80`) |
| Boîtes partagées | list/members/grant/revoke/create (`routes/mailboxes/__init__.py:33-98`) | Absent |
| Résilience ransomware | `routes/resilience/__init__.py:27-70` | Absent |
| Modèles de création | `/tools/templates` CRUD (`tools/misc.py:22-84`) | Absent |
| Favoris | `/tools/favorites` + toggle (`misc.py:96,106`) | Absent |
| Clés API | `/tools/api-docs`, generate/revoke (`misc.py:195-241`) | Absent (`AD_API_KEY` haché mais jamais lu, `config.rs:130`) |
| Sauvegardes | `/tools/backups` (`tools/backups.py:8,18`) | Absent |
| Administration | settings general/features/security/smtp/menu/password/export/reset (`routes/admin/__init__.py:14-326`) | Absent (config = variables d'environnement, `config.rs`) |
| Outils admin | update, diagnostic, scripts, log-analysis, alerts, errors, security-audit, permissions (`routes/admin_tools.py:39-366`) | **Réduit** : `/security` (`app.rs:252`) ; `/update` redirige vers `/dashboard` |
| API JSON | ~40 endpoints `/api/*` (`routes/api.py:32-1376`) : health, system-info, alerts, password-audit, scripts, log-analysis, ad-search, quick-search, users/groups search, permissions… | **Réduit** : 12 GET lecture seule `/api/v1/*` (`app.rs:256-267`) |
| Connexion | `/connect`, `/change-password`, fix-ldap-channel-binding, disconnect (`routes/main.py:35-372`) | **Réduit** : `/login`, `/logout` ; pas de changement de mot de passe |
| Dark mode | `/toggle-dark-mode` (`main.py:405`) | Absent |
| Debug | `/_debug/*` (`routes/debug/__init__.py`) | Volontairement absent (surface réduite) |
| CSP report | `/csp-report` (`app.py:182`) | Absent (CSP sans script, non nécessaire) |

Portage « importers » : aucune route d'import n'existe dans les décorateurs `@route` Python listés (la permission `users:import` est déclarée, `granular_permissions.py:22`, sans route associée trouvée). Rien à combler.

## 2. Écarts fonctionnels détaillés (avec correction, effort, priorité)

Effort : S < 1 j, M 1-3 j, L > 3 j. Priorité : P1 bloquant pour un remplacement réel, P2 important, P3 confort.

| # | Écart | Réf. Python | Impact | Effort | Prio | Correction concrète |
|---|---|---|---|---|---|---|
| F1 | Pas de **réactivation** de compte ; seule la désactivation existe | `users/password.py:126` | Un compte désactivé par erreur ne peut être rétabli qu'avec l'ancienne interface | S | P1 | Ajouter `Directory::enable_user` (inverse de `disable_user`, `ldap_dir.rs:474`), route `POST /users/enable` via `write_prelude` + `check_write_target` + `audit_required` |
| F2 | Pas de **réinitialisation de mot de passe** ni de création/édition d'utilisateur | `users/password.py:19`, `users/create.py:158`, `users/update.py:106` | Le portage ne couvre pas les actions quotidiennes du support | L | P1 | Handlers dédiés ; valider chaque attribut ; réutiliser `escape_dn_value` (`security.rs:28`), `generate_password` (`security.rs:152`), TLS obligatoire pour `unicodePwd` (`ldap_dir.rs:488`) |
| F3 | **Départ collaborateur** réduit : pas de rapport persistant, pas d'annulation (`undo_steps` n'est appelé que dans un test, `offboarding.rs:31,68`), conversion boîte partagée **factice** (`app.rs:454`) alors que la page finale annonce « désactivé, groupes retirés, déplacé » | `users/overview.py:143-201`, `core/offboarding.py:70,108,231` | Pas de traçabilité détaillée ni de retour arrière ; l'option « boîte partagée » est cochable mais sans effet | M | P1 | Persister un rapport JSON (groupes et OU d'origine) dans `data/`, route `POST /users/offboard/undo` appliquant `undo_steps`, et soit implémenter la conversion via Graph soit retirer la case |
| F4 | **Comptage et listes tronqués à 500** sans pagination ni avertissement ; le tableau de bord affiche `len()` de la liste tronquée | `routes/users/list_users.py:23`, `tests/test_pagination.py` | Chiffres faux et recherche incomplète sur un domaine > 500 objets (`app.rs:350-361`, `ldap_dir.rs:235`) | M | P1 | LDAP paged results (`ldap3::adapters::PagedResults`) + compteur total ; afficher « résultats tronqués » |
| F5 | **Recherche avancée** : un seul champ texte (`q` / `filter`), 20 résultats par domaine | `routes/api.py:772,875,1333,1376`, `list_users.py:23` | Pas de filtre par état (verrouillé, désactivé), OU, groupe, ni d'autocomplétion | M | P2 | Étendre `UsersQuery`/`SearchQuery` (statut, OU, groupe), filtres LDAP échappés via `escape_ldap_filter` ; sans JS, pagination par `?page=` |
| F6 | **Groupes / OU / ordinateurs** en lecture seule | `groups/__init__.py:245-446`, `ous/__init__.py:148-266`, `computers/__init__.py:129-195` | Pas de gestion des membres ni de la structure | L | P2 | Commencer par add/remove-member de groupe ; mêmes gardes que `write_prelude` ; refuser les groupes privilégiés (`adminCount`) aux Operators |
| F7 | **M365 et boîtes partagées** : lecture seule ; `count_wasted_licenses` jamais appelé (`m365.rs:104`) ; pas de comparaison AD/M365 | `core/m365.py:223-297`, `mailboxes/__init__.py:84-98` | Pas de gestion des accès ni de détection d'écarts | M-L | P2 | Afficher licences gaspillées ; ajouter comparaison UPN AD ↔ Graph ; grant/revoke Graph avec permission dédiée (cf. S1) |
| F8 | **GPO** : liste seule | `gpo/__init__.py:70-241` | Pas de périmètre, d'état appliqué ni de lien | M (lecture) / L (écriture) | P3 | Page de détail par GUID (`gPCFileSysPath`, liens `gPLink`) en lecture d'abord |
| F9 | **Partages** : `/partages` liste les partages de l'hôte (`net share`/PowerShell) ; `/partages/domaine` et `/api/v1/shares/domain` listent les objets `volume` publiés dans l'annuaire (lecture LDAP seule, permission `DomainShares` Operator+) | `folders/__init__.py:77-489` |Limite d'origine documentée : aucun accès SMB ni script PowerShell distant ; l'annuaire réel ne publie aucun objet `volume` (0 résultat attendu) | L→**livré v0.7.0** | P3 | — |
| F10 | **Multi-domaines** : pas de déconnexion d'un domaine, pas de vue forêt/approbations, pas de domaines connus mémorisés | `domains/__init__.py:58-118`, `core/forest.py` | Un domaine ajouté reste en session jusqu'au logout (connexion LDAP gardée ouverte) | M | P2 | `POST /domains/disconnect` (retirer l'entrée + `release_conns`, `app.rs:154`) ; vue forêt en option |
| F11 | **Exports / rapports** : JSON uniquement via `/api/v1/*` ; pas de CSV/PDF, pas d'audit des mots de passe | `tools/password.py:122-168`, `accounts.py:356` | Rapports non exploitables bureautique | M | P2 | `Accept`/`?format=csv` sur `/api/v1/*` (échapper `=,+,-,@` initiaux contre l'injection de formules) ; audit mdp à part |
| F12 | **Modèles de création, favoris, thème sombre** absents | `tools/misc.py:22-106`, `core/user_templates.py:55`, `core/favorites.py`, `main.py:405` | Confort | M (modèles, après F2) / S (thème) | P3 | Thème : `@media (prefers-color-scheme: dark)` dans `h::css()` sans état serveur. Favoris : liste par utilisateur dans `data/` |
| F13 | **Tâches planifiées / alertes / historique de changements / sauvegardes / diagnostic / scripts / mise à jour** : seule tâche de fond Rust = purge des sessions (`main.rs:35-49`) | `routes/api.py:319-406,1167-1306`, `history/__init__.py:170-249`, `core/watchdog.py`, `core/auto_alerts.py` (non lus en détail) | Pas d'alertes comptes expirants/inactifs, ni de retour arrière | L | P3 | Tâche `tokio::spawn` pour alertes lecture seule ; ne **pas** porter l'exécution de scripts PowerShell ni l'auto-update (`system:*`, `granular_permissions.py:90-92`) |
| F14 | **LAPS** : pas de configuration/rafraîchissement ; **BitLocker** absent | `tools/laps.py:215,563`, `tools/bitlocker.py:10` | Pas de consultation des clés de récupération | M | P3 | Même schéma que `list_laps` (`ldap_dir.rs:411`), réservé Admin, avec journalisation de chaque consultation |
| F15 | Régression de navigation : `/ous/` → `/domains` | `routes/ous/__init__.py:19` | Lien Python `/ous/` mène à la mauvaise page | S | P3 | `app.rs:227` : rediriger vers `/ous` |
| F16 | Pas de changement de mot de passe de l'utilisateur connecté ni de génération/test de robustesse | `main.py:224`, `admin/__init__.py:295,326` | Parcours utilisateur manquant | M | P3 | Page dédiée, LDAPS imposé, nouveau mot de passe jamais journalisé |

Points où le Rust est **meilleur ou équivalent** : corbeille avec restriction de rôle (`ldap_dir.rs:330-336`), garde-fou de cible (`adminCount`, soi-même, non-utilisateur : `ldap_dir.rs:81-94`), journal fail-closed avant écriture (`app.rs:138-144`), départ stoppé à la première erreur avec état partiel journalisé (`app.rs:457-463`), alors que Python poursuit les étapes (`core/offboarding.py:98`).

## 3. Contrôles de sécurité : présents en Python, absents ou affaiblis en Rust

| # | Contrôle | Python (réf.) | Rust (réf.) | Verdict | Impact | Effort | Prio | Correction concrète |
|---|---|---|---|---|---|---|---|---|
| S1 | **RBAC granulaire** | 57 permissions mappées par groupe AD, stockées dans `data/permissions.json` (`granular_permissions.py:16-93,116-134`), appliquées via `@require_permission` (ex. `main.py:474`, `admin_tools.py:336`, `m365/__init__.py:31`) | 3 rôles figés (`models.rs:116-145`, groupes codés en dur `:127-132`). **Lecture ouverte à tout compte authentifié** : `/audit` (`app.rs:592`), `/security` (`:563`), `/m365` (`:573`), `/rapports` (`:637`), `/api/v1/*` hors LAPS (`:721-819`) | **Affaibli** | Un compte ReadOnly lit le journal complet (acteurs, DN, IP), les licences M365 et le score de sécurité | M | **P1** | Introduire un `enum Permission` et `Role::allows(Permission)` ; exiger Admin (ou Operator) pour `/audit`, `/security`, `/m365`, `/api/v1/deleted`, `/api/v1/shares` ; test par route |
| S2 | **Durée de session** | 30 min (`config.py:67`, `PERMANENT_SESSION_LIFETIME`) | 8 h glissantes (`config.rs:123`), pas de durée absolue (le champ `created` existe `session.rs:9` mais n'est pas utilisé pour l'expiration, `session.rs:21-23`) ; sessions et connexions LDAP en mémoire | **Affaibli** | Connexion AD admin laissée ouverte 8 h, indéfiniment si activité | S | **P1** | Défaut 1800 s, plafond absolu (ex. 8 h) sur `created`, tester dans `session.rs` |
| S3 | **TLS / LDAPS** | LDAPS/StartTLS optionnels ; validation désactivée par défaut (`CERT_NONE`, `routes/core.py:33-60`, `config.py:64`) | Pas de `CERT_NONE` : aucun `no_tls_verify` dans `ldap_dir.rs:169-171` (validation par défaut de la crate, comportement non exécuté ici). Mais `AD_REQUIRE_TLS` vaut **false par défaut** (`config.rs:124`) : bind simple en clair possible ; aucun avertissement au démarrage (`main.rs:50-52` ne traite que le cookie). Pas de CA personnalisée | **Mieux sur la validation, faible par défaut** | Mot de passe AD en clair sur le réseau ; départ partiel si pas de TLS (le reset `unicodePwd` exige TLS, `ldap_dir.rs:488`, après la désactivation, `offboarding.rs:13-14`) | S | **P1** | `require_tls=true` par défaut hors mock, journaliser un avertissement sinon ; `AD_LDAP_CA_FILE` pour une CA interne ; vérifier TLS avant d'engager un départ |
| S4 | **IP cliente derrière un proxy** | `request.remote_addr` (`main.py:44`) | `ConnectInfo` uniquement (`app.rs:286,524`) ; `X-Forwarded-For` ignoré. Bind par défaut `127.0.0.1:8080` (`config.rs:104`) et cookie `__Host-`/Secure par défaut impliquent un proxy TLS devant | **Fragilité** | Toutes les requêtes ont l'IP du proxy : le plafond par IP (15 échecs, `login_guard.rs:41`) bloque tout le monde, et le journal n'a pas la vraie IP | S | **P1** | `AD_TRUSTED_PROXIES` + lecture de `X-Forwarded-For` uniquement si le pair est de confiance |
| S5 | **Journal d'audit** | `log_action` avec IP et indicateur succès/échec (`core/audit.py:57-82`), consultation filtrable (`:87`), historique domaine | JSONL fsync, rotation sans perte, fail-closed avant écriture (`audit.rs:19-47`, `app.rs:138-144`). **Mais** : pas d'IP hors échecs de connexion, pas de champ succès, `tail(100)` sans filtre ni pagination (`app.rs:594`), erreurs d'écriture ignorées pour login/logout/connect/switch (`app.rs:291,313,328,337,518,548,557`) | **Mixte** | Enquête incomplète ; connexions et changements de domaine non garantis tracés | S | P2 | Ajouter `ip` et `ok` au JSON ; `audit_required` pour `domain_connect`/`domain_switch` ; filtres `?event=&actor=&page=` |
| S6 | **CSRF** | Jeton de session, vérification globale `before_request` (`app.py:204-234`) | Jeton HMAC lié à la session (`security.rs:181-197`), vérifié par handler (`write_prelude` `app.rs:166-180`, `domain_*`). Écarts : jeton de **connexion constant** `"anonymous"` (`app.rs:282,288`) donc sans lien avec le navigateur ; `logout` ignore le résultat (`app.rs:335`) | **Équivalent, 2 faiblesses mineures** | Login CSRF ; déconnexion forcée (atténué par `SameSite=Strict`, `app.rs:106-108`) | S | P3 | Cookie pré-session aléatoire pour le jeton de login ; refuser `logout` si jeton invalide ; passer à une couche middleware pour éviter l'oubli sur une future route POST |
| S7 | **Limitation de débit** | Seulement login et fix-ldap (`main.py:45,307`) ; décorateurs `rate_limit*` définis (`security.py:235-295`) mais **aucun usage dans `routes/`** (vérifié par recherche) | Par utilisateur **et** par IP avant le bind (`login_guard.rs:36-47`), mêmes points d'entrée | **Équivalent/mieux** ; risque : verrouillage ciblé d'un compte légitime pendant 900 s (`config.rs:133`) | Déni de connexion par un tiers | M | P3 | Pas de limite sur les écritures ni `/api/v1/*` : ajouter `tower` rate limit par session |
| S8 | **Verrouillage de compte** | Aucun verrou propre (blocage par IP seulement) | Aucun verrou AD ; blocage temporaire applicatif | Équivalent | — | — | — | — |
| S9 | **MFA** | Absent (`core/security_audit.py:104-121` signale seulement « MFA non vérifié ») | Absent | Parité (manque commun) | Compte AD seul suffit | L | P3 | TOTP après bind réussi ou délégation à un proxy IdP |
| S10 | **En-têtes HTTP** | CSP stricte avec nonce, X-Frame SAMEORIGIN, HSTS conditionnel, Permissions-Policy (`security.py:381-467`) | CSP sans script, `frame-ancestors 'none'`, nosniff, DENY, Referrer no-referrer, `no-store` partout, HSTS si cookie sécurisé (`app.rs:202-217`) | **Équivalent/mieux** (HSTS lié à `secure_cookie` plutôt qu'à la connexion réelle) | — | — | — | — |
| S11 | **Sessions / cookie** | Cookie signé Flask `ad_session`, mot de passe stocké chiffré Fernet dans la session (`main.py:104`, `session_crypto.py:3`), `SameSite=Lax`, Secure false par défaut (`security.py:481-487`) | Identifiant opaque 32 car., `__Host-`, `SameSite=Strict`, Secure par défaut, aucun mot de passe conservé (`app.rs:98-110`, `session.rs:41-53`) | **Mieux** | — | — | — | Perte des sessions au redémarrage (voir S2) |
| S12 | **Gestion des secrets** | `SECRET_KEY` temporaire si absente (`config.py:41-47`) ; clés API stockées en session (`misc.py:219-224`) | `AD_SECRET_KEY` ≥ 32 car. sinon clé temporaire (`config.rs:95-102`) ; secret M365 en variable d'environnement ; `Debug` masqué (`config.rs:32-47`) ; `AD_API_KEY` haché mais inutilisé (`config.rs:130`) | Équivalent ; code mort | Pas d'authentification par clé pour scripts | S | P3 | Refuser le démarrage sans `AD_SECRET_KEY` hors mock ; soit brancher `AD_API_KEY` sur `/api/v1/*`, soit supprimer le champ |
| S13 | **Validation d'entrées** | `escape_ldap_filter`, `sanitize_dn_component` (`security.py:35-77`), `core/path_security.py` | Portés et testés (`security.rs:11-103`). Écarts : `/users/detail` n'applique pas `dn_within` (`app.rs:377-383`) ; erreurs M365 insérées sans échappement dans `<p>` (`app.rs:583,586`) | **Légèrement affaibli** | Lecture limitée par les ACL AD ; HTML injecté bloqué par CSP sans script | S | P3 | Appeler `dn_within` dans `user_detail` ; échapper via `escape_html` |

## 4. Les 10 écarts à combler en premier

### Sécurité

1. **S1 – RBAC** : fermer la lecture de `/audit`, `/security`, `/m365`, `/rapports`, `/api/v1/*` aux comptes ReadOnly puis introduire des permissions (M, P1).
2. **S2 – Durée de session** : 30 min d'inactivité et plafond absolu (S, P1).
3. **S3 – TLS** : `AD_REQUIRE_TLS` actif par défaut, CA interne configurable, contrôle TLS avant un départ (S, P1).
4. **S4 – IP cliente** : `X-Forwarded-For` de proxy de confiance, sinon le blocage par IP touche tout le monde (S, P1).
5. **S5 – Journal** : IP, résultat et `audit_required` sur connexion/changement de domaine, consultation filtrable (S, P2).
6. **S12 – Secrets** : refuser le démarrage sans `AD_SECRET_KEY` hors mock ; trancher le sort de `AD_API_KEY` (S, P3).
7. **S13 – Validation** : `dn_within` sur la fiche, échappement des messages M365 (S, P3).
8. **S6 – CSRF** : jeton de login lié au navigateur, `logout` strict, contrôle central (S, P3).
9. **S7 – Débit** : limite sur les écritures et l'API, revoir le verrouillage par utilisateur (M, P3).
10. **S9 – MFA** : TOTP ou proxy IdP (L, P3).

### Fonctionnel

1. **F1 – Réactivation de compte** (S, P1).
2. **F4 – Pagination et compteurs exacts** (M, P1).
3. **F3 – Départ : rapport persistant, annulation, conversion boîte partagée réelle ou retirée** (M, P1).
4. **F2 – Réinitialisation de mot de passe, création et édition d'utilisateur** (L, P1).
5. **F10 – Déconnexion d'un domaine de la session** (M, P2).
6. **F5 – Recherche avancée (statut, OU, groupe)** (M, P2).
7. **F6 – Ajout/retrait de membres de groupe** (L, P2).
8. **F11 – Exports CSV** (M, P2).
9. **F7 – M365 : licences gaspillées et comparaison AD/M365** (M-L, P2).
10. **F15 – Redirection `/ous/`** (S, P3), à glisser dans le premier lot (correctif d'une ligne, `app.rs:227`).

Ordre conseillé : lot sécurité 1 à 4 d'abord (tous S/M), puis F1, F15, F4, F3, avant tout nouvel ajout d'écriture (F2, F6), pour que les nouvelles routes héritent directement du RBAC S1.
