# Revue de code et de sécurité — ad-web-rust

Périmètre lu : `crates/ad-core/src/*.rs`, `crates/ad-web/src/app.rs`.
Hors périmètre, non vérifié : `html.rs` (échappement des messages), `main.rs` (purge des sessions, écoute, arrêt du service).
Revue statique uniquement. Aucun build, test ni exécution. Les numéros de ligne correspondent à l'état de l'arbre de travail.

**Points positifs :**
- Écritures en POST avec CSRF (HMAC, comparaison à temps constant).
- Cookie `HttpOnly; SameSite=Strict`, identifiant de session de 32 caractères aléatoires.
- Mots de passe jamais sérialisés dans `AuthContext`.
- LAPS : seule la présence est renvoyée au navigateur.
- Échappement RFC 4515 correct et appliqué à tous les filtres construits avec une saisie.
- Bind LDAP avec les identifiants de l'utilisateur : les ACL AD restent l'autorité finale.
- En-têtes de sécurité (CSP sans `unsafe-inline`, `frame-ancestors 'none'`).

| Niveau | Nb |
|---|---|
| Critique | 1 |
| Élevé | 6 |
| Moyen | 14 |
| Faible | 8 |

---

## Critique

### C1 — Serveur LDAP, port et base DN choisis par le client, LDAP en clair par défaut (SSRF + vol d'identifiants)
`app.rs:239-245`, `app.rs:452-456`, `ldap_dir.rs:126-127`, `config.rs:70-72`

**Risque.** `/login` (non authentifié) et `/domains/connect` acceptent `server`, `port`, `ssl`, `starttls` et `base_dn` depuis le formulaire. Le serveur ouvre une connexion vers n'importe quel `host:port`.
- **SSRF / scan de ports interne.** Les messages d'erreur renvoient l'URL et l'erreur de connexion (`ldap_dir.rs:132`, affichés via `e.to_string()`).
- **Mots de passe en clair.** Sans `ssl` ni `starttls` (défaut : port 389), le `simple_bind` transmet le mot de passe en clair. Aucune politique n'impose TLS.
- **Confinement dépendant du client.** `dn_within` compare à un `base_dn` fourni par le client ; le confinement n'a de sens que si cette base est figée côté serveur.
- **Rôle attribuable par un serveur hostile.** Un serveur LDAP hostile renvoie les `memberOf` de son choix, donc le rôle `Admin` dans l'UI.

**Correction.** Liste blanche côté serveur, TLS obligatoire, base DN dérivée.
```rust
// config: AD_ALLOWED_SERVERS="dc1.selest.local:636,dc2..."
fn allowed(cfg: &Config, host: &str, port: u16) -> bool {
    cfg.allowed_servers.iter().any(|s| s == &format!("{host}:{port}"))
}
if !allowed(&st.config, &server, port) { return page(StatusCode::BAD_REQUEST, &token, "Refusé", "Serveur non autorisé"); }
if !(f.ssl || f.starttls) { return /* 400 : TLS requis */ }
let base_dn = st.config.ldap_base_dn.clone(); // ou domaine de l'allow-list, jamais la saisie
```
Dans `authenticate`, renvoyer une erreur générique (voir M10).

---

## Élevé

### E1 — Rôle déduit par sous-chaîne sur le DN complet des groupes
`models.rs:105-120`

**Risque.** `memberOf` contient des DN complets (`CN=…,OU=…`). `g.contains("ADMINISTRATEURS")`, `contains("HELPDESK")` et `contains("IT SUPPORT")` matchent aussi :
- `CN=Helpdesk-Lecture,…` ;
- `CN=Administrateurs-Hyper-V,…` ;
- n'importe quel groupe placé dans `OU=Administrateurs-Locaux,…`.

Ces comptes obtiennent `Operator` (écriture) ou `Admin` (inventaire LAPS). Les groupes imbriqués ne sont pas résolus : rôle sous-évalué pour des vrais admins.

**Correction.** Comparer le CN exact (ou le SID/RID bien connus 512, 519, 544), en fail-closed.
```rust
fn cn_of(dn: &str) -> String {
    dn.split(',').next().and_then(|r| r.split_once('=')).map(|(_, v)| v.trim().to_ascii_uppercase()).unwrap_or_default()
}
let cns: Vec<String> = groups.iter().map(|g| cn_of(g)).collect();
if cns.iter().any(|c| ADMIN_CNS.contains(&c.as_str())) { Role::Admin } // égalité stricte
```
Mieux : `tokenGroups`, qui donne l'appartenance imbriquée sous forme de SID. Le mapping doit venir de la config.

### E2 — Écritures sans protection des cibles ; `disable_user` écrase les flags UAC
`app.rs:325-388`, `ldap_dir.rs:378-426`, `security.rs:83-89`

**Risque.**
- `can_write()` donne à un `Operator` désactivation, reset de mot de passe, retrait de groupes et déplacement. Aucun garde-fou sur la cible : comptes privilégiés (`adminCount=1`), soi-même, compte de service, objet de classe `computer`. `objectClass=user` matche aussi les ordinateurs : `disable_user` désactive un contrôleur de domaine. `dn_within` ne vérifie que le suffixe.
- `ldap_dir.rs:386-391` : si la lecture de `userAccountControl` échoue ou renvoie vide, `unwrap_or(512)` écrase tous les flags existants (`SMARTCARD_REQUIRED`, `DONT_EXPIRE_PASSWORD`…) par `514`. Il faut échouer, pas deviner.
- `unlock_user` ne vérifie pas que le DN est un utilisateur.

**Correction.**
```rust
let e = entries.first().ok_or_else(|| AdError::NotFound(dn.into()))?;
let uac: u32 = attr(e, "userAccountControl").parse()
    .map_err(|_| AdError::Directory("UAC illisible, abandon".into()))?;
// côté web, avant toute écriture :
if user.dn.eq_ignore_ascii_case(&session_user_dn) || user.is_privileged {
    return page(StatusCode::FORBIDDEN, &session.csrf, "Refusé", "Cible protégée (admin ou soi-même)");
}
```
Lire `adminCount`/`objectClass` dans `User`. Réserver les cibles privilégiées au rôle `Admin`.

### E3 — Connexions LDAP jamais libérées ; mutex global tenu pendant les I/O, sans timeout
`ldap_dir.rs:14-17, 25, 48-51, 167`, `app.rs:265-274`, `session.rs:57-59, 71-74`

**Risque.**
- Chaque login insère un `LdapConn` lié dans `conns` et un contexte dans `contexts`. Ils ne sont **jamais retirés** : ni `logout`, ni expiration, ni `purge`, ni `domain_connect` qui remplace un contexte. Le trait `Directory` n'a pas de `disconnect`. Un utilisateur valide qui se reconnecte en boucle (le login_guard ne compte que les échecs) épuise sockets et mémoire. Les connexions authentifiées restent ouvertes après fin de session.
- `search_entries` garde `self.conns.lock()` pendant toute la requête réseau. Une recherche lente ou bloquée (aucun timeout d'opération, seulement `conn_timeout`) gèle **tous** les utilisateurs et le pool `spawn_blocking`. Mutex empoisonné après un panic : service inutilisable.
- Connexion coupée (redémarrage DC, timeout idle) : toutes les requêtes échouent jusqu'à un nouveau login, sans reconnexion.

**Correction.**
```rust
// trait Directory
fn disconnect(&self, ctx_id: &str);
// ldap_dir.rs
fn disconnect(&self, id: &str) {
    if let Ok(mut g) = self.conns.lock() { if let Some(mut c) = g.remove(id) { let _ = c.unbind(); } }
    if let Ok(mut c) = self.contexts.lock() { c.remove(id); }
}
// SessionStore::purge/destroy doivent renvoyer les ctx.id à fermer.
// Verrou par connexion : HashMap<String, Arc<Mutex<LdapConn>>>, et cloner l'Arc avant de relâcher la map.
// settings.set_conn_timeout(..) + with_timeout(self.timeout) sur chaque opération.
```

### E4 — Cookie sans `Secure` ni HSTS par défaut
`config.rs:77`, `app.rs:93-99, 154-156`

**Risque.** `AD_SECURE_COOKIE` vaut `false` par défaut. Sur HTTP, l'identifiant de session est lisible en réseau, et le formulaire de login envoie le mot de passe AD en clair. `HSTS` n'est émis que si ce drapeau est actif. Le cookie de suppression n'a pas non plus `Secure`.

**Correction.** Sécurisé par défaut, avec dérogation explicite pour le dev.
```rust
secure_cookie: !matches!(var("AD_INSECURE_COOKIE","false").as_str(), "1"|"true"),
// nom durci :
format!("__Host-adweb_session={id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={ttl}")
```
Refuser de démarrer si `bind_addr` n'est pas loopback et que `secure_cookie` est faux.

### E5 — Audit non fail-closed ; offboarding partiel non tracé
`app.rs:339, 386, 527, 603`, `app.rs:371-385`, `audit.rs:18-44`

**Risque.**
- Toutes les écritures AD s'exécutent d'abord, puis `let _ = st.audit.record(..)`. Disque plein, droits manquants ou erreur d'E/S : l'action a eu lieu sans trace, silencieusement.
- `user_offboard` retourne tôt à la première étape en échec (`app.rs:374-380`) **avant** l'audit. Par exemple, compte désactivé puis `reset_password` refusé sans TLS : état partiel, rien dans le journal, l'utilisateur voit seulement « Erreur ».
- Aucun audit des refus (403 RBAC, CSRF invalide), des échecs d'écriture, ni de la consultation LAPS.
- `record` ouvre, écrit et tronque sans verrou. Deux requêtes concurrentes + `trim()` (`File::create` qui retronque puis réécrit) perdent ou corrompent des lignes.
- La rotation supprime les plus anciens tiers du journal : perte de preuves. Pas d'intégrité (chaînage de hash). Pas d'IP source ni de DN de l'acteur.

**Correction.**
```rust
// 1) journaliser l'intention AVANT, le résultat APRÈS
st.audit.record("user_disable_attempt", &session.username, &ctx.domain, &f.dn)?;   // échec => 500, pas d'écriture
let res = run_blocking(...).await;
st.audit.record(if res.is_ok() {"user_disable_ok"} else {"user_disable_fail"}, ..)?;
// 2) offboard : auditer chaque étape, y compris en cas d'échec
// 3) AuditLog { file: Mutex<File> } ouvert en append une fois ; rotation par renommage (audit.jsonl.1), pas de suppression.
```

### E6 — Restauration de corbeille : tout objet, par tout `Operator`, destination non validée
`app.rs:517-532`, `ldap_dir.rs:251-271`

**Risque.**
- Un `Operator` peut ressusciter n'importe quel objet supprimé du domaine : comptes ou groupes d'administration, avec leur appartenance si AD Recycle Bin est actif. Aucune restriction de classe ni de rôle. Seul `dn_within` est testé, sur une chaîne.
- `lastKnownParent` vient de l'objet supprimé et n'est pas revalidé avec `dn_within`. La restauration recompose `CN={name},{parent}` sans vérifier que le parent existe encore ni le contrôle de collision.
- Le journal ne trace que le DN supprimé (`app.rs:527`), pas la destination finale, et pas les échecs.

**Correction.**
```rust
if !parent.to_ascii_lowercase().ends_with(&ctx.base_dn.to_ascii_lowercase()) { return Err(..) }
if !dn.to_ascii_lowercase().contains(",cn=deleted objects,") { return Err(AdError::Directory("DN hors corbeille".into())) }
// réserver aux Admin les classes user/group/computer sensibles :
if matches!(obj.kind, "Groupe") && ctx.role != Role::Admin { return 403 }
// audit : format!("{dn} -> {target}")
```

---

## Moyen

### M1 — `login_guard` : le cooldown n'est jamais appliqué
`login_guard.rs:21-33`

`entries.retain(|t| now - t < window)` utilise `window` (300 s) alors que le blocage dure `cooldown` (900 s). Après `window`, les échecs sont purgés, donc `len < max` et le blocage tombe à 300 s au lieu de 900 s.
```rust
let keep = window.max(cooldown);
entries.retain(|t| now.duration_since(*t) < keep);
let recent = entries.iter().filter(|t| now.duration_since(**t) < window).count();
if recent < max { return None; }
```

### M2 — `login_guard` : contournement par variantes d'identifiant, IP du proxy, mémoire non bornée
`login_guard.rs:36-47`, `app.rs:230-231`

- La clé est `username.to_lowercase()`. `DOM\jean`, `jean` et `jean@dom.local` sont trois clés pour le même compte AD, donc le plafond par utilisateur se contourne et le compte peut se verrouiller côté AD.
- `ConnectInfo` donne l'IP du pair. Derrière un reverse proxy, tous les clients partagent la même IP : un seul attaquant déclenche le blocage global (3×max).
- `check()` fait `entry().or_default()` même pour des noms inconnus : des noms aléatoires font croître les maps. Sans purge périodique (à confirmer dans `main.rs`), c'est un DoS mémoire.
- Les `expect("verrou…")` paniquent sur verrou empoisonné.

Corriger : normaliser (`sam = après '\\' ou avant '@'`), lire `X-Forwarded-For` uniquement depuis un proxy de confiance, ne pas créer d'entrée dans `check()`.

### M3 — CSRF du login : jeton constant pour tout le monde
`app.rs:223, 229, 236`, `security.rs:181-183`

Le jeton `csrf_token(secret, "anonymous")` est identique pour tous et sans expiration : ce n'est pas un secret. Le login CSRF (forcer la victime à ouvrir la session de l'attaquant) n'est atténué que par `SameSite=Strict`. Pour les POST authentifiés, le jeton `HMAC(id)` est correct mais permanent pour la session.
```rust
// cookie pré-session "adweb_pre" (aléatoire) + jeton = hmac(secret, "csrf-login:"+pre)
```

### M4 — Cycle de vie des sessions : pas de rotation, pas de durée absolue, résurrection possible
`session.rs:22, 54-69`, `app.rs:256-262, 265-274, 436-439, 466-469`

- Le login ne détruit pas l'ancienne session portant le cookie présenté : elle vit jusqu'à expiration.
- TTL purement glissant (`last_seen`, 8 h par défaut). `created` n'est jamais utilisé : une session active vit indéfiniment.
- `get()` clone la session, `save()` la réinsère sans comparer. Si un `logout` s'exécute entre-temps (ou si la session expire), `domain_switch` / `domain_connect` **ressuscitent** la session détruite.
- Le rôle est figé au login. Un retrait de groupe dans AD n'est pris en compte qu'à la reconnexion.
```rust
pub fn is_expired(&self, ttl: Duration, max_age: Duration) -> bool {
    self.last_seen.elapsed() > ttl || self.created.elapsed() > max_age
}
pub fn save(&self, s: Session) -> Result<()> { // ne réinsère que si l'id existe encore
    let mut g = self.guard()?; if let Some(slot) = g.get_mut(&s.id) { *slot = s; Ok(()) } else { Err(AdError::Session) }
}
```

### M5 — `user_detail` : DN non confiné
`app.rs:308-318`, `ldap_dir.rs:183-187`

Contrairement aux POST, `/users/detail` ne passe pas par `dn_within` : `dn` va tel quel comme base d'un search `Scope::Base`. Un utilisateur lit tout objet `user` visible par son compte hors du domaine actif (`CN=Configuration`, autre partition). L'aperçu d'offboarding utilise aussi un OU codé en dur `OU=Anciens,DC=selest,DC=local` (`app.rs:319`), faux pour un autre domaine.
```rust
if !dn_within(&q.dn, &ctx.base_dn) { return page(StatusCode::FORBIDDEN, .., "DN hors du domaine actif."); }
```

### M6 — LAPS : les mots de passe sont demandés à l'annuaire et manipulés en clair, sans audit
`ldap_dir.rs:323-341`, `app.rs:550-561`, `app.rs:694-703`

Aucune fuite vers le navigateur : `LapsEntry` n'a pas de champ secret, et `has_password` est un booléen. Mais :
- `ms-Mcs-AdmPwd` / `msLAPS-Password` sont **lus et conservés dans des `String` non zéroisées** pour calculer un booléen. Un dump mémoire ou un futur `Debug` les exposerait.
- Si le compte n'a pas le droit de lecture, l'attribut est absent et `has_password` est faussement `false` (« aucun »).
- La consultation d'un inventaire LAPS n'est pas auditée.
- Rôle LAPS = `Admin` via E1, donc fragile.

Ne demander que les attributs d'expiration et tester la présence par filtre.
```rust
// présence sans lire le secret
let f = "(&(objectClass=computer)(|(ms-Mcs-AdmPwdExpirationTime=*)(msLAPS-PasswordExpirationTime=*)))";
&["cn", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime"]
// + st.audit.record("laps_list", &session.username, &ctx.domain, "inventaire")?
```
Si l'affichage d'un mot de passe est un jour ajouté : action POST + CSRF, audit nominatif, `Cache-Control: no-store` (déjà présent), pas de journalisation de la valeur.

### M7 — Pas de limite de taille ni pagination : erreurs sur les grands annuaires
`ldap_dir.rs:50-51`

`limit` est appliqué **après** réception (`take(limit)`). Au-delà de `MaxPageSize` (1000 sous AD), le serveur répond `sizeLimitExceeded` et `.success()` transforme cela en erreur : les listes tombent en erreur 500. Le tableau de bord affiche `len()` plafonné à 500 comme un total. Une recherche `*{e}*` coûteuse n'est pas limitée en temps.
```rust
use ldap3::SearchOptions;
conn.with_search_options(SearchOptions::new().sizelimit(limit as i32).timelimit(10))
    .search(base, scope, filter, attrs)?; // tolérer rc=4 : résultats partiels
```
Préférer `streaming_search`, ou le contrôle Paged Results.

### M8 — Jeton `Debug` portant des mots de passe
`app.rs:38-48, 59-69`

`LoginForm` et `ConnectForm` dérivent `Debug` avec `password: String`. Un `tracing::debug!("{f:?}")`, un `TraceLayer` ou un message de panic imprime le mot de passe en clair. Les copies (`f.password.clone()`) ne sont pas zéroisées.
```rust
impl std::fmt::Debug for LoginForm { /* champ password => "***" */ }
// ou secrecy::SecretString + zeroize
```

### M9 — Rattachement de l'acteur et réécrasement de contexte dans `domain_connect`
`app.rs:442-470`

`session.domains.insert(domain, ctx)` remplace silencieusement le contexte existant du même domaine par un autre compte (rôle potentiellement supérieur). L'audit enregistre `session.username` (l'acteur initial), pas le compte réellement utilisé. La connexion LDAP remplacée n'est pas fermée (E3). Refuser si le domaine est déjà connecté, ou auditer `ctx.username`.

### M10 — Fuite d'erreurs internes à l'utilisateur
`app.rs:250, 303, 342, 461, 479` (≈ 25 occurrences de `&e.to_string()`), `ldap_dir.rs:132, 141-143`, `app.rs:493, 497`

Les messages `AdError::Directory/Auth` embarquent l'URL du serveur, les codes LDAP (`data 52e`, `775`…) et les chemins internes. On a un oracle sur l'existence d'un compte, son verrouillage ou sa désactivation, plus un oracle SSRF (C1). Les erreurs M365 sont injectées en HTML brut (`format!("<p …>{}</p>", e)`).
```rust
fn public_msg(e: &AdError) -> &'static str { match e {
    AdError::Auth(_) => "Identifiants invalides.", AdError::Session => "Session expirée.",
    _ => "Erreur interne (voir journal)." } }
tracing::error!(error = %e, "ldap");  // détail dans le log serveur seulement
```
Corriger aussi `h::urlencode` utilisé à la place d'un échappement HTML (`app.rs:492, 496`) : afficher `escape_html`.

### M11 — `list_shares` : exécute des commandes locales, ignore le domaine, bug de parsing JSON
`ldap_dir.rs:273-320`, `app.rs:534-542`

**Windows / LocalSystem.**
- La fonction liste les partages **de la machine qui héberge le service** et ignore `ctx`. Sous `LocalSystem`, elle expose chemins et partages (dont `C$`, `ADMIN$`) à tout utilisateur connecté, y compris `ReadOnly`, via `/partages` et `/api/v1/shares`, sous l'étiquette « domaine ».
- `Command::new("net")` résolu par recherche de chemin. Utiliser `C:\Windows\System32\net.exe` (le chemin PowerShell est déjà absolu).
- Aucun timeout sur `.output()` : un blocage occupe un thread de `spawn_blocking`.
- Bug : `text.find('{')…rfind('}')` extrait `{a},{b}` pour un tableau JSON de ≥ 2 partages, ce qui n'est pas du JSON valide. Le code retombe donc toujours sur `net share`. Avec un seul partage, PowerShell émet un objet (pas un tableau), et `as_array()` renvoie une liste vide **avec succès**.
```rust
let v: Value = serde_json::from_str(text.trim())?;
let items = match v { Value::Array(a) => a, o @ Value::Object(_) => vec![o], _ => vec![] };
```
Restreindre la route au rôle `Admin`, ou la retirer si elle ne reflète pas l'annuaire.

### M12 — Répertoire de données par défaut codé en dur (Linux) : fragile sous Windows/LocalSystem
`config.rs:66`, `audit.rs:13-15`

Le défaut `/home/admin/workspace/ad-web-rust/data` sous Windows devient `C:\home\admin\…`, créé par `LocalSystem` à la racine du disque : ACL héritées de `C:\` (éventuellement lisibles ou modifiables par des utilisateurs authentifiés). Le journal d'audit peut alors être altéré par un utilisateur local. Le répertoire de travail d'un service est `System32`.
```rust
data_dir: env::var_os("AD_DATA_DIR").map(PathBuf::from)
    .ok_or_else(|| AdError::Config("AD_DATA_DIR requis".into()))?, // ex. C:\ProgramData\ad-web
```
À durcir : ACL `SYSTEM` + `Administrators` uniquement. Au démarrage, refuser un répertoire inscriptible par `Users`.

### M13 — Le rôle ne retrouve pas le groupe quand l'identifiant est `DOMAINE\compte`
`ldap_dir.rs:134-146`

L'identifiant tel quel est échappé puis comparé à `sAMAccountName` / `userPrincipalName`. `CORP\jean` ne correspond à aucun des deux : `groups` reste vide, donc `Role::ReadOnly` (échec fermé, mais l'admin légitime perd ses droits sans explication). L'erreur de recherche est ignorée (`Err(_) => Vec::new()`). Normaliser (`après '\\'`) et journaliser l'échec de résolution des groupes.

### M14 — `move_user` coupe le DN sur la première virgule
`ldap_dir.rs:420-424`

`dn.split(',').next()` casse les RDN qui contiennent une virgule échappée : `CN=Dupont\, Jean,OU=…` donne `CN=Dupont\`, d'où `modifydn` invalide ou erreur. Aucun garde sur le résultat : d'où un échec opaque en plein offboarding, après `disable` et `reset_password` (état partiel, voir E5).
```rust
fn first_rdn(dn: &str) -> &str { // saute les ',' précédées de '\'
    let b = dn.as_bytes(); let mut i = 0;
    while i < b.len() { if b[i] == b'\\' { i += 2; continue } if b[i] == b',' { return &dn[..i]; } i += 1; }
    dn
}
```
Valider aussi l'existence de l'OU cible (`valid_ou` ne teste que la syntaxe, et accepte aussi `CN=`).

---

## Faible

### F1 — `logout` ignore le résultat du contrôle CSRF
`app.rs:267` : `let _ = check_csrf(..)`. La session est détruite même avec un jeton invalide, d'où un logout forcé cross-site (atténué par `SameSite=Strict`). Retourner 403 si le jeton est faux.

### F2 — Santé non authentifiée trop bavarde
`app.rs:216-219, 614-618` : `/health` publie le nombre de sessions actives, `/api/health` l'OS et la version. Réduire à `{"status":"ok"}`.

### F3 — Page d'audit lisible par tout rôle
`app.rs:502-505` : `ReadOnly` voit acteurs, domaines, DN et IP des échecs de login. Réserver à `Admin` (`require_admin`).

### F4 — Journalisation inexacte de l'offboarding
`app.rs:381-384` : l'étape `convert_mailbox` n'est pas exécutée mais est ajoutée à `done` (« action »), donc l'audit prétend qu'elle a été faite. La double vérification `dn_within` aux lignes `355` et `360` est du code mort. Le message final affirme « groupes retirés et compte déplacé » même si `shared_mailbox`, etc.

### F5 — Tableau de bord qui masque les erreurs
`app.rs:281-290` : `unwrap_or_default()` / `unwrap_or(0)` affichent 0 utilisateur et un score 0 quand l'annuaire échoue, ce qui est indiscernable d'un annuaire vide. Afficher un état d'erreur.

### F6 — `AD_API_KEY` configurée mais jamais utilisée
`config.rs:24, 81` : `api_key_hash` n'est consulté nulle part dans `app.rs`. Les `/api/v1/*` n'acceptent que le cookie de session. Si une clé d'API est attendue par des intégrations, elle ne protège rien (à confirmer dans `main.rs`). Soit l'implémenter (comparaison à temps constant du HMAC), soit la supprimer.

### F7 — Détails d'hygiène
- `ldap_dir.rs:134` : identifiant vide remplacé silencieusement par `"admin"`. Rejeter à la place.
- `security.rs:83-89` : `dn_within` refuse les DN avec espace après la virgule (`CN=a, DC=x`) et accepte un sous-domaine enfant (`…,DC=enfant,DC=selest,DC=local`). Normaliser les RDN avant comparaison, via un parseur.
- `escape_ldap_filter` échappe aussi `/` (inoffensif mais non requis par la RFC 4515).
- `quick_search` avec requête vide produit `(cn=**)` : les erreurs sont ignorées (`if let Ok`), donc résultat vide muet. Rejeter les requêtes vides ou plus longues que 64 caractères.
- `app.rs:725-726` : fonction `_unused` de silence de warnings à supprimer. Imports inutiles à nettoyer.
- `clean_deleted_name` coupe sur le littéral `\0` : un nom légitime contenant `\0` est tronqué.

### F8 — Duplication des gardes dans chaque handler
`app.rs` (tous les `async fn`) : session, CSRF, rôle, `dn_within` et audit sont recopiés à la main dans 5 handlers d'écriture. L'oubli du `dn_within` dans `user_detail` (M5) en est la conséquence. Centraliser dans un extracteur.
```rust
struct WriteCtx { session: Session, ctx: AuthContext }   // impl FromRequest : cookie + CSRF + can_write
fn confined(&self, dn: &str) -> Result<(), Response>      // dn_within + classe
```

---

## Ordre de correction suggéré

1. **C1**, **E4** : liste blanche de serveurs, TLS obligatoire, cookie `Secure`. C'est le gain de sécurité le plus rapide.
2. **E3** : libération des connexions et verrou par connexion. Sans cela, le service se dégrade en production.
3. **E5**, **E6**, **E2** : audit avant/après (fail-closed), protection des cibles, restauration restreinte.
4. **E1** : mapping de rôle exact.
5. **M1-M4**, **M10**, **M12** (Windows).
6. Le reste, par lot.
