# API d'AD Web

AD Web s'automatise depuis un script (PowerShell, Bash, Python) avec **un compte de l'annuaire**.
L'API ne stocke aucun mot de passe : comme dans le navigateur, la session garde la connexion LDAP ouverte en mémoire.
Mêmes droits que dans l'interface (rôle Lecture seule, Opérateur ou Admin), même limitation des tentatives, même journal d'audit.

La même documentation est disponible sur le serveur : `/api-docs` (page) et `/api-docs?format=json` (liste des routes).

## 1. Connexion

```bash
curl -s https://SERVEUR:5443/api/v1/login -H "Content-Type: application/json" \
  -d '{"username":"MONDOMAINE\\technicien","password":"…","otp":"123456"}'
```

Réponse :

```json
{"token":"…","csrf_token":"…","domain":"exemple.local","role":"Operator","idle_timeout_s":1800,"max_age_s":28800}
```

- `otp` : code TOTP ou code de secours, requis si la double authentification est active pour le compte (un compte
  non enrôlé alors qu'elle est obligatoire doit d'abord s'enrôler depuis le navigateur).
- `token` : à envoyer dans l'en-tête `Authorization: Bearer <token>`.
- `csrf_token` : à joindre à chaque **écriture** (champ de formulaire `csrf_token`).
- Erreurs : `400` (champs manquants), `401` (refus, code de double authentification), `429` (trop de tentatives).

## 2. Lecture (JSON)

```bash
curl -s "https://SERVEUR:5443/api/v1/users?q=dupont" -H "Authorization: Bearer TOKEN"
```

| Route | Rôle minimal | Description | Paramètres |
|---|---|---|---|
| `POST /api/v1/login` | public | Ouvre une session de script avec un compte AD ; renvoie token et csrf_token | JSON : username, password, otp (si double authentification) |
| `POST /api/v1/logout` | session | Ferme la session du jeton |  |
| `GET /api/health` | public | État du serveur et version |  |
| `GET /api/v1/health` | session | Vérifie que le jeton est valide |  |
| `GET /api/v1/users` | ApiRead (Opérateur) | Utilisateurs | q (texte), format=csv |
| `GET /api/v1/groups` | ApiRead (Opérateur) | Groupes | format=csv |
| `GET /api/v1/computers` | ApiRead (Opérateur) | Ordinateurs | format=csv |
| `GET /api/v1/ous` | ApiRead (Opérateur) | Unités d'organisation |  |
| `GET /api/v1/gpos` | ApiRead (Opérateur) | Stratégies de groupe |  |
| `GET /api/v1/locked` | ApiRead (Opérateur) | Comptes verrouillés |  |
| `GET /api/v1/search` | ApiRead (Opérateur) | Recherche rapide | q |
| `GET /api/forest` | ApiRead (Opérateur) | Forêt : domaines, niveaux fonctionnels, approbations |  |
| `GET /api/summary` | ApiRead (Opérateur) | Compteurs consolidés |  |
| `GET /api/v1/shares/domain` | DomainShares (Opérateur) | Partages publiés dans l'annuaire |  |
| `GET /api/v1/laps` | ViewLaps (Admin) | Inventaire LAPS (sans mot de passe) |  |
| `GET /api/v1/deleted` | ApiDeleted (Admin) | Corbeille AD |  |
| `GET /api/v1/shares` | ApiShares (Admin) | Partages de ce serveur |  |
| `GET /api/v1/audit` | ViewAudit (Admin) | Journal d'audit | event, actor, page, format=csv |
| `GET /api/v1/password-policy` | ViewSecurity (Admin) | Stratégie de mot de passe du domaine |  |
| `GET /api/v1/m365/organization` | ViewM365 (Admin) | Organisation Microsoft 365 |  |
| `GET /api/v1/m365/licenses` | ViewM365 (Admin) | Licences : identifiant, nom, achetées, attribuées, disponibles |  |
| `GET /api/v1/m365/sync-errors` | ViewM365 (Admin) | Erreurs de synchronisation AD → Microsoft 365 |  |

## 3. Actions

Les actions de l'interface s'appellent en formulaire (`application/x-www-form-urlencoded`) avec le jeton **et** le
`csrf_token`. Succès : `303` (redirection vers la page concernée). Refus : `400`, `403` ou `404` avec un message.

```bash
curl -s -o /dev/null -w "%{http_code}" https://SERVEUR:5443/users/disable \
  -H "Authorization: Bearer TOKEN" \
  --data-urlencode "csrf_token=CSRF" \
  --data-urlencode "dn=CN=Jean Dupont,OU=Utilisateurs,DC=exemple,DC=local"
```

| Route | Rôle minimal | Description | Paramètres |
|---|---|---|---|
| `POST /users/create` | Opérateur | Crée un compte (licence Microsoft 365 et groupes d'un collègue en option) | given_name, surname, password, sam, display_name, email, target_ou, upn_suffix, template, license (sku_id), copy_from |
| `POST /users/edit` | Opérateur | Modifie nom affiché, prénom, nom, e-mail | dn, display_name, given_name, surname, email |
| `POST /users/rename` | Opérateur | Renomme un compte (CN, et en option identifiant et e-mail) | dn, given_name, surname, display_name, change_login=1, sam, email |
| `POST /users/reset` | Opérateur | Réinitialise le mot de passe | dn, password, confirm, must_change=1 |
| `POST /users/disable` | Opérateur | Désactive un compte | dn |
| `POST /users/enable` | Opérateur | Réactive un compte | dn |
| `POST /users/move` | Opérateur | Déplace un compte | dn, target_ou |
| `POST /users/groups` | Opérateur | Ajoute un compte à un ou plusieurs groupes | dn, group (répétable) |
| `POST /users/groups/copy` | Opérateur | Donne au compte les groupes d'un collègue | dn, from (identifiant du collègue) |
| `POST /users/license` | Opérateur | Ajoute ou retire une licence Microsoft 365 | dn, action=add|remove, sku, confirm=1 (retrait) |
| `POST /users/offboard` | Opérateur | Départ d'un collaborateur (licences Microsoft 365 libérées en option) | dn, target_ou, remove_licenses=1 |
| `POST /verrouilles/unlock` | Opérateur | Déverrouille un compte | dn |
| `POST /groups/add` | Opérateur | Ajoute un membre à un groupe | dn (groupe), member |
| `POST /groups/remove` | Opérateur | Retire un membre d'un groupe | dn (groupe), member |
| `POST /m365/sync` | Opérateur (complète : Admin) | Lance la synchronisation Entra Connect | cycle=delta|initial |
| `POST /m365/license` | Opérateur | Retire ou attribue une licence depuis la page de la licence | sku, action=add|remove, upn (ajout), user_id + confirm=1 (retrait) |
| `POST /m365/sync-errors/fix` | Opérateur | Corrige un conflit de synchronisation dans l'AD | sam, kind=mail|upn, value |
| `POST /password-policy` | Admin | Modifie la stratégie de mot de passe (Default Domain Policy) | min_length, history, max_age_days, min_age_days, complexity=1, lockout_threshold, lockout_duration_min, lockout_window_min, confirm=1 |
| `POST /gpo/backup-all` | Admin | Sauvegarde toutes les GPO |  |
| `POST /laps/configure` | Admin | Update-LapsADSchema |  |
| `POST /laps/refresh` | Admin | Invoke-LapsPolicyProcessing |  |

## 4. Déconnexion

```bash
curl -s -X POST https://SERVEUR:5443/api/v1/logout -H "Authorization: Bearer TOKEN"
```

La session expire aussi seule après `idle_timeout_s` d'inactivité et au plus tard après `max_age_s`.

## Exemple PowerShell

```powershell
$base  = 'https://SERVEUR:5443'
$cred  = Get-Credential   # MONDOMAINE\technicien
$login = Invoke-RestMethod "$base/api/v1/login" -Method Post -ContentType 'application/json' `
  -Body (@{ username = $cred.UserName; password = $cred.GetNetworkCredential().Password } | ConvertTo-Json)
$h = @{ Authorization = "Bearer $($login.token)" }
Invoke-RestMethod "$base/api/v1/m365/licenses" -Headers $h
Invoke-WebRequest "$base/users/groups" -Method Post -Headers $h -MaximumRedirection 0 -ErrorAction SilentlyContinue `
  -Body @{ csrf_token = $login.csrf_token; dn = 'CN=Jean Dupont,OU=Utilisateurs,DC=exemple,DC=local'; group = 'CN=Comptabilité,OU=Groupes,DC=exemple,DC=local' }
Invoke-RestMethod "$base/api/v1/logout" -Method Post -Headers $h
```
