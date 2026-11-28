# Procédure — première mise à jour signée (v1.5.1 de test)

Objectif : valider de bout en bout la mise à jour intégrée (`/update`) sur **srvdc2022**, qui tourne en
**1.5.0** (déployée à la main depuis `93bd615`). La v1.5.1 ne contient qu'un changement de version : on teste
le circuit, pas une fonctionnalité.

Durée : environ 1 h, dont ~20 min d'attente du workflow Windows. Prévoir une fenêtre où une coupure de ~30 s
du service est acceptable (sessions ouvertes fermées).

Rappel de la chaîne de confiance (détail dans `docs/mise-a-jour.md`) : le serveur n'installe qu'un binaire
dont le manifeste est signé par la clé de release, dont le SHA-256 correspond, et dont la version est
**strictement supérieure** à la version installée.

---

## Étape 0 — Décisions et prérequis

| Point | À décider / vérifier |
|---|---|
| Détenteur de la clé privée | Générée sur le poste du technicien, rangée dans Vaultwarden, collée dans le secret GitHub. **Jamais sur srvdc2022.** |
| Visibilité du dépôt `fred-selest/ad-web-rust` | Public : rien à faire. Privé : jeton GitHub en lecture seule (étape 2b). |
| Compte du service `ADWebInterface` | Doit pouvoir renommer `ad-web.exe` dans son dossier (LocalSystem : oui). Sinon l'installation échoue proprement, sans rien casser. |
| Accès sortant de srvdc2022 | HTTPS vers `api.github.com` et l'hôte de téléchargement des releases (`objects.githubusercontent.com` / `release-assets.githubusercontent.com`). |

Chemins utilisés ci-dessous (à adapter si l'installation diffère) :

```powershell
$Svc  = 'ADWebInterface'
$Dir  = 'C:\AD-WebInterface'
$Exe  = Join-Path $Dir 'ad-web.exe'
$Xml  = Join-Path $Dir 'WinSW.xml'
```

---

## Étape 1 — Fusionner la PR et publier la release de référence v1.5.0

1. Fusionner [fred-selest/ad-web-rust#1](https://github.com/fred-selest/ad-web-rust/pull/1) dans `main`
   (CI verte). `main` = production = 1.5.0.
2. Ne pas encore poser de tag : le secret de signature n'existe pas (étape 2). Le workflow échouerait.

## Étape 2 — Clé de signature (poste du technicien)

### 2a. Générer la paire de clés

Git Bash (OpenSSL 3, fourni avec Git for Windows) :

```bash
openssl genpkey -algorithm ed25519 -out ad-web-update-key.pem
```

```bash
openssl pkey -in ad-web-update-key.pem -pubout -out ad-web-update-pub.pem
```

```bash
openssl pkey -in ad-web-update-key.pem -pubout -outform DER | tail -c 32 | base64
```

La dernière commande affiche la **clé publique** : 44 caractères, se terminant par `=`.

Sans Git Bash, la clé publique peut se calculer en PowerShell 5.1. L'extrait n'a pas été exécuté
pendant la préparation ; il fait le même calcul que la commande précédente (32 derniers octets du DER) :

```powershell
openssl pkey -in ad-web-update-key.pem -pubout -outform DER -out ad-web-update-pub.der
$b = [IO.File]::ReadAllBytes((Resolve-Path ad-web-update-pub.der))
[Convert]::ToBase64String($b[($b.Length - 32)..($b.Length - 1)])
```

Ranger dans **Vaultwarden** (entrée « AD Web Rust — clé de release ») :
- `ad-web-update-key.pem` (privée) ;
- `ad-web-update-pub.pem` et la clé publique base64.

Puis **supprimer** les fichiers locaux (`ad-web-update-key.pem` en premier).

### 2b. Dépôt privé uniquement : jeton de lecture

GitHub › Settings › Developer settings › Fine-grained tokens › Generate new token :
- Repository access : **Only select repositories** › `fred-selest/ad-web-rust` ;
- Permissions : **Contents : Read-only** (rien d'autre) ;
- Expiration : 1 an, rappel dans l'agenda.

Ranger le jeton dans Vaultwarden.

### 2c. Secret GitHub

Dépôt › Settings › Secrets and variables › Actions › **New repository secret** :
- Name : `UPDATE_SIGNING_KEY` ;
- Secret : contenu complet de `ad-web-update-key.pem`, lignes `-----BEGIN PRIVATE KEY-----` et
  `-----END PRIVATE KEY-----` comprises.

Vérifier aussi : Settings › Actions › General › Workflow permissions. Le workflow demande lui-même
`contents: write` pour la publication. Une restriction d'organisation peut l'en empêcher.

## Étape 3 — Release de référence v1.5.0

```bash
git checkout main && git pull
```

```bash
git tag v1.5.0
```

```bash
git push origin v1.5.0
```

Contrôles :
- onglet Actions : workflow **release** vert (build Windows ~15-20 min, puis publication) ;
- la release `v1.5.0` contient **3 fichiers** : `ad-web.exe`, `ad-web-update.json`, `ad-web-update.json.sig` ;
- dans le log de l'étape « Manifeste signé », la ligne `Clé publique (AD_UPDATE_PUBKEY) : …` doit être
  **identique** à la clé publique de Vaultwarden. Si elle diffère, le secret ne correspond pas à la clé
  rangée : arrêter et corriger avant d'aller plus loin.

## Étape 4 — Configurer srvdc2022

PowerShell **administrateur** sur srvdc2022. Le XML contient `AD_SECRET_KEY` : ne pas l'afficher, ne pas le copier ailleurs.

### 4a. Sauvegarde et modification du XML WinSW

```powershell
$Svc = 'ADWebInterface'; $Dir = 'C:\AD-WebInterface'; $Xml = Join-Path $Dir 'WinSW.xml'
$PubKey = '<clé publique base64 de Vaultwarden>'
$Token  = ''   # dépôt privé : jeton de l'étape 2b ; dépôt public : laisser vide

if ([Convert]::FromBase64String($PubKey).Length -ne 32) { throw 'Clé publique invalide (32 octets attendus)' }
$backup = "$Xml.before-update-$(Get-Date -Format yyyyMMdd-HHmmss)"
Copy-Item -LiteralPath $Xml -Destination $backup
[xml]$x = Get-Content -LiteralPath $Xml -Raw

function Set-Env([string]$name, [string]$value) {
  $node = @($x.service.env) | Where-Object { $_.name -eq $name } | Select-Object -First 1
  if (-not $node) { $node = $x.CreateElement('env'); $node.SetAttribute('name', $name); [void]$x.service.AppendChild($node) }
  $node.SetAttribute('value', $value)
}
Set-Env 'AD_UPDATE_PUBKEY' $PubKey
Set-Env 'AD_UPDATE_REPO' 'fred-selest/ad-web-rust'
if ($Token) { Set-Env 'AD_UPDATE_TOKEN' $Token }

# Indispensable : l'installation arrête le processus (code 75), WinSW doit le relancer.
if (-not $x.service.onfailure) {
  $o = $x.CreateElement('onfailure'); $o.SetAttribute('action', 'restart'); $o.SetAttribute('delay', '5000')
  [void]$x.service.AppendChild($o)
}
$x.Save($Xml)
"Sauvegarde : $backup"
```

Contrôle (n'affiche que les lignes utiles, jamais le secret de session) :

```powershell
Select-String -LiteralPath $Xml -Pattern 'AD_UPDATE_PUBKEY|AD_UPDATE_REPO|onfailure' | ForEach-Object Line
```

Le XML contient désormais aussi le jeton GitHub éventuel : vérifier que ses droits NTFS sont limités à
SYSTEM et aux administrateurs.

```powershell
(Get-Acl -LiteralPath $Xml).Access | Format-Table IdentityReference, FileSystemRights -AutoSize
```

### 4b. Prise en compte et contrôle

```powershell
Restart-Service -Name $Svc -Force
Start-Sleep -Seconds 5
(Invoke-WebRequest 'http://127.0.0.1:5000/api/health' -UseBasicParsing).Content
```

Attendu : `"version":"1.5.0"`.

Accès sortant à GitHub depuis le serveur (dépôt privé : ajouter `-Headers @{ Authorization = "Bearer $Token" }`) :

```powershell
(Invoke-WebRequest 'https://api.github.com/repos/fred-selest/ad-web-rust/releases/latest' -UseBasicParsing -Headers @{ 'User-Agent' = 'ad-web-test' }).StatusCode
```

Attendu : `200`.

### 4c. Contrôle dans l'interface

`https://srvdc2022.selest.local:5443/update` (compte Admin) :
- Clé de signature : **configurée ✓** ;
- Dernière release : **v1.5.0 — à jour ✓** (pas de bouton de téléchargement : version égale, c'est voulu).

## Étape 5 — Publier la v1.5.1 de test

Sur une branche, ne changer **que** la version :

```bash
git checkout -b release/v1.5.1 main
```

Dans `Cargo.toml`, section `[workspace.package]` : `version = "1.5.1"`, puis :

```bash
cargo build -q
```

```bash
git commit -am "chore: version 1.5.1 (test de la mise à jour signée)"
```

```bash
git push -u origin release/v1.5.1
```

Ouvrir la PR, attendre la CI verte, fusionner, puis :

```bash
git checkout main && git pull
```

```bash
git tag v1.5.1
```

```bash
git push origin v1.5.1
```

Attendre le workflow **release** vert et vérifier les 3 fichiers de la release `v1.5.1`.

### 5b. Vérification indépendante de la signature (facultatif, recommandé)

Sur le poste du technicien (Git Bash), dans un dossier vide, avec les deux fichiers de la release et
`ad-web-update-pub.pem` de Vaultwarden :

```bash
base64 -d ad-web-update.json.sig > sig.bin
```

```bash
openssl pkeyutl -verify -pubin -inkey ad-web-update-pub.pem -rawin -in ad-web-update.json -sigfile sig.bin
```

Attendu : `Signature Verified Successfully`.

## Étape 6 — Installer la v1.5.1 depuis l'interface

1. `/update?refresh=1` : **v1.5.1 — nouvelle version disponible**, bouton « Télécharger et vérifier ».
2. Cliquer **Télécharger et vérifier**. Attendu : carte « Prête à installer : 1.5.1 » avec le SHA-256,
   identique à celui affiché dans le log du workflow.
3. Cocher **confirmer** puis **Installer et redémarrer**. Page « Redémarrage en cours ».
4. Après ~15 s :

   ```powershell
   (Invoke-WebRequest 'http://127.0.0.1:5000/api/health' -UseBasicParsing).Content
   ```

   Attendu : `"version":"1.5.1"`. Puis `/update` : « Dernier résultat : Mise à jour 1.5.0 → 1.5.1 installée et démarrée. »
5. Sur le serveur : `ad-web.exe` (1.5.1) et `ad-web.exe.old` (1.5.0) présents.

   ```powershell
   Get-Item "$Dir\ad-web.exe", "$Dir\ad-web.exe.old" | Select-Object Name, Length, LastWriteTime
   ```

6. Journal d'audit (`/audit`, filtre `update`) : `update_download_attempt/ok`, `update_apply_attempt/ok`, `update_applied`.

## Étape 7 — Tester le retour arrière

1. `/update` › carte « Retour arrière » › cocher **confirmer** › **Revenir à la version précédente**.
2. Après ~15 s : `/api/health` = **1.5.0**, et `/update` indique « Retour à la version précédente effectué ».
3. Fichiers : `ad-web.exe` = 1.5.0, `ad-web.exe.failed` = 1.5.1.
4. Réinstaller la 1.5.1 (étape 6, points 1 à 4) pour finir dans l'état cible.

## Étape 8 — Si quelque chose se passe mal

| Situation | Action |
|---|---|
| Bouton de téléchargement absent | Lire le message de la carte « Release GitHub » (clé, fichiers manquants, accès GitHub) et le tableau Dépannage de `docs/mise-a-jour.md`. |
| « signature du manifeste INVALIDE » | La clé publique du serveur ne correspond pas au secret GitHub : refaire le contrôle de l'étape 3. Rien n'a été installé. |
| Auto-test échoué | Rien n'a été remplacé. Le message contient la sortie de `ad-web.exe self-test` (souvent la configuration). |
| Service arrêté après l'installation | `onfailure` absent ou ignoré : `Start-Service ADWebInterface`. |
| Service qui ne démarre plus | Retour manuel, ci-dessous. |

Retour manuel (aucune dépendance à l'interface) :

```powershell
Stop-Service -Name $Svc -Force
Rename-Item -LiteralPath "$Dir\ad-web.exe" -NewName 'ad-web.exe.failed-manual'
Rename-Item -LiteralPath "$Dir\ad-web.exe.old" -NewName 'ad-web.exe'
Start-Service -Name $Svc
(Invoke-WebRequest 'http://127.0.0.1:5000/api/health' -UseBasicParsing).Content
```

En dernier recours : la sauvegarde de l'exécutable 1.5.0 faite lors du déploiement manuel, et la sauvegarde
du XML de l'étape 4a.

## Compte rendu attendu

- [ ] Release v1.5.0 publiée, clé publique du log = clé de Vaultwarden
- [ ] srvdc2022 : `/update` « configurée ✓ » et « à jour ✓ » en 1.5.0
- [ ] v1.5.1 publiée, signature vérifiée hors serveur (5b)
- [ ] Installation 1.5.1 par l'interface, `/api/health` = 1.5.1, audit complet
- [ ] Retour arrière vers 1.5.0, puis réinstallation 1.5.1
- [ ] Durée de coupure observée : ___ s
