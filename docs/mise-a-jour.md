# Mise à jour signée d'AD Web Rust

Première mise en service pas à pas : `docs/procedure-test-v1.5.1.md`.

La page **Configuration › Mise à jour** (`/update`, rôle Admin) installe une nouvelle version publiée
sur GitHub. Seul un binaire **signé par la clé de release** est installé.

## Chaîne de confiance

1. Un tag `vX.Y.Z` (identique à la version du `Cargo.toml`) déclenche `.github/workflows/release.yml`.
2. Le workflow teste et compile `ad-web.exe` **depuis Linux** (cible `x86_64-pc-windows-gnu`, MinGW), vérifie `ad-web.exe self-test`
   sur une machine Windows (environ 1 minute), puis publie :
   - `ad-web.exe` ;
   - `ad-web-update.json` : version, cible (`windows-x86_64`), SHA-256 et taille du binaire ;
   - `ad-web-update.json.sig` : signature Ed25519 (base64) du manifeste, faite avec le secret `UPDATE_SIGNING_KEY`.
3. Le serveur :
   - vérifie la signature avec `AD_UPDATE_PUBKEY` (refus si absente ou invalide) ;
   - refuse une version inférieure ou égale à la version installée, ou une autre cible ;
   - télécharge le binaire et vérifie taille + SHA-256, puis le range dans `data/updates/staged/` ;
   - à l'installation : revérifie l'empreinte, lance `nouveau-binaire self-test` (configuration réelle du service),
     renomme l'exécutable courant en `ad-web.exe.old`, copie le nouveau, puis quitte avec le code 75 ;
   - WinSW (`<onfailure action="restart"/>`) relance le service ; au démarrage, la version obtenue est comparée à la
     version attendue et le résultat est journalisé (`update_applied` ou `update_unexpected_version`).
4. **Confirmation par contrôle de santé** (45 s après le démarrage) : `/api/health` en HTTP local doit répondre
   `healthy` avec la nouvelle version, et le port HTTPS doit écouter s'il est configuré. Succès : installation
   confirmée (`update_applied`). Échec : **retour automatique** à `ad-web.exe.old` puis redémarrage
   (`update_auto_rollback`).
5. **Boucle de plantage** : chaque démarrage non confirmé est compté ; au-delà de 3, la version précédente est
   remise automatiquement avant même d'ouvrir les ports. Sans `.old` disponible, aucun redémarrage en boucle :
   la page `/update` demande une intervention manuelle.
6. **Retour arrière manuel** : bouton « Revenir à la version précédente » (l'actuel devient `ad-web.exe.failed`,
   `ad-web.exe.old` reprend sa place, redémarrage).
7. **Notification** : les releases sont relues toutes les 6 h (`AD_UPDATE_CHECK_HOURS`, 0 = jamais). Une nouvelle
   version affiche un bandeau sur le tableau de bord des Admin et laisse une trace `update_available` (une fois
   par version). La page `/update` liste les notes de **toutes** les versions publiées depuis celle installée.

Toutes les étapes sont dans le journal d'audit (`update_download_*`, `update_apply_*`, `update_rollback_*`).
Le jeton GitHub n'est envoyé qu'à `api.github.com`.

## Mise en place (une seule fois)

### 1. Générer la clé de signature (poste du mainteneur, OpenSSL 3)

```bash
openssl genpkey -algorithm ed25519 -out ad-web-update-key.pem
openssl pkey -in ad-web-update-key.pem -pubout -outform DER | tail -c 32 | base64
```

La seconde commande affiche la **clé publique** (44 caractères base64) à mettre sur les serveurs.
Sous Windows, OpenSSL est fourni avec Git for Windows (Git Bash).

Ranger `ad-web-update-key.pem` dans Vaultwarden, puis supprimer le fichier local.

### 2. Secret GitHub

Dépôt › Settings › Secrets and variables › Actions › **New repository secret** :
`UPDATE_SIGNING_KEY` = contenu complet du fichier PEM (lignes `-----BEGIN PRIVATE KEY-----` comprises).

### 3. Serveur

Relancer l'installation avec la clé publique (ajoute aussi `onfailure restart` à un XML WinSW existant) :

```powershell
.\install.ps1 -UpdatePublicKey 'kt9G…YYm8='
```

ou ajouter à la main dans le XML WinSW :

```xml
<env name="AD_UPDATE_PUBKEY" value="…clé publique base64…" />
<onfailure action="restart" delay="5000" />
```

Variables facultatives : `AD_UPDATE_CHECK_HOURS` (défaut 6), `AD_UPDATE_REPO` (défaut `fred-selest/ad-web-rust`), `AD_UPDATE_TOKEN`
(jeton GitHub en lecture seule, **obligatoire si le dépôt est privé** ; à ranger dans Vaultwarden).

Accès sortant HTTPS requis depuis le serveur : `api.github.com` et l'hôte de téléchargement des fichiers
de release GitHub (`objects.githubusercontent.com` / `release-assets.githubusercontent.com`).

## Changer de clé de signature (rotation)

1. Générer la nouvelle paire (étape 1) et la ranger dans Vaultwarden.
2. Sur **chaque serveur** : `AD_UPDATE_PUBKEY` = `ancienne,nouvelle` (séparées par une virgule), redémarrer le service.
3. Remplacer le secret `UPDATE_SIGNING_KEY` par la nouvelle clé privée ; les releases suivantes sont signées avec elle.
4. Quand tous les serveurs ont installé une release signée par la nouvelle clé : retirer l'ancienne de `AD_UPDATE_PUBKEY`.

En cas de fuite de la clé privée : retirer immédiatement l'ancienne clé de `AD_UPDATE_PUBKEY` sur tous les serveurs.

## Publier une version

Monter la version (`[workspace.package] version` du `Cargo.toml`) dans une PR, puis la fusionner dans `main`.
Le workflow `release` voit qu'aucune release `vX.Y.Z` n'existe pour cette version : il compile, teste, signe,
puis **crée lui-même le tag** sur le commit compilé et publie la release. Aucun tag à pousser à la main.

Autres déclenchements, équivalents :
- pousser un tag `vX.Y.Z` (il doit correspondre au `Cargo.toml`) ;
- onglet Actions › release › **Run workflow** sur `main` (utile si une publication a échoué, par exemple secret absent).

Garde-fous : une version déjà publiée n'est jamais republiée ; un tag existant sur un autre commit que celui
compilé bloque la publication (message explicite) ; deux fusions rapprochées sont traitées l'une après l'autre.

## Dépannage

| Symptôme | Cause probable |
|---|---|
| « AD_UPDATE_PUBKEY non configurée » | Variable absente du XML WinSW : consultation seule. |
| « signature du manifeste INVALIDE » | Clé publique du serveur différente de la clé de release, ou fichier modifié. |
| « introuvable (dépôt privé…) » | Dépôt privé sans `AD_UPDATE_TOKEN`, ou aucune release publiée. |
| Workflow release : « le tag vX existe déjà sur … » | Tag posé sur un autre commit sans release : relancer le workflow sur ce tag, ou monter la version. |
| Service arrêté après « Installer » | XML WinSW sans `<onfailure action="restart"/>` : `Start-Service ADWebInterface`. |
| « version X attendue, Y en service » | Le binaire copié n'est pas celui annoncé : utiliser le retour arrière. |
| « Retour automatique effectué » | La nouvelle version n'a pas passé le contrôle de santé : cause dans le journal d'audit (`update_auto_rollback`) et le journal WinSW. |
| « Intervention manuelle requise » | Contrôle de santé raté et aucune version `.old` : remettre l'exécutable sauvegardé à la main. |

## Coût GitHub Actions (dépôt privé, offre gratuite)

Le quota gratuit est de 2 000 minutes par mois. Une minute de machine Windows en coûte deux, et GitHub arrondit
chaque job à la minute supérieure. Pour rester dans le quota sans rien payer :

- la CI des PR n'utilise que Linux : tests, puis compilation de l'exécutable Windows par MinGW ;
- une nouvelle poussée sur une PR annule la CI précédente ;
- la publication compile sous Linux et n'utilise Windows que pour l'auto-test, soit environ 1 minute comptée 2.

Si le quota est épuisé, GitHub refuse de lancer les jobs (« recent account payments have failed or your spending
limit needs to be increased ») jusqu'au mois suivant. Pour continuer sans payer : un *runner auto-hébergé*
(machine du réseau, minutes non décomptées) ou un dépôt public (minutes illimitées).
