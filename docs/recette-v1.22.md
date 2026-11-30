# Recette sur srvdc2022 — v1.19 à v1.22

Objectif : installer la dernière release signée sur **srvdc2022** et vérifier sur l'AD réel chaque fonction livrée
depuis la v1.19.0. Ces fonctions ont été testées uniquement sur l'annuaire de démonstration : cette recette est la
première vérification réelle.

Durée : environ 45 min. Coupure du service : environ 30 s pendant l'installation.

```powershell
$Svc  = 'ADWebInterface'
$Dir  = 'C:\AD-WebInterface'
$Url  = 'https://srvdc2022.selest.local'   # adresse habituelle d'AD Web
```

Notation : ✅ = conforme, ❌ = écart (noter le message exact et la capture), ⏭️ = non testable (dire pourquoi).

---

## 0. Avant de commencer

| Vérification | Commande ou action | Attendu |
|---|---|---|
| Version installée | Pied de page d'AD Web ou `/update` | v1.18.0 ou plus récente |
| Service démarré | `Get-Service $Svc` | `Running` |
| Compte de test | Un compte **Admin** (Admins du domaine) et un compte **ordinaire** (sans groupe d'administration) | Les deux peuvent se connecter |

---

## 1. Installation par la mise à jour intégrée

1. Connecté en Admin, ouvrir `/update`, cliquer « Rechercher ».
2. La dernière version (v1.22.0 si la PR #22 est fusionnée, sinon v1.21.0) apparaît avec « Signature vérifiée ».
3. Cliquer « Télécharger » : la **barre de progression** avance (release, signature, binaire, SHA-256, prêt).
4. Cliquer « Installer » : la page de redémarrage s'affiche, puis AD Web revient seul en 20 à 45 s.
5. `/update` affiche la nouvelle version **confirmée** (contrôle de santé passé).

En cas d'échec : `/update` › « Revenir à la version précédente », puis relever le message dans `/logs` (étape 6).

| # | Point | Résultat |
|---|---|---|
| 1.1 | Barre de progression visible et cohérente | |
| 1.2 | Redémarrage automatique, nouvelle version confirmée | |

---

## 2. Domaines (v1.22.0)

Ouvrir `/domains`.

| # | Point | Comparer avec | Résultat |
|---|---|---|---|
| 2.1 | Domaine connecté : compte, rôle, serveur, « LDAPS » ou « StartTLS » | Configuration du service | |
| 2.2 | Forêt : domaines et niveaux fonctionnels | `Get-ADForest \| fl Domains,ForestMode` et `(Get-ADDomain).DomainMode` | |
| 2.3 | Approbations | `Get-ADTrust -Filter *` | |
| 2.4 | 5 rôles FSMO, titulaire et site, **aucun « non lu »** | `netdom query fsmo` | |
| 2.5 | Contrôleurs de domaine listés (et avertissement s'il n'y en a qu'un) | `Get-ADDomainController -Filter * \| ft Name,OperatingSystem` | |

---

## 3. Rôles configurables (v1.21.0)

1. En Admin, ouvrir `/settings/roles` : la matrice « Ce que permet chaque rôle » s'affiche.
2. Créer un groupe de test (ex. `AD Web Support`), y mettre **directement** le compte ordinaire.
3. Saisir `AD Web Support` dans « Rôle Opérateur », enregistrer.
4. Se déconnecter du compte ordinaire puis se reconnecter : le rôle affiché en haut de page est **Opérateur**.
5. Retirer le groupe du réglage, enregistrer, se reconnecter : le compte redevient **Lecture seule**.

| # | Point | Résultat |
|---|---|---|
| 3.1 | Matrice affichée, page refusée au compte ordinaire (403) | |
| 3.2 | Rôle Opérateur obtenu à la reconnexion | |
| 3.3 | Retour à Lecture seule après retrait | |
| 3.4 | `/audit` contient `roles_save_ok` avec l'avant/après | |

---

## 4. Journal du service, GPO, mots de passe (v1.20.0)

### 4a. Journal du service

| # | Point | Résultat |
|---|---|---|
| 4.1 | `/logs` s'ouvre en Admin ; « Tout » montre le démarrage du service | |
| 4.2 | `/diagnostic` affiche « Journal du service : n erreur(s) » | |

### 4b. Sauvegarde des GPO

Aucun réglage : depuis la v1.28.0, AD Web trouve seul le dossier SYSVOL du contrôleur de domaine (`/diagnostic`
affiche « SYSVOL … (détecté) »). `AD_SYSVOL_ROOT` ne sert plus qu'à forcer un autre chemin.

| # | Point | Comparer avec | Résultat |
|---|---|---|---|
| 4.3 | `/diagnostic` : « SYSVOL (sauvegarde des GPO) » en OK | `Test-Path C:\Windows\SYSVOL\domain\Policies` | |
| 4.4 | Fiche d'une GPO › « Sauvegarder maintenant » → `/gpo/backups` | `Get-ChildItem <AD_DATA_DIR>\gpo-backups` | |
| 4.5 | Le nombre de fichiers correspond au dossier source | `(Get-ChildItem -Recurse C:\Windows\SYSVOL\domain\Policies\{GUID} -File).Count` | |
| 4.6 | « Sauvegarder toutes les stratégies » : aucune erreur (ou cause affichée) | | |
| 4.7 | Suppression d'une sauvegarde (avec confirmation) | | |

### 4c. Générateur de mots de passe

| # | Point | Résultat |
|---|---|---|
| 4.8 | `/tools/password?len=16` : 5 mots de passe générés | |
| 4.9 | Test d'un mot de passe faible (ex. `Selest2024!`) : « faible », points faibles listés | |
| 4.10 | La conformité affichée correspond à la stratégie du domaine | `Get-ADDefaultDomainPasswordPolicy` | |
| 4.11 | Le mot de passe testé n'apparaît ni dans la page ni dans `/audit` | |

---

## 5. Stratégies appliquées (v1.19.0)

Choisir un utilisateur et un poste réels situés dans des OU qui ont des GPO liées.

| # | Point | Comparer avec | Résultat |
|---|---|---|---|
| 5.1 | Fiche utilisateur › « Voir les stratégies appliquées » | `gpresult /r /scope user /user <identifiant>` (sur un poste où il est connecté) | |
| 5.2 | Ordinateurs › « GPO appliquées » d'un poste | `gpresult /r /scope computer` sur ce poste | |
| 5.3 | Une OU qui bloque l'héritage : liens écartés expliqués | GPMC › onglet « Héritage de stratégie de groupe » de l'OU | |
| 5.4 | Une GPO filtrée par groupe : badge « filtrage de sécurité » | GPMC › « Filtrage de sécurité » | |

Écarts attendus et normaux : GPO liées à un **site**, filtres WMI et filtrage de sécurité ne sont pas évalués
(la page le signale). Tout autre écart avec `gpresult` est à remonter.

---

## 6. Si un point échoue

1. Noter le numéro du point, le message affiché et l'heure.
2. Relever `/logs?level=warn` et les lignes correspondantes de `/audit`.
3. Si le service ne répond plus : `/update` › retour arrière, ou en dernier recours restaurer `ad-web.exe.old` :

```powershell
Stop-Service $Svc
Copy-Item "$Dir\ad-web.exe.old" "$Dir\ad-web.exe" -Force
Start-Service $Svc
```
