# Plan de portage Rust — phases

## Phase 1 (livrée, v0.1.0)

Socle compilable et testé : noyau indépendant du transport (`ad-core`), serveur HTTP (`ad-web`),
abstraction `Directory` avec backend LDAP réel et backend de démonstration, sessions, CSRF, audit,
recherche multi-domaines, départ de collaborateur, sécurité et Microsoft 365 (lecture Graph).

## Phase 2 (livrée, v0.6.0)

Durcissement complet : throttling avant bind LDAP, confinement des DN, RBAC par permission,
CSRF lié au navigateur, audit fail-closed avec IP et résultat, sessions 30 min + plafond 8 h,
LDAPS obligatoire avec certificat AC signé (`srvdc2022.selest.local:636`), cookie `Secure` par défaut.
Mise en production sur `srvdc2022.selest.local:5000` le 27/11/2026 (service WinSW conservé, backups et
rollback testés). Fonctions portées et validées en navigateur : OU, GPO (liste + détail), comptes
verrouillés, LAPS, corbeille avec restauration, partages, rapports, création/édition/reset de compte,
départ avec rapport et annulation, membres de groupes, M365, alertes et BitLocker en lecture seule.

## Phase 3 (livrée, v1.0.0)

1. F9 — inventaire des partages publiés dans l'annuaire (`objectClass=volume`), distinct des partages de l'hôte.
2. MFA TOTP — enrôlement et vérification, avec `AD_MFA_REQUIRED` défaut false pour ne pas verrouiller l'admin.
3. HTTPS natif : port 5443, certificat AD CS, `AD_INSECURE_COOKIE` retiré, cookie `Secure`, HTTP 5000 redirigé sauf `/api/health`.
4. Industrialisation : `install/install.ps1` automatise CSR, AC, LAPS, service, pare-feu et contrôle de santé.
5. Interface : assistant HTTPS 3 clics, refonte visuelle complète, LAPS norme, API forêt/M365/audit CSV.

## Phase 4 (v1.1.0) — rattrapage de parité avec l'interface Python

Portées depuis `fred-selest/microsoft-active-directory` :

1. Groupes : fiche `/groups/detail` (membres, ajout par identifiant ou DN, retrait), création, suppression (Admin).
2. Utilisateurs : déplacement vers une OU, suppression (Admin, confirmation, garde-fous de cible).
3. Ordinateurs : activation/désactivation, déplacement, suppression (Admin) ; contrôleurs de domaine toujours refusés.
4. OU : création et suppression d'une OU vide (Admin) ; `OU=Domain Controllers` et objets critiques refusés.
5. Comptes verrouillés : « Tout déverrouiller ».
6. Stratégie de mot de passe `/password-policy` : stratégie du domaine, PSO lisibles, constats.
7. Correctif sécurité : `/groups/add` et `/groups/remove` contrôlent désormais le groupe cible
   (`check_group_target`). Avant, un Operator pouvait ajouter un compte à un groupe privilégié.

## Phase 5 (v1.2.0) — lot 2 de parité

1. Audit des mots de passe `/password-audit` (Admin) : 16 contrôles LDAP en lecture seule (mot de passe non requis,
   chiffrement réversible, Kerberoasting, AS-REP roasting, délégation sans contrainte, DES, ancienneté, krbtgt,
   Protected Users, Schema/Enterprise Admins), note, historique par domaine, comparaison avec l'audit précédent
   (comptes apparus/corrigés), export CSV/JSON.
2. Modèles de création `/templates` : OU, service, fonction, description, groupes ; utilisables à la création
   de compte. Les groupes sont contrôlés avant création (un groupe privilégié bloque tout pour un Operator).
3. Réinitialisation de mot de passe : saisie ou génération (affichée une seule fois, jamais journalisée),
   option « changer à la prochaine connexion ».
4. Groupes : description modifiable, « membre de » et groupes imbriqués sur la fiche. OU : description modifiable.
5. Export CSV des alertes de comptes (désactivés, verrouillés, expirations proches).
6. Correctifs : validation du changement de son propre mot de passe (arguments inversés) ; constat
   « mot de passe non expirable » de la page Sécurité (bit 65536 au lieu de 524288) ; création de compte
   passée par `validate_new_user`.

## Phase 6 (v1.3.0) — journal des changements

Porté de `core/domain_history.py` + `routes/history/` :

1. Photos du domaine (`/history`, Admin) : comptes (état, UPN, mail, adminCount, « n'expire jamais »), groupes et membres,
   ordinateurs, OU (gPLink, blocage d'héritage), GPO (versions, état). Objets suivis par `objectGUID` : un compte
   déplacé n'apparaît pas comme supprimé puis recréé. 90 photos conservées par domaine, JSON 0600 dans `data/snapshots/`.
2. Photo automatique à la première visite du jour d'un Admin (`AD_HISTORY_AUTO`, défaut true) et photo manuelle.
   Pas de photo nocturne : le portage ne conserve aucun mot de passe de compte de service.
3. Comparaison de deux photos (`/history/diff`) : événements classés par gravité (ajout à un groupe privilégié =
   critique), photos incomplètes signalées.
4. Annulation (`/history/revert`, Admin) : retrait/remise d'un membre, réactivation/désactivation d'un compte,
   liens de GPO et héritage d'une OU. L'opération est recalculée côté serveur depuis les photos (le navigateur
   n'envoie que l'identifiant), les DN sont revalidés contre le domaine, le garde-fou de groupe s'applique,
   une annulation ne peut être faite qu'une fois et chaque étape est journalisée.

Différences avec le Python : pas de suivi des droits NTFS des partages (pas d'accès SMB), pas d'alerte mail
(pas de SMTP), restauration de GPO et état des GPO non annulables (renvoi vers GPMC).

## Phase 7 (v1.4.0) — mise à jour signée et CI

1. Page `/update` (Admin) : dernière release GitHub, téléchargement, vérification (signature Ed25519 du manifeste
   avec `AD_UPDATE_PUBKEY`, SHA-256, taille, cible, version strictement supérieure), auto-test du nouveau binaire
   (`ad-web self-test`), remplacement avec conservation de `.old`, redémarrage via WinSW, retour arrière.
   Sans clé publique : consultation seule. Procédure complète : `docs/mise-a-jour.md`.
2. Workflows GitHub : `ci.yml` (tests Linux + build Windows sur chaque PR) et `release.yml` (tag `vX.Y.Z` →
   binaire Windows, manifeste signé, release).
3. `install.ps1 -UpdatePublicKey` : écrit `AD_UPDATE_PUBKEY` et ajoute `onfailure restart` à un XML existant.

L'ancien updater Python téléchargeait le zip de la branche sans vérification d'intégrité ni signature ; il n'est
pas repris tel quel.

## Phase 8 (v1.5.0) — GPO en écriture

Porté de `core/gpo.py` (`change_link`, `set_status`, `set_block_inheritance`), permission `ManageGpo` (Admin) :

1. Liens sur le domaine ou une OU, depuis la fiche GPO : lier (priorité 1), délier (confirmation), activer/désactiver,
   imposer ou non, monter/descendre la priorité.
2. Écriture conditionnelle de `gPLink` (suppression de l'ancienne valeur + ajout de la nouvelle dans la même opération
   LDAP) : si les liens ont changé depuis la lecture (GPMC…), l'écriture échoue au lieu d'écraser.
3. État de la GPO (`flags` 0 à 3) et blocage de l'héritage par OU (page OU).
4. Chaque action est journalisée ; le journal des changements la détecte et sait l'annuler.

Non repris : sauvegarde/restauration des GPO (contenu SYSVOL via PowerShell `Backup-GPO`) — renvoi vers GPMC.

## Phase 9 (v1.6.0) — mise à jour plus sûre

1. Confirmation par contrôle de santé 45 s après le démarrage (HTTP `/api/health` avec la bonne version, écoute HTTPS) ;
   échec = retour automatique à la version précédente.
2. Compteur de démarrages non confirmés : au-delà de 3 (boucle de plantage), retour automatique avant l'ouverture des ports.
3. Vérification périodique des releases (`AD_UPDATE_CHECK_HOURS`, défaut 6 h), bandeau Admin sur le tableau de bord,
   trace `update_available` une fois par version.
4. Notes de toutes les versions intermédiaires ; brouillons et pré-versions ignorés.
5. Rotation de clé : plusieurs clés publiques dans `AD_UPDATE_PUBKEY`.
6. Page de redémarrage qui revient seule sur `/update` (meta refresh, sans script).

## Phase 10 (v1.7.0) — diagnostic et favoris

1. `/diagnostic` (Admin, lecture seule) : service (version, durée de fonctionnement, sessions), annuaire (connexion,
   TLS, temps de réponse, AC interne), HTTPS (écoute, certificat : SAN et jours avant expiration, clé, redirection,
   cookie), sécurité (avertissements LDAP, MFA, sessions, verrouillage), données (écriture, journal d'audit, photos,
   dernier audit des mots de passe), mise à jour (clé, vérification, opération en cours, version précédente),
   tâches de fond. Aucun secret affiché.
2. Favoris personnels (comptes et groupes) : bouton ☆/★ sur les fiches, liste sur le tableau de bord, 50 par
   utilisateur et par domaine, ouverts à tous les rôles (aucune écriture dans l'annuaire).

Non repris : clés API du Python. Sans session, l'application n'a pas de connexion à l'annuaire ; il faudrait un
compte de service dont le mot de passe serait stocké, ce que le portage refuse.

## Phase 11 (v1.8.0) — refonte de la présentation et rapports de comptes

1. Mise en page : barre latérale par sections (Pilotage, Annuaire, Comptes, Partages & M365, Sécurité, Administration)
   filtrée par rôle, barre du haut (recherche rapide, domaine actif, rôle, compte, thème Auto/clair/sombre,
   déconnexion), menu repliable sur mobile (sans script), écran de connexion dédié.
2. Messages de confirmation après chaque action (« Compte désactivé. », « Membre ajouté au groupe. »…), déduits
   des événements de succès du journal d'audit, affichés une seule fois.
3. Tableau de bord : 8 tuiles cliquables (comptes, désactivés, verrouillés, expirants, inactifs, groupes et groupes
   vides, ordinateurs et inactifs, OU), répartition des comptes et jauge de sécurité en SVG (compatibles CSP),
   actions requises, favoris, activité récente, accès rapides ; statistiques en cache 5 min par domaine.
4. Rapports de comptes `/reports/accounts` (portés de « Expirations » et des statistiques Python) : expirants,
   inactifs, jamais connectés, mot de passe permanent, privilégiés, désactivés, verrouillés, ordinateurs inactifs ;
   export CSV.
5. Correctifs d'affichage sur AD réel : dates de dernière connexion en FILETIME brut, colonne Groupes en DN complets.

## Phase 12 (v1.8.0, suite) — audit de sécurité complet, progression de la mise à jour, publications rapides

1. `/security` : audit de sécurité complet (porté et enrichi de `core/security_audit.py`), 20 contrôles en lecture
   LDAP, groupes sensibles identifiés par RID (indépendant de la langue) : membres effectifs de Domain Admins,
   Schema/Enterprise Admins et groupes opérateurs peuplés, Protected Users vide, adminCount orphelins, délégation
   sans contrainte, pré-authentification désactivée, DES seul, Kerberoasting de comptes privilégiés, krbtgt ancien,
   mot de passe non requis, chiffrement réversible, mot de passe permanent (privilégiés et autres), stratégie faible,
   comptes inactifs / jamais utilisés / sans manager, compte Invité activé, groupes de sécurité vides, postes
   inactifs, systèmes obsolètes, postes sans LAPS, quota de jonction des machines. Note sur 100 (reprise par le
   tableau de bord), cache 5 min, contrôles en échec affichés « non vérifié » (jamais conformes).
2. Corrections en un clic (Admin) : retrait de drapeaux userAccountControl, désactivation de comptes et de postes,
   suppression de groupes vides, quota à 0 ; par objet ou pour tout le constat (confirmation). Le constat est
   recalculé au moment du clic et l'objet doit encore y figurer ; contrôleurs de domaine et groupes privilégiés
   toujours refusés ; chaque objet journalisé.
3. Mise à jour : téléchargement en tâche de fond avec barre de progression réelle (octets, étapes), page
   rafraîchie sans script, suivi du contrôle de santé, page de redémarrage animée.
4. Publications GitHub : une seule compilation Windows avec cache partagé avec la CI, tests Linux en parallèle
   (environ 10 min → quelques minutes avec cache).

## v1.28.0 — SYSVOL automatique, départ avec licences, groupes d'un collègue

1. SYSVOL du contrôleur détecté automatiquement (registre Netlogon, puis `%SystemRoot%\SYSVOL\domain` et
   `…\sysvol\<domaine>`) : plus de réglage à faire ; `AD_SYSVOL_ROOT` ne sert qu'à forcer un chemin. `/diagnostic`
   indique le chemin détecté.
2. Départ d'un collaborateur : option (cochée par défaut) « Libérer ses licences Microsoft 365 », retirées en une
   fois après les étapes AD, inscrites au rapport de départ et journalisées (non rétablies par l'annulation).
3. Mêmes groupes qu'un collègue : sur la fiche (« Copier ses groupes ») et à la création d'un compte ; les groupes
   d'administration sont ignorés pour un Opérateur et signalés dans le journal.

## v1.27.0 — licences, synchronisation, stratégie de mot de passe, groupes, partages, API

1. Stratégie de mot de passe modifiable (Admin) : « Default Domain Policy » sauvegardée puis modifiée (`GptTmpl.inf`
   en UTF-16 conservé, version GPT.INI + AD incrémentée), attributs du domaine écrits pour un effet immédiat.
2. Synchronisation Entra Connect à la demande (`Start-ADSyncSyncCycle` Delta ; complète réservée à l'Admin).
3. Erreurs de synchronisation : conflits signalés par Microsoft 365 (`onPremisesProvisioningErrors`) avec le compte
   qui détient déjà la valeur, correction directe dans l'AD (e-mail ou UPN) puis synchronisation relancée ;
   historique des exécutions Entra Connect s'il est lisible sur ce serveur.
4. Page d'une licence (clic sur la licence) : titulaires, comptes bloqués qui la gaspillent, retrait, attribution.
5. Licence choisie à la création d'un compte : mise en attente, synchronisation lancée, attribution automatique dès
   l'arrivée du compte dans Microsoft 365 (tâche de fond, 24 h au plus).
6. Ajout d'un compte à plusieurs groupes depuis sa fiche (un groupe privilégié refuse l'ensemble pour un Opérateur).
7. Partages du domaine : partages de chaque serveur (`net view`, en parallèle, 8 s par serveur), partages
   d'administration masqués par défaut, en plus des partages publiés dans l'annuaire.
8. API : `POST /api/v1/login` (compte AD, double authentification) → jeton `Authorization: Bearer` + jeton CSRF ;
   toutes les pages et actions utilisables par script ; nouvelles routes JSON (licences, erreurs de synchronisation,
   stratégie de mot de passe) ; documentation `/api-docs` (page et JSON) et `docs/api.md`.

## v1.26.0 — page Microsoft 365 corrigée sur un tenant réel

1. Licences : noms commerciaux (variantes européennes « sans Teams » comprises), référence technique en sous-titre,
   stock épuisé signalé.
2. Permission d'attribution des licences lue dans le jeton (revendication `roles`) : « autorisée » ou « non
   autorisée » avec la marche à suivre, au lieu d'un rappel permanent.
3. Comptes Microsoft 365 classés : boîtes partagées probables (sans licence, connexion bloquée, avec adresse),
   comptes actifs sans licence (nouvelle carte), invités exclus de toutes les listes.
4. Rapprochement AD / Microsoft 365 sur l'UPN AD enregistré par la synchronisation (`onPremisesUserPrincipalName`) :
   un compte dont l'UPN diffère (suffixe `.local`, `.onmicrosoft.com`) n'apparaît plus des deux côtés ; listes
   repliables. Fiche utilisateur : compte Microsoft 365 retrouvé aussi par UPN AD ou identifiant AD synchronisés.

## CI gratuite (v1.25.0)

- CI des PR et publication compilées sous Linux, l'exécutable Windows par MinGW (`x86_64-pc-windows-gnu`) :
  plus de compilation sur machine Windows, comptée double dans le quota GitHub. Seul l'auto-test du binaire
  publié tourne sous Windows (environ 1 minute). CI annulée à chaque nouvelle poussée ; plus de CI sur `main`
  (la publication refait les tests). Binaire sans symboles (`strip`), environ 19 Mo.

## v1.25.0 — renommer un utilisateur

1. Carte « Renommer » sur la fiche (Operator) : prénom, nom, nom affiché (règle de nommage si vide) ; le nom de
   l'objet (CN) suit le nom affiché, dans la même OU. En option : nouvel identifiant de connexion
   (sAMAccountName + UPN, proposé par la règle de nommage) et nouvelle adresse e-mail. Unicité de l'identifiant
   et de l'UPN vérifiée avant toute écriture ; comptes privilégiés réservés à l'Admin ; journalisé avec l'ancien
   et le nouveau nom ; retour sur la fiche au nouveau DN.

## v1.24.0 — licences Microsoft 365 depuis la fiche utilisateur

1. Carte « Licences Microsoft 365 » sur la fiche utilisateur (Operator, nouveau droit `ManageLicenses`) : compte
   Microsoft 365 retrouvé par l'UPN lu dans l'AD (jamais transmis par le navigateur), licences attribuées avec
   bouton « Retirer » (confirmation), ajout d'une licence avec le nombre disponible (licences épuisées
   désactivées), alerte si le pays d'utilisation manque. Chaque modification relue côté serveur (licence du
   tenant, déjà attribuée ou non, stock) puis journalisée (`license_add` / `license_remove`).
2. Application Entra : permission `LicenseAssignment.ReadWrite.All` ajoutée (licences seulement, pas les comptes).
   Installations existantes : « Renouveler le secret » sur la page Microsoft 365 ajoute la permission.
   Erreurs Microsoft expliquées (permission manquante, pays d'utilisation, stock épuisé).

## v1.23.0 — fiche utilisateur détaillée

1. Fiche utilisateur (portée de `/users/<dn>/overview`) : organisation (service, fonction, société, responsable
   cliquable, téléphones, bureau, matricule, description), compte et mot de passe (identifiant de connexion,
   création, modification, dernier changement ou « à changer », expiration calculée par AD
   `msDS-UserPasswordExpiryTimeComputed` avec alerte à 14 jours, expiration du compte, nombre de connexions,
   échecs de mot de passe), profil Windows (dossier de base, script, profil itinérant). Lecture facultative :
   une erreur n'empêche pas l'affichage du compte.

## v1.22.0 — page Domaines complète

1. `/domains` (porté de la page « Domaines » Python : forêt, approbations, contrôleurs) : domaines connectés avec
   compte, rôle, serveur et chiffrement ; pour le domaine actif, forêt (domaines, niveaux fonctionnels,
   approbations), titulaires des 5 rôles FSMO (avec conseil de transfert s'ils sont tous sur un seul contrôleur)
   et contrôleurs de domaine (alerte s'il n'y en a qu'un). Chaque lecture échoue seule, sans masquer les autres.
   Non repris : domaines mémorisés (le portage n'autorise que le contrôleur configuré).

## v1.21.0 — rôles configurables

1. `/settings/roles` (Admin, porté du mappage groupe → droits de `core/granular_permissions.py`) : groupes AD
   ajoutés aux rôles Opérateur et Admin (CN exact, appartenance directe, 30 au plus par rôle), enregistrés dans
   `data/roles.json` et appliqués aux connexions suivantes. Les groupes intégrés restent actifs : le réglage ne
   retire jamais de droit et ne peut pas verrouiller l'accès Admin ; un fichier illisible n'ajoute aucun droit.
   Matrice « ce que permet chaque rôle » ; chaque enregistrement journalisé avec l'avant/après.
   Non repris : permissions à la carte par groupe (57 permissions Python), au profit de trois rôles lisibles.

## v1.20.0 — journal du service, sauvegarde de toutes les GPO, outils de mot de passe

1. `/logs` (Admin, porté de `/errors` et `/logs`) : derniers messages du service (1 000, en mémoire) filtrables
   par niveau (erreurs, avertissements, tout), messages échappés et tronqués ; compteur repris dans `/diagnostic`.
2. « Sauvegarder toutes les stratégies » sur `/gpo/backups` (porté de `gpo.backup_all`) : une erreur sur une GPO
   n'arrête pas les autres ; chaque GPO journalisée, récapitulatif des échecs.
3. `/tools/password` (tous rôles, porté de `/admin/generate-password` et `/admin/check-password-strength`) :
   génération de 5 mots de passe (12 à 64 caractères, sans caractères ambigus) et test de robustesse comparé à la
   stratégie du domaine (longueur, complexité), mots de passe courants (variantes l33t comprises), identifiant ou
   domaine, suites de clavier, répétitions, années. Le mot de passe testé n'est ni journalisé ni réaffiché.

## v1.19.0 — stratégies appliquées et sauvegarde des GPO

1. `/gpo/resultant` (porté des vues « applied » / « scope » de `routes/gpo`) : GPO qui s'appliquent à un compte,
   un ordinateur ou une OU, avec leur priorité, calculées à partir des liens du domaine et des OU parentes
   (ordre de traitement Windows, blocage d'héritage, liens imposés, liens et parties désactivés, doublons, liens
   orphelins). Liens écartés expliqués. Non évalués et signalés : sites, filtrage de sécurité, WMI, loopback.
   Accès depuis la fiche utilisateur, la liste des ordinateurs et la page des OU.
2. Sauvegarde des GPO (Admin, journalisée) : bouton « Sauvegarder » sur la fiche d'une GPO, copie du dossier
   SYSVOL et des attributs (`gpo.json`) dans `data/gpo-backups`, liste et suppression sur `/gpo/backups`.
   Chemin source vérifié (dossier exact de la GPO dans ce domaine), liens symboliques ignorés, plafonds
   5 000 fichiers / 200 Mo. `AD_SYSVOL_ROOT` facultatif (SYSVOL local sur le contrôleur). Restauration manuelle
   documentée sur la page (pas d'écriture SYSVOL depuis le web).

## v1.18.0 — journal du relais

1. Page Sites locaux : « Dernières requêtes relayées » (100 au plus, tous sites, en mémoire) — date, site, IP
   du client, méthode et chemin (sans la chaîne de requête, qui peut porter des jetons), code de réponse
   (502/504 du relais compris), durée.

## v1.17.0 — alertes des sites locaux

1. Page **Alertes** (administrateurs) : carte « Sites locaux à traiter » — relais HTTPS arrêté, certificat non
   obtenu, en attente, expiré ou à moins de 30 jours, service interne injoignable (contrôle de 3 s en parallèle),
   dernière requête relayée en échec.
2. **Tableau de bord** : ligne « sites locaux : … » dans les actions à traiter (sans contrôle réseau, pour rester rapide).

## v1.16.0 — suivi des sites locaux

1. Colonne « Adresse interne » : contrôle de connexion au service interne à chaque affichage (en parallèle,
   3 s au plus) — « joignable » avec la durée, ou « injoignable » avec la raison.
2. Trafic relayé par site depuis le démarrage : nombre de requêtes, dernière requête, requêtes en échec
   (service interne injoignable, délai dépassé) et dernière erreur.
3. **Modifier** l'adresse interne d'un site sans le retirer : certificat et enregistrement DNS conservés,
   relais rechargé à chaud, audit `sites_edit`, avertissement si la nouvelle adresse ne répond pas.
4. Texte de « Libérer les ports » : mentionne le proxy KDC.

## v1.15.1 — proxy KDC

1. « Libérer les ports » arrête et désactive aussi le **proxy KDC** (`KPSSVC`) quand son adresse http.sys
   `https://+:443/kdcproxy/` tient le port 443 (constaté en production après l'arrêt de `TSGateway`).
2. `sites-ports.json` note désormais la liste des services arrêtés (`services`, avec leur type de démarrage) ;
   l'ancien champ `gateway_start` est repris. « Rendre les ports » relance chaque service.

## v1.15.0 — sites locaux : tout depuis AD Web

1. **Accorder le droit et réessayer** (sur un site refusé en 0x80094012) : AD Web ajoute « Lire » + « Inscrire »
   pour le compte de ce serveur (`SRVDC2022$`) dans la DACL du modèle WebServer (partition de configuration,
   contrôle LDAP SD_FLAGS = DACL seule, entrées ajoutées avant les entrées héritées), avec les identifiants de
   la session (Administrateurs de l'entreprise), puis redemande le certificat (3 essais). Audit `sites_grant_enroll`.
2. **Libérer les ports 443 et 80** quand le relais ne peut pas écouter : AD Web affiche qui les tient (liaisons
   IIS via `appcmd`, adresses http.sys, passerelle Bureau à distance), retire les liaisons IIS de ces ports puis,
   si le port reste pris, arrête et désactive `TSGateway`. Tout est noté dans `sites-ports.json`.
3. **Rendre les ports à IIS** : arrêt du relais, liaisons IIS remises, passerelle relancée avec son type de
   démarrage d'origine ; le relais reste arrêté (même après redémarrage) jusqu'à une nouvelle libération.
4. La redirection HTTP est retentée quand le port 80 se libère après coup.

## v1.14.0 — sites locaux (relais HTTPS)

1. Page **Sites locaux** (Administration, administrateurs) : publier `os.selest.local` → `http://192.0.2.7:8770/`.
   AD Web crée l'enregistrement A dans la zone DNS intégrée à l'AD (vers l'IPv4 du serveur, jamais d'écrasement :
   un nom déjà occupé par d'autres enregistrements est signalé et laissé intact), demande un certificat à l'AC du
   domaine (modèle WebServer, `certreq`) et relaie les requêtes reçues sur 443 vers l'adresse interne.
2. Relais : certificat choisi par SNI, en-têtes `X-Forwarded-*`, WebSocket, réécriture des `Location`, port 80
   redirigé vers HTTPS. Ports réglables par `AD_SITES_BIND_ADDR` / `AD_SITES_HTTP_ADDR` (`off` = désactivé).
   Un service interne en HTTPS est contacté sans vérification de son certificat.
3. Renouvellement automatique 30 jours avant l'expiration (contrôle toutes les 12 h) ; une demande en attente
   d'approbation est reprise. Les certificats des sites apparaissent sur la page Certificats.
4. Retirer un site supprime ses fichiers et l'enregistrement DNS s'il a été créé par AD Web et n'a pas changé.
   Audit `sites_add`, `sites_remove`, `sites_renew_ok` / `sites_renew_fail`. 50 sites au plus.
5. Prérequis : le compte du serveur (ou « Contrôleurs de domaine ») doit avoir « Lire » + « Inscrire » sur le
   modèle WebServer, sinon la demande échoue (0x80094012, message explicite sur la page).

## v1.13.0 — détection des services TLS

1. Page Certificats, bouton **Détecter les services** (administrateurs) : AD Web lit les noms DNS de l'annuaire
   (zones DNS intégrées à l'AD et `dNSHostName` des ordinateurs actifs, 300 noms au plus) et essaie les ports
   443, 444, 8443, 9443 et 636. Chaque service qui répond en TLS est ajouté avec le badge « détecté ».
2. 2 s au plus par essai, 96 essais en parallèle ; les cibles déjà suivies (dont le LDAPS du contrôleur) ne
   sont pas recontactées ; limite de 100 cibles respectée. Lancée à la demande seulement, avec les identifiants
   de la session ; audit `certs_discover` (noms examinés, cibles ajoutées).

## v1.12.0 — suivi des certificats, règle de nommage

1. Page **Certificats** (Administration, administrateurs) : certificat d'AD Web, LDAPS du contrôleur et services
   ajoutés à la main (`nom[:port] libellé`, 100 au plus, fichier `certificats.json`). Pour chacun : noms, émetteur,
   date d'expiration, auto-signé, nom contacté absent du certificat, service injoignable.
2. Lecture seule : poignée de main TLS sans approbation du certificat, aucune donnée envoyée, 6 s max par service,
   vérifications en parallèle. Renouvellement d'AD Web via le lien vers `/setup/https`.
3. Vérification automatique toutes les 6 h ; alerte à 30 jours dans « Actions requises » du tableau de bord et
   sur la page Alertes ; une ligne d'audit `alert_certificates` seulement quand la situation change.
4. **Règle de nommage** des comptes, par domaine (page Modèles, modifiable par un administrateur) : identifiant
   (`mdupont`, `m.dupont`, `marc.dupont`, `marcdupont`, `dupontm`, `dupont.marc` ; accents et apostrophes retirés,
   20 caractères), nom affiché (`Marc Dupont`, `Marc DUPONT`, `DUPONT Marc`, `Dupont Marc`) et domaine UPN par défaut.
5. Création d'un compte : nom affiché et identifiant remplis en direct depuis le prénom et le nom (script
   `static/naming.js`, compatible CSP), modifiables ; choix du domaine (domaine de l'annuaire + suffixes UPN de la
   forêt), domaine non déclaré refusé. Sans script, le serveur applique la règle aux champs vides. Le script et le
   serveur sont vérifiés identiques sur 90 cas (`naming_parity.txt`).

## v1.11.2 — finitions annuaire

1. Contrôleurs de domaine reconnus par `userAccountControl` (RW et RODC), même règle que le garde-fou serveur :
   un DC rangé hors de l'OU « Domain Controllers » est affiché « protégé », sans actions.
2. « Déplacer » (comptes et ordinateurs) ne propose plus l'emplacement actuel de l'objet.

## v1.11.1 — départ d'un collaborateur fiabilisé

1. Le départ vérifie que l'OU de destination existe AVANT toute écriture (sinon refus, aucune modification) :
   auparavant une OU absente laissait un départ partiel (désactivé, mot de passe changé, groupes retirés, non rangé).
2. Plus d'OU « Anciens » devinée : sans elle, choix obligatoire (« — Choisir — ») et astuce pour la créer.
3. L'OU « Domain Controllers » n'est plus proposée comme destination (et refusée pour un départ).

## v1.11.0 — pages « Annuaire » plus claires

1. Chaque page de l'annuaire s'ouvre sur une phrase d'explication ; titres alignés sur le menu (« Stratégies de
   groupe (GPO) », « Modèles de comptes »).
2. Plus de DN/GUID bruts dans les tableaux : emplacement lisible (`Compta › Paris`), DN dans « Détails techniques ».
3. Champs « OU (DN) » remplacés par des listes d'OU (création de compte/groupe/OU, déplacement, départ, modèles).
4. Actions destructrices des lignes regroupées dans un menu « Gérer » avec explication ; contrôleurs de domaine
   affichés « protégé » ; ordinateurs inactifs > 90 jours signalés.
5. Recherche texte sur Groupes et Ordinateurs ; héritage GPO expliqué sur la page OU ; dates GPO en français.
6. Correctif : la cible « Départ » n'est plus figée sur `OU=Anciens,DC=selest,DC=local`.
7. Favicon « AD » (SVG, ICO, icône Apple) servi sans authentification.

## v1.10.0 — assistant HTTPS en un bouton, connexion Microsoft 365

1. `/setup/https` : une carte d'état (HTTPS actif ou non, nom du certificat, émetteur, date d'expiration avec
   badge à 30 jours, autorité trouvée dans l'annuaire) et un seul bouton « Activer HTTPS » ou « Renouveler le
   certificat ». Nom du serveur et modèle passent dans « Options avancées » (défaut : nom du certificat actuel,
   sinon `COMPUTERNAME` + domaine détecté).
2. Le bouton génère clé + CSR (`<data>/tls/pending`), trouve l'AC d'entreprise (`pKIEnrollmentService` sous
   `CN=Enrollment Services,…,CN=Configuration`), soumet avec `certreq` (WebServer, puis DomainController et Machine
   si refusé : le service tourne en compte machine), vérifie nom + EKU serverAuth + correspondance de clé, puis
   installe (anciens fichiers gardés en `.bak` horodaté).
3. Renouvellement rechargé à chaud (`RustlsConfig::reload_from_config`) : aucune coupure. Première activation :
   aucun XML modifié ; sans `AD_TLS_*`, un certificat présent dans `<data>/tls` active HTTPS sur 5443 avec
   redirection HTTP (sauf `AD_HTTP_REDIRECT` explicite) ; règle pare-feu, un redémarrage, page rouverte en https.
4. Repli si l'AC refuse ou met en attente : raison affichée, « Vérifier si le certificat est délivré »
   (`certreq -retrieve`), téléchargement de la CSR, collage du certificat, annulation.
5. Supprimé : l'ancienne activation qui réécrivait un WinSW.xml (mauvais nom de service, variables perdues).
6. `/m365` : bouton « Se connecter à Microsoft 365 » (Admin). Flux « device code » avec l'application publique
   Microsoft Graph Command Line Tools : un Administrateur général saisit le code sur la page Microsoft, puis AD Web
   crée (ou réutilise) l'application « AD Web - <serveur> », lui accorde uniquement `Organization.Read.All` et
   `User.Read.All` (permissions d'application), génère un secret et l'enregistre dans `<data>/m365/credentials.json`
   (ACL SYSTEM + Administrateurs). Jeton délégué gardé en mémoire le temps de la création seulement.
7. Saisie manuelle (tenant, client, secret) testée avant enregistrement ; « Tester la connexion », « Renouveler le
   secret », « Déconnecter » (l'application reste dans Entra ID). Identifiants appliqués à chaud ; les variables
   M365_* restent le repli. Erreurs Entra (AADSTS) expliquées en français ; délais réseau bornés (20 s).

## v1.9.0 — connexion avec détection du domaine

1. Page `/login` : domaine, contrôleur (et s'il répond) et chiffrement (LDAPS/StartTLS) affichés, lus sur le contrôleur
   configuré via la RootDSE (anonyme, aucun mot de passe envoyé), en cache 10 min (30 s en cas d'échec). Seuls
   l'identifiant et le mot de passe sont demandés, avec les formats acceptés (`prenom.nom`, UPN, `DOMAINE\nom`).
2. Champs Serveur / Port / Base DN / LDAPS / StartTLS retirés de `/login` et de `/domains` : le serveur les ignorait
   depuis la v0.6 (cible figée par la configuration) et les cases envoyaient `on`, refusé par le formulaire.
3. `AD_BASE_DN` facultatif : vide, la base est le `defaultNamingContext` détecté (installation chez un client sans
   saisir le DN). L'ancien défaut codé en dur `DC=selest,DC=local` est supprimé.

## v1.8.1 — correctif vue forêt

`/api/forest` comptait les partitions d'application `DomainDnsZones`/`ForestDnsZones` comme des domaines (leur
`dnsRoot` contient un point), lisait un niveau fonctionnel inexistant (`dsSchemaVersion` sur Configuration) et
recopiait la liste des domaines dans `trusts`. Désormais : domaines = crossRef de `CN=Partitions` portant
`FLAG_CR_NTDS_DOMAIN` (`systemFlags & 2`), niveaux = `msDS-Behavior-Version` de la forêt et du domaine,
approbations = objets `trustedDomain` de `CN=System` (partenaire, type, sens).

### Reste à porter (par priorité)

- P2 : M365 / boîtes partagées en écriture et envoi des identifiants ou d'alertes par mail : nécessitent Exchange
  Online (PowerShell, hors Graph) et un relais SMTP à configurer, à cadrer.
- P3 : restauration des GPO depuis le web (sauvegarde livrée en v1.19.0), sauvegardes de l'application, page d'administration (configuration actuelle
  par variables d'environnement), analyse des journaux Windows.
- P3 : partages SMB (droits NTFS, dossiers personnels) et résilience ransomware : appels PowerShell/SMB distants,
  à cadrer avant tout portage (voir hors périmètre).

## Hors périmètre assumé

- Exécution de scripts PowerShell distants (refusée pour raison de sécurité). L'auto-update non signé du Python
  est remplacé par la mise à jour signée de la phase 7.
- Génération PDF ([NON_VÉRIFIÉ]), non portée ; exports CSV disponibles.

## Décisions techniques

- `ldap3` en features `sync` + `tls-rustls-ring` : évite la dépendance OpenSSL native.
- Les appels LDAP bloquants passent par `tokio::task::spawn_blocking`.
- Aucun template engine : rendu `format!` + échappement explicite, pour supprimer la classe de bugs
  d'injection Jinja et garder un binaire unique sans dépendance de runtime.
- Le mot de passe AD n'est jamais sérialisé : il reste dans la connexion LDAP liée, côté serveur.
