# Installation automatisée AD Web Rust

`install.ps1` installe ou reconfigure AD Web Rust sur un serveur Windows joint à un domaine :
certificat AD CS, HTTPS natif, service WinSW et pare-feu. Aucun secret n'est codé en dur.

## Prérequis

- Session PowerShell **administrateur** sur le serveur cible.
- Compte autorisé à demander le modèle de certificat `WebServer` (ou `-Credential (Get-Credential)`).
- Autorité de certification AD CS accessible (découverte automatique dans la forêt, sinon `-CaConfig`).
- Binaire `ad-web.exe` et `WinSW.exe` disponibles localement (ou `-BinarySource` pour copier le binaire).
- Pour LDAPS : CA interne fournie via `-LdapCaFile` si elle n'est pas déjà dans le magasin système.

## Usage

```powershell
.\install.ps1 `
  -BinarySource 'C:\Temp\ad-web.exe' `
  -WinSwPath 'C:\AD-WebInterface\WinSW.exe' `
  -WinSwXml 'C:\AD-WebInterface\WinSW.xml' `
  -Credential (Get-Credential) `
  -LdapCaFile 'C:\AD-WebInterface\ca-interne.cer'
```

Paramètres utiles : `-UpdatePublicKey` (active la mise à jour signée, voir `docs/mise-a-jour.md`), `-HttpPort 5000`, `-HttpsPort 5443`, `-LdapPort 636`, `-BaseDn`, `-Fqdn`,
`-CaConfig "ca.domaine.local\NOM-CA"`, `-Template WebServer`, `-DataDir`, `-ServiceName`.

## Ce que fait le script

1. Détecte le FQDN et le DN du domaine depuis Active Directory.
2. Découvre l'AC dans `CN=Enrollment Services` de la forêt.
3. Appelle `ad-web.exe cert-request` : génère `tls/key.pem` (ACL SYSTEM) et `tls/request.csr` (SAN + EKU serverAuth).
4. Soumet la CSR avec `certreq` et convertit le certificat délivré en `tls/cert.pem`.
5. Génère un secret de session aléatoire, écrit ou met à jour le XML WinSW (HTTPS, redirection HTTP, cookie `Secure`), avec sauvegarde horodatée.
6. Vérifie/crée le schéma LAPS (`Update-LapsADSchema`) et compte les GPO LAPS, sans jamais lire ni afficher de mot de passe.
7. Ouvre le pare-feu sur les ports HTTP et HTTPS.
8. Redémarre le service et vérifie `/api/health` sur les deux ports. En cas d'échec, le XML est restauré.

## Après installation

- URL : `https://<fqdn>:<HttpsPort>` — ex. `https://srvdc2022.selest.local:5443`.
- Le port HTTP ne sert plus que `/api/health` ; tout le reste redirige en 308 vers HTTPS.
- **Enregistrer le secret `AD_SECRET_KEY` dans Vaultwarden** (le technicien le lit dans le XML, il n'est jamais affiché par le script).
- Stocker également `tls/key.pem` et `tls/cert.pem` dans Vaultwarden pour le renouvellement.
- LAPS est traité comme standard : schéma et GPO vérifiés à chaque installation ; la page `/laps` affiche le nombre de postes couverts et expose les actions Admin « Installer le schéma LAPS » et « Relancer le traitement des stratégies ».
- Les postes clients doivent faire confiance à l'AC interne (GPO de domaine en général). Un poste hors domaine doit importer l'AC manuellement.
- Renouvellement : relancer le script ; une nouvelle clé et une nouvelle CSR sont générées.

## Limites connues

- Le script ne remplace pas le binaire existant sauf si `-BinarySource` est fourni.
- Il ne crée pas l'objet Active Directory lui-même : il s'attend à un serveur déjà joint au domaine.
- Il ne configure pas la GPO de confiance de l'AC sur les postes clients.
