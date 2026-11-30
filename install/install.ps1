<#
.SYNOPSIS
Installation automatisée d'AD Web Rust sur un contrôleur de domaine Windows : certificat AD CS,
HTTPS natif, service WinSW et règle pare-feu. À exécuter en session PowerShell administrateur
avec un compte autorisé à demander des certificats WebServer (ou fournir -Credential).
#>
[CmdletBinding()]
param(
  [string]$InstallDir = 'C:\AD-WebInterface',
  [string]$BinaryPath = (Join-Path $PSScriptRoot '..\ad-web.exe'),
  [string]$BinarySource,
  [string]$WinSwPath = (Join-Path $PSScriptRoot '..\WinSW.exe'),
  [string]$WinSwXml = (Join-Path $PSScriptRoot '..\WinSW.xml'),
  [string]$ServiceName = 'ADWebInterface',
  [string]$DataDir = 'C:\ProgramData\ADWebInterface\data',
  [int]$HttpPort = 5000,
  [int]$HttpsPort = 5443,
  [int]$LdapPort = 636,
  [string]$BaseDn,
  [string]$Fqdn,
  [string]$CaConfig,
  [string]$Template = 'WebServer',
  [string]$LdapCaFile,
  # Clé publique Ed25519 (base64) des releases signées : active l'installation des mises à jour depuis /update.
  [string]$UpdatePublicKey,
  [string]$UpdateRepo = 'fred-selest/ad-web-rust',
  [string]$FirewallRuleName = 'AD Web Interface',
  [pscredential]$Credential
)

$ErrorActionPreference = 'Stop'
function Write-Step([string]$msg) { Write-Output "STEP: $msg" }
function Assert-Ok([bool]$cond, [string]$msg) { if (-not $cond) { throw $msg } }

if ($BinarySource -and -not (Test-Path -LiteralPath $BinaryPath)) {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $BinaryPath) | Out-Null
  Copy-Item -LiteralPath $BinarySource -Destination $BinaryPath -Force
}
$binary = (Resolve-Path -LiteralPath $BinaryPath).Path
$exeDir = Split-Path -Parent $binary
$tlsDir = Join-Path $exeDir 'tls'
New-Item -ItemType Directory -Force -Path $tlsDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# 1. Identité du serveur et du domaine
if (-not $Fqdn) {
  $domain = [string](Get-CimInstance Win32_ComputerSystem).Domain
  Assert-Ok (-not [string]::IsNullOrWhiteSpace($domain)) 'Serveur non joint à un domaine : précisez -Fqdn et -BaseDn.'
  $Fqdn = "$env:COMPUTERNAME.$domain"
}
if (-not $BaseDn) { $BaseDn = ($Fqdn.Split('.')[1..($Fqdn.Split('.').Count - 1)] | ForEach-Object { "DC=$_" }) -join ',' }
Write-Step "FQDN=$Fqdn BaseDN=$BaseDn"

# 2. Découverte de l'autorité de certification dans la forêt
if (-not $CaConfig) {
  try {
    $rootDse = [ADSI]'LDAP://RootDSE'
    $configNc = [string]$rootDse.configurationNamingContext
    $caPath = "LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNc"
    $container = [ADSI]$caPath
    foreach ($child in $container.Children) {
      $caName = [string]$child.Name
      $caHost = [string]$child.dNSHostName
      if ($caHost -and $caName) { $CaConfig = "$caHost\$caName"; break }
    }
  } catch { }
}
Assert-Ok (-not [string]::IsNullOrWhiteSpace($CaConfig)) 'Aucune autorité de certification trouvée : précisez -CaConfig "server\CA".'
Write-Step "CA=$CaConfig Template=$Template"

# 3. Clé privée + CSR générées par le binaire Rust (aucun secret transmis au script)
$csr = Join-Path $tlsDir 'request.csr'
$key = Join-Path $tlsDir 'key.pem'
$cer = Join-Path $tlsDir 'issued.cer'
$certPem = Join-Path $tlsDir 'cert.pem'
& $binary cert-request --fqdn $Fqdn --outdir $tlsDir | Out-Null
Assert-Ok ($LASTEXITCODE -eq 0 -and (Test-Path $csr) -and (Test-Path $key)) 'Génération CSR/clé impossible.'

# 4. Soumission à l'AC (compte domaine autorisé)
$submitOut = Join-Path $tlsDir 'certreq.out'
$submitErr = Join-Path $tlsDir 'certreq.err'
$argList = @('-submit', '-config', "`"$CaConfig`"", '-attrib', "`CertificateTemplate:$Template`"", "`"$csr`"", "`"$cer`"")
$sp = @{ FilePath = 'certreq'; ArgumentList = $argList; PassThru = $true; WindowStyle = 'Hidden'; RedirectStandardOutput = $submitOut; RedirectStandardError = $submitErr }
if ($Credential) { $sp.Credential = $Credential }
$proc = Start-Process @sp
if (-not $proc.WaitForExit(180000)) { $proc.Kill(); throw 'certreq a dépassé 180 s.' }
Assert-Ok (Test-Path $cer) ('Certificat non délivré : ' + ((Get-Content $submitErr -ErrorAction SilentlyContinue | Select-Object -Last 4) -join ' '))

# 5. Certificat -> PEM pour rustls (certreq peut produire du PEM ou du DER selon l'AC)
$rawCert = Get-Content -LiteralPath $cer -Raw
if ($rawCert -match '-----BEGIN CERTIFICATE-----') {
  Copy-Item -LiteralPath $cer -Destination $certPem -Force
} else {
  $derBytes = [IO.File]::ReadAllBytes($cer)
  $b64 = [Convert]::ToBase64String($derBytes, [Base64FormattingOptions]::InsertLineBreaks)
  Set-Content -LiteralPath $certPem -Encoding ASCII -Value @('-----BEGIN CERTIFICATE-----', $b64, '-----END CERTIFICATE-----')
}
Write-Step 'Certificat PEM écrit.'

# 6. ACL stricte sur la clé (SYSTEM, ou compte de service si différent)
$aclArgs = @($key, '/inheritance:r', '/grant:r', '*S-1-5-18:F')
$existing = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'" -ErrorAction SilentlyContinue
$startName = if ($existing) { [string]$existing.StartName } else { 'LocalSystem' }
if ($startName -and $startName -notmatch 'LocalSystem|SYST(E|è)ME') { $aclArgs += [string]('"' + $startName + ':F"') }
& icacls @aclArgs | Out-Null

# 7. Secret de session (à enregistrer ensuite dans Vaultwarden par le technicien)
$bytes = New-Object byte[] 32; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
$secret = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()

# 8. Configuration WinSW
$envVars = [ordered]@{
  AD_MOCK = '0'
  AD_BIND_ADDR = "0.0.0.0:$HttpPort"
  AD_SECRET_KEY = $secret
  AD_LDAP_HOST = $Fqdn.Split('.')[0] + '.' + $Fqdn.Substring($Fqdn.IndexOf('.') + 1)
  AD_LDAP_PORT = "$LdapPort"
  AD_LDAP_SSL = 'true'
  AD_REQUIRE_TLS = 'true'
  AD_BASE_DN = $BaseDn
  AD_DATA_DIR = $DataDir
  AD_TLS_BIND_ADDR = "0.0.0.0:$HttpsPort"
  AD_TLS_CERT_FILE = $certPem
  AD_TLS_KEY_FILE = $key
  AD_HTTP_REDIRECT = 'true'
}
if ($LdapCaFile) { $envVars['AD_LDAP_CA_FILE'] = $LdapCaFile }
if ($UpdatePublicKey) {
  Assert-Ok ([Convert]::FromBase64String($UpdatePublicKey).Length -eq 32) 'UpdatePublicKey : 32 octets en base64 attendus'
  $envVars['AD_UPDATE_PUBKEY'] = $UpdatePublicKey
  $envVars['AD_UPDATE_REPO'] = $UpdateRepo
}

if (-not (Test-Path -LiteralPath $WinSwXml)) {
  $envLines = ($envVars.GetEnumerator() | ForEach-Object { "  <env name=`"$($_.Key)`" value=`"$($_.Value)`" />" }) -join "`n"
  @(
    '<service>',
    "  <id>$ServiceName</id>",
    '  <name>AD Web Interface</name>',
    '  <description>Interface Web Active Directory (Rust)</description>',
    "  <executable>$binary</executable>",
    "  <workingdirectory>$exeDir</workingdirectory>",
    '  <logmode>reset</logmode>',
    '  <onfailure action="restart" delay="5000" />',
    $envLines,
    '</service>'
  ) | Set-Content -LiteralPath $WinSwXml -Encoding UTF8
} else {
  $backup = "$WinSwXml.before-install-$(Get-Date -Format yyyyMMdd-HHmmss)"
  Copy-Item -LiteralPath $WinSwXml -Destination $backup -Force
  $lines = Get-Content -LiteralPath $WinSwXml
  $out = @()
  foreach ($line in $lines) {
    if ($line -match '<env name="([^"]+)"') {
      $name = $Matches[1]
      if ($envVars.Contains($name)) { $out += "  <env name=`"$name`" value=`"$($envVars[$name])`" />"; continue }
      if ($name -in @('AD_INSECURE_COOKIE', 'AD_TLS_BIND_ADDR', 'AD_TLS_CERT_FILE', 'AD_TLS_KEY_FILE', 'AD_HTTP_REDIRECT')) { continue }
    }
    $out += $line
  }
  # Variables absentes de l'ancien XML (TLS, redirection, mise à jour) : ajoutées avant </service>.
  $present = @($out | ForEach-Object { if ($_ -match '<env name="([^"]+)"') { $Matches[1] } })
  $add = ($envVars.GetEnumerator() | Where-Object { $_.Key -notin $present } | ForEach-Object {
    "  <env name=`"$($_.Key)`" value=`"$($_.Value)`" />"
  }) -join "`n"
  # La mise à jour depuis l'interface arrête le processus (code 75) : WinSW doit le relancer.
  if (-not ($out -match '<onfailure ')) { $add = ('  <onfailure action="restart" delay="5000" />' + "`n" + $add).TrimEnd() }
  $idx = [Array]::IndexOf($out, '</service>')
  if ($idx -ge 0) { $out = $out[0..($idx - 1)] + $add + $out[$idx..($out.Count - 1)] } else { $out += $add }
  $out | Set-Content -LiteralPath $WinSwXml -Encoding UTF8
  Write-Step "XML sauvegardé : $backup"
}

# 8b. LAPS en norme : schéma et GPO (sans jamais lire ni afficher de mot de passe)
try {
  $schemaNc = [string](Get-ADRootDSE).schemaNamingContext
  $lapsObjects = @(Get-ADObject -SearchBase $schemaNc -LDAPFilter '(name=msLAPS-*)' -ErrorAction SilentlyContinue)
  if ($lapsObjects.Count -eq 0) {
    try { Update-LapsADSchema -Confirm:$false -ErrorAction Stop; Write-Step 'LAPS_SCHEMA_UPDATED' }
    catch { Write-Warning 'Schéma LAPS absent : exécuter Update-LapsADSchema avec un compte Schema Admins.' }
  } else { Write-Step ("LAPS_SCHEMA_PRESENT objects=" + $lapsObjects.Count) }
  $lapsGpos = @(Get-GPO -All -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'LAPS' })
  Write-Step ("LAPS_GPO=" + $lapsGpos.Count)
} catch { Write-Warning ('Vérification LAPS impossible : ' + $_.Exception.Message) }

# 9. Pare-feu
$rule = Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue
if ($rule) { Set-NetFirewallRule -DisplayName $FirewallRuleName -LocalPort @($HttpPort, $HttpsPort) -Protocol TCP }
else { New-NetFirewallRule -DisplayName $FirewallRuleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort @($HttpPort, $HttpsPort) | Out-Null }

# 10. Service et contrôle de santé
if ($existing) { Restart-Service -Name $ServiceName -Force } else { & $WinSwPath install $WinSwXml; Start-Service -Name $ServiceName }
for ($i = 0; $i -lt 30; $i++) { if ((Get-Service $ServiceName).Status -eq 'Running') { break }; Start-Sleep -Seconds 1 }
# Sondes via curl.exe : Invoke-WebRequest de PowerShell 5.1 échoue sur ce TLS (rustls) même avec un certificat valide.
$hc = (& curl.exe -s -m 15 "http://127.0.0.1:$HttpPort/api/health") -join ''
$sc = (& curl.exe -sk -m 15 "https://127.0.0.1:$HttpsPort/api/health") -join ''
Assert-Ok ($hc -match '"status":"healthy"' -and $sc -match '"status":"healthy"') "Santé invalide HTTP=$hc HTTPS=$sc"
$s = [pscustomobject]@{ Content = $sc }
Remove-Item -LiteralPath $submitOut, $submitErr, $cer -Force -ErrorAction SilentlyContinue
Write-Output "INSTALL_OK url=https://$Fqdn`:$HttpsPort health=$($s.Content)"
Write-Output 'ACTION_REQUISE: enregistrer le secret de session AD_SECRET_KEY dans Vaultwarden (voir notes du coffre).'
