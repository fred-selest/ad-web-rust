//! Microsoft 365 : licenses et boîtes partagées via Microsoft Graph.
//! Aucun secret n'est journalisé ; le token est gardé en mémoire.

use crate::{AdError, Result, models::{LicenseUsage, SharedMailbox}};
use reqwest::Client;
use serde_json::Value;
use std::time::{Duration, Instant};

/// Points d'accès Microsoft (remplaçables en test).
pub const LOGIN_BASE: &str = "https://login.microsoftonline.com";
pub const GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";

/// Identifiants d'application Entra (flux client credentials). Le secret n'apparaît jamais en Debug.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct M365Credentials {
    pub tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
    /// Identifiant d'objet de l'application créée par l'assistant (vide si saisie manuelle).
    #[serde(default)] pub app_object_id: String,
    #[serde(default)] pub app_name: String,
    #[serde(default)] pub connected_by: String,
    #[serde(default)] pub connected_at: String,
    /// Expiration du secret (RFC 3339) si connue.
    #[serde(default)] pub secret_expires: String,
    /// `assistant`, `manuel` ou `environnement`.
    #[serde(default)] pub source: String,
}

impl std::fmt::Debug for M365Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("M365Credentials").field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id).field("source", &self.source).finish_non_exhaustive()
    }
}

impl M365Credentials {
    pub fn complete(&self) -> bool {
        !self.tenant_id.is_empty() && !self.client_id.is_empty() && !self.client_secret.is_empty()
    }
    /// Copie sans le secret (affichage).
    pub fn public(&self) -> Self { Self { client_secret: String::new(), ..self.clone() } }
    /// Jours restants avant l'expiration du secret (négatif si expiré), si la date est connue.
    pub fn secret_days_left(&self) -> Option<i64> {
        let end = chrono::DateTime::parse_from_rfc3339(&self.secret_expires).ok()?;
        Some((end.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_days())
    }
}

pub struct M365Client {
    http: Client,
    login_base: String,
    graph_base: String,
    creds: std::sync::RwLock<M365Credentials>,
    token: std::sync::Mutex<Option<(String, Instant)>>,
}

impl std::fmt::Debug for M365Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("M365Client").field("credentials", &self.credentials()).finish_non_exhaustive()
    }
}

/// Client HTTP commun (délais bornés : une page ne reste pas bloquée sur Microsoft).
pub fn http_client() -> Client {
    Client::builder().timeout(Duration::from_secs(20)).connect_timeout(Duration::from_secs(8))
        .build().unwrap_or_else(|_| Client::new())
}

impl M365Client {
    pub fn new(tenant_id: String, client_id: String, client_secret: String) -> Self {
        let source = if tenant_id.is_empty() { String::new() } else { "environnement".into() };
        Self::with_credentials(M365Credentials { tenant_id, client_id, client_secret, source, ..Default::default() })
    }

    pub fn with_credentials(creds: M365Credentials) -> Self {
        Self::with_endpoints(LOGIN_BASE, GRAPH_BASE, creds)
    }

    pub fn with_endpoints(login_base: &str, graph_base: &str, creds: M365Credentials) -> Self {
        Self { http: http_client(), login_base: login_base.trim_end_matches('/').into(),
               graph_base: graph_base.trim_end_matches('/').into(),
               creds: std::sync::RwLock::new(creds), token: std::sync::Mutex::new(None) }
    }

    pub fn login_base(&self) -> &str { &self.login_base }
    pub fn graph_base(&self) -> &str { &self.graph_base }

    pub fn configured(&self) -> bool {
        self.creds.read().map(|c| c.complete()).unwrap_or(false)
    }

    /// Identifiants actuels, secret masqué.
    pub fn credentials(&self) -> M365Credentials {
        self.creds.read().map(|c| c.public()).unwrap_or_default()
    }

    /// Remplace les identifiants à chaud (le jeton en cache est oublié).
    pub fn set_credentials(&self, creds: M365Credentials) {
        if let Ok(mut c) = self.creds.write() { *c = creds; }
        if let Ok(mut t) = self.token.lock() { *t = None; }
    }

    async fn access_token(&self) -> Result<String> {
        if let Some((token, at)) = self.token.lock().map_err(|_| AdError::M365("verrou token".into()))?.as_ref() {
            if at.elapsed() < Duration::from_secs(3000) {
                return Ok(token.clone());
            }
        }
        let c = self.creds.read().map_err(|_| AdError::M365("verrou identifiants".into()))?.clone();
        let url = format!("{}/{}/oauth2/v2.0/token", self.login_base, c.tenant_id);
        let resp = self.http.post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", c.client_id.as_str()),
                ("client_secret", c.client_secret.as_str()),
                ("scope", "https://graph.microsoft.com/.default"),
            ])
            .send().await.map_err(|e| AdError::M365(network_error(e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body: Value = resp.json().await.unwrap_or_default();
            return Err(AdError::M365(explain_token_error(status.as_u16(), &body)));
        }
        let body: Value = resp.json().await.map_err(|e| AdError::M365(e.to_string()))?;
        let token = body.get("access_token").and_then(Value::as_str)
            .ok_or_else(|| AdError::M365("access_token absent".into()))?.to_string();
        *self.token.lock().map_err(|_| AdError::M365("verrou token".into()))? =
            Some((token.clone(), Instant::now()));
        Ok(token)
    }

    async fn graph(&self, path: &str) -> Result<Value> {
        let token = self.access_token().await?;
        let resp = self.http.get(format!("{}{path}", self.graph_base))
            .bearer_auth(token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or_default();
            return Err(AdError::M365(explain_graph_error(status, &body)));
        }
        resp.json().await.map_err(|e| AdError::M365(e.to_string()))
    }

    pub async fn license_usage(&self) -> Result<Vec<LicenseUsage>> {
        if !self.configured() { return Ok(Vec::new()); }
        let body = self.graph("/subscribedSkus").await?;
        Ok(parse_license_usage(&body))
    }

    pub async fn organization(&self) -> Result<OrganizationInfo> {
        if !self.configured() { return Ok(OrganizationInfo::default()); }
        let body = self.graph("/organization?$select=displayName,onPremisesSyncEnabled,onPremisesLastSyncDateTime").await?;
        Ok(parse_organization(&body))
    }

    pub async fn shared_mailboxes(&self) -> Result<Vec<SharedMailbox>> {
        if !self.configured() { return Ok(Vec::new()); }
        let body = self.graph("/users?$select=displayName,mail,assignedLicenses,userType&$top=999").await?;
        Ok(parse_shared_mailboxes(&body))
    }
}

/// Licence souscrite par le tenant (`subscribedSkus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sku {
    pub id: String,
    pub part_number: String,
    pub purchased: usize,
    pub consumed: usize,
}

impl Sku {
    pub fn available(&self) -> isize { self.purchased as isize - self.consumed as isize }
    pub fn label(&self) -> String { sku_label(&self.part_number) }
}

/// Nom commercial des licences les plus courantes ; à défaut, la référence technique.
/// Les variantes européennes sans Teams (`…_EEA_(no_Teams)`, `…_(no_Teams)`) gardent leur nom suivi de « (sans Teams) ».
pub fn sku_label(part: &str) -> String {
    for suffix in ["_EEA_(no_Teams)", "_(no_Teams)", "_no_Teams"] {
        if let Some(base) = part.strip_suffix(suffix) { return format!("{} (sans Teams)", sku_label(base)); }
    }
    let name = match part {
        "Microsoft_365_Business_Basic" => "Microsoft 365 Business Basic",
        "Microsoft_365_Business_Standard" => "Microsoft 365 Business Standard",
        "Microsoft_365_Business_Premium" => "Microsoft 365 Business Premium",
        "Microsoft_365_E3" => "Microsoft 365 E3",
        "Microsoft_365_E5" => "Microsoft 365 E5",
        "Office_365_E1" => "Office 365 E1",
        "Office_365_E3" => "Office 365 E3",
        "Office_365_E5" => "Office 365 E5",
        "Microsoft_Teams_EEA_New" | "Microsoft_Teams_Enterprise_New" => "Microsoft Teams Enterprise",
        "EXCHANGESTANDARD_GOV" => "Exchange Online (Plan 1)",
        "O365_BUSINESS_ESSENTIALS" => "Microsoft 365 Business Basic",
        "O365_BUSINESS_PREMIUM" => "Microsoft 365 Business Standard",
        "SPB" => "Microsoft 365 Business Premium",
        "O365_BUSINESS" => "Microsoft 365 Apps for Business",
        "OFFICESUBSCRIPTION" => "Microsoft 365 Apps for Enterprise",
        "STANDARDPACK" => "Office 365 E1",
        "ENTERPRISEPACK" => "Office 365 E3",
        "ENTERPRISEPREMIUM" => "Office 365 E5",
        "SPE_E3" => "Microsoft 365 E3",
        "SPE_E5" => "Microsoft 365 E5",
        "SPE_F1" | "M365_F1" => "Microsoft 365 F1",
        "SPE_F3" => "Microsoft 365 F3",
        "DESKLESSPACK" => "Office 365 F3",
        "EXCHANGESTANDARD" => "Exchange Online (Plan 1)",
        "EXCHANGEENTERPRISE" => "Exchange Online (Plan 2)",
        "EXCHANGEDESKLESS" => "Exchange Online Kiosk",
        "POWER_BI_STANDARD" => "Power BI (gratuit)",
        "POWER_BI_PRO" => "Power BI Pro",
        "FLOW_FREE" => "Power Automate (gratuit)",
        "TEAMS_EXPLORATORY" => "Microsoft Teams Exploratory",
        "Microsoft_Teams_Essentials" | "TEAMS_ESSENTIALS_AAD" => "Microsoft Teams Essentials",
        "VISIOCLIENT" => "Visio Plan 2",
        "PROJECTPROFESSIONAL" => "Project Plan 3",
        "EMS" | "EMSPREMIUM" => "Enterprise Mobility + Security",
        "AAD_PREMIUM" => "Microsoft Entra ID P1",
        "AAD_PREMIUM_P2" => "Microsoft Entra ID P2",
        "INTUNE_A" => "Microsoft Intune",
        _ => return part.to_string(),
    };
    name.to_string()
}

/// `subscribedSkus` -> catalogue (licences actives seulement : `capabilityStatus` = `Enabled`).
pub fn parse_skus(body: &Value) -> Vec<Sku> {
    let mut v: Vec<Sku> = body.get("value").and_then(Value::as_array).map(|items| items.iter()
        .filter(|i| i.get("capabilityStatus").and_then(Value::as_str).is_none_or(|c| c == "Enabled"))
        .filter_map(|i| Some(Sku {
            id: i.get("skuId").and_then(Value::as_str)?.to_string(),
            part_number: i.get("skuPartNumber").and_then(Value::as_str).unwrap_or("inconnu").to_string(),
            purchased: i.pointer("/prepaidUnits/enabled").and_then(Value::as_u64).unwrap_or(0) as usize,
            consumed: i.get("consumedUnits").and_then(Value::as_u64).unwrap_or(0) as usize,
        })).collect()).unwrap_or_default();
    v.sort_by_key(|s| s.label().to_lowercase());
    v
}

/// Compte Microsoft 365 rapproché d'un compte AD, avec ses licences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudUser {
    pub id: String,
    pub upn: String,
    pub display_name: String,
    pub account_enabled: bool,
    pub usage_location: String,
    /// `skuId` des licences attribuées.
    pub licenses: Vec<String>,
}

pub fn parse_cloud_user(v: &Value) -> Option<CloudUser> {
    Some(CloudUser {
        id: v.get("id").and_then(Value::as_str)?.to_string(),
        upn: v.get("userPrincipalName").and_then(Value::as_str).unwrap_or_default().to_string(),
        display_name: v.get("displayName").and_then(Value::as_str).unwrap_or_default().to_string(),
        account_enabled: v.get("accountEnabled").and_then(Value::as_bool).unwrap_or(false),
        usage_location: v.get("usageLocation").and_then(Value::as_str).unwrap_or_default().to_string(),
        licenses: v.get("assignedLicenses").and_then(Value::as_array).map(|a| a.iter()
            .filter_map(|l| l.get("skuId").and_then(Value::as_str).map(str::to_string)).collect()).unwrap_or_default(),
    })
}

/// UPN utilisable dans un chemin Graph (`/users/{upn}`) : refuse tout ce qui changerait l'URL.
pub fn valid_upn(upn: &str) -> bool {
    let u = upn.trim();
    !u.is_empty() && u.len() <= 256 && u.contains('@')
        && u.chars().all(|c| c.is_alphanumeric() || "@.-_'+".contains(c))
}

/// Revendication `roles` d'un jeton JWT (partie centrale en base64url), sans vérifier sa signature :
/// sert seulement à afficher les permissions accordées, jamais à une décision d'accès.
pub fn token_roles(token: &str) -> Vec<String> {
    use base64::Engine;
    let Some(payload) = token.split('.').nth(1) else { return Vec::new() };
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')) else { return Vec::new() };
    serde_json::from_slice::<Value>(&raw).ok()
        .and_then(|v| v.get("roles").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()))
        .unwrap_or_default()
}

/// Erreur de synchronisation signalée par Microsoft 365 sur un compte (`onPremisesProvisioningErrors`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncError {
    pub user_id: String,
    pub display_name: String,
    pub upn: String,
    /// Identifiant AD du compte (pour le retrouver dans l'annuaire).
    pub sam: String,
    pub category: String,
    /// Attribut en cause : `ProxyAddresses`, `UserPrincipalName`…
    pub property: String,
    /// Valeur en conflit.
    pub value: String,
    pub occurred: String,
}

impl SyncError {
    /// Explication en français et nature de la correction proposée.
    pub fn explain(&self) -> (&'static str, Option<FixKind>) {
        match (self.category.as_str(), self.property.to_ascii_lowercase().as_str()) {
            ("PropertyConflict", "proxyaddresses") | ("PropertyConflict", "mail") =>
                ("Adresse e-mail déjà utilisée par un autre compte Microsoft 365 : changez l'adresse de ce compte dans l'AD (ou libérez-la sur l'autre compte).", Some(FixKind::Mail)),
            ("PropertyConflict", "userprincipalname") =>
                ("Identifiant de connexion (UPN) déjà utilisé : Microsoft 365 a créé le compte avec un identifiant de remplacement. Changez l'UPN de ce compte dans l'AD.", Some(FixKind::Upn)),
            ("PropertyConflict", _) => ("Valeur en double avec un autre objet Microsoft 365.", None),
            _ => ("Erreur de synchronisation signalée par Microsoft 365.", None),
        }
    }
}

/// Correction proposée pour une erreur de synchronisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixKind { Mail, Upn }

/// Comptes portant au moins une erreur de synchronisation (une ligne par erreur).
pub fn parse_sync_errors(body: &Value) -> Vec<SyncError> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let mut out = Vec::new();
    for u in body.get("value").and_then(Value::as_array).into_iter().flatten() {
        for err in u.get("onPremisesProvisioningErrors").and_then(Value::as_array).into_iter().flatten() {
            out.push(SyncError { user_id: s(u, "id"), display_name: s(u, "displayName"), upn: s(u, "userPrincipalName"),
                sam: s(u, "onPremisesSamAccountName"), category: s(err, "category"), property: s(err, "propertyCausingError"),
                value: s(err, "value"), occurred: s(err, "occurredDateTime") });
        }
    }
    out.sort_by(|a, b| b.occurred.cmp(&a.occurred));
    out
}

/// Corps de `assignLicense` : une licence ajoutée ou retirée.
pub fn assign_body(add: Option<&str>, remove: Option<&str>) -> Value {
    serde_json::json!({
        "addLicenses": add.map(|id| vec![serde_json::json!({"skuId": id, "disabledPlans": []})]).unwrap_or_default(),
        "removeLicenses": remove.map(|id| vec![id]).unwrap_or_default(),
    })
}

/// Échec d'une modification de licence, expliqué en français.
pub fn explain_license_error(status: u16, body: &Value) -> String {
    let detail = graph_error_message(body);
    let low = detail.to_lowercase();
    if status == 403 {
        "Microsoft Graph refuse la modification : l'application AD Web n'a pas la permission LicenseAssignment.ReadWrite.All. Sur la page Microsoft 365, cliquez « Se connecter à Microsoft 365 » pour l'ajouter (compte Administrateur général).".into()
    } else if low.contains("usage location") {
        "Pays d'utilisation non défini pour ce compte : renseignez le pays (attribut « c », ex. FR) dans l'AD et attendez la synchronisation, ou définissez « Emplacement d'utilisation » dans le centre d'administration Microsoft 365.".into()
    } else if low.contains("does not have any available licenses") || low.contains("not enough") {
        "Plus aucune licence disponible de ce type : achetez-en ou libérez-en une.".into()
    } else if detail.is_empty() { format!("Microsoft Graph : HTTP {status}") } else { format!("Microsoft Graph : HTTP {status} : {detail}") }
}

impl M365Client {
    /// Catalogue des licences du tenant.
    pub async fn skus(&self) -> Result<Vec<Sku>> {
        if !self.configured() { return Ok(Vec::new()); }
        Ok(parse_skus(&self.graph("/subscribedSkus").await?))
    }

    /// Permissions d'application effectivement accordées (revendication `roles` du jeton d'accès).
    pub async fn granted_roles(&self) -> Result<Vec<String>> {
        if !self.configured() { return Ok(Vec::new()); }
        Ok(token_roles(&self.access_token().await?))
    }

    /// Compte Microsoft 365 rapproché d'un compte AD : par UPN, puis (UPN différent dans Microsoft 365, ex.
    /// suffixe `.local` non routable) par l'UPN AD enregistré par la synchronisation, puis par identifiant AD.
    /// `None` s'il n'existe pas (pas encore synchronisé…). Un résultat ambigu n'est jamais retenu.
    pub async fn cloud_user(&self, upn: &str) -> Result<Option<CloudUser>> { self.cloud_user_for(upn, "").await }

    pub async fn cloud_user_for(&self, upn: &str, sam: &str) -> Result<Option<CloudUser>> {
        if !self.configured() { return Ok(None); }
        if !valid_upn(upn) { return Err(AdError::M365(format!("identifiant de connexion inutilisable : {upn}"))); }
        const SELECT: &str = "id,userPrincipalName,onPremisesUserPrincipalName,displayName,accountEnabled,usageLocation,assignedLicenses";
        let token = self.access_token().await?;
        let resp = self.http.get(format!("{}/users/{}", self.graph_base, upn.trim()))
            .query(&[("$select", SELECT)])
            .bearer_auth(&token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap_or_default();
        if status != 404 {
            if !(200..300).contains(&status) { return Err(AdError::M365(explain_graph_error(status, &body))); }
            return Ok(parse_cloud_user(&body));
        }
        // Repli : requête avancée (ConsistencyLevel: eventual) sur l'identité AD synchronisée.
        let quote = |v: &str| v.replace('\'', "''");
        let mut filters = vec![format!("onPremisesUserPrincipalName eq '{}'", quote(upn.trim()))];
        if crate::models::validate_sam(sam).is_ok() { filters.push(format!("onPremisesSamAccountName eq '{}'", quote(sam.trim()))); }
        for filter in filters {
            let resp = self.http.get(format!("{}/users", self.graph_base))
                .query(&[("$filter", filter.as_str()), ("$select", SELECT), ("$count", "true"), ("$top", "2")])
                .header("ConsistencyLevel", "eventual").bearer_auth(&token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
            if !resp.status().is_success() { continue; }
            let body: Value = resp.json().await.unwrap_or_default();
            if let Some([one]) = body.get("value").and_then(Value::as_array).map(Vec::as_slice) { return Ok(parse_cloud_user(one)); }
        }
        Ok(None)
    }

    /// Erreurs de synchronisation des comptes (lecture de `onPremisesProvisioningErrors`).
    pub async fn sync_errors(&self) -> Result<Vec<SyncError>> {
        if !self.configured() { return Ok(Vec::new()); }
        let body = self.graph("/users?$select=id,displayName,userPrincipalName,onPremisesSamAccountName,onPremisesProvisioningErrors&$top=999").await?;
        Ok(parse_sync_errors(&body))
    }

    /// Compte Microsoft 365 qui utilise déjà `value` (adresse ou UPN), en dehors de `except_id`.
    pub async fn value_owner(&self, value: &str, except_id: &str) -> Result<Option<(String, String)>> {
        let v = value.trim().trim_start_matches("SMTP:").trim_start_matches("smtp:");
        if !valid_upn(v) { return Ok(None); }
        let token = self.access_token().await?;
        let q = v.replace('\'', "''");
        let filter = format!("proxyAddresses/any(p:p eq 'smtp:{q}') or mail eq '{q}' or userPrincipalName eq '{q}'");
        let resp = self.http.get(format!("{}/users", self.graph_base))
            .query(&[("$filter", filter.as_str()), ("$select", "id,displayName,userPrincipalName"), ("$count", "true")])
            .header("ConsistencyLevel", "eventual").bearer_auth(token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        if !resp.status().is_success() { return Ok(None); }
        let body: Value = resp.json().await.unwrap_or_default();
        Ok(body.get("value").and_then(Value::as_array).into_iter().flatten()
            .find(|u| u.get("id").and_then(Value::as_str) != Some(except_id))
            .map(|u| (u.get("displayName").and_then(Value::as_str).unwrap_or_default().to_string(),
                      u.get("userPrincipalName").and_then(Value::as_str).unwrap_or_default().to_string())))
    }

    /// Comptes qui détiennent la licence `sku_id` (requête avancée Graph) ; `true` si la liste est tronquée.
    pub async fn license_holders(&self, sku_id: &str) -> Result<(Vec<CloudUser>, bool)> {
        if !crate::m365_connect::valid_guid(sku_id) { return Err(AdError::M365("identifiant de licence invalide".into())); }
        let token = self.access_token().await?;
        let filter = format!("assignedLicenses/any(x:x/skuId eq {sku_id})");
        let resp = self.http.get(format!("{}/users", self.graph_base))
            .query(&[("$filter", filter.as_str()), ("$count", "true"), ("$top", "999"),
                     ("$select", "id,userPrincipalName,onPremisesUserPrincipalName,displayName,accountEnabled,usageLocation,assignedLicenses")])
            .header("ConsistencyLevel", "eventual").bearer_auth(token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap_or_default();
        if !(200..300).contains(&status) { return Err(AdError::M365(explain_graph_error(status, &body))); }
        let mut users: Vec<CloudUser> = body.get("value").and_then(Value::as_array).map(|a| a.iter().filter_map(parse_cloud_user).collect()).unwrap_or_default();
        users.sort_by_key(|u| u.display_name.to_lowercase());
        Ok((users, body.get("@odata.nextLink").is_some()))
    }

    /// Retire en une fois toutes les licences `ids` du compte (départ d'un collaborateur).
    pub async fn remove_licenses(&self, user_id: &str, ids: &[String]) -> Result<()> {
        if ids.is_empty() { return Ok(()); }
        if !crate::m365_connect::valid_guid(user_id) { return Err(AdError::M365("identifiant de compte Microsoft 365 invalide".into())); }
        let token = self.access_token().await?;
        let resp = self.http.post(format!("{}/users/{user_id}/assignLicense", self.graph_base))
            .json(&serde_json::json!({"addLicenses": [], "removeLicenses": ids})).bearer_auth(token).send().await
            .map_err(|e| AdError::M365(network_error(e)))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) { return Ok(()); }
        let body: Value = resp.json().await.unwrap_or_default();
        Err(AdError::M365(explain_license_error(status, &body)))
    }

    /// Ajoute ou retire une licence (`assignLicense`) sur le compte d'identifiant Graph `user_id`.
    pub async fn assign_license(&self, user_id: &str, add: Option<&str>, remove: Option<&str>) -> Result<()> {
        if !crate::m365_connect::valid_guid(user_id) { return Err(AdError::M365("identifiant de compte Microsoft 365 invalide".into())); }
        let token = self.access_token().await?;
        let resp = self.http.post(format!("{}/users/{user_id}/assignLicense", self.graph_base))
            .json(&assign_body(add, remove)).bearer_auth(token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) { return Ok(()); }
        let body: Value = resp.json().await.unwrap_or_default();
        Err(AdError::M365(explain_license_error(status, &body)))
    }
}

/// Message d'erreur Graph/Entra lisible (`error.message` ou `error_description`), sans corps brut.
pub fn graph_error_message(body: &Value) -> String {
    let msg = body.pointer("/error/message").and_then(Value::as_str)
        .or_else(|| body.get("error_description").and_then(Value::as_str))
        .or_else(|| body.get("error").and_then(Value::as_str))
        .unwrap_or("");
    // Les descriptions Entra finissent par « Trace ID: … Timestamp: … » : inutile à l'écran.
    let msg = msg.split("\r\n").next().unwrap_or(msg).split(" Trace ID").next().unwrap_or(msg);
    msg.chars().take(300).collect::<String>().trim().to_string()
}

/// Code AADSTS d'une réponse Entra (`error_codes[0]` ou présent dans la description).
fn aadsts(body: &Value) -> Option<u64> {
    body.get("error_codes").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_u64)
}

/// Échec du jeton applicatif, expliqué en français.
pub fn explain_token_error(status: u16, body: &Value) -> String {
    let hint = match aadsts(body) {
        Some(7000215) => "secret client invalide (vérifier la valeur du secret, pas son identifiant)",
        Some(7000222) => "secret client expiré : en générer un nouveau ou relancer la connexion",
        Some(700016) => "application introuvable dans ce tenant (ID client ou ID de tenant erroné)",
        Some(90002) | Some(900023) => "tenant introuvable (ID de tenant erroné)",
        Some(7000112) => "application désactivée dans Entra ID",
        _ => "",
    };
    let detail = graph_error_message(body);
    match (hint.is_empty(), detail.is_empty()) {
        (false, _) => format!("connexion Microsoft refusée : {hint}"),
        (true, false) => format!("connexion Microsoft refusée (HTTP {status}) : {detail}"),
        (true, true) => format!("connexion Microsoft refusée (HTTP {status})"),
    }
}

/// Échec d'un appel Graph, expliqué en français.
pub fn explain_graph_error(status: u16, body: &Value) -> String {
    let detail = graph_error_message(body);
    match status {
        403 => "Microsoft Graph refuse la lecture : consentement administrateur manquant pour Organization.Read.All et User.Read.All (permissions d'application).".to_string(),
        401 => "Microsoft Graph refuse le jeton (permissions en cours de propagation ? réessayer dans une minute).".to_string(),
        _ if detail.is_empty() => format!("Microsoft Graph : HTTP {status}"),
        _ => format!("Microsoft Graph : HTTP {status} : {detail}"),
    }
}

/// Erreur réseau sans détail interne (URL comprise) : message court et actionnable.
pub fn network_error(e: reqwest::Error) -> String {
    if e.is_timeout() { "Microsoft injoignable (délai dépassé) : vérifier l'accès Internet du serveur (proxy, pare-feu)".into() }
    else if e.is_connect() { "Microsoft injoignable : vérifier l'accès Internet du serveur (DNS, proxy, pare-feu)".into() }
    else { format!("erreur réseau : {}", e.without_url()) }
}

/// Informations d'organisation Graph (lecture seule, jamais le token).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrganizationInfo {
    pub display_name: String,
    pub on_premises_sync_enabled: bool,
    pub on_premises_last_sync: Option<String>,
}

/// `/organization` -> nom + état de synchronisation on-premises.
pub fn parse_organization(body: &Value) -> OrganizationInfo {
    let item = body.get("value").and_then(Value::as_array).and_then(|a| a.first());
    let item = match item { Some(v) => v, None => return OrganizationInfo::default() };
    OrganizationInfo {
        display_name: item.get("displayName").and_then(Value::as_str).unwrap_or_default().to_string(),
        on_premises_sync_enabled: item.get("onPremisesSyncEnabled").and_then(Value::as_bool).unwrap_or(false),
        on_premises_last_sync: item.get("onPremisesLastSyncDateTime").and_then(Value::as_str).map(str::to_string),
    }
}

/// Vue Graph des comptes (lecture seule) : licences gaspillées, classement des comptes et UPN pour le
/// rapprochement avec l'AD.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsersOverview {
    pub wasted: usize,
    /// UPN de rapprochement : l'UPN **AD** enregistré par la synchronisation (`onPremisesUserPrincipalName`)
    /// pour un compte synchronisé, sinon l'UPN Microsoft 365. Invités exclus.
    pub upns: Vec<String>,
    /// Boîtes partagées probables : membre, sans licence, connexion bloquée, avec une adresse.
    pub shared: Vec<String>,
    /// Comptes actifs (connexion autorisée) sans aucune licence : (nom, UPN).
    pub unlicensed: Vec<(String, String)>,
    /// Comptes invités (externes), jamais listés.
    pub guests: usize,
    /// Plus de 999 comptes : seule la première page de Graph est lue.
    pub truncated: bool,
}

impl M365Client {
    /// GET uniquement, aucune écriture Graph.
    pub async fn users_overview(&self) -> Result<UsersOverview> {
        if !self.configured() { return Ok(UsersOverview::default()); }
        let body = self.graph("/users?$select=displayName,mail,userPrincipalName,onPremisesUserPrincipalName,accountEnabled,assignedLicenses,userType&$top=999").await?;
        Ok(parse_graph_users(&body))
    }
}

/// Réponse `/users` -> licences gaspillées, classement (boîtes partagées, comptes sans licence, invités) et UPN.
pub fn parse_graph_users(body: &Value) -> UsersOverview {
    let mut o = UsersOverview { wasted: count_wasted_licenses(body), truncated: body.get("@odata.nextLink").is_some(), ..Default::default() };
    let s = |u: &Value, k: &str| u.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    for u in body.get("value").and_then(Value::as_array).into_iter().flatten() {
        let upn = s(u, "userPrincipalName");
        if upn.contains("#EXT#") || s(u, "userType").eq_ignore_ascii_case("Guest") { o.guests += 1; continue; }
        let onprem = s(u, "onPremisesUserPrincipalName");
        o.upns.push(if onprem.is_empty() { upn.clone() } else { onprem });
        let licensed = u.get("assignedLicenses").and_then(Value::as_array).is_some_and(|v| !v.is_empty());
        if licensed { continue; }
        let enabled = u.get("accountEnabled").and_then(Value::as_bool).unwrap_or(false);
        let mail = s(u, "mail");
        if !enabled && !mail.is_empty() { o.shared.push(mail); }
        else if enabled { o.unlicensed.push((s(u, "displayName"), upn)); }
    }
    o.shared.sort_by_key(|m| m.to_lowercase());
    o.unlicensed.sort_by_key(|(n, _)| n.to_lowercase());
    o
}

/// Écarts d'UPN entre AD et Graph (comparaison insensible à la casse, résultat trié).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpnDiff {
    pub only_ad: Vec<String>,
    pub only_graph: Vec<String>,
    pub common: usize,
}

pub fn compare_upns(ad: &[String], graph: &[String]) -> UpnDiff {
    use std::collections::BTreeSet;
    let a: BTreeSet<String> = ad.iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect();
    let g: BTreeSet<String> = graph.iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect();
    UpnDiff {
        only_ad: a.difference(&g).cloned().collect(),
        only_graph: g.difference(&a).cloned().collect(),
        common: a.intersection(&g).count(),
    }
}

/// `subscribedSkus` -> usage ; les comptes désactivés sont comptés comme gaspillés.
pub fn parse_license_usage(body: &Value) -> Vec<LicenseUsage> {
    body.get("value").and_then(Value::as_array).map(|items| items.iter().map(|item| {
        let sku = item.get("skuPartNumber").and_then(Value::as_str).unwrap_or("inconnu").to_string();
        let purchased = item.pointer("/prepaidUnits/enabled").and_then(Value::as_u64).unwrap_or(0) as usize;
        let consumed = item.get("consumedUnits").and_then(Value::as_u64).unwrap_or(0) as usize;
        LicenseUsage { sku, assigned: consumed, purchased, available: purchased as isize - consumed as isize, wasted: 0 }
    }).collect()).unwrap_or_default()
}

/// Une boîte partagée est un utilisateur sans licence avec une adresse mail.
pub fn parse_shared_mailboxes(body: &Value) -> Vec<SharedMailbox> {
    body.get("value").and_then(Value::as_array).map(|items| items.iter().filter_map(|item| {
        let address = item.get("mail").and_then(Value::as_str).unwrap_or("");
        let licensed = item.get("assignedLicenses").and_then(Value::as_array)
            .map(|v| !v.is_empty()).unwrap_or(false);
        if address.is_empty() || licensed { return None; }
        let name = item.get("displayName").and_then(Value::as_str).unwrap_or(address);
        Some(SharedMailbox { address: address.to_string(), members: vec![name.to_string()] })
    }).collect()).unwrap_or_default()
}

/// Compte les licences attribuées à des comptes désactivés (gaspillage).
pub fn count_wasted_licenses(body: &Value) -> usize {
    body.get("value").and_then(Value::as_array).map(|users| users.iter()
        .filter(|u| u.get("accountEnabled").and_then(Value::as_bool) == Some(false))
        .map(|u| u.get("assignedLicenses").and_then(Value::as_array).map(|v| v.len()).unwrap_or(0))
        .sum()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn graph_users_overview_and_upn_comparison() {
        let body = json!({"value": [
            {"userPrincipalName":"Jean@exemple.fr","accountEnabled":false,"assignedLicenses":[{"skuId":"a"},{"skuId":"b"}]},
            {"userPrincipalName":"marie@exemple.fr","accountEnabled":true,"assignedLicenses":[{"skuId":"a"}]},
            {"userPrincipalName":"ext_x#EXT#@example.onmicrosoft.com","accountEnabled":true,"assignedLicenses":[]}
        ]});
        let o = parse_graph_users(&body);
        assert_eq!((o.wasted, o.upns.len(), o.truncated, o.guests), (2, 2, false, 1));
        assert!(parse_graph_users(&json!({"value": [], "@odata.nextLink": "x"})).truncated);
        let d = compare_upns(&["jean@exemple.fr".into(), "bob@exemple.fr".into()], &o.upns);
        assert_eq!((d.common, d.only_ad.clone(), d.only_graph.clone()),
            (1, vec!["bob@exemple.fr".to_string()], vec!["marie@exemple.fr".to_string()]));
    }

    #[test]
    fn accounts_are_classified_and_matched_on_the_ad_upn() {
        let body = json!({"value": [
            {"displayName":"Contact","mail":"contact@exemple.fr","userPrincipalName":"contact@exemple.fr","accountEnabled":false,"assignedLicenses":[],"userType":"Member"},
            {"displayName":"Paul","mail":"paul@exemple.fr","userPrincipalName":"paul@exemple.fr","accountEnabled":true,"assignedLicenses":[],"userType":"Member"},
            {"displayName":"Invité","mail":"x@gmail.com","userPrincipalName":"x_gmail.com#EXT#@t.onmicrosoft.com","accountEnabled":true,"assignedLicenses":[],"userType":"Guest"},
            {"displayName":"Poste","userPrincipalName":"asus-pc3@t.onmicrosoft.com","onPremisesUserPrincipalName":"asus-pc3@exemple.local","accountEnabled":true,"assignedLicenses":[{"skuId":"a"}],"userType":"Member"}
        ]});
        let o = parse_graph_users(&body);
        assert_eq!(o.shared, ["contact@exemple.fr"], "connexion bloquée + sans licence = boîte partagée");
        assert_eq!(o.unlicensed, [("Paul".to_string(), "paul@exemple.fr".to_string())]);
        assert_eq!(o.guests, 1, "invité jamais listé");
        let d = compare_upns(&["asus-pc3@exemple.local".into()], &o.upns);
        assert_eq!((d.common, d.only_ad.len()), (1, 0), "rapproché par l'UPN AD synchronisé");
    }

    #[test]
    fn eea_licences_and_token_roles() {
        assert_eq!(sku_label("Microsoft_365_Business_Basic_EEA_(no_Teams)"), "Microsoft 365 Business Basic (sans Teams)");
        assert_eq!(sku_label("O365_BUSINESS_PREMIUM"), "Microsoft 365 Business Standard");
        use base64::Engine;
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"roles":["User.Read.All","LicenseAssignment.ReadWrite.All"]}"#);
        assert_eq!(token_roles(&format!("h.{p}.s")), ["User.Read.All", "LicenseAssignment.ReadWrite.All"]);
        assert!(token_roles("opaque").is_empty());
    }

    #[test]
    fn parses_organization_payload() {
        let body = serde_json::json!({"value": [{
            "displayName":"Exemple","onPremisesSyncEnabled":true,"onPremisesLastSyncDateTime":"2026-11-26T07:00:00Z"
        }]});
        let o = parse_organization(&body);
        assert_eq!(o.display_name, "Exemple");
        assert!(o.on_premises_sync_enabled);
        assert_eq!(o.on_premises_last_sync.as_deref(), Some("2026-11-26T07:00:00Z"));
        assert_eq!(parse_organization(&serde_json::json!({"value": []})), OrganizationInfo::default());
    }

    #[test]
    fn parses_license_payload() {
        let body = json!({"value": [{"skuPartNumber":"ENTERPRISEPACK","prepaidUnits":{"enabled":10},"consumedUnits":7}]});
        let usage = parse_license_usage(&body);
        assert_eq!(usage[0].purchased, 10);
        assert_eq!(usage[0].assigned, 7);
        assert_eq!(usage[0].available, 3);
    }

    #[test]
    fn filters_licensed_users_out_of_shared_mailboxes() {
        let body = json!({"value": [
            {"mail":"contact@exemple.fr","displayName":"Contact","assignedLicenses":[]},
            {"mail":"jean@exemple.fr","displayName":"Jean","assignedLicenses":[{"skuId":"x"}]}
        ]});
        let boxes = parse_shared_mailboxes(&body);
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].address, "contact@exemple.fr");
    }

    #[test]
    fn credentials_hot_swap_and_secret_never_in_debug() {
        let c = M365Client::new(String::new(), String::new(), String::new());
        assert!(!c.configured());
        c.set_credentials(M365Credentials { tenant_id: "t".into(), client_id: "c".into(), client_secret: "S3CRET".into(), ..Default::default() });
        assert!(c.configured());
        assert!(c.credentials().client_secret.is_empty());
        assert!(!format!("{c:?}").contains("S3CRET"));
        let full = M365Credentials { client_secret: "S3CRET".into(), ..Default::default() };
        assert!(!format!("{full:?}").contains("S3CRET"));
        let future = M365Credentials { secret_expires: (chrono::Utc::now() + chrono::Duration::days(40)).to_rfc3339(), ..Default::default() };
        assert!(matches!(future.secret_days_left(), Some(39..=40)));
    }

    #[test]
    fn token_errors_are_explained() {
        let b = json!({"error":"invalid_client","error_codes":[7000222],"error_description":"AADSTS7000222: expired. Trace ID: x"});
        assert!(explain_token_error(401, &b).contains("expiré"));
        let b = json!({"error":"unauthorized_client","error_description":"AADSTS700016: Application not found. Trace ID: abc"});
        let m = explain_token_error(400, &b);
        assert!(m.contains("AADSTS700016") && !m.contains("Trace ID"));
        assert!(explain_graph_error(403, &json!({})).contains("consentement"));
    }

    #[test]
    fn skus_users_and_license_bodies() {
        let skus = parse_skus(&serde_json::json!({"value":[
            {"skuId":"a-1","skuPartNumber":"SPB","capabilityStatus":"Enabled","consumedUnits":9,"prepaidUnits":{"enabled":10}},
            {"skuId":"b-2","skuPartNumber":"O365_BUSINESS_ESSENTIALS","capabilityStatus":"Enabled","consumedUnits":3,"prepaidUnits":{"enabled":3}},
            {"skuId":"c-3","skuPartNumber":"OLD","capabilityStatus":"Suspended","consumedUnits":0,"prepaidUnits":{"enabled":5}}]}));
        assert_eq!(skus.iter().map(|s| (s.label(), s.available())).collect::<Vec<_>>(),
                   [("Microsoft 365 Business Basic".to_string(), 0), ("Microsoft 365 Business Premium".to_string(), 1)], "licences suspendues exclues");
        assert_eq!(sku_label("XYZ"), "XYZ");
        let u = parse_cloud_user(&serde_json::json!({"id":"11111111-2222-3333-4444-555555555555","userPrincipalName":"j@x.fr",
            "accountEnabled":true,"usageLocation":"FR","assignedLicenses":[{"skuId":"a-1","disabledPlans":[]}]})).unwrap();
        assert_eq!((u.licenses.as_slice(), u.usage_location.as_str()), (["a-1".to_string()].as_slice(), "FR"));
        assert!(valid_upn("jean.dupont@example.fr") && valid_upn("o'neil@x.fr"));
        for bad in ["", "sans-arobase", "a@b/../me", "a@b?x=1", "a@b#x", "a b@c"] { assert!(!valid_upn(bad), "{bad}"); }
        assert_eq!(assign_body(Some("a-1"), None).to_string(), r#"{"addLicenses":[{"disabledPlans":[],"skuId":"a-1"}],"removeLicenses":[]}"#);
        assert_eq!(assign_body(None, Some("a-1")).to_string(), r#"{"addLicenses":[],"removeLicenses":["a-1"]}"#);
        assert!(explain_license_error(403, &serde_json::json!({})).contains("LicenseAssignment.ReadWrite.All"));
        assert!(explain_license_error(400, &serde_json::json!({"error":{"message":"License assignment failed because service plans require usage location."}})).contains("Pays d'utilisation"));
    }

    #[test]
    fn provisioning_errors_are_listed_and_explained() {
        let body = json!({"value":[
            {"id":"1","displayName":"Jean","userPrincipalName":"jean1234@t.onmicrosoft.com","onPremisesSamAccountName":"jdupont",
             "onPremisesProvisioningErrors":[{"category":"PropertyConflict","propertyCausingError":"UserPrincipalName","value":"jean@exemple.fr","occurredDateTime":"2026-11-30T10:00:00Z"}]},
            {"id":"2","displayName":"Ok","onPremisesProvisioningErrors":[]},
            {"id":"3","displayName":"Marie","onPremisesSamAccountName":"mmartin","onPremisesProvisioningErrors":[{"category":"PropertyConflict","propertyCausingError":"ProxyAddresses","value":"SMTP:contact@exemple.fr","occurredDateTime":"2026-11-30T11:00:00Z"}]}]});
        let v = parse_sync_errors(&body);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].sam.as_str(), v[0].explain().1), ("mmartin", Some(FixKind::Mail)), "plus récent d'abord");
        assert_eq!(v[1].explain().1, Some(FixKind::Upn));
    }
}
