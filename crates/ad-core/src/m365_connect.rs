//! Connexion à Microsoft 365 en un clic : un administrateur valide un code (flux « device code »,
//! aucune URL de retour à déclarer), puis l'application Entra en lecture seule est créée et
//! autorisée pour lui. Le jeton délégué reste en mémoire le temps de la création, jamais stocké.

use crate::{AdError, Result, m365::{M365Credentials, explain_token_error, graph_error_message, network_error}};
use reqwest::Client;
use serde_json::{Value, json};

/// Application publique Microsoft « Microsoft Graph Command Line Tools » (celle de Connect-MgGraph).
pub const GRAPH_CLI_CLIENT_ID: &str = "14d82eec-204b-4c2f-b7e8-296a70dab67e";
/// Application Microsoft Graph (ressource des permissions).
pub const GRAPH_RESOURCE_APP_ID: &str = "00000003-0000-0000-c000-000000000000";
/// Permissions d'application accordées : lecture de l'organisation et des comptes, et attribution des licences
/// (`LicenseAssignment.ReadWrite.All` ne permet que de modifier les licences, pas les comptes eux-mêmes).
pub const REQUIRED_ROLES: [&str; 3] = ["Organization.Read.All", "User.Read.All", "LicenseAssignment.ReadWrite.All"];
/// Droits délégués demandés à l'administrateur, le temps de créer l'application.
const DELEGATED_SCOPES: &str = "https://graph.microsoft.com/Application.ReadWrite.All \
https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All https://graph.microsoft.com/Organization.Read.All";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    Pending,
    SlowDown,
    Token(String),
    Failed(String),
}

/// GUID au format canonique (ID de tenant, ID client).
pub fn valid_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5 && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn parse_device_code(body: &Value) -> Result<DeviceCode> {
    let s = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let n = |k: &str, d: u64| body.get(k).and_then(Value::as_u64).unwrap_or(d);
    let dc = DeviceCode { device_code: s("device_code"), user_code: s("user_code"),
        verification_uri: s("verification_uri"), expires_in: n("expires_in", 900), interval: n("interval", 5).clamp(2, 30) };
    if dc.device_code.is_empty() || dc.user_code.is_empty() || !dc.verification_uri.starts_with("https://") {
        return Err(AdError::M365(format!("code de connexion non délivré : {}", graph_error_message(body))));
    }
    Ok(dc)
}

/// Réponse du jeton pendant l'attente de l'administrateur.
pub fn parse_poll(success: bool, body: &Value) -> Poll {
    if success {
        return match body.get("access_token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Poll::Token(t.to_string()),
            _ => Poll::Failed("jeton absent de la réponse Microsoft".into()),
        };
    }
    match body.get("error").and_then(Value::as_str).unwrap_or_default() {
        "authorization_pending" => Poll::Pending,
        "slow_down" => Poll::SlowDown,
        "authorization_declined" => Poll::Failed("connexion refusée sur la page Microsoft".into()),
        "expired_token" | "code_expired" => Poll::Failed("code expiré : relancer la connexion".into()),
        "bad_verification_code" => Poll::Failed("code de vérification inconnu : relancer la connexion".into()),
        _ => Poll::Failed(explain_token_error(400, body)),
    }
}

/// Identifiants des rôles d'application voulus, lus sur le principal de service Microsoft Graph du tenant.
pub fn role_ids(graph_sp: &Value) -> Result<Vec<String>> {
    let roles = graph_sp.get("appRoles").and_then(Value::as_array).cloned().unwrap_or_default();
    REQUIRED_ROLES.iter().map(|want| roles.iter()
        .find(|r| r.get("value").and_then(Value::as_str) == Some(want))
        .and_then(|r| r.get("id").and_then(Value::as_str)).map(str::to_string)
        .ok_or_else(|| AdError::M365(format!("permission {want} introuvable sur Microsoft Graph"))))
        .collect()
}

/// Déclaration des permissions de l'application (visible dans le portail Entra).
pub fn required_resource_access(role_ids: &[String]) -> Value {
    json!([{ "resourceAppId": GRAPH_RESOURCE_APP_ID,
             "resourceAccess": role_ids.iter().map(|id| json!({"id": id, "type": "Role"})).collect::<Vec<_>>() }])
}

/// Explication d'un refus pendant la création de l'application.
fn explain_provision(step: &str, status: u16, body: &Value) -> AdError {
    let detail = graph_error_message(body);
    let hint = if status == 403 || detail.contains("Insufficient privileges") || detail.contains("Authorization_RequestDenied") {
        " : le compte utilisé doit être Administrateur général (ou Administrateur de rôle privilégié) du tenant"
    } else { "" };
    AdError::M365(format!("{step} refusé (HTTP {status}){hint}{}", if hint.is_empty() && !detail.is_empty() { format!(" : {detail}") } else { String::new() }))
}

pub struct Connector {
    http: Client,
    login_base: String,
    graph_base: String,
}

impl Connector {
    pub fn new(login_base: &str, graph_base: &str) -> Self {
        Self { http: crate::m365::http_client(), login_base: login_base.trim_end_matches('/').into(),
               graph_base: graph_base.trim_end_matches('/').into() }
    }

    pub async fn start(&self) -> Result<DeviceCode> {
        let resp = self.http.post(format!("{}/organizations/oauth2/v2.0/devicecode", self.login_base))
            .form(&[("client_id", GRAPH_CLI_CLIENT_ID), ("scope", DELEGATED_SCOPES)])
            .send().await.map_err(|e| AdError::M365(network_error(e)))?;
        let body: Value = resp.json().await.unwrap_or_default();
        parse_device_code(&body)
    }

    pub async fn poll(&self, device_code: &str) -> Poll {
        let resp = self.http.post(format!("{}/organizations/oauth2/v2.0/token", self.login_base))
            .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("client_id", GRAPH_CLI_CLIENT_ID), ("device_code", device_code)])
            .send().await;
        match resp {
            Ok(r) => { let ok = r.status().is_success(); parse_poll(ok, &r.json().await.unwrap_or_default()) }
            // Coupure passagère : on retente au tour suivant plutôt que d'abandonner.
            Err(_) => Poll::Pending,
        }
    }

    async fn call(&self, token: &str, step: &str, req: reqwest::RequestBuilder) -> Result<Value> {
        let resp = req.bearer_auth(token).send().await.map_err(|e| AdError::M365(network_error(e)))?;
        let status = resp.status().as_u16();
        let body: Value = if status == 204 { Value::Null } else { resp.json().await.unwrap_or_default() };
        if !(200..300).contains(&status) { return Err(explain_provision(step, status, &body)); }
        Ok(body)
    }

    async fn get(&self, token: &str, step: &str, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        self.call(token, step, self.http.get(format!("{}{path}", self.graph_base)).query(query)).await
    }

    async fn post(&self, token: &str, step: &str, path: &str, body: Value) -> Result<Value> {
        self.call(token, step, self.http.post(format!("{}{path}", self.graph_base)).json(&body)).await
    }

    /// Crée (ou réutilise, s'il porte déjà ce nom) l'application, accorde les permissions de lecture
    /// et génère un nouveau secret. `progress` reçoit le libellé de chaque étape.
    pub async fn provision(&self, token: &str, app_name: &str, progress: &(dyn Fn(&str) + Sync)) -> Result<M365Credentials> {
        progress("Lecture du tenant");
        let org = self.get(token, "Lecture du tenant", "/organization", &[("$select", "id")]).await?;
        let tenant_id = org.pointer("/value/0/id").and_then(Value::as_str).unwrap_or_default().to_string();
        if !valid_guid(&tenant_id) { return Err(AdError::M365("identifiant du tenant introuvable".into())); }

        let graph_sp = self.get(token, "Lecture de Microsoft Graph",
            &format!("/servicePrincipals(appId='{GRAPH_RESOURCE_APP_ID}')"), &[("$select", "id,appRoles")]).await?;
        let graph_sp_id = graph_sp.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        let roles = role_ids(&graph_sp)?;
        let access = required_resource_access(&roles);

        progress("Création de l'application");
        let filter = format!("displayName eq '{}'", app_name.replace('\'', "''"));
        let found = self.get(token, "Recherche de l'application", "/applications", &[("$filter", &filter), ("$select", "id,appId")]).await?;
        let (object_id, app_id) = match found.pointer("/value/0") {
            Some(a) => {
                let id = a.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
                self.call(token, "Mise à jour de l'application", self.http.patch(format!("{}/applications/{id}", self.graph_base))
                    .json(&json!({"requiredResourceAccess": access}))).await?;
                (id, a.get("appId").and_then(Value::as_str).unwrap_or_default().to_string())
            }
            None => {
                let a = self.post(token, "Création de l'application", "/applications", json!({
                    "displayName": app_name, "signInAudience": "AzureADMyOrg",
                    "notes": "AD Web : lecture des comptes et de l'organisation, attribution des licences. Créée par l'assistant de connexion.",
                    "requiredResourceAccess": access })).await?;
                (a.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
                 a.get("appId").and_then(Value::as_str).unwrap_or_default().to_string())
            }
        };
        if object_id.is_empty() || !valid_guid(&app_id) { return Err(AdError::M365("application créée sans identifiant".into())); }

        let sps = self.get(token, "Recherche du principal de service", "/servicePrincipals",
            &[("$filter", &format!("appId eq '{app_id}'")), ("$select", "id")]).await?;
        let sp_id = match sps.pointer("/value/0/id").and_then(Value::as_str) {
            Some(id) => id.to_string(),
            None => self.post(token, "Création du principal de service", "/servicePrincipals", json!({"appId": app_id})).await?
                .get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
        };

        progress("Consentement administrateur");
        let existing = self.get(token, "Lecture des permissions", &format!("/servicePrincipals/{sp_id}/appRoleAssignments"), &[]).await?;
        let granted: Vec<&str> = existing.get("value").and_then(Value::as_array).map(|a| a.iter()
            .filter_map(|r| r.get("appRoleId").and_then(Value::as_str)).collect()).unwrap_or_default();
        for role in roles.iter().filter(|r| !granted.contains(&r.as_str())) {
            self.post(token, "Consentement administrateur", &format!("/servicePrincipals/{sp_id}/appRoleAssignments"),
                json!({"principalId": sp_id, "resourceId": graph_sp_id, "appRoleId": role})).await?;
        }

        progress("Génération du secret");
        let pw = self.post(token, "Génération du secret", &format!("/applications/{object_id}/addPassword"),
            json!({"passwordCredential": {"displayName": format!("AD Web {}", chrono::Utc::now().format("%Y-%m-%d"))}})).await?;
        let secret = pw.get("secretText").and_then(Value::as_str).unwrap_or_default().to_string();
        if secret.is_empty() { return Err(AdError::M365("secret non délivré par Microsoft".into())); }
        Ok(M365Credentials {
            tenant_id, client_id: app_id, client_secret: secret, app_object_id: object_id, app_name: app_name.into(),
            secret_expires: pw.get("endDateTime").and_then(Value::as_str).unwrap_or_default().to_string(),
            connected_at: chrono::Utc::now().to_rfc3339(), source: "assistant".into(), connected_by: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_validation() {
        assert!(valid_guid("14d82eec-204b-4c2f-b7e8-296a70dab67e"));
        assert!(!valid_guid("14d82eec-204b-4c2f-b7e8-296a70dab67"));
        assert!(!valid_guid("example.onmicrosoft.com"));
        assert!(!valid_guid("14d82eec-204b-4c2f-b7e8-296a70dab67g"));
    }

    #[test]
    fn device_code_and_poll_parsing() {
        let dc = parse_device_code(&json!({"device_code":"D","user_code":"ABCD1234","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":5})).unwrap();
        assert_eq!((dc.user_code.as_str(), dc.interval), ("ABCD1234", 5));
        assert!(parse_device_code(&json!({"error":"invalid_client","error_description":"AADSTS700016: x"})).is_err());
        assert_eq!(parse_poll(false, &json!({"error":"authorization_pending"})), Poll::Pending);
        assert_eq!(parse_poll(false, &json!({"error":"slow_down"})), Poll::SlowDown);
        assert_eq!(parse_poll(true, &json!({"access_token":"T"})), Poll::Token("T".into()));
        assert!(matches!(parse_poll(false, &json!({"error":"expired_token"})), Poll::Failed(m) if m.contains("expiré")));
        assert!(matches!(parse_poll(false, &json!({"error":"authorization_declined"})), Poll::Failed(_)));
    }

    #[test]
    fn roles_resolved_by_value_only() {
        let sp = json!({"id":"g","appRoles":[
            {"value":"User.Read.All","id":"df021288-bdef-4463-88db-98f22de89214"},
            {"value":"Organization.Read.All","id":"498476ce-e0fe-48b0-b801-37ba7e2685c6"},
            {"value":"LicenseAssignment.ReadWrite.All","id":"5facf0c1-8979-4e95-abcf-ff3d079771c0"},
            {"value":"User.ReadWrite.All","id":"x"}]});
        let ids = role_ids(&sp).unwrap();
        assert_eq!(ids, vec!["498476ce-e0fe-48b0-b801-37ba7e2685c6".to_string(), "df021288-bdef-4463-88db-98f22de89214".to_string(),
                             "5facf0c1-8979-4e95-abcf-ff3d079771c0".to_string()]);
        let access = required_resource_access(&ids);
        assert_eq!(access[0]["resourceAccess"].as_array().unwrap().len(), 3);
        assert!(access.to_string().contains("\"Role\"") && !access.to_string().contains("\"x\""), "jamais User.ReadWrite.All");
        assert!(role_ids(&json!({"appRoles":[]})).is_err());
    }

    #[test]
    fn provision_refusal_explains_required_role() {
        let e = explain_provision("Création de l'application", 403,
            &json!({"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}));
        assert!(e.to_string().contains("Administrateur général"));
    }
}
