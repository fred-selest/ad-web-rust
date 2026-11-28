//! Microsoft 365 : licenses et boîtes partagées via Microsoft Graph.
//! Aucun secret n'est journalisé ; le token est gardé en mémoire.

use crate::{AdError, Result, models::{LicenseUsage, SharedMailbox}};
use reqwest::Client;
use serde_json::Value;
use std::time::{Duration, Instant};

pub struct M365Client {
    http: Client,
    tenant_id: String,
    client_id: String,
    client_secret: String,
    token: std::sync::Mutex<Option<(String, Instant)>>,
}

impl std::fmt::Debug for M365Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("M365Client").field("tenant_id", &self.tenant_id).finish_non_exhaustive()
    }
}

impl M365Client {
    pub fn new(tenant_id: String, client_id: String, client_secret: String) -> Self {
        Self { http: Client::new(), tenant_id, client_id, client_secret, token: std::sync::Mutex::new(None) }
    }

    pub fn configured(&self) -> bool {
        !self.tenant_id.is_empty() && !self.client_id.is_empty() && !self.client_secret.is_empty()
    }

    async fn access_token(&self) -> Result<String> {
        if let Some((token, at)) = self.token.lock().map_err(|_| AdError::M365("verrou token".into()))?.as_ref() {
            if at.elapsed() < Duration::from_secs(3000) {
                return Ok(token.clone());
            }
        }
        let url = format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", self.tenant_id);
        let resp = self.http.post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("scope", "https://graph.microsoft.com/.default"),
            ])
            .send().await.map_err(|e| AdError::M365(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AdError::M365(format!("token HTTP {}", resp.status())));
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
        let resp = self.http.get(format!("https://graph.microsoft.com/v1.0{path}"))
            .bearer_auth(token).send().await.map_err(|e| AdError::M365(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AdError::M365(format!("Graph HTTP {}", resp.status())));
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

/// Vue Graph des comptes (lecture seule) : licences gaspillées et UPN pour le rapprochement avec l'AD.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsersOverview {
    pub wasted: usize,
    pub upns: Vec<String>,
    /// Plus de 999 comptes : seule la première page de Graph est lue.
    pub truncated: bool,
}

impl M365Client {
    /// GET uniquement, aucune écriture Graph.
    pub async fn users_overview(&self) -> Result<UsersOverview> {
        if !self.configured() { return Ok(UsersOverview::default()); }
        let body = self.graph("/users?$select=userPrincipalName,accountEnabled,assignedLicenses&$top=999").await?;
        Ok(parse_graph_users(&body))
    }
}

/// Réponse `/users` -> licences gaspillées + UPN (comptes invités `#EXT#` exclus).
pub fn parse_graph_users(body: &Value) -> UsersOverview {
    let upns = body.get("value").and_then(Value::as_array).map(|items| items.iter()
        .filter_map(|u| u.get("userPrincipalName").and_then(Value::as_str))
        .filter(|u| !u.contains("#EXT#"))
        .map(str::to_string).collect()).unwrap_or_default();
    UsersOverview { wasted: count_wasted_licenses(body), upns, truncated: body.get("@odata.nextLink").is_some() }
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
            {"userPrincipalName":"Jean@selest.info","accountEnabled":false,"assignedLicenses":[{"skuId":"a"},{"skuId":"b"}]},
            {"userPrincipalName":"marie@selest.info","accountEnabled":true,"assignedLicenses":[{"skuId":"a"}]},
            {"userPrincipalName":"ext_x#EXT#@selest.onmicrosoft.com","accountEnabled":true,"assignedLicenses":[]}
        ]});
        let o = parse_graph_users(&body);
        assert_eq!((o.wasted, o.upns.len(), o.truncated), (2, 2, false));
        assert!(parse_graph_users(&json!({"value": [], "@odata.nextLink": "x"})).truncated);
        let d = compare_upns(&["jean@selest.info".into(), "bob@selest.info".into()], &o.upns);
        assert_eq!((d.common, d.only_ad.clone(), d.only_graph.clone()),
            (1, vec!["bob@selest.info".to_string()], vec!["marie@selest.info".to_string()]));
    }

    #[test]
    fn parses_organization_payload() {
        let body = serde_json::json!({"value": [{
            "displayName":"Selest","onPremisesSyncEnabled":true,"onPremisesLastSyncDateTime":"2026-11-26T07:00:00Z"
        }]});
        let o = parse_organization(&body);
        assert_eq!(o.display_name, "Selest");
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
            {"mail":"contact@selest.info","displayName":"Contact","assignedLicenses":[]},
            {"mail":"jean@selest.info","displayName":"Jean","assignedLicenses":[{"skuId":"x"}]}
        ]});
        let boxes = parse_shared_mailboxes(&body);
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].address, "contact@selest.info");
    }
}