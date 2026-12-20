//! Cloud & Proxmox VE host discovery and vault synchronization
//! (Hetzner Cloud, DigitalOcean, Proxmox VE, Vultr).

use std::time::Duration;

use axum::extract::{Path, State};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use termoak_core::Id;
use termoak_core::model::{Host, HostSettings, SecretUpdate, VaultRole};
use termoak_core::store::{CLOUD_PROVIDERS, CloudIntegration, NewCloudIntegration};

use crate::egress::Egress;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vaults::AccessCtx;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/cloud/integrations", get(list).post(create))
        .route("/api/v1/cloud/integrations/{id}", delete(remove))
        .route("/api/v1/cloud/integrations/{id}/sync", post(sync_now))
}

#[derive(Debug, Deserialize)]
struct CreateIntegration {
    vault_id: Option<Id>,
    provider: String,
    name: String,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    default_user: Option<String>,
    #[serde(default)]
    tag_prefix: Option<String>,
    token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredHost {
    pub external_id: String,
    pub label: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Serialize)]
struct SyncReport {
    discovered: usize,
    created: usize,
    updated: usize,
    hosts: Vec<DiscoveredHost>,
}

async fn list(
    State(st): State<AppState>,
    ctx: AccessCtx,
) -> ApiResult<Json<Value>> {
    let items: Vec<CloudIntegration> = st.store.list_cloud_integrations(ctx.id()).await?;
    Ok(Json(json!({
        "providers": CLOUD_PROVIDERS,
        "integrations": items,
    })))
}

async fn create(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Json(req): Json<CreateIntegration>,
) -> ApiResult<Json<CloudIntegration>> {
    let vault_id = req.vault_id.unwrap_or(ctx.personal());
    ctx.access.require(vault_id, VaultRole::Editor)?;
    let provider = req.provider.trim().to_lowercase();
    if !CLOUD_PROVIDERS.contains(&provider.as_str()) {
        return Err(ApiError::bad_request("unknown cloud provider").with_code("unknown_provider"));
    }
    if provider == "proxmox" {
        let Some(ep) = req.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(
                ApiError::bad_request("Proxmox requires an endpoint URL").with_code("invalid_url")
            );
        };
        Egress::new(&st.config.ai.allowed_custom_urls)
            .check_url(ep)
            .map_err(|e| ApiError::bad_request(e.to_string()).with_code("invalid_url"))?;
    }
    let created = st
        .store
        .create_cloud_integration(NewCloudIntegration {
            owner_id: ctx.id(),
            vault_id,
            provider: &provider,
            name: &req.name,
            endpoint: req.endpoint.as_deref(),
            default_user: req.default_user.as_deref().unwrap_or("root"),
            tag_prefix: req.tag_prefix.as_deref(),
            token: &req.token,
        })
        .await?;
    let _ = st
        .store
        .audit_vault(
            ctx.id(),
            &ctx.actor(),
            "cloud.integration.create",
            Some(created.id.to_string()),
            json!({"provider": created.provider, "name": created.name}),
            vault_id,
        )
        .await;
    Ok(Json(created))
}

async fn remove(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    let deleted = st.store.delete_cloud_integration(ctx.id(), id).await?;
    Ok(Json(json!({"deleted": deleted})))
}

async fn sync_now(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<SyncReport>> {
    let Some(secret) = st.store.cloud_integration_secret(ctx.id(), id).await? else {
        return Err(ApiError::not_found("cloud integration not found"));
    };
    let integ = &secret.integration;
    ctx.access.require(integ.vault_id, VaultRole::Editor)?;

    let discovered = match fetch_provider(
        &integ.provider,
        integ.endpoint.as_deref(),
        &secret.token,
        &st.config.ai.allowed_custom_urls,
    )
    .await
    {
        Ok(list) => list,
        Err(e) => {
            let _ = st
                .store
                .record_cloud_sync(ctx.id(), id, 0, Some(e.clone()))
                .await;
            return Err(ApiError::bad_request(e).with_code("cloud_sync_failed"));
        }
    };

    let existing = st
        .store
        .list_in::<Host>(&ctx.access, Some(integ.vault_id))
        .await?;
    let mut created = 0usize;
    let mut updated = 0usize;
    let prefix = integ
        .tag_prefix
        .as_deref()
        .unwrap_or(integ.provider.as_str())
        .to_string();

    for d in &discovered {
        let ext_tag = format!("cloud:{}:{}", integ.provider, d.external_id);
        let mut tags = vec![prefix.clone(), ext_tag.clone()];
        for t in &d.tags {
            if !t.is_empty() && !tags.contains(t) {
                tags.push(t.clone());
            }
        }
        let matched = existing
            .iter()
            .find(|r| r.data.tags.contains(&ext_tag) || r.data.address == d.address);
        if let Some(rec) = matched {
            let mut host = rec.data.clone();
            let mut changed = false;
            if host.address != d.address {
                host.address = d.address.clone();
                changed = true;
            }
            if host.label != d.label {
                host.label = d.label.clone();
                changed = true;
            }
            if d.os.is_some() && host.os != d.os {
                host.os = d.os.clone();
                changed = true;
            }
            if d.os_version.is_some() && host.os_version != d.os_version {
                host.os_version = d.os_version.clone();
                changed = true;
            }
            for t in &tags {
                if !host.tags.contains(t) {
                    host.tags.push(t.clone());
                    changed = true;
                }
            }
            if changed {
                st.store
                    .save_in(&ctx.access, integ.vault_id, host, SecretUpdate::Keep, None)
                    .await?;
                updated += 1;
            }
        } else {
            let host = Host {
                id: Id::nil(),
                label: d.label.clone(),
                address: d.address.clone(),
                group_id: None,
                tags,
                settings: HostSettings {
                    username: Some(integ.default_user.clone()),
                    ..Default::default()
                },
                notes: d.notes.clone(),
                color: None,
                os: d.os.clone(),
                os_version: d.os_version.clone(),
                favorite: false,
                protocol: Default::default(),
                icon: None,
            };
            st.store
                .save_in(&ctx.access, integ.vault_id, host, SecretUpdate::Keep, None)
                .await?;
            created += 1;
        }
    }

    st.store
        .record_cloud_sync(ctx.id(), id, discovered.len() as i64, None)
        .await?;
    let _ = st
        .store
        .audit_vault(
            ctx.id(),
            &ctx.actor(),
            "cloud.integration.sync",
            Some(id.to_string()),
            json!({"provider": integ.provider, "discovered": discovered.len(), "created": created, "updated": updated}),
            integ.vault_id,
        )
        .await;

    Ok(Json(SyncReport {
        discovered: discovered.len(),
        created,
        updated,
        hosts: discovered,
    }))
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("Termoak/0.8")
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch_provider(
    provider: &str,
    endpoint: Option<&str>,
    token: &str,
    allowed_urls: &[String],
) -> Result<Vec<DiscoveredHost>, String> {
    let client = http_client()?;
    match provider {
        "hetzner" => {
            let resp = client
                .get("https://api.hetzner.cloud/v1/servers?per_page=50")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("Hetzner request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Hetzner API returned {}", resp.status()));
            }
            let body: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(parse_hetzner(&body))
        }
        "digitalocean" => {
            let resp = client
                .get("https://api.digitalocean.com/v2/droplets?per_page=200")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("DigitalOcean request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("DigitalOcean API returned {}", resp.status()));
            }
            let body: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(parse_digitalocean(&body))
        }
        "vultr" => {
            let resp = client
                .get("https://api.vultr.com/v2/instances?per_page=500")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("Vultr request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Vultr API returned {}", resp.status()));
            }
            let body: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(parse_vultr(&body))
        }
        "proxmox" => {
            let ep = endpoint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing Proxmox endpoint URL".to_string())?;
            Egress::new(allowed_urls)
                .check_url(ep)
                .map_err(|e| e.to_string())?;
            let url = format!("{}/api2/json/cluster/resources?type=vm", ep.trim_end_matches('/'));
            let auth_header = if token.starts_with("PVEAPIToken=") {
                token.to_string()
            } else {
                format!("PVEAPIToken={token}")
            };
            let resp = client
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, auth_header)
                .send()
                .await
                .map_err(|e| format!("Proxmox request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Proxmox API returned {}", resp.status()));
            }
            let body: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok(parse_proxmox(&body))
        }
        other => Err(format!("unsupported provider: {other}")),
    }
}

fn normalize_os(raw: &str) -> Option<String> {
    let lower = raw.to_lowercase();
    for key in [
        "ubuntu", "debian", "fedora", "centos", "rocky", "alma", "arch", "alpine", "freebsd",
        "opensuse", "suse", "windows",
    ] {
        if lower.contains(key) {
            return Some(key.to_string());
        }
    }
    if lower.contains("linux") {
        return Some("linux".to_string());
    }
    None
}

pub fn parse_hetzner(v: &Value) -> Vec<DiscoveredHost> {
    let mut out = Vec::new();
    for s in v["servers"].as_array().into_iter().flatten() {
        let id = s["id"]
            .as_i64()
            .map(|n| n.to_string())
            .or_else(|| s["id"].as_str().map(str::to_string))
            .unwrap_or_default();
        let name = s["name"].as_str().unwrap_or("").trim().to_string();
        let ip = s["public_net"]["ipv4"]["ip"]
            .as_str()
            .or_else(|| s["private_net"][0]["ip"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() || ip.is_empty() {
            continue;
        }
        let os_flavor = s["image"]["os_flavor"].as_str().unwrap_or("");
        let os_desc = s["image"]["description"]
            .as_str()
            .or_else(|| s["image"]["name"].as_str())
            .unwrap_or("");
        let mut tags = Vec::new();
        if let Some(loc) = s["datacenter"]["location"]["name"].as_str() {
            tags.push(loc.to_string());
        }
        if let Some(labels) = s["labels"].as_object() {
            for (k, val) in labels {
                let s = val.as_str().unwrap_or("");
                if s.is_empty() {
                    tags.push(k.clone());
                } else {
                    tags.push(format!("{k}:{s}"));
                }
            }
        }
        let notes = format!(
            "Hetzner Cloud · {} ({})",
            s["server_type"]["name"].as_str().unwrap_or("server"),
            s["status"].as_str().unwrap_or("unknown")
        );
        out.push(DiscoveredHost {
            external_id: id,
            label: if name.is_empty() { ip.clone() } else { name },
            address: ip,
            os: normalize_os(if !os_flavor.is_empty() { os_flavor } else { os_desc }),
            os_version: (!os_desc.is_empty()).then(|| os_desc.to_string()),
            tags,
            notes,
        });
    }
    out
}

pub fn parse_digitalocean(v: &Value) -> Vec<DiscoveredHost> {
    let mut out = Vec::new();
    for d in v["droplets"].as_array().into_iter().flatten() {
        let id = d["id"]
            .as_i64()
            .map(|n| n.to_string())
            .or_else(|| d["id"].as_str().map(str::to_string))
            .unwrap_or_default();
        let name = d["name"].as_str().unwrap_or("").trim().to_string();
        let v4 = d["networks"]["v4"].as_array();
        let ip = v4
            .and_then(|arr| {
                arr.iter()
                    .find(|n| n["type"] == "public")
                    .or_else(|| arr.first())
            })
            .and_then(|n| n["ip_address"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() || ip.is_empty() {
            continue;
        }
        let dist = d["image"]["distribution"].as_str().unwrap_or("");
        let ver = d["image"]["name"].as_str().unwrap_or("");
        let mut tags: Vec<String> = d["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        if let Some(reg) = d["region"]["slug"].as_str() {
            tags.push(reg.to_string());
        }
        let notes = format!(
            "DigitalOcean · {} ({})",
            d["size_slug"].as_str().unwrap_or("droplet"),
            d["status"].as_str().unwrap_or("unknown")
        );
        out.push(DiscoveredHost {
            external_id: id,
            label: if name.is_empty() { ip.clone() } else { name },
            address: ip,
            os: normalize_os(dist),
            os_version: (!ver.is_empty()).then(|| format!("{dist} {ver}").trim().to_string()),
            tags,
            notes,
        });
    }
    out
}

pub fn parse_vultr(v: &Value) -> Vec<DiscoveredHost> {
    let mut out = Vec::new();
    for inst in v["instances"].as_array().into_iter().flatten() {
        let id = inst["id"].as_str().unwrap_or("").to_string();
        let ip = inst["main_ip"].as_str().unwrap_or("").trim().to_string();
        if id.is_empty() || ip.is_empty() || ip == "0.0.0.0" {
            continue;
        }
        let label = inst["label"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| inst["hostname"].as_str().filter(|s| !s.trim().is_empty()))
            .unwrap_or(&ip)
            .trim()
            .to_string();
        let os_str = inst["os"].as_str().unwrap_or("");
        let mut tags: Vec<String> = inst["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        if let Some(reg) = inst["region"].as_str() {
            tags.push(reg.to_string());
        }
        let notes = format!(
            "Vultr · {} ({})",
            inst["plan"].as_str().unwrap_or("instance"),
            inst["power_status"].as_str().unwrap_or("unknown")
        );
        out.push(DiscoveredHost {
            external_id: id,
            label,
            address: ip,
            os: normalize_os(os_str),
            os_version: (!os_str.is_empty()).then(|| os_str.to_string()),
            tags,
            notes,
        });
    }
    out
}

pub fn parse_proxmox(v: &Value) -> Vec<DiscoveredHost> {
    let mut out = Vec::new();
    for item in v["data"].as_array().into_iter().flatten() {
        if item["template"].as_i64() == Some(1) {
            continue;
        }
        let vmid = item["vmid"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_default();
        let node = item["node"].as_str().unwrap_or("pve");
        let name = item["name"].as_str().unwrap_or("").trim().to_string();
        if vmid.is_empty() || name.is_empty() {
            continue;
        }
        let mut tags = vec![node.to_string()];
        if let Some(kind) = item["type"].as_str() {
            tags.push(kind.to_string());
        }
        if let Some(raw_tags) = item["tags"].as_str() {
            for t in raw_tags.split([';', ',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
                tags.push(t.to_string());
            }
        }
        let notes = format!(
            "Proxmox VE · node {node} · vmid {vmid} ({})",
            item["status"].as_str().unwrap_or("unknown")
        );
        out.push(DiscoveredHost {
            external_id: format!("{node}-{vmid}"),
            label: name.clone(),
            address: name,
            os: Some("linux".into()),
            os_version: None,
            tags,
            notes,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloud_provider_payloads() {
        let hz = parse_hetzner(&json!({
            "servers": [{
                "id": 42,
                "name": "web-eu-1",
                "status": "running",
                "public_net": {"ipv4": {"ip": "1.2.3.4"}},
                "image": {"os_flavor": "ubuntu", "description": "Ubuntu 24.04"},
                "datacenter": {"location": {"name": "fsn1"}},
                "server_type": {"name": "cx22"},
                "labels": {"env": "prod"}
            }]
        }));
        assert_eq!(hz.len(), 1);
        assert_eq!(hz[0].address, "1.2.3.4");
        assert_eq!(hz[0].os.as_deref(), Some("ubuntu"));
        assert!(hz[0].tags.contains(&"env:prod".to_string()));

        let do_list = parse_digitalocean(&json!({
            "droplets": [{
                "id": 99,
                "name": "db-nyc",
                "status": "active",
                "size_slug": "s-2vcpu-4gb",
                "networks": {"v4": [{"type": "public", "ip_address": "5.6.7.8"}]},
                "image": {"distribution": "Debian", "name": "12 x64"},
                "region": {"slug": "nyc3"},
                "tags": ["db"]
            }]
        }));
        assert_eq!(do_list.len(), 1);
        assert_eq!(do_list[0].os.as_deref(), Some("debian"));

        let pve = parse_proxmox(&json!({
            "data": [
                {"vmid": 100, "node": "pve1", "type": "qemu", "name": "app.lan", "status": "running", "tags": "prod;web"},
                {"vmid": 900, "node": "pve1", "type": "qemu", "name": "tpl", "template": 1}
            ]
        }));
        assert_eq!(pve.len(), 1);
        assert_eq!(pve[0].label, "app.lan");
        assert!(pve[0].tags.contains(&"prod".to_string()));

        let vultr = parse_vultr(&json!({
            "instances": [{"id": "v1", "label": "edge-mad", "main_ip": "9.9.9.9", "os": "Rocky Linux 9", "region": "mad", "tags": ["edge"]}]
        }));
        assert_eq!(vultr.len(), 1);
        assert_eq!(vultr[0].os.as_deref(), Some("rocky"));
    }
}
