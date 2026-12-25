//! Cloud integrations: accounts of Hetzner Cloud, DigitalOcean and Vultr or
//! a Proxmox VE cluster whose servers are synced into a vault
//! (`crate::cloud`).

use axum::extract::{Path, State};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use termoak_core::Id;
use termoak_core::model::VaultRole;
use termoak_core::store::{
    CLOUD_PROVIDERS, CloudIntegration, CloudIntegrationChanges, NewCloudIntegration,
};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cloud::{self, SyncReport, proxmox};
use crate::error::{ApiError, ApiResult};
use crate::routes::vaults::double_option;
use crate::state::AppState;
use crate::vaults::AccessCtx;

/// Most integrations of a user.
const MAX_INTEGRATIONS: usize = 50;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/cloud/integrations", get(list).post(create))
        .route(
            "/api/v1/cloud/integrations/{id}",
            patch(update).delete(remove),
        )
        .route("/api/v1/cloud/integrations/{id}/sync", post(sync_now))
        .route("/api/v1/cloud/integrations/{id}/hosts", get(hosts))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateIntegration {
    /// Vault of the hosts (default: your personal vault; Editor).
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    /// `hetzner`, `digitalocean`, `vultr` or `proxmox`.
    pub provider: String,
    pub name: String,
    /// Proxmox: `https://pve.example.com:8006`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// User of the new hosts (`root` by default).
    #[serde(default)]
    pub default_user: Option<String>,
    /// First tag of the hosts (the provider by default).
    #[serde(default)]
    pub tag_prefix: Option<String>,
    /// API token; it is stored encrypted and never returned.
    pub token: String,
    /// Proxmox: private network of the same vault to reach it through; the
    /// new hosts use it too.
    #[serde(default)]
    pub network_id: Option<Uuid>,
    /// Proxmox: SHA-256 of its self-signed certificate (`fingerprint` of the
    /// `cloud_tls_untrusted` error).
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Minutes between automatic syncs: 0 (off, by default) or 15 to 10080.
    #[serde(default)]
    pub auto_sync_minutes: i64,
}

/// Fields left out keep their value; an empty text clears an optional one.
#[derive(Default, Deserialize, ToSchema)]
#[serde(default)]
pub struct UpdateIntegration {
    pub name: Option<String>,
    pub endpoint: Option<String>,
    pub default_user: Option<String>,
    pub tag_prefix: Option<String>,
    pub token: Option<String>,
    /// `null` removes it.
    #[serde(deserialize_with = "double_option")]
    pub network_id: Option<Option<Uuid>>,
    pub tls_fingerprint: Option<String>,
    pub auto_sync_minutes: Option<i64>,
}

/// A server of an integration and its host.
#[derive(Debug, Serialize, ToSchema)]
pub struct CloudServer {
    pub external_id: String,
    pub host_id: Uuid,
    /// Name and address of the last sync.
    pub label: String,
    pub address: String,
    /// Since when the provider no longer lists it.
    pub missing_since: Option<i64>,
}

fn enabled(st: &AppState) -> ApiResult<()> {
    if st.config.cloud.enabled {
        return Ok(());
    }
    Err(ApiError::not_found("cloud integrations are disabled").with_code("cloud_disabled"))
}

/// Checks where a Proxmox integration connects to.
async fn check_target(
    st: &AppState,
    ctx: &AccessCtx,
    vault: Id,
    provider: &str,
    endpoint: Option<&str>,
    network: Option<Id>,
) -> ApiResult<()> {
    if provider != "proxmox" {
        if network.is_some() {
            return Err(
                ApiError::bad_request("only Proxmox can use a private network")
                    .with_code("invalid_network"),
            );
        }
        return Ok(());
    }
    let endpoint = endpoint.map(str::trim).unwrap_or_default();
    let egress = match network {
        Some(id) => {
            cloud::network(&st.store, &ctx.access, vault, id).await?;
            None
        }
        None => Some(cloud::egress(st)),
    };
    proxmox::check_endpoint(endpoint, egress.as_ref()).map_err(|e| {
        ApiError::bad_request(format!("the Proxmox URL {e}")).with_code("invalid_url")
    })?;
    Ok(())
}

async fn list(State(st): State<AppState>, ctx: AccessCtx) -> ApiResult<Json<Value>> {
    enabled(&st)?;
    let items = st.store.list_cloud_integrations(ctx.id()).await?;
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
    enabled(&st)?;
    let vault_id = req.vault_id.unwrap_or(ctx.personal());
    ctx.access.require(vault_id, VaultRole::Editor)?;
    let provider = req.provider.trim().to_lowercase();
    if !CLOUD_PROVIDERS.contains(&provider.as_str()) {
        return Err(ApiError::bad_request("unknown cloud provider").with_code("unknown_provider"));
    }
    if st.store.list_cloud_integrations(ctx.id()).await?.len() >= MAX_INTEGRATIONS {
        return Err(ApiError::conflict(format!(
            "you already have {MAX_INTEGRATIONS} cloud integrations"
        )));
    }
    let endpoint = req.endpoint.as_deref();
    check_target(&st, &ctx, vault_id, &provider, endpoint, req.network_id).await?;
    let token = Zeroizing::new(req.token);
    let created = st
        .store
        .create_cloud_integration(NewCloudIntegration {
            owner_id: ctx.id(),
            vault_id,
            provider: &provider,
            name: &req.name,
            endpoint,
            default_user: req.default_user.as_deref().unwrap_or("root"),
            tag_prefix: req.tag_prefix.as_deref(),
            token: &token,
            network_id: req.network_id,
            tls_fingerprint: req.tls_fingerprint.as_deref(),
            auto_sync_minutes: req.auto_sync_minutes,
        })
        .await?;
    audit(&st, &ctx, "cloud.integration.create", &created).await?;
    Ok(Json(created))
}

async fn update(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
    Json(req): Json<UpdateIntegration>,
) -> ApiResult<Json<CloudIntegration>> {
    enabled(&st)?;
    let current = find(&st, &ctx, id).await?;
    ctx.access.require(current.vault_id, VaultRole::Editor)?;
    let endpoint = req.endpoint.as_deref().or(current.endpoint.as_deref());
    let network = req.network_id.unwrap_or(current.network_id);
    if req.endpoint.is_some() || req.network_id.is_some() {
        let vault = current.vault_id;
        check_target(&st, &ctx, vault, &current.provider, endpoint, network).await?;
    }
    let changes = CloudIntegrationChanges {
        name: req.name,
        endpoint: req.endpoint,
        default_user: req.default_user,
        tag_prefix: req.tag_prefix,
        token: req.token.map(Zeroizing::new),
        network_id: req.network_id,
        tls_fingerprint: req.tls_fingerprint,
        auto_sync_minutes: req.auto_sync_minutes,
    };
    let saved = st
        .store
        .update_cloud_integration(ctx.id(), id, changes)
        .await?
        .ok_or_else(not_found)?;
    audit(&st, &ctx, "cloud.integration.update", &saved).await?;
    Ok(Json(saved))
}

/// Deletes the integration and its token; the hosts stay.
async fn remove(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    let current = find(&st, &ctx, id).await?;
    let deleted = st.store.delete_cloud_integration(ctx.id(), id).await?;
    audit(&st, &ctx, "cloud.integration.delete", &current).await?;
    Ok(Json(json!({"deleted": deleted})))
}

async fn sync_now(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<SyncReport>> {
    enabled(&st)?;
    let report = cloud::sync(&st, &ctx.access, ctx.id(), &ctx.actor(), id).await?;
    Ok(Json(report))
}

async fn hosts(
    State(st): State<AppState>,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<Vec<CloudServer>>> {
    let it = find(&st, &ctx, id).await?;
    let mut list: Vec<CloudServer> = st
        .store
        .cloud_hosts(it.id)
        .await?
        .into_iter()
        .map(|h| CloudServer {
            external_id: h.external_id,
            host_id: h.host_id,
            label: h.synced.label,
            address: h.synced.address,
            missing_since: h.missing_since,
        })
        .collect();
    list.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(Json(list))
}

fn not_found() -> ApiError {
    ApiError::not_found("cloud integration not found")
}

async fn find(st: &AppState, ctx: &AccessCtx, id: Id) -> ApiResult<CloudIntegration> {
    st.store
        .list_cloud_integrations(ctx.id())
        .await?
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(not_found)
}

async fn audit(
    st: &AppState,
    ctx: &AccessCtx,
    action: &str,
    it: &CloudIntegration,
) -> ApiResult<()> {
    let detail = json!({"provider": it.provider, "name": it.name});
    st.store
        .audit_vault(
            ctx.id(),
            &ctx.actor(),
            action,
            Some(it.id.to_string()),
            detail,
            it.vault_id,
        )
        .await?;
    Ok(())
}
