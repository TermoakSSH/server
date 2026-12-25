//! Discovery of the servers of a cloud account (Hetzner Cloud, DigitalOcean,
//! Vultr) or a Proxmox VE cluster, and their sync into a vault.
//!
//! The sync never undoes what people do in the vault: it remembers what it
//! last wrote of every server and only updates a field that still has that
//! value, does not bring back a host somebody deleted, and never deletes
//! one (servers the provider no longer lists are reported).

pub mod providers;
pub mod proxmox;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Duration;

use axum::http::StatusCode;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;
use termoak_core::model::{Host, HostSettings, Network, SecretUpdate, VaultRole};
use termoak_core::resolve::ResolvedNetwork;
use termoak_core::store::{
    CloudHost, CloudIntegration, CloudSecret, SecretUse, SyncedFields, VaultAccess,
};
use termoak_core::time::now_ms;
use termoak_core::{Id, Store};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::egress::Egress;
use crate::error::{ApiError, ApiResult};
use crate::netd::NetworkSpec;
use crate::state::AppState;

/// Longest answer accepted from a provider.
const MAX_BODY: usize = 16 << 20;
/// Most servers of an account.
const MAX_SERVERS: usize = 5000;
/// Time for a whole discovery.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(90);
/// How often the automatic syncs are checked, and how many run each time.
const JOB_EVERY: Duration = Duration::from_secs(60);
const JOB_BATCH: u32 = 10;

/// A server of the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Server {
    pub external_id: String,
    pub label: String,
    /// `None`: it has none we can know (a VM that is off or has no agent).
    pub address: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
}

/// Why a discovery failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudError {
    /// The provider refused the token.
    Unauthorized(String),
    /// No answer, or not one of the provider.
    Unreachable(String),
    /// The certificate is not trusted; its SHA-256, to accept it.
    Untrusted(String),
    Failed(String),
}

impl CloudError {
    fn message(&self) -> String {
        match self {
            CloudError::Unauthorized(m) | CloudError::Unreachable(m) | CloudError::Failed(m) => {
                m.clone()
            }
            CloudError::Untrusted(fp) => {
                format!("the server's certificate is not trusted (SHA-256 {fp})")
            }
        }
    }
}

impl From<CloudError> for ApiError {
    fn from(e: CloudError) -> Self {
        let code = match &e {
            CloudError::Unauthorized(_) => "cloud_unauthorized",
            CloudError::Unreachable(_) => "cloud_unreachable",
            CloudError::Untrusted(_) => "cloud_tls_untrusted",
            CloudError::Failed(_) => "cloud_sync_failed",
        };
        let err = ApiError::bad_request(e.message()).with_code(code);
        match e {
            CloudError::Untrusted(fp) => err.with_detail("fingerprint", fp),
            _ => err,
        }
    }
}

/// A server found, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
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

/// A server that was not added.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkippedServer {
    pub external_id: String,
    pub label: String,
    /// `no_address` (off, or without a guest agent) or `invalid`.
    pub reason: &'static str,
}

/// A host whose server the provider no longer lists.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MissingServer {
    pub external_id: String,
    pub host_id: Uuid,
    pub label: String,
    pub since: i64,
}

/// Result of a sync.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct SyncReport {
    pub discovered: usize,
    pub created: usize,
    pub updated: usize,
    /// Servers whose host somebody deleted from the vault: not added again.
    pub ignored: usize,
    pub skipped: Vec<SkippedServer>,
    pub missing: Vec<MissingServer>,
    pub hosts: Vec<DiscoveredHost>,
}

/// Which addresses `[cloud] allowed_endpoints` opens besides public ones.
pub fn egress(st: &AppState) -> Egress {
    Egress::new(&st.config.cloud.allowed_endpoints)
}

/// The integration's network with its secret: it must be in the same vault.
pub async fn network(
    store: &Store,
    access: &VaultAccess,
    vault: Id,
    id: Id,
) -> ApiResult<ResolvedNetwork> {
    let rec = store.get_in::<Network>(access, id).await?;
    if rec.meta.vault_id.unwrap_or(access.personal()) != vault {
        return Err(
            ApiError::bad_request("the network is in another vault").with_code("invalid_network")
        );
    }
    access.require(vault, VaultRole::Editor)?;
    let secret = store
        .secret_in::<Network>(access, id, SecretUse::Server)
        .await?;
    Ok(ResolvedNetwork {
        network: rec.data,
        secret,
    })
}

async fn discover(
    st: &AppState,
    access: &VaultAccess,
    secret: &CloudSecret,
) -> ApiResult<Vec<Server>> {
    let it = &secret.integration;
    let run = async {
        if it.provider != "proxmox" {
            let api = providers::Api {
                http: egress(st).http_client(Duration::from_secs(20)),
                base: st.config.cloud.api_urls.get(&it.provider).cloned(),
                token: &secret.token,
            };
            return Ok(api.servers(&it.provider).await?);
        }
        let endpoint = it.endpoint.as_deref().unwrap_or_default();
        let route = match it.network_id {
            Some(id) => {
                let netd = st.netd.clone().ok_or_else(crate::netd::not_configured)?;
                let net = network(&st.store, access, it.vault_id, id).await?;
                proxmox::Route::Network(netd, NetworkSpec::new(&net, Some(it.vault_id)))
            }
            None => proxmox::Route::Public(egress(st)),
        };
        let pin = it.tls_fingerprint.as_deref();
        let mut pve = proxmox::Proxmox::new(endpoint, &secret.token, pin, route)?;
        Ok(pve.servers().await?)
    };
    tokio::time::timeout(DISCOVERY_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| {
            Err(CloudError::Unreachable("the provider took too long to answer".into()).into())
        })
}

/// The fields of `host` a sync may change.
fn fields_of(host: &Host) -> SyncedFields {
    SyncedFields {
        label: host.label.clone(),
        address: host.address.clone(),
        os: host.os.clone(),
        os_version: host.os_version.clone(),
        tags: host.tags.clone(),
    }
}

/// Updates `host` with what the provider says now. A field changes only if
/// it still has the value of the last sync. Returns whether it changed.
fn merge(host: &mut Host, last: &SyncedFields, now: &SyncedFields) -> bool {
    let before = fields_of(host);
    if host.label == last.label {
        host.label = now.label.clone();
    }
    if host.address == last.address {
        host.address = now.address.clone();
    }
    // The system may also have been detected from a session: only the first
    // value or a real change of the provider's.
    if host.os == last.os && now.os.is_some() {
        host.os = now.os.clone();
    }
    if host.os_version == last.os_version && now.os_version.is_some() {
        host.os_version = now.os_version.clone();
    }
    host.tags
        .retain(|t| !last.tags.contains(t) || now.tags.contains(t));
    for t in &now.tags {
        if !last.tags.contains(t) && !host.tags.contains(t) {
            host.tags.push(t.clone());
        }
    }
    fields_of(host) != before
}

/// Integrations being synced now.
static RUNNING: LazyLock<Mutex<HashSet<Id>>> = LazyLock::new(Default::default);

struct Running(Id);

impl Running {
    fn start(id: Id) -> Option<Self> {
        RUNNING.lock().insert(id).then_some(Running(id))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.lock().remove(&self.0);
    }
}

/// Syncs an integration with the access of its owner, and notes the result.
pub async fn sync(
    st: &AppState,
    access: &VaultAccess,
    owner: Id,
    actor: &str,
    id: Id,
) -> ApiResult<SyncReport> {
    let Some(secret) = st.store.cloud_integration_secret(owner, id).await? else {
        return Err(ApiError::not_found("cloud integration not found"));
    };
    let Some(_running) = Running::start(id) else {
        return Err(
            ApiError::conflict("this integration is already syncing").with_code("sync_running")
        );
    };
    let result = apply(st, access, &secret).await;
    let noted = match &result {
        Ok(r) => Ok(r.discovered as i64),
        Err(e) => Err(e.message.clone()),
    };
    st.store.record_cloud_sync(owner, id, noted).await?;
    let report = result?;
    let it = &secret.integration;
    if report.created + report.updated > 0 || !actor.starts_with("system") {
        st.store
            .audit_vault(
                owner,
                actor,
                "cloud.integration.sync",
                Some(id.to_string()),
                json!({
                    "provider": it.provider, "name": it.name,
                    "discovered": report.discovered, "created": report.created,
                    "updated": report.updated, "missing": report.missing.len(),
                }),
                it.vault_id,
            )
            .await?;
    }
    Ok(report)
}

async fn apply(st: &AppState, access: &VaultAccess, secret: &CloudSecret) -> ApiResult<SyncReport> {
    let it: &CloudIntegration = &secret.integration;
    access.require(it.vault_id, VaultRole::Editor)?;
    let mut servers = discover(st, access, secret).await?;
    servers.truncate(MAX_SERVERS);

    let mut known: HashMap<String, CloudHost> = st
        .store
        .cloud_hosts(it.id)
        .await?
        .into_iter()
        .map(|h| (h.external_id.clone(), h))
        .collect();
    let mut claimed: HashSet<Id> = known.values().map(|h| h.host_id).collect();
    let hosts = st
        .store
        .list_in::<Host>(access, Some(it.vault_id))
        .await?
        .into_iter()
        .map(|r| (r.data.id, r.data))
        .collect::<HashMap<Id, Host>>();
    let prefix = it.tag_prefix.as_deref().unwrap_or(&it.provider);

    let mut report = SyncReport {
        discovered: servers.len(),
        ..Default::default()
    };
    let mut save = Vec::new();
    for s in servers {
        let last = known.remove(&s.external_id);
        // Off or without an agent now: the address it had stays.
        let address = s
            .address
            .clone()
            .or_else(|| last.as_ref().map(|l| l.synced.address.clone()));
        let Some(address) = address else {
            report.skipped.push(SkippedServer {
                external_id: s.external_id,
                label: s.label,
                reason: "no_address",
            });
            continue;
        };
        let mut tags = vec![prefix.to_string()];
        for t in s.tags.iter().map(|t| t.trim()) {
            if !t.is_empty() && !tags.iter().any(|x| x == t) {
                tags.push(t.to_string());
            }
        }
        let fields = SyncedFields {
            label: s.label.clone(),
            address: address.clone(),
            os: s.os.clone(),
            os_version: s.os_version.clone(),
            tags: tags.clone(),
        };
        report.hosts.push(DiscoveredHost {
            external_id: s.external_id.clone(),
            label: s.label.clone(),
            address: address.clone(),
            os: s.os.clone(),
            os_version: s.os_version.clone(),
            tags,
            notes: s.notes.clone(),
        });
        // Its host: the one of the last sync, or one that was already in
        // the vault with the same address (it only gets the tags).
        let (host_id, last) = match last {
            Some(l) => (Some(l.host_id), l.synced),
            None => {
                let same = hosts.values().find(|h| {
                    h.address.eq_ignore_ascii_case(&address)
                        && h.settings.network_id == it.network_id
                        && !claimed.contains(&h.id)
                });
                (same.map(|h| h.id), SyncedFields::default())
            }
        };
        let saved = match host_id {
            Some(id) if !hosts.contains_key(&id) => {
                report.ignored += 1;
                Ok(id)
            }
            Some(id) => {
                // Read again: somebody may have edited it meanwhile.
                let mut host = st.store.get_in::<Host>(access, id).await?.data;
                if merge(&mut host, &last, &fields) {
                    report.updated += 1;
                    write(st, access, it.vault_id, host).await
                } else {
                    Ok(id)
                }
            }
            None => {
                report.created += 1;
                let host = new_host(it, &fields, &s.notes);
                write(st, access, it.vault_id, host).await
            }
        };
        match saved {
            Ok(host_id) => {
                claimed.insert(host_id);
                save.push(CloudHost {
                    external_id: s.external_id,
                    host_id,
                    synced: fields,
                    missing_since: None,
                });
            }
            Err(e) => {
                tracing::warn!(error = %e.message, label = %s.label, "cloud sync: host not saved");
                match host_id {
                    Some(_) => report.updated -= 1,
                    None => report.created -= 1,
                }
                report.skipped.push(SkippedServer {
                    external_id: s.external_id,
                    label: s.label,
                    reason: "invalid",
                });
            }
        }
    }
    // What is left was there before and the provider no longer lists it.
    let now = now_ms();
    for (_, mut gone) in known {
        let since = *gone.missing_since.get_or_insert(now);
        if let Some(h) = hosts.get(&gone.host_id) {
            report.missing.push(MissingServer {
                external_id: gone.external_id.clone(),
                host_id: gone.host_id,
                label: h.label.clone(),
                since,
            });
        }
        save.push(gone);
    }
    report.missing.sort_by(|a, b| a.label.cmp(&b.label));
    st.store.save_cloud_hosts(it.id, save).await?;
    Ok(report)
}

async fn write(st: &AppState, access: &VaultAccess, vault: Id, host: Host) -> ApiResult<Id> {
    Ok(st
        .store
        .save_in(access, vault, host, SecretUpdate::Keep, None)
        .await?
        .data
        .id)
}

fn new_host(it: &CloudIntegration, f: &SyncedFields, notes: &str) -> Host {
    Host {
        id: Id::nil(),
        label: f.label.clone(),
        address: f.address.clone(),
        group_id: None,
        tags: f.tags.clone(),
        settings: HostSettings {
            username: Some(it.default_user.clone()),
            network_id: it.network_id,
            ..Default::default()
        },
        notes: notes.to_string(),
        color: None,
        os: f.os.clone(),
        os_version: f.os_version.clone(),
        favorite: false,
        protocol: Default::default(),
        icon: None,
    }
}

/// Automatic syncs, with the access their owners have now.
pub fn spawn_job(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(JOB_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            sync_due(&st, now_ms()).await;
        }
    });
}

/// Runs the automatic syncs due at `now`, one after another.
pub async fn sync_due(st: &AppState, now: i64) {
    let due = match st.store.due_cloud_integrations(now, JOB_BATCH).await {
        Ok(due) => due,
        Err(e) => {
            tracing::warn!(error = %e, "cloud sync: could not list the due ones");
            return;
        }
    };
    for (owner, id) in due {
        let run = async {
            let access = st.store.vault_access(owner).await?;
            sync(st, &access, owner, "system:cloud_sync", id).await
        };
        match run.await {
            Ok(r) => tracing::debug!(%id, created = r.created, updated = r.updated, "cloud sync"),
            Err(e) if e.status == StatusCode::CONFLICT => {}
            Err(e) => tracing::info!(%id, error = %e.message, "automatic cloud sync failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(label: &str, address: &str, tags: &[&str]) -> SyncedFields {
        SyncedFields {
            label: label.into(),
            address: address.into(),
            os: Some("debian".into()),
            os_version: None,
            tags: tags.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn host(f: &SyncedFields) -> Host {
        let it = CloudIntegration {
            id: Id::nil(),
            vault_id: Id::nil(),
            provider: "hetzner".into(),
            name: "x".into(),
            endpoint: None,
            default_user: "root".into(),
            tag_prefix: None,
            hint: String::new(),
            network_id: None,
            tls_fingerprint: None,
            auto_sync_minutes: 0,
            last_sync_at: None,
            last_count: 0,
            last_error: None,
            created_at: 0,
            updated_at: 0,
        };
        new_host(&it, f, "")
    }

    #[test]
    fn follows_the_provider_until_the_user_edits() {
        let old = fields("web-1", "1.1.1.1", &["hetzner", "env:dev"]);
        let new = fields("web-01", "2.2.2.2", &["hetzner", "env:prod"]);

        let mut h = host(&old);
        assert!(!merge(&mut h, &old, &old), "nothing changed");
        assert!(merge(&mut h, &old, &new));
        assert_eq!(
            (h.label.as_str(), h.address.as_str()),
            ("web-01", "2.2.2.2")
        );
        assert_eq!(h.tags, ["hetzner", "env:prod"]);

        // Renamed, with its own address and tags: all of it stays.
        let mut h = host(&old);
        h.label = "Main web".into();
        h.address = "web.internal".into();
        h.tags = vec!["mine".into(), "env:dev".into()];
        assert!(merge(&mut h, &old, &new));
        assert_eq!(
            (h.label.as_str(), h.address.as_str()),
            ("Main web", "web.internal")
        );
        // `hetzner` was removed by the user and does not come back.
        assert_eq!(h.tags, ["mine", "env:prod"]);
        assert!(!merge(&mut h, &new, &new));
    }

    #[test]
    fn a_host_that_was_already_there_only_gets_tags() {
        let new = fields("cloud-name", "1.1.1.1", &["hetzner"]);
        let mut h = host(&fields("My server", "1.1.1.1", &[]));
        assert!(merge(&mut h, &SyncedFields::default(), &new));
        assert_eq!(h.label, "My server");
        assert_eq!(h.tags, ["hetzner"]);
    }
}
