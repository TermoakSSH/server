//! Agentless server monitoring, Docker / Podman and `systemd` operations, and
//! safe remote log tailing over the server's pooled SSH connections.

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use termoak_core::Id;
use termoak_ssh::{
    ContainerAction, CronSummary, FirewallSummary, HostMetrics, OpsActionResult, OpsLogOutput,
    OpsSnapshot, PortsSummary, ServiceAction, collect_metrics, docker_action, docker_logs,
    list_cron, list_firewall, list_ops, list_ports, systemd_action, systemd_logs, tail_file_from,
    valid_container_id, valid_unit_name,
};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vaults::audit_host;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/hosts/{id}/metrics", get(metrics))
        .route("/api/v1/hosts/{id}/ops", get(ops))
        .route("/api/v1/hosts/{id}/ops/ports", get(ops_ports))
        .route("/api/v1/hosts/{id}/ops/firewall", get(ops_firewall))
        .route("/api/v1/hosts/{id}/ops/cron", get(ops_cron))
        .route(
            "/api/v1/hosts/{id}/ops/docker/{container}/{action}",
            post(run_docker_action),
        )
        .route(
            "/api/v1/hosts/{id}/ops/docker/{container}/logs",
            get(get_docker_logs),
        )
        .route(
            "/api/v1/hosts/{id}/ops/systemd/{unit}/{action}",
            post(run_systemd_action),
        )
        .route(
            "/api/v1/hosts/{id}/ops/systemd/{unit}/logs",
            get(get_systemd_logs),
        )
        .route("/api/v1/hosts/{id}/logs/tail", get(get_file_tail))
}

async fn metrics(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
) -> ApiResult<Json<HostMetrics>> {
    let conn = st.pool.get(u.id(), id).await?;
    match collect_metrics(&conn).await {
        Ok(m) => Ok(Json(m)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

async fn ops(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
) -> ApiResult<Json<OpsSnapshot>> {
    let conn = st.pool.get(u.id(), id).await?;
    match list_ops(&conn).await {
        Ok(s) => Ok(Json(s)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

async fn ops_ports(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
) -> ApiResult<Json<PortsSummary>> {
    let conn = st.pool.get(u.id(), id).await?;
    match list_ports(&conn).await {
        Ok(s) => Ok(Json(s)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

async fn ops_firewall(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
) -> ApiResult<Json<FirewallSummary>> {
    let conn = st.pool.get(u.id(), id).await?;
    match list_firewall(&conn).await {
        Ok(s) => Ok(Json(s)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

async fn ops_cron(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
) -> ApiResult<Json<CronSummary>> {
    let conn = st.pool.get(u.id(), id).await?;
    match list_cron(&conn).await {
        Ok(s) => Ok(Json(s)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

#[derive(Debug, Deserialize)]
struct TailQuery {
    #[serde(default = "default_tail", alias = "lines")]
    tail: u32,
}

fn default_tail() -> u32 {
    150
}

fn parse_container_action(s: &str) -> ApiResult<ContainerAction> {
    match s {
        "start" => Ok(ContainerAction::Start),
        "stop" => Ok(ContainerAction::Stop),
        "restart" => Ok(ContainerAction::Restart),
        "pause" => Ok(ContainerAction::Pause),
        "unpause" => Ok(ContainerAction::Unpause),
        _ => Err(ApiError::bad_request("unknown container action").with_code("invalid_action")),
    }
}

fn parse_service_action(s: &str) -> ApiResult<ServiceAction> {
    match s {
        "start" => Ok(ServiceAction::Start),
        "stop" => Ok(ServiceAction::Stop),
        "restart" => Ok(ServiceAction::Restart),
        "reload" => Ok(ServiceAction::Reload),
        _ => Err(ApiError::bad_request("unknown service action").with_code("invalid_action")),
    }
}

async fn run_docker_action(
    State(st): State<AppState>,
    u: AuthUser,
    Path((id, container, action)): Path<(Id, String, String)>,
) -> ApiResult<Json<OpsActionResult>> {
    if !valid_container_id(&container) {
        return Err(ApiError::bad_request("invalid container identifier").with_code("invalid_id"));
    }
    let act = parse_container_action(&action)?;
    let conn = st.pool.get(u.id(), id).await?;
    let res = match docker_action(&conn, &container, act).await {
        Ok(r) => r,
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            return Err(e.into());
        }
    };
    let detail = json!({"container": container, "action": act.as_str(), "ok": res.ok, "timed_out": res.timed_out});
    audit_host(&st, &u, id, "host.ops.docker", detail).await?;
    Ok(Json(res))
}

async fn get_docker_logs(
    State(st): State<AppState>,
    u: AuthUser,
    Path((id, container)): Path<(Id, String)>,
    Query(q): Query<TailQuery>,
) -> ApiResult<Json<OpsLogOutput>> {
    if !valid_container_id(&container) {
        return Err(ApiError::bad_request("invalid container identifier").with_code("invalid_id"));
    }
    let conn = st.pool.get(u.id(), id).await?;
    match docker_logs(&conn, &container, q.tail).await {
        Ok(out) => Ok(Json(out)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct ServiceActionBody {
    #[serde(default, alias = "use_sudo")]
    sudo: bool,
}

async fn run_systemd_action(
    State(st): State<AppState>,
    u: AuthUser,
    Path((id, unit, action)): Path<(Id, String, String)>,
    body: axum::body::Bytes,
) -> ApiResult<Json<OpsActionResult>> {
    if !valid_unit_name(&unit) {
        return Err(ApiError::bad_request("invalid systemd unit name").with_code("invalid_id"));
    }
    let act = parse_service_action(&action)?;
    let opts: ServiceActionBody = if body.iter().all(u8::is_ascii_whitespace) {
        ServiceActionBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid body: {e}")))?
    };
    let conn = st.pool.get(u.id(), id).await?;
    let res = match systemd_action(&conn, &unit, act, opts.sudo).await {
        Ok(r) => r,
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            return Err(e.into());
        }
    };
    let detail = json!({"unit": unit, "action": act.as_str(), "sudo": opts.sudo, "ok": res.ok, "timed_out": res.timed_out});
    audit_host(&st, &u, id, "host.ops.systemd", detail).await?;
    Ok(Json(res))
}

async fn get_systemd_logs(
    State(st): State<AppState>,
    u: AuthUser,
    Path((id, unit)): Path<(Id, String)>,
    Query(q): Query<TailQuery>,
) -> ApiResult<Json<OpsLogOutput>> {
    if !valid_unit_name(&unit) {
        return Err(ApiError::bad_request("invalid systemd unit name").with_code("invalid_id"));
    }
    let conn = st.pool.get(u.id(), id).await?;
    match systemd_logs(&conn, &unit, q.tail).await {
        Ok(out) => Ok(Json(out)),
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}

#[derive(Debug, Deserialize)]
struct FileTailQuery {
    path: String,
    #[serde(default = "default_file_lines")]
    lines: u32,
    /// `next_offset` of the previous answer: only what was written since.
    #[serde(default)]
    from: Option<u64>,
}

fn default_file_lines() -> u32 {
    200
}

async fn get_file_tail(
    State(st): State<AppState>,
    u: AuthUser,
    Path(id): Path<Id>,
    Query(q): Query<FileTailQuery>,
) -> ApiResult<Json<OpsLogOutput>> {
    let conn = st.pool.get(u.id(), id).await?;
    match tail_file_from(&conn, &q.path, q.lines, q.from).await {
        Ok(out) => {
            // Once per file, not on every read of who follows it.
            if q.from.is_none() {
                let detail = json!({"path": q.path, "ok": out.error.is_none()});
                audit_host(&st, &u, id, "host.ops.tail", detail).await?;
            }
            Ok(Json(out))
        }
        Err(e) => {
            st.pool.invalidate(u.id(), id).await;
            Err(e.into())
        }
    }
}
