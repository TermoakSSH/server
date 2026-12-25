//! Host certificates (0.8 phase E, docs/TEAMS-SECURITY.md §4.10): the CA of
//! a team or a user that vouches for hosts, signing a host's key, and
//! installing the certificate on it.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use termoak_core::access::{CaStatus, IssuedCertificate, MAX_HOST_CERT_DAYS, host_principals};
use termoak_core::error::codes;
use termoak_core::model::Host;
use termoak_core::store::SecretUse;
use termoak_core::store::security::{CaOwner, CertFilter, CertSelector, NewCert};
use termoak_core::time::now_ms;
use termoak_core::{CoreError, Id};
use termoak_ssh::{ConnectOptions, Connection, ExecOptions, HostKeyPolicy, StoreVerifier, ca};
use utoipa::ToSchema;

use super::security::{
    CaScope, CertListQuery, ConfirmQuery, CreateCa, RELOAD_SSHD, RotateCa, ca_audit,
    changed_owner_vaults, confirmed, flag, manage, me_scope, sshd_block, team_and_me, team_scope,
};
use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::security::{Security, ca_missing};
use crate::state::AppState;
use crate::vaults::AccessCtx;

/// Days a host certificate lasts when nobody says.
const DEFAULT_DAYS: u32 = 365;
/// Hours the previous host CA is still trusted after a rotation: time to
/// sign the hosts again.
const DEFAULT_OVERLAP_HOURS: u32 = 720;
/// Clock skew allowed before a certificate starts (s).
const SKEW_SECS: u64 = 5 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/teams/{id}/ca/host",
            get(team_get).post(team_create).delete(team_disable),
        )
        .route("/api/v1/teams/{id}/ca/host/rotate", post(team_rotate))
        .route("/api/v1/teams/{id}/ca/host/certificates", get(team_certs))
        .route("/api/v1/teams/{id}/ca/host/revoke", post(team_revoke))
        .route(
            "/api/v1/me/ca/host",
            get(me_get).post(me_create).delete(me_disable),
        )
        .route("/api/v1/me/ca/host/rotate", post(me_rotate))
        .route("/api/v1/me/ca/host/certificates", get(me_certs))
        .route("/api/v1/me/ca/host/revoke", post(me_revoke))
        .route(
            "/api/v1/hosts/{id}/host-certificate",
            get(host_certificate).post(sign_host),
        )
}

// ---------------------------------------------------------------------------
// The authority
// ---------------------------------------------------------------------------

async fn overview(st: &AppState, scope: &CaScope) -> ApiResult<Json<Value>> {
    let cas = st.store.cas_of(scope.owner.hosts()).await?;
    let (active, previous): (Vec<_>, Vec<_>) =
        cas.into_iter().partition(|c| c.status == CaStatus::Active);
    let known_hosts: Vec<String> = active
        .iter()
        .chain(&previous)
        .map(|c| format!("@cert-authority * {}", c.public_key.trim()))
        .collect();
    let valid = st
        .store
        .certificates(CertFilter {
            owner: Some(scope.owner.hosts()),
            active_only: true,
            limit: 1000,
            ..Default::default()
        })
        .await?
        .len();
    Ok(Json(json!({
        "ca": active.first(),
        "previous": previous,
        "known_hosts": known_hosts,
        "certificates": valid,
        "can_manage": scope.can_manage,
    })))
}

async fn show(st: AppState, _u: AuthUser, scope: CaScope) -> ApiResult<Json<Value>> {
    overview(&st, &scope).await
}

async fn create(
    st: AppState,
    u: AuthUser,
    scope: CaScope,
    req: CreateCa,
) -> ApiResult<Json<Value>> {
    manage(&scope)?;
    let alg = ca::CaAlgorithm::parse(req.algorithm.as_deref().unwrap_or(""))
        .ok_or_else(|| ApiError::bad_request("algorithm must be ed25519 or ecdsa-p256"))?;
    let key = Security::new_ca_key(alg, &format!("hosts {}", scope.label), u.id())?;
    let info = st.store.create_ca(scope.owner.hosts(), key).await?;
    ca_audit(
        &st,
        &u,
        &scope,
        "host_ca.create",
        json!({"ca": info.id, "fingerprint": info.fingerprint, "algorithm": info.algorithm}),
    )
    .await?;
    changed_owner_vaults(&st, scope.owner).await;
    overview(&st, &scope).await
}

async fn rotate(
    st: AppState,
    u: AuthUser,
    scope: CaScope,
    req: RotateCa,
) -> ApiResult<Json<Value>> {
    manage(&scope)?;
    let hours = req
        .overlap_hours
        .unwrap_or(DEFAULT_OVERLAP_HOURS)
        .clamp(1, 2160);
    let old = st
        .store
        .cas_of(scope.owner.hosts())
        .await?
        .into_iter()
        .find(|c| c.status == CaStatus::Active)
        .ok_or_else(ca_missing)?;
    let alg = ca::CaAlgorithm::parse(&old.algorithm).unwrap_or(ca::CaAlgorithm::Ed25519);
    let key = Security::new_ca_key(alg, &format!("hosts {}", scope.label), u.id())?;
    let info = st
        .store
        .rotate_ca(
            scope.owner.hosts(),
            key,
            now_ms() + i64::from(hours) * 3_600_000,
        )
        .await?;
    ca_audit(
        &st,
        &u,
        &scope,
        "host_ca.rotate",
        json!({"ca": info.id, "fingerprint": info.fingerprint, "previous": old.fingerprint, "overlap_hours": hours}),
    )
    .await?;
    changed_owner_vaults(&st, scope.owner).await;
    overview(&st, &scope).await
}

async fn disable(
    st: AppState,
    u: AuthUser,
    scope: CaScope,
    q: ConfirmQuery,
) -> ApiResult<Json<Value>> {
    manage(&scope)?;
    confirmed(&scope, &q)?;
    let n = st.store.disable_ca(scope.owner.hosts()).await?;
    ca_audit(&st, &u, &scope, "host_ca.disable", json!({"retired": n})).await?;
    changed_owner_vaults(&st, scope.owner).await;
    Ok(Json(json!({"ok": true, "retired": n})))
}

async fn certificates(
    st: AppState,
    _u: AuthUser,
    scope: CaScope,
    q: CertListQuery,
) -> ApiResult<Json<Vec<IssuedCertificate>>> {
    manage(&scope)?;
    Ok(Json(
        st.store
            .certificates(CertFilter {
                owner: Some(scope.owner.hosts()),
                active_only: flag(&q.active),
                limit: q.limit.unwrap_or(200),
                ..Default::default()
            })
            .await?,
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RevokeHostCert {
    /// One certificate…
    #[serde(default)]
    pub serial: Option<i64>,
    /// …or a host's key, with every certificate for it.
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn revoke(
    st: AppState,
    u: AuthUser,
    scope: CaScope,
    req: RevokeHostCert,
) -> ApiResult<Json<Value>> {
    manage(&scope)?;
    let owner = scope.owner.hosts();
    let reason = req
        .reason
        .map(|r| r.trim().chars().take(500).collect::<String>())
        .filter(|r| !r.is_empty());
    let (serials, key) = match (req.serial, req.public_key.as_deref()) {
        (Some(s), None) => (vec![s], None),
        (None, Some(text)) => {
            let key = parse_host_key(text)?;
            let fp = ca::fingerprint(&key);
            let line = ca::public_key_text(&key).map_err(ApiError::from)?;
            st.store
                .revoke_key(owner, &fp, &line, u.id(), reason.clone())
                .await?;
            let serials = st
                .store
                .certificates(CertFilter {
                    owner: Some(owner),
                    active_only: true,
                    limit: 1000,
                    ..Default::default()
                })
                .await?
                .into_iter()
                .filter(|c| c.key_fingerprint == fp)
                .map(|c| c.serial)
                .collect();
            (serials, Some(fp))
        }
        _ => return Err(ApiError::bad_request("give serial or public_key")),
    };
    let mut revoked = Vec::new();
    for s in serials {
        revoked.extend(
            st.store
                .revoke_certificates(Some(owner), CertSelector::Serial(s), u.id(), reason.clone())
                .await?,
        );
    }
    ca_audit(
        &st,
        &u,
        &scope,
        "host_cert.revoke",
        json!({"serials": revoked, "key": key, "reason": reason}),
    )
    .await?;
    changed_owner_vaults(&st, scope.owner).await;
    Ok(Json(json!({"revoked": revoked})))
}

team_and_me!(team_get, me_get, show);
team_and_me!(team_create, me_create, create, body: Json<CreateCa>);
team_and_me!(team_rotate, me_rotate, rotate, body: Json<RotateCa>);
team_and_me!(team_disable, me_disable, disable, q: Query<ConfirmQuery>);
team_and_me!(team_certs, me_certs, certificates, q: Query<CertListQuery>);
team_and_me!(team_revoke, me_revoke, revoke, body: Json<RevokeHostCert>);

// ---------------------------------------------------------------------------
// A host's certificate
// ---------------------------------------------------------------------------

/// `GET /hosts/{id}/host-certificate`.
#[derive(Debug, Serialize, ToSchema)]
pub struct HostCertificateInfo {
    /// The vault's owner has a host CA.
    pub available: bool,
    /// You may sign this host (you manage that CA).
    pub can_sign: bool,
    /// The newest valid certificate of the host.
    pub certificate: Option<IssuedCertificate>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default)]
pub struct SignHost {
    /// Other names and addresses of the host, besides its address.
    pub principals: Vec<String>,
    /// How long it lasts (1-1825 days, default 365).
    pub days: Option<u32>,
    /// The host's public key (`/etc/ssh/ssh_host_ed25519_key.pub`), when
    /// the server cannot read it itself. You vouch for it.
    pub public_key: Option<String>,
    /// Install it on the host now, as root or with `sudo -n`.
    pub install: bool,
}

/// `POST /hosts/{id}/host-certificate`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignedHost {
    pub certificate: IssuedCertificate,
    /// Installs it when run as root on the host (public data only).
    pub script: String,
    /// The host answers with the new certificate.
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_error: Option<String>,
}

/// The host, its vault and the CA scope of the vault's owner.
async fn host_scope(
    st: &AppState,
    u: &AuthUser,
    ctx: &AccessCtx,
    id: Id,
) -> ApiResult<(Host, Id, CaScope)> {
    let rec = st.store.get_in::<Host>(&ctx.access, id).await?;
    let vault = rec.meta.vault_id.unwrap_or(ctx.personal());
    let owner = Security::owner_of(&st.store.vault(vault).await?).ok_or_else(ca_missing)?;
    let scope = match owner {
        CaOwner::Team(t) => team_scope(st, u, t).await?,
        CaOwner::User(o) => {
            let mut scope = me_scope(u);
            // Someone else's shared vault: their CA.
            scope.owner = owner;
            scope.can_manage = o == u.id();
            scope
        }
    };
    Ok((rec.data, vault, scope))
}

async fn host_certificate(
    State(st): State<AppState>,
    u: AuthUser,
    ctx: AccessCtx,
    Path(id): Path<Id>,
) -> ApiResult<Json<HostCertificateInfo>> {
    let (host, _, scope) = host_scope(&st, &u, &ctx, id).await?;
    let available =
        host.protocol.is_ssh() && st.store.active_ca(scope.owner.hosts()).await?.is_some();
    Ok(Json(HostCertificateInfo {
        available,
        can_sign: available && scope.can_manage,
        certificate: st.store.host_certificate(scope.owner, id).await?,
    }))
}

/// A host's public key line, of a type sshd has certificates for.
fn parse_host_key(line: &str) -> ApiResult<termoak_ssh::PublicKey> {
    let key = ca::parse_public_key(line)
        .map_err(|e| ApiError::bad_request(format!("invalid host key: {e}")))?;
    if key_kind(&key).is_none() {
        return Err(ApiError::bad_request(
            "the host key must be ed25519, ecdsa or rsa",
        ));
    }
    Ok(key)
}

/// `ssh_host_<kind>_key`.
fn key_kind(key: &termoak_ssh::PublicKey) -> Option<&'static str> {
    match key.algorithm().as_str() {
        "ssh-ed25519" => Some("ed25519"),
        a if a.starts_with("ecdsa-sha2-") => Some("ecdsa"),
        "ssh-rsa" => Some("rsa"),
        _ => None,
    }
}

/// Connects to the host from the server. Its key must be known (or
/// certified) already: this is what makes the key it reads there worth
/// signing.
async fn connect(st: &AppState, ctx: &AccessCtx, host: Id) -> ApiResult<Arc<Connection>> {
    let vault = st.store.vault_of::<Host>(&ctx.access, host).await?;
    let resolved = st
        .store
        .resolve_in(&ctx.access, host, SecretUse::Server)
        .await?;
    let opts = ConnectOptions::new(Arc::new(StoreVerifier::for_host(
        st.store.clone(),
        ctx.access.clone(),
        vault,
        HostKeyPolicy::Strict,
        None,
    )))
    .with_dialer(st.netd.as_ref().map(|n| n.dialer()))
    .with_security_key(Some(st.security_keys.signer(ctx.id(), Some(vault), None)))
    .with_purpose("server", None);
    Ok(Connection::connect(&resolved, &opts).await?)
}

/// Prints the first public host key there is.
const READ_KEY: &str = "sh -c 'for t in ed25519 ecdsa rsa; do \
     f=/etc/ssh/ssh_host_${t}_key.pub; [ -r \"$f\" ] && cat \"$f\" && exit 0; done; exit 1'";

async fn read_key(conn: &Connection) -> ApiResult<termoak_ssh::PublicKey> {
    let opts = ExecOptions {
        timeout: Duration::from_secs(20),
        max_output: 16 * 1024,
        ..Default::default()
    };
    let out = conn.exec(READ_KEY, &opts).await?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.success() {
        return Err(unreadable());
    }
    parse_host_key(text.trim()).map_err(|_| unreadable())
}

fn unreadable() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        codes::HOST_KEY_UNREADABLE,
        "could not read a public key in /etc/ssh/ssh_host_*_key.pub on the host: paste it instead",
    )
}

async fn sign_host(
    State(st): State<AppState>,
    u: AuthUser,
    ctx: AccessCtx,
    Path(id): Path<Id>,
    Json(req): Json<SignHost>,
) -> ApiResult<Json<SignedHost>> {
    let (host, vault, scope) = host_scope(&st, &u, &ctx, id).await?;
    manage(&scope)?;
    if !host.protocol.is_ssh() {
        return Err(ApiError::bad_request("only SSH hosts have certificates"));
    }
    let owner = scope.owner.hosts();
    let (ca_info, ca_key) = st.store.active_ca(owner).await?.ok_or_else(ca_missing)?;
    let days = req.days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_HOST_CERT_DAYS).contains(&days) {
        return Err(ApiError::bad_request(format!(
            "days must be 1-{MAX_HOST_CERT_DAYS}"
        )));
    }
    let principals = host_principals(&host.address, &req.principals)
        .map_err(|e: CoreError| ApiError::bad_request(e.to_string()).with_code("invalid_name"))?;

    let mut conn = None;
    let given = req
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    let key = match given {
        Some(k) => parse_host_key(k)?,
        None => {
            let c = connect(&st, &ctx, id).await?;
            let key = read_key(&c).await?;
            conn = Some(c);
            key
        }
    };
    let fp = ca::fingerprint(&key);
    if st.store.is_key_revoked(owner, &fp).await? {
        return Err(
            ApiError::forbidden("this key was revoked by the certificate authority")
                .with_code("certificate_key_revoked"),
        );
    }
    if st.store.ca_fingerprints().await?.contains(&fp) {
        return Err(ApiError::bad_request("a CA key cannot get a certificate")
            .with_code(codes::CERTIFICATE_KEY_NOT_OWNED));
    }

    let now = now_ms();
    let valid_after = now - (SKEW_SECS as i64) * 1000;
    let valid_before = now + i64::from(days) * 86_400_000;
    let serial = st
        .store
        .reserve_certificate(NewCert {
            ca_id: ca_info.id,
            user_id: ctx.id(),
            vault_id: Some(vault),
            host_id: Some(id),
            purpose: "host".into(),
            key_fingerprint: fp.clone(),
            principals: principals.clone(),
            valid_after,
            valid_before,
            ..Default::default()
        })
        .await?;
    let label: String = host
        .label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let key_id = format!("termoak-host:{label}:{id}:{serial}");
    let signed = ca::sign_host_certificate(
        &ca_key,
        &key,
        &ca::HostCertificate {
            serial: serial as u64,
            key_id: key_id.clone(),
            principals: principals.clone(),
            valid_after: (valid_after / 1000) as u64,
            valid_before: (valid_before / 1000) as u64,
        },
    );
    let line = match signed {
        Ok(l) => l,
        Err(e) => {
            let _ = st.store.drop_certificate(serial).await;
            return Err(ApiError::internal(format!(
                "could not sign the certificate: {e}"
            )));
        }
    };
    st.store.keep_certificate(serial, &line).await?;
    st.store.finish_certificate(serial, &key_id).await?;
    let script = install_script(&host.label, &key, &line)?;

    let install_error = if req.install {
        let result = match conn {
            Some(c) => Ok(c),
            None => connect(&st, &ctx, id).await,
        };
        match result {
            Ok(c) => install(&st, &ctx, id, &c, &script, &ca_info.fingerprint)
                .await
                .err(),
            Err(e) => Some(e.message),
        }
    } else {
        if let Some(c) = conn {
            c.disconnect().await;
        }
        None
    };
    let installed = req.install && install_error.is_none();
    st.store
        .audit_vault(
            ctx.id(),
            &ctx.actor(),
            "host_cert.issue",
            Some(format!("host:{id}")),
            json!({
                "serial": serial, "key_fingerprint": fp, "principals": principals,
                "valid_before": valid_before, "ca": ca_info.fingerprint,
                "key_given": given.is_some(), "installed": installed,
                "install_error": install_error,
            }),
            vault,
        )
        .await?;
    Ok(Json(SignedHost {
        certificate: st.store.certificate(serial).await?,
        script,
        installed,
        install_error,
    }))
}

/// Runs the script on the host and connects again to see that the host
/// presents the certificate. The error is for the person who asked.
async fn install(
    st: &AppState,
    ctx: &AccessCtx,
    host: Id,
    conn: &Connection,
    script: &str,
    ca_fingerprint: &str,
) -> Result<(), String> {
    let opts = ExecOptions {
        timeout: Duration::from_secs(45),
        max_output: 16 * 1024,
        stdin: Some(script.as_bytes().to_vec()),
        ..Default::default()
    };
    let run = "sh -c 'if [ \"$(id -u)\" = 0 ]; then exec sh -s; else exec sudo -n sh -s; fi'";
    let out = conn.exec(run, &opts).await.map_err(|e| e.to_string())?;
    if !out.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let err: String = err.trim().chars().take(500).collect();
        return Err(if out.timed_out {
            "the host took too long to install it".into()
        } else if err.is_empty() {
            "the host could not install it".into()
        } else {
            err
        });
    }
    conn.disconnect().await;
    for wait in [300, 1000, 2000] {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        if let Ok(c) = connect(st, ctx, host).await {
            let seen = c.info().server_ca.as_deref() == Some(ca_fingerprint);
            c.disconnect().await;
            if seen {
                return Ok(());
            }
        }
    }
    Err("it was installed, but the host still does not present it: check HostCertificate in its sshd configuration".into())
}

/// Installs the certificate of `key` (POSIX sh, public data only).
fn install_script(label: &str, key: &termoak_ssh::PublicKey, line: &str) -> ApiResult<String> {
    let label: String = label.chars().filter(|c| !c.is_control()).take(80).collect();
    let kind = key_kind(key).unwrap_or("ed25519");
    let text = ca::public_key_text(key).map_err(ApiError::from)?;
    let blob = text.split_whitespace().nth(1).unwrap_or_default();
    let file = format!("/etc/ssh/ssh_host_{kind}_key");
    let mut s = format!(
        r#"#!/bin/sh
# Termoak: install the SSH host certificate of "{label}".
# Run as root on that host; safe to run again. It only has public data.
set -eu
[ "$(id -u)" = 0 ] || {{ echo "termoak: run this as root" >&2; exit 1; }}
SSHD_CONFIG=/etc/ssh/sshd_config
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
umask 022
if [ "$(awk '{{ print $2; exit }}' {file}.pub 2>/dev/null)" != '{blob}' ]; then
  echo "termoak: this host has another key in {file}.pub" >&2
  exit 1
fi
cat > {file}-cert.pub.new <<'TERMOAK_CERT'
{line}
TERMOAK_CERT
mv {file}-cert.pub.new {file}-cert.pub
"#
    );
    s.push_str(&sshd_block(
        "termoak-host",
        "11-termoak-host.conf",
        &[format!("HostCertificate {file}-cert.pub")],
    ));
    s.push_str(RELOAD_SSHD);
    s.push_str("echo \"termoak: this host now has a certificate.\"\n");
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_names_the_right_files() {
        let (_, public) = ca::ephemeral_key("root@web-1").unwrap();
        let key = parse_host_key(&public).unwrap();
        let s = install_script("web\n1", &key, "ssh-ed25519-cert-v01@openssh.com AAAA").unwrap();
        assert!(s.contains("certificate of \"web1\""));
        assert!(s.contains("HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub"));
        assert!(s.contains("# BEGIN termoak-host\n") && s.contains("11-termoak-host.conf"));
        let blob = public.split_whitespace().nth(1).unwrap();
        assert!(s.contains(&format!("!= '{blob}'")));
        assert!(parse_host_key("ssh-ed25519 nope").is_err());
    }
}
