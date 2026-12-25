//! 0.8: cloud accounts synced into a vault (with fake providers and a fake
//! Proxmox VE over TLS), host operations and their audit, and the limits of
//! the URLs users type.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use axum::{Json, Router};
use common::netd;
use common::srv::{Srv, User};
use parking_lot::Mutex;
use serde_json::{Value, json};

async fn serve(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

/// A Hetzner Cloud with these servers, two per page.
type Servers = Arc<Mutex<Vec<(u64, &'static str, &'static str)>>>;

async fn hetzner(servers: Servers) -> String {
    async fn list(
        State(s): State<Servers>,
        Query(q): Query<std::collections::HashMap<String, String>>,
        headers: HeaderMap,
    ) -> axum::response::Response {
        if headers["authorization"] != "Bearer good-token" {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let page: usize = q.get("page").map_or(1, |p| p.parse().unwrap());
        let all = s.lock().clone();
        let items: Vec<Value> = all
            .iter()
            .skip((page - 1) * 2)
            .take(2)
            .map(|(id, name, ip)| {
                json!({"id": id, "name": name, "status": "running",
                       "public_net": {"ipv4": {"ip": ip}},
                       "image": {"os_flavor": "debian", "description": "Debian 13"},
                       "server_type": {"name": "cx22"}, "labels": {}})
            })
            .collect();
        let next = (all.len() > page * 2).then_some(page + 1);
        Json(json!({"servers": items, "meta": {"pagination": {"next_page": next}}})).into_response()
    }
    serve(
        Router::new()
            .route("/v1/servers", get(list))
            .with_state(servers),
    )
    .await
}

async fn labels(srv: &Srv, u: &User) -> Vec<(String, String)> {
    let hosts = srv.get("/api/v1/hosts", u).await.body;
    let mut out: Vec<(String, String)> = hosts
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["label"].as_str().unwrap().into(),
                h["address"].as_str().unwrap().into(),
            )
        })
        .collect();
    out.sort();
    out
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_respects_what_people_do() {
    let servers: Servers = Arc::new(Mutex::new(vec![
        (1, "web", "203.0.113.1"),
        (2, "db", "203.0.113.2"),
        (3, "cache", "203.0.113.3"),
    ]));
    let api = hetzner(servers.clone()).await;
    let srv = Srv::start_with(|c| {
        c.cloud.api_urls.insert("hetzner".into(), api);
    })
    .await;
    let ana = srv.user("Ana").await;

    let info = srv.get("/api/v1/info", &ana).await.body;
    assert_eq!(info["features"]["ops"]["tail_from"], true);
    assert_eq!(info["features"]["cloud"]["auto_sync"], true);
    assert_eq!(info["features"]["ai_v2"]["retry"], true);

    // A host that was already there, with its own name.
    let mine = json!({"label": "My cache", "address": "203.0.113.3"});
    srv.ok("/api/v1/hosts", &ana, mine).await;

    let new = json!({"provider": "hetzner", "name": "EU", "token": "bad-token"});
    let it = srv.ok("/api/v1/cloud/integrations", &ana, new).await;
    assert!(!it.to_string().contains("bad-token"));
    let path = format!("/api/v1/cloud/integrations/{}", it["id"].as_str().unwrap());
    let sync = format!("{path}/sync");
    let r = srv.post(&sync, &ana, json!({})).await;
    assert_eq!((r.status, r.code()), (400, "cloud_unauthorized"));
    let list = srv.get("/api/v1/cloud/integrations", &ana).await.body;
    assert!(list["integrations"][0]["last_error"].is_string());

    // Every page; the one that was there is not duplicated or renamed.
    let r = srv.patch(&path, &ana, json!({"token": "good-token"})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = srv.ok(&sync, &ana, json!({})).await;
    assert_eq!((&r["discovered"], &r["created"]), (&json!(3), &json!(2)));
    assert_eq!(
        labels(&srv, &ana).await,
        pairs(&[
            ("My cache", "203.0.113.3"),
            ("db", "203.0.113.2"),
            ("web", "203.0.113.1")
        ])
    );
    let r = srv.ok(&sync, &ana, json!({})).await;
    assert_eq!((&r["created"], &r["updated"]), (&json!(0), &json!(0)));

    // The user renames one and deletes another; the provider changes the
    // address of the first and drops the third.
    let hosts = srv.get("/api/v1/hosts", &ana).await.body;
    let by = |label: &str| {
        hosts
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["label"] == label)
            .unwrap()
            .clone()
    };
    let mut web = by("web");
    web["label"] = json!("Main web");
    let web_path = format!("/api/v1/hosts/{}", web["id"].as_str().unwrap());
    assert_eq!(srv.put(&web_path, &ana, web).await.status, 200);
    let db = format!("/api/v1/hosts/{}", by("db")["id"].as_str().unwrap());
    assert_eq!(srv.delete(&db, &ana).await.status, 200);
    *servers.lock() = vec![(1, "web-renamed", "203.0.113.9"), (2, "db", "203.0.113.2")];
    let r = srv.ok(&sync, &ana, json!({})).await;
    assert_eq!(
        (&r["created"], &r["updated"], &r["ignored"]),
        (&json!(0), &json!(1), &json!(1))
    );
    assert_eq!(r["missing"][0]["label"], "My cache");
    assert_eq!(
        labels(&srv, &ana).await,
        pairs(&[("Main web", "203.0.113.9"), ("My cache", "203.0.113.3")])
    );
    let known = srv.get(&format!("{path}/hosts"), &ana).await.body;
    assert_eq!(known.as_array().unwrap().len(), 3);

    // Automatic: due now, with the access its owner has.
    let r = srv.patch(&path, &ana, json!({"auto_sync_minutes": 60}));
    assert_eq!(r.await.body["auto_sync_minutes"], 60);
    servers.lock().push((4, "new", "203.0.113.4"));
    let later = termoak_core::time::now_ms() + 3_700_000;
    termoak_server::cloud::sync_due(&srv.state, later).await;
    assert!(
        labels(&srv, &ana)
            .await
            .contains(&("new".into(), "203.0.113.4".into()))
    );

    // Nobody else sees or uses it.
    let eve = srv.user("Eve").await;
    assert_eq!(srv.post(&sync, &eve, json!({})).await.status, 404);
    assert_eq!(srv.delete(&path, &eve).await.status, 404);
    assert_eq!(srv.delete(&path, &ana).await.status, 200);
    assert!(labels(&srv, &ana).await.len() >= 3, "the hosts stay");
}

/// A self-signed certificate for `pve.lan` and its SHA-256.
fn certificate() -> Option<(Vec<u8>, Vec<u8>, String)> {
    let dir = tempfile::tempdir().ok()?;
    let out = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "2"])
        .args(["-pkeyopt", "ec_paramgen_curve:P-256"])
        .args([
            "-subj",
            "/CN=pve.lan",
            "-addext",
            "subjectAltName=DNS:pve.lan",
        ])
        .args(["-keyout", "k.pem", "-out", "c.pem"])
        .current_dir(dir.path())
        .output()
        .ok()?;
    assert!(out.status.success(), "{out:?}");
    let print = std::process::Command::new("openssl")
        .args(["x509", "-in", "c.pem", "-noout", "-fingerprint", "-sha256"])
        .current_dir(dir.path())
        .output()
        .ok()?;
    let print = String::from_utf8(print.stdout).ok()?;
    Some((
        std::fs::read(dir.path().join("c.pem")).ok()?,
        std::fs::read(dir.path().join("k.pem")).ok()?,
        print.trim().split_once('=')?.1.to_string(),
    ))
}

/// A Proxmox VE with a VM (agent), a container and a VM that is off.
async fn proxmox(cert: Vec<u8>, key: Vec<u8>, calls: Arc<AtomicUsize>) -> u16 {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            if headers["authorization"] != "PVEAPIToken=root@pam!t=secret" {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let data = match uri.path().trim_start_matches("/api2/json") {
                "/cluster/resources" => json!([
                    {"type": "qemu", "vmid": 100, "node": "pve1", "name": "app", "status": "running", "tags": "prod;web"},
                    {"type": "lxc", "vmid": 101, "node": "pve2", "name": "db", "status": "running"},
                    {"type": "qemu", "vmid": 102, "node": "pve1", "name": "off", "status": "stopped"},
                    {"type": "qemu", "vmid": 900, "node": "pve1", "name": "tpl", "template": 1}
                ]),
                "/nodes/pve1/qemu/100/agent/network-get-interfaces" => json!({"result": [
                    {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1"}]},
                    {"name": "ens18", "ip-addresses": [{"ip-address": "10.9.0.5"}]}
                ]}),
                "/nodes/pve1/qemu/100/agent/get-osinfo" => {
                    json!({"result": {"id": "ubuntu", "pretty-name": "Ubuntu 26.04 LTS"}})
                }
                "/nodes/pve2/lxc/101/config" => {
                    json!({"net0": "name=eth0,ip=10.9.0.6/24", "ostype": "alpine"})
                }
                _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            Json(json!({"data": data})).into_response()
        }
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(&cert).unwrap()],
            PrivateKeyDer::from_pem_slice(&key).unwrap(),
        )
        .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(cfg));
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(l, tls)
            .unwrap()
            .serve(app.into_make_service())
            .await
            .unwrap()
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn proxmox_through_a_private_network() {
    let Some((cert, key, fingerprint)) = certificate() else {
        eprintln!("no openssl: skipped");
        return;
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let port = proxmox(cert, key, calls.clone()).await;
    let fake = netd::start().await;
    let socket = fake.socket.clone();
    let srv = Srv::start_with(|c| c.networks.netd_socket = Some(socket)).await;
    let ana = srv.user("Ana").await;

    let url = format!("https://127.0.0.1:{port}");
    let mut new = json!({"provider": "proxmox", "name": "Home", "endpoint": url,
                         "token": "root@pam!t=secret"});
    // Directly, the server does not reach private addresses.
    let r = srv
        .post("/api/v1/cloud/integrations", &ana, new.clone())
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_url"));

    let network = |label: &str| {
        json!({"name": label, "kind": "wireguard",
               "wireguard": {"addresses": ["10.9.0.2/32"], "peers": [{
                   "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                   "endpoint": "vpn.example.com:51820", "allowed_ips": ["10.9.0.0/24"]}]},
               "secret": {"private_key": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="}})
    };
    let net = srv.ok("/api/v1/networks", &ana, network("home")).await;
    let net_id = net["id"].as_str().unwrap().to_string();
    // The network of another vault is refused.
    let team = srv.vault(&ana, "Team").await;
    new["network_id"] = json!(net_id);
    let mut wrong = new.clone();
    wrong["vault_id"] = json!(team);
    let r = srv.post("/api/v1/cloud/integrations", &ana, wrong).await;
    assert_eq!((r.status, r.code()), (400, "invalid_network"));

    let it = srv.ok("/api/v1/cloud/integrations", &ana, new).await;
    let path = format!("/api/v1/cloud/integrations/{}", it["id"].as_str().unwrap());
    let sync = format!("{path}/sync");
    // Its certificate has to be accepted first; the token was not sent.
    let r = srv.post(&sync, &ana, json!({})).await;
    assert_eq!(
        (r.status, r.code()),
        (400, "cloud_tls_untrusted"),
        "{}",
        r.body
    );
    let shown = r.body["error"]["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(shown, fingerprint.replace(':', "").to_lowercase());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let other = json!({"tls_fingerprint": "00".repeat(32)});
    assert_eq!(srv.patch(&path, &ana, other).await.status, 200);
    let r = srv.post(&sync, &ana, json!({})).await;
    assert_eq!(r.code(), "cloud_tls_untrusted");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let r = srv
        .patch(&path, &ana, json!({"tls_fingerprint": fingerprint}))
        .await;
    assert_eq!(r.body["tls_fingerprint"], json!(shown), "{}", r.body);
    let r = srv.ok(&sync, &ana, json!({})).await;
    assert_eq!((&r["discovered"], &r["created"]), (&json!(3), &json!(2)));
    assert_eq!(r["skipped"][0]["label"], "off");
    assert_eq!(r["skipped"][0]["reason"], "no_address");
    assert!(fake.dials().iter().all(|d| d.network_id == net_id));

    let hosts = srv.get("/api/v1/hosts", &ana).await.body;
    let app = hosts
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["label"] == "app")
        .unwrap();
    assert_eq!(app["address"], "10.9.0.5");
    assert_eq!(app["os"], "ubuntu");
    assert_eq!(app["settings"]["network_id"], json!(net_id));
    let db = hosts
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["label"] == "db")
        .unwrap();
    assert_eq!(
        (&db["address"], &db["os"]),
        (&json!("10.9.0.6"), &json!("alpine"))
    );
}

/// The AI endpoint a user types: the text of the URL is not the only check.
#[tokio::test(flavor = "multi_thread")]
async fn custom_ai_endpoints_cannot_reach_the_server_network() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let inside = serve(Router::new().fallback(move || {
        h.fetch_add(1, Ordering::SeqCst);
        async { Json(json!({"data": [{"id": "secret-model"}]})) }
    }))
    .await;
    let target = format!("{inside}/models");
    let outside = serve(Router::new().fallback(move || {
        let t = target.clone();
        async move { Redirect::temporary(&t) }
    }))
    .await;
    let allowed = format!("{outside}/");
    let srv = Srv::start_with(|c| c.ai.allowed_custom_urls = vec![allowed]).await;
    let ana = srv.user("Ana").await;

    let body = json!({"base_url": format!("{inside}/v1")});
    let r = srv
        .post("/api/v1/me/ai/keys/custom/models", &ana, body)
        .await;
    assert_eq!(r.status, 400);
    // An allowed one that redirects inside.
    let body = json!({"base_url": format!("{outside}/v1"), "key": "k"});
    let r = srv
        .post("/api/v1/me/ai/keys/custom/models", &ana, body.clone())
        .await;
    assert!(!r.body.to_string().contains("secret-model"), "{}", r.body);
    let r = srv.post("/api/v1/me/ai/keys/custom/test", &ana, body).await;
    assert_ne!(r.body["ok"], true, "{}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

/// Operations on a real host, and who sees them in the audit.
#[tokio::test(flavor = "multi_thread")]
async fn operations_are_in_the_team_audit() {
    let Some(sshd) = common::start_sshd() else {
        eprintln!("sshd not available: test skipped");
        return;
    };
    let srv = Srv::start().await;
    let ana = srv.user("Ana").await;
    let bob = srv.user("Bob").await;
    let team = srv.ok("/api/v1/teams", &ana, json!({"name": "Ops"})).await;
    let team = team["id"].as_str().unwrap().to_string();
    let add = json!({"email": bob.email, "role": "member"});
    srv.ok(&format!("/api/v1/teams/{team}/members"), &ana, add)
        .await;
    let vault = json!({"name": "Prod", "team_id": team, "team_member_role": "use_only"});
    let vault = srv.ok("/api/v1/vaults", &ana, vault).await;
    let vault = vault["id"].as_str().unwrap().to_string();
    let key = json!({"label": "k", "private_key": sshd.private_key, "vault_id": vault});
    let key = srv.ok("/api/v1/keys/import", &ana, key).await;
    let host = json!({"label": "box", "address": "127.0.0.1", "vault_id": vault,
                      "settings": {"port": sshd.port, "username": sshd.user, "key_id": key["id"]}});
    let host = srv.ok("/api/v1/hosts", &ana, host).await;
    let host = format!("/api/v1/hosts/{}", host["id"].as_str().unwrap());

    let r = srv.get(&format!("{host}/metrics"), &bob).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body["mem_total_bytes"].as_u64().unwrap() > 0);

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("app.log");
    std::fs::write(&log, "one\ntwo\n").unwrap();
    let tail = format!("{host}/logs/tail?path={}", log.display());
    let r = srv.get(&format!("{tail}&lines=1"), &bob).await.body;
    assert_eq!(r["lines"], "two\n");
    let from = r["next_offset"].as_u64().unwrap();
    std::fs::write(&log, "one\ntwo\nthree\n").unwrap();
    let r = srv.get(&format!("{tail}&from={from}"), &bob).await.body;
    assert_eq!(r["lines"], "three\n");

    let unit = format!("{host}/ops/systemd/termoak-test-missing.service/reload");
    let r = srv.post(&unit, &bob, json!({})).await;
    assert_eq!((r.status, &r.body["ok"]), (200, &json!(false)));
    let r = srv
        .post(&format!("{host}/ops/systemd/a;id/stop"), &bob, json!({}))
        .await;
    assert_eq!(r.code(), "invalid_id");

    // The team's administrator sees what Bob did.
    let log = srv
        .get(&format!("/api/v1/teams/{team}/audit"), &ana)
        .await
        .body
        .to_string();
    assert!(log.contains("host.ops.systemd"), "{log}");
    assert_eq!(log.matches("host.ops.tail").count(), 1, "{log}");

    // Without access to the vault there is nothing.
    let eve = srv.user("Eve").await;
    let r = srv.get(&format!("{host}/metrics"), &eve).await;
    assert_eq!(r.status, 404);
}
