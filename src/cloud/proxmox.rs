//! Proxmox VE: the cluster's API over HTTPS, reached directly (a public
//! address) or through a private network of the vault (`termoak-netd`).
//!
//! Proxmox signs its own certificates: a certificate that is not trusted is
//! reported with its SHA-256 before the token is sent, and accepted only if
//! it is the one saved in the integration.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{ACCEPT, AUTHORIZATION, HOST, HeaderValue};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::Value;
use termoak_ssh::net::BoxedStream;
use tokio_rustls::TlsConnector;

use super::providers::normalize_os;
use super::{CloudError, MAX_BODY, Server};
use crate::egress::Egress;
use crate::netd::{Netd, NetworkSpec};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// A guest agent that hangs makes Proxmox wait a few seconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_PORT: u16 = 8006;

/// How the API is reached.
pub enum Route {
    /// Public addresses (and those the administrator allowed).
    Public(Egress),
    Network(Arc<Netd>, NetworkSpec),
}

pub struct Proxmox {
    host: String,
    port: u16,
    base: String,
    authority: HeaderValue,
    auth: HeaderValue,
    pin: Option<String>,
    route: Route,
    /// Kept between requests.
    sender: Option<SendRequest<Empty<Bytes>>>,
}

/// The certificate check: the pinned one, or a trusted one. Notes the
/// fingerprint of a certificate it refuses.
#[derive(Debug)]
struct Verifier {
    pin: Option<String>,
    web: Arc<WebPkiServerVerifier>,
    refused: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        let fingerprint = hex::encode(digest.as_ref());
        if self.pin.as_deref() == Some(fingerprint.as_str()) {
            return Ok(ServerCertVerified::assertion());
        }
        // With a pin, a trusted certificate is also fine (it was replaced
        // by a real one).
        self.web
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            .inspect_err(|_| *self.refused.lock() = Some(fingerprint))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.web.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.web.supported_verify_schemes()
    }
}

/// Checks the URL of a cluster. Inside a private network any address is
/// fine; otherwise it must be public.
pub fn check_endpoint(endpoint: &str, egress: Option<&Egress>) -> Result<url::Url, String> {
    let url = match egress {
        Some(e) => e.check_url(endpoint)?,
        None => url::Url::parse(endpoint.trim()).map_err(|_| "not a URL".to_string())?,
    };
    if url.scheme() != "https" {
        return Err("must be an https URL".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("cannot carry a user or password".into());
    }
    if url.host_str().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err("must be like https://pve.example.com:8006".into());
    }
    Ok(url)
}

impl Proxmox {
    pub fn new(
        endpoint: &str,
        token: &str,
        pin: Option<&str>,
        route: Route,
    ) -> Result<Self, CloudError> {
        let egress = match &route {
            Route::Public(e) => Some(e),
            Route::Network(..) => None,
        };
        let url = check_endpoint(endpoint, egress)
            .map_err(|e| CloudError::Failed(format!("the Proxmox URL {e}")))?;
        let host = url.host_str().unwrap_or_default().to_string();
        // `https://pve` means Proxmox's port; 443 has to be written, and
        // the URL parser drops it.
        let port = match url.port() {
            Some(p) => p,
            None if endpoint.trim_end_matches('/').ends_with(":443") => 443,
            None => DEFAULT_PORT,
        };
        let token = token.trim();
        let token = token.strip_prefix("PVEAPIToken=").unwrap_or(token);
        let bad = |_| CloudError::Failed("invalid Proxmox URL or token".into());
        let mut auth = HeaderValue::from_str(&format!("PVEAPIToken={token}")).map_err(bad)?;
        auth.set_sensitive(true);
        Ok(Self {
            authority: HeaderValue::from_str(&format!("{host}:{port}")).map_err(bad)?,
            host: host.trim_matches(['[', ']']).to_string(),
            port,
            base: url.path().trim_end_matches('/').to_string(),
            auth,
            pin: pin.map(str::to_string),
            route,
            sender: None,
        })
    }

    async fn dial(&self) -> Result<BoxedStream, CloudError> {
        let target = format!("{}:{}", self.host, self.port);
        let down = |e: String| CloudError::Unreachable(format!("could not reach {target}: {e}"));
        match &self.route {
            Route::Network(netd, spec) => {
                let s = netd
                    .dial(spec, &self.host, self.port, CONNECT_TIMEOUT)
                    .await
                    .map_err(|e| down(e.to_string()))?;
                Ok(Box::new(s))
            }
            Route::Public(egress) => {
                let addrs = egress
                    .resolve_host(&self.host, self.port)
                    .await
                    .map_err(|e| down(e.to_string()))?;
                let s = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio::net::TcpStream::connect(&addrs[..]),
                )
                .await
                .map_err(|_| down("timed out".into()))?
                .map_err(|e| down(e.to_string()))?;
                Ok(Box::new(s))
            }
        }
    }

    async fn connect(&self) -> Result<SendRequest<Empty<Bytes>>, CloudError> {
        let internal = |e: String| CloudError::Failed(format!("TLS: {e}"));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let refused = Arc::new(Mutex::new(None));
        let verifier = Verifier {
            pin: self.pin.clone(),
            web: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| internal(e.to_string()))?,
            refused: refused.clone(),
        };
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| internal(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| internal("invalid server name".into()))?;
        let stream = self.dial().await?;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TlsConnector::from(Arc::new(config)).connect(name, stream),
        )
        .await
        .map_err(|_| CloudError::Unreachable("the TLS handshake timed out".into()))?
        .map_err(|e| match refused.lock().take() {
            Some(fingerprint) => CloudError::Untrusted(fingerprint),
            None => CloudError::Unreachable(format!("no TLS connection: {e}")),
        })?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| CloudError::Unreachable(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    /// `GET /api2/json{path}`: the `data` of the answer.
    async fn get(&mut self, path: &str) -> Result<Value, CloudError> {
        let mut kept = self.sender.take();
        if let Some(s) = kept.as_mut()
            && s.ready().await.is_err()
        {
            kept = None;
        }
        let mut sender = match kept {
            Some(s) => s,
            None => self.connect().await?,
        };
        let request = hyper::Request::get(format!("{}/api2/json{path}", self.base))
            .header(HOST, self.authority.clone())
            .header(AUTHORIZATION, self.auth.clone())
            .header(ACCEPT, "application/json")
            .body(Empty::new())
            .map_err(|e| CloudError::Failed(e.to_string()))?;
        let exchange = async {
            let resp = sender
                .send_request(request)
                .await
                .map_err(|e| CloudError::Unreachable(format!("Proxmox did not answer: {e}")))?;
            let status = resp.status();
            let body = Limited::new(resp.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|e| CloudError::Failed(format!("Proxmox's answer: {e}")))?
                .to_bytes();
            Ok((status, body))
        };
        // After a timeout the connection is dropped with the request.
        let (status, body) = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| CloudError::Unreachable("Proxmox took too long to answer".into()))??;
        self.sender = Some(sender);
        match status.as_u16() {
            200 => {}
            401 | 403 => {
                return Err(CloudError::Unauthorized(
                    "Proxmox refused the API token".into(),
                ));
            }
            s => {
                return Err(CloudError::Failed(format!(
                    "Proxmox answered with error {s}"
                )));
            }
        }
        let mut v: Value = serde_json::from_slice(&body)
            .map_err(|_| CloudError::Failed("that is not a Proxmox API".into()))?;
        Ok(v["data"].take())
    }

    /// VMs and containers of the cluster (not the templates) with the
    /// address they have.
    pub async fn servers(&mut self) -> Result<Vec<Server>, CloudError> {
        let list = self.get("/cluster/resources?type=vm").await?;
        let private = matches!(self.route, Route::Network(..));
        let mut out = Vec::new();
        for item in list.as_array().into_iter().flatten() {
            let Some(guest) = Guest::read(item) else {
                continue;
            };
            let mut server = guest.server();
            let path = format!("/nodes/{}/{}/{}", guest.node, guest.kind, guest.vmid);
            // Each question may fail (no agent, no permission, off): what
            // the others say is used.
            let mut found = Vec::new();
            if guest.running {
                let ask = match guest.kind {
                    "lxc" => "interfaces",
                    _ => "agent/network-get-interfaces",
                };
                if let Ok(v) = self.get(&format!("{path}/{ask}")).await {
                    found = interface_ips(&v);
                }
                if guest.kind == "qemu"
                    && !found.is_empty()
                    && let Ok(v) = self.get(&format!("{path}/agent/get-osinfo")).await
                {
                    let info = &v["result"];
                    server.os = info["id"].as_str().and_then(normalize_os);
                    server.os_version = info["pretty-name"].as_str().map(str::to_string);
                }
            }
            if let Ok(v) = self.get(&format!("{path}/config")).await {
                if found.is_empty() {
                    found = config_ips(&v);
                }
                if server.os.is_none() {
                    server.os = config_os(&v);
                }
            }
            server.address = pick(&found, private).map(|ip| ip.to_string());
            out.push(server);
        }
        Ok(out)
    }
}

struct Guest {
    vmid: i64,
    kind: &'static str,
    node: String,
    name: String,
    tags: Vec<String>,
    status: String,
    running: bool,
}

impl Guest {
    fn read(item: &Value) -> Option<Self> {
        if item["template"].as_i64() == Some(1) {
            return None;
        }
        let node = item["node"].as_str()?;
        // It goes into a path.
        if node.is_empty()
            || !node
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return None;
        }
        let vmid = item["vmid"].as_i64()?;
        let status = item["status"].as_str().unwrap_or("unknown").to_string();
        Some(Self {
            vmid,
            kind: match item["type"].as_str()? {
                "lxc" => "lxc",
                "qemu" => "qemu",
                _ => return None,
            },
            node: node.to_string(),
            name: item["name"]
                .as_str()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map_or_else(|| format!("{vmid}"), str::to_string),
            tags: item["tags"]
                .as_str()
                .unwrap_or("")
                .split([';', ',', ' '])
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect(),
            running: status == "running",
            status,
        })
    }

    fn server(&self) -> Server {
        let mut tags = vec![self.node.clone(), self.kind.to_string()];
        tags.extend(self.tags.iter().cloned());
        Server {
            // Unique in the cluster, and kept when it moves to another node.
            external_id: self.vmid.to_string(),
            label: self.name.clone(),
            tags,
            notes: format!(
                "Proxmox VE · {} {} · {} ({})",
                self.kind, self.vmid, self.node, self.status
            ),
            ..Default::default()
        }
    }
}

/// Interfaces that are not the machine's own: containers, bridges, VPNs.
fn inner_interface(name: &str) -> bool {
    [
        "lo",
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "cali",
        "tailscale",
        "zt",
        "wg",
        "tun",
        "tap",
        "podman",
        "lxc",
        "fwbr",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

/// Addresses of `agent/network-get-interfaces` (QEMU) or `interfaces` (LXC).
fn interface_ips(v: &Value) -> Vec<IpAddr> {
    let list = v["result"].as_array().or_else(|| v.as_array());
    let mut out = Vec::new();
    for i in list.into_iter().flatten() {
        if inner_interface(i["name"].as_str().unwrap_or("")) {
            continue;
        }
        for a in i["ip-addresses"].as_array().into_iter().flatten() {
            let ip = a["ip-address"].as_str();
            out.extend(ip.and_then(|s| s.parse::<IpAddr>().ok()));
        }
        // LXC on Proxmox before 9: `inet: "10.0.0.5/24"`.
        for key in ["inet", "inet6"] {
            out.extend(i[key].as_str().and_then(without_prefix));
        }
    }
    out
}

/// Fixed addresses of a configuration: `net0: …,ip=10.0.0.5/24` (LXC) and
/// `ipconfig0: ip=10.0.0.5/24` (cloud-init).
fn config_ips(v: &Value) -> Vec<IpAddr> {
    let fields = v.as_object().into_iter().flatten();
    fields
        .filter(|(k, _)| k.starts_with("net") || k.starts_with("ipconfig"))
        .filter_map(|(_, v)| v.as_str())
        .flat_map(|v| v.split(','))
        .filter_map(|p| p.strip_prefix("ip=").or_else(|| p.strip_prefix("ip6=")))
        .filter_map(without_prefix)
        .collect()
}

fn config_os(v: &Value) -> Option<String> {
    match v["ostype"].as_str()? {
        // QEMU: a Linux kernel (`l24`, `l26`) or a Windows version.
        "l24" | "l26" => Some("linux".into()),
        w if w.starts_with("win") || matches!(w, "wxp" | "w2k" | "w2k3" | "w2k8" | "wvista") => {
            Some("windows".into())
        }
        other => normalize_os(other),
    }
}

fn without_prefix(s: &str) -> Option<IpAddr> {
    s.split('/').next()?.parse().ok()
}

/// The address to connect to: IPv4 first; through a private network the
/// private ones, otherwise the public ones.
fn pick(ips: &[IpAddr], private: bool) -> Option<IpAddr> {
    let usable = |ip: &&IpAddr| match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    };
    ips.iter()
        .filter(usable)
        .min_by_key(|ip| {
            let wanted = crate::push::is_public_ip(**ip) != private;
            (!wanted, ip.is_ipv6())
        })
        .copied()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn finds_the_address_of_a_guest() {
        let agent = json!({"result": [
            {"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
            {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1"}]},
            {"name": "ens18", "ip-addresses": [
                {"ip-address": "fe80::1"}, {"ip-address": "2a01::5"},
                {"ip-address": "10.0.0.5"}, {"ip-address": "8.8.4.4"}
            ]}
        ]});
        let ips = interface_ips(&agent);
        assert_eq!(pick(&ips, true).unwrap().to_string(), "10.0.0.5");
        assert_eq!(pick(&ips, false).unwrap().to_string(), "8.8.4.4");
        let lxc = json!([
            {"name": "lo", "inet": "127.0.0.1/8"},
            {"name": "eth0", "inet": "192.168.1.7/24", "inet6": "fe80::2/64"}
        ]);
        assert_eq!(
            pick(&interface_ips(&lxc), false).unwrap().to_string(),
            "192.168.1.7"
        );
        let config = json!({
            "net0": "name=eth0,bridge=vmbr0,ip=10.1.1.9/24,gw=10.1.1.1",
            "ipconfig0": "ip=dhcp", "ostype": "debian"
        });
        assert_eq!(config_ips(&config), ["10.1.1.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(config_os(&config).as_deref(), Some("debian"));
        assert_eq!(
            config_os(&json!({"ostype": "win11"})).as_deref(),
            Some("windows")
        );
        assert_eq!(pick(&[], true), None);
    }

    #[test]
    fn checks_the_endpoint() {
        let public = Egress::default();
        let ok = |u: &str, e: Option<&Egress>| check_endpoint(u, e).is_ok();
        assert!(ok("https://pve.example.com:8006", Some(&public)));
        assert!(!ok("https://192.168.1.10:8006", Some(&public)));
        assert!(ok("https://192.168.1.10:8006", None), "inside a network");
        assert!(!ok("http://192.168.1.10:8006", None));
        assert!(!ok("https://u:p@pve:8006", None));
        assert!(!ok("https://pve:8006/?x=1", None));
        let port = |u: &str| {
            Proxmox::new(u, "a@pam!t=x", None, Route::Public(Egress::default()))
                .ok()
                .unwrap()
                .port
        };
        assert_eq!(port("https://pve.example.com"), 8006);
        assert_eq!(port("https://pve.example.com:443"), 443);
        assert_eq!(port("https://pve.example.com:9000/"), 9000);
    }
}
