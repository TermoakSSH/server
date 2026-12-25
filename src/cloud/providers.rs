//! Hetzner Cloud, DigitalOcean and Vultr: public APIs with a token, paged.

use std::net::{IpAddr, Ipv6Addr};

use futures::StreamExt;
use serde_json::Value;

use super::{CloudError, MAX_BODY, MAX_SERVERS, Server};

/// Most pages read of an account.
const MAX_PAGES: usize = 100;

pub struct Api<'a> {
    pub http: reqwest::Client,
    /// Another base URL (tests).
    pub base: Option<String>,
    pub token: &'a str,
}

impl Api<'_> {
    pub async fn servers(&self, provider: &str) -> Result<Vec<Server>, CloudError> {
        let (name, base) = match provider {
            "hetzner" => ("Hetzner", "https://api.hetzner.cloud"),
            "digitalocean" => ("DigitalOcean", "https://api.digitalocean.com"),
            "vultr" => ("Vultr", "https://api.vultr.com"),
            other => return Err(CloudError::Failed(format!("unsupported provider: {other}"))),
        };
        let base = self
            .base
            .as_deref()
            .map_or(base, |b| b.trim_end_matches('/'));
        let first = match provider {
            "hetzner" => format!("{base}/v1/servers?per_page=50"),
            "digitalocean" => format!("{base}/v2/droplets?per_page=200"),
            _ => format!("{base}/v2/instances?per_page=500"),
        };
        let mut out: Vec<Server> = Vec::new();
        let mut url = first.clone();
        for page in 1..=MAX_PAGES {
            let body = self.get(name, &url).await?;
            let next = match provider {
                "hetzner" => {
                    out.extend(hetzner(&body));
                    body["meta"]["pagination"]["next_page"]
                        .as_u64()
                        .map(|n| format!("{first}&page={n}"))
                }
                "digitalocean" => {
                    out.extend(digitalocean(&body));
                    // The link is only a sign: the URL is always ours.
                    body["links"]["pages"]["next"]
                        .is_string()
                        .then(|| format!("{first}&page={}", page + 1))
                }
                _ => {
                    out.extend(vultr(&body));
                    body["meta"]["links"]["next"]
                        .as_str()
                        .filter(|c| !c.is_empty())
                        .map(|c| {
                            let c: String =
                                url::form_urlencoded::byte_serialize(c.as_bytes()).collect();
                            format!("{first}&cursor={c}")
                        })
                }
            };
            match next {
                Some(next) if out.len() < MAX_SERVERS => url = next,
                _ => break,
            }
        }
        Ok(out)
    }

    async fn get(&self, name: &str, url: &str) -> Result<Value, CloudError> {
        let down = |e: reqwest::Error| {
            tracing::debug!(error = %e, provider = name, "cloud API");
            CloudError::Unreachable(format!("{name} did not answer"))
        };
        let resp = self
            .http
            .get(url)
            .bearer_auth(self.token)
            .send()
            .await
            .map_err(down)?;
        match resp.status().as_u16() {
            200 => {}
            401 | 403 => {
                return Err(CloudError::Unauthorized(format!(
                    "{name} refused the API token"
                )));
            }
            s => {
                return Err(CloudError::Failed(format!(
                    "{name} answered with error {s}"
                )));
            }
        }
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.map_err(down)?);
            if body.len() > MAX_BODY {
                return Err(CloudError::Failed(format!("{name}'s answer is too long")));
            }
        }
        serde_json::from_slice(&body)
            .map_err(|_| CloudError::Failed(format!("{name}'s answer is not valid")))
    }
}

/// The id of our OS icons in a name such as `Ubuntu 24.04`.
pub fn normalize_os(raw: &str) -> Option<String> {
    let lower = raw.to_lowercase();
    [
        "ubuntu", "debian", "fedora", "centos", "rocky", "alma", "arch", "alpine", "freebsd",
        "opensuse", "suse", "windows", "linux",
    ]
    .iter()
    .find(|k| lower.contains(*k))
    .map(|k| k.to_string())
}

fn text(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn id(v: &Value) -> Option<String> {
    v.as_i64().map(|n| n.to_string()).or_else(|| text(v))
}

/// An address that can be connected to; of an IPv6 network (`2a01:…::/64`),
/// its first one, as the providers configure it.
fn ip(v: &Value) -> Option<String> {
    let s = text(v)?;
    match s.split_once('/') {
        Some((net, _)) => {
            let net: Ipv6Addr = net.parse().ok()?;
            Some(Ipv6Addr::from(u128::from(net) | 1).to_string())
        }
        None => {
            let ip: IpAddr = s.parse().ok()?;
            (!ip.is_unspecified()).then(|| ip.to_string())
        }
    }
}

fn status_notes(provider: &str, size: &Value, status: &Value) -> String {
    format!(
        "{provider} · {} ({})",
        size.as_str().unwrap_or("server"),
        status.as_str().unwrap_or("unknown")
    )
}

pub fn hetzner(v: &Value) -> Vec<Server> {
    let servers = v["servers"].as_array().into_iter().flatten();
    servers
        .filter_map(|s| {
            let external_id = id(&s["id"])?;
            let address = ip(&s["public_net"]["ipv4"]["ip"])
                .or_else(|| ip(&s["public_net"]["ipv6"]["ip"]))
                .or_else(|| ip(&s["private_net"][0]["ip"]));
            let image = &s["image"];
            let version = text(&image["description"]).or_else(|| text(&image["name"]));
            let mut tags: Vec<String> = text(&s["datacenter"]["location"]["name"])
                .into_iter()
                .collect();
            for (k, val) in s["labels"].as_object().into_iter().flatten() {
                tags.push(match text(val) {
                    Some(val) => format!("{k}:{val}"),
                    None => k.clone(),
                });
            }
            Some(Server {
                label: text(&s["name"]).unwrap_or_else(|| external_id.clone()),
                os: text(&image["os_flavor"])
                    .or_else(|| version.clone())
                    .and_then(|o| normalize_os(&o)),
                external_id,
                address,
                os_version: version,
                tags,
                notes: status_notes("Hetzner Cloud", &s["server_type"]["name"], &s["status"]),
            })
        })
        .collect()
}

pub fn digitalocean(v: &Value) -> Vec<Server> {
    let droplets = v["droplets"].as_array().into_iter().flatten();
    droplets
        .filter_map(|d| {
            let external_id = id(&d["id"])?;
            let of = |family: &str, kind: &str| {
                d["networks"][family]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|n| n["type"] == kind)
                    .and_then(|n| ip(&n["ip_address"]))
            };
            let address = of("v4", "public")
                .or_else(|| of("v6", "public"))
                .or_else(|| of("v4", "private"));
            let dist = d["image"]["distribution"].as_str().unwrap_or("");
            let mut tags: Vec<String> = d["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(text)
                .collect();
            tags.extend(text(&d["region"]["slug"]));
            Some(Server {
                label: text(&d["name"]).unwrap_or_else(|| external_id.clone()),
                external_id,
                address,
                os: normalize_os(dist),
                os_version: text(&d["image"]["name"])
                    .map(|v| format!("{dist} {v}").trim().to_string()),
                tags,
                notes: status_notes("DigitalOcean", &d["size_slug"], &d["status"]),
            })
        })
        .collect()
}

pub fn vultr(v: &Value) -> Vec<Server> {
    let instances = v["instances"].as_array().into_iter().flatten();
    instances
        .filter_map(|i| {
            let external_id = id(&i["id"])?;
            let mut tags: Vec<String> = i["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(text)
                .collect();
            tags.extend(text(&i["region"]));
            let os = text(&i["os"]);
            Some(Server {
                label: text(&i["label"])
                    .or_else(|| text(&i["hostname"]))
                    .unwrap_or_else(|| external_id.clone()),
                external_id,
                address: ip(&i["main_ip"]).or_else(|| ip(&i["v6_main_ip"])),
                os: os.as_deref().and_then(normalize_os),
                os_version: os,
                tags,
                notes: status_notes("Vultr", &i["plan"], &i["power_status"]),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_the_providers() {
        let hz = hetzner(&json!({"servers": [
            {
                "id": 42, "name": "web-eu-1", "status": "running",
                "public_net": {"ipv4": {"ip": "1.2.3.4"}},
                "image": {"os_flavor": "ubuntu", "description": "Ubuntu 24.04"},
                "datacenter": {"location": {"name": "fsn1"}},
                "server_type": {"name": "cx22"},
                "labels": {"env": "prod", "main": ""}
            },
            {
                "id": 43, "name": "v6", "image": null,
                "public_net": {"ipv4": null, "ipv6": {"ip": "2a01:4f8:c0c:1234::/64"}}
            },
            {"id": 44, "name": "none", "public_net": {"ipv4": null, "ipv6": null}}
        ]}));
        assert_eq!(hz[0].address.as_deref(), Some("1.2.3.4"));
        assert_eq!(hz[0].os.as_deref(), Some("ubuntu"));
        assert_eq!(hz[0].tags, ["fsn1", "env:prod", "main"]);
        assert_eq!(hz[1].address.as_deref(), Some("2a01:4f8:c0c:1234::1"));
        assert_eq!(hz[2].address, None);

        let d = digitalocean(&json!({"droplets": [{
            "id": 99, "name": "db-nyc", "status": "active", "size_slug": "s-2vcpu-4gb",
            "networks": {"v4": [
                {"type": "private", "ip_address": "10.0.0.2"},
                {"type": "public", "ip_address": "5.6.7.8"}
            ]},
            "image": {"distribution": "Debian", "name": "12 x64"},
            "region": {"slug": "nyc3"}, "tags": ["db"]
        }]}));
        assert_eq!(d[0].address.as_deref(), Some("5.6.7.8"));
        assert_eq!(d[0].os_version.as_deref(), Some("Debian 12 x64"));

        let v = vultr(&json!({"instances": [
            {"id": "v1", "label": "edge-mad", "main_ip": "9.9.9.9", "os": "Rocky Linux 9", "region": "mad", "tags": ["edge"]},
            {"id": "v2", "label": "", "hostname": "new", "main_ip": "0.0.0.0", "v6_main_ip": ""}
        ]}));
        assert_eq!(v[0].os.as_deref(), Some("rocky"));
        assert_eq!((v[1].label.as_str(), &v[1].address), ("new", &None));
    }
}
