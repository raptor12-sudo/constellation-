//! Docker scanner (bollard). Reads containers, networks and engine info through the Docker API
//! (unix socket by default, or `DOCKER_HOST`) and returns a normalized `DockerResult`.
//! It never touches the database: `store::ingest::ingest_docker` persists the result.

use std::collections::HashMap;

use bollard::{
    ClientVersion, Docker,
    container::LogOutput,
    models::{ContainerInspectResponse, ContainerSummary, ImageInspect, Network},
    query_parameters::{
        InspectContainerOptions, InspectImageOptions, ListContainersOptionsBuilder,
        ListNetworksOptions, LogsOptionsBuilder,
    },
};
use futures_util::{Stream, StreamExt, stream};
use serde_json::json;

use super::{ContainerNet, ContainerObs, DockerNetwork, DockerResult, normalize_mac};
use crate::config::DockerHost;

/// Seconds before a Docker API request is abandoned.
const TIMEOUT_SECS: u64 = 15;

/// Lowest API version asked first (Docker 20.10, still common on Raspberry Pi OS); the client
/// then negotiates down or up to what the daemon supports.
const BASE_API: &ClientVersion = &ClientVersion {
    major_version: 1,
    minor_version: 41,
};

/// Declared ports and configured host bindings of a container (`docker inspect`).
fn port_config(ins: &ContainerInspectResponse) -> (Vec<String>, Vec<String>) {
    let norm = |p: &str| {
        if p.contains('/') {
            p.to_string()
        } else {
            format!("{p}/tcp")
        }
    };
    let mut exposed: Vec<String> = ins
        .config
        .as_ref()
        .and_then(|c| c.exposed_ports.clone())
        .unwrap_or_default()
        .iter()
        .map(|p| norm(p))
        .collect();
    let mut bindings = Vec::new();
    for (ctr, list) in ins
        .host_config
        .as_ref()
        .and_then(|h| h.port_bindings.clone())
        .unwrap_or_default()
    {
        let ctr = norm(&ctr);
        if !exposed.contains(&ctr) {
            exposed.push(ctr.clone());
        }
        let (cport, proto) = ctr.split_once('/').unwrap_or((&ctr, "tcp"));
        for b in list.unwrap_or_default() {
            let ip = b
                .host_ip
                .filter(|i| !i.is_empty())
                .unwrap_or_else(|| "0.0.0.0".into());
            // An empty host port means "any free port": known only once running.
            if let Some(hp) = b.host_port.filter(|p| !p.is_empty()) {
                bindings.push(format!("{ip}:{hp}->{cport}/{proto}"));
            }
        }
    }
    exposed.sort_by_key(|p| {
        let (n, proto) = p.split_once('/').unwrap_or((p, ""));
        (n.parse::<u32>().unwrap_or(u32::MAX), proto.to_string())
    });
    exposed.dedup();
    exposed.truncate(100);
    bindings.sort();
    bindings.dedup();
    (exposed, bindings)
}

/// Why a Docker scan could not run.
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("Docker socket unavailable: {0}")]
    Unavailable(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

fn connect(host: &DockerHost) -> Result<(Docker, String), DockerError> {
    connect_with_timeout(host, TIMEOUT_SECS)
}

/// Client for `host` whose requests are abandoned after `secs` (image pulls need longer).
pub(super) fn connect_with_timeout(
    host: &DockerHost,
    secs: u64,
) -> Result<(Docker, String), DockerError> {
    let target = host.url.clone();
    let docker = if target.starts_with("tcp://") || target.starts_with("http://") {
        Docker::connect_with_http(&target, secs, BASE_API)
    } else {
        Docker::connect_with_unix(&target, secs, BASE_API)
    }
    .map_err(|e| DockerError::Unavailable(format!("{target} ({e})")))?;
    Ok((docker, target))
}

pub async fn scan(host: &DockerHost) -> Result<DockerResult, DockerError> {
    let (docker, target) = connect(host)?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| DockerError::Unavailable(format!("{target} ({e})")))?;
    // A failed ping means no daemon or no permission: report it as "unavailable".
    docker
        .ping()
        .await
        .map_err(|e| DockerError::Unavailable(format!("{target} ({e})")))?;

    let info = docker
        .info()
        .await
        .map_err(|e| anyhow::anyhow!("docker info: {e}"))?;
    let networks = docker
        .list_networks(None::<ListNetworksOptions>)
        .await
        .map_err(|e| anyhow::anyhow!("docker network ls: {e}"))?;
    let containers = docker
        .list_containers(Some(
            ListContainersOptionsBuilder::default().all(true).build(),
        ))
        .await
        .map_err(|e| anyhow::anyhow!("docker ps: {e}"))?;

    let mut containers: Vec<ContainerObs> =
        containers.into_iter().filter_map(map_container).collect();
    // Deep analysis: one inspect per container, one per distinct image. A failure only drops
    // the details of that container, never the whole scan.
    let mut images: HashMap<String, Option<ImageInspect>> = HashMap::new();
    for c in &mut containers {
        let Ok(ins) = docker
            .inspect_container(&c.id, None::<InspectContainerOptions>)
            .await
        else {
            continue;
        };
        let image_ref = ins.image.clone().unwrap_or_else(|| c.image.clone());
        if !images.contains_key(&image_ref) {
            let img = docker
                .inspect_image(&image_ref, None::<InspectImageOptions>)
                .await
                .ok();
            images.insert(image_ref.clone(), img);
        }
        let img = images.get(&image_ref).and_then(Option::as_ref);
        if let Some(i) = img {
            c.os = non_empty(i.os.clone());
            c.arch = non_empty(i.architecture.clone());
            c.repo_digests = i.repo_digests.clone().unwrap_or_default();
        }
        (c.exposed, c.bindings) = port_config(&ins);
        c.details = analyze(&ins, img);
    }

    Ok(DockerResult {
        host: host.clone(),
        info: json!({
            "name": info.name,
            "operating_system": info.operating_system,
            "kernel_version": info.kernel_version,
            "architecture": info.architecture,
            "ncpu": info.ncpu,
            "mem_total": info.mem_total,
            "server_version": info.server_version,
        }),
        networks: networks.into_iter().filter_map(map_network).collect(),
        containers,
    })
}

/// Longest log line sent to the browser.
const MAX_LOG_LINE: usize = 4096;

/// One line of a container's output, as streamed to the browser (never stored).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LogLine {
    /// RFC 3339 timestamp written by the Docker daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    /// stdout | stderr
    pub stream: &'static str,
    pub text: String,
}

/// Removes ANSI escape sequences and control characters (tabs kept), and caps the length.
pub fn clean_log_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_LOG_LINE));
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ params final-byte; other escapes: ESC + one char.
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            } else {
                chars.next();
            }
            continue;
        }
        if c == '\t' || !c.is_control() {
            out.push(c);
            if out.len() >= MAX_LOG_LINE {
                break;
            }
        }
    }
    out
}

/// Splits one Docker log frame into lines; with `timestamps`, each line starts with an RFC 3339
/// date followed by a space.
pub fn frame_lines(stream: &'static str, frame: &[u8]) -> Vec<LogLine> {
    String::from_utf8_lossy(frame)
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (ts, text) = match l.split_once(' ') {
                Some((t, rest)) if t.len() >= 20 && t.as_bytes()[4] == b'-' && t.contains('T') => {
                    (Some(t.to_string()), rest)
                }
                _ => (None, l),
            };
            LogLine {
                ts,
                stream,
                text: clean_log_text(text),
            }
        })
        .collect()
}

/// Output of a container: the last `tail` lines, then new ones while `follow` is set.
pub async fn log_stream(
    host: &DockerHost,
    container: &str,
    tail: u32,
    follow: bool,
) -> Result<impl Stream<Item = Result<LogLine, String>> + Send + 'static, DockerError> {
    let (docker, target) = connect(host)?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| DockerError::Unavailable(format!("{target} ({e})")))?;
    let opts = LogsOptionsBuilder::default()
        .follow(follow)
        .stdout(true)
        .stderr(true)
        .timestamps(true)
        .tail(&tail.to_string())
        .build();
    let s = docker.logs(container, Some(opts)).flat_map(|item| {
        let lines: Vec<Result<LogLine, String>> = match item {
            Ok(LogOutput::StdErr { message }) => frame_lines("stderr", &message)
                .into_iter()
                .map(Ok)
                .collect(),
            Ok(
                LogOutput::StdOut { message }
                | LogOutput::Console { message }
                | LogOutput::StdIn { message },
            ) => frame_lines("stdout", &message)
                .into_iter()
                .map(Ok)
                .collect(),
            Err(e) => vec![Err(e.to_string())],
        };
        stream::iter(lines)
    });
    Ok(s)
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.trim().is_empty())
}

fn map_network(n: Network) -> Option<DockerNetwork> {
    let name = non_empty(n.name)?;
    // First IPv4 IPAM config (IPv6 subnets are ignored until IPv6 support lands).
    let ipv4 = n
        .ipam
        .and_then(|i| i.config)
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.subnet.as_deref().is_some_and(|s| !s.contains(':')));
    Some(DockerNetwork {
        name,
        driver: non_empty(n.driver),
        cidr: ipv4.as_ref().and_then(|c| non_empty(c.subnet.clone())),
        gateway: ipv4.and_then(|c| non_empty(c.gateway)),
        internal: n.internal.unwrap_or(false),
    })
}

fn map_container(c: ContainerSummary) -> Option<ContainerObs> {
    let id = non_empty(c.id)?;
    let name = c
        .names
        .unwrap_or_default()
        .into_iter()
        .next()
        .map(|n| n.trim_start_matches('/').to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.chars().take(12).collect());
    let labels: HashMap<String, String> = c.labels.unwrap_or_default();
    let label = |k: &str| non_empty(labels.get(k).cloned());

    let mut networks: Vec<ContainerNet> = c
        .network_settings
        .and_then(|s| s.networks)
        .unwrap_or_default()
        .into_iter()
        .map(|(network, e)| ContainerNet {
            network,
            ip: non_empty(e.ip_address),
            ipv6: non_empty(e.global_ipv6_address),
            mac: e.mac_address.as_deref().and_then(normalize_mac),
            gateway: non_empty(e.gateway),
            aliases: e.aliases.unwrap_or_default(),
        })
        .collect();
    networks.sort_by(|a, b| a.network.cmp(&b.network));

    let mut published: Vec<String> = c
        .ports
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| {
            let public = p.public_port?;
            let proto = p.typ.map(|t| t.to_string()).unwrap_or_else(|| "tcp".into());
            let ip = p.ip.unwrap_or_else(|| "0.0.0.0".into());
            Some(format!("{ip}:{public}->{}/{proto}", p.private_port))
        })
        .collect();
    published.sort();
    published.dedup();

    Some(ContainerObs {
        name,
        id,
        image: c.image.unwrap_or_default(),
        status: c
            .state
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "created".into()),
        health: c
            .health
            .and_then(|h| h.status)
            .map(|s| s.to_string())
            .filter(|s| matches!(s.as_str(), "healthy" | "unhealthy" | "starting")),
        network_mode: c.host_config.and_then(|h| non_empty(h.network_mode)),
        networks,
        os: None,
        arch: None,
        base_image: label("org.opencontainers.image.base.name"),
        compose_project: label("com.docker.compose.project"),
        compose_service: label("com.docker.compose.service"),
        published,
        details: serde_json::Value::Null,
        links: super::docker_labels::links(&labels),
        repo_digests: Vec::new(),
        exposed: Vec::new(),
        bindings: Vec::new(),
    })
}

/// Capabilities that give a container near-host power.
const SENSITIVE_CAPS: &[&str] = &[
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "ALL",
];

/// Builds the analysis stored in the device meta: runtime, limits, mounts and risk codes.
/// Environment variables are never read (they often hold secrets).
fn analyze(ins: &ContainerInspectResponse, img: Option<&ImageInspect>) -> serde_json::Value {
    let hc = ins.host_config.clone().unwrap_or_default();
    let state = ins.state.clone().unwrap_or_default();
    let user = ins
        .config
        .as_ref()
        .and_then(|c| non_empty(c.user.clone()))
        .unwrap_or_else(|| "root".into());
    let mounts: Vec<serde_json::Value> = ins
        .mounts
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            json!({
                "type": m.typ.map(|t| t.to_string()),
                "source": if m.name.is_some() { m.name } else { m.source },
                "destination": m.destination,
                "rw": m.rw.unwrap_or(false),
            })
        })
        .collect();
    let cap_add = hc.cap_add.clone().unwrap_or_default();
    let privileged = hc.privileged.unwrap_or(false);
    let mut risks = Vec::new();
    if privileged {
        risks.push("privileged");
    }
    if mounts.iter().any(|m| {
        m["source"]
            .as_str()
            .is_some_and(|s| s.ends_with("docker.sock"))
    }) {
        risks.push("docker_socket");
    }
    if mounts
        .iter()
        .any(|m| m["source"].as_str() == Some("/") && m["rw"] == true)
    {
        risks.push("host_root_rw");
    }
    if hc.network_mode.as_deref() == Some("host") {
        risks.push("host_network");
    }
    if hc.pid_mode.as_deref() == Some("host") {
        risks.push("host_pid");
    }
    if user == "root" || user == "0" || user.starts_with("0:") {
        risks.push("root_user");
    }
    if cap_add
        .iter()
        .any(|c| SENSITIVE_CAPS.contains(&c.trim_start_matches("CAP_")))
    {
        risks.push("sensitive_caps");
    }
    let running = state.running.unwrap_or(false);
    json!({
        "started_at": if running { non_empty(state.started_at.clone()) } else { None },
        "finished_at": if running { None } else { non_empty(state.finished_at.clone()) },
        "exit_code": if running { None } else { state.exit_code },
        "oom_killed": state.oom_killed.unwrap_or(false),
        "restart_count": ins.restart_count.unwrap_or(0),
        "restart_policy": hc.restart_policy.and_then(|p| p.name).map(|n| n.to_string()),
        "user": user,
        "privileged": privileged,
        "read_only": hc.readonly_rootfs.unwrap_or(false),
        "cap_add": cap_add,
        "memory_limit": hc.memory.filter(|m| *m > 0),
        "cpu_limit": hc.nano_cpus.filter(|n| *n > 0).map(|n| n as f64 / 1e9),
        "mounts": mounts,
        "image_size": img.and_then(|i| i.size),
        "image_created": img.and_then(|i| serde_json::to_value(&i.created).ok()),
        "risks": risks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_compose_container() {
        let c: ContainerSummary = serde_json::from_value(json!({
            "Id": "abc123def4567890",
            "Names": ["/grafana"],
            "Image": "grafana/grafana:11",
            "State": "running",
            "Labels": {
                "com.docker.compose.project": "monitoring",
                "com.docker.compose.service": "grafana",
                "traefik.http.routers.grafana.rule": "Host(`grafana.lan`)",
                "dockpeek.tags": "monitoring"
            },
            "Ports": [
                {"IP": "0.0.0.0", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"},
                {"IP": "::", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"},
                {"PrivatePort": 9090, "Type": "tcp"}
            ],
            "HostConfig": {"NetworkMode": "monitoring_default"},
            "NetworkSettings": {"Networks": {
                "monitoring_default": {
                    "IPAddress": "172.21.0.3", "Gateway": "172.21.0.1",
                    "MacAddress": "02:42:AC:15:00:03", "Aliases": ["grafana"]
                }
            }}
        }))
        .unwrap();
        let o = map_container(c).unwrap();
        assert_eq!(o.name, "grafana");
        assert_eq!(o.links.traefik, ["http://grafana.lan"]);
        assert_eq!(o.links.tags, ["monitoring"]);
        assert_eq!(o.status, "running");
        assert_eq!(o.compose_project.as_deref(), Some("monitoring"));
        assert_eq!(o.networks.len(), 1);
        assert_eq!(o.networks[0].ip.as_deref(), Some("172.21.0.3"));
        assert_eq!(o.networks[0].mac.as_deref(), Some("02:42:ac:15:00:03"));
        assert_eq!(
            o.published,
            vec!["0.0.0.0:3000->3000/tcp", ":::3000->3000/tcp"]
        );
    }

    #[test]
    fn maps_network_and_skips_ipv6_subnets() {
        let n: Network = serde_json::from_value(json!({
            "Name": "bridge", "Driver": "bridge", "Internal": false,
            "IPAM": {"Config": [
                {"Subnet": "fd00::/64"},
                {"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}
            ]}
        }))
        .unwrap();
        let d = map_network(n).unwrap();
        assert_eq!(d.cidr.as_deref(), Some("172.17.0.0/16"));
        assert_eq!(d.gateway.as_deref(), Some("172.17.0.1"));
    }

    #[test]
    fn flags_risky_containers() {
        let ins: ContainerInspectResponse = serde_json::from_value(json!({
            "State": {"Running": true, "StartedAt": "2026-12-12T10:00:00Z"},
            "RestartCount": 2,
            "Config": {"User": ""},
            "HostConfig": {
                "Privileged": true, "NetworkMode": "host", "CapAdd": ["NET_ADMIN"],
                "Memory": 268435456, "RestartPolicy": {"Name": "unless-stopped"}
            },
            "Mounts": [{"Type": "bind", "Source": "/var/run/docker.sock",
                        "Destination": "/var/run/docker.sock", "RW": true}]
        }))
        .unwrap();
        let a = analyze(&ins, None);
        let risks: Vec<&str> = a["risks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for r in [
            "privileged",
            "docker_socket",
            "host_network",
            "root_user",
            "sensitive_caps",
        ] {
            assert!(risks.contains(&r), "missing {r}");
        }
        assert_eq!(a["memory_limit"], 268435456);
        assert_eq!(a["restart_policy"], "unless-stopped");
        assert_eq!(a["user"], "root");
    }

    #[test]
    fn splits_frames_and_cleans_lines() {
        let lines = frame_lines(
            "stdout",
            b"2026-12-13T10:00:00.123456789Z \x1b[32mINFO\x1b[0m started\r\n2026-12-13T10:00:01Z second\ttab\x07\n",
        );
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0].ts.as_deref(),
            Some("2026-12-13T10:00:00.123456789Z")
        );
        assert_eq!(lines[0].text, "INFO started");
        assert_eq!(lines[1].text, "second\ttab");
        let raw = frame_lines("stderr", b"no timestamp here");
        assert_eq!(raw[0].ts, None);
        assert_eq!(raw[0].text, "no timestamp here");
        assert_eq!(clean_log_text(&"x".repeat(10_000)).len(), MAX_LOG_LINE);
    }

    #[tokio::test]
    async fn missing_socket_is_unavailable() {
        let host = DockerHost {
            url: "unix:///nonexistent/docker.sock".into(),
            ..Default::default()
        };
        assert!(matches!(
            scan(&host).await,
            Err(DockerError::Unavailable(_))
        ));
    }
}
