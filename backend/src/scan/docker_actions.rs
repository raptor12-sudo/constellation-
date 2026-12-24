//! Container actions (`DOCKER_ACTIONS=true` only): start, stop, restart, and update — pull the
//! image again, then recreate the container with the same configuration.
//!
//! The recreated container gets the configuration `docker inspect` returns, environment
//! variables included: they go from the inspect answer to the create request in memory and are
//! never stored, logged or sent anywhere else.

use std::collections::HashMap;

use bollard::{
    Docker,
    models::{
        ContainerConfig, ContainerCreateBody, ContainerInspectResponse, EndpointSettings,
        NetworkConnectRequest, NetworkingConfig,
    },
    query_parameters::{
        CreateContainerOptions, CreateImageOptions, InspectContainerOptions,
        RemoveContainerOptions, RenameContainerOptions, StartContainerOptions,
        StopContainerOptions,
    },
};
use futures_util::StreamExt;
use serde::Deserialize;

use super::docker::{DockerError, connect_with_timeout};
use crate::config::DockerHost;

/// Pulls can be slow on a Raspberry Pi: 10 minutes per request.
const ACTION_TIMEOUT_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Update,
}

impl Action {
    /// French label for the journal ("démarré", …).
    pub fn done_label(self) -> &'static str {
        match self {
            Action::Start => "démarré",
            Action::Stop => "arrêté",
            Action::Restart => "redémarré",
            Action::Update => "mis à jour",
        }
    }
}

/// Whether `inspect` describes the container Constellation itself runs in: acting on it would
/// cut the request (and an update would leave nothing to finish it).
pub fn is_self(id: &str, image: &str, own_hostname: Option<&str>) -> bool {
    let short = id.get(..12).unwrap_or(id);
    let own = own_hostname.is_some_and(|h| !h.is_empty() && (h == short || id.starts_with(h)));
    let img = image.rsplit('/').next().unwrap_or(image);
    own || img.starts_with("constellation:") || img == "constellation"
}

fn err(ctx: &str, e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{ctx} : {e}")
}

/// Runs `action` on `container` (id or name) of `host`.
pub async fn run(host: &DockerHost, container: &str, action: Action) -> Result<(), DockerError> {
    let (docker, target) = connect_with_timeout(host, ACTION_TIMEOUT_SECS)?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| DockerError::Unavailable(format!("{target} ({e})")))?;
    match action {
        Action::Start => docker
            .start_container(container, None::<StartContainerOptions>)
            .await
            .map(|_| ())
            .map_err(|e| err("démarrage", e))?,
        Action::Stop => docker
            .stop_container(container, None::<StopContainerOptions>)
            .await
            .map(|_| ())
            .map_err(|e| err("arrêt", e))?,
        Action::Restart => docker
            .restart_container(container, None)
            .await
            .map_err(|e| err("redémarrage", e))?,
        Action::Update => update(&docker, container).await?,
    }
    Ok(())
}

/// Pull, then recreate. On any failure after the old container was set aside, it is put back.
async fn update(docker: &Docker, container: &str) -> anyhow::Result<()> {
    let old = docker
        .inspect_container(container, None::<InspectContainerOptions>)
        .await
        .map_err(|e| err("inspection", e))?;
    let name = old
        .name
        .as_deref()
        .map(|n| n.trim_start_matches('/').to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow::anyhow!("conteneur sans nom"))?;
    let id = old.id.clone().unwrap_or_default();
    let image = old
        .config
        .as_ref()
        .and_then(|c| c.image.clone())
        .filter(|i| !i.is_empty() && !i.starts_with("sha256:"))
        .ok_or_else(|| anyhow::anyhow!("image sans référence : rien à tirer"))?;
    let running = old.state.as_ref().and_then(|s| s.running).unwrap_or(false);

    pull(docker, &image).await?;

    let (body, extra) = recreate_body(&old, &id);
    let aside = format!("{name}-constellation-old");
    if running {
        docker
            .stop_container(&id, None::<StopContainerOptions>)
            .await
            .map_err(|e| err("arrêt de l'ancien conteneur", e))?;
    }
    if let Err(e) = docker
        .rename_container(
            &id,
            RenameContainerOptions {
                name: aside.clone(),
            },
        )
        .await
    {
        if running {
            let _ = docker
                .start_container(&id, None::<StartContainerOptions>)
                .await;
        }
        return Err(err("renommage de l'ancien conteneur", e));
    }

    let created = async {
        let new = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: Some(name.clone()),
                    ..Default::default()
                }),
                body,
            )
            .await
            .map_err(|e| err("création", e))?;
        let result = async {
            for (net, ep) in extra {
                docker
                    .connect_network(
                        &net,
                        NetworkConnectRequest {
                            container: new.id.clone(),
                            endpoint_config: Some(ep),
                        },
                    )
                    .await
                    .map_err(|e| err(&format!("connexion au réseau {net}"), e))?;
            }
            if running {
                docker
                    .start_container(&new.id, None::<StartContainerOptions>)
                    .await
                    .map_err(|e| err("démarrage", e))?;
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            let _ = docker
                .remove_container(
                    &new.id,
                    Some(RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
            return Err(e);
        }
        anyhow::Ok(())
    }
    .await;

    if let Err(e) = created {
        // Put the old container back as it was.
        let _ = docker
            .rename_container(&id, RenameContainerOptions { name: name.clone() })
            .await;
        if running {
            let _ = docker
                .start_container(&id, None::<StartContainerOptions>)
                .await;
        }
        return Err(e.context("mise à jour annulée, ancien conteneur restauré"));
    }
    docker
        .remove_container(
            &id,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await
        .map_err(|e| err("suppression de l'ancien conteneur", e))?;
    Ok(())
}

async fn pull(docker: &Docker, image: &str) -> anyhow::Result<()> {
    let (from, tag) = match image.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, t),
        _ => (image, "latest"),
    };
    let mut s = docker.create_image(
        Some(CreateImageOptions {
            from_image: Some(from.to_string()),
            tag: Some(tag.to_string()),
            ..Default::default()
        }),
        None,
        None,
    );
    while let Some(item) = s.next().await {
        let info = item.map_err(|e| err(&format!("téléchargement de {image}"), e))?;
        if let Some(e) = info.error_detail.and_then(|d| d.message) {
            return Err(anyhow::anyhow!("téléchargement de {image} : {e}"));
        }
    }
    Ok(())
}

/// Create request for a copy of `old`, and the networks to connect after creation (API 1.41
/// accepts a single network at create time).
pub fn recreate_body(
    old: &ContainerInspectResponse,
    id: &str,
) -> (ContainerCreateBody, Vec<(String, EndpointSettings)>) {
    let c = old.config.clone().unwrap_or_default();
    let short = id.get(..12).unwrap_or(id).to_string();
    let host_config = old.host_config.clone();
    let mode = host_config
        .as_ref()
        .and_then(|h| h.network_mode.clone())
        .unwrap_or_default();
    // Networks of user-defined bridges are recreated; host / none / container:… are kept
    // through HostConfig.NetworkMode alone.
    let mut nets: Vec<(String, EndpointSettings)> =
        if mode == "host" || mode == "none" || mode.starts_with("container:") {
            Vec::new()
        } else {
            old.network_settings
                .as_ref()
                .and_then(|n| n.networks.clone())
                .unwrap_or_default()
                .into_iter()
                .map(|(n, ep)| (n, endpoint(ep, &short)))
                .collect()
        };
    // The network of NetworkMode first: Docker expects it at create time.
    nets.sort_by_key(|(n, _)| (n != &mode, n.clone()));
    let first = (!nets.is_empty()).then(|| nets.remove(0));
    let body = ContainerCreateBody {
        // Docker's default hostname is the short id: let the new container get its own.
        hostname: c.hostname.clone().filter(|h| h != &short),
        networking_config: first.map(|(n, ep)| NetworkingConfig {
            endpoints_config: Some(HashMap::from([(n, ep)])),
        }),
        host_config,
        ..from_config(c)
    };
    (body, nets)
}

fn from_config(c: ContainerConfig) -> ContainerCreateBody {
    ContainerCreateBody {
        hostname: c.hostname,
        domainname: c.domainname,
        user: c.user,
        attach_stdin: c.attach_stdin,
        attach_stdout: c.attach_stdout,
        attach_stderr: c.attach_stderr,
        exposed_ports: c.exposed_ports,
        tty: c.tty,
        open_stdin: c.open_stdin,
        stdin_once: c.stdin_once,
        env: c.env,
        cmd: c.cmd,
        healthcheck: c.healthcheck,
        args_escaped: c.args_escaped,
        image: c.image,
        volumes: c.volumes,
        working_dir: c.working_dir,
        entrypoint: c.entrypoint,
        network_disabled: c.network_disabled,
        on_build: c.on_build,
        labels: c.labels,
        stop_signal: c.stop_signal,
        stop_timeout: c.stop_timeout,
        shell: c.shell,
        host_config: None,
        networking_config: None,
    }
}

/// What to keep of an endpoint: user choices (aliases, static IPs, links, options), not the
/// addresses Docker assigned.
fn endpoint(ep: EndpointSettings, short_id: &str) -> EndpointSettings {
    EndpointSettings {
        ipam_config: ep.ipam_config,
        links: ep.links,
        aliases: ep
            .aliases
            .map(|a| a.into_iter().filter(|x| x != short_id).collect()),
        driver_opts: ep.driver_opts,
        gw_priority: ep.gw_priority,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::{HostConfig, NetworkSettings};

    #[test]
    fn recognizes_its_own_container() {
        assert!(is_self("abcdef1234567890", "x", Some("abcdef123456")));
        assert!(is_self(
            "1",
            "ghcr.io/raptor12-sudo/constellation:0.9",
            None
        ));
        assert!(!is_self("1", "nginx:1", Some("raspberrypi")));
    }

    #[test]
    fn recreate_keeps_config_and_user_network_settings() {
        let id = "0123456789abcdef";
        let ep = |alias: &[&str], ip: &str| EndpointSettings {
            aliases: Some(alias.iter().map(|s| s.to_string()).collect()),
            ip_address: Some(ip.into()),
            network_id: Some("n".into()),
            ..Default::default()
        };
        let old = ContainerInspectResponse {
            config: Some(ContainerConfig {
                hostname: Some("0123456789ab".into()),
                image: Some("nginx:1".into()),
                env: Some(vec!["A=1".into()]),
                labels: Some(HashMap::from([("k".into(), "v".into())])),
                ..Default::default()
            }),
            host_config: Some(HostConfig {
                network_mode: Some("web".into()),
                ..Default::default()
            }),
            network_settings: Some(NetworkSettings {
                networks: Some(HashMap::from([
                    ("back".to_string(), ep(&["db"], "172.20.0.3")),
                    (
                        "web".to_string(),
                        ep(&["0123456789ab", "nginx"], "172.21.0.3"),
                    ),
                ])),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (body, extra) = recreate_body(&old, id);
        assert_eq!(body.hostname, None, "default hostname dropped");
        assert_eq!(body.image.as_deref(), Some("nginx:1"));
        assert_eq!(body.env, Some(vec!["A=1".to_string()]));
        assert_eq!(
            body.labels
                .as_ref()
                .and_then(|l| l.get("k"))
                .map(String::as_str),
            Some("v")
        );
        let first = body
            .networking_config
            .and_then(|n| n.endpoints_config)
            .unwrap_or_default();
        let web = &first["web"];
        assert_eq!(web.aliases, Some(vec!["nginx".to_string()]));
        assert_eq!(web.ip_address, None, "assigned address not copied");
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].0, "back");

        // Host networking: no endpoint at all.
        let mut host = old.clone();
        host.host_config = Some(HostConfig {
            network_mode: Some("host".into()),
            ..Default::default()
        });
        let (body, extra) = recreate_body(&host, id);
        assert!(body.networking_config.is_none() && extra.is_empty());
    }
}
