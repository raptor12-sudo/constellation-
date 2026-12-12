//! Docker scanner (bollard). Implemented in phase 4; for now it reports that it is unavailable
//! so the runner logs a single warning and skips Docker scans.

use super::DockerResult;
use crate::config::Config;

/// Why a Docker scan could not run.
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("Docker socket unavailable: {0}")]
    Unavailable(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub async fn scan(cfg: &Config) -> Result<DockerResult, DockerError> {
    let target = cfg
        .docker_host
        .clone()
        .unwrap_or_else(|| "unix:///var/run/docker.sock".into());
    Err(DockerError::Unavailable(format!(
        "{target} (scanner Docker réel : phase 4)"
    )))
}
