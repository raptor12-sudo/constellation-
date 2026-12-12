//! nmap subprocess. Arguments are always passed as an array (never through a shell),
//! and targets are typed (`Ipv4Net` / `Ipv4Addr`), so they are validated by construction.

use std::{net::Ipv4Addr, process::Stdio};

use anyhow::{Context, bail};
use ipnet::Ipv4Net;
use tokio::process::Command;

use super::nmap_xml::{self, NmapRun};

/// Deep scans run in batches of this many IPs, each ingested as soon as it finishes.
pub const DEEP_BATCH: usize = 16;

pub fn fast_args(subnets: &[Ipv4Net]) -> Vec<String> {
    let mut a: Vec<String> = ["-sn", "-T4", "--max-retries", "1", "-oX", "-"]
        .map(String::from)
        .to_vec();
    a.extend(subnets.iter().map(ToString::to_string));
    a
}

/// Options that would make nmap read or write files: refused in `DEEPSCAN_ARGS`.
fn forbidden(arg: &str) -> bool {
    let a = arg.trim();
    a.starts_with("-o")
        || a.starts_with("-i")
        || a.starts_with("--resume")
        || a.starts_with("--stylesheet")
        || a.starts_with("--datadir")
        || a.starts_with("--servicedb")
        || a.starts_with("--versiondb")
        || a.starts_with("--excludefile")
        || a.starts_with("--script")
}

/// Validates `DEEPSCAN_ARGS`. Returns the offending argument on error.
pub fn check_custom_args(args: &[String]) -> Result<(), String> {
    match args.iter().find(|a| forbidden(a)) {
        Some(a) => Err(a.clone()),
        None => Ok(()),
    }
}

pub fn deep_args(
    targets: &[Ipv4Addr],
    top_ports: u32,
    root: bool,
    custom: Option<&[String]>,
) -> Vec<String> {
    let mut a: Vec<String> = match custom {
        Some(c) => c.to_vec(),
        None if root => vec![
            "-sS".into(),
            "-sV".into(),
            "--version-light".into(),
            "-O".into(),
            "--osscan-guess".into(),
            "--top-ports".into(),
            top_ports.to_string(),
            "-T4".into(),
            "--max-retries".into(),
            "2".into(),
            "--host-timeout".into(),
            "120s".into(),
        ],
        None => vec![
            "-sT".into(),
            "-sV".into(),
            "--version-light".into(),
            "--top-ports".into(),
            top_ports.to_string(),
            "-T4".into(),
            "--max-retries".into(),
            "2".into(),
            "--host-timeout".into(),
            "120s".into(),
        ],
    };
    a.extend(["-oX".into(), "-".into()]);
    a.extend(targets.iter().map(ToString::to_string));
    a
}

/// True when running with effective UID 0 (read from /proc, no libc dependency).
pub fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|euid| euid == "0"))
        })
        .unwrap_or(false)
}

/// Runs nmap and parses its XML. The child is killed if the future is dropped (shutdown).
pub async fn run(args: &[String]) -> anyhow::Result<NmapRun> {
    tracing::debug!(?args, "running nmap");
    let out = Command::new("nmap")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .context("cannot run nmap (is it installed?)")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() && stdout.trim().is_empty() {
        bail!(
            "nmap failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let run = nmap_xml::parse(&stdout)?;
    if let Some(e) = &run.error {
        bail!("nmap: {e}");
    }
    Ok(run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_arguments() {
        let a = fast_args(&[
            "10.10.20.0/24".parse().unwrap(),
            "10.10.40.0/24".parse().unwrap(),
        ]);
        assert_eq!(
            a,
            vec![
                "-sn",
                "-T4",
                "--max-retries",
                "1",
                "-oX",
                "-",
                "10.10.20.0/24",
                "10.10.40.0/24"
            ]
        );
    }

    #[test]
    fn deep_arguments_root_and_not() {
        let t = ["10.0.0.1".parse().unwrap()];
        let root = deep_args(&t, 200, true, None);
        assert!(root.contains(&"-sS".to_string()) && root.contains(&"-O".to_string()));
        assert!(root.windows(2).any(|w| w == ["--top-ports", "200"]));
        let user = deep_args(&t, 50, false, None);
        assert!(user.contains(&"-sT".to_string()) && !user.contains(&"-O".to_string()));
        assert_eq!(user.last().map(String::as_str), Some("10.0.0.1"));
        let custom = deep_args(&t, 50, true, Some(&["-sT".into(), "-F".into()]));
        assert_eq!(custom, vec!["-sT", "-F", "-oX", "-", "10.0.0.1"]);
    }

    #[test]
    fn custom_args_cannot_touch_files() {
        assert!(check_custom_args(&["-sT".into(), "--top-ports".into(), "10".into()]).is_ok());
        assert!(check_custom_args(&["-oN".into(), "/tmp/x".into()]).is_err());
        assert!(check_custom_args(&["-iL".into(), "/etc/passwd".into()]).is_err());
        assert!(check_custom_args(&["--script=vuln".into()]).is_err());
    }
}
