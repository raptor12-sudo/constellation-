//! Updating Constellation from the web interface.
//!
//! The work itself is done by the installed updater (`deploy/pi/update.sh`, installed as
//! `/usr/local/bin/constellation-update`): it downloads the release, checks SHA256SUMS, swaps
//! the binary, restarts the service and restores the previous binary if the new one does not
//! answer. The server only starts it in a transient systemd unit (`systemd-run`), so it
//! survives the restart of this process, and reads its state and log back.
//!
//! Checking for a new release is an outbound call to github.com: it happens when the user asks
//! for it, or daily when the `update_check` feature is on. Demo mode never calls out.

use std::{path::Path, sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::{
    events::EventBus,
    store::{Store, now, query},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Release notes of every version, embedded at build time.
const CHANGELOG: &str = include_str!("../../CHANGELOG.md");
const UPDATER: &str = "/usr/local/bin/constellation-update";
const PREVIOUS: &str = "/usr/local/bin/constellation.previous";
const TIMER: &str = "constellation-update.timer";
const JOB_KEY: &str = "update.job";
const LAST_KEY: &str = "update.last";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobKind {
    Update,
    Rollback,
}

impl JobKind {
    fn unit(self) -> &'static str {
        match self {
            JobKind::Update => "constellation-web-update.service",
            JobKind::Rollback => "constellation-web-rollback.service",
        }
    }
}

/// An update or rollback started from the interface, kept across the restart it causes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub kind: JobKind,
    pub from: String,
    pub to: Option<String>,
    pub started: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastUpdate {
    pub kind: JobKind,
    pub from: String,
    pub to: String,
    pub ok: bool,
    pub ts: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobStatus {
    #[serde(flatten)]
    pub job: Job,
    /// `running`, `failed` or `done`.
    pub state: &'static str,
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Section {
    pub version: String,
    /// Markdown lines of the section, as written in CHANGELOG.md.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Check {
    pub latest: Option<String>,
    pub notes: Vec<Section>,
    pub checked: i64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub current: &'static str,
    pub latest: Option<String>,
    pub available: bool,
    pub checked: Option<i64>,
    pub check_error: Option<String>,
    /// Sections newer than the installed version, up to the latest.
    pub notes: Vec<Section>,
    /// What the installed version brought.
    pub current_notes: Option<Section>,
    pub can_update: bool,
    /// Why the interface cannot update (the command to run is shown instead).
    pub reason: Option<String>,
    /// Nightly automatic update (systemd timer); `None` when unknown.
    pub auto_update: Option<bool>,
    pub previous: bool,
    pub job: Option<JobStatus>,
    pub last: Option<LastUpdate>,
    pub command: &'static str,
    pub repo: String,
    pub demo: bool,
}

pub struct Updater {
    repo: String,
    demo: bool,
    auth: bool,
    check: Mutex<Check>,
}

/// `x.y.z` (an optional leading `v`) as a comparable triple.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().trim_start_matches('v').split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.split(['-', '+']).next()?.parse().ok()?;
    Some((a, b, c))
}

/// `## x.y.z` sections of a changelog, in file order.
pub fn sections(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("## ") {
            out.push(Section {
                version: v.trim().to_string(),
                lines: Vec::new(),
            });
        } else if let Some(s) = out.last_mut() {
            s.lines.push(line.to_string());
        }
    }
    for s in &mut out {
        while s.lines.first().is_some_and(|l| l.trim().is_empty()) {
            s.lines.remove(0);
        }
        while s.lines.last().is_some_and(|l| l.trim().is_empty()) {
            s.lines.pop();
        }
    }
    out
}

/// Sections in `(from, to]`.
pub fn between(all: &[Section], from: &str, to: &str) -> Vec<Section> {
    let (Some(f), Some(t)) = (parse_version(from), parse_version(to)) else {
        return Vec::new();
    };
    all.iter()
        .filter(|s| parse_version(&s.version).is_some_and(|v| v > f && v <= t))
        .cloned()
        .collect()
}

pub fn valid_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// Docker creates this file in every container.
fn in_docker() -> bool {
    Path::new("/.dockerenv").exists()
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

async fn run(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new(prog).args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| format!("{prog} : délai dépassé"))?
    .map_err(|e| format!("{prog} : {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(text)
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() { text } else { err })
    }
}

impl Updater {
    pub fn new(repo: String, demo: bool, auth: bool) -> Self {
        Self {
            repo,
            demo,
            auth,
            check: Mutex::new(Check::default()),
        }
    }

    /// Why the interface cannot run the updater here, if it cannot.
    fn blocker(&self) -> Option<String> {
        if self.demo {
            return Some("Mode démo : aucune mise à jour n’est installée.".into());
        }
        if in_docker() {
            return Some(
                "Constellation tourne dans Docker : mettez l’image à jour sur la machine hôte."
                    .into(),
            );
        }
        if !Path::new("/run/systemd/system").exists() {
            return Some("systemd est absent : mettez à jour avec la commande ci-dessous.".into());
        }
        if !Path::new(UPDATER).exists() {
            return Some(format!("{UPDATER} est absent : installation manuelle."));
        }
        if !is_root() {
            return Some(
                "Constellation ne tourne pas en root : lancez la commande sur la machine.".into(),
            );
        }
        if !self.auth {
            return Some(
                "Définissez AUTH_PASSWORD : sans mot de passe, n’importe qui sur le réseau pourrait lancer une mise à jour."
                    .into(),
            );
        }
        None
    }

    fn snapshot(&self) -> Check {
        self.check.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Asks github.com for the latest release and its notes.
    pub async fn check(&self) -> Check {
        let mut c = Check {
            checked: now(),
            ..Check::default()
        };
        if self.demo {
            c.error = Some("Mode démo : pas d’appel à GitHub.".into());
        } else {
            match self.fetch().await {
                Ok((latest, notes)) => {
                    c.latest = Some(latest);
                    c.notes = notes;
                }
                Err(e) => c.error = Some(e),
            }
        }
        if let Ok(mut g) = self.check.lock() {
            *g = c.clone();
        }
        c
    }

    async fn fetch(&self) -> Result<(String, Vec<Section>), String> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Constellation/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        // The redirect of /releases/latest names the tag, without the API's rate limit.
        let res = client
            .get(format!("https://github.com/{}/releases/latest", self.repo))
            .send()
            .await
            .map_err(|e| format!("GitHub injoignable : {e}"))?;
        let loc = res
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let tag = loc
            .rsplit_once("/releases/tag/")
            .map(|(_, t)| t.to_string())
            .filter(|t| parse_version(t).is_some())
            .ok_or_else(|| format!("aucune version publiée sur github.com/{}", self.repo))?;
        let latest = tag.trim_start_matches('v').to_string();
        // Notes: the changelog at that tag (best effort).
        let notes = match client
            .get(format!(
                "https://raw.githubusercontent.com/{}/{tag}/CHANGELOG.md",
                self.repo
            ))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r
                .text()
                .await
                .map(|t| between(&sections(&t), VERSION, &latest))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        Ok((latest, notes))
    }

    async fn auto_update(&self) -> Option<bool> {
        if self.demo || !Path::new("/run/systemd/system").exists() {
            return None;
        }
        match run("systemctl", &["is-enabled", TIMER]).await {
            Ok(s) | Err(s) if s.trim() == "enabled" => Some(true),
            Ok(s) | Err(s) if s.trim() == "disabled" => Some(false),
            _ => None,
        }
    }

    pub async fn set_auto_update(&self, on: bool) -> Result<(), String> {
        if let Some(r) = self.blocker() {
            return Err(r);
        }
        let verb = if on { "enable" } else { "disable" };
        run("systemctl", &[verb, "--now", TIMER]).await.map(|_| ())
    }

    async fn job_status(&self, store: &Store) -> Option<JobStatus> {
        let job: Job = store
            .call(|c| query::get_kv(c, JOB_KEY))
            .await
            .ok()
            .flatten()?;
        let unit = job.kind.unit();
        let state = if VERSION != job.from {
            "done"
        } else {
            let active = run("systemctl", &["show", unit, "-p", "ActiveState", "--value"])
                .await
                .unwrap_or_default();
            match active.as_str() {
                "active" | "activating" | "deactivating" => "running",
                // The unit disappears once it exits; give it time to start first.
                _ if now() - job.started < 20 => "running",
                _ => "failed",
            }
        };
        let since = format!("@{}", job.started);
        let log = run(
            "journalctl",
            &[
                "-u",
                unit,
                "--since",
                &since,
                "-n",
                "60",
                "--no-pager",
                "-o",
                "cat",
            ],
        )
        .await
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
        Some(JobStatus { job, state, log })
    }

    pub async fn status(&self, store: &Store) -> Status {
        let c = self.snapshot();
        let reason = self.blocker();
        let available = c
            .latest
            .as_deref()
            .and_then(parse_version)
            .zip(parse_version(VERSION))
            .is_some_and(|(l, cur)| l > cur);
        let all = sections(CHANGELOG);
        let last = store
            .call(|c| query::get_kv::<LastUpdate>(c, LAST_KEY))
            .await
            .ok()
            .flatten();
        Status {
            current: VERSION,
            latest: c.latest.clone(),
            available,
            checked: (c.checked > 0).then_some(c.checked),
            check_error: c.error.clone(),
            notes: c.notes.clone(),
            current_notes: all.into_iter().find(|s| s.version == VERSION),
            can_update: reason.is_none(),
            reason,
            auto_update: self.auto_update().await,
            previous: !self.demo && Path::new(PREVIOUS).exists(),
            job: if self.demo {
                None
            } else {
                self.job_status(store).await
            },
            last,
            command: if in_docker() {
                "docker compose pull && docker compose up -d"
            } else {
                "sudo constellation-update"
            },
            repo: self.repo.clone(),
            demo: self.demo,
        }
    }

    /// Starts the updater (or a rollback) in its own systemd unit.
    pub async fn start(&self, store: &Store, kind: JobKind) -> Result<Job, String> {
        if let Some(r) = self.blocker() {
            return Err(r);
        }
        if let Some(j) = self.job_status(store).await {
            if j.state == "running" {
                return Err("une mise à jour est déjà en cours".into());
            }
        }
        let to = match kind {
            JobKind::Update => {
                let c = self.snapshot();
                let latest = c
                    .latest
                    .ok_or("vérifiez d’abord s’il existe une nouvelle version")?;
                if parse_version(&latest) <= parse_version(VERSION) {
                    return Err("Constellation est déjà à jour".into());
                }
                Some(latest)
            }
            JobKind::Rollback => {
                if !Path::new(PREVIOUS).exists() {
                    return Err("aucune version précédente conservée".into());
                }
                None
            }
        };
        let job = Job {
            kind,
            from: VERSION.to_string(),
            to,
            started: now(),
        };
        let saved = job.clone();
        store
            .call(move |c| query::set_kv(c, JOB_KEY, &saved))
            .await
            .map_err(|e| e.to_string())?;
        let unit = kind.unit();
        let _ = run("systemctl", &["reset-failed", unit]).await;
        let mut args = vec![
            "--unit",
            unit,
            "--description=Constellation update from the web interface",
            "--property=Type=oneshot",
            "--no-block",
            UPDATER,
        ];
        if kind == JobKind::Rollback {
            args.push("--rollback");
        }
        if let Err(e) = run("systemd-run", &args).await {
            let _ = store.call(|c| query::del_kv(c, JOB_KEY)).await;
            return Err(format!("impossible de lancer la mise à jour : {e}"));
        }
        Ok(job)
    }
}

/// At startup: records the outcome of an update started before the restart.
pub async fn finalize(store: &Store, bus: &EventBus) {
    let Ok(Some(job)) = store.call(|c| query::get_kv::<Job>(c, JOB_KEY)).await else {
        return;
    };
    if VERSION == job.from {
        // Still running, or failed: the status shows it. An old one came back with the database
        // that a rollback restored: it is about an update that had worked.
        if now() - job.started > 3600 {
            let _ = store.call(|c| query::del_kv(c, JOB_KEY)).await;
        }
        return;
    }
    let last = LastUpdate {
        kind: job.kind,
        from: job.from.clone(),
        to: VERSION.to_string(),
        ok: job.to.as_deref().is_none_or(|t| t == VERSION),
        ts: now(),
    };
    let saved = last.clone();
    let _ = store
        .call(move |c| {
            query::set_kv(c, LAST_KEY, &saved)?;
            query::del_kv(c, JOB_KEY)?;
            Ok(())
        })
        .await;
    let msg = match job.kind {
        JobKind::Update => format!("Mise à jour installée : {} → {}", last.from, last.to),
        JobKind::Rollback => format!("Retour à la version {} (depuis {})", last.to, last.from),
    };
    store.log(bus, "info", "update", msg).await;
}

/// With the `update_check` feature on: checks once a day (first check a minute after start).
pub async fn periodic_check(
    updater: std::sync::Arc<Updater>,
    settings: std::sync::Arc<tokio::sync::RwLock<crate::config::Settings>>,
    cfg: std::sync::Arc<crate::config::Config>,
    bus: EventBus,
) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let on = settings.read().await.flags(&cfg).update_check;
        let due = now() - updater.snapshot().checked >= 86_400;
        if on && due && !cfg.demo {
            let c = updater.check().await;
            if let Some(l) = &c.latest {
                if parse_version(l) > parse_version(VERSION) {
                    tracing::info!("new release available: {l}");
                }
                bus.state_changed();
            }
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

impl Updater {
    /// True when the last check found a newer release.
    pub fn available(&self) -> Option<String> {
        let c = self.snapshot();
        c.latest
            .filter(|l| parse_version(l) > parse_version(VERSION))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_sections() {
        assert_eq!(parse_version("v0.13.0"), Some((0, 13, 0)));
        assert_eq!(parse_version("1.2.3-rc1"), Some((1, 2, 3)));
        assert!(parse_version("main").is_none());
        let text =
            "# Title\n\nintro\n\n## 0.3.0\n\n- c\n\n## 0.2.0\n- b\n  suite\n\n## 0.1.0\n- a\n";
        let all = sections(text);
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].lines, vec!["- b", "  suite"]);
        let v: Vec<String> = between(&all, "0.1.0", "0.3.0")
            .into_iter()
            .map(|s| s.version)
            .collect();
        assert_eq!(v, vec!["0.3.0", "0.2.0"]);
        // The embedded changelog has a section for this version.
        assert!(sections(CHANGELOG).iter().any(|s| s.version == VERSION));
    }

    #[tokio::test]
    async fn an_old_job_restored_by_a_rollback_is_forgotten() {
        let store = Store::open_in_memory().unwrap();
        for (age, kept) in [(60, true), (7200, false)] {
            let job = Job {
                kind: JobKind::Update,
                from: VERSION.into(),
                to: Some("99.0.0".into()),
                started: now() - age,
            };
            store
                .call(move |c| query::set_kv(c, JOB_KEY, &job))
                .await
                .unwrap();
            finalize(&store, &EventBus::new()).await;
            let left = store.call(|c| query::get_kv::<Job>(c, JOB_KEY)).await;
            assert_eq!(left.unwrap().is_some(), kept, "{age} s");
        }
    }

    #[test]
    fn repo_names_are_checked() {
        assert!(valid_repo("raptor12-sudo/constellation-"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("a b/c"));
        assert!(!valid_repo("/c"));
    }
}
