//! Periodic scans with hot-reloadable intervals (woken by `Notify` on settings change).

use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::{
    sync::{Notify, RwLock},
    time::Instant,
};

use super::{ScanType, runner::Runner};
use crate::{config::Settings, error::AppError};

const TYPES: [ScanType; 3] = [ScanType::Fast, ScanType::Docker, ScanType::Deep];

fn interval(s: &Settings, t: ScanType) -> Option<Duration> {
    let (enabled, secs) = match t {
        ScanType::Fast => (s.enabled.fast, s.intervals.fast),
        ScanType::Deep => (s.enabled.deep, s.intervals.deep),
        ScanType::Docker => (s.enabled.docker, s.intervals.docker),
        ScanType::All => (false, 0),
    };
    (enabled && secs > 0).then(|| Duration::from_secs(secs))
}

/// Runs forever. Fast and Docker start immediately; deep after `deep_delay`.
pub async fn run(
    runner: Arc<Runner>,
    settings: Arc<RwLock<Settings>>,
    notify: Arc<Notify>,
    deep_delay: Duration,
) {
    let start = Instant::now();
    let mut next: HashMap<ScanType, Instant> = [
        (ScanType::Fast, start),
        (ScanType::Docker, start),
        (ScanType::Deep, start + deep_delay),
    ]
    .into();
    let mut last: HashMap<ScanType, Instant> = HashMap::new();

    loop {
        let s = settings.read().await.clone();
        let now = Instant::now();
        for t in TYPES {
            let Some(every) = interval(&s, t) else {
                continue;
            };
            if t == ScanType::Docker && runner.docker_unavailable() {
                // Retry rarely in case the socket comes back.
                if next[&t] <= now {
                    next.insert(t, now + every.max(Duration::from_secs(600)));
                }
                continue;
            }
            if next[&t] <= now {
                match runner.start(t, "schedule", None).await {
                    Ok(_) | Err(AppError::Conflict(_)) => {}
                    Err(e) => tracing::error!("scheduled {} scan failed to start: {e}", t.as_str()),
                }
                last.insert(t, now);
                next.insert(t, now + every);
            }
        }
        let wake = TYPES
            .iter()
            .filter(|t| interval(&s, **t).is_some())
            .map(|t| next[t])
            .min()
            .unwrap_or(now + Duration::from_secs(3600));
        tokio::select! {
            _ = tokio::time::sleep_until(wake) => {}
            _ = notify.notified() => {
                // Settings changed: re-anchor each schedule on its last run.
                let s = settings.read().await.clone();
                for t in TYPES {
                    if let (Some(every), Some(l)) = (interval(&s, t), last.get(&t)) {
                        next.insert(t, *l + every);
                    }
                }
            }
        }
    }
}

/// Re-evaluates alert rules between scans, so time-based rules (a critical machine down for
/// more than two minutes) fire on time even with long scan intervals.
pub async fn alert_tick(runner: Arc<Runner>) {
    let mut every = tokio::time::interval(Duration::from_secs(30));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        runner.evaluate_alerts().await;
    }
}
