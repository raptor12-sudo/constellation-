//! Executes scans: one row in `scans` per scan, journal lines, bus events.
//! A single nmap process runs at a time; a scan type already running yields 409.

use std::{
    collections::HashSet,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ipnet::Ipv4Net;
use tokio::{sync::RwLock, task::JoinSet};

use super::{
    DeepResult, DockerResult, FastResult, LocalInfo, ScanType, announce, arp,
    demo::DemoNet,
    docker::{self, DockerError},
    docker_actions, netinfo, nmap, omada, probes, registry,
};
use crate::{
    config::{Config, Settings},
    error::{AppError, AppResult},
    events::{BusEvent, EventBus, ScanEvent},
    observe::{ArpSource, Batch, Observation},
    store::{
        Store,
        alerts::{self, Severity},
        images,
        ingest::{self, DeepSummary},
        now, observe as store_observe, query,
    },
};

struct Outcome {
    status: &'static str,
    summary: String,
}

/// Completes nmap results with the kernel neighbour table (no packet sent): fills missing MACs
/// and adds hosts that answered ARP recently but not nmap. Returns how many hosts were added.
fn merge_neighbors(
    hosts: &mut Vec<super::HostObs>,
    neigh: Vec<netinfo::Neighbor>,
    subnets: &[Ipv4Net],
    local_ips: &[Ipv4Addr],
) -> usize {
    let mut added = 0;
    for n in neigh {
        if local_ips.contains(&n.ip) || !subnets.iter().any(|s| s.contains(&n.ip)) {
            continue;
        }
        if let Some(h) = hosts.iter_mut().find(|h| h.ip == n.ip) {
            if h.mac.is_none() {
                h.mac = Some(n.mac);
            }
        } else if n.alive {
            hosts.push(super::HostObs {
                ip: n.ip,
                mac: Some(n.mac),
                vendor: None,
                hostname: None,
                rtt_us: None,
            });
            added += 1;
        }
    }
    added
}

/// Controller address and fingerprint of its certificate, kept from the first contact.
const OMADA_CERT_KEY: &str = "omada.cert";

/// Completes discovery with the Omada controller's view: clients that sleep through pings are
/// still known to their access point. Returns how many hosts were added.
fn merge_l2(
    hosts: &mut Vec<super::HostObs>,
    l2: &[omada::L2Info],
    subnets: &[Ipv4Net],
    local_ips: &[Ipv4Addr],
) -> usize {
    let mut added = 0;
    for e in l2.iter().filter(|e| e.online) {
        let Some(ip) = e.ip else { continue };
        if local_ips.contains(&ip) || !subnets.iter().any(|s| s.contains(&ip)) {
            continue;
        }
        if let Some(h) = hosts.iter_mut().find(|h| h.ip == ip) {
            h.mac.get_or_insert_with(|| e.mac.clone());
            if h.hostname.is_none() {
                h.hostname.clone_from(&e.name);
            }
        } else {
            hosts.push(super::HostObs {
                ip,
                mac: Some(e.mac.clone()),
                vendor: None,
                hostname: e.name.clone(),
                rtt_us: None,
            });
            added += 1;
        }
    }
    added
}

fn label(t: ScanType) -> &'static str {
    match t {
        ScanType::Fast => "découverte rapide",
        ScanType::Deep => "approfondi",
        ScanType::Docker => "Docker",
        ScanType::All => "complet",
    }
}

pub struct Runner {
    store: Store,
    bus: EventBus,
    cfg: Arc<Config>,
    settings: Arc<RwLock<Settings>>,
    demo: Option<Mutex<DemoNet>>,
    /// Artificial duration of simulated scans (demo realism; zero in tests).
    pacing: Duration,
    root: bool,
    nmap_lock: tokio::sync::Mutex<()>,
    running: Mutex<HashSet<ScanType>>,
    tasks: Mutex<JoinSet<()>>,
    local: Mutex<Option<LocalInfo>>,
    detected: Mutex<Vec<Ipv4Net>>,
    last_warnings: Mutex<Vec<String>>,
    /// Last Omada status line, so a scan only logs when it changes.
    omada_last: Mutex<String>,
    docker_unavailable: AtomicBool,
    /// Docker hosts whose last scan failed (logged once until they come back).
    docker_down: Mutex<HashSet<String>>,
    nonroot_warned: AtomicBool,
    /// UPnP device descriptions already fetched.
    upnp_cache: announce::DescCache,
    /// One image update check at a time (scheduled or asked for).
    image_lock: tokio::sync::Mutex<()>,
    /// Containers with an action in progress, by (host key, name).
    acting: Mutex<HashSet<(String, String)>>,
    /// Passive capture (tcpdump), when the feature is on.
    pub traffic: super::traffic::Traffic,
}

impl Runner {
    pub fn new(
        store: Store,
        bus: EventBus,
        cfg: Arc<Config>,
        settings: Arc<RwLock<Settings>>,
        pacing: Duration,
    ) -> Arc<Self> {
        let demo = cfg.demo.then(|| {
            let seed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(42);
            Mutex::new(DemoNet::new(seed))
        });
        let detected = if cfg.demo {
            vec![DemoNet::subnet()]
        } else {
            Vec::new()
        };
        Arc::new(Self {
            store,
            bus,
            settings,
            demo,
            pacing,
            root: nmap::is_root(),
            nmap_lock: tokio::sync::Mutex::new(()),
            running: Mutex::new(HashSet::new()),
            tasks: Mutex::new(JoinSet::new()),
            local: Mutex::new(None),
            traffic: super::traffic::Traffic::default(),
            detected: Mutex::new(detected),
            last_warnings: Mutex::new(Vec::new()),
            omada_last: Mutex::new(String::new()),
            docker_unavailable: AtomicBool::new(false),
            docker_down: Mutex::new(HashSet::new()),
            nonroot_warned: AtomicBool::new(false),
            upnp_cache: announce::DescCache::default(),
            image_lock: tokio::sync::Mutex::new(()),
            acting: Mutex::new(HashSet::new()),
            cfg,
        })
    }

    pub fn is_demo(&self) -> bool {
        self.demo.is_some()
    }

    /// Subnets found by the last auto-detection.
    pub fn detected_subnets(&self) -> Vec<String> {
        self.detected
            .lock()
            .map(|d| d.iter().map(ToString::to_string).collect())
            .unwrap_or_default()
    }

    /// Subnets that manual scan targets must belong to: configured subnets, else the last
    /// auto-detected ones (the demo subnet in demo mode).
    pub async fn authorized_subnets(&self) -> Vec<Ipv4Net> {
        if self.is_demo() {
            return vec![DemoNet::subnet()];
        }
        let settings = self.settings.read().await.clone();
        if !settings.subnets.is_empty() {
            return settings.validate().unwrap_or_default();
        }
        self.detected.lock().map(|d| d.clone()).unwrap_or_default()
    }

    pub fn docker_unavailable(&self) -> bool {
        self.docker_unavailable.load(Ordering::Relaxed)
    }

    fn release(&self, t: ScanType) {
        if let Ok(mut r) = self.running.lock() {
            r.remove(&t);
        }
    }

    /// Starts a scan in the background and returns the id of its (first) `scans` row.
    pub async fn start(
        self: &Arc<Self>,
        ty: ScanType,
        trigger: &str,
        targets: Option<Vec<Ipv4Addr>>,
    ) -> AppResult<i64> {
        let parts: Vec<ScanType> = match ty {
            ScanType::All => vec![ScanType::Fast, ScanType::Docker, ScanType::Deep],
            t => vec![t],
        };
        {
            let mut r = self
                .running
                .lock()
                .map_err(|_| anyhow::anyhow!("runner state poisoned"))?;
            if parts.iter().any(|p| r.contains(p)) {
                return Err(AppError::Conflict(
                    "un scan de ce type est déjà en cours".into(),
                ));
            }
            r.extend(parts.iter().copied());
        }
        let first = parts[0];
        let trig = trigger.to_string();
        let t2 = trig.clone();
        let id = match self
            .store
            .call(move |c| query::insert_scan(c, first.as_str(), &t2, now()))
            .await
        {
            Ok(id) => id,
            Err(e) => {
                parts.iter().for_each(|p| self.release(*p));
                return Err(e);
            }
        };
        let me = self.clone();
        let task = async move {
            let mut pending = Some(id);
            for p in parts {
                let scan_id = match pending.take() {
                    Some(i) => i,
                    None => {
                        let t = trig.clone();
                        match me
                            .store
                            .call(move |c| query::insert_scan(c, p.as_str(), &t, now()))
                            .await
                        {
                            Ok(i) => i,
                            Err(e) => {
                                tracing::error!("cannot record scan: {e}");
                                me.release(p);
                                continue;
                            }
                        }
                    }
                };
                me.execute(p, scan_id, targets.clone()).await;
            }
        };
        if let Ok(mut tasks) = self.tasks.lock() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
        Ok(id)
    }

    /// Reads the Omada controller if configured (`OMADA_*`). Failures are logged once per change
    /// and never fail the scan. Returns the records and whether the controller answered.
    async fn omada(
        &self,
        hosts: &mut Vec<super::HostObs>,
        subnets: &[Ipv4Net],
        local_ips: &[Ipv4Addr],
    ) -> (Vec<omada::L2Info>, bool) {
        let Some(mut cfg) = omada::OmadaConfig::from_env() else {
            return (Vec::new(), false);
        };
        let known = self
            .store
            .call(|c| query::get_kv::<(String, String)>(c, OMADA_CERT_KEY))
            .await;
        let known = match known {
            Ok(k) => k.filter(|(url, _)| *url == cfg.url).map(|(_, cert)| cert),
            Err(e) => {
                // Never a "first contact" because of a database error.
                tracing::warn!("Omada: known certificate unreadable: {e}");
                return (Vec::new(), false);
            }
        };
        if cfg.tls == omada::Tls::Pinned(None) {
            cfg.tls = omada::Tls::Pinned(known.clone());
        }
        let (l2, ok, level, line) = match omada::collect(&cfg).await {
            Ok((l2, cert)) => {
                if let Some(cert) = cert.filter(|c| known.as_ref() != Some(c)) {
                    let line = format!("Omada : certificat du contrôleur retenu, empreinte {cert}");
                    let kv = (cfg.url.clone(), cert);
                    let saved = self
                        .store
                        .call(move |c| query::set_kv(c, OMADA_CERT_KEY, &kv))
                        .await;
                    match saved {
                        Ok(()) => self.store.log(&self.bus, "info", "fast", line).await,
                        Err(e) => tracing::warn!("Omada: certificate not saved: {e}"),
                    }
                }
                let added = merge_l2(hosts, &l2, subnets, local_ips);
                let infra = l2.iter().filter(|e| e.role != "client").count();
                let line = format!(
                    "Omada : {infra} équipement(s), {} client(s){}",
                    l2.len() - infra,
                    if added > 0 {
                        format!(", {added} hôte(s) ajouté(s)")
                    } else {
                        String::new()
                    }
                );
                (l2, true, "info", line)
            }
            Err(e) => (Vec::new(), false, "warn", e.to_string()),
        };
        let changed = self
            .omada_last
            .lock()
            .map(|mut last| std::mem::replace(&mut *last, line.clone()) != line)
            .unwrap_or(true);
        if changed {
            self.store.log(&self.bus, level, "fast", line).await;
        }
        (l2, ok)
    }

    /// Aborts running scans (nmap children are killed on drop).
    pub fn shutdown(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.abort_all();
        }
        self.traffic.stop();
        let _ = self.store.with(|c| query::interrupt_stale_scans(c, now()));
    }

    async fn execute(&self, ty: ScanType, id: i64, targets: Option<Vec<Ipv4Addr>>) {
        let src = ty.as_str();
        self.bus.publish(BusEvent::Scan(ScanEvent {
            id,
            kind: src.into(),
            status: "running".into(),
            progress: None,
        }));
        self.store
            .log(
                &self.bus,
                "info",
                src,
                format!("Scan {} démarré", label(ty)),
            )
            .await;

        let res = match ty {
            ScanType::Fast => self.run_fast().await,
            ScanType::Deep => self.run_deep(id, targets).await,
            ScanType::Docker => self.run_docker().await,
            ScanType::All => Ok(Outcome {
                status: "done",
                summary: String::new(),
            }),
        };
        let (status, summary, error) = match res {
            Ok(o) => (o.status, Some(o.summary), None),
            Err(e) => ("error", None, Some(format!("{e:#}"))),
        };
        let (s2, e2) = (summary.clone(), error.clone());
        if let Err(e) = self
            .store
            .call(move |c| query::finish_scan(c, id, status, s2.as_deref(), e2.as_deref(), now()))
            .await
        {
            tracing::error!("cannot finish scan {id}: {e}");
        }
        // Free the type as soon as the row says it is over, so a client polling
        // `/api/scans` never sees "done" and then gets a 409.
        self.release(ty);
        match (&summary, &error) {
            (_, Some(e)) => {
                self.store
                    .log(
                        &self.bus,
                        "error",
                        src,
                        format!("Scan {} en échec : {e}", label(ty)),
                    )
                    .await
            }
            (Some(s), _) if status == "skipped" => {
                self.store
                    .log(
                        &self.bus,
                        "info",
                        src,
                        format!("Scan {} ignoré : {s}", label(ty)),
                    )
                    .await
            }
            (Some(s), _) => {
                self.store
                    .log(
                        &self.bus,
                        "info",
                        src,
                        format!("Scan {} terminé : {s}", label(ty)),
                    )
                    .await
            }
            _ => {}
        }
        if error.is_none() {
            self.evaluate_alerts().await;
        }
        self.bus.publish(BusEvent::Scan(ScanEvent {
            id,
            kind: src.into(),
            status: status.into(),
            progress: None,
        }));
        self.bus.state_changed();
    }

    /// How recent an observation must be to count: three discovery intervals, at least 15 min.
    async fn observation_window(&self) -> i64 {
        let fast = self.settings.read().await.intervals.fast as i64;
        (3 * fast).max(900)
    }

    /// Runs the alert rules; logs the alerts that were opened or escalated, and broadcasts those
    /// that a maintenance does not hold back.
    pub async fn evaluate_alerts(&self) {
        let window = self.observation_window().await;
        match self
            .store
            .call(move |c| alerts::tick(c, now(), window))
            .await
        {
            Ok(round) => {
                for a in &round.changes.opened {
                    let level = if a.severity == Severity::Critical {
                        "error"
                    } else {
                        "warn"
                    };
                    self.store
                        .log(&self.bus, level, "alert", format!("Alerte : {}", a.title))
                        .await;
                }
                for e in &round.ended {
                    let how = if e.stopped {
                        "arrêtée à la main"
                    } else {
                        "terminée"
                    };
                    self.store
                        .log(
                            &self.bus,
                            "info",
                            "alert",
                            format!("Maintenance de {} {how}", e.name),
                        )
                        .await;
                }
                let changed = round.changes.changed() || !round.ended.is_empty();
                for a in round.send.opened {
                    self.bus.publish(BusEvent::Alert(a));
                }
                for a in round.send.resolved {
                    self.bus.publish(BusEvent::AlertResolved(a));
                }
                if changed {
                    self.bus.state_changed();
                }
            }
            Err(e) => tracing::error!("alert evaluation failed: {e:#}"),
        }
    }

    async fn pace(&self) {
        if !self.pacing.is_zero() {
            tokio::time::sleep(self.pacing).await;
        }
    }

    fn with_demo<R>(&self, f: impl FnOnce(&mut DemoNet) -> R) -> Option<anyhow::Result<R>> {
        let demo = self.demo.as_ref()?;
        Some(
            demo.lock()
                .map(|mut d| f(&mut d))
                .map_err(|_| anyhow::anyhow!("demo state poisoned")),
        )
    }

    async fn run_fast(&self) -> anyhow::Result<Outcome> {
        let fr: FastResult = if self.demo.is_some() {
            self.pace().await;
            self.with_demo(DemoNet::fast)
                .unwrap_or_else(|| Ok(FastResult::default()))?
        } else {
            let nd = netinfo::gather(&self.cfg.exclude_ifaces, self.cfg.min_auto_prefix).await?;
            let fresh: Vec<String> = {
                let mut last = self
                    .last_warnings
                    .lock()
                    .map_err(|_| anyhow::anyhow!("poisoned"))?;
                let fresh = nd
                    .warnings
                    .iter()
                    .filter(|w| !last.contains(w))
                    .cloned()
                    .collect();
                *last = nd.warnings.clone();
                fresh
            };
            for w in fresh {
                self.store.log(&self.bus, "warn", "fast", w).await;
            }
            if let Ok(mut d) = self.detected.lock() {
                *d = nd.auto_subnets.clone();
            }
            let settings = self.settings.read().await.clone();
            let subnets = if settings.subnets.is_empty() {
                nd.auto_subnets.clone()
            } else {
                settings.validate().map_err(|e| anyhow::anyhow!(e))?
            };
            if subnets.is_empty() {
                anyhow::bail!("aucun sous-réseau à scanner (définir SCAN_SUBNETS ou les réglages)");
            }
            let run = {
                let _guard = self.nmap_lock.lock().await;
                nmap::run(&nmap::fast_args(&subnets)).await?
            };
            let mut hosts: Vec<_> = run.up_hosts().filter_map(|h| h.to_obs()).collect();
            let passive = merge_neighbors(
                &mut hosts,
                netinfo::neighbors().await,
                &subnets,
                &nd.local.all_ips,
            );
            if passive > 0 {
                self.store
                    .log(
                        &self.bus,
                        "info",
                        "fast",
                        format!("{passive} hôte(s) trouvé(s) passivement dans la table ARP"),
                    )
                    .await;
            }
            let (l2, l2_ok) = self.omada(&mut hosts, &subnets, &nd.local.all_ips).await;
            FastResult {
                subnets,
                hosts,
                local: nd.local,
                l2,
                l2_ok,
            }
        };
        if let Ok(mut l) = self.local.lock() {
            *l = Some(fr.local.clone());
        }
        let stale = self.cfg.stale_days;
        let bindings = arp::bindings(&fr.hosts, ArpSource::Sweep);
        let ifaces: Vec<(Ipv4Addr, u8)> =
            fr.local.ifaces.iter().map(|i| (i.ip, i.prefix)).collect();
        let scope = fr.subnets.clone();
        let sum = self
            .store
            .call(move |c| ingest::ingest_fast(c, &fr, now(), stale))
            .await?;
        // Discovery feeds the observation engine like any other collector.
        let gap = self.observation_window().await;
        if let Err(e) = self
            .store
            .call(move |c| store_observe::record(c, &Batch::local(now(), bindings), gap))
            .await
        {
            tracing::error!("cannot record ARP observations: {e}");
        }
        if self.flags().await.lan_discovery {
            self.discover_announcements(&ifaces, &scope).await;
        }
        self.record_listeners().await;
        for d in &sum.new_devices {
            let ip = d.ip.as_deref().unwrap_or("?");
            self.store
                .log(
                    &self.bus,
                    "info",
                    "fast",
                    format!("Nouvel appareil : {} ({ip})", d.name),
                )
                .await;
        }
        Ok(Outcome {
            status: "done",
            summary: sum.text(),
        })
    }

    async fn run_deep(&self, id: i64, targets: Option<Vec<Ipv4Addr>>) -> anyhow::Result<Outcome> {
        let settings = self.settings.read().await.clone();
        let targets = match targets {
            Some(t) => t,
            None => {
                let with_ctr = settings.deep_containers;
                self.store
                    .call(move |c| query::deep_targets(c, with_ctr))
                    .await?
            }
        };
        if targets.is_empty() {
            return Ok(Outcome {
                status: "done",
                summary: "aucune cible en ligne".into(),
            });
        }
        if self.demo.is_none()
            && !self.root
            && self.cfg.deep_args.is_none()
            && !self.nonroot_warned.swap(true, Ordering::Relaxed)
        {
            self.store
                .log(
                    &self.bus,
                    "warn",
                    "deep",
                    "Processus non root : scan approfondi en mode -sT, sans détection d'OS",
                )
                .await;
        }
        let total = targets.len();
        let probe_ips = targets.clone();
        let mut done = 0;
        let run_started = now();
        let mut unknown = 0;
        for batch in targets.chunks(nmap::DEEP_BATCH) {
            let dr: DeepResult = if self.demo.is_some() {
                self.pace().await;
                self.with_demo(|d| d.deep(batch))
                    .unwrap_or_else(|| Ok(DeepResult::default()))?
            } else {
                let args = nmap::deep_args(
                    batch,
                    settings.deep_top_ports,
                    self.root,
                    self.cfg.deep_args.as_deref(),
                );
                let run = {
                    let _guard = self.nmap_lock.lock().await;
                    nmap::run(&args).await?
                };
                DeepResult {
                    hosts: run.up_hosts().filter_map(|h| h.to_deep()).collect(),
                }
            };
            let bs = self
                .store
                .call(move |c| ingest::ingest_deep(c, &dr, now(), run_started))
                .await?;
            unknown += bs.unknown;
            done += batch.len();
            self.bus.publish(BusEvent::Scan(ScanEvent {
                id,
                kind: "deep".into(),
                status: "running".into(),
                progress: Some([done, total]),
            }));
            self.bus.state_changed();
        }
        let mut sum: DeepSummary = self
            .store
            .call(move |c| ingest::deep_run_summary(c, run_started))
            .await?;
        sum.unknown = unknown;
        let web = self.probe_web(probe_ips).await;
        if web > 0 {
            self.store
                .log(
                    &self.bus,
                    "info",
                    "deep",
                    format!("{web} service(s) web ou certificat(s) TLS relevé(s)"),
                )
                .await;
        }
        Ok(Outcome {
            status: "done",
            summary: sum.text(),
        })
    }

    /// mDNS / SSDP announcements, asked on the interfaces of the authorized subnets only.
    /// Independent of the passive sniffer: these are active, one-shot queries.
    /// Ports this machine listens on (`/proc/net/*`), stored on its own device.
    async fn record_listeners(&self) {
        let list = match self.with_demo(|d| d.listeners()) {
            Some(r) => r.unwrap_or_default(),
            None => tokio::task::spawn_blocking(super::listeners::collect)
                .await
                .unwrap_or_default(),
        };
        if let Err(e) = self
            .store
            .call(move |c| ingest::set_listeners(c, &list, now()))
            .await
        {
            tracing::warn!("cannot store listening ports: {e:#}");
        }
    }

    async fn discover_announcements(&self, ifaces: &[(Ipv4Addr, u8)], scope: &[Ipv4Net]) {
        let obs = match self.with_demo(|d| d.announcements()) {
            Some(r) => r.unwrap_or_default(),
            None => {
                let senders = announce::query_ifaces(ifaces, scope);
                if senders.is_empty() {
                    return;
                }
                announce::discover(&senders, scope, &self.upnp_cache, now()).await
            }
        };
        if obs.is_empty() {
            return;
        }
        let gap = self.observation_window().await;
        let items = obs.into_iter().map(Observation::Announcement).collect();
        match self
            .store
            .call(move |c| store_observe::record(c, &Batch::local(now(), items), gap))
            .await
        {
            Ok(n) => tracing::debug!("{n} announcement(s) recorded"),
            Err(e) => tracing::error!("cannot record announcements: {e}"),
        }
    }

    /// Application probes (TLS certificate, page title, favicon) on the web ports of the IPs a
    /// deep scan just analysed. These IPs come from the inventory or from validated manual
    /// targets, so the probes stay inside the authorized scope.
    async fn probe_web(&self, ips: Vec<Ipv4Addr>) -> usize {
        let list = match self.store.call(move |c| query::ports_of_ips(c, &ips)).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("cannot list web targets: {e}");
                return 0;
            }
        };
        let targets: Vec<probes::WebTarget> = list
            .iter()
            .flat_map(|(ip, ports)| probes::web_targets(*ip, ports))
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let obs = match self.with_demo(|d| d.web(&targets)) {
            Some(r) => r.unwrap_or_default(),
            None => match probes::probe_all(targets).await {
                Ok(o) => o,
                Err(e) => {
                    tracing::error!("web probes failed: {e:#}");
                    return 0;
                }
            },
        };
        let gap = self.observation_window().await;
        match self
            .store
            .call(move |c| store_observe::record(c, &Batch::local(now(), obs), gap))
            .await
        {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("cannot record web probes: {e}");
                0
            }
        }
    }

    /// Container actions are allowed with `DOCKER_ACTIONS` (always in demo: simulated).
    pub async fn docker_actions_enabled(&self) -> bool {
        self.flags().await.docker_actions
    }

    /// Starts or stops the traffic capture to match the settings.
    pub async fn apply_traffic(&self) {
        use super::traffic::Source;
        if !self.flags().await.traffic_capture {
            if self.traffic.running() {
                self.traffic.stop();
                self.store
                    .log(&self.bus, "info", "traffic", "Capture du trafic arrêtée")
                    .await;
            }
            return;
        }
        if self.traffic.running() {
            return;
        }
        let source = if let Some(d) = &self.demo {
            let hosts = d.lock().map(|d| d.traffic_hosts()).unwrap_or_default();
            Source::Demo {
                hosts,
                gateway: Ipv4Addr::new(10, 10, 20, 1),
            }
        } else {
            let iface = match &self.cfg.traffic_iface {
                Some(i) => i.clone(),
                None => netinfo::gather(&self.cfg.exclude_ifaces, self.cfg.min_auto_prefix)
                    .await
                    .ok()
                    .and_then(|d| {
                        let gw = d.local.gateway;
                        d.local
                            .ifaces
                            .iter()
                            .find(|i| {
                                gw.is_some_and(|g| {
                                    Ipv4Net::new(i.ip, i.prefix)
                                        .map(|n| n.contains(&g))
                                        .unwrap_or(false)
                                })
                            })
                            .or_else(|| d.local.ifaces.first())
                            .map(|i| i.name.clone())
                    })
                    .unwrap_or_else(|| "any".into()),
            };
            Source::Tcpdump { iface }
        };
        let label = match &source {
            Source::Tcpdump { iface } => {
                format!("Capture du trafic démarrée sur {iface} (tcpdump)")
            }
            Source::Demo { .. } => "Capture du trafic simulée démarrée (démo)".into(),
        };
        self.traffic.start(source);
        self.store.log(&self.bus, "info", "traffic", label).await;
    }

    /// Features as currently set (settings, else environment).
    pub async fn flags(&self) -> crate::config::FeatureFlags {
        self.settings.read().await.flags(&self.cfg)
    }

    /// Runs `action` on a container in the background; the outcome goes to the journal and a
    /// Docker scan follows so the map shows the new state.
    pub async fn container_action(
        self: &Arc<Self>,
        dev: &query::DeviceDto,
        action: docker_actions::Action,
    ) -> AppResult<()> {
        if !self.docker_actions_enabled().await {
            return Err(AppError::Conflict(
                "actions sur les conteneurs désactivées (Réglages → Fonctionnalités)".into(),
            ));
        }
        if dev.kind != "container" {
            return Err(AppError::BadRequest(
                "action réservée aux conteneurs".into(),
            ));
        }
        let name = dev.name.clone().unwrap_or_else(|| dev.id.clone());
        let host_key = dev
            .meta
            .pointer("/docker_host/key")
            .and_then(|v| v.as_str())
            .unwrap_or("local")
            .to_string();
        let ctr_id = dev
            .meta
            .get("container_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let image = dev.image.clone().unwrap_or_default();
        let own = (host_key == "local" && self.demo.is_none())
            .then(|| std::fs::read_to_string("/etc/hostname").ok())
            .flatten();
        if docker_actions::is_self(&ctr_id, &image, own.as_deref().map(str::trim)) {
            return Err(AppError::Conflict(
                "Constellation ne peut pas agir sur son propre conteneur".into(),
            ));
        }
        let host = if self.demo.is_some() {
            None
        } else {
            Some(
                self.cfg
                    .docker_hosts
                    .iter()
                    .find(|h| h.key == host_key)
                    .or_else(|| self.cfg.docker_hosts.iter().find(|h| h.primary))
                    .cloned()
                    .ok_or_else(|| AppError::Conflict("aucun hôte Docker configuré".into()))?,
            )
        };
        {
            let mut busy = self
                .acting
                .lock()
                .map_err(|_| anyhow::anyhow!("runner state poisoned"))?;
            if !busy.insert((host_key.clone(), name.clone())) {
                return Err(AppError::Conflict(
                    "une action est déjà en cours sur ce conteneur".into(),
                ));
            }
        }
        let me = self.clone();
        let task = async move {
            if action == docker_actions::Action::Update {
                me.store
                    .log(
                        &me.bus,
                        "info",
                        "docker",
                        format!("Mise à jour de {name} lancée"),
                    )
                    .await;
            }
            let res = match &host {
                None => me
                    .with_demo(|d| d.act(&host_key, &name, action))
                    .unwrap_or_else(|| Ok(Ok(())))
                    .and_then(|r| r),
                Some(h) => {
                    let target = if ctr_id.is_empty() { &name } else { &ctr_id };
                    docker_actions::run(h, target, action)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e:#}"))
                }
            };
            if let Ok(mut b) = me.acting.lock() {
                b.remove(&(host_key.clone(), name.clone()));
            }
            match res {
                Ok(()) => {
                    me.store
                        .log(
                            &me.bus,
                            "info",
                            "docker",
                            format!("Conteneur {name} {}", action.done_label()),
                        )
                        .await;
                    if action == docker_actions::Action::Update {
                        let (k, i) = (host_key.clone(), image.clone());
                        if let Err(e) = me.store.call(move |c| images::forget(c, &k, &i)).await {
                            tracing::warn!("cannot reset image check: {e:#}");
                        }
                    }
                    if let Err(e) = me.start(ScanType::Docker, "action", None).await {
                        tracing::debug!("docker scan after action not started: {e}");
                    }
                }
                Err(e) => {
                    me.store
                        .log(
                            &me.bus,
                            "error",
                            "docker",
                            format!("Action sur {name} en échec : {e:#}"),
                        )
                        .await;
                }
            }
        };
        if let Ok(mut tasks) = self.tasks.lock() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
        Ok(())
    }

    /// Image update checks run when `IMAGE_UPDATE_CHECK` is on (always in demo: nothing leaves
    /// the process there).
    pub async fn image_checks_enabled(&self) -> bool {
        self.flags().await.image_update_check
    }

    /// Compares the digest of each image in use with its registry (HEAD of the manifest,
    /// nothing else is sent). Results younger than [`images::CHECK_TTL`] are reused unless
    /// `force`. Returns the number of images checked.
    pub async fn check_images(&self, force: bool) -> anyhow::Result<usize> {
        use futures_util::StreamExt;
        let _guard = self.image_lock.lock().await;
        let targets = self
            .store
            .call(move |c| images::targets(c, now(), force))
            .await?;
        if targets.is_empty() {
            return Ok(0);
        }
        let before = self.store.call(|c| images::load(c)).await?;
        let client = if self.demo.is_some() {
            None
        } else {
            Some(registry::client()?)
        };
        let demo = self.demo.is_some();
        let results: Vec<images::CheckResult> = futures_util::stream::iter(targets)
            .map(|t| {
                let client = client.clone();
                async move { check_one(client.as_ref(), demo, t).await }
            })
            .buffer_unordered(4)
            .collect()
            .await;
        let fresh: Vec<String> = results
            .iter()
            .filter(|r| {
                r.status == "available"
                    && before
                        .get(&(r.host_key.clone(), r.image.clone()))
                        .is_none_or(|b| b.status != "available")
            })
            .map(|r| r.image.clone())
            .collect();
        let n = results.len();
        self.store
            .call(move |c| images::save(c, &results, now()))
            .await?;
        for image in fresh {
            self.store
                .log(
                    &self.bus,
                    "info",
                    "docker",
                    format!("Mise à jour disponible : {image}"),
                )
                .await;
        }
        self.bus.state_changed();
        Ok(n)
    }

    async fn run_docker(&self) -> anyhow::Result<Outcome> {
        let mut results: Vec<DockerResult> = Vec::new();
        let mut down: Vec<String> = Vec::new();
        let mut failure: Option<anyhow::Error> = None;
        if self.demo.is_some() {
            self.pace().await;
            results = self
                .with_demo(DemoNet::docker_hosts)
                .unwrap_or_else(|| Ok(Vec::new()))?;
        } else {
            let several = self.cfg.docker_hosts.len() > 1;
            for host in &self.cfg.docker_hosts {
                let label = host
                    .name
                    .clone()
                    .unwrap_or_else(|| host.url_host().unwrap_or(&host.key).to_string());
                match docker::scan(host).await {
                    Ok(r) => {
                        if let Ok(mut d) = self.docker_down.lock() {
                            d.remove(&host.key);
                        }
                        results.push(r);
                    }
                    Err(e) => {
                        let first = self
                            .docker_down
                            .lock()
                            .map(|mut d| d.insert(host.key.clone()))
                            .unwrap_or(false);
                        if first {
                            let msg = match &e {
                                DockerError::Unavailable(m) => {
                                    if several {
                                        format!("Docker indisponible sur {label} ({m})")
                                    } else {
                                        format!("Docker indisponible ({m}) : scan Docker désactivé")
                                    }
                                }
                                DockerError::Other(err) => {
                                    format!("Lecture de Docker sur {label} impossible : {err:#}")
                                }
                            };
                            self.store.log(&self.bus, "warn", "docker", msg).await;
                        }
                        if let DockerError::Other(err) = e {
                            failure = Some(err);
                        }
                        down.push(label);
                    }
                }
            }
        }
        self.docker_unavailable
            .store(results.is_empty() && failure.is_none(), Ordering::Relaxed);
        if results.is_empty() {
            if let Some(e) = failure {
                return Err(e);
            }
            return Ok(Outcome {
                status: "skipped",
                summary: "Docker indisponible".into(),
            });
        }
        let several = results.len() + down.len() > 1;
        let mut texts = Vec::new();
        for dr in results {
            let label = dr
                .host
                .name
                .clone()
                .or_else(|| {
                    dr.info
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| dr.host.key.clone());
            let local = self.local.lock().ok().and_then(|l| l.clone());
            let sum = self
                .store
                .call(move |c| ingest::ingest_docker(c, &dr, local.as_ref(), now()))
                .await?;
            for d in &sum.new_devices {
                let msg = if several {
                    format!("Nouveau conteneur : {} (sur {label})", d.name)
                } else {
                    format!("Nouveau conteneur : {}", d.name)
                };
                self.store.log(&self.bus, "info", "docker", msg).await;
            }
            texts.push(if several {
                format!("{label} : {}", sum.text())
            } else {
                sum.text()
            });
        }
        if !down.is_empty() {
            texts.push(format!("indisponible : {}", down.join(", ")));
        }
        if self.image_checks_enabled().await {
            match self.check_images(false).await {
                Ok(n) if n > 0 => texts.push(format!("{n} image(s) vérifiée(s)")),
                Ok(_) => {}
                Err(e) => tracing::warn!("image update check failed: {e:#}"),
            }
        }
        Ok(Outcome {
            status: "done",
            summary: texts.join(" · "),
        })
    }
}

/// Checks one image against its registry (or the simulated one in demo).
async fn check_one(
    client: Option<&reqwest::Client>,
    demo: bool,
    t: images::Target,
) -> images::CheckResult {
    let mut r = images::CheckResult {
        host_key: t.host_key,
        image: t.image,
        status: registry::UpdateStatus::Unknown.as_str(),
        local_digest: None,
        remote_digest: None,
        error: None,
    };
    let Some(image) = registry::parse_image(&r.image) else {
        return r;
    };
    r.local_digest = registry::local_digests(&image, &t.repo_digests)
        .first()
        .map(|d| d.to_string());
    let remote = match (demo, client) {
        (true, _) => Ok(super::demo::demo_remote_digest(&r.image)),
        (false, Some(c)) => {
            let base = format!("https://{}", image.registry);
            registry::remote_digest(c, &base, &image)
                .await
                .map_err(|e| e.to_string())
        }
        (false, None) => Err("client HTTP indisponible".to_string()),
    };
    match remote {
        Ok(d) => {
            r.status = registry::compare(&image, &t.repo_digests, &d).as_str();
            r.remote_digest = Some(d);
        }
        Err(e) => {
            r.status = registry::UpdateStatus::Error.as_str();
            r.error = Some(e);
        }
    }
    r
}

#[cfg(test)]
mod neighbor_tests {
    use super::*;
    use crate::scan::{HostObs, netinfo::Neighbor};

    #[test]
    fn merges_neighbors_without_overriding_nmap() {
        let mut hosts = vec![HostObs {
            ip: "192.0.2.10".parse().unwrap(),
            mac: None,
            vendor: None,
            hostname: None,
            rtt_us: None,
        }];
        let n = |ip: &str, alive| Neighbor {
            ip: ip.parse().unwrap(),
            mac: "aa:bb:cc:00:00:01".into(),
            alive,
        };
        let added = merge_neighbors(
            &mut hosts,
            vec![
                n("192.0.2.10", false),  // completes the MAC
                n("192.0.2.20", true),   // new, alive
                n("192.0.2.21", false),  // stale: not proof of life
                n("198.51.100.5", true), // outside the scanned subnets
                n("192.0.2.2", true),    // the scanner itself
            ],
            &["192.0.2.0/24".parse().unwrap()],
            &["192.0.2.2".parse().unwrap()],
        );
        assert_eq!(added, 1);
        assert_eq!(hosts.len(), 2);
        assert!(hosts[0].mac.is_some());
    }
}
