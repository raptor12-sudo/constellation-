//! Parser for nmap's XML output (`-oX -`).

use std::net::Ipv4Addr;

use anyhow::Context;
use quick_xml::{
    Reader, XmlVersion,
    events::{BytesStart, Event},
};

use super::{DeepHost, HostObs, OsGuess, Port, normalize_mac};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NmapHost {
    pub up: bool,
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub ports: Vec<Port>,
    pub os: Option<OsGuess>,
    pub rtt_us: Option<u32>,
}

impl NmapHost {
    pub fn to_obs(&self) -> Option<HostObs> {
        Some(HostObs {
            ip: self.ip?,
            mac: self.mac.clone(),
            vendor: self.vendor.clone(),
            hostname: self.hostname.clone(),
            rtt_us: self.rtt_us,
        })
    }

    pub fn to_deep(&self) -> Option<DeepHost> {
        Some(DeepHost {
            obs: self.to_obs()?,
            ports: self.ports.clone(),
            os: self.os.clone(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct NmapRun {
    pub hosts: Vec<NmapHost>,
    /// Set when `<finished exit="error">` is reported.
    pub error: Option<String>,
}

impl NmapRun {
    pub fn up_hosts(&self) -> impl Iterator<Item = &NmapHost> {
        self.hosts.iter().filter(|h| h.up)
    }
}

fn attr(e: &BytesStart, key: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.as_ref() == key)
        .and_then(|a| {
            a.normalized_value(XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.trim().to_string())
        })
        .filter(|v| !v.is_empty())
}

#[derive(Default)]
struct PortBuilder {
    port: Option<u16>,
    proto: String,
    open: bool,
    service: Option<String>,
    product: Option<String>,
    version: Option<String>,
}

/// Parses a complete nmap XML document.
pub fn parse(xml: &str) -> anyhow::Result<NmapRun> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut run = NmapRun::default();
    let mut host: Option<NmapHost> = None;
    let mut port: Option<PortBuilder> = None;
    let mut hosthint_depth = 0usize;
    let mut in_first_osmatch = false;
    let mut saw_osmatch = false;

    loop {
        let ev = reader.read_event().context("malformed nmap XML")?;
        let (e, is_start) = match &ev {
            Event::Start(e) => (e, true),
            Event::Empty(e) => (e, false),
            Event::End(e) => {
                match e.name().as_ref() {
                    "hosthint" => hosthint_depth = hosthint_depth.saturating_sub(1),
                    "host" => {
                        if let Some(h) = host.take() {
                            run.hosts.push(h);
                        }
                    }
                    "port" => finish_port(&mut host, port.take()),
                    "osmatch" if in_first_osmatch => {
                        in_first_osmatch = false;
                        saw_osmatch = true;
                    }
                    _ => {}
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };

        let name = e.name();
        let name = name.as_ref();
        if name == "hosthint" {
            if is_start {
                hosthint_depth += 1;
            }
            continue;
        }
        if hosthint_depth > 0 {
            continue;
        }

        match name {
            "host" => {
                host = Some(NmapHost::default());
                saw_osmatch = false;
                in_first_osmatch = false;
                if !is_start {
                    if let Some(h) = host.take() {
                        run.hosts.push(h);
                    }
                }
            }
            "finished" => {
                if attr(e, "exit").as_deref() == Some("error") {
                    run.error = Some(attr(e, "errormsg").unwrap_or_else(|| "nmap error".into()));
                }
            }
            _ => {
                let Some(h) = host.as_mut() else { continue };
                match name {
                    "status" => h.up = attr(e, "state").as_deref() == Some("up"),
                    "address" => match attr(e, "addrtype").as_deref() {
                        Some("ipv4") => h.ip = attr(e, "addr").and_then(|a| a.parse().ok()),
                        Some("mac") => {
                            h.mac = attr(e, "addr").and_then(|m| normalize_mac(&m));
                            h.vendor = attr(e, "vendor");
                        }
                        _ => {}
                    },
                    // srtt is in microseconds; nmap reports -1 when it has no estimate.
                    "times" => {
                        h.rtt_us = attr(e, "srtt")
                            .and_then(|v| v.parse::<i64>().ok())
                            .filter(|v| *v > 0)
                            .and_then(|v| u32::try_from(v).ok());
                    }
                    "hostname" => {
                        if h.hostname.is_none() {
                            h.hostname = attr(e, "name");
                        }
                    }
                    "port" => {
                        let pb = PortBuilder {
                            port: attr(e, "portid").and_then(|p| p.parse().ok()),
                            proto: attr(e, "protocol").unwrap_or_else(|| "tcp".into()),
                            ..Default::default()
                        };
                        if is_start {
                            port = Some(pb);
                        }
                    }
                    "state" => {
                        if let Some(p) = port.as_mut() {
                            p.open = attr(e, "state").as_deref() == Some("open");
                        }
                    }
                    "service" => {
                        if let Some(p) = port.as_mut() {
                            p.service = attr(e, "name");
                            p.product = attr(e, "product");
                            p.version = attr(e, "version");
                        }
                    }
                    "osmatch" => {
                        if !saw_osmatch && h.os.is_none() {
                            if let Some(n) = attr(e, "name") {
                                h.os = Some(OsGuess {
                                    name: n,
                                    family: None,
                                    accuracy: attr(e, "accuracy").and_then(|a| a.parse().ok()),
                                });
                                in_first_osmatch = is_start;
                                saw_osmatch = !is_start;
                            }
                        }
                    }
                    "osclass" if in_first_osmatch => {
                        if let Some(os) = h.os.as_mut().filter(|o| o.family.is_none()) {
                            os.family = attr(e, "osfamily");
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(run)
}

fn finish_port(host: &mut Option<NmapHost>, pb: Option<PortBuilder>) {
    let (Some(h), Some(pb)) = (host.as_mut(), pb) else {
        return;
    };
    let Some(port) = pb.port else { return };
    if pb.open {
        h.ports.push(Port {
            port,
            proto: pb.proto,
            service: pb.service,
            product: pb.product,
            version: pb.version,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SN: &str = include_str!("../../tests/fixtures/nmap_sn_lan.xml");
    const DEEP_ROOT: &str = include_str!("../../tests/fixtures/nmap_deep_root.xml");
    const DEEP_NONROOT: &str = include_str!("../../tests/fixtures/nmap_deep_nonroot.xml");

    fn find<'a>(run: &'a NmapRun, ip: &str) -> &'a NmapHost {
        let ip: Ipv4Addr = ip.parse().unwrap();
        run.hosts.iter().find(|h| h.ip == Some(ip)).unwrap()
    }

    #[test]
    fn ping_sweep_lan() {
        let run = parse(SN).unwrap();
        assert!(run.error.is_none());
        assert_eq!(run.up_hosts().count(), 7);
        let nas = find(&run, "10.10.20.10");
        assert_eq!(nas.mac.as_deref(), Some("00:11:32:aa:bb:01"));
        assert_eq!(nas.vendor.as_deref(), Some("Synology Incorporated"));
        assert!(nas.ports.is_empty() && nas.os.is_none());
        let prn = find(&run, "10.10.20.13");
        assert_eq!(prn.vendor.as_deref(), Some("Brother industries"));
        // The scanner itself answers without a MAC.
        let me = find(&run, "192.0.2.2");
        assert!(me.up && me.mac.is_none());
        // Hosthints must not create phantom hosts.
        assert!(run.hosts.iter().all(|h| h.ip.is_some()));
    }

    #[test]
    fn deep_root_scan() {
        let run = parse(DEEP_ROOT).unwrap();
        assert_eq!(run.up_hosts().count(), 4);
        let nas = find(&run, "10.10.20.10");
        let ports: Vec<u16> = nas.ports.iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![22, 5000, 5001]);
        assert_eq!(nas.ports[0].service.as_deref(), Some("ssh"));
        assert_eq!(nas.ports[0].product.as_deref(), Some("OpenSSH"));
        assert!(
            nas.ports[0]
                .version
                .as_deref()
                .unwrap()
                .starts_with("9.6p1")
        );
        let os = nas.os.as_ref().unwrap();
        assert_eq!(os.name, "Linux 5.3 - 5.4");
        assert_eq!(os.accuracy, Some(97));
        assert_eq!(os.family.as_deref(), Some("Linux"));
        let prn = find(&run, "10.10.20.13");
        let mut pp: Vec<u16> = prn.ports.iter().map(|p| p.port).collect();
        pp.sort();
        assert_eq!(pp, vec![515, 631, 9100]);
        let total: usize = run.hosts.iter().map(|h| h.ports.len()).sum();
        assert_eq!(total, 9);
        let deep = nas.to_deep().unwrap();
        assert_eq!(deep.obs.mac.as_deref(), Some("00:11:32:aa:bb:01"));
    }

    #[test]
    fn deep_non_root_scan() {
        let run = parse(DEEP_NONROOT).unwrap();
        assert_eq!(run.up_hosts().count(), 3);
        for h in run.up_hosts() {
            assert!(h.mac.is_none(), "connect scan has no MAC");
            assert!(h.os.is_none(), "no OS detection without root");
        }
        let total: usize = run.hosts.iter().map(|h| h.ports.len()).sum();
        assert_eq!(total, 8);
        let pi = find(&run, "10.10.20.11");
        assert_eq!(
            pi.ports.iter().map(|p| p.port).collect::<Vec<_>>(),
            vec![22, 80]
        );
    }

    #[test]
    fn hostname_closed_ports_and_errors() {
        let xml = r#"<?xml version="1.0"?><nmaprun>
<hosthint><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><hostnames><hostname name="hint.lan"/></hostnames></hosthint>
<host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>
<hostnames><hostname name="nas.home.lan" type="PTR"/><hostname name="other" type="user"/></hostnames>
<ports><port protocol="tcp" portid="80"><state state="closed"/></port>
<port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.10" addrtype="ipv4"/></host>
<runstats><finished exit="error" errormsg="Failed to open device eth9"/></runstats></nmaprun>"#;
        let run = parse(xml).unwrap();
        assert_eq!(run.hosts.len(), 2);
        let h = &run.hosts[0];
        assert_eq!(h.hostname.as_deref(), Some("nas.home.lan"));
        assert_eq!(h.ports.len(), 1);
        assert_eq!(h.ports[0].proto, "udp");
        assert_eq!(h.ports[0].service.as_deref(), Some("domain"));
        assert!(!run.hosts[1].up);
        assert_eq!(run.error.as_deref(), Some("Failed to open device eth9"));
    }

    #[test]
    fn malformed_xml_is_an_error() {
        assert!(parse("<nmaprun><host></nmaprun>").is_err());
    }
}
