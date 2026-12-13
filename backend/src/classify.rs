//! Device category heuristic (drives the icon and tint on the map).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Router,
    Ap,
    Nas,
    Printer,
    Phone,
    Computer,
    Iot,
    Server,
    Camera,
    Tv,
    Unknown,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Router => "router",
            Category::Ap => "ap",
            Category::Nas => "nas",
            Category::Printer => "printer",
            Category::Phone => "phone",
            Category::Computer => "computer",
            Category::Iot => "iot",
            Category::Server => "server",
            Category::Camera => "camera",
            Category::Tv => "tv",
            Category::Unknown => "unknown",
        }
    }
}

pub struct Input<'a> {
    pub role: Option<&'a str>,
    pub ports: &'a [u16],
    pub vendor: Option<&'a str>,
    pub os: Option<&'a str>,
    pub os_family: Option<&'a str>,
    /// Category the device gives away in its own announcements (see [`announce_hint`]).
    pub hint: Option<Category>,
}

fn has(hay: Option<&str>, needles: &[&str]) -> bool {
    hay.map(|h| {
        let h = h.to_ascii_lowercase();
        needles.iter().any(|n| h.contains(n))
    })
    .unwrap_or(false)
}

const TV_VENDORS: &[&str] = &[
    "samsung",
    "lg electronics",
    "sony",
    "philips",
    "tcl",
    "hisense",
    "roku",
    "vizio",
    "sharp",
];

/// Category a device gives away in its mDNS / SSDP announcements: `services` are DNS-SD service
/// types (`_ipp._tcp`) and UPnP device types, `models` the model / manufacturer strings. Only
/// unambiguous signals count: a Mac also announces AirPlay and SMB, so neither is a hint.
pub fn announce_hint(services: &[&str], models: &[&str]) -> Option<Category> {
    let svc = |names: &[&str]| {
        services
            .iter()
            .any(|s| names.iter().any(|n| s.eq_ignore_ascii_case(n)))
    };
    let upnp = |needle: &str| {
        services
            .iter()
            .any(|s| s.starts_with("urn:") && s.contains(&format!(":device:{needle}")))
    };
    let model_starts = |prefixes: &[&str]| {
        models
            .iter()
            .any(|m| prefixes.iter().any(|p| m.starts_with(p)))
    };
    let model_has = |needles: &[&str]| models.iter().any(|m| has(Some(m), needles));

    if svc(&[
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
    ]) || upnp("Printer")
    {
        return Some(Category::Printer);
    }
    if upnp("InternetGatewayDevice") {
        return Some(Category::Router);
    }
    if svc(&["_axis-video._tcp"]) || upnp("DigitalSecurityCamera") {
        return Some(Category::Camera);
    }
    if model_has(&["synology", "qnap", "diskstation", "readynas", "truenas"]) {
        return Some(Category::Nas);
    }
    if model_starts(&["AppleTV"]) {
        return Some(Category::Tv);
    }
    if model_starts(&["iPhone", "iPad", "iPod"]) {
        return Some(Category::Phone);
    }
    if model_starts(&["Mac", "iMac"]) {
        return Some(Category::Computer);
    }
    if svc(&[
        "_sonos._tcp",
        "_hap._tcp",
        "_hap._udp",
        "_matter._tcp",
        "_esphomelib._tcp",
    ]) || model_has(&["nest", "google home", "echo"])
    {
        return Some(Category::Iot);
    }
    if svc(&[
        "_googlecast._tcp",
        "_amzn-wplay._tcp",
        "_androidtvremote2._tcp",
    ]) || upnp("MediaRenderer")
    {
        return Some(Category::Tv);
    }
    if svc(&["_home-assistant._tcp"]) {
        return Some(Category::Server);
    }
    None
}

/// Ordered heuristic: role, then what the device announces, then ports, then vendor (OUI),
/// then OS.
pub fn classify(i: &Input) -> Category {
    if i.role == Some("gateway") {
        return Category::Router;
    }
    if let Some(h) = i.hint {
        return h;
    }

    let p = |n: u16| i.ports.contains(&n);
    let os_any = |needles: &[&str]| has(i.os, needles) || has(i.os_family, needles);

    // Ports
    if p(9100) || p(631) || p(515) {
        return Category::Printer;
    }
    if p(554) {
        return Category::Camera;
    }
    if (p(8009) || p(1900)) && has(i.vendor, TV_VENDORS) {
        return Category::Tv;
    }
    if (p(5000) || p(5001)) && has(i.vendor, &["synology", "qnap"]) {
        return Category::Nas;
    }
    if p(22) && p(80) && p(443) && os_any(&["linux"]) {
        return Category::Server;
    }

    // Vendor (OUI)
    if has(i.vendor, &["mikrotik"]) {
        return Category::Router;
    }
    if has(i.vendor, &["ubiquiti", "tp-link", "tp link", "omada"]) {
        return Category::Ap;
    }
    if has(i.vendor, &["synology", "qnap"]) {
        return Category::Nas;
    }
    if has(i.vendor, &["raspberry pi"]) {
        return Category::Server;
    }
    if has(i.vendor, &["espressif", "tuya", "shelly", "allterco"]) {
        return Category::Iot;
    }
    if has(i.vendor, &["apple", "samsung", "xiaomi", "huawei"]) {
        if os_any(&["mac os", "macos", "os x"]) {
            return Category::Computer;
        }
        return Category::Phone;
    }

    // OS
    if os_any(&["windows"]) {
        return Category::Computer;
    }
    if os_any(&["android", "ios", "iphone"]) {
        return Category::Phone;
    }
    Category::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(
        role: Option<&str>,
        ports: &[u16],
        vendor: Option<&str>,
        os: Option<&str>,
    ) -> &'static str {
        classify(&Input {
            role,
            ports,
            vendor,
            os,
            os_family: None,
            hint: None,
        })
        .as_str()
    }

    #[test]
    fn role_wins() {
        assert_eq!(
            c(Some("gateway"), &[9100], Some("Synology"), None),
            "router"
        );
    }

    #[test]
    fn ports() {
        assert_eq!(c(None, &[631], None, None), "printer");
        assert_eq!(
            c(None, &[80, 9100], Some("Brother industries"), None),
            "printer"
        );
        assert_eq!(c(None, &[554], None, None), "camera");
        assert_eq!(c(None, &[8009], Some("Samsung Electronics"), None), "tv");
        assert_eq!(c(None, &[8009], Some("Google"), None), "unknown");
        assert_eq!(
            c(None, &[5000, 5001], Some("Synology Incorporated"), None),
            "nas"
        );
        assert_eq!(c(None, &[22, 80, 443], None, Some("Linux 5.4")), "server");
        assert_eq!(c(None, &[22, 80], None, Some("Linux 5.4")), "unknown");
    }

    #[test]
    fn vendors() {
        assert_eq!(c(None, &[], Some("Ubiquiti Inc"), None), "ap");
        assert_eq!(c(None, &[], Some("TP-LINK TECHNOLOGIES"), None), "ap");
        assert_eq!(
            c(None, &[], Some("Routerboard.com (MikroTik)"), None),
            "router"
        );
        assert_eq!(
            c(None, &[], Some("Raspberry Pi Foundation"), None),
            "server"
        );
        assert_eq!(c(None, &[], Some("Espressif Inc."), None), "iot");
        assert_eq!(c(None, &[], Some("Shelly"), None), "iot");
        assert_eq!(c(None, &[], Some("Apple"), None), "phone");
        assert_eq!(
            c(None, &[], Some("Apple"), Some("Apple macOS 14")),
            "computer"
        );
        assert_eq!(c(None, &[], Some("Xiaomi Communications"), None), "phone");
    }

    #[test]
    fn os_and_default() {
        assert_eq!(c(None, &[], None, Some("Microsoft Windows 11")), "computer");
        assert_eq!(c(None, &[], None, Some("Android 14")), "phone");
        assert_eq!(c(None, &[], Some("Unknown Corp"), None), "unknown");
        assert_eq!(
            classify(&Input {
                role: None,
                ports: &[],
                vendor: None,
                os: None,
                os_family: Some("iOS"),
                hint: None,
            })
            .as_str(),
            "phone"
        );
    }

    #[test]
    fn announcements_give_unambiguous_hints() {
        let h = |s: &[&str], m: &[&str]| announce_hint(s, m).map(Category::as_str);
        assert_eq!(h(&["_ipp._tcp", "_http._tcp"], &[]), Some("printer"));
        assert_eq!(
            h(
                &["urn:schemas-upnp-org:device:InternetGatewayDevice:1"],
                &[]
            ),
            Some("router")
        );
        assert_eq!(h(&["_googlecast._tcp"], &["Chromecast"]), Some("tv"));
        assert_eq!(h(&["_googlecast._tcp"], &["Google Nest Mini"]), Some("iot"));
        assert_eq!(h(&["_airplay._tcp"], &["AppleTV14,1"]), Some("tv"));
        assert_eq!(h(&["_companion-link._tcp"], &["iPhone15,2"]), Some("phone"));
        assert_eq!(
            h(&["_smb._tcp", "_airplay._tcp"], &["Mac14,2"]),
            Some("computer")
        );
        assert_eq!(h(&["_smb._tcp"], &["DS920+", "Synology"]), Some("nas"));
        assert_eq!(h(&["_hap._tcp"], &[]), Some("iot"));
        // AirPlay and SMB alone say nothing: Macs, TVs and NAS all announce them.
        assert_eq!(h(&["_airplay._tcp", "_smb._tcp", "_ssh._tcp"], &[]), None);
        // The hint beats ports and vendor, not the gateway role.
        let input = |role| Input {
            role,
            ports: &[22, 80, 443],
            vendor: Some("Raspberry Pi Trading Ltd"),
            os: Some("Linux 6.1"),
            os_family: None,
            hint: Some(Category::Printer),
        };
        assert_eq!(classify(&input(None)), Category::Printer);
        assert_eq!(classify(&input(Some("gateway"))), Category::Router);
    }
}
