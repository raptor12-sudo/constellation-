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

/// Ordered heuristic: role, then ports, then vendor (OUI), then OS.
pub fn classify(i: &Input) -> Category {
    if i.role == Some("gateway") {
        return Category::Router;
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
                os_family: Some("iOS")
            })
            .as_str(),
            "phone"
        );
    }
}
