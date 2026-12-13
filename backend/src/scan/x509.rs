//! Minimal X.509 reader: just the fields Constellation shows (subject and issuer common names,
//! validity, subject alternative names, self-signed, SHA-256 fingerprint). A small DER walker,
//! to avoid pulling a full ASN.1 stack onto the Raspberry Pi. Anything unexpected yields `None`.

use std::net::IpAddr;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CertInfo {
    pub subject_cn: Option<String>,
    pub subject_o: Option<String>,
    pub issuer_cn: Option<String>,
    pub issuer_o: Option<String>,
    /// DNS names and IP addresses of the subjectAltName extension.
    pub san: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    /// Lowercase hex SHA-256 of the DER certificate.
    pub sha256: String,
}

/// One DER element: tag, content, and what follows it.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Iterates over the elements of a constructed value.
fn items(mut b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, val, rest) = tlv(b)?;
        b = rest;
        Some((tag, val))
    })
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

/// First attribute with this OID in a Name (SEQUENCE OF SET OF SEQUENCE { oid, value }).
fn name_attr(name: &[u8], oid: &[u8]) -> Option<String> {
    for (_, set) in items(name) {
        for (_, atv) in items(set) {
            let mut it = items(atv);
            let (t, o) = it.next()?;
            if t == 0x06 && o == oid {
                let (_, v) = it.next()?;
                return Some(String::from_utf8_lossy(v).trim().to_string());
            }
        }
    }
    None
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) to a Unix timestamp.
fn time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (mo, d, h, mi, se) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

fn san(exts: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some((0x30, list, _)) = tlv(exts) else {
        return out;
    };
    for (_, ext) in items(list) {
        let mut it = items(ext);
        let Some((0x06, oid)) = it.next() else {
            continue;
        };
        if oid != OID_SAN {
            continue;
        }
        // Optional `critical` BOOLEAN, then the OCTET STRING.
        let Some(value) = it.find(|(t, _)| *t == 0x04).map(|(_, v)| v) else {
            continue;
        };
        let Some((0x30, names, _)) = tlv(value) else {
            continue;
        };
        for (tag, v) in items(names) {
            match tag {
                0x82 => out.push(String::from_utf8_lossy(v).to_string()),
                0x87 => match v.len() {
                    4 => out
                        .push(IpAddr::from(<[u8; 4]>::try_from(v).unwrap_or_default()).to_string()),
                    16 => out.push(
                        IpAddr::from(<[u8; 16]>::try_from(v).unwrap_or_default()).to_string(),
                    ),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    out
}

/// Reads a DER-encoded certificate.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut it = items(tbs).peekable();
    if it.peek().is_some_and(|(t, _)| *t == 0xa0) {
        it.next(); // version
    }
    let (0x02, _) = it.next()? else { return None }; // serial
    let (0x30, _) = it.next()? else { return None }; // signature algorithm
    let (0x30, issuer) = it.next()? else {
        return None;
    };
    let (0x30, validity) = it.next()? else {
        return None;
    };
    let (0x30, subject) = it.next()? else {
        return None;
    };
    let mut v = items(validity);
    let (t1, nb) = v.next()?;
    let (t2, na) = v.next()?;
    let exts = it.find(|(t, _)| *t == 0xa3).map(|(_, e)| e);
    Some(CertInfo {
        subject_cn: name_attr(subject, OID_CN),
        subject_o: name_attr(subject, OID_O),
        issuer_cn: name_attr(issuer, OID_CN),
        issuer_o: name_attr(issuer, OID_O),
        san: exts.map(san).unwrap_or_default(),
        not_before: time(t1, nb)?,
        not_after: time(t2, na)?,
        self_signed: issuer == subject,
        sha256: Sha256::digest(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    // Self-signed P-256 certificate made with Python `cryptography`: O=Synology Inc.,
    // CN=nas.home.lan, SAN DNS:nas.home.lan, DNS:nas, IP:10.10.20.10, valid 2026-12-01 to
    // 2026-12-31 (DER, base64).
    const SELF_SIGNED: &str = include_str!("testdata/nas-selfsigned.der.b64");

    fn der() -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(SELF_SIGNED.split_whitespace().collect::<String>())
            .unwrap()
    }

    #[test]
    fn reads_a_real_certificate() {
        let c = parse(&der()).unwrap();
        assert_eq!(c.subject_cn.as_deref(), Some("nas.home.lan"));
        assert_eq!(c.subject_o.as_deref(), Some("Synology Inc."));
        assert_eq!(c.issuer_cn.as_deref(), Some("nas.home.lan"));
        assert!(c.self_signed);
        assert_eq!(c.san, ["nas.home.lan", "nas", "10.10.20.10"]);
        assert_eq!(c.not_before, 1_796_083_200); // 2026-12-01T00:00:00Z
        assert_eq!(c.not_after, 1_798_675_200); // 2026-12-31T00:00:00Z
        assert_eq!(c.sha256.len(), 64);
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        assert!(parse(b"").is_none());
        assert!(parse(b"\x30\x05\x01").is_none());
        let d = der();
        assert!(parse(&d[..d.len() / 2]).is_none());
    }

    #[test]
    fn time_formats() {
        assert_eq!(time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(time(0x18, b"20380119031408Z"), Some(2_147_483_648));
        assert_eq!(time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(time(0x17, b"701301000000Z"), None);
        assert_eq!(time(0x17, b"700101000000"), None);
    }
}
