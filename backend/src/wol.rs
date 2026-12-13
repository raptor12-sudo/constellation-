//! Wake-on-LAN: a "magic packet" (6 × 0xFF then the MAC 16 times) sent by UDP broadcast.
//! Only on the local network: the target's subnet broadcast and 255.255.255.255, port 9.

use std::net::{Ipv4Addr, SocketAddrV4};

use ipnet::Ipv4Net;
use tokio::net::UdpSocket;

/// Builds the 102-byte magic packet for a MAC written `aa:bb:cc:dd:ee:ff`.
pub fn magic_packet(mac: &str) -> Option<[u8; 102]> {
    let bytes: Vec<u8> = mac
        .split([':', '-'])
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect::<Option<_>>()?;
    if bytes.len() != 6 {
        return None;
    }
    let mut pkt = [0xFF_u8; 102];
    for i in 0..16 {
        pkt[6 + i * 6..12 + i * 6].copy_from_slice(&bytes);
    }
    Some(pkt)
}

/// Sends the packet for `mac` to the broadcast address of each subnet, and to 255.255.255.255.
/// Returns how many datagrams left.
pub async fn wake(mac: &str, subnets: &[Ipv4Net]) -> anyhow::Result<usize> {
    let pkt = magic_packet(mac).ok_or_else(|| anyhow::anyhow!("adresse MAC invalide : {mac}"))?;
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.set_broadcast(true)?;
    let mut targets: Vec<Ipv4Addr> = subnets.iter().map(|n| n.broadcast()).collect();
    targets.push(Ipv4Addr::BROADCAST);
    targets.dedup();
    let mut sent = 0;
    for t in targets {
        if sock.send_to(&pkt, SocketAddrV4::new(t, 9)).await.is_ok() {
            sent += 1;
        }
    }
    if sent == 0 {
        anyhow::bail!("aucun paquet Wake-on-LAN n'a pu être envoyé");
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_magic_packet() {
        let p = magic_packet("01:23:45:67:89:ab").expect("valid MAC");
        assert_eq!(&p[..6], &[0xFF; 6]);
        assert_eq!(&p[6..12], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(&p[96..102], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert!(magic_packet("01:23:45").is_none());
        assert!(magic_packet("zz:23:45:67:89:ab").is_none());
    }
}
