use crate::tunnel::Tunnel;
use anyhow::{Context, Result, bail};
use std::net::IpAddr;
use tokio_smoltcp::smoltcp::wire::{IpProtocol, IpVersion};
fn sum(data: &[u8]) -> u16 {
    let mut acc = data
        .chunks(2)
        .map(|s| u16::from_be_bytes([s[0], *s.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>();
    while acc > 65535 {
        acc = (acc >> 16) + (acc & 65535);
    }
    !(acc as u16)
}
fn packet(local: IpAddr, remote: IpAddr, seq: u16) -> Result<Vec<u8>> {
    let mut msg = vec![if local.is_ipv4() { 8 } else { 128 }, 0, 0, 0];
    msg.extend_from_slice(&rand::random::<[u8; 2]>());
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(&rand::random::<[u8; 32]>());
    match (local, remote) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut b = vec![0x45, 0, 0, 60, 0, 0, 0, 0, 64, 1, 0, 0];
            b.extend(src.octets());
            b.extend(dst.octets());
            let v = sum(&b);
            b[10..12].copy_from_slice(&v.to_be_bytes());
            let v = sum(&msg);
            msg[2..4].copy_from_slice(&v.to_be_bytes());
            b.extend(msg);
            Ok(b)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut b = vec![0x60, 0, 0, 0, 0, 40, 58, 64];
            b.extend(src.octets());
            b.extend(dst.octets());
            let mut pseudo = b[8..].to_vec();
            pseudo.extend([0, 0, 0, 40, 0, 0, 0, 58]);
            pseudo.extend(&msg);
            msg[2..4].copy_from_slice(&sum(&pseudo).to_be_bytes());
            b.extend(msg);
            Ok(b)
        }
        _ => bail!("address family mismatch"),
    }
}
pub async fn echo(t: &Tunnel, h: &str, seq: u16) -> Result<IpAddr> {
    let ip = t.resolve(h).await?[0];
    let v6 = ip.is_ipv6();
    let (net, local) = t.nets.get(&v6).context("address family unavailable")?;
    let sock = if v6 {
        net.raw_socket(IpVersion::Ipv6, IpProtocol::Icmpv6).await?
    } else {
        net.raw_socket(IpVersion::Ipv4, IpProtocol::Icmp).await?
    };
    let pkt = packet(*local, ip, seq)?;
    sock.send(&pkt).await?;
    let mut b = [0u8; 2048];
    let (src, dst, header, kind) = if v6 {
        (8, 24, 40, 129)
    } else {
        (12, 16, 20, 0)
    };
    loop {
        let n = sock.recv(&mut b).await?;
        if n == pkt.len()
            && b[src..dst] == pkt[dst..header]
            && b[dst..header] == pkt[src..dst]
            && b[header] == kind
            && b[header + 1] == 0
            && b[header + 4..n] == pkt[header + 4..]
        {
            return Ok(ip);
        }
    }
}
