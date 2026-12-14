use crate::session::Runtime;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
type Signature = BTreeSet<(String, IpAddr, u8)>;

fn add(sig: &mut Signature, id: String, ip: IpAddr, bits: u8) {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return;
    }
    match ip {
        IpAddr::V4(v) if v.is_broadcast() || v.is_link_local() => (),
        IpAddr::V6(v) if v.is_unicast_link_local() => (),
        IpAddr::V6(v) if bits >= 64 => {
            sig.insert((id, IpAddr::V6((v.to_bits() & (u128::MAX << 64)).into()), 64));
        }
        _ => {
            sig.insert((id, ip, bits));
        }
    }
}
#[cfg(unix)]
fn links() -> anyhow::Result<Signature> {
    use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags as Flags};
    let mut sig = Signature::new();
    for a in getifaddrs()? {
        if !a.flags.contains(Flags::IFF_UP) || a.flags.contains(Flags::IFF_LOOPBACK) {
            continue;
        }
        let Some(addr) = a.address else { continue };
        if let Some(v) = addr.as_sockaddr_in() {
            let bits = a
                .netmask
                .as_ref()
                .and_then(|m| m.as_sockaddr_in())
                .map_or(32, |m| m.ip().to_bits().count_ones() as u8);
            add(&mut sig, a.interface_name, v.ip().into(), bits);
        } else if let Some(v) = addr.as_sockaddr_in6() {
            let bits = a
                .netmask
                .as_ref()
                .and_then(|m| m.as_sockaddr_in6())
                .map_or(128, |m| m.ip().to_bits().count_ones() as u8);
            add(&mut sig, a.interface_name, v.ip().into(), bits);
        }
    }
    Ok(sig)
}
#[cfg(windows)]
fn links() -> anyhow::Result<Signature> {
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::*,
    };
    let mut size = 16384;
    let mut sig = Signature::new();
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: IP Helper populates aligned storage, including all linked
        // lists and sockaddr records. The buffer stays alive during traversal.
        unsafe {
            let code = GetAdaptersAddresses(AF_UNSPEC.into(), 0, std::ptr::null(), head, &mut size);
            if code == ERROR_NO_DATA {
                return Ok(sig);
            }
            if code == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            anyhow::ensure!(code == 0, "interface enumeration failed");
            let mut p = head;
            while let Some(a) = p.as_ref() {
                p = a.Next;
                if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let mut u = a.FirstUnicastAddress;
                while let Some(rec) = u.as_ref() {
                    u = rec.Next;
                    let addr = rec.Address.lpSockaddr;
                    if addr.is_null() {
                        continue;
                    }
                    let ip = match (*addr).sa_family {
                        AF_INET => IpAddr::V4(
                            (*addr.cast::<SOCKADDR_IN>())
                                .sin_addr
                                .S_un
                                .S_addr
                                .to_ne_bytes()
                                .into(),
                        ),
                        AF_INET6 => {
                            IpAddr::V6((*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte.into())
                        }
                        _ => continue,
                    };
                    add(
                        &mut sig,
                        a.Anonymous1.Anonymous.IfIndex.to_string(),
                        ip,
                        rec.OnLinkPrefixLength,
                    );
                }
            }
        }
        return Ok(sig);
    }
    anyhow::bail!("interfaces changed during enumeration")
}

#[derive(Default)]
struct Detector<T> {
    last: Option<SystemTime>,
    current: Option<T>,
    pending: Option<T>,
}
impl<T: Eq> Detector<T> {
    fn observe(&mut self, now: SystemTime, sig: T, online: bool) -> Option<bool> {
        let wake = self
            .last
            .replace(now)
            .is_some_and(|t| now.duration_since(t).unwrap_or_default() > Duration::from_secs(25));
        if self.current.is_none() || wake {
            self.current = Some(sig);
            self.pending = None;
            return (wake || !online).then_some(online);
        }
        if self.current.as_ref() == Some(&sig) {
            self.pending = None;
            return None;
        }
        if self.pending.as_ref() != Some(&sig) {
            self.pending = Some(sig);
            return None;
        }
        self.current = self.pending.take();
        Some(online)
    }
}
pub async fn watch(runtime: Arc<Runtime>) {
    let mut detector = Detector::default();
    loop {
        if let Ok(Ok(sig)) = tokio::task::spawn_blocking(links).await {
            let online = !sig.is_empty();
            if let Some(event) = detector.observe(SystemTime::now(), sig, online) {
                runtime.network_changed(event).await;
            }
        }
        tokio::select! {_=runtime.stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(3))=>()}
    }
}
#[test]
fn link_and_wake() {
    let mut d = Detector::default();
    for (s, seconds, event) in [
        ("wifi", 0, None),
        ("", 3, None),
        ("wifi", 6, None),
        ("lan", 9, None),
        ("lan", 12, Some(true)),
        ("", 15, None),
        ("", 18, Some(false)),
        ("lan", 21, None),
        ("lan", 24, Some(true)),
        ("lan", 49, None),
        ("lan", 3600, Some(true)),
    ] {
        assert_eq!(
            d.observe(
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
                s,
                !s.is_empty()
            ),
            event
        );
    }
    let mut sig = Signature::new();
    for ip in [
        "127.0.0.1",
        "::1",
        "fe80::1",
        "169.254.1.2",
        "::",
        "224.0.0.1",
        "fd00::1",
        "fd00::2",
        "10.1.1.1",
    ] {
        add(&mut sig, "a".into(), ip.parse().unwrap(), 64);
    }
    assert_eq!(sig.len(), 2);
}
