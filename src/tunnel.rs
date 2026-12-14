use crate::{
    auth::{self, Store},
    config::*,
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{Sink, Stream};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context as Cx, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::timeout,
};
use tokio_smoltcp::{
    Net, NetConfig,
    device::{AsyncDevice, DeviceCapabilities},
    smoltcp::{
        iface::Config as Interface,
        phy::Medium,
        wire::{HardwareAddress, IpCidr},
    },
};
use tokio_util::{
    sync::{CancellationToken, PollSender},
    task::AbortOnDropHandle,
};

struct Device {
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: PollSender<Vec<u8>>,
    caps: DeviceCapabilities,
}
impl Stream for Device {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<Option<Self::Item>> {
        self.incoming.poll_recv(cx).map(|v| v.map(Ok))
    }
}
impl Sink<Vec<u8>> for Device {
    type Error = io::Error;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        self.outgoing.poll_reserve(cx).map_err(io::Error::other)
    }
    fn start_send(mut self: Pin<&mut Self>, pkt: Vec<u8>) -> io::Result<()> {
        self.outgoing.send_item(pkt).map_err(io::Error::other)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncDevice for Device {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}

type Answer = (tokio::time::Instant, Vec<IpAddr>);
type Entry = std::sync::Arc<tokio::sync::Mutex<Option<Answer>>>;
type Cache = std::sync::Mutex<HashMap<(Name, RecordType), Entry>>;
pub struct Tunnel {
    cache: Cache,
    pub nets: HashMap<bool, (Net, IpAddr)>,
    dns: Vec<IpAddr>,
    pub closed: CancellationToken,
    _pump: AbortOnDropHandle<()>,
    _store: Option<Store>,
}
type Nets = HashMap<bool, (Net, IpAddr)>;
type Pipes = (Nets, Channels, mpsc::Receiver<Vec<u8>>);
type Channels = HashMap<bool, mpsc::Sender<Vec<u8>>>;
impl Tunnel {
    fn network(ips: Vec<IpAddr>, mtu: usize) -> Result<Pipes> {
        let (tx, packets) = mpsc::channel::<Vec<u8>>(128);
        let mut nets = HashMap::new();
        let mut channels = Channels::new();
        for ip in ips {
            if channels.contains_key(&ip.is_ipv6()) {
                continue;
            }
            ensure!(
                !ip.is_unspecified() && !ip.is_multicast() && (ip.is_ipv4() || mtu >= 1280),
                "invalid assigned address"
            );
            let (sender, incoming) = mpsc::channel(128);
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = mtu;
            let mut iface = Interface::new(HardwareAddress::Ip);
            iface.random_seed = rand::random();
            let mut cfg = NetConfig::new(iface, IpCidr::new(ip.into(), 0), vec![]);
            cfg.buffer_size.tcp_rx_size = 1 << 20;
            cfg.buffer_size.tcp_tx_size = 1 << 20;
            cfg.buffer_size.udp_rx_size = 65536;
            cfg.buffer_size.udp_tx_size = 65536;
            let net = Net::new(
                Device {
                    incoming,
                    outgoing: PollSender::new(tx.clone()),
                    caps,
                },
                cfg,
            );
            nets.insert(ip.is_ipv6(), (net, ip));
            channels.insert(ip.is_ipv6(), sender);
        }

        Ok((nets, channels, packets))
    }
    pub fn l3(
        ip: IpAddr,
        dns: Vec<IpAddr>,
        io: auth::Tls,
        policy: crate::atrust::Policy,
    ) -> Result<Self> {
        let (nets, channels, packets) = Self::network(vec![ip], 1400)?;
        let closed = CancellationToken::new();
        let token = closed.clone();
        let tx = channels[&false].clone();
        let pump = tokio::spawn(async move {
            let _guard = token.clone().drop_guard();
            tokio::select! {_=token.cancelled()=>(),_=crate::l3::run(io,policy,packets,tx)=>()}
        });
        Ok(Self {
            cache: Cache::default(),
            nets,
            dns,
            closed,
            _pump: AbortOnDropHandle::new(pump),
            _store: None,
        })
    }

    pub async fn start(
        name: &str,
        p: &Profile,
        password: &str,
        fresh: bool,
        supplied: &str,
    ) -> Result<Self> {
        let store = Store::open(name, p)?;
        let u = gateway(&p.server)?;
        let cookie = if supplied.is_empty() {
            auth::any_cookie(p, store.as_ref(), password, fresh).await?
        } else {
            supplied.to_owned()
        };
        let cookie = cookie.strip_prefix("webvpn=").unwrap_or(&cookie);
        ensure!(
            !cookie.is_empty() && cookie.bytes().all(|b| b.is_ascii_graphic() && b != b';'),
            "invalid session cookie"
        );
        let tls = auth::tls(p, u.host_str().unwrap(), u.port_or_known_default().unwrap()).await?;
        let (read, mut write) = tokio::io::split(tls);
        let mut read = BufReader::with_capacity(65536, read);
        let authority = &u[url::Position::BeforeHost..url::Position::AfterPort];
        let req = format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: AnyConnect-compatible Tunless\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: tunless\r\nX-CSTP-Base-MTU: 1500\r\nX-CSTP-MTU: 1400\r\nX-CSTP-Address-Type: IPv6,IPv4\r\nX-CSTP-Full-IPv6-Capability: true\r\n\r\n"
        );
        write.write_all(req.as_bytes()).await?;
        let mut ips = Vec::new();
        let mut dns = Vec::new();
        let mut mtu = 1400usize;
        let mut keep = 30u64;
        let mut lines = (&mut read).take(65536).lines();
        let status = lines.next_line().await?.context("gateway closed")?;
        ensure!(
            status.split_whitespace().nth(1) == Some("200"),
            "login required or CSTP rejected"
        );
        loop {
            let line = lines.next_line().await?.context("invalid CSTP response")?;
            if line.is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').context("invalid CSTP header")?;
            let v = v.trim();
            match k.to_ascii_lowercase().as_str() {
                "x-cstp-address" | "x-cstp-address-ip6" => {
                    ips.push(v.split('/').next().unwrap().parse::<IpAddr>()?)
                }
                "x-cstp-dns" | "x-cstp-dns-ip6" => dns.push(v.parse()?),
                "x-cstp-mtu" => mtu = v.parse()?,
                "x-cstp-keepalive" => keep = v.parse::<u64>()?.clamp(3, 300),
                "x-cstp-content-encoding" => bail!("unexpected CSTP compression"),
                _ => (),
            }
        }
        ensure!(
            !ips.is_empty() && (576..=65535).contains(&mtu),
            "invalid tunnel settings"
        );
        if let Some(s) = &store {
            s.store(serde_json::json!({"cookie":cookie}))?;
        }
        let (nets, channels, mut packets) = Self::network(ips, mtu)?;
        let closed = CancellationToken::new();
        let notify = closed.clone();
        let pump = tokio::spawn(async move {
            let _guard = notify.clone().drop_guard();
            let (reply, mut replies) = mpsc::channel::<Vec<u8>>(8);
            let receive = async {
                let mut h = [0; 8];
                loop {
                    read.read_exact(&mut h).await?;
                    ensure!(h[..4] == *b"STF\x01" && h[7] == 0, "invalid CSTP");
                    let n = u16::from_be_bytes([h[4], h[5]]) as usize;
                    let mut data = vec![0; n];
                    read.read_exact(&mut data).await?;
                    match h[6] {
                        0 if n > 0 && n <= mtu => {
                            if let Some(tx) = channels.get(&(data[0] >> 4 == 6)) {
                                tx.send(data).await?;
                            }
                        }
                        3 => reply.send(data).await?,
                        4 | 7 => (),
                        _ => return Ok::<_, anyhow::Error>(()),
                    }
                }
            };
            let transmit = async {
                let mut buf = Vec::with_capacity(mtu + 8);
                loop {
                    let (kind, pkt) = tokio::select! {
                    Some(pkt)=packets.recv()=>(0,pkt),
                    Some(pkt)=replies.recv()=>(4,pkt),
                    _=tokio::time::sleep(Duration::from_secs(keep))=>(7,vec![]),
                    };
                    buf.clear();
                    buf.extend_from_slice(b"STF\x01");
                    buf.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    buf.extend_from_slice(&[kind, 0]);
                    buf.extend_from_slice(&pkt);
                    write.write_all(&buf).await?;
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            };
            tokio::select! {_=receive=>(),_=transmit=>(),_=notify.cancelled()=>()}
        });
        Ok(Self {
            cache: Cache::default(),
            nets,
            dns,
            closed,
            _pump: AbortOnDropHandle::new(pump),
            _store: store,
        })
    }
    pub async fn datagram(&self, addr: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>> {
        let (net, ip) = self
            .nets
            .get(&addr.is_ipv6())
            .context("unsupported address family")?;
        let sock = net.udp_bind(SocketAddr::new(*ip, 0)).await?;
        sock.send_to(bytes, addr).await?;
        let mut buf = vec![0; 65535];
        loop {
            let (n, src) = sock.recv_from(&mut buf).await?;
            if src == addr {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }
    async fn lookup(&self, h: &str, kind: RecordType) -> Result<Vec<IpAddr>> {
        let mut name = Name::from_ascii(h)?;
        name.set_fqdn(true);
        // Serialize queries for one key only. An aborted caller releases the lock.
        let entry = {
            let mut cache = self.cache.lock().unwrap();
            if cache.len() >= 256 {
                cache.retain(|_, v| {
                    v.try_lock().map_or(true, |a| {
                        a.as_ref()
                            .is_some_and(|(end, _)| *end > tokio::time::Instant::now())
                    })
                });
                if cache.len() >= 256
                    && let Some(key) = cache.keys().next().cloned()
                {
                    cache.remove(&key);
                }
            }
            cache.entry((name.clone(), kind)).or_default().clone()
        };
        let mut hit = entry.lock().await;
        if let Some((end, ips)) = &*hit
            && *end > tokio::time::Instant::now()
        {
            return Ok(ips.clone());
        }
        let mut q = Message::new();
        q.set_id(rand::random())
            .set_recursion_desired(true)
            .add_query(Query::query(name, kind));
        let bytes = q.to_vec()?;
        for &ip in &self.dns {
            if let Ok(Ok(raw)) = timeout(
                Duration::from_secs(2),
                self.datagram(SocketAddr::new(ip, 53), &bytes),
            )
            .await
            {
                let Ok(mut a) = Message::from_vec(&raw) else {
                    continue;
                };
                let valid = |a: &Message| {
                    a.id() == q.id()
                        && a.queries() == q.queries()
                        && a.message_type() == hickory_proto::op::MessageType::Response
                };
                if !valid(&a) {
                    continue;
                }
                if a.truncated() {
                    let Some((net, _)) = self.nets.get(&ip.is_ipv6()) else {
                        continue;
                    };
                    let retry = async {
                        let mut s = net.tcp_connect(SocketAddr::new(ip, 53)).await?;
                        s.write_u16(bytes.len().try_into()?).await?;
                        s.write_all(&bytes).await?;
                        let mut buf = vec![0; s.read_u16().await? as usize];
                        s.read_exact(&mut buf).await?;
                        Ok::<_, anyhow::Error>(Message::from_vec(&buf)?)
                    };
                    let Ok(Ok(answer)) = timeout(Duration::from_secs(3), retry).await else {
                        continue;
                    };
                    if !valid(&answer) || answer.truncated() {
                        continue;
                    }
                    a = answer;
                }
                if a.response_code() != hickory_proto::op::ResponseCode::NoError {
                    continue;
                }
                let mut owner = q.queries()[0].name();
                for _ in 0..8 {
                    let Some(alias) = a.answers().iter().find_map(|r| match r.data() {
                        RData::CNAME(v) if r.name() == owner => Some(&v.0),
                        _ => None,
                    }) else {
                        break;
                    };
                    owner = alias;
                }
                let ips = a
                    .answers()
                    .iter()
                    .filter(|r| r.name() == owner)
                    .filter_map(|r| match r.data() {
                        RData::A(v) if kind == RecordType::A => Some(IpAddr::V4(v.0)),
                        RData::AAAA(v) if kind == RecordType::AAAA => Some(IpAddr::V6(v.0)),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if !ips.is_empty() {
                    let ttl = a
                        .answers()
                        .iter()
                        .map(|a| a.ttl())
                        .min()
                        .unwrap_or(0)
                        .min(300);
                    *hit = Some((
                        tokio::time::Instant::now() + Duration::from_secs(ttl.into()),
                        ips.clone(),
                    ));
                    return Ok(ips);
                }
            }
        }
        bail!("no VPN DNS answer")
    }
    pub async fn resolve(&self, h: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host(h)?.parse() {
            return Ok(vec![ip]);
        }
        if self.nets.len() == 1 {
            return self
                .lookup(
                    h,
                    if self.nets.contains_key(&false) {
                        RecordType::A
                    } else {
                        RecordType::AAAA
                    },
                )
                .await;
        }
        let v4 = self.lookup(h, RecordType::A);
        let v6 = self.lookup(h, RecordType::AAAA);
        tokio::pin!(v4, v6);
        let grace = Duration::from_millis(60);
        let mut ips = Vec::new();
        tokio::select! {
        a=&mut v4=>match a{Ok(v)=>{ips.extend(v);if let Ok(Ok(v))=timeout(grace,v6).await{ips.extend(v)}},Err(_)=>ips.extend(v6.await?)},
        a=&mut v6=>match a{Ok(v)=>{if let Ok(Ok(v))=timeout(grace,v4).await{ips.extend(v)}ips.extend(v)},Err(_)=>ips.extend(v4.await?)}
        }
        ensure!(!ips.is_empty(), "VPN DNS resolution failed");
        Ok(ips)
    }
    pub async fn dial(&self, h: &str, port: u16) -> Result<tokio_smoltcp::TcpStream> {
        let ips = self.resolve(h).await?;
        for (i, ip) in ips.iter().enumerate() {
            if let Some((net, _)) = self.nets.get(&ip.is_ipv6()) {
                let wait = if i + 1 == ips.len() { 45 } else { 2 };
                if let Ok(Ok(s)) = timeout(
                    Duration::from_secs(wait),
                    net.tcp_connect(SocketAddr::new(*ip, port)),
                )
                .await
                {
                    return Ok(s);
                }
            }
        }
        bail!("VPN TCP connection failed")
    }
}
