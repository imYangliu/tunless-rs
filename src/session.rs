use crate::{auth::Store, config::*, routing::Route, tunnel::Tunnel};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub type Stream = Box<dyn Io>;
#[derive(Default)]
pub struct Traffic {
    tcp: AtomicU64,
    udp: AtomicU64,
    echo: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}
struct Active<'a>(&'a AtomicU64);
impl<'a> Active<'a> {
    fn new(n: &'a AtomicU64) -> Self {
        n.fetch_add(1, Relaxed);
        Self(n)
    }
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
impl Traffic {
    fn snapshot(&self) -> Value {
        json!({"tcp":self.tcp.load(Relaxed),"udp":self.udp.load(Relaxed),"echo":self.echo.load(Relaxed),"bytes_sent":self.up.load(Relaxed),"bytes_received":self.down.load(Relaxed)})
    }
}
pub struct Datagram {
    socket: tokio_smoltcp::UdpSocket,
    pub addr: SocketAddr,
    stats: Arc<Traffic>,
    closed: CancellationToken,
    transport: CancellationToken,
    _owner: Arc<Session>,
}
impl Drop for Datagram {
    fn drop(&mut self) {
        self.stats.udp.fetch_sub(1, Relaxed);
    }
}
impl Datagram {
    pub async fn relay(
        &self,
        mut inbound: tokio::sync::mpsc::Receiver<Vec<u8>>,
        local: &tokio::net::UdpSocket,
        peer: SocketAddr,
        header: Vec<u8>,
    ) -> Result<()> {
        let mut buf = header;
        let off = buf.len();
        buf.resize(65535, 0);
        loop {
            tokio::select! {
            _=self.closed.cancelled()=>break,
            _=self.transport.cancelled()=>break,
            _=tokio::time::sleep(Duration::from_secs(90))=>break,
            data=inbound.recv()=>{
            let Some(data)=data else{break};
            let n=self.socket.send_to(&data,self.addr).await?;
            self.stats.up.fetch_add(n as u64,Relaxed);
            }
            r=self.socket.recv_from(&mut buf[off..])=>{
            let (n,addr)=r?;
            if addr!=self.addr{continue}
            local.send_to(&buf[..off+n],peer).await?;
            self.stats.down.fetch_add(n as u64,Relaxed);
            }
            }
        }
        Ok(())
    }
}
pub struct Connection {
    pub stream: Stream,
    closed: CancellationToken,
    stats: Arc<Traffic>,
}
async fn pump(
    mut r: impl AsyncRead + Unpin,
    mut w: impl AsyncWrite + Unpin,
    n: &AtomicU64,
) -> Result<()> {
    let mut b = vec![0; 65536];
    loop {
        let len = r.read(&mut b).await?;
        if len == 0 {
            let _ = timeout(Duration::from_secs(1), w.shutdown()).await;
            return Ok(());
        }
        w.write_all(&b[..len]).await?;
        n.fetch_add(len as u64, Relaxed);
    }
}
impl Connection {
    pub async fn relay(self, stream: impl Io) -> Result<()> {
        let _active = Active::new(&self.stats.tcp);
        let (r, w) = tokio::io::split(stream);
        let (rr, ww) = tokio::io::split(self.stream);
        tokio::select! {_=self.closed.cancelled()=>(),r=async{tokio::try_join!(pump(r,ww,&self.stats.up),pump(rr,w,&self.stats.down))}=>{r?;}}
        Ok(())
    }
}
#[derive(Default)]
struct Slot {
    current: Mutex<Option<Arc<Session>>>,
    status: RwLock<(&'static str, String)>,
    stats: Arc<Traffic>,
}
pub enum Backend {
    Cisco(Box<Tunnel>),
    Atrust(Box<crate::atrust::Client>),
}
pub struct Session {
    pub backend: Backend,
    pub closed: CancellationToken,
}
impl Session {
    pub async fn open(
        name: &str,
        p: &Profile,
        password: &str,
        fresh: bool,
        cookie: &str,
    ) -> Result<Self> {
        if p.protocol == "atrust" {
            let a = crate::atrust::Client::start(name, p, password, fresh).await?;
            return Ok(Self {
                closed: a.closed.clone(),
                backend: Backend::Atrust(Box::new(a)),
            });
        }
        let t = Tunnel::start(name, p, password, fresh, cookie).await?;
        Ok(Self {
            closed: t.closed.clone(),
            backend: Backend::Cisco(Box::new(t)),
        })
    }
    pub async fn dial(&self, h: &str, port: u16) -> Result<Stream> {
        let dial = async {
            match &self.backend {
                Backend::Cisco(t) => Ok(Box::new(t.dial(h, port).await?) as Stream),
                Backend::Atrust(a) => a.dial(h, port).await,
            }
        };
        tokio::select! {
            _ = self.closed.cancelled() => bail!("VPN session closed"),
            s = dial => s
        }
    }
}
pub struct Runtime {
    pub c: Config,
    slots: BTreeMap<String, Arc<Slot>>,
    pub stop: CancellationToken,
    pub started: String,
    pub addresses: BTreeMap<String, String>,
}
pub fn log_path(c: &Config) -> PathBuf {
    PathBuf::from(&c.socket).with_file_name("rust-events.jsonl")
}
impl Runtime {
    pub fn new(c: Config, addresses: BTreeMap<String, String>) -> Self {
        let started = chrono::Utc::now().to_rfc3339();
        let slots = c
            .profiles
            .keys()
            .map(|n| {
                (
                    n.clone(),
                    Arc::new(Slot {
                        status: RwLock::new(("idle", started.clone())),
                        ..Default::default()
                    }),
                )
            })
            .collect();
        Self {
            slots,
            c,
            stop: CancellationToken::new(),
            started,
            addresses,
        }
    }
    fn mark(&self, n: &str, state: &'static str) {
        let now = chrono::Utc::now().to_rfc3339();
        *self.slots[n].status.write().unwrap() = (state, now.clone());
        let path = log_path(&self.c);
        if path.metadata().is_ok_and(|m| m.len() > 1048576) {
            let _ = std::fs::rename(&path, path.with_extension("old"));
        }
        if let Ok(mut f) = private_file(&path, true) {
            let _ = writeln!(f, "{}", json!({"time":now,"profile":n,"state":state}));
        }
    }
    pub fn status(&self) -> Value {
        let mut profiles = json!({});
        let mut details = json!({});
        for (n, slot) in &self.slots {
            let (state, since) = slot.status.read().unwrap().clone();
            profiles[n] = json!(state);
            details[n] = json!({"state":state,"since":since,"protocol":self.c.profiles[n].protocol,"traffic":slot.stats.snapshot()});
        }
        json!({"implementation":"rust","version":crate::VERSION,"profiles":profiles,"details":details,"listeners":self.addresses,"started_at":self.started})
    }
    pub async fn reset(&self, n: &str, action: &str) -> Result<()> {
        let p = self.c.profile(n)?;
        let mut current = self.slots[n].current.lock().await;
        if let Some(s) = current.take() {
            s.closed.cancel();
        }
        self.mark(
            n,
            if action == "pause" {
                "disconnected"
            } else {
                "idle"
            },
        );
        if action == "logout" {
            for i in 0..20 {
                match Store::open(n, p) {
                    Ok(Some(s)) => return s.clear(),
                    Ok(None) => return Ok(()),
                    Err(e) if i == 19 => return Err(e),
                    _ => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        }
        Ok(())
    }
    pub async fn get(
        self: &Arc<Self>,
        n: &str,
        mode: &str,
        pass: &str,
        fresh: bool,
    ) -> Result<Arc<Session>> {
        self.get_with_cookie(n, mode, pass, fresh, "").await
    }
    pub async fn get_with_cookie(
        self: &Arc<Self>,
        n: &str,
        mode: &str,
        pass: &str,
        fresh: bool,
        cookie: &str,
    ) -> Result<Arc<Session>> {
        self.c.profile(n)?;
        if !fresh
            && let Ok(cur) = self.slots[n].current.try_lock()
            && let Some(t) = cur.as_ref()
            && !t.closed.is_cancelled()
        {
            return Ok(t.clone());
        }
        // A short-lived probe must not cancel initialization shared with other callers.
        let rt = self.clone();
        let name = n.to_owned();
        let mode = mode.to_owned();
        let pass = pass.to_owned();
        let cookie = cookie.to_owned();
        tokio::spawn(async move { rt.initialize(&name, &mode, &pass, fresh, &cookie).await })
            .await?
    }
    pub async fn recover(self: Arc<Self>, n: String) {
        let mut delay = 1;
        loop {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            if self.slots[&n].status.read().unwrap().0 == "reconnecting"
                && self.initialize(&n, "recover", "", false, "").await.is_err()
            {
                delay = (delay * 2).min(60);
                continue;
            }
            delay = 1;
        }
    }
    async fn initialize(
        self: &Arc<Self>,
        n: &str,
        mode: &str,
        pass: &str,
        fresh: bool,
        cookie: &str,
    ) -> Result<Arc<Session>> {
        let p = self.c.profile(n)?;
        let slot = &self.slots[n];
        let mut cur = slot.current.lock().await;
        if mode == "recover" {
            ensure!(
                slot.status.read().unwrap().0 == "reconnecting",
                "recovery canceled"
            )
        }
        if mode == "dial" {
            ensure!(
                slot.status.read().unwrap().0 != "disconnected",
                "VPN paused"
            )
        }
        if let Some(t) = cur.as_ref()
            && !t.closed.is_cancelled()
            && !fresh
        {
            return Ok(t.clone());
        }
        if let Some(s) = cur.take() {
            s.closed.cancel();
        }
        self.mark(
            n,
            if mode == "recover" {
                "reconnecting"
            } else {
                "connecting"
            },
        );
        let r = timeout(
            Duration::from_secs(60),
            Session::open(n, p, pass, fresh, cookie),
        )
        .await
        .context("VPN startup timed out")
        .and_then(|x| x);
        match r {
            Ok(s) => {
                let s = Arc::new(s);
                *cur = Some(s.clone());
                self.mark(n, "ready");
                let runtime = Arc::downgrade(self);
                let name = n.to_string();
                let closed = s.closed.clone();
                let token = Arc::downgrade(&s);
                tokio::spawn(async move {
                    closed.cancelled().await;
                    if let Some(rt) = runtime.upgrade() {
                        let mut current = rt.slots[&name].current.lock().await;
                        if current
                            .as_ref()
                            .is_some_and(|s| token.ptr_eq(&Arc::downgrade(s)))
                        {
                            current.take();
                            rt.mark(&name, "reconnecting");
                        }
                    }
                });
                Ok(s)
            }
            Err(e) => {
                self.mark(
                    n,
                    if e.to_string().contains("login") {
                        "login_required"
                    } else if mode == "recover" {
                        "reconnecting"
                    } else {
                        "failed"
                    },
                );
                Err(e)
            }
        }
    }
    pub async fn connect(self: &Arc<Self>, via: &str, h: &str, port: u16) -> Result<Connection> {
        host(h)?;
        ensure!(port != 0, "invalid port");
        if via == "direct" {
            let s = TcpStream::connect((h, port)).await?;
            s.set_nodelay(true)?;
            return Ok(Connection {
                stream: Box::new(s),
                closed: self.stop.clone(),
                stats: Arc::default(),
            });
        }
        let session = match self.get(via, "dial", "", false).await {
            Err(e) if e.to_string() == "login required" => bail!(
                "VPN {via}: VPN authentication expired or missing; run tunless login or tunless setup"
            ),
            v => v?,
        };
        let stream = session.dial(h, port).await?;
        Ok(Connection {
            stream,
            closed: session.closed.clone(),
            stats: self.slots[via].stats.clone(),
        })
    }
    pub async fn route(self: &Arc<Self>, route: &Route) -> Result<Connection> {
        let mut error = None;
        for h in std::iter::once(&route.host).chain(&route.alternates) {
            match self.connect(&route.via, h, route.port).await {
                Ok(c) => return Ok(c),
                Err(e) => error = Some(e),
            }
        }
        Err(error.unwrap())
    }
    pub async fn udp(self: &Arc<Self>, via: &str, h: &str, port: u16) -> Result<Datagram> {
        let s = self.get(via, "dial", "", false).await?;
        let stats = &self.slots[via].stats;

        let layer;
        let (t, ip) = match &s.backend {
            Backend::Cisco(t) => (t.as_ref(), t.resolve(h).await?[0]),
            Backend::Atrust(a) => {
                let (net, ip) = a.packet(h, port, 17).await?;
                layer = net;
                (layer.as_ref(), ip)
            }
        };
        let addr = SocketAddr::new(ip, port);
        let (net, local) = t.nets.get(&ip.is_ipv6()).context("UDP unavailable")?;
        let socket = net.udp_bind(SocketAddr::new(*local, 0)).await?;
        stats.udp.fetch_add(1, Relaxed);
        Ok(Datagram {
            socket,
            addr,
            stats: stats.clone(),
            transport: t.closed.clone(),
            closed: s.closed.clone(),
            _owner: s,
        })
    }
    pub async fn ping(self: &Arc<Self>, via: &str, h: &str, seq: u16) -> Result<IpAddr> {
        let s = self.get(via, "dial", "", false).await?;
        let _active = Active::new(&self.slots[via].stats.echo);
        match &s.backend {
            Backend::Cisco(t) => crate::ping::echo(t, h, seq).await,
            Backend::Atrust(a) => {
                let (net, ip) = a.packet(h, 0, 1).await?;
                crate::ping::echo(&net, &ip.to_string(), seq).await
            }
        }
    }
}
