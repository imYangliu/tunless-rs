use crate::failure::Failure;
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
#[derive(Clone, serde::Serialize)]
struct State {
    state: &'static str,
    since: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "str::is_empty")]
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_at: Option<chrono::DateTime<chrono::Utc>>,
    attempt: u32,
}
impl State {
    fn new(state: &'static str) -> Self {
        Self {
            state,
            since: chrono::Utc::now(),
            reason: "",
            retry_at: None,
            attempt: 0,
        }
    }
    fn failed(kind: Failure, attempt: u32, automatic: bool) -> Self {
        let mut s = Self::new(match kind {
            Failure::LoginRequired | Failure::Challenge => "login_required",
            Failure::Offline => "offline",
            Failure::Network | Failure::Timeout if automatic => "reconnecting",
            _ => "failed",
        });
        s.reason = if kind == Failure::Offline {
            "network"
        } else {
            kind.code()
        };
        s.attempt = attempt;
        if s.state == "reconnecting" {
            let delay = (1i64 << attempt.min(6)).min(60);
            s.retry_at = Some(s.since + chrono::Duration::seconds(delay));
        }
        s
    }
}
struct Slot {
    current: Mutex<Option<Arc<Session>>>,
    status: RwLock<State>,
    changed: tokio::sync::Notify,
    generation: RwLock<CancellationToken>,
    stats: Arc<Traffic>,
}
impl Slot {
    fn invalidate(&self) {
        let mut generation = self.generation.write().unwrap();
        generation.cancel();
        *generation = CancellationToken::new();
    }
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
        cookie: Option<&crate::auth::Cookie>,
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
    offline: std::sync::atomic::AtomicBool,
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
                        status: RwLock::new(State::new("idle")),
                        current: Mutex::default(),
                        changed: Default::default(),
                        generation: Default::default(),
                        stats: Default::default(),
                    }),
                )
            })
            .collect();
        Self {
            offline: Default::default(),
            slots,
            c,
            stop: CancellationToken::new(),
            started,
            addresses,
        }
    }
    fn set(&self, n: &str, s: State) {
        let slot = &self.slots[n];
        let now = s.since;
        let state = s.state;
        let reason = s.reason;
        *slot.status.write().unwrap() = s;
        slot.changed.notify_one();
        let path = log_path(&self.c);
        if path.metadata().is_ok_and(|m| m.len() > 1048576) {
            let _ = std::fs::rename(&path, path.with_extension("old"));
        }
        if let Ok(mut f) = private_file(&path, true) {
            let _ = writeln!(
                f,
                "{}",
                json!({"time":now,"profile":n,"state":state,"reason":reason})
            );
        }
    }
    pub fn status(&self) -> Value {
        let mut profiles = json!({});
        let mut details = json!({});
        for (n, slot) in &self.slots {
            let status = slot.status.read().unwrap();
            profiles[n] = json!(status.state);
            details[n] = json!(*status);
            details[n]["traffic"] = slot.stats.snapshot();
            details[n]["protocol"] = json!(self.c.profiles[n].protocol);
        }
        json!({"implementation":"rust","version":crate::VERSION,"profiles":profiles,"details":details,"listeners":self.addresses,"started_at":self.started})
    }
    pub async fn reset(&self, n: &str, action: &str) -> Result<()> {
        let p = self.c.profile(n)?;
        self.slots[n].invalidate();
        let mut current = self.slots[n].current.lock().await;
        if let Some(s) = current.take() {
            s.closed.cancel();
        }
        self.set(
            n,
            State::new(match action {
                "pause" => "disconnected",
                "logout" => "logged_out",
                _ => "idle",
            }),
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
        self.get_with_cookie(n, mode, pass, fresh, None).await
    }
    pub async fn get_with_cookie(
        self: &Arc<Self>,
        n: &str,
        mode: &str,
        pass: &str,
        fresh: bool,
        cookie: Option<&crate::auth::Cookie>,
    ) -> Result<Arc<Session>> {
        self.c.profile(n)?;
        if !fresh
            && !self.offline.load(std::sync::atomic::Ordering::Acquire)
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
        let cookie = cookie.cloned();
        tokio::spawn(async move {
            rt.initialize(&name, &mode, &pass, fresh, cookie.as_ref())
                .await
        })
        .await?
    }
    pub async fn network_changed(&self, online: bool) {
        self.offline
            .store(!online, std::sync::atomic::Ordering::Release);
        for (n, slot) in &self.slots {
            if !online {
                slot.invalidate();
            }
            let mut cur = slot.current.lock().await;
            let state = slot.status.read().unwrap().state;
            if !matches!(state, "ready" | "reconnecting" | "offline") {
                continue;
            }
            if !online {
                self.set(n, State::failed(Failure::Offline, 0, true));
                continue;
            }
            if let Some(session) = cur.as_ref() {
                match &session.backend {
                    Backend::Cisco(t) => t.clear_dns(),
                    Backend::Atrust(a) => a.clear_dns().await,
                }
                let p = &self.c.profiles[n];
                let live = [&slot.stats.tcp, &slot.stats.udp, &slot.stats.echo]
                    .iter()
                    .any(|v| v.load(Relaxed) > 0);
                if !session.closed.is_cancelled()
                    && (live
                        || p.password_env.is_empty()
                            && p.cookie_env.is_empty()
                            && p.auth_state_file.is_empty())
                {
                    if state != "ready" {
                        self.set(n, State::new("ready"));
                    }
                    continue;
                }
            }
            if let Some(t) = cur.take() {
                t.closed.cancel();
            }
            let mut next = State::failed(Failure::Network, 0, true);
            next.retry_at = Some(next.since);
            self.set(n, next);
        }
    }
    pub async fn recover(self: Arc<Self>, n: String) {
        let slot = &self.slots[&n];
        loop {
            let retry = slot.status.read().unwrap().retry_at;
            tokio::select! {
                _=self.stop.cancelled()=>break,
                _=slot.changed.notified()=>continue,
                _=async{
                    if let Some(at)=retry {tokio::time::sleep((at-chrono::Utc::now()).to_std().unwrap_or_default()).await;}
                    else {std::future::pending::<()>().await;}
                }=>{let _=self.initialize(&n,"recover","",false,None).await;}
            }
        }
    }
    async fn initialize(
        self: &Arc<Self>,
        n: &str,
        mode: &str,
        pass: &str,
        fresh: bool,
        cookie: Option<&crate::auth::Cookie>,
    ) -> Result<Arc<Session>> {
        let p = self.c.profile(n)?;
        let slot = &self.slots[n];
        let mut cur = slot.current.lock().await;
        let prior = slot.status.read().unwrap().clone();
        if mode == "recover" {
            ensure!(
                prior.state == "reconnecting"
                    && prior.retry_at.is_some_and(|at| at <= chrono::Utc::now()),
                "recovery canceled"
            );
        }
        if mode == "dial" || mode == "ensure" {
            match prior.state {
                "disconnected" => bail!("VPN paused"),
                "login_required" | "logged_out" => bail!(Failure::LoginRequired),
                "reconnecting" => bail!(Failure::Network),
                _ => (),
            }
        }
        let generation = slot.generation.read().unwrap().clone();
        if self.offline.load(std::sync::atomic::Ordering::Acquire) {
            self.set(n, State::failed(Failure::Offline, 0, true));
            bail!(Failure::Offline);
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
        let attempt = if mode == "recover" {
            prior.attempt.saturating_add(1)
        } else {
            0
        };
        let mut pending = State::new(if attempt == 0 {
            "connecting"
        } else {
            "reconnecting"
        });
        pending.attempt = attempt;
        if attempt > 0 {
            pending.reason = prior.reason;
        }
        self.set(n, pending);
        let r = tokio::select! {
            biased;
            _=generation.cancelled()=>{self.set(n,State::failed(Failure::Offline,0,true));bail!(Failure::Offline)},
            result=timeout(Duration::from_secs(60),Session::open(n,p,pass,fresh,cookie))=>result.context("VPN startup timed out").and_then(|x|x)
        };
        match r {
            Ok(s) => {
                let s = Arc::new(s);
                *cur = Some(s.clone());
                self.set(n, State::new("ready"));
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
                            let lost = current.take().unwrap();
                            let kind = if rt.offline.load(Relaxed) {
                                Failure::Offline
                            } else if let Backend::Atrust(a) = &lost.backend {
                                a.failure()
                            } else {
                                Failure::Network
                            };
                            rt.set(&name, State::failed(kind, 0, true));
                        }
                    }
                });
                Ok(s)
            }
            Err(e) => {
                self.set(
                    n,
                    State::failed(Failure::classify(&e), attempt, mode != "login"),
                );
                Err(e)
            }
        }
    }
    pub async fn connect(self: &Arc<Self>, via: &str, h: &str, port: u16) -> Result<Connection> {
        host(h)?;
        ensure!(port != 0, "invalid port");
        if via == "direct" {
            let s = if h.parse::<IpAddr>().is_ok() {
                TcpStream::connect((h, port)).await?
            } else {
                let hosts = tokio::net::lookup_host((h, port))
                    .await
                    .context(Failure::Dns)?
                    .collect::<Vec<_>>();
                ensure!(!hosts.is_empty(), Failure::Dns);
                TcpStream::connect(hosts.as_slice()).await?
            };
            s.set_nodelay(true)?;
            return Ok(Connection {
                stream: Box::new(s),
                closed: self.stop.clone(),
                stats: Arc::default(),
            });
        }
        let session = match self.get(via, "dial", "", false).await {
            Err(e) if Failure::classify(&e)==Failure::LoginRequired => return Err(e).with_context(||format!(
                "VPN {via}: VPN authentication expired or missing; run tunless login or tunless setup"
            )),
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
        let alternatives = route.alternates.iter().map(|addr| addr.ip().to_string());
        for h in std::iter::once(route.host.clone()).chain(alternatives) {
            match self.connect(&route.via, &h, route.port).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_backoff_and_terminal_failures() {
        for (n, secs) in [1, 2, 4, 8, 16, 32, 60, 60].into_iter().enumerate() {
            let s = State::failed(Failure::Network, n as u32, true);
            assert_eq!(s.state, "reconnecting");
            assert_eq!((s.retry_at.unwrap() - s.since).num_seconds(), secs);
        }
        for kind in [
            Failure::LoginRequired,
            Failure::Challenge,
            Failure::Certificate,
            Failure::Unknown,
        ] {
            assert!(State::failed(kind, 2, true).retry_at.is_none());
        }
        assert_eq!(
            Failure::classify(&anyhow::anyhow!("login network")),
            Failure::Unknown
        );
        assert_eq!(
            Failure::classify(&anyhow::Error::new(Failure::LoginRequired).context("wrapped")),
            Failure::LoginRequired
        );
    }
    #[tokio::test]
    async fn wake_only_wanted_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Config {
            socket: dir.path().join("test.sock").to_string_lossy().into(),
            ..Default::default()
        };
        let states = [
            "ready",
            "reconnecting",
            "offline",
            "login_required",
            "idle",
            "disconnected",
            "logged_out",
            "failed",
        ];
        for n in states {
            c.profiles.insert(
                n.into(),
                Profile {
                    protocol: "anyconnect".into(),
                    server: "127.0.0.1".into(),
                    ..Default::default()
                },
            );
        }
        let rt = Arc::new(Runtime::new(c, Default::default()));
        for n in states {
            rt.set(n, State::new(n));
        }
        rt.network_changed(false).await;
        let s = rt.status();
        for n in &states[..3] {
            assert_eq!(s["profiles"][*n], "offline");
        }
        rt.network_changed(true).await;
        let s = rt.status();
        for n in &states[..3] {
            let d = &s["details"][*n];
            assert_eq!(d["state"], "reconnecting");
            assert_eq!(d["reason"], "network");
            assert!(d["retry_at"].is_string());
        }
        for n in &states[3..] {
            assert_eq!(s["profiles"][*n], *n);
        }
        rt.reset("ready", "pause").await.unwrap();
        assert!(
            rt.initialize("ready", "recover", "", false, None)
                .await
                .is_err()
        );
        assert_eq!(rt.status()["profiles"]["ready"], "disconnected");
    }
}
