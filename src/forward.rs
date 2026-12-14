use crate::{config::*, daemon, session::Stream};
use anyhow::{Context, Result, bail, ensure};
use russh::{
    Channel, ChannelOpenFailure, client,
    keys::{self, PublicKeyOrCertificate, key::PrivateKeyWithHashAlg},
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time::timeout,
};
type Target = (String, u16);
type Reverse = Arc<RwLock<HashMap<Target, Target>>>;
struct Handler {
    host: String,
    port: u16,
    known: PathBuf,
    reverse: Reverse,
}
impl client::Handler for Handler {
    type Error = anyhow::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(keys::check_known_hosts_path(
            &self.host,
            self.port,
            key,
            &self.known,
        )?)
    }
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        addr: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> Result<()> {
        let dest = self
            .reverse
            .read()
            .unwrap()
            .get(&(addr.to_owned(), port.try_into()?))
            .cloned();
        if let Some(dst) = dest {
            tokio::spawn(async move {
                if let Ok(Ok(mut s)) =
                    timeout(Duration::from_secs(15), TcpStream::connect(dst)).await
                {
                    reply.accept().await;
                    let _ = copy_bidirectional(&mut s, &mut channel.into_stream()).await;
                } else {
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            });
        } else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }
}
async fn dial(c: &Config, via: &str, t: Target) -> Result<Stream> {
    if via.is_empty() || via == "direct" {
        return Ok(Box::new(TcpStream::connect(t).await?));
    }
    daemon::stream(c, via, "", &t.0, t.1).await
}
type Handle = client::Handle<Handler>;
async fn connect(c: &Config, p: &Ssh, reverse: Reverse) -> Result<Handle> {
    let (host, port) = address(&p.address)?;
    let known = if p.known_hosts_file.is_empty() {
        home().join(".ssh/known_hosts")
    } else {
        expand(&p.known_hosts_file)
    };
    ensure!(known.is_file(), "known_hosts file required");
    let tcp = dial(c, &p.via, (host.clone(), port)).await?;
    let handler = Handler {
        host,
        port,
        known,
        reverse,
    };
    let options = client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    let mut conn = client::connect_stream(Arc::new(options), tcp, handler).await?;
    let hash = conn.best_supported_rsa_hash().await?.flatten();
    if !p.identity_file.is_empty() {
        let pass = std::env::var(&p.key_passphrase_env).ok();
        let key = keys::load_secret_key(expand(&p.identity_file), pass.as_deref())?;
        if conn
            .authenticate_publickey(&p.username, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
            .await?
            .success()
        {
            return Ok(conn);
        }
    }
    if !p.password_env.is_empty() {
        let pass = std::env::var(&p.password_env).context("missing SSH password")?;
        if conn
            .authenticate_password(&p.username, pass)
            .await?
            .success()
        {
            return Ok(conn);
        }
    }
    #[cfg(unix)]
    if p.identity_file.is_empty() && p.password_env.is_empty() {
        use keys::agent::{AgentIdentity, client::AgentClient};
        let mut agent = AgentClient::connect_env().await?;
        for id in agent.request_identities().await? {
            if let AgentIdentity::PublicKey { key, .. } = id
                && conn
                    .authenticate_publickey_with(&p.username, key, hash, &mut agent)
                    .await?
                    .success()
            {
                return Ok(conn);
            }
        }
    }
    bail!("SSH authentication failed")
}
pub async fn probe(c: &Config, name: &str, target: Option<&str>) -> Result<()> {
    let p = c.ssh.get(name).context("unknown SSH profile")?;
    let ssh = connect(c, p, Reverse::default()).await?;
    if let Some(t) = target {
        let (h, port) = address(t)?;
        ssh.channel_open_direct_tcpip(h, port.into(), "127.0.0.1", 0)
            .await?
            .close()
            .await?
    }
    Ok(())
}
struct Shared {
    handle: Mutex<Option<Arc<Handle>>>,
    reverse: Reverse,
}
impl Shared {
    async fn get(&self, c: &Config, key: &str) -> Result<Arc<Handle>> {
        let mut guard = self.handle.lock().await;
        if let Some(h) = guard.as_ref()
            && !h.is_closed()
        {
            return Ok(h.clone());
        }
        self.reverse.write().unwrap().clear();
        let h = Arc::new(
            timeout(
                Duration::from_secs(60),
                connect(c, &c.ssh[key], self.reverse.clone()),
            )
            .await??,
        );
        *guard = Some(h.clone());
        Ok(h)
    }
}
async fn serve(c: Arc<Config>, f: Forward, ssh: Arc<Shared>, probe: bool) -> Result<()> {
    let t = address(&f.target)?;
    let addr = listen(&f.listen)?;
    if f.direction == "remote" {
        loop {
            let h = ssh.get(&c, &f.ssh).await?;
            let ip = addr.ip().to_string();
            let bound = h.tcpip_forward(&ip, addr.port().into()).await?;
            let port = if addr.port() == 0 {
                bound.try_into()?
            } else {
                addr.port()
            };
            eprintln!("remote {ip}:{port}");
            if probe {
                h.cancel_tcpip_forward(&ip, port.into()).await?;
                TcpStream::connect(t).await?;
                return Ok(());
            }
            ssh.reverse.write().unwrap().insert((ip, port), t.clone());
            while !h.is_closed() {
                tokio::time::sleep(Duration::from_secs(1)).await
            }
        }
    }
    let l = TcpListener::bind(addr).await?;
    if probe {
        if f.ssh.is_empty() {
            dial(&c, &f.via, t).await?;
        } else {
            self::probe(&c, &f.ssh, Some(&f.target)).await?;
        }
        return Ok(());
    }
    eprintln!("local {}", l.local_addr()?);
    loop {
        let (mut conn, peer) = l.accept().await?;
        let (c, ssh, f, t) = (c.clone(), ssh.clone(), f.clone(), t.clone());
        tokio::spawn(async move {
            let result: Result<()> = async {
                let mut remote: Stream = if f.ssh.is_empty() {
                    dial(&c, &f.via, t).await?
                } else {
                    let h = ssh.get(&c, &f.ssh).await?;
                    Box::new(
                        h.channel_open_direct_tcpip(
                            t.0,
                            t.1.into(),
                            peer.ip().to_string(),
                            peer.port().into(),
                        )
                        .await?
                        .into_stream(),
                    )
                };
                copy_bidirectional(&mut conn, &mut remote).await?;
                Ok(())
            }
            .await;
            if let Err(e) = result {
                eprintln!("forward failed: {e}")
            }
        });
    }
}
pub async fn run(c: Config, rules: Vec<Forward>, probe: bool) -> Result<()> {
    ensure!(!rules.is_empty(), "specify forwarding rules");
    for f in &rules {
        c.validate_forward(f)?;
    }
    let mut pool = HashMap::new();
    let c = Arc::new(c);
    let mut tasks = tokio::task::JoinSet::new();
    for f in rules {
        let ssh = pool
            .entry(f.ssh.clone())
            .or_insert_with(|| {
                Arc::new(Shared {
                    handle: Mutex::new(None),
                    reverse: Reverse::default(),
                })
            })
            .clone();
        tasks.spawn(serve(c.clone(), f, ssh, probe));
    }
    tokio::select! {v=tasks.join_next()=>v.context("no forward")??,_=daemon::shutdown()=>Ok(())}
}
