use crate::ipc;
use crate::{
    config::*,
    proxy, routing,
    session::{Runtime, Stream},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};
pub async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
async fn line(s: &mut BufReader<Stream>, limit: u64) -> Result<Value> {
    let mut b = vec![];
    (&mut *s).take(limit).read_until(b'\n', &mut b).await?;
    ensure!(b.last() == Some(&10), "incomplete control message");
    serde_json::from_slice(&b).map_err(|_| anyhow::anyhow!("invalid control message"))
}
async fn send(s: &mut BufReader<Stream>, v: &Value) -> Result<()> {
    let mut data = serde_json::to_vec(v)?;
    data.push(10);
    s.write_all(&data).await?;
    Ok(())
}
pub async fn request(c: &Config, mut v: Value) -> Result<(Value, BufReader<Stream>)> {
    if v["action"] == "status" {
        v["config_digest"] = json!(c.digest());
    }
    let mut s = BufReader::new(
        ipc::dial(&c.socket)
            .await
            .context("service unavailable, run tunless start")?,
    );
    send(&mut s, &v).await?;
    let r = line(&mut s, 2097152).await?;
    if let Some(msg) = r["error"].as_str() {
        bail!("{}", msg.replace(char::is_control, " "))
    }
    Ok((r, s))
}
pub async fn control(c: &Config, v: Value) -> Result<Value> {
    let seconds = if v["action"] == "status" { 3 } else { 65 };
    Ok(timeout(Duration::from_secs(seconds), request(c, v))
        .await??
        .0)
}
pub async fn stream(c: &Config, via: &str, policy: &str, h: &str, p: u16) -> Result<Stream> {
    host(h)?;
    ensure!(
        p != 0 && (via.is_empty() != policy.is_empty()),
        "specify exactly one of --via or --policy"
    );
    let (_, s) = timeout(
        Duration::from_secs(65),
        request(
            c,
            json!({"action":"connect","host":h,"port":p.to_string(),"via":via,"policy":policy}),
        ),
    )
    .await??;
    Ok(Box::new(s))
}
pub async fn serve(c: Config) -> Result<()> {
    let mut control = ipc::Listener::bind(&c.socket)?;
    let mut addresses = BTreeMap::new();
    let mut listeners = vec![];
    for (n, l) in &c.listeners {
        let tcp = TcpListener::bind(listen(&l.listen)?).await?;
        addresses.insert(n.clone(), tcp.local_addr()?.to_string());
        listeners.push((tcp, l.via.clone()));
    }
    let rt = Arc::new(Runtime::new(c, addresses));
    let mut tasks = tokio::task::JoinSet::new();
    for n in rt.c.profiles.keys() {
        tasks.spawn(rt.clone().recover(n.clone()));
    }
    for (l, via) in listeners {
        let rt = rt.clone();
        tasks.spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    v = l.accept() => match v {
                        Ok((s,_)) => { clients.spawn(proxy::mixed(rt.clone(),via.clone(),s)); }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    },
                    Some(_) = clients.join_next() => ()
                }
            }
        });
    }
    eprintln!("Tunless ready: {}", rt.c.socket);
    let shutdown = shutdown();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = rt.stop.cancelled() => break,
            Some(_) = tasks.join_next() => (),
            v = control.accept() => {
                let conn = v?;
                let rt = rt.clone();
                tasks.spawn(async move {
                    let mut s = BufReader::with_capacity(65536,conn);
                    if let Err(e) = handle(rt,&mut s).await {
                        let _ = send(&mut s,&json!({"error":e.to_string()})).await;
                    }
                });
            }
        }
    }
    rt.stop.cancel();
    tasks.shutdown().await;
    Ok(())
}
fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
async fn handle(rt: Arc<Runtime>, s: &mut BufReader<Stream>) -> Result<()> {
    let v = timeout(Duration::from_secs(10), line(s, 65536)).await??;
    let action = field(&v, "action");
    let via = field(&v, "via");
    let h = field(&v, "host");
    let policy = field(&v, "policy");
    let port = field(&v, "port").parse::<u16>().unwrap_or_default();
    let wait = Duration::from_nanos(
        v["timeout"]
            .as_u64()
            .unwrap_or(60_000_000_000)
            .clamp(1, 60_000_000_000),
    );
    let mut reply = json!({});
    match action {
        "status" => {
            reply = rt.status();
            if let Some(hash) = v["config_digest"].as_str() {
                reply["config_stale"] = json!(hash != rt.c.digest());
            }
        }
        "stop" => {
            send(s, &reply).await?;
            rt.stop.cancel();
            return Ok(());
        }
        "pause" | "logout" => rt.reset(via, action).await?,
        "resume" | "ensure" | "login" | "reconnect" => {
            if action == "reconnect" {
                rt.reset(via, action).await?
            }
            if action == "login" {
                ensure!(
                    v["config_digest"] == rt.c.digest(),
                    "configuration changed, restart before logging in"
                );
            }
            rt.get_with_cookie(
                via,
                action,
                field(&v, "credential"),
                v["fresh"] == true,
                field(&v, "cookie"),
            )
            .await?;
        }
        "connect" => {
            let conn = timeout(wait, async {
                let route = routing::resolve(&rt.c, h, port, via, policy).await?;
                rt.route(&route).await
            })
            .await??;
            send(s, &reply).await?;
            let _ = conn.relay(s).await;
            return Ok(());
        }
        "diagnose" | "ping" | "tcping" => {
            let probe = async {
                let start = Instant::now();
                host(h)?;
                match action {
                    "ping" => {
                        let seq = u16::try_from(v["ping_sequence"].as_u64().unwrap_or_default())?;
                        ensure!(seq != 0 && policy.is_empty() && port == 0, "invalid ping");
                        let ip = rt.ping(via, h, seq).await?;
                        Ok::<_, anyhow::Error>(
                            json!({"ping_version":1,"ping":{"address":ip,"sequence":seq,"bytes":40,"rtt":start.elapsed().as_nanos() as u64}}),
                        )
                    }
                    "tcping" => {
                        ensure!(policy.is_empty() && port > 0, "invalid TCP probe");
                        let sess = rt.get(via, "dial", "", false).await?;
                        let now = Instant::now();
                        let _s = sess.dial(h, port).await?;
                        Ok(
                            json!({"tcping_version":1,"tcping":{"address":format!("{h}:{port}"),"duration":now.elapsed().as_nanos() as u64}}),
                        )
                    }
                    _ => {
                        let route = routing::resolve(&rt.c, h, port, via, policy).await?;
                        let mut checks =
                            vec![json!({"stage":"routing","state":"ok","message":route.reason})];
                        let mut ready = true;
                        if route.via != "direct" {
                            ready = rt.get(&route.via, "dial", "", false).await.is_ok();
                            let state = rt.status()["profiles"][&route.via].clone();
                            checks.push(json!({"stage":"vpn","state":if ready{"ok"}else{"failed"},"message":state}));
                        }
                        let ok = ready && rt.route(&route).await.is_ok();
                        if ready {
                            checks.push(json!({
                                "stage":"target_tcp","state":if ok{"ok"}else{"failed"},
                                "message":if ok{"TCP connection succeeded"}else{"TCP connection failed"}
                            }));
                        }
                        Ok(json!({"diagnostic":{
                            "source":"running_daemon","version":1,"route":route,"ok":ok,"checks":checks
                        }}))
                    }
                }
            };
            reply = tokio::select! {r=timeout(wait,probe)=>r.context("probe timeout")??,_=s.read_u8()=>return Ok(())};
        }
        _ => bail!("unknown action"),
    }
    send(s, &reply).await
}
pub fn config_path(path: &Option<std::path::PathBuf>) -> Result<std::path::PathBuf> {
    Ok(std::path::absolute(
        path.as_deref().unwrap_or(&user_dir().join("config.yaml")),
    )?)
}
pub async fn running(c: &Config) -> bool {
    timeout(
        Duration::from_secs(1),
        control(c, json!({"action":"status"})),
    )
    .await
    .is_ok_and(|v| v.is_ok())
}
pub async fn start(c: &Config, path: &Path) -> Result<()> {
    if running(c).await {
        return Ok(());
    }
    let dir = Path::new(&c.socket).parent().context("socket path")?;
    private_dir(dir)?;
    let _lock = lock(&PathBuf::from(format!("{}.start.lock", c.socket)))?;
    if running(c).await {
        return Ok(());
    }
    let log = private_file(&dir.join("rust-service.log"), true)?;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(std::env::current_exe()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .args(["serve", "--config"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    for _ in 0..100 {
        if child.try_wait()?.is_some() {
            bail!("service exited during startup")
        }
        if running(c).await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    bail!("service did not become ready")
}
pub async fn stop(c: &Config) -> Result<()> {
    if running(c).await {
        control(c, json!({"action":"stop"})).await?;
    }
    for _ in 0..100 {
        if !running(c).await && ipc::Listener::released(&c.socket)? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("service shutdown timed out")
}
use std::path::PathBuf;
