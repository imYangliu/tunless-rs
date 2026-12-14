mod alias;
mod atrust;
mod auth;
mod browser;
mod config;
mod daemon;
mod forward;
mod ipc;
mod l3;
mod ping;
mod proxy;
mod routing;
mod service;
mod session;
mod setup;
#[cfg(test)]
mod tests;
mod tunnel;
#[cfg(windows)]
mod windows;
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use config::*;
use daemon::control;
use serde_json::{Value, json};
use std::{io::IsTerminal, path::PathBuf, time::Duration};
use tokio::{io::AsyncWriteExt, time::timeout};
const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
#[derive(Parser)]
#[command(
    version,
    about = "Tunless Rust — native userspace VPN sessions and SSH routing",
    after_help = "Commands:
  setup [GATEWAY] | add GATEWAY | remove NAME | auth-info --server URL
  config show [NAME] | config set NAME.listen PORT | profile list|show|add|remove
  serve | start | stop | restart | service start|stop|restart|status|install|uninstall
  login | logout | connect NAME | disconnect NAME | reconnect NAME
  status [--json|--text] [--watch] | logs [--follow|--path] | tray
  proxy-command (--via NAME|--policy NAME) HOST PORT
  ping [--via NAME] HOST | tcping [--via NAME] HOST PORT
  forward NAME... | forward [--reverse] (--ssh NAME|--via NAME) LISTEN TARGET
  doctor [--via NAME HOST PORT | --policy NAME HOST PORT | --ssh NAME [TARGET] | --forward NAME]"
)]
struct Args {
    command: String,
    args: Vec<String>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    via: Option<String>,
    #[arg(long, default_value = "")]
    policy: String,
    #[arg(long, default_value = "")]
    ssh: String,
    #[arg(long)]
    forward: Option<String>,
    #[arg(long)]
    reverse: bool,
    #[arg(long, conflicts_with = "text")]
    json: bool,
    #[arg(long)]
    text: bool,
    #[arg(long)]
    watch: bool,
    #[arg(long)]
    count: Option<u16>,
    #[arg(long,value_parser=humantime::parse_duration,default_value="1s")]
    interval: Duration,
    #[arg(long,value_parser=humantime::parse_duration)]
    timeout: Option<Duration>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long, default_value = "")]
    protocol: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    username: Option<String>,
    #[arg(long)]
    password_env: Option<String>,
    #[arg(long)]
    cookie_env: Option<String>,
    #[arg(long)]
    login_domain: Option<String>,
    #[arg(long)]
    auth_type: Option<String>,
    #[arg(long)]
    auth_group: Option<String>,
    #[arg(long)]
    listen: Option<String>,
    #[arg(long)]
    no_start: bool,
    #[arg(long)]
    skip_login: bool,
    #[arg(long)]
    install_service: bool,
    #[arg(long)]
    non_interactive: bool,
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    fresh: bool,
    #[arg(long)]
    remember: bool,
    #[arg(long)]
    no_remember: bool,
    #[arg(long)]
    browser: Option<String>,
    #[arg(long, default_value_t = 30)]
    tail: usize,
    #[arg(long)]
    follow: bool,
    #[arg(long)]
    path: bool,
}
impl Args {
    fn one(&self) -> Result<&str> {
        ensure!(self.args.len() == 1, "expected one name");
        Ok(&self.args[0])
    }
    fn target(&self) -> Result<(&str, u16)> {
        ensure!(self.args.len() == 2, "expected HOST PORT");
        let port = self.args[1].parse::<u16>()?;
        ensure!(port != 0, "invalid port");
        Ok((host(self.args[0].trim_matches(['[', ']']))?, port))
    }
    fn via(&self) -> &str {
        self.via.as_deref().unwrap_or_default()
    }
}
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let a = Args::parse();
    let result = run(a).await;
    if let Err(e) = result {
        eprintln!("tunless: {e}");
        std::process::exit(1)
    }
    // A completed ProxyCommand must not wait for an outstanding terminal read.
    std::process::exit(0)
}
async fn run(mut a: Args) -> Result<()> {
    let path = daemon::config_path(&a.config)?;
    if a.command == "version" {
        println!("tunless {VERSION} (rust)");
        return Ok(());
    }
    if a.command == "auth-info" {
        ensure!(
            a.args.is_empty(),
            "auth-info requires --server URL and no positional arguments"
        );
        let info = auth::discover(
            a.server.as_deref().context("--server required")?,
            &a.protocol,
        )
        .await?;
        println!("{info}");
        return Ok(());
    }
    if matches!(
        a.command.as_str(),
        "profile" | "config" | "setup" | "add" | "remove"
    ) {
        return setup::manage(&mut a, &path).await;
    }
    if a.command == "doctor" {
        return doctor(&a, &path).await;
    }
    ensure!(
        matches!(
            a.command.as_str(),
            "service"
                | "serve"
                | "start"
                | "stop"
                | "restart"
                | "status"
                | "logs"
                | "tray"
                | "login"
                | "logout"
                | "connect"
                | "disconnect"
                | "reconnect"
                | "proxy-command"
                | "forward"
                | "ping"
                | "tcping"
        ),
        "unknown command; run tunless --help"
    );
    let c = Config::load(&path)?;
    if a.command == "service" {
        a.command = a.one()?.to_string();
        a.args.clear();
        ensure!(
            matches!(
                a.command.as_str(),
                "start" | "stop" | "restart" | "install" | "uninstall" | "status"
            ),
            "unknown service action"
        );
        if a.command == "status" {
            let v =
                json!({"running":daemon::running(&c).await,"installed":service::installed(&path)?});
            println!("{v}");
            return Ok(());
        }
    }
    if matches!(
        a.command.as_str(),
        "serve"
            | "stop"
            | "start"
            | "restart"
            | "login"
            | "logout"
            | "status"
            | "logs"
            | "tray"
            | "install"
            | "uninstall"
    ) {
        ensure!(a.args.is_empty(), "unexpected arguments")
    }
    match a.command.as_str() {
        "serve" => daemon::serve(c).await?,
        "start" => daemon::start(&c, &path).await?,
        "stop" => {
            daemon::stop(&c).await?;
            println!("{{}}")
        }
        "restart" => {
            daemon::stop(&c).await?;
            daemon::start(&c, &path).await?;
        }
        "install" | "uninstall" => service::install(&path, a.command == "install").await?,
        "tray" => service::tray(&path).await?,
        "status" => status(&a, &path).await?,
        "logs" => logs(&a, &c).await?,
        "login" | "logout" => {
            let via = c.select(a.via.as_deref())?;
            if a.command == "logout" {
                if daemon::running(&c).await {
                    control(&c, json!({"action":"logout","via":via})).await?;
                } else if let Some(store) = auth::Store::open(&via, c.profile(&via)?)? {
                    store.clear()?;
                }
                println!("Logged out {via}");
            } else {
                setup::login(&a, &c, &via).await?;
                println!("VPN authentication complete")
            }
        }
        "connect" | "disconnect" | "reconnect" => {
            let n = a.one()?;
            c.profile(n)?;
            let action = match a.command.as_str() {
                "connect" => "resume",
                "disconnect" => "pause",
                _ => "reconnect",
            };
            if action != "pause" {
                daemon::start(&c, &path).await?
            }
            control(&c, json!({"action":action,"via":n})).await?;
            println!("{} {n}", a.command)
        }
        "proxy-command" => {
            let (h, p) = a.target()?;
            let stream = daemon::stream(&c, a.via(), &a.policy, h, p).await?;
            let (mut r, mut w) = tokio::io::split(stream);
            let send = tokio::spawn(async move {
                tokio::io::copy(&mut tokio::io::stdin(), &mut w).await?;
                w.shutdown().await
            });
            let mut out = tokio::io::stdout();
            tokio::io::copy(&mut r, &mut out).await?;
            out.flush().await?;
            send.abort();
        }
        "forward" => {
            let rules = if a.ssh.is_empty() && a.via.is_none() {
                ensure!(!a.reverse, "reverse needs --ssh");
                a.args
                    .iter()
                    .map(|k| {
                        c.forwards
                            .get(k)
                            .cloned()
                            .context("unknown forwarding rule")
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                ensure!(a.args.len() == 2, "provide LISTEN TARGET");
                vec![Forward {
                    direction: if a.reverse { "remote" } else { "local" }.into(),
                    via: a.via().into(),
                    ssh: a.ssh.clone(),
                    listen: a.args[0].clone(),
                    target: a.args[1].clone(),
                }]
            };
            forward::run(c, rules, false).await?
        }
        "ping" | "tcping" => probe(&a, &c).await?,
        _ => bail!("unknown command, use tunless --help"),
    }
    Ok(())
}
async fn status(a: &Args, path: &std::path::Path) -> Result<()> {
    ensure!(a.watch || a.count.is_none(), "--count requires --watch");
    ensure!(
        a.interval >= Duration::from_millis(250) && a.interval <= Duration::from_secs(60),
        "invalid watch interval"
    );
    let mut i = 0u32;
    loop {
        let c = Config::load(path)?;
        let mut r = control(&c, json!({"action":"status"})).await?;
        if r["version"].as_str().is_some_and(|v| v != VERSION) {
            r["version_mismatch"] = json!(true);
            r["cli_version"] = json!(VERSION);
        }
        if a.json || !a.watch && !a.text && !std::io::stdout().is_terminal() {
            println!("{r}")
        } else {
            if a.watch && std::io::stdout().is_terminal() {
                print!("\x1b[H\x1b[2J")
            }
            println!(
                "Tunless {}  started {}\nPROFILE\tPROTOCOL\tSTATE\tTCP\tUDP\tECHO\tSENT\tRECEIVED",
                r["version"], r["started_at"]
            );
            if let Some(map) = r["details"].as_object() {
                for (n, v) in map {
                    let t = &v["traffic"];
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                        n.escape_default(),
                        v["protocol"],
                        v["state"],
                        t["tcp"],
                        t["udp"],
                        t["echo"],
                        t["bytes_sent"],
                        t["bytes_received"]
                    )
                }
            }
            println!("Listeners {}", r["listeners"]);
            for key in ["config_stale", "version_mismatch"] {
                if r[key] == true {
                    println!("Warning {key}. Restarting interrupts active connections.")
                }
            }
        }
        i += 1;
        if !a.watch || a.count.is_some_and(|n| n > 0 && u32::from(n) == i) {
            break;
        }
        tokio::select! {_=daemon::shutdown()=>break,_=tokio::time::sleep(a.interval)=>()}
    }
    Ok(())
}
async fn logs(a: &Args, c: &Config) -> Result<()> {
    let p = session::log_path(c);
    if a.path {
        println!("{}", p.display());
        return Ok(());
    }
    let mut offset = 0;
    loop {
        if p.try_exists()? {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = private_file(&p, false)?;
            if f.metadata()?.len() < offset {
                offset = 0
            }
            f.seek(SeekFrom::Start(offset))?;
            let mut text = String::new();
            f.read_to_string(&mut text)?;
            let skip = if offset == 0 {
                text.lines().count().saturating_sub(a.tail)
            } else {
                0
            };
            for line in text.lines().skip(skip) {
                println!("{line}")
            }
            offset = f.stream_position()?;
        }
        if !a.follow {
            break;
        }
        tokio::select! {_=daemon::shutdown()=>break,_=tokio::time::sleep(Duration::from_millis(250))=>()}
    }
    Ok(())
}
async fn probe(a: &Args, c: &Config) -> Result<()> {
    let via = c.select(a.via.as_deref())?;
    ensure!(a.policy.is_empty(), "probes require a fixed VPN");
    let (h, p) = if a.command == "ping" {
        (host(a.one()?)?, 0)
    } else {
        a.target()?
    };
    let count = a.count.unwrap_or(4);
    let dur = a.timeout.unwrap_or(Duration::from_secs(2));
    ensure!(
        count > 0
            && !dur.is_zero()
            && dur.as_secs_f64() <= 60.0
            && (0.01..=60.0).contains(&a.interval.as_secs_f64()),
        "invalid probe options"
    );
    let mut times = vec![];
    let mut tried = 0;
    for i in 1..=count {
        let start = tokio::time::Instant::now();
        tried += 1;
        let req = json!({"action":a.command,"via":via,"host":h,"port":p.to_string(),"ping_sequence":i,"timeout":dur.as_nanos() as u64});
        let result = tokio::select! {r=timeout(dur,control(c,req))=>r,_=daemon::shutdown()=>break};
        match result {
            Ok(Ok(v)) => {
                let part = &v[&a.command];
                let ns = part[if p == 0 { "rtt" } else { "duration" }]
                    .as_u64()
                    .context("unsupported probe protocol")?;
                let ms = ns as f64 / 1e6;
                times.push(ms);
                println!(
                    "{} {} seq={i} time={ms:.3} ms",
                    if p == 0 {
                        "40 bytes from"
                    } else {
                        "connected to"
                    },
                    part["address"]
                );
            }
            Ok(Err(e)) => println!("seq={i} {e}"),
            Err(_) => println!("seq={i} timeout"),
        }
        if i < count {
            tokio::select! {_=daemon::shutdown()=>break,_=tokio::time::sleep_until(start+a.interval)=>()}
        }
    }
    println!("{tried} probes attempted, {} successful", times.len());
    ensure!(!times.is_empty(), "no successful probes");
    times.sort_by(f64::total_cmp);
    println!(
        "min/avg/max = {:.3}/{:.3}/{:.3} ms",
        times[0],
        times.iter().sum::<f64>() / times.len() as f64,
        times.last().unwrap()
    );
    Ok(())
}
async fn diagnose(a: &Args, path: &std::path::Path, duration: Duration) -> Result<Value> {
    let c = Config::load(path)?;
    let modes = [
        a.via.is_some(),
        !a.policy.is_empty(),
        !a.ssh.is_empty(),
        a.forward.is_some(),
    ];
    ensure!(
        modes.into_iter().filter(|x| *x).count() <= 1,
        "select one diagnostic mode"
    );
    let mut report = json!({
        "version":1,"source":"foreground","ok":true,
        "checks":[{"stage":"config","state":"ok","message":"configuration valid"}]
    });
    let stage = if let Some(n) = &a.forward {
        ensure!(a.args.is_empty(), "unexpected forward arguments");
        let f = c
            .forwards
            .get(n)
            .context("unknown forwarding rule")?
            .clone();
        forward::run(c, vec![f], true).await?;
        "forward"
    } else if !a.ssh.is_empty() {
        ensure!(a.args.len() <= 1, "--ssh accepts at most one target");
        forward::probe(&c, &a.ssh, a.args.first().map(String::as_str)).await?;
        "ssh"
    } else if a.via.is_some() || !a.policy.is_empty() {
        let (h, p) = a.target()?;
        if a.via() == "direct" {
            tokio::net::TcpStream::connect((h, p)).await?;
            "target_tcp"
        } else {
            let r = control(
                &c,
                json!({
                    "action":"diagnose","host":h,"port":p.to_string(),
                    "via":a.via(),"policy":a.policy,"timeout":duration.as_nanos()as u64
                }),
            )
            .await?;
            ensure!(
                r["diagnostic"]["ok"].is_boolean(),
                "unsupported diagnostic protocol"
            );
            return Ok(r["diagnostic"].clone());
        }
    } else {
        ensure!(a.args.is_empty(), "provide --via or --policy");
        let s = control(&c, json!({"action":"status"})).await?;
        report["profiles"] = s["profiles"].clone();
        report["listeners"] = s["listeners"].clone();
        let warnings = [
            ("config_stale", s["config_stale"] == true),
            (
                "version_mismatch",
                s["version"].as_str().is_some_and(|v| v != VERSION),
            ),
        ];
        for (code, warn) in warnings {
            if warn {
                report["checks"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"stage":"daemon","code":code,"state":"warn","message":code}));
            }
        }
        "daemon"
    };
    report["checks"]
        .as_array_mut()
        .unwrap()
        .push(json!({"stage":stage,"state":"ok","message":"check succeeded"}));
    Ok(report)
}

async fn doctor(a: &Args, path: &std::path::Path) -> Result<()> {
    let duration = a.timeout.unwrap_or(Duration::from_secs(10));
    let result = timeout(duration, diagnose(a, path, duration))
        .await
        .context("diagnostic timed out")
        .and_then(|v| v);
    let r = result.unwrap_or_else(|e| {
        json!({
            "ok":false,"version":1,
            "checks":[{"stage":"doctor","state":"failed","message":e.to_string()}]
        })
    });
    if a.json {
        println!("{r}")
    } else {
        println!("Tunless doctor");
        for check in r["checks"].as_array().unwrap() {
            println!(
                "[{}] {} {}",
                check["state"], check["stage"], check["message"]
            )
        }
        if r["route"].is_object() {
            println!("Route {}", r["route"])
        }
    }
    ensure!(r["ok"] == true, "doctor found failed checks");
    Ok(())
}
