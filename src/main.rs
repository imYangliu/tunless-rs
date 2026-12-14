mod alias;
mod atrust;
mod auth;
mod browser;
mod cli;
mod compression;
mod config;
mod daemon;
mod diagnostic;
mod dtls;
mod edit;
mod failure;
mod forward;
mod ipc;
mod l3;
mod network;
mod ping;
mod proxy;
mod routing;
mod service;
mod session;
mod setup;
mod status;
#[cfg(test)]
mod tests;
mod tray;
mod tunnel;
#[cfg(windows)]
mod windows;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use config::{host, private_file};
use daemon::control;
use serde_json::json;
use std::time::Duration;
use tokio::{io::AsyncWriteExt, time::timeout};
const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
use cli::{Cli, Command::*, Service as Action};
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(e) = run(Cli::parse()).await {
        eprintln!("tunless: {e}");
        std::process::exit(1)
    }
    // A completed ProxyCommand must not wait for an outstanding terminal read.
    std::process::exit(0)
}
async fn run(a: Cli) -> Result<()> {
    let path = daemon::config_path(&a.config)?;
    let load = || crate::config::Config::load(&path);
    match a.command {
        Version => println!(
            "tunless {VERSION} ({}/{})",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        AuthInfo {
            server, protocol, ..
        } => println!(
            "{}",
            auth::discover(&server, protocol.as_deref().unwrap_or("")).await?
        ),
        cmd @ (Setup(_) | Add(_) | Remove(_) | Config(_) | Profile(_)) => {
            setup::manage(cmd, &path).await?
        }
        Doctor(opts) => diagnostic::doctor(opts, &path).await?,
        Tray { self_test } => service::tray(&path, self_test).await?,
        Serve => daemon::serve(load()?).await?,
        Service(action) => service_action(action, &path).await?,
        Start => service_action(Action::Start, &path).await?,
        Stop => service_action(Action::Stop, &path).await?,
        Restart => service_action(Action::Restart, &path).await?,
        Status(opts) => status::run(opts, &path).await?,
        Logs(opts) => logs(&opts, &load()?).await?,
        Logout { via } => {
            let c = load()?;
            let via = c.select(via.as_deref())?;
            if daemon::running(&c).await {
                control(&c, json!({"action":"logout","via":via})).await?;
            } else if let Some(store) = auth::Store::open(&via, c.profile(&via)?)? {
                store.clear()?;
            }
            println!(
                "VPN session stopped and saved authentication removed. Remembered browser SSO state is unchanged."
            )
        }
        Login { via, options } => {
            let c = load()?;
            setup::login(&options, &c, &c.select(via.as_deref())?).await?;
            println!("VPN authentication complete")
        }
        Connect { ref name } | Disconnect { ref name } | Reconnect { ref name } => {
            let c = load()?;
            c.profile(name)?;
            let action = match a.command {
                Connect { .. } => "resume",
                Disconnect { .. } => "pause",
                _ => "reconnect",
            };
            if action != "pause" {
                daemon::start(&c, &path).await?
            }
            control(&c, json!({"action":action,"via":name})).await?;
            if action == "pause" {
                println!("{name} paused; authentication retained")
            } else {
                println!("{name} connected")
            }
        }
        Proxy {
            via,
            policy,
            host,
            port,
        } => {
            let stream = daemon::stream(
                &load()?,
                via.as_deref().unwrap_or(""),
                policy.as_deref().unwrap_or(""),
                host.trim_matches(['[', ']']),
                port,
            )
            .await?;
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
        Forward {
            via,
            ssh,
            reverse,
            args,
        } => {
            let c = load()?;
            let rules = if ssh.is_none() && via.is_none() {
                ensure!(!reverse, "reverse needs --ssh");
                args.iter()
                    .map(|k| {
                        c.forwards
                            .get(k)
                            .cloned()
                            .context("unknown forwarding rule")
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                ensure!(args.len() == 2, "provide LISTEN TARGET");
                vec![crate::config::Forward {
                    direction: if reverse { "remote" } else { "local" }.into(),
                    via: via.unwrap_or_default(),
                    ssh: ssh.unwrap_or_default(),
                    listen: args[0].clone(),
                    target: args[1].clone(),
                }]
            };
            forward::run(c, rules).await?
        }

        Ping { options, host } => probe(&options, &load()?, &host, 0).await?,
        Tcping {
            options,
            host,
            port,
        } => probe(&options, &load()?, &host, port).await?,
    }
    Ok(())
}
async fn service_action(action: Action, path: &std::path::Path) -> Result<()> {
    let c = crate::config::Config::load(path)?;
    match action {
        Action::Start => daemon::start(&c, path).await?,
        Action::Stop => {
            daemon::stop(&c).await?;
            println!("{{}}")
        }
        Action::Restart => {
            daemon::stop(&c).await?;
            daemon::start(&c, path).await?
        }
        Action::Install | Action::Uninstall => {
            service::install(path, matches!(action, Action::Install)).await?
        }
        Action::Status { json } => {
            let running = daemon::running(&c).await;
            let installed = service::installed(path)?;
            if json {
                println!("{}", json!({"running":running,"installed":installed}))
            } else {
                println!("Running: {running}\nInstalled: {installed}")
            }
        }
    }
    Ok(())
}
async fn logs(a: &cli::Logs, c: &crate::config::Config) -> Result<()> {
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
                text.lines().count().saturating_sub(a.tail as usize)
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
async fn probe(a: &cli::Probe, c: &crate::config::Config, h: &str, p: u16) -> Result<()> {
    let via = c.select(a.via.as_deref())?;

    let h = host(h.trim_matches(['[', ']']))?;
    let command = if p == 0 { "ping" } else { "tcping" };
    let count = a.count;
    let dur = a.timeout;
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
        let req = json!({"action":command,"via":via,"host":h,"port":p.to_string(),"ping_sequence":i,"timeout":dur.as_nanos() as u64});
        let result = tokio::select! {r=timeout(dur,control(c,req))=>r,_=daemon::shutdown()=>break};
        match result {
            Ok(Ok(v)) => {
                let part = &v[command];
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
                    part["address"].as_str().unwrap_or_default()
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
