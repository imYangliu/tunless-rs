use crate::{Args, auth, browser, config::*, daemon, service, session::Session};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    io::{IsTerminal, Write},
    path::Path,
    time::Duration,
};
#[cfg(unix)]
async fn hidden_input() -> Result<String> {
    use tokio::io::AsyncBufReadExt;
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restore the settings returned for the same terminal, including on Ctrl-C.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &self.0);
            }
            eprintln!();
        }
    }
    let mut original = std::mem::MaybeUninit::uninit();
    // SAFETY: tcgetattr initializes the whole termios on success.
    let saved = unsafe {
        ensure!(
            libc::tcgetattr(0, original.as_mut_ptr()) == 0,
            "cannot inspect terminal"
        );
        Restore(original.assume_init())
    };
    let mut hidden = saved.0;
    hidden.c_lflag &= !libc::ECHO;
    let stop = crate::daemon::shutdown();
    tokio::pin!(stop);
    let read = async {
        // SAFETY: hidden is copied from the same stdin and only ECHO has changed.
        ensure!(
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &hidden) } == 0,
            "cannot hide input"
        );
        eprint!("VPN password: ");
        std::io::stderr().flush()?;
        let mut secret = String::new();
        tokio::io::BufReader::new(tokio::io::stdin())
            .read_line(&mut secret)
            .await?;
        Ok(secret.trim_end_matches(['\r', '\n']).into())
    };
    tokio::select! {biased;_= &mut stop=>bail!("login canceled"),s=read=>s}
}
#[cfg(windows)]
async fn hidden_input() -> Result<String> {
    Ok(rpassword::prompt_password("VPN password: ")?)
}
pub async fn login(a: &Args, c: &Config, n: &str) -> Result<()> {
    if let Some(s) = login_with(a, c, n, daemon::running(c).await).await? {
        s.closed.cancel();
    }
    Ok(())
}
async fn login_with(a: &Args, c: &Config, n: &str, active: bool) -> Result<Option<Session>> {
    let p = c.profile(n)?;
    if active {
        let r = daemon::control(c, json!({"action":"status"})).await?;
        ensure!(
            r["implementation"] == "rust" && r["config_stale"] == false,
            "restart with the saved configuration and the Rust executable before login"
        )
    }
    let attempt = async |secret: &str, fresh: bool| -> Result<Option<Session>> {
        if active {
            let supplied = if secret.is_empty() && p.auth_type != "auth/cas" {
                std::env::var(&p.password_env).unwrap_or_default()
            } else {
                secret.into()
            };
            let cookie = if p.protocol == "anyconnect" {
                std::env::var(&p.cookie_env).unwrap_or_default()
            } else {
                String::new()
            };
            daemon::control(c,json!({"action":"login","via":n,"fresh":fresh,"credential":supplied,"cookie":cookie,"config_digest":c.digest()})).await?;
        } else {
            let s = tokio::time::timeout(
                Duration::from_secs(60),
                Session::open(n, p, secret, fresh, ""),
            )
            .await??;
            return Ok(Some(s));
        }
        Ok(None)
    };
    if !a.fresh || std::env::var(&p.cookie_env).is_ok() || std::env::var(&p.password_env).is_ok() {
        match attempt("", a.fresh).await {
            Ok(s) => return Ok(s),
            Err(e) if !e.to_string().contains("login") || a.non_interactive => return Err(e),
            _ => (),
        }
    }
    ensure!(!a.non_interactive, "authentication required");
    let secret = if p.protocol == "atrust" && p.auth_type == "auth/cas" {
        tokio::time::timeout(
            Duration::from_secs(300),
            browser::login(
                p,
                a.browser.as_deref(),
                !a.no_remember && (a.remember || a.command == "setup"),
            ),
        )
        .await??
    } else {
        ensure!(
            std::io::stdin().is_terminal(),
            "login requires a terminal or a configured password environment variable"
        );
        hidden_input().await?
    };
    ensure!(!secret.is_empty(), "empty response");
    attempt(&secret, true).await
}
fn input(prompt: &str) -> Result<String> {
    ensure!(
        std::io::stdin().is_terminal(),
        "provide missing choices with flags"
    );
    eprint!("{prompt}: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().into())
}
async fn show(c: &Config, name: Option<&str>, live: bool, json_out: bool) -> Result<()> {
    if let Some(n) = name {
        c.profile(n)?;
    }
    let r = if live {
        daemon::control(c, json!({"action":"status"}))
            .await
            .unwrap_or_default()
    } else {
        json!(null)
    };
    let mut items = vec![];
    for (n, p) in &c.profiles {
        if name.is_some_and(|x| x != n) {
            continue;
        }
        let saved = c
            .listeners
            .iter()
            .filter(|(_, l)| l.via == *n)
            .map(|(id, l)| {
                if r["config_stale"] == false {
                    r["listeners"][id].as_str().unwrap_or(&l.listen)
                } else {
                    &l.listen
                }
            })
            .collect::<Vec<_>>();
        let u = gateway(&p.server)?;
        let v = json!({"name":n,"protocol":p.protocol,"gateway":&u[url::Position::BeforeHost..url::Position::AfterPort],"state":r["profiles"][n].as_str().unwrap_or("unavailable"),"persistent":!p.auth_state_file.is_empty(),"authentication":p.auth_type,"listeners":saved,"config_stale":r["config_stale"]});
        if !json_out {
            println!(
                "{}  {}  {}  {}  {}",
                n, p.protocol, v["gateway"], v["state"], v["listeners"]
            )
        }
        items.push(v);
    }
    if json_out {
        if name.is_some() {
            println!("{}", items[0])
        } else {
            println!("{}", json!(items))
        }
    } else if r["config_stale"] == true {
        println!("Warning config_stale. Displaying saved settings.")
    }
    Ok(())
}
pub async fn manage(a: &mut Args, path: &Path) -> Result<()> {
    let action = if matches!(a.command.as_str(), "profile" | "config") {
        ensure!(!a.args.is_empty(), "subcommand required");
        let sub = a.args.remove(0);
        ensure!(
            matches!(
                (a.command.as_str(), sub.as_str()),
                ("config", "set" | "show") | ("profile", "add" | "list" | "show" | "remove")
            ),
            "invalid configuration action"
        );
        sub
    } else {
        a.command.clone()
    };
    if action == "show" || action == "list" {
        ensure!(a.args.len() <= 1, "unexpected arguments");
        let c = Config::load(path)?;
        return show(
            &c,
            a.args.first().map(String::as_str),
            a.command == "profile",
            a.json,
        )
        .await;
    }
    private_dir(path.parent().context("missing config directory")?)?;
    let _lock = lock(&path.with_extension("yaml.lock"))?;
    let exists = path.try_exists()?;
    let mut c = if exists {
        Config::load(path)?
    } else {
        Config::default()
    };
    let mut added = None;
    let wizard = action == "setup"
        && a.args.is_empty()
        && !a.non_interactive
        && std::io::stdin().is_terminal();
    match action.as_str() {
        "remove" => {
            let n = a.one()?;
            c.profile(n)?;
            ensure!(
                !daemon::running(&c).await,
                "stop the service before removal"
            );
            ensure!(
                a.yes
                    || !a.non_interactive
                        && input("Remove profile and listeners? Type yes")? == "yes",
                "not confirmed"
            );
            if c.default_profile == n {
                c.default_profile.clear()
            }
            c.profiles.remove(n);
            c.listeners.retain(|_, l| l.via != n);
        }
        "set" => {
            ensure!(a.args.len() == 2, "use config set NAME.listen PORT");
            let n = a.args[0]
                .strip_suffix(".listen")
                .context("expected NAME.listen")?;
            c.profile(n)?;
            let mut ls = c.listeners.values_mut().filter(|l| l.via == n);
            let l = ls.next().context("no matching listener")?;
            ensure!(ls.next().is_none(), "ambiguous listener");
            l.listen = listen(&a.args[1])?.to_string();
        }
        "add" | "setup" => {
            if a.command == "profile" {
                a.name = Some(a.one()?.into());
                a.args.clear()
            }
            ensure!(
                a.args.len() + usize::from(a.server.is_some()) <= 1,
                "pass a single gateway"
            );
            ensure!(
                !a.skip_login || a.no_start,
                "--skip-login requires --no-start"
            );
            ensure!(
                !a.install_service || !a.no_start,
                "conflicting service options"
            );
            let raw = match a.server.clone().or_else(|| a.args.first().cloned()) {
                Some(s) => s,
                None if !a.non_interactive => input("Gateway")?,
                _ => bail!("provide a gateway"),
            };
            let u = gateway(&raw)?;
            let server = u.as_str().trim_end_matches('/').to_string();
            let domain = u.host_str().unwrap();
            let parts = domain.split('.').collect::<Vec<_>>();
            let suffix = if domain.ends_with(".edu.cn") || domain.ends_with(".com.cn") {
                3
            } else {
                2
            };
            let mut name = a.name.clone().unwrap_or_else(|| {
                if (a.server.is_some() && a.non_interactive && action == "setup")
                    || domain.parse::<std::net::IpAddr>().is_ok()
                    || parts.len() < suffix
                {
                    "campus".into()
                } else {
                    parts[parts.len() - suffix].into()
                }
            });
            if action == "setup"
                && a.name.is_none()
                && let Some((k, _)) = c
                    .profiles
                    .iter()
                    .find(|(_, p)| gateway(&p.server).is_ok_and(|s| s == u))
            {
                return show(&c, Some(k), false, a.json).await;
            }
            if wizard && a.name.is_none() {
                let choice = input(&format!("Profile name [{name}]"))?;
                if !choice.is_empty() {
                    name = choice
                }
            }
            ensure!(!c.profiles.contains_key(&name), "profile already exists");
            let mut p = Profile {
                protocol: a.protocol.clone(),
                server,
                username: a.username.clone().unwrap_or_default(),
                password_env: a.password_env.clone().unwrap_or_default(),
                cookie_env: a.cookie_env.clone().unwrap_or_default(),
                auth_type: a.auth_type.clone().unwrap_or_default(),
                auth_group: a.auth_group.clone().unwrap_or_default(),
                login_domain: a.login_domain.clone().unwrap_or_default(),
                auth_state_file: "auto".into(),
                ..Default::default()
            };
            if p.protocol.is_empty()
                || p.protocol == "atrust" && p.auth_type.is_empty() && !a.skip_login
            {
                let info = auth::discover(&p.server, &p.protocol).await?;
                p.protocol = info["protocol"]
                    .as_str()
                    .context("protocol required")?
                    .into();
                if p.protocol == "anyconnect"
                    && p.auth_group.is_empty()
                    && let Some(groups) = info["groups"].as_array()
                    && !groups.is_empty()
                {
                    if groups.len() == 1 {
                        p.auth_group = groups[0].as_str().unwrap_or_default().to_owned();
                    } else {
                        ensure!(!a.non_interactive, "choose --auth-group");
                        for (i, g) in groups.iter().enumerate() {
                            eprintln!("{}  {}", i + 1, g)
                        }
                        let i = input("Select authentication group")?.parse::<usize>()?;
                        p.auth_group = groups
                            .get(i.wrapping_sub(1))
                            .and_then(|g| g.as_str())
                            .context("invalid group")?
                            .into();
                    }
                }
                if p.protocol == "atrust" {
                    let opts = info["methods"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|m| {
                            m["supported"] == true
                                && (p.auth_type.is_empty() || m["type"] == p.auth_type)
                                && (p.login_domain.is_empty() || m["domain"] == p.login_domain)
                        })
                        .collect::<Vec<_>>();
                    let m = match opts.len() {
                        0 => bail!("no supported authentication method"),
                        1 => opts[0],
                        _ => {
                            ensure!(!a.non_interactive, "choose --auth-type and --login-domain");
                            for (i, o) in opts.iter().enumerate() {
                                eprintln!("{}  {} {}", i + 1, o["name"], o["domain"])
                            }
                            let i = input("Select method")?.parse::<usize>()?;
                            *opts.get(i.wrapping_sub(1)).context("invalid selection")?
                        }
                    };
                    p.auth_type = m["type"].as_str().unwrap().into();
                    p.login_domain = m["domain"].as_str().unwrap_or_default().into();
                }
            }
            if !a.skip_login
                && p.username.is_empty()
                && p.auth_type != "auth/cas"
                && p.cookie_env.is_empty()
                && !a.non_interactive
            {
                p.username = input("Username")?
            }
            let mut bind = if let Some(s) = &a.listen {
                listen(s)?
            } else {
                (10808..=10908)
                    .map(|p| std::net::SocketAddr::from(([127, 0, 0, 1], p)))
                    .find(|a| {
                        !c.listeners.values().any(|l| l.listen == a.to_string())
                            && std::net::TcpListener::bind(a).is_ok()
                    })
                    .context("no free proxy port")?
            };
            if wizard && a.listen.is_none() {
                let choice = input(&format!("Loopback proxy port [{}]", bind.port()))?;
                if !choice.is_empty() {
                    bind = listen(&choice)?;
                }
            }
            ensure!(
                !c.listeners.contains_key(&name),
                "listener name already used"
            );
            c.listeners.insert(
                name.clone(),
                Listener {
                    via: name.clone(),
                    listen: bind.to_string(),
                },
            );
            c.profiles.insert(name.clone(), p);
            added = Some(name);
        }
        _ => bail!("unknown action"),
    }
    c.validate(path)?;
    let running = daemon::running(&c).await;
    if let Some(n) = &added
        && !a.skip_login
    {
        let session = login_with(a, &c, n, false)
            .await?
            .context("setup requires offline authentication")?;
        if let crate::session::Backend::Atrust(client) = &session.backend
            && std::io::stdin().is_terminal()
            && !a.non_interactive
        {
            let p = c.profiles.get_mut(n).unwrap();
            auth::confirm_nodes(n, p, client.endpoints(None)?, input).await?;
        }
        session.closed.cancel();
    }
    if wizard && !running && !a.no_start && !a.install_service {
        a.install_service =
            input("Register a user login service? [y/N]")?.eq_ignore_ascii_case("y");
    }
    save(path, c.yaml()?.as_bytes())?;
    if running {
        eprintln!("Saved. Use tunless restart to apply changes.");
    } else if a.install_service {
        service::install(path, true).await?
    } else if added.is_some() && !a.no_start {
        daemon::start(&c, path).await?
    }
    if let Some(n) = added {
        if !running && !a.no_start {
            daemon::control(&c, json!({"action":"ensure","via":n}))
                .await
                .context("configuration saved, service could not restore the VPN")?;
        }
        if wizard && input("Configure a new SSH alias? [y/N]")?.eq_ignore_ascii_case("y") {
            let name = input("SSH alias")?;
            let host = input("SSH host")?;
            let user = input("SSH username")?;
            let port = input("SSH port [22]")?;
            crate::alias::Alias {
                name: &name,
                via: &n,
                host: &host,
                user: &user,
                port: if port.is_empty() { 22 } else { port.parse()? },
            }
            .install(&home(), path)?;
        }
        show(&c, Some(&n), !running && !a.no_start, a.json).await?;
    }
    Ok(())
}
