use crate::{
    auth, browser,
    cli::{Command, Login, Profiles, Settings, SetupOptions},
    config::*,
    daemon, service,
    session::Session,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    io::{IsTerminal, Write},
    path::Path,
    time::Duration,
};
#[cfg(unix)]
pub async fn hidden_input(prompt: &str) -> Result<String> {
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
        eprint!("{prompt}: ");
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
pub async fn hidden_input(prompt: &str) -> Result<String> {
    Ok(rpassword::prompt_password(format!("{prompt}: "))?)
}
pub async fn login(a: &Login, c: &Config, n: &str) -> Result<()> {
    if let Some(s) = login_with(a, c, n, daemon::running(c).await).await? {
        s.closed.cancel();
    }
    Ok(())
}
async fn login_with(a: &Login, c: &Config, n: &str, active: bool) -> Result<Option<Session>> {
    let p = c.profile(n)?;
    if active {
        let r = daemon::control(c, json!({"action":"status"})).await?;
        ensure!(
            r["implementation"] == "rust" && r["config_stale"] == false,
            "restart with the saved configuration and the Rust executable before login"
        )
    }
    let attempt = async |secret: &str, fresh: bool| -> Result<Option<Session>> {
        let interactive = !a.non_interactive && std::io::stdin().is_terminal();
        let mut supplied = if secret.is_empty() && p.auth_type != "auth/cas" {
            std::env::var(&p.password_env).unwrap_or_default()
        } else {
            secret.to_string()
        };
        // Interactive forms always run on the caller's terminal, never in
        // the service. Only the resulting cookie and HTTPS origin cross IPC.
        let cookie = if p.protocol == "anyconnect"
            && ((interactive
                && !supplied.is_empty()
                && (fresh || !p.state_path(n).is_some_and(|f| f.exists())))
                || std::env::var(&p.cookie_env).is_ok())
        {
            let token = auth::any_cookie(p, None, &supplied, fresh, interactive).await?;
            supplied.clear();
            Some(token)
        } else {
            None
        };
        if active {
            daemon::control(c,json!({"action":"login","via":n,"fresh":fresh,"credential":supplied,"cookie":cookie,"config_digest":c.digest()})).await?;
        } else {
            let s = tokio::time::timeout(
                Duration::from_secs(60),
                Session::open(n, p, secret, fresh, cookie.as_ref()),
            )
            .await??;
            return Ok(Some(s));
        }
        Ok(None)
    };
    if !a.fresh || std::env::var(&p.cookie_env).is_ok() || std::env::var(&p.password_env).is_ok() {
        match attempt("", a.fresh).await {
            Ok(s) => return Ok(s),
            Err(e)
                if crate::failure::Failure::classify(&e)
                    != crate::failure::Failure::LoginRequired
                    || a.non_interactive =>
            {
                return Err(e);
            }
            _ => (),
        }
    }
    ensure!(!a.non_interactive, "authentication required");
    let secret = if p.protocol == "atrust" && p.auth_type == "auth/cas" {
        tokio::time::timeout(
            Duration::from_secs(300),
            browser::login(p, a.browser.as_deref(), a.remember),
        )
        .await??
    } else {
        ensure!(
            std::io::stdin().is_terminal(),
            "login requires a terminal or a configured password environment variable"
        );
        hidden_input("VPN password").await?
    };
    ensure!(!secret.is_empty(), "empty response");
    attempt(&secret, true).await
}
pub fn input(prompt: &str) -> Result<String> {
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
        crate::status::snapshot(c).await.unwrap_or_default()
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
        let gateway = &u[url::Position::BeforeHost..url::Position::AfterPort];
        let state = r["profiles"][n].as_str().unwrap_or("unavailable");
        let method = if p.auth_type.is_empty() {
            "default"
        } else {
            &p.auth_type
        };
        let mut v = json!({"name":n,"protocol":p.protocol,"gateway":gateway,"persistent":!p.auth_state_file.is_empty(),"authentication":method});
        if live {
            v["listeners"] = json!(saved);
            v["state"] = json!(state);
            if r["config_stale"].is_boolean() {
                v["config_stale"] = r["config_stale"].clone();
            }
            if r["version_mismatch"] == true {
                v["version_mismatch"] = json!(true);
            }
            if !json_out {
                println!(
                    "{n}  {}  {gateway}  {state}  {}",
                    p.protocol,
                    saved.join(", ")
                );
            }
        } else {
            let pins = !p.tunnel_certificate_file.is_empty();
            v["tunnel_certificate_configured"] = json!(pins);
            v["listeners"] = json!({});
            if !p.login_domain.is_empty() {
                v["login_domain"] = json!(p.login_domain);
            }
            if !json_out {
                if !items.is_empty() {
                    println!();
                }
                println!(
                    "{n}  ·  {}  ·  {}\n  Gateway      {gateway}",
                    p.protocol,
                    crate::status::label(&v["authentication"])
                );
                if !p.login_domain.is_empty() {
                    println!(
                        "  Login domain {}",
                        crate::status::label(&v["login_domain"])
                    );
                }
            }
            for (id, l) in c.listeners.iter().filter(|(_, l)| l.via == *n) {
                v["listeners"][id] = json!(l.listen);
                if !json_out {
                    println!("  Proxy        {}  ({id})", l.listen);
                }
            }
            if !json_out {
                println!(
                    "  Save login   {}\n  Tunnel pins  {pins}",
                    !p.auth_state_file.is_empty()
                );
            }
        }
        items.push(v);
    }
    if !json_out && items.is_empty() {
        println!("No VPN profiles. Run tunless setup GATEWAY.");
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

pub async fn manage(cmd: Command, path: &Path) -> Result<()> {
    let mut a = SetupOptions::default();
    let mut name = None;
    let mut gateway_arg = None;
    let mut removal = None;
    let mut setting = None;
    let wizard_mode = matches!(cmd, Command::Setup(_));
    match cmd {
        Command::Config(Settings::Show { name, json }) => {
            return show(&Config::load(path)?, name.as_deref(), false, json).await;
        }
        Command::Profile(Profiles::List { json }) => {
            return show(&Config::load(path)?, None, true, json).await;
        }
        Command::Profile(Profiles::Show { name, json }) => {
            return show(&Config::load(path)?, Some(&name), true, json).await;
        }
        Command::Config(Settings::Set { key, port }) => setting = Some((key, port)),
        Command::Profile(Profiles::Remove(r)) => {
            ensure!(r.yes, "confirm profile removal with --yes");
            removal = Some(r)
        }
        Command::Remove(r) => removal = Some(r),
        Command::Setup(s) | Command::Add(s) => {
            ensure!(
                wizard_mode || s.gateway.is_some() || s.options.server.is_some(),
                "add requires a gateway"
            );
            name = s.name;
            gateway_arg = s.gateway;
            a = s.options;
        }
        Command::Profile(Profiles::Add { name: n, options }) => {
            name = Some(n);
            a = *options;
        }
        _ => unreachable!(),
    }
    private_dir(path.parent().context("missing config directory")?)?;
    let _lock = lock(&path.with_extension("yaml.lock"))?;
    let exists = path.try_exists()?;
    let before = if exists {
        private_file(path, false)?;
        Some(std::fs::read_to_string(path)?)
    } else {
        None
    };
    let mut c = if exists {
        Config::load(path)?
    } else {
        Config::default()
    };
    let mut added = None;
    let mut summary = None;
    let original = c.clone();
    let wizard = wizard_mode
        && gateway_arg.is_none()
        && a.server.is_none()
        && !a.non_interactive
        && std::io::stdin().is_terminal();
    if let Some(r) = removal {
        let n = r.name.as_str();
        c.profile(n)?;
        ensure!(
            !daemon::running(&c).await,
            "stop the service before removal"
        );
        ensure!(
            r.yes || input("Remove profile and listeners? Type yes")? == "yes",
            "not confirmed"
        );
        ensure!(
            c.default_profile != n,
            "change or remove default_profile before removing this profile"
        );
        summary = Some(format!(
            "Removed {n} and associated listeners; authentication files were not changed."
        ));
        c.profiles.remove(n);
        c.listeners.retain(|_, l| l.via != n);
    } else if let Some((key, port)) = setting {
        let n = key
            .strip_suffix(".listen")
            .context("expected NAME.listen")?;
        let (id, via) = if let Some(id) = n.strip_prefix("listeners.") {
            (
                id.to_string(),
                c.listeners.get(id).context("unknown listener")?.via.clone(),
            )
        } else {
            c.profile(n)?;
            let mut ids = c
                .listeners
                .iter()
                .filter(|(_, l)| l.via == n)
                .map(|(id, _)| id);
            let id = ids.next().cloned().unwrap_or_else(|| n.to_string());
            ensure!(
                ids.next().is_none(),
                "multiple listeners; specify listeners.ID.listen"
            );
            ensure!(
                c.listeners.get(&id).is_none_or(|l| l.via == n),
                "listener name already in use"
            );
            (id, n.to_string())
        };
        let old = c.listeners.get(&id);
        let mut addr = listen(&port)?;
        if port.parse::<u16>().is_ok()
            && let Some(old) = old
        {
            addr.set_ip(listen(&old.listen)?.ip());
        }
        if old.is_some_and(|l| l.listen == addr.to_string()) {
            println!("Unchanged: {id} = {addr}");
            return Ok(());
        }
        ensure!(
            addr.port() == 0
                || !c
                    .listeners
                    .values()
                    .any(|l| listen(&l.listen).ok() == Some(addr)),
            "listener address already configured"
        );
        std::net::TcpListener::bind(addr).context("choose an unused loopback port")?;
        summary = Some(format!("Saved: {id} = {addr}"));
        c.listeners.insert(
            id,
            Listener {
                via,
                listen: addr.to_string(),
            },
        );
    } else {
        let raw = match a.server.clone().or(gateway_arg) {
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
        let unnamed = name.is_none();
        let mut name = name.unwrap_or_else(|| {
            if (a.server.is_some() && a.non_interactive && wizard_mode)
                || domain.parse::<std::net::IpAddr>().is_ok()
                || parts.len() < suffix
            {
                "campus".into()
            } else {
                parts[parts.len() - suffix].into()
            }
        });
        if wizard_mode
            && unnamed
            && let Some((k, _)) = c
                .profiles
                .iter()
                .find(|(_, p)| gateway(&p.server).is_ok_and(|s| s == u))
        {
            return show(&c, Some(k), false, false).await;
        }
        if wizard && unnamed {
            let choice = input(&format!("Profile name [{name}]"))?;
            if !choice.is_empty() {
                name = choice
            }
        }
        ensure!(!c.profiles.contains_key(&name), "profile already exists");
        let mut p = Profile {
            protocol: a.protocol.clone().unwrap_or_default(),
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

    c.validate(path)?;
    let running = daemon::running(&c).await;
    if let Some(n) = &added
        && !a.skip_login
    {
        let login = Login {
            non_interactive: a.non_interactive,
            remember: !a.no_remember,
            browser: a.browser.clone(),
            fresh: false,
        };
        let session = login_with(&login, &c, n, false)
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
    let output = match &before {
        Some(text) => crate::edit::patch(text, &original, &c, path)?,
        None => c.yaml()?,
    };
    ensure!(
        if let Some(text) = &before {
            std::fs::read_to_string(path)? == *text
        } else {
            !path.try_exists()?
        },
        "configuration changed while editing"
    );
    if before.as_ref() != Some(&output) {
        save(path, output.as_bytes())?;
    }
    if let Some(message) = summary {
        println!("{message}");
    }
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
        show(&c, Some(&n), !running && !a.no_start, false).await?;
    }
    Ok(())
}
