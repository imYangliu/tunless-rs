use crate::config::{Profile, gateway, lock, private_dir, user_dir};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{process::Stdio, time::Duration};
use url::Url;
pub fn validate(base: &Url, u: &Url, domain: &str, callback: bool) -> Result<()> {
    let path = if callback {
        "/passport/v1/auth/cas"
    } else {
        "/passport/v1/public/casLogin"
    };
    ensure!(
        base.origin() == u.origin()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.path() == path,
        "invalid CAS origin or path"
    );
    let query = |key: &str| {
        u.query_pairs()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
            .collect::<Vec<_>>()
    };
    ensure!(
        !domain.is_empty() && query("sfDomain") == [domain],
        "CAS domain mismatch"
    );
    if callback {
        let v = query("ticket");
        ensure!(
            v.len() == 1 && !v[0].trim().is_empty(),
            "invalid CAS ticket"
        )
    }
    Ok(())
}
pub async fn login(p: &Profile, browser: Option<&str>, remember: bool) -> Result<String> {
    let base = gateway(&p.server)?;
    let cfg = crate::auth::http(p.insecure)?
        .get(base.join(
            "/passport/v1/public/authConfig?clientType=SDPClient&lang=en-US&platform=Linux",
        )?)
        .send()
        .await?
        .json::<Value>()
        .await?;
    let method = cfg["data"]["authServerInfoList"]
        .as_array()
        .context("missing login methods")?
        .iter()
        .find(|m| m["authType"] == "auth/cas" && m["loginDomain"] == p.login_domain)
        .context("CAS method unavailable")?;
    let u = base.join(
        method["loginUrl"]
            .as_str()
            .context("CAS login URL unavailable")?,
    )?;
    validate(&base, &u, &p.login_domain, false)?;
    let tmp = tempfile::tempdir()?;
    let path = if remember {
        let key = Sha256::digest(format!("{}\0{}\0{}", base, p.login_domain, p.username));
        user_dir().join("browser-rust").join(hex::encode(key))
    } else {
        tmp.path().join("browser")
    };
    private_dir(&path)?;
    let _lock = lock(&path.join("tunless.lock"))?;
    let port_file = path.join("DevToolsActivePort");
    if port_file.try_exists()? {
        std::fs::remove_file(&port_file)?;
    }
    let candidates = if let Some(exe) = browser {
        vec![exe]
    } else {
        vec![
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "chromium",
            "google-chrome",
            "microsoft-edge",
            "chrome.exe",
            "msedge.exe",
        ]
    };
    let mut child = candidates
        .iter()
        .find_map(|exe| {
            tokio::process::Command::new(exe)
                .env_clear()
                .envs(std::env::vars_os().filter(|(k, _)| {
                    matches!(
                        k.to_str(),
                        Some(
                            "HOME"
                                | "PATH"
                                | "USER"
                                | "LOGNAME"
                                | "TMPDIR"
                                | "TMP"
                                | "TEMP"
                                | "DISPLAY"
                                | "WAYLAND_DISPLAY"
                                | "XAUTHORITY"
                                | "XDG_RUNTIME_DIR"
                                | "DBUS_SESSION_BUS_ADDRESS"
                                | "LANG"
                                | "USERPROFILE"
                                | "LOCALAPPDATA"
                                | "APPDATA"
                                | "SystemRoot"
                                | "WINDIR"
                                | "ProgramFiles"
                                | "ProgramFiles(x86)"
                        )
                    )
                }))
                .arg(format!("--user-data-dir={}", path.display()))
                .args([
                    "--remote-debugging-address=127.0.0.1",
                    "--remote-debugging-port=0",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "about:blank",
                ])
                .kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()
        })
        .context("specify --browser PATH")?;
    let port = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            ensure!(child.try_wait()?.is_none(), "browser exited");
            if let Ok(s) = std::fs::read_to_string(&port_file)
                && let Some(port) = s.lines().next().and_then(|s| s.parse::<u16>().ok())
            {
                return Ok::<_, anyhow::Error>(port);
            }
            tokio::time::sleep(Duration::from_millis(80)).await
        }
    })
    .await??;
    let pages = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .get(format!("http://127.0.0.1:{port}/json/list"))
        .send()
        .await?
        .json::<Vec<Value>>()
        .await?;
    let ws = pages
        .iter()
        .find(|v| v["type"] == "page" && v["url"] == "about:blank")
        .and_then(|v| v["webSocketDebuggerUrl"].as_str())
        .context("missing browser tab")?;
    ensure!(
        ws.starts_with(&format!("ws://127.0.0.1:{port}/devtools/page/")),
        "invalid browser endpoint"
    );
    let (mut sock, _) = tokio_tungstenite::connect_async(ws).await?;
    let mut id = 0;
    let mut command = |method: &str, params: Value| {
        id += 1;
        tokio_tungstenite::tungstenite::Message::text(
            json!({"method":method,"id":id,"params":params}).to_string(),
        )
    };
    sock.send(command("Fetch.enable",json!({"patterns":[{"urlPattern":format!("{}/passport/v1/auth/cas?*",base.origin().ascii_serialization()),"requestStage":"Request"}]}))).await?;
    sock.send(command("Page.navigate", json!({"url":u.as_str()})))
        .await?;
    while let Some(m) = sock.next().await {
        let m = m?;
        if !m.is_text() {
            continue;
        }
        let v: Value = serde_json::from_str(m.to_text()?)?;
        ensure!(v.get("error").is_none(), "browser control failed");
        if v["method"] != "Fetch.requestPaused" {
            continue;
        }
        let r = &v["params"];
        let target = Url::parse(r["request"]["url"].as_str().context("callback missing")?)?;
        validate(&base, &target, &p.login_domain, true)?;
        sock.send(command(
            "Fetch.failRequest",
            json!({"requestId":r["requestId"],"errorReason":"Aborted"}),
        ))
        .await?;
        let _ = child.kill().await;
        return Ok(target.into());
    }
    bail!("CAS login canceled")
}
