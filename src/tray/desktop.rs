use super::*;
use crate::{config::*, service, session, status};
use anyhow::Result;
use anyhow::{Context, ensure};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tao::{
    event::Event,
    event_loop::{ControlFlow, EventLoop},
};
use tray_icon::{Icon, TrayIconBuilder, menu::*};

fn startup(path: &Path, set: Option<bool>) -> Result<bool> {
    let name = format!("{}.tray", service::label(path));
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = home()
            .join("Library/LaunchAgents")
            .join(format!("{name}.plist"));
        let def = service::definition(path, &exe)?
            .replacen(&service::label(path), &name, 1)
            .replace("<string>serve</string>", "<string>tray</string>")
            .replace(
                "<key>RunAtLoad</key>",
                "<key>LimitLoadToSessionType</key><string>Aqua</string><key>RunAtLoad</key>",
            );
        let installed = file.try_exists()?;
        if installed {
            use std::io::Read;
            let mut actual = String::new();
            private_file(&file, false)?
                .take(def.len() as u64 + 1)
                .read_to_string(&mut actual)?;
            ensure!(actual == def, "different tray LaunchAgent already present")
        }
        if set == Some(true) && !installed {
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(file)?
                .write_all(def.as_bytes())?;
        } else if set == Some(false) && installed {
            std::fs::remove_file(file)?;
        }
        Ok(set.unwrap_or(installed))
    }
    #[cfg(windows)]
    {
        let mut task = Command::new("schtasks.exe");
        match set {
            None => {
                return Ok(task
                    .args(["/Query", "/TN", &name])
                    .output()?
                    .status
                    .success());
            }
            Some(true) => {
                let line = format!("\"{}\" tray --config \"{}\"", exe.display(), path.display());
                task.args([
                    "/Create", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", &name, "/TR", &line,
                ]);
            }
            Some(false) => {
                task.args(["/Delete", "/TN", &name, "/F"]);
            }
        }
        ensure!(task.output()?.status.success(), "tray logon task failed");
        Ok(set.unwrap())
    }
}
fn notify(msg: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 1 of argv) with title \"Tunless\"",
            "-e",
            "end run",
            "--",
            msg,
        ])
        .output();
    #[cfg(windows)]
    let _=Command::new("powershell.exe").env("TUNLESS_NOTICE",msg).args(["-NoProfile","-NonInteractive","-Command",r#"Add-Type -AssemblyName System.Windows.Forms; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Information; $n.Visible=$true; $n.ShowBalloonTip(2500,'Tunless',$env:TUNLESS_NOTICE,[System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 3; $n.Dispose()"#]).output();
}
fn execute(path: &Path, Action(kind, value): Action) -> Result<()> {
    let mut cmd = match kind {
        "autostart" => return startup(path, Some(value == "on")).map(drop),
        "copy" => {
            let mut child = Command::new(if cfg!(windows) { "clip.exe" } else { "pbcopy" })
                .stdin(Stdio::piped())
                .spawn()?;
            child.stdin.take().unwrap().write_all(value.as_bytes())?;
            ensure!(child.wait()?.success(), "copy failed");
            return Ok(());
        }
        "config" | "log" => {
            let file = if kind == "log" {
                session::log_path(&Config::load(path)?)
            } else {
                path.to_owned()
            };
            let mut cmd = Command::new(if cfg!(windows) { "notepad.exe" } else { "open" });
            if !cfg!(windows) {
                cmd.arg("-t");
            }
            cmd.arg(file);
            cmd
        }
        _ => {
            let exe = std::env::current_exe()?;
            let mut args = vec![
                "--config".to_owned(),
                path.to_str().context("invalid path")?.to_owned(),
            ];
            if matches!(kind, "login" | "fresh") {
                Config::load(path)?.profile(&value)?;
                ensure!(
                    Command::new(&exe)
                        .args(&args)
                        .arg("start")
                        .status()?
                        .success(),
                    "start failed"
                );
                args.extend(["login".to_owned(), format!("--via={value}")]);
                if kind == "fresh" {
                    args.push("--fresh".into())
                }
            } else {
                args.push(kind.into());
                if !value.is_empty() {
                    args.extend(["--".to_owned(), value]);
                }
            }
            let interactive = matches!(kind, "login" | "fresh" | "setup");
            #[cfg(target_os = "macos")]
            if interactive {
                let mut term = Command::new("osascript");
                term.args([
                    "-e",
                    "on run argv",
                    "-e",
                    "set cmd to \"\"",
                    "-e",
                    "repeat with a in argv",
                    "-e",
                    "set cmd to cmd & \" \" & quoted form of a",
                    "-e",
                    "end repeat",
                    "-e",
                    "tell application \"Terminal\"",
                    "-e",
                    "activate",
                    "-e",
                    "do script cmd",
                    "-e",
                    "end tell",
                    "-e",
                    "end run",
                    "--",
                ])
                .arg(exe)
                .args(args);
                ensure!(term.output()?.status.success(), "terminal failed");
                return Ok(());
            }
            let mut cmd = Command::new(exe);
            #[cfg(windows)]
            if interactive {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x10);
            }
            cmd.args(args);
            cmd
        }
    };
    ensure!(cmd.status()?.success(), "tray action failed");
    Ok(())
}
async fn poll(path: &Path) -> Snapshot {
    let mut s = Snapshot {
        autostart: startup(path, None).ok(),
        ..Default::default()
    };
    if let Ok(c) = Config::load(path) {
        s.configured = true;
        if let Ok(reply) = status::snapshot(&c).await {
            s.running = true;
            s.reply = reply
        }
        let mut profiles = json!({});
        for (n, p) in c.profiles {
            let info = &s.reply["details"][&n];
            profiles[n] = if info.is_object() {
                info.clone()
            } else {
                json!({"state":"stopped","protocol":p.protocol})
            };
        }
        s.reply["details"] = profiles;
    }
    s
}
fn populate(
    items: &[Item],
    actions: &mut BTreeMap<String, Action>,
    append: &dyn Fn(&dyn IsMenuItem) -> tray_icon::menu::Result<()>,
) -> Result<()> {
    for item in items {
        let title = item.title.replace('&', "&&");
        if title.is_empty() {
            append(&PredefinedMenuItem::separator())?;
        } else if !item.children.is_empty() {
            let menu = Submenu::new(title, true);
            populate(&item.children, actions, &|i| menu.append(i))?;
            append(&menu)?;
        } else if let Some(checked) = item.checked {
            let check = CheckMenuItem::new(title, true, checked, None);
            actions.insert(check.id().0.clone(), item.action.clone().unwrap());
            append(&check)?;
        } else {
            let line = MenuItem::new(title, item.action.is_some(), None);
            if let Some(a) = &item.action {
                actions.insert(line.id().0.clone(), a.clone());
            }
            append(&line)?;
        }
    }
    Ok(())
}
fn icon(state: &str) -> Icon {
    let color = match state {
        "ready" => [32, 175, 126],
        "offline" => [220, 140, 25],
        "failed" | "login_required" => [213, 65, 68],
        _ => [30, 130, 195],
    };
    let mut pixels = vec![];
    for y in -9..9 {
        for x in -9..9 {
            pixels.extend(color);
            pixels.push(if (28..=74).contains(&(x * x + y * y)) {
                255
            } else {
                0
            });
        }
    }
    Icon::from_rgba(pixels, 18, 18).unwrap()
}
pub fn run(path: &Path) -> Result<()> {
    let dir = user_dir().join("run");
    private_dir(&dir)?;
    let _lock = lock(&dir.join(format!("{}.tray.lock", service::label(path))))?;
    let path = path.to_owned();
    let events = EventLoop::new();
    let (send, updates) = std::sync::mpsc::channel();
    let (refresh, mut wake) = tokio::sync::mpsc::channel(1);
    let monitor = path.clone();
    tokio::spawn(async move {
        let mut notices = Notices::default();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {_=tick.tick()=>(),_=wake.recv()=>()}
            let s = poll(&monitor).await;
            for msg in notices.changed(&s) {
                std::thread::spawn(move || notify(&msg));
            }
            if send.send(s).is_err() {
                break;
            }
        }
    });
    let mut tray: Option<tray_icon::TrayIcon> = None;
    let mut actions = BTreeMap::new();
    let mut view = None;
    let mut current = Snapshot::default();
    let mut busy = false;
    let (done, completed) = std::sync::mpsc::channel();
    events.run(move |event, _, flow| {
        *flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(150));
        if !matches!(event, Event::NewEvents(_)) {
            return;
        }
        for s in updates.try_iter() {
            current = s;
        }
        if completed.try_recv().is_ok() {
            busy = false;
            view = None;
            let _ = refresh.try_send(());
        }
        while let Ok(evt) = MenuEvent::receiver().try_recv() {
            if let Some(action) = actions.get(&evt.id.0).cloned() {
                let action: Action = action;
                if action.0 == "quit" {
                    tray.take();
                    *flow = ControlFlow::Exit;
                    return;
                }
                if busy {
                    continue;
                }
                busy = true;
                let (done, path) = (done.clone(), path.clone());
                std::thread::spawn(move || {
                    if execute(&path, action).is_err() {
                        notify("操作未完成，请运行 tunless doctor 检查配置和登录状态。");
                    }
                    let _ = done.send(());
                });
            }
        }
        current.busy = busy;
        let next = render(&current);
        if view.as_ref() == Some(&next) {
            return;
        }
        let menu = Menu::new();
        actions.clear();
        if let Err(e) = populate(&next.items, &mut actions, &|i| menu.append(i)) {
            eprintln!("tray: {e}");
            return;
        }
        if let Some(existing) = &tray {
            existing.set_menu(Some(Box::new(menu)));
            let _ = existing.set_tooltip(Some(&next.tip));
            let _ = existing.set_icon(Some(icon(&next.state)));
        } else {
            match TrayIconBuilder::new()
                .with_icon(icon(&next.state))
                .with_menu(Box::new(menu))
                .with_tooltip(&next.tip)
                .build()
            {
                Ok(t) => tray = Some(t),
                Err(e) => {
                    eprintln!("tray: {e}");
                    *flow = ControlFlow::Exit;
                    return;
                }
            }
        }
        view = Some(next);
    })
}
