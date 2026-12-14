use crate::config::*;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn label(path: &Path) -> String {
    format!(
        "dev.tunless.rust.{}",
        hex::encode(&Sha256::digest(path.to_string_lossy().as_bytes())[..10])
    )
}
fn file(path: &Path) -> PathBuf {
    let name = label(path);
    if cfg!(target_os = "macos") {
        home().join(format!("Library/LaunchAgents/{name}.plist"))
    } else {
        home().join(format!(".config/systemd/user/{name}.service"))
    }
}
pub fn installed(path: &Path) -> Result<bool> {
    if cfg!(windows) {
        return Ok(Command::new("schtasks.exe")
            .args(["/Query", "/TN", &label(path)])
            .output()?
            .status
            .success());
    }
    Ok(file(path).try_exists()?)
}
fn exec(cmd: &mut Command) -> Result<()> {
    ensure!(cmd.status()?.success(), "user service command failed");
    Ok(())
}
fn definition(path: &Path, exe: &Path) -> Result<String> {
    let config = path.to_str().context("UTF-8 config path required")?;
    let bin = exe.to_str().context("UTF-8 executable path required")?;
    ensure!(
        !config.chars().chain(bin.chars()).any(char::is_control),
        "invalid service path"
    );
    if cfg!(target_os = "macos") {
        let escape = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>{}</string><key>ProgramArguments</key><array><string>{}</string><string>serve</string><string>--config</string><string>{}</string></array><key>RunAtLoad</key><true/></dict></plist>"#,
            label(path),
            escape(bin),
            escape(config)
        ))
    } else {
        let escape = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "$$")
        };
        Ok(format!(
            "[Unit]\nDescription=Tunless Rust user VPN\n[Service]\nExecStart=\"{}\" serve --config \"{}\"\nRestart=on-failure\n[Install]\nWantedBy=default.target\n",
            escape(bin),
            escape(config)
        ))
    }
}
pub async fn install(path: &Path, on: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    let name = label(path);
    let dest = file(path);
    ensure!(on != installed(path)?, "service already in requested state");
    if on {
        ensure!(
            !crate::daemon::running(&Config::load(path)?).await,
            "stop existing service first"
        )
    }
    if cfg!(windows) {
        if on {
            let line = format!(
                "\"{}\" serve --config \"{}\"",
                exe.display(),
                path.display()
            );
            exec(Command::new("schtasks.exe").args([
                "/Create", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", &name, "/TR", &line,
            ]))?;
            return exec(Command::new("schtasks.exe").args(["/Run", "/TN", &name]));
        }
        return exec(Command::new("schtasks.exe").args(["/Delete", "/TN", &name, "/F"]));
    }
    let def = definition(path, &exe)?;
    if on {
        use std::io::Write;
        std::fs::create_dir_all(dest.parent().unwrap())?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&dest)?.write_all(def.as_bytes())?;
    } else {
        ensure!(
            std::fs::read_to_string(&dest)? == def,
            "service definition differs, refusing to remove it"
        )
    }
    #[cfg(target_os = "macos")]
    exec(
        Command::new("launchctl")
            .arg(if on { "bootstrap" } else { "bootout" })
            .arg(format!("gui/{}", unsafe { libc::getuid() }))
            .arg(&dest),
    )?;
    #[cfg(target_os = "linux")]
    {
        if on {
            exec(Command::new("systemctl").args(["--user", "daemon-reload"]))?;
        }
        exec(Command::new("systemctl").args([
            "--user",
            if on { "enable" } else { "disable" },
            "--now",
            &format!("{name}.service"),
        ]))?;
    }
    if !on {
        std::fs::remove_file(dest)?;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", windows))]
pub async fn tray(path: &Path) -> Result<()> {
    use tao::{
        event::{Event, StartCause},
        event_loop::{ControlFlow, EventLoop},
    };
    use tray_icon::{
        Icon, TrayIconBuilder,
        menu::{Menu, MenuEvent, MenuItem},
    };
    let c = Config::load(path)?;
    let path = path.to_owned();
    let events = EventLoop::new();
    let mut icon = None;
    let mut items = Vec::new();
    let exe = std::env::current_exe()?;
    let mut commands = vec![
        ("Start".into(), vec!["start".to_string()]),
        ("Restart".into(), vec!["restart".into()]),
        ("Stop".into(), vec!["stop".into()]),
    ];
    for name in c.profiles.keys() {
        for action in ["connect", "disconnect", "reconnect"] {
            commands.push((
                format!("{action} {name}"),
                vec![action.into(), name.clone()],
            ))
        }
    }
    commands.push(("Quit menu".into(), vec![]));
    events.run(move |e, _, flow| {
        *flow = ControlFlow::WaitUntil(
            std::time::Instant::now() + std::time::Duration::from_millis(250),
        );
        if matches!(e, Event::NewEvents(StartCause::Init)) {
            let menu = Menu::new();
            for (label, _) in &commands {
                let item = MenuItem::new(label, true, None);
                menu.append(&item).unwrap();
                items.push(item);
            }
            let mut pixels = vec![];
            for y in -9..9 {
                for x in -9..9 {
                    pixels.extend([
                        30,
                        130,
                        195,
                        if (28..=74).contains(&(x * x + y * y)) {
                            255
                        } else {
                            0
                        },
                    ]);
                }
            }
            icon = Some(
                TrayIconBuilder::new()
                    .with_icon(Icon::from_rgba(pixels, 18, 18).unwrap())
                    .with_menu(Box::new(menu))
                    .with_tooltip("Tunless Rust")
                    .build()
                    .unwrap(),
            );
        }
        if let Ok(evt) = MenuEvent::receiver().try_recv()
            && let Some(i) = items.iter().position(|it| it.id() == &evt.id)
        {
            let cmd = &commands[i].1;
            if cmd.is_empty() {
                icon.take();
                *flow = ControlFlow::Exit
            } else {
                let mut child = Command::new(&exe);
                child.args(cmd).arg("--config").arg(&path);
                std::thread::spawn(move || {
                    let _ = child.status();
                });
            }
        }
    })
}
#[cfg(not(any(target_os = "macos", windows)))]
pub async fn tray(_: &Path) -> Result<()> {
    anyhow::bail!("desktop menu supported on macOS and Windows")
}
