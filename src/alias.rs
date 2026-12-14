use crate::config::{host, lock, private_dir, private_file, save};
use anyhow::{Result, ensure};
use std::{io::Read, path::Path};

fn simple(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

fn read(path: &Path) -> Result<String> {
    if !path.try_exists()? {
        return Ok(String::new());
    }
    let mut body = String::new();
    private_file(path, false)?
        .take(1048577)
        .read_to_string(&mut body)?;
    ensure!(body.len() <= 1048576, "SSH configuration is too large");
    Ok(body)
}

fn taken(body: &str, alias: &str) -> bool {
    body.lines().any(|line| {
        let mut fields = line
            .trim_start_matches('\u{feff}')
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|s| !s.is_empty());
        fields
            .next()
            .is_some_and(|f| f.eq_ignore_ascii_case("Host"))
            && fields.any(|f| f.trim_matches('"').eq_ignore_ascii_case(alias))
    })
}

fn quote(path: &Path) -> Result<String> {
    let p = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non UTF-8 SSH path"))?;
    ensure!(
        path.is_absolute() && !p.contains(['%', '\r', '\n', '\0']),
        "invalid SSH path"
    );
    if cfg!(windows) {
        ensure!(
            !p.contains(['"', '&', '|', '>', '<', '^']),
            "invalid Windows SSH path"
        );
        Ok(format!("\"{}\"", p.replace('\\', "/")))
    } else {
        Ok(format!("'{}'", p.replace('\'', "'\\''")))
    }
}

pub struct Alias<'a> {
    pub name: &'a str,
    pub via: &'a str,
    pub host: &'a str,
    pub user: &'a str,
    pub port: u16,
}
impl Alias<'_> {
    pub fn install(&self, home: &Path, config: &Path) -> Result<()> {
        ensure!(
            simple(self.name) && simple(self.via) && simple(self.user) && self.port > 0,
            "invalid SSH alias, VPN name, username or port"
        );
        host(self.host)?;
        let dir = home.join(".ssh");
        private_dir(&dir)?;
        let managed = dir.join("tunless.d");
        private_dir(&managed)?;
        let _lock = lock(&managed.join(".lock"))?;
        let main = dir.join("config");
        let old = read(&main)?;
        ensure!(!taken(&old, self.name), "SSH alias already exists");
        for e in std::fs::read_dir(&managed)? {
            let file = e?.path();
            if file.extension().is_some_and(|s| s == "config") {
                ensure!(!taken(&read(&file)?, self.name), "SSH alias already exists");
            }
        }
        let dest = managed.join(format!("{}.config", self.name));
        let text = format!(
            "Host {}\n  HostName {}\n  User {}\n  Port {}\n  ProxyCommand {} proxy-command --config {} --via {} %h %p\n",
            self.name,
            self.host,
            self.user,
            self.port,
            quote(&std::env::current_exe()?)?,
            quote(config)?,
            self.via
        );
        let include = "Include ~/.ssh/tunless.d/*.config";
        let mut tmp = tempfile::NamedTempFile::new_in(&managed)?;
        std::io::Write::write_all(&mut tmp, text.as_bytes())?;
        tmp.persist_noclobber(&dest)?;
        let update = || -> Result<()> {
            if old
                .lines()
                .take_while(|l| {
                    !l.split_whitespace().next().is_some_and(|s| {
                        matches!(s.to_ascii_lowercase().as_str(), "host" | "match")
                    })
                })
                .any(|l| l.trim() == include)
            {
                return Ok(());
            }
            ensure!(
                old == read(&main)?,
                "SSH configuration changed during setup"
            );
            let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
            save(
                &main,
                format!("{include}{newline}{}", old.trim_start_matches('\u{feff}')).as_bytes(),
            )
        };
        if let Err(e) = update() {
            let _ = std::fs::remove_file(dest);
            return Err(e);
        }
        Ok(())
    }
}
