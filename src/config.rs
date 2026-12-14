use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use url::Url;
type Map<T> = BTreeMap<String, T>;
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub socket: String,
    pub default_profile: String,
    pub profiles: Map<Profile>,
    pub policies: Map<Policy>,
    pub listeners: Map<Listener>,
    pub ssh: Map<Ssh>,
    pub forwards: Map<Forward>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub protocol: String,
    pub server: String,
    pub username: String,
    pub password_env: String,
    pub cookie_env: String,
    pub auth_group: String,
    pub login_domain: String,
    pub auth_type: String,
    pub insecure: bool,
    pub auth_state_file: String,
    pub tunnel_server_name: String,
    pub tunnel_certificate_file: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Listener {
    pub listen: String,
    pub via: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub domain: String,
    pub domain_suffix: String,
    pub cidr: String,
    pub via: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ssh {
    pub address: String,
    pub username: String,
    pub via: String,
    pub identity_file: String,
    pub known_hosts_file: String,
    pub password_env: String,
    pub key_passphrase_env: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Forward {
    pub direction: String,
    pub listen: String,
    pub target: String,
    pub ssh: String,
    pub via: String,
}

pub fn home() -> PathBuf {
    PathBuf::from(
        env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .expect("home directory required"),
    )
}
pub fn user_dir() -> PathBuf {
    if cfg!(windows) {
        return env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join("AppData/Local"))
            .join("tunless");
    }
    home().join(".config/tunless")
}
pub fn expand(s: &str) -> PathBuf {
    s.strip_prefix("~/")
        .map(|s| home().join(s))
        .unwrap_or_else(|| s.into())
}
pub fn private_dir(p: &Path) -> Result<()> {
    let mut d = fs::DirBuilder::new();
    #[cfg(unix)]
    d.mode(0o700);
    d.recursive(true).create(p)?;
    let m = p.symlink_metadata()?;
    ensure!(m.is_dir(), "expected a private directory");
    #[cfg(unix)]
    ensure!(
        m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "expected private directory (0700)"
    );
    Ok(())
}
pub fn private_file(path: &Path, create: bool) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true).append(create).create(create);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    let m = f.metadata()?;
    ensure!(m.is_file(), "expected regular file");
    #[cfg(unix)]
    ensure!(
        m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0 && m.nlink() == 1,
        "expected owned private file (0600)"
    );
    Ok(f)
}
pub fn lock(path: &Path) -> Result<fs::File> {
    let f = private_file(path, true)?;
    f.try_lock()
        .context("another Tunless process holds this lock")?;
    Ok(f)
}
pub fn save(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing parent")?;
    private_dir(dir)?;
    if path.try_exists()? {
        private_file(path, false)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}
pub fn gateway(s: &str) -> Result<Url> {
    let s = if s.contains("://") {
        s.to_owned()
    } else {
        format!("https://{s}")
    };
    let u = Url::parse(&s).context("invalid server")?;
    ensure!(
        u.scheme() == "https"
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none(),
        "expected HTTPS gateway without credentials, query or fragment"
    );
    Ok(u)
}
pub fn host(s: &str) -> Result<&str> {
    ensure!(
        s.parse::<IpAddr>().is_ok()
            || (s.len() <= 254
                && s.trim_end_matches('.').split('.').all(|p| !p.is_empty()
                    && p.len() <= 63
                    && !p.starts_with('-')
                    && !p.ends_with('-')
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
        "invalid IP or domain"
    );
    Ok(s)
}
pub fn address(s: &str) -> Result<(String, u16)> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        ensure!(a.port() != 0, "invalid port");
        return Ok((a.ip().to_string(), a.port()));
    }
    if let Ok(p) = s.parse::<u16>() {
        ensure!(p != 0, "invalid port");
        return Ok(("127.0.0.1".into(), p));
    }
    let (h, p) = s.rsplit_once(':').context("expected host:port")?;
    let p = p.parse::<u16>()?;
    ensure!(p != 0, "invalid port");
    Ok((host(h)?.to_string(), p))
}
pub fn listen(s: &str) -> Result<SocketAddr> {
    let a = if let Ok(port) = s.parse::<u16>() {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        s.parse()?
    };
    ensure!(a.ip().is_loopback(), "listener must use a loopback address");
    Ok(a)
}
impl Profile {
    pub fn state_path(&self, name: &str) -> Option<PathBuf> {
        match self.auth_state_file.as_str() {
            "" => None,
            "auto" => {
                let key = [
                    name,
                    &self.protocol,
                    &self.server,
                    &self.login_domain,
                    &self.auth_type,
                    &self.auth_group,
                    &self.username,
                ]
                .join("\0");
                Some(user_dir().join("auth").join(format!(
                    "{}.{}",
                    hex::encode(&Sha256::digest(key)[..16]),
                    if cfg!(windows) { "dpapi" } else { "json" }
                )))
            }
            s => Some(s.into()),
        }
    }
}
impl Config {
    pub fn yaml(&self) -> Result<String> {
        Ok(serde_yaml::to_string(&self.compact()?)?)
    }
    pub(crate) fn compact(&self) -> Result<serde_json::Value> {
        fn clean(v: &mut serde_json::Value) {
            match v {
                serde_json::Value::Object(map) => {
                    for item in map.values_mut() {
                        clean(item)
                    }
                    map.retain(|_, x| x != "" && !x.as_object().is_some_and(|m| m.is_empty()));
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(clean),
                _ => (),
            }
        }
        let mut v = serde_json::to_value(self)?;
        clean(&mut v);
        Ok(v)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let mut c: Self = serde_yaml::from_slice(&fs::read(path)?).map_err(|_| {
            anyhow::anyhow!("invalid YAML configuration: check syntax, field names and value types")
        })?;
        c.validate(path)?;
        Ok(c)
    }
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(
            serde_json::to_vec(&(
                &self.socket,
                &self.profiles,
                &self.policies,
                &self.listeners,
            ))
            .unwrap(),
        ))
    }
    pub fn profile(&self, via: &str) -> Result<&Profile> {
        self.profiles
            .get(via)
            .with_context(|| format!("unknown VPN profile {via:?}"))
    }
    pub fn via(&self, via: &str) -> Result<()> {
        if via != "direct" {
            self.profile(via)?;
        }
        Ok(())
    }
    pub fn select(&self, via: Option<&str>) -> Result<String> {
        let k = match via {
            Some(v) => v,
            None if !self.default_profile.is_empty() => &self.default_profile,
            None if self.profiles.len() == 1 => self.profiles.keys().next().unwrap(),
            _ => bail!("provide --via NAME or set default_profile"),
        };
        self.profile(k)?;
        Ok(k.into())
    }
    pub fn validate_forward(&self, f: &Forward) -> Result<()> {
        ensure!(
            matches!(f.direction.as_str(), "local" | "remote" | "")
                && (f.ssh.is_empty() != f.via.is_empty()),
            "invalid forwarding direction or selector"
        );
        if f.ssh.is_empty() {
            ensure!(f.direction != "remote", "reverse requires SSH");
            self.via(&f.via)?;
        } else {
            ensure!(self.ssh.contains_key(&f.ssh), "unknown SSH profile");
        }
        listen(&f.listen)?;
        address(&f.target)?;
        Ok(())
    }
    pub fn validate(&mut self, path: &Path) -> Result<()> {
        if self.socket.is_empty() {
            self.socket = path
                .parent()
                .context("invalid config path")?
                .join("run/tunless.sock")
                .to_string_lossy()
                .into()
        }
        ensure!(
            Path::new(&self.socket).is_absolute() && (cfg!(windows) || self.socket.len() <= 100),
            "socket must be a short absolute path"
        );
        for (k, p) in &self.profiles {
            ensure!(
                !k.is_empty() && k != "direct" && !k.chars().any(char::is_control),
                "invalid profile name"
            );
            ensure!(
                matches!(p.protocol.as_str(), "anyconnect" | "atrust"),
                "unsupported protocol"
            );
            gateway(&p.server)?;
            if !p.tunnel_server_name.is_empty() {
                ensure!(
                    p.protocol == "atrust" && p.tunnel_server_name.parse::<IpAddr>().is_err(),
                    "invalid tunnel DNS name"
                );
                host(&p.tunnel_server_name)?;
            }
            for key in [&p.password_env, &p.cookie_env] {
                ensure!(!key.contains(['=', '\0']), "invalid variable name");
            }
            for f in [&p.auth_state_file, &p.tunnel_certificate_file] {
                ensure!(
                    f.is_empty() || f == "auto" || Path::new(f).is_absolute(),
                    "state paths must be auto or absolute"
                )
            }
            ensure!(
                p.tunnel_certificate_file.is_empty() || p.protocol == "atrust" && !p.insecure,
                "invalid tunnel certificate configuration"
            );
        }
        if !self.default_profile.is_empty() {
            self.profile(&self.default_profile)?;
        }
        for l in self.listeners.values() {
            self.profile(&l.via)?;
            listen(&l.listen)?;
        }
        for policy in self.policies.values() {
            for r in &policy.rules {
                self.via(&r.via)?;
                ensure!(
                    [&r.domain, &r.domain_suffix, &r.cidr]
                        .iter()
                        .filter(|x| !x.is_empty())
                        .count()
                        == 1,
                    "expected one rule condition"
                );
                if !r.domain.is_empty() {
                    host(&r.domain)?;
                }
                if !r.domain_suffix.is_empty() {
                    host(r.domain_suffix.trim_start_matches('.'))?;
                }
                if !r.cidr.is_empty() {
                    r.cidr.parse::<ipnet::IpNet>()?;
                }
            }
        }
        for k in self
            .ssh
            .keys()
            .chain(self.forwards.keys())
            .chain(self.listeners.keys())
            .chain(self.policies.keys())
        {
            ensure!(
                !k.trim().is_empty() && !k.chars().any(char::is_control),
                "invalid configuration name"
            );
        }
        for s in self.ssh.values() {
            ensure!(
                s.address.contains(':')
                    && !s.username.trim().is_empty()
                    && (s.key_passphrase_env.is_empty() || !s.identity_file.is_empty()),
                "invalid SSH profile"
            );
            address(&s.address)?;
            ensure!(
                !s.username.is_empty() && !s.username.chars().any(char::is_control),
                "SSH username required"
            );
            if !s.via.is_empty() {
                self.via(&s.via)?
            }
            for f in [&s.identity_file, &s.known_hosts_file] {
                ensure!(
                    f.is_empty() || expand(f).is_absolute(),
                    "SSH paths must be absolute or start with ~/"
                )
            }
        }
        for f in self.forwards.values() {
            self.validate_forward(f)?;
        }
        Ok(())
    }
}
