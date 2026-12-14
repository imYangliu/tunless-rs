#[cfg(windows)]
pub use crate::windows::dial;
use crate::{config::*, session::Stream};
#[cfg(unix)]
use anyhow::ensure;
use anyhow::{Context, Result};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
use std::{fs::File, path::PathBuf};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
pub struct Listener {
    #[cfg(windows)]
    inner: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(unix)]
    inner: UnixListener,
    path: PathBuf,
    _lock: File,
}
impl Listener {
    pub fn released(socket: &str) -> Result<bool> {
        let path = PathBuf::from(format!("{socket}.lock"));
        if !path.try_exists()? {
            return Ok(true);
        }
        let f = private_file(&path, false)?;
        Ok(f.try_lock().is_ok())
    }
    pub fn bind(socket: &str) -> Result<Self> {
        let path = PathBuf::from(socket);
        private_dir(path.parent().context("invalid socket path")?)?;
        let _lock = lock(&PathBuf::from(format!("{socket}.lock")))?;
        #[cfg(unix)]
        {
            if let Ok(m) = path.symlink_metadata() {
                ensure!(
                    m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() },
                    "refusing to replace foreign file"
                );
                ensure!(
                    std::os::unix::net::UnixStream::connect(&path).is_err(),
                    "service already running"
                );
                std::fs::remove_file(&path)?;
            }
            let inner = UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { inner, path, _lock })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                inner: crate::windows::server(socket, true)?,
                path,
                _lock,
            })
        }
    }
    #[cfg(windows)]
    pub async fn accept(&mut self) -> Result<Stream> {
        self.inner.connect().await?;
        let next = crate::windows::server(self.path.to_str().context("non-UTF8 pipe")?, false)?;
        let active = std::mem::replace(&mut self.inner, next);
        Ok(crate::windows::bridge(Box::new(active)))
    }
    #[cfg(unix)]
    pub async fn accept(&mut self) -> Result<Stream> {
        let (s, _) = self.inner.accept().await?;
        ensure!(
            s.peer_cred()?.uid() == unsafe { libc::geteuid() },
            "unexpected peer"
        );
        Ok(Box::new(s))
    }
}
#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
#[cfg(unix)]
pub async fn dial(socket: &str) -> Result<Stream> {
    let path = Path::new(socket);
    let m = path.symlink_metadata()?;
    ensure!(
        m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "expected owned private socket"
    );
    let s = UnixStream::connect(path).await?;
    ensure!(
        s.peer_cred()?.uid() == unsafe { libc::geteuid() },
        "unexpected service owner"
    );
    Ok(Box::new(s))
}
