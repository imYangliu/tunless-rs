use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    LoginRequired,
    Network,
    Timeout,
    Certificate,
    Challenge,
    Dns,
    Offline,
    Unknown,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LoginRequired => "VPN login required",
            Self::Network => "VPN network connection failed",
            Self::Offline => "network offline",
            Self::Dns => "DNS resolution failed",
            Self::Certificate => "gateway certificate validation failed",
            Self::Challenge => "additional authentication challenge requires interactive login",
            Self::Timeout => "VPN connection timed out",
            Self::Unknown => "VPN initialization failed",
        })
    }
}
impl std::error::Error for Failure {}
impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Self::LoginRequired => "login_required",
            Self::Network => "network",
            Self::Timeout => "timeout",
            Self::Certificate => "certificate",
            Self::Challenge => "challenge",
            Self::Dns => "dns",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }
    pub fn classify(e: &anyhow::Error) -> Self {
        if let Some(f) = e.downcast_ref::<Self>() {
            return *f;
        }
        let mut kind = Self::Unknown;
        for cause in e.chain() {
            if cause.is::<tokio::time::error::Elapsed>() {
                return Self::Timeout;
            }
            if let Some(http) = cause.downcast_ref::<reqwest::Error>() {
                if http.is_timeout() {
                    return Self::Timeout;
                }
                if http.is_connect() || http.is_request() {
                    kind = Self::Network
                }
            }
            // hyper-rustls puts a tokio-rustls I/O error inside another
            // I/O error. Error::source skips the immediate payload.
            let mut inner = cause.downcast_ref::<std::io::Error>();
            while let Some(io) = inner {
                inner = io
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<std::io::Error>());
                use std::io::ErrorKind::*;
                if io
                    .get_ref()
                    .is_some_and(|e| e.is::<tokio_rustls::rustls::Error>())
                {
                    return Self::Certificate;
                }
                match io.kind() {
                    TimedOut => return Self::Timeout,
                    ConnectionRefused | ConnectionAborted | ConnectionReset
                    | NetworkUnreachable | HostUnreachable | NetworkDown | BrokenPipe
                    | UnexpectedEof | NotConnected => kind = Self::Network,
                    _ => (),
                }
            }
            if cause.is::<tokio_rustls::rustls::Error>() {
                return Self::Certificate;
            }
        }
        kind
    }
    pub fn http(e: reqwest::Error) -> Self {
        Self::classify(&e.into())
    }
}
