//! DTLS 1.2 abbreviated resumption. CSTP authenticates the session ID,
//! master secret and UDP endpoint. Never accept a new DTLS session.
use anyhow::{Context, Result, ensure};
use libloading::Library;
use std::{
    collections::HashMap,
    ffi::{c_int, c_long, c_void},
    io,
    net::SocketAddr,
    ptr::null_mut,
    sync::OnceLock,
    time::Duration,
};
use tokio::{
    io::Interest,
    net::UdpSocket,
    time::{Instant, timeout},
};

type Ptr = *mut c_void;
// Bind only the OpenSSL 3 ABI. No link-time dependency on libssl, and
// platforms with no compatible library continue using the TLS tunnel.
macro_rules! api {
    ($ssl:ident,$crypto:ident;$($lib:ident.$name:ident($($arg:ty),*) -> $ret:ty;)*)=>{
        #[allow(non_snake_case)]
        struct Api{
            _libs:[Library;2],
            $($name:unsafe extern "C" fn($($arg),*)->$ret,)*
        }
        impl Api{
            fn load($ssl:Library,$crypto:Library)->Result<Self>{
                // SAFETY: signatures correspond to ssl.h, bio.h and err.h.
                // Both libraries live for the lifetime of the function table.
                unsafe{Ok(Self{$($name:*$lib.get(stringify!($name).as_bytes())?,)*_libs:[$ssl,$crypto]})}
            }
        }
    }
}
api! {ssl,crypto;
    ssl.DTLS_client_method()->Ptr;
    ssl.SSL_CTX_new(Ptr)->Ptr;
    ssl.SSL_CTX_free(Ptr)->();
    ssl.SSL_new(Ptr)->Ptr;
    ssl.SSL_free(Ptr)->();
    ssl.SSL_set_options(Ptr,u64)->u64;
    ssl.SSL_ctrl(Ptr,c_int,c_long,Ptr)->c_long;
    ssl.SSL_SESSION_new()->Ptr;
    ssl.SSL_SESSION_free(Ptr)->();
    ssl.SSL_SESSION_set_protocol_version(Ptr,c_int)->c_int;
    ssl.SSL_SESSION_set1_id(Ptr,*const u8,u32)->c_int;
    ssl.SSL_SESSION_set1_master_key(Ptr,*const u8,usize)->c_int;
    ssl.SSL_CIPHER_find(Ptr,*const u8)->Ptr;
    ssl.SSL_SESSION_set_cipher(Ptr,Ptr)->c_int;
    ssl.SSL_set_session(Ptr,Ptr)->c_int;
    ssl.SSL_set_bio(Ptr,Ptr,Ptr)->();
    ssl.SSL_connect(Ptr)->c_int;
    ssl.SSL_session_reused(Ptr)->c_int;
    ssl.SSL_get_error(Ptr,c_int)->c_int;
    ssl.SSL_write(Ptr,*const u8,c_int)->c_int;
    ssl.SSL_read(Ptr,*mut u8,c_int)->c_int;
    crypto.BIO_new_dgram(c_int,c_int)->Ptr;
    crypto.BIO_ctrl(Ptr,c_int,c_long,Ptr)->c_long;
    crypto.ERR_clear_error()->();
}
fn openssl() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        #[cfg(target_os = "macos")]
        let paths = [
            "/opt/homebrew/opt/openssl@3/lib",
            "/usr/local/opt/openssl@3/lib",
        ]
        .map(|dir| {
            (
                format!("{dir}/libssl.3.dylib"),
                format!("{dir}/libcrypto.3.dylib"),
            )
        });
        #[cfg(all(unix, not(target_os = "macos")))]
        let paths = [("libssl.so.3", "libcrypto.so.3")];
        #[cfg(windows)]
        let paths = {
            let exe = std::env::current_exe().ok()?;
            let dir = exe.parent()?;
            [(
                dir.join("libssl-3-x64.dll"),
                dir.join("libcrypto-3-x64.dll"),
            )]
        };
        paths.into_iter().find_map(|(ssl, crypto)| {
            // SAFETY: fixed platform library names, never gateway input.
            unsafe {
                let crypto = Library::new(crypto).ok()?;
                Api::load(Library::new(ssl).ok()?, crypto).ok()
            }
        })
    })
    .as_ref()
}
pub fn offer(secret: &[u8; 48]) -> String {
    if openssl().is_none() {
        return String::new();
    }
    format!(
        "X-DTLS-Master-Secret: {}\r\nX-DTLS-CipherSuite: OC-DTLS1_2-AES256-GCM:OC-DTLS1_2-AES128-GCM\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-GCM-SHA256\r\n",
        hex::encode_upper(secret)
    )
}
struct Ssl(&'static Api, Ptr);
// SAFETY: SSL is exclusively owned by one task. OpenSSL 3 supports moving
// sessions between threads, but never concurrent access to the same SSL.
unsafe impl Send for Ssl {}
impl Drop for Ssl {
    fn drop(&mut self) {
        // SAFETY: unique reference from SSL_new, including its non-owning BIO.
        unsafe { (self.0.SSL_free)(self.1) }
    }
}
impl Ssl {
    fn create(socket: &UdpSocket, id: [u8; 32], secret: [u8; 48], cipher: u16) -> Result<Self> {
        let a = openssl().context("OpenSSL 3 unavailable")?;
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        #[cfg(windows)]
        let fd = std::os::windows::io::AsRawSocket::as_raw_socket(socket) as c_int;
        let peer = socket2::SockAddr::from(socket.peer_addr()?);
        const DTLS12: c_int = 0xfefd;
        // SAFETY: each allocation is checked. SSL_new and SSL_set_session
        // retain references. SSL_set_bio takes ownership of this single BIO.
        // BIO_NOCLOSE leaves the connected socket owned by Tokio.
        unsafe {
            let ctx = (a.SSL_CTX_new)((a.DTLS_client_method)());
            ensure!(!ctx.is_null(), "DTLS context");
            let ssl = (a.SSL_new)(ctx);
            (a.SSL_CTX_free)(ctx);
            ensure!(!ssl.is_null(), "DTLS allocation");
            let owner = Self(a, ssl);
            // NO_EXTENDED_MASTER_SECRET | NO_QUERY_MTU | NO_TICKET | NO_RENEGOTIATION
            (a.SSL_set_options)(ssl, 1 | (1 << 12) | (1 << 14) | (1 << 30));
            ensure!(
                (a.SSL_ctrl)(ssl, 123, DTLS12 as c_long, null_mut()) == 1
                    && (a.SSL_ctrl)(ssl, 124, DTLS12 as c_long, null_mut()) == 1,
                "DTLS version"
            );
            (a.SSL_ctrl)(ssl, 17, 1500, null_mut());
            let suite = (a.SSL_CIPHER_find)(ssl, cipher.to_be_bytes().as_ptr());
            ensure!(!suite.is_null(), "DTLS cipher");
            let session = (a.SSL_SESSION_new)();
            ensure!(!session.is_null(), "DTLS session");
            let ok = (a.SSL_SESSION_set_protocol_version)(session, DTLS12) == 1
                && (a.SSL_SESSION_set_cipher)(session, suite) == 1
                && (a.SSL_SESSION_set1_id)(session, id.as_ptr(), 32) == 1
                && (a.SSL_SESSION_set1_master_key)(session, secret.as_ptr(), 48) == 1
                && (a.SSL_set_session)(ssl, session) == 1;
            (a.SSL_SESSION_free)(session);
            ensure!(ok, "DTLS session setup");
            let bio = (a.BIO_new_dgram)(fd, 0);
            ensure!(!bio.is_null(), "DTLS datagram BIO");
            (a.SSL_set_bio)(ssl, bio, bio);
            ensure!(
                (a.BIO_ctrl)(bio, 32, 0, peer.as_ptr().cast_mut().cast()) > 0,
                "DTLS peer"
            );
            Ok(owner)
        }
    }
    fn call(&mut self, op: impl FnOnce(&Api, Ptr) -> c_int) -> io::Result<usize> {
        // SAFETY: no await or intervening OpenSSL calls between the operation
        // and SSL_get_error on this thread.
        unsafe {
            (self.0.ERR_clear_error)();
            let n = op(self.0, self.1);
            if n > 0 {
                Ok(n as usize)
            } else if (self.0.SSL_get_error)(self.1, n) == 2 {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(io::Error::other("DTLS transport failed"))
            }
        }
    }
}
pub struct Channel {
    ssl: Ssl,
    socket: UdpSocket,
    pub mtu: usize,
    dpd: Duration,
    keep: Duration,
    last_rx: Instant,
    last_tx: Instant,
    last_probe: Instant,
}
impl Channel {
    pub async fn negotiate(
        mut peer: SocketAddr,
        secret: [u8; 48],
        headers: HashMap<String, String>,
        mtu: usize,
    ) -> Option<Self> {
        let get = |k: &str| headers.get(k).map(String::as_str);
        let id = hex::decode(get("session-id")?).ok()?.try_into().ok()?;
        let secret = match get("master-secret") {
            Some(v) => hex::decode(v).ok()?.try_into().ok()?,
            None => secret,
        };
        let cipher = match get("ciphersuite")? {
            "AES128-GCM-SHA256" | "OC-DTLS1_2-AES128-GCM" => 0x009c,
            "AES256-GCM-SHA384" | "OC-DTLS1_2-AES256-GCM" => 0x009d,
            "ECDHE-RSA-AES128-GCM-SHA256" => 0xc02f,
            "ECDHE-RSA-AES256-GCM-SHA384" => 0xc030,
            _ => return None,
        };
        if let Some(v) = get("port") {
            peer.set_port(v.parse().ok()?)
        }
        if peer.port() == 0 || get("content-encoding").is_some() {
            return None;
        }
        let mtu = match get("mtu") {
            Some(s) => s.parse::<usize>().ok()?.min(mtu),
            None => mtu,
        }
        .min(16383);
        if mtu < 576 {
            return None;
        }
        let seconds = |key, default| {
            Duration::from_secs(
                get(key)
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v > 0)
                    .unwrap_or(default)
                    .min(3600),
            )
        };
        let socket = UdpSocket::bind(if peer.ip().is_loopback() {
            if peer.is_ipv4() {
                "127.0.0.1:0"
            } else {
                "[::1]:0"
            }
        } else if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await
        .ok()?;
        socket.connect(peer).await.ok()?;
        let mut ssl = Ssl::create(&socket, id, secret, cipher).ok()?;
        timeout(Duration::from_millis(1200), async {
            loop {
                // SAFETY: ssl is a live, exclusively borrowed client object.
                match ssl.call(|a, s| unsafe { (a.SSL_connect)(s) }) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(8)).await
                    }
                    _ => return None,
                }
            }
            // SAFETY: only a successfully resumed session is authenticated.
            (unsafe { (ssl.0.SSL_session_reused)(ssl.1) } == 1).then_some(())
        })
        .await
        .ok()??;
        Some(Self {
            ssl,
            socket,
            mtu,
            dpd: seconds("dpd", 15),
            keep: seconds("keepalive", 30),
            last_rx: Instant::now(),
            last_tx: Instant::now(),
            last_probe: Instant::now(),
        })
    }
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        // SAFETY: bytes are live for the call and bounded by the data MTU.
        let n = self
            .ssl
            .call(|a, s| unsafe { (a.SSL_write)(s, bytes.as_ptr(), bytes.len() as c_int) })?;
        ensure!(n == bytes.len(), "short DTLS write");
        self.last_tx = Instant::now();
        Ok(())
    }
    pub fn send(&mut self, packet: &[u8]) -> Result<()> {
        let mut data = Vec::with_capacity(packet.len() + 1);
        data.push(0);
        data.extend_from_slice(packet);
        self.write(&data)
    }
    pub async fn receive(&mut self, bytes: &mut [u8]) -> Result<usize> {
        loop {
            let due = (self.last_tx + self.keep)
                .min(self.last_rx + self.dpd * 3)
                .min(self.last_probe.max(self.last_rx) + self.dpd);
            let read = || {
                // SAFETY: the buffer covers the supplied capacity for SSL_read.
                self.ssl.call(|a, s| unsafe {
                    (a.SSL_read)(s, bytes.as_mut_ptr(), bytes.len() as c_int)
                })
            };
            tokio::select! {
                result=self.socket.async_io(Interest::READABLE,read)=>{
                    let n=result?;
                    self.last_rx=Instant::now();
                    match bytes[0]{
                        0 if n>1 && n<=self.mtu+1=>return Ok(n),
                        3=>self.write(&[4])?,
                        4|7=>(),
                        _=>anyhow::bail!("unexpected DTLS packet")
                    }
                }
                _=tokio::time::sleep_until(due)=>{
                    ensure!(self.last_rx.elapsed()<self.dpd*3,"DTLS peer unresponsive");
                    if self.last_rx.elapsed()>=self.dpd{
                        self.write(&[3])?;
                        self.last_probe=Instant::now();
                    }else{self.write(&[7])?;}
                }
            }
        }
    }
}
