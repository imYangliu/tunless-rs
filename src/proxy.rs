use crate::{
    config::{address, host},
    session::Runtime,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
const WAIT: Duration = Duration::from_secs(60);
async fn target(s: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    let name = match s.read_u8().await? {
        1 => IpAddr::from(s.read_u32().await?.to_be_bytes()).to_string(),
        4 => IpAddr::from(s.read_u128().await?.to_be_bytes()).to_string(),
        3 => {
            let mut d = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8(d)?
        }
        _ => bail!("invalid SOCKS address"),
    };
    host(&name)?;
    Ok((name, s.read_u16().await?))
}
fn encode(a: SocketAddr, mut b: Vec<u8>) -> Vec<u8> {
    match a.ip() {
        IpAddr::V4(v) => {
            b.push(1);
            b.extend(v.octets())
        }
        IpAddr::V6(v) => {
            b.push(4);
            b.extend(v.octets())
        }
    }
    b.extend(a.port().to_be_bytes());
    b
}
async fn udp(rt: Arc<Runtime>, via: String, mut ctrl: TcpStream, port: u16) -> Result<()> {
    let ip = ctrl.peer_addr()?.ip();
    let sock = Arc::new(UdpSocket::bind(SocketAddr::new(ctrl.local_addr()?.ip(), 0)).await?);
    ctrl.write_all(&encode(sock.local_addr()?, vec![5, 0, 0]))
        .await?;
    let mut client = None;
    let mut flows =
        std::collections::HashMap::<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>>::new();
    let mut buf = vec![0; 65535];
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        let (n, peer) = tokio::select! {_=ctrl.read_u8()=>break, v=sock.recv_from(&mut buf)=>v?,Some(_)=jobs.join_next()=>continue};
        if peer.ip() != ip
            || port != 0 && port != peer.port()
            || client.is_some_and(|p| p != peer)
            || n < 4
            || buf[..3] != [0, 0, 0]
        {
            continue;
        }
        let mut data = &buf[3..n];
        let Ok((name, p)) = target(&mut data).await else {
            continue;
        };
        if p == 0 || data.is_empty() {
            continue;
        }
        client = Some(peer);
        flows.retain(|_, tx| !tx.is_closed());
        let key = (name.clone(), p);
        if let Some(tx) = flows.get(&key) {
            let _ = tx.try_send(data.to_vec());
            continue;
        }
        if jobs.len() >= 64 {
            continue;
        }
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tx.try_send(data.to_vec())?;
        flows.insert(key, tx);
        let (sock, rt, via) = (sock.clone(), rt.clone(), via.clone());
        jobs.spawn(async move {
            if let Ok(Ok(flow)) = timeout(Duration::from_secs(15), rt.udp(&via, &name, p)).await {
                let header = encode(flow.addr, vec![0, 0, 0]);
                let _ = flow.relay(rx, &sock, peer, header).await;
            }
        });
    }
    Ok(())
}
async fn socks(s: &mut TcpStream) -> Result<(u8, String, u16)> {
    let mut methods = vec![0; s.read_u8().await? as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        bail!("SOCKS authentication unavailable")
    }
    s.write_all(&[5, 0]).await?;
    ensure!(s.read_u8().await? == 5, "invalid SOCKS version");
    let cmd = s.read_u8().await?;
    ensure!(s.read_u8().await? == 0, "invalid SOCKS request");
    let (h, p) = target(s).await?;
    Ok((cmd, h, p))
}
async fn http(s: &mut TcpStream, first: u8) -> Result<(String, u16, Vec<u8>)> {
    let mut buf = vec![first];
    while !buf.ends_with(b"\r\n\r\n") {
        ensure!(buf.len() < 65536, "header too large");
        buf.push(s.read_u8().await?);
    }
    let mut hs = [httparse::EMPTY_HEADER; 128];
    let mut r = httparse::Request::new(&mut hs);
    ensure!(r.parse(&buf)?.is_complete(), "truncated header");
    let method = r.method.context("method")?;
    let uri = r.path.context("URL")?;
    if method == "CONNECT" {
        let (h, p) = address(uri)?;
        return Ok((h, p, vec![]));
    }
    let url = url::Url::parse(uri)?;
    ensure!(
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "only HTTP URLs allowed"
    );
    let h = url
        .host_str()
        .context("missing host")?
        .trim_matches(['[', ']'])
        .to_string();
    let p = url.port_or_known_default().context("port")?;
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        &url[url::Position::BeforePath..],
        &url[url::Position::BeforeHost..url::Position::AfterPort]
    )
    .into_bytes();
    let mut length = false;
    let mut chunked = false;
    for header in r.headers {
        match header.name.to_ascii_lowercase().as_str() {
            "connection" | "proxy-connection" | "proxy-authorization" | "keep-alive" | "host" => {
                continue;
            }
            "transfer-encoding" => {
                ensure!(
                    !length && !chunked && header.value.eq_ignore_ascii_case(b"chunked"),
                    "invalid HTTP encoding"
                );
                chunked = true;
            }
            "upgrade" => bail!("unsupported HTTP framing"),
            "content-length" => {
                ensure!(
                    !length && !chunked && header.value.iter().all(u8::is_ascii_digit),
                    "invalid HTTP length"
                );
                length = true;
                std::str::from_utf8(header.value)?.parse::<u64>()?;
            }
            _ => (),
        }
        out.extend(header.name.as_bytes());
        out.extend(b": ");
        out.extend(header.value);
        out.extend(b"\r\n");
    }
    out.extend(b"\r\n");
    Ok((h, p, out))
}
pub async fn mixed(rt: Arc<Runtime>, via: String, mut s: TcpStream) -> Result<()> {
    s.set_nodelay(true)?;
    let first = timeout(WAIT, s.read_u8()).await??;
    let (h, p, header) = if first == 5 {
        let (cmd, h, p) = timeout(WAIT, socks(&mut s)).await??;
        if cmd == 3 {
            return udp(rt, via, s, p).await;
        }
        if cmd != 1 {
            s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bail!("unsupported SOCKS command")
        }
        (h, p, vec![])
    } else {
        match timeout(WAIT, http(&mut s, first)).await? {
            Ok(r) => r,
            Err(e) => {
                s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await?;
                return Err(e);
            }
        }
    };
    let Ok(Ok(mut remote)) = timeout(WAIT, rt.connect(&via, &h, p)).await else {
        s.write_all(if first == 5 {
            &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
        } else {
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 22\r\n\r\nVPN connection failed\n"
        })
        .await?;
        return Ok(());
    };
    if first == 5 {
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?
    } else if header.is_empty() {
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?
    } else {
        remote.stream.write_all(&header).await?;
    }
    remote.relay(s).await
}
