use crate::{
    atrust::{Policy, allowed},
    auth::Tls,
};
use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::mpsc::{self, Receiver, Sender},
};
async fn block(io: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut data = vec![0; io.read_u16().await? as usize];
    io.read_exact(&mut data).await?;
    Ok(data)
}
pub async fn handshake(io: &mut Tls, sid: &str) -> Result<Ipv4Addr> {
    let raw = serde_json::to_vec(&json!({"sid":sid}))?;
    let mut request = vec![5, 1, 0xd0, 0x53, 0];
    request.extend(u16::try_from(raw.len())?.to_be_bytes());
    request.extend(raw);
    request.extend([5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
    io.write_all(&request).await?;
    ensure!(
        io.read_u32().await? == 0x05d05300,
        "L3 authentication rejected"
    );
    let data = block(io).await?;
    ensure!(
        data.is_empty() || serde_json::from_slice::<Value>(&data)?["code"] == 0,
        crate::failure::Failure::LoginRequired
    );
    ensure!(
        io.read_u32().await? == 0x05000001,
        "expected aTrust IPv4 assignment"
    );
    let vip = Ipv4Addr::from(io.read_u32().await?);
    io.read_u16().await?;
    Ok(vip)
}
#[derive(Hash, Eq, PartialEq, Clone)]
struct Flow {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    dp: u16,
    proto: u8,
}
impl Flow {
    fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 20 || b[0] >> 4 != 4 {
            return None;
        }
        let offset = (b[0] & 15) as usize * 4;
        if offset < 20 || b.len() < offset + 4 {
            return None;
        }
        let proto = b[9];
        let port = |i: usize| {
            if proto == 1 {
                0
            } else {
                u16::from_be_bytes([b[offset + i], b[offset + i + 1]])
            }
        };
        Some(Self {
            src: Ipv4Addr::from(<[u8; 4]>::try_from(&b[12..16]).ok()?),
            dst: Ipv4Addr::from(<[u8; 4]>::try_from(&b[16..20]).ok()?),
            sp: port(0),
            dp: port(2),
            proto,
        })
    }
    fn authorize(&self, policy: &Policy, id: u64) -> Result<Vec<u8>> {
        let app = allowed(&policy.resource, self.dst.into(), self.dp, self.proto)
            .context("unpublished IP resource")?;
        let group = app["nodeGroupID"]
            .as_str()
            .or(app["nodeGroupId"].as_str())
            .or(policy.resource["config"]["nodeGroupConf"]["majorNodeGroup"]["id"].as_str());
        ensure!(
            group == Some(&policy.group),
            "resource assigned to another node group"
        );
        let proto = match self.proto {
            6 => "tcp",
            17 => "udp",
            1 => "icmp",
            _ => bail!("unsupported protocol"),
        };
        let path = std::env::current_exe()?;
        let hash = hex::encode_upper(Sha256::digest(path.to_string_lossy().as_bytes()));
        let mut req = json!({"sid":policy.sid,"appId":app["id"],"procHash":hash,"url":format!("{proto}:{}:{}",self.dst,self.dp),"deviceId":policy.device,"connectionId":policy.connection,"rcAppliedInfo":0,"lang":"en-US","env":{"application":{"runtime":{"process":{"name":"tunless","path":path,"fingerprint":hash,"platform":std::env::consts::OS}}}},"conntrackHash":id,"ip":{"atype":2048,"protocol":self.proto,"destAddr":self.dst,"destPort":self.dp,"srcAddr":self.src,"srcPort":self.sp},"xRequestSig":""});
        let mut mac = Hmac::<Sha256>::new_from_slice(&policy.key)?;
        mac.update(&serde_json::to_vec(&req)?);
        req["xRequestSig"] = json!(hex::encode_upper(mac.finalize().into_bytes()));
        let auth = serde_json::to_vec(&req)?;
        let mut b = vec![5, 0x13];
        b.extend(u16::try_from(auth.len())?.to_be_bytes());
        b.extend(auth);
        Ok(b)
    }
}
async fn read(
    mut s: impl AsyncRead + Unpin,
    tx: Sender<Vec<u8>>,
    events: Sender<(u8, Value)>,
) -> Result<()> {
    let mut buf = vec![];
    loop {
        ensure!(s.read_u8().await? == 5, "unexpected aTrust frame");
        match s.read_u8().await? {
            0x93 => {
                let status = s.read_u8().await?;
                let value = serde_json::from_slice(&block(&mut s).await?)?;
                events.send((status, value)).await?;
            }
            0x94 => {
                buf.extend(block(&mut s).await?);
                let mut off = 0;
                while buf.len() - off >= 20 {
                    let n = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
                    ensure!(buf[off] >> 4 == 4 && n >= 20, "invalid IPv4 payload");
                    if buf.len() - off < n {
                        break;
                    }
                    tx.send(buf[off..off + n].to_vec()).await?;
                    off += n;
                }
                buf.drain(..off);
            }
            0x95 => {
                block(&mut s).await?;
            }
            _ => bail!("aTrust transport changed"),
        }
    }
}
async fn data(io: &mut (impl AsyncWriteExt + Unpin), token: &[u8], pkt: &[u8]) -> Result<()> {
    let mut b = vec![5, 0x14, u8::try_from(token.len())?];
    b.extend(token);
    b.extend([0, 0, 1]);
    b.extend(u16::try_from(pkt.len())?.to_be_bytes());
    b.extend(pkt);
    io.write_all(&b).await?;
    Ok(())
}
pub async fn run(
    io: Tls,
    policy: Policy,
    mut rx: Receiver<Vec<u8>>,
    tx: Sender<Vec<u8>>,
) -> Result<()> {
    let (r, mut w) = tokio::io::split(io);
    let (events, mut replies) = mpsc::channel(32);
    let reader = read(r, tx, events);
    tokio::pin!(reader);
    let mut tokens = HashMap::<Flow, (Vec<u8>, Instant)>::new();
    let mut pending = HashMap::<Flow, (u64, Instant, Vec<Vec<u8>>)>::new();
    let mut beat = tokio::time::interval(Duration::from_secs(5));
    beat.tick().await;
    loop {
        tokio::select! {
        res=&mut reader=>return res,
        _=beat.tick()=>{
        tokens.retain(|_,(_,t)|t.elapsed().as_secs()<120);
        pending.retain(|_,(_,t,_)|t.elapsed().as_secs()<5);
        w.write_all(&[5,0x15,0,0]).await?;
        }
        Some((status,value))=replies.recv()=>{
        let Some(id)=value["data"]["conntrackHash"].as_u64()else{continue};
        let Some(flow)=pending.iter().find(|(_,v)|v.0==id).map(|(k,_)|k.clone())else{continue};
        let (_,_,queue)=pending.remove(&flow).unwrap();
        if status!=0||value["code"]!=0{continue}
        let token=value["data"]["connectToken"].as_str().context("no flow token")?.as_bytes();
        ensure!(!token.is_empty(),"empty flow token");
        for pkt in queue{data(&mut w,token,&pkt).await?;}
        tokens.insert(flow,(token.to_vec(),Instant::now()));
        }
        Some(pkt)=rx.recv()=>{
        let Some(flow)=Flow::parse(&pkt)else{continue};
        if let Some((token,t))=tokens.get_mut(&flow){*t=Instant::now();data(&mut w,token,&pkt).await?;}
        else if let Some((_,_,q))=pending.get_mut(&flow){if q.len()<16{q.push(pkt)}}
        else if pending.len()<256{
        let id=rand::random();
        if let Ok(auth)=flow.authorize(&policy,id){w.write_all(&auth).await?;pending.insert(flow,(id,Instant::now(),vec![pkt]));}
        }
        }
        }
    }
}
