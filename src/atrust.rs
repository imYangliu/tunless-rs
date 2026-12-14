use crate::tunnel::Tunnel;
use crate::{
    auth::{Store, tls},
    config::*,
    session::Stream,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use reqwest::cookie::{CookieStore, Jar};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::IpAddr};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use url::Url;

const PARAMS: &str = "clientType=SDPClient&lang=en-US&platform=Linux";
const CFG: &str = "/passport/v1/public/authConfig";
pub struct Client {
    tunnels: Mutex<HashMap<String, Arc<Tunnel>>>,
    dns: Vec<IpAddr>,
    profile: Profile,
    device: String,
    resource: Value,
    key: [u8; 32],
    username: String,
    sid: String,
    connection: String,
    pub closed: CancellationToken,
    _refresh: tokio_util::task::AbortOnDropHandle<()>,
}
fn text(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .context("missing aTrust field")
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn matches_host(pattern: &str, h: &str) -> bool {
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        if let Ok(cidr) = pattern.parse::<ipnet::Ipv4Net>() {
            return cidr.contains(&ip);
        }
        if let Some((a, b)) = pattern.split_once('-')
            && let (Ok(a), Ok(b)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>())
        {
            return (a..=b).contains(&ip);
        }
    }
    pattern.eq_ignore_ascii_case(h)
        || pattern.strip_prefix("*.").is_some_and(|s| {
            h.to_ascii_lowercase()
                .ends_with(&format!(".{}", s.to_ascii_lowercase()))
        })
}
fn matches_port(rule: &str, p: u16) -> bool {
    let (a, b) = rule.split_once('-').unwrap_or((rule, rule));
    matches!((a.parse::<u16>(),b.parse::<u16>()),(Ok(a),Ok(b)) if (a..=b).contains(&p))
}
async fn response(req: reqwest::RequestBuilder) -> Result<Value> {
    let r = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("aTrust request failed"))?;
    ensure!(r.status().is_success(), "aTrust login required");
    let obj = r
        .json::<Value>()
        .await
        .map_err(|_| anyhow::anyhow!("unexpected aTrust response"))?;
    ensure!(
        obj["code"] == 0,
        "aTrust login or additional verification required"
    );
    Ok(obj["data"].clone())
}
// Public wire constant and derivation from third_party/zju-connect/client/atrust/auth.
fn report_signature(cfg: &Value, path: &str, body: &[u8]) -> Result<String> {
    const SALT: &str = "3uW5IEy8KwDaOMK8uw1TmNr50U3aK1Qdu8b6vopXxGstzan3AJXxVNR6piuKi5Nq";
    let data = &cfg["antiMITMAttackData"];
    let field = |k: &str| data[k].as_str().unwrap_or_default();
    let first = Sha256::digest(format!(
        "{}{}{SALT}",
        field("devicePubKeyMod"),
        field("devicePubKeyExp")
    ));
    let second = Sha256::digest(format!(
        "{}{}",
        hex::encode_upper(first),
        field("challenge")
    ));
    let mut key = [0; 32];
    for i in 0..32 {
        key[i] = first[i] ^ second[i]
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)?;
    mac.update(path.as_bytes());
    mac.update(body);
    Ok(hex::encode_upper(mac.finalize().into_bytes()))
}
fn snapshot(jar: &Jar, u: &Url, device: &str, store: Option<&Store>) -> Result<String> {
    let authority = &u[url::Position::BeforeHost..url::Position::AfterPort];
    let mut cookies = vec![];
    let mut sid = String::new();
    for entry in jar
        .cookies(u)
        .context("missing session cookie")?
        .to_str()?
        .split("; ")
    {
        if let Some((k, v)) = entry.split_once('=') {
            if k == "sid" {
                sid = v.to_owned();
            }
            cookies.push(json!({"name":k,"value":v,"host":authority,"scheme":"https"}))
        }
    }
    ensure!(!sid.is_empty(), "aTrust login required");
    if let Some(s) = store {
        s.store(json!({"cookies":cookies,"device_id":device}))?;
    }
    Ok(sid)
}
impl Client {
    pub async fn start(name: &str, p: &Profile, password: &str, fresh: bool) -> Result<Self> {
        let u = gateway(&p.server)?;
        ensure!(u.path() == "/", "expected aTrust HTTPS origin");
        let authority = &u[url::Position::BeforeHost..url::Position::AfterPort];
        let store = Store::open(name, p)?;
        let jar = Arc::new(Jar::default());
        let mut device = hex::encode(rand::random::<[u8; 16]>());
        if !fresh
            && let Some(s) = &store
            && !s.data.is_null()
        {
            device = text(&s.data["device_id"])?.into();
            for cookie in list(&s.data["cookies"]) {
                ensure!(
                    cookie["host"] == authority && cookie["scheme"] == "https",
                    "wrong gateway for stored state"
                );
                jar.add_cookie_str(
                    &format!(
                        "{}={}; Path=/; Secure",
                        text(&cookie["name"])?,
                        text(&cookie["value"])?
                    ),
                    &u,
                );
            }
        }
        let c = crate::auth::http_builder(p.insecure)?
            .cookie_provider(jar.clone())
            .timeout(Duration::from_secs(20))
            .build()?;
        let request = |path: &str| format!("{}{}?{PARAMS}", u.origin().ascii_serialization(), path);
        let config = || response(c.get(format!("{}&needTicket=1", request(CFG))));
        let mut cfg = config().await?;
        let csrf = |v: &Value| {
            v["csrfToken"]
                .as_str()
                .or(v["security"]["csrfToken"].as_str())
                .unwrap_or("")
                .to_owned()
        };
        if cfg["isLogin"] != 1 {
            if let Some(options) = cfg["authServerInfoList"].as_array() {
                ensure!(options.iter().any(|m|m["authType"]==p.auth_type&&m["loginDomain"]==p.login_domain),"authentication method unavailable");
            }
            let step = match p.auth_type.as_str() {
                "auth/cas" => {
                    ensure!(!password.is_empty(), "CAS login required");
                    let url = Url::parse(password).context("invalid browser callback")?;
                    crate::browser::validate(&u, &url, &p.login_domain, true)?;
                    let r = c
                        .get(url)
                        .header("x-csrf-token", csrf(&cfg))
                        .send()
                        .await
                        .map_err(|_| anyhow::anyhow!("CAS request failed"))?;
                    ensure!(r.status() == 302, "CAS authentication rejected");
                    let to = u.join(
                        r.headers()
                            .get("location")
                            .context("CAS redirect missing")?
                            .to_str()?,
                    )?;
                    ensure!(
                        to.origin() == u.origin()
                            && to.path() == "/portal/shortcut.html"
                            && to.username().is_empty()
                            && to.password().is_none()
                            && to.fragment().is_none(),
                        "invalid CAS redirect"
                    );
                    let mut q = to.query_pairs().filter(|(k, _)| k == "data");
                    let data = q.next().context("missing CAS data")?.1;
                    ensure!(q.next().is_none(), "duplicate CAS data");
                    let step = serde_json::from_str::<Value>(&data).context("invalid CAS data")?;
                    cfg = response(c.get(format!("{}&mod=1", request(CFG)))).await?;
                    step
                }
                "auth/psw" | "" => {
                    let pass = if password.is_empty() {
                        std::env::var(&p.password_env).unwrap_or_default()
                    } else {
                        password.into()
                    };
                    ensure!(!pass.is_empty(), "aTrust login required");
                    let n = rsa::BigUint::parse_bytes(text(&cfg["pubKey"])?.as_bytes(), 16)
                        .context("invalid RSA key")?;
                    let e = text(&cfg["pubKeyExp"])?.parse::<u32>()?;
                    let public = rsa::RsaPublicKey::new(n, e.into())?;
                    let msg = format!("{}_{}", pass, text(&cfg["antiReplayRand"])?);
                    let encrypted = public.encrypt(
                        &mut rsa::rand_core::OsRng,
                        rsa::Pkcs1v15Encrypt,
                        msg.as_bytes(),
                    )?;
                    let env = STANDARD.encode(json!({"deviceId":device}).to_string());
                    response(c.post(request("/passport/v1/auth/psw")).header("x-csrf-token",csrf(&cfg)).header("x-sdp-env",env).json(&json!({"username":format!("{}@{}",p.username,p.login_domain),"password":hex::encode(encrypted),"rememberPwd":"0"}))).await?
                }
                _ => bail!("unsupported aTrust login method"),
            };
            let ticket = text(&step["ticket"])?;
            let report = format!("/controller/v1/public/reportEnv?{PARAMS}");
            let body = serde_json::to_vec(
                &json!({"ticket":ticket,"deviceId":device,"env":{"endpoint":{"device_id":device,"device":{"type":"browser"},"mac_addresses":[]}}}),
            )?;
            let sig = report_signature(&cfg, &report, &body)?;
            response(
                c.post(u.join(&report)?)
                    .header("x-csrf-token", csrf(&cfg))
                    .header("content-type", "application/json")
                    .header("X-Request-Sig", sig)
                    .body(body),
            )
            .await?;
            let mut next = step["nextService"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("auth/authCheck")
                .to_owned();
            for _ in 0..8 {
                if next.is_empty() {
                    break;
                }
                ensure!(
                    matches!(next.as_str(), "auth/authCheck" | "auth/accessCheck"),
                    "additional gateway verification required"
                );
                let data = response(
                    c.get(request(&format!("/passport/v1/{next}")))
                        .header("x-csrf-token", csrf(&cfg)),
                )
                .await?;
                next = data["nextService"].as_str().unwrap_or_default().to_owned();
            }
            ensure!(next.is_empty(), "too many authentication steps");
            cfg = config().await?;
            ensure!(cfg["isLogin"] == 1, "additional authentication required");
        }
        let info = response(
            c.get(request("/passport/v1/user/onlineInfo"))
                .header("x-csrf-token", csrf(&cfg)),
        )
        .await?;
        let username = text(&info["username"])?.to_owned();
        let res=response(c.post(request("/controller/v1/user/clientResource")).header("x-csrf-token",csrf(&cfg)).json(&json!({"resourceType":{"appList":{},"sdpPolicy":{},"featureCenter":{},"favoriteAppList":{},"uemSpace":{"params":{"action":"login"}}}}))).await?;
        let resource = res["appList"]["data"].clone();
        ensure!(resource["appInfo"].is_array(), "no aTrust resources");
        let sid = snapshot(&jar, &u, &device, store.as_ref())?;
        let closed = CancellationToken::new();
        let refresh = request(CFG);
        let token = closed.clone();
        let last = sid.clone();
        let id = device.clone();
        let _refresh = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let _guard = token.clone().drop_guard();
            loop {
                tokio::select! {_=token.cancelled()=>return,_=tokio::time::sleep(Duration::from_secs(300))=>()}
                let Ok(info) = response(c.get(&refresh)).await else {
                    return;
                };
                if info["isLogin"] != 1 || token.is_cancelled() {
                    return;
                }
                // A rotated SID requires new tunnel authorization.
                if !snapshot(&jar, &u, &id, store.as_ref()).is_ok_and(|s| s == last) {
                    return;
                }
            }
        }));
        let connection = format!(
            "{:X}-{}",
            md5::Md5::digest(&device),
            chrono::Utc::now().timestamp_micros()
        );
        let opt = &res["sdpPolicy"]["data"]["clientOption"];
        let mut dns = vec![];
        for k in ["dnsOptionV2", "dnsOption"] {
            for f in ["firstDNS", "secondDNS"] {
                if let Some(ip) = opt[k][f].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                    dns.push(IpAddr::V4(ip))
                }
            }
            if !dns.is_empty() {
                break;
            }
        }
        let mut profile = p.clone();
        if profile.tunnel_certificate_file == "auto" {
            let mut auto = p.clone();
            auto.auth_state_file = "auto".into();
            profile.tunnel_certificate_file = format!(
                "{}.certificates.pem",
                auto.state_path(name).unwrap().display()
            );
        }
        Ok(Self {
            tunnels: Mutex::default(),
            dns,
            profile,
            device,
            resource,
            key: rand::random(),
            username,
            sid,
            connection,
            closed,
            _refresh,
        })
    }
    fn find(&self, h: &str, p: u16) -> Result<(&Value, &Value)> {
        for group in list(&self.resource["appInfo"]) {
            for app in list(&group["apps"]) {
                if app["accessModel"] != "L3VPN" || app["enableTCPPrefL3"] == true {
                    continue;
                }
                for a in list(&app["addressList"]) {
                    if (a["protocol"] == "tcp" || a["protocol"] == "all")
                        && matches_port(text(&a["port"])?, p)
                        && matches_host(text(&a["host"])?, h)
                    {
                        return Ok((app, a));
                    }
                }
            }
        }
        bail!("no matching aTrust TCP resource")
    }
    pub fn endpoints(&self, gid: Option<&str>) -> Result<Vec<(String, u16)>> {
        let groups = &self.resource["config"]["nodeGroupConf"];
        let mut result = vec![];
        for group in list(&groups["nodeGroupList"]) {
            if gid.is_some_and(|id| group["id"] != id) {
                continue;
            }
            for node in list(&group["addressInfo"]) {
                if !matches!(
                    node["type"]
                        .as_str()
                        .unwrap_or_default()
                        .to_lowercase()
                        .as_str(),
                    "lan" | "wan"
                ) {
                    continue;
                }
                let addr = text(&node["address"])?;
                let host = if addr == "{{sdpcHost}}" {
                    gateway(&self.profile.server)?
                        .host_str()
                        .unwrap()
                        .to_owned()
                } else {
                    addr.into()
                };
                let (host, port) = if host.contains(':') {
                    address(&host)?
                } else {
                    (host, 441)
                };
                crate::config::host(&host)?;
                if !result.contains(&(host.clone(), port)) {
                    result.push((host, port));
                }
                ensure!(result.len() <= 64, "too many tunnel nodes");
            }
        }
        ensure!(!result.is_empty(), "no published tunnel endpoints");
        Ok(result)
    }
    async fn node(&self, gid: &str) -> Result<crate::auth::Tls> {
        let mut chosen = None;
        for (host, port) in self.endpoints(Some(gid))? {
            if let Ok(Ok(s)) =
                tokio::time::timeout(Duration::from_secs(5), tls(&self.profile, &host, port)).await
            {
                chosen = Some(s);
                break;
            }
        }

        chosen.context("no reachable aTrust tunnel node")
    }
    fn group<'a>(&'a self, app: &'a Value) -> Result<&'a str> {
        text(&app["nodeGroupId"])
            .or_else(|_| text(&app["nodeGroupID"]))
            .or_else(|_| text(&self.resource["config"]["nodeGroupConf"]["majorNodeGroup"]["id"]))
    }
    async fn network(&self, group: &str) -> Result<Arc<Tunnel>> {
        let mut tunnels = self.tunnels.lock().await;
        if let Some(s) = tunnels.get(group)
            && !s.closed.is_cancelled()
        {
            return Ok(s.clone());
        }
        let mut io = self.node(group).await?;
        let vip = crate::l3::handshake(&mut io, &self.sid).await?;
        let policy = Policy {
            sid: self.sid.clone(),
            connection: self.connection.clone(),
            device: self.device.clone(),
            key: self.key,
            group: group.into(),
            resource: self.resource.clone(),
        };
        let t = Arc::new(Tunnel::l3(IpAddr::V4(vip), self.dns.clone(), io, policy)?);
        tunnels.insert(group.into(), t.clone());
        Ok(t)
    }
    pub async fn packet(&self, h: &str, p: u16, proto: u8) -> Result<(Arc<Tunnel>, IpAddr)> {
        let mut ips: Vec<IpAddr> = h
            .parse::<Ipv4Addr>()
            .ok()
            .map(IpAddr::V4)
            .into_iter()
            .collect();
        if ips.is_empty() {
            for app in apps(&self.resource) {
                for a in list(&app["addressList"]) {
                    if matches_host(a["host"].as_str().unwrap_or_default(), h) {
                        ips.extend(
                            list(&a["ip"]).iter().filter_map(|ip| {
                                ip.as_str()?.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
                            }),
                        )
                    }
                }
            }
        }
        if ips.is_empty() {
            let major = self.group(&Value::Null)?.to_owned();
            ensure!(!self.dns.is_empty(), "VPN DNS unavailable");
            ips = self.network(&major).await?.resolve(h).await?;
        }
        for ip in ips {
            if let Some(app) = allowed(&self.resource, ip, p, proto) {
                return Ok((self.network(self.group(app)?).await?, ip));
            }
        }
        bail!("no matching aTrust IP resource")
    }
    pub async fn dial(&self, h: &str, p: u16) -> Result<Stream> {
        let Ok((app, a)) = self.find(h, p) else {
            let (t, ip) = self.packet(h, p, 6).await?;
            return Ok(Box::new(t.dial(&ip.to_string(), p).await?));
        };
        let mut s = self.node(self.group(app)?).await?;
        let dest = format!("{h}:{p}");
        let ip = list(&a["ip"])
            .iter()
            .filter_map(|v| v.as_str()?.parse::<Ipv4Addr>().ok())
            .next()
            .or_else(|| h.parse().ok());
        let path = std::env::current_exe()?;
        let hash = hex::encode_upper(Sha256::digest(path.to_string_lossy().as_bytes()));
        let mut request = json!({"sid":self.sid,"appId":text(&app["id"])?,"url":format!("tcp://{dest}"),"deviceId":self.device,"connectionId":self.connection,"procHash":hash,"userName":self.username,"rcAppliedInfo":0,"lang":"en-US","destAddr":dest});
        if let Some(ip) = ip
            && h.parse::<Ipv4Addr>().is_err()
        {
            request["destIP"] = json!(ip)
        }
        request["env"] = json!({"application":{"runtime":{"process":{"name":"tunless","path":path,"platform":std::env::consts::OS}}}});
        request["xRequestSig"] = json!("");
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)?;
        mac.update(&serde_json::to_vec(&request)?);
        request["xRequestSig"] = json!(hex::encode_upper(mac.finalize().into_bytes()));
        let raw = serde_json::to_vec(&request)?;
        let mut b = vec![5, 1, 0x81, 0x53, 3];
        b.extend(u16::try_from(raw.len())?.to_be_bytes());
        b.extend(raw);
        b.extend([5, 1, 0]);
        if let Some(ip) = ip {
            b.push(1);
            b.extend(ip.octets())
        } else {
            b.extend([3, h.len().try_into()?]);
            b.extend(h.as_bytes())
        }
        b.extend(p.to_be_bytes());
        s.write_all(&b).await?;
        ensure!(
            s.read_u32().await? == 0x05815300,
            "unexpected tunnel handshake"
        );
        let mut reply = vec![0; s.read_u16().await? as usize];
        s.read_exact(&mut reply).await?;
        let r: Value = serde_json::from_slice(&reply)?;
        ensure!(r["code"] == 0, "aTrust TCP authorization denied");
        ensure!(s.read_u16().await? == 0x0500, "aTrust connection rejected");
        let _ = s.read_u8().await?;
        let len = match s.read_u8().await? {
            1 => 4,
            4 => 16,
            _ => bail!("invalid response"),
        };
        s.read_exact(&mut vec![0; len + 2]).await?;
        Ok(Box::new(s))
    }
}

pub struct Policy {
    pub sid: String,
    pub device: String,
    pub connection: String,
    pub key: [u8; 32],
    pub group: String,
    pub resource: Value,
}
fn apps(res: &Value) -> impl Iterator<Item = &Value> {
    list(&res["appInfo"])
        .iter()
        .flat_map(|g| list(&g["apps"]))
        .filter(|a| a["accessModel"] == "L3VPN")
}
pub fn allowed(res: &Value, ip: IpAddr, p: u16, proto: u8) -> Option<&Value> {
    let name = match proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        _ => return None,
    };
    apps(res).find(|app| {
        (proto != 6 || app["enableTCPPrefL3"] == true)
            && list(&app["addressList"]).iter().any(|a| {
                (a["protocol"] == name || a["protocol"] == "all")
                    && (proto == 1 || matches_port(a["port"].as_str().unwrap_or_default(), p))
                    && matches_host(a["host"].as_str().unwrap_or_default(), &ip.to_string())
            })
    })
}
