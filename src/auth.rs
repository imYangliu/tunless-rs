use crate::config::*;
use crate::failure::Failure;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        self, ClientConfig, RootCertStore,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
    },
};
use url::Url;
pub type Tls = TlsStream<TcpStream>;

#[derive(Debug)]
enum Trust {
    Insecure,
    Approved(Vec<CertificateDer<'static>>),
}
fn certificate<'a>(
    der: &'a CertificateDer<'_>,
) -> Result<x509_parser::certificate::X509Certificate<'a>> {
    let (tail, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
    ensure!(tail.is_empty(), "invalid trailing certificate data");
    Ok(cert)
}
fn approved(p: &Profile) -> Result<(String, Trust)> {
    let mut pem = vec![];
    File::open(&p.tunnel_certificate_file)?
        .take(1048577)
        .read_to_end(&mut pem)?;
    ensure!(pem.len() <= 1048576, "oversized certificate file");
    let mut common = None::<std::collections::BTreeSet<String>>;
    let mut pins = vec![];
    let mut rest = std::str::from_utf8(&pem)?.trim();
    while !rest.is_empty() {
        ensure!(
            rest.starts_with("-----BEGIN CERTIFICATE-----"),
            "unexpected PEM type"
        );
        let marker = "-----END CERTIFICATE-----";
        let end = rest.find(marker).context("truncated PEM")? + marker.len();
        let pin = CertificateDer::from_pem_slice(&rest.as_bytes()[..end])?;
        let cert = certificate(&pin)?;
        let mut names = std::collections::BTreeSet::new();
        if let Some(san) = cert.subject_alternative_name()? {
            for n in &san.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(d) = n
                    && host(d).is_ok()
                {
                    names.insert(d.to_ascii_lowercase());
                }
            }
        }
        if let Some(c) = &mut common {
            c.retain(|d| names.contains(d))
        } else {
            common = Some(names)
        }
        pins.push(pin);
        rest = rest[end..].trim_start();
    }
    let names = common.context("empty certificate file")?;
    let name = if p.tunnel_server_name.is_empty() {
        ensure!(
            names.len() == 1,
            "configure tunnel_server_name for these certificates"
        );
        names.into_iter().next().unwrap()
    } else {
        p.tunnel_server_name.clone()
    };
    Ok((name, Trust::Approved(pins)))
}
// reqwest and Tunless both select ring. Keep the same provider for handshake signatures.
fn provider() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}
impl ServerCertVerifier for Trust {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Trust::Approved(pins) = self {
            let invalid = || rustls::Error::General("unapproved tunnel certificate".into());
            if !pins.iter().any(|pin| pin == leaf) {
                return Err(invalid());
            }
            let cert = certificate(leaf).map_err(|_| invalid())?;
            let time = x509_parser::time::ASN1Time::from_timestamp(now.as_secs() as i64)
                .map_err(|_| invalid())?;
            if !cert.validity().is_valid_at(time)
                || cert
                    .extended_key_usage()
                    .map_err(|_| invalid())?
                    .is_some_and(|u| !u.value.any && !u.value.server_auth)
                || cert
                    .key_usage()
                    .map_err(|_| invalid())?
                    .is_some_and(|u| !u.value.digital_signature())
            {
                return Err(invalid());
            }
            webpki::EndEntityCert::try_from(leaf)
                .and_then(|c| c.verify_is_valid_for_subject_name(name))
                .map_err(|_| invalid())?;
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        cert: &CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
fn extra_roots() -> Result<Vec<CertificateDer<'static>>> {
    let Some(path) = std::env::var_os("SSL_CERT_FILE") else {
        return Ok(vec![]);
    };
    let extra = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(
        !extra.is_empty(),
        "SSL_CERT_FILE contains no PEM certificates"
    );
    Ok(extra)
}
pub async fn tls(p: &Profile, server: &str, port: u16) -> Result<Tls> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots()? {
        roots.add(root)?;
    }
    let atrust = p.protocol == "atrust";

    let mut c = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut verified_name = None;
    if atrust && !p.tunnel_certificate_file.is_empty() {
        let (name, pins) = approved(p)?;
        verified_name = Some(name);
        c.dangerous().set_certificate_verifier(Arc::new(pins));
    } else if p.insecure {
        c.dangerous()
            .set_certificate_verifier(Arc::new(Trust::Insecure));
    }
    let host = server.trim_matches(['[', ']']);
    let s = TcpStream::connect((host, port)).await?;
    s.set_nodelay(true)?;
    let name = if atrust && !p.tunnel_server_name.is_empty() {
        &p.tunnel_server_name
    } else {
        host
    };
    Ok(TlsConnector::from(Arc::new(c))
        .connect(
            ServerName::try_from(verified_name.unwrap_or_else(|| name.to_string()))?,
            s,
        )
        .await?)
}
pub struct Store {
    path: PathBuf,
    binding: Value,
    _lock: File,
    pub data: Value,
}
impl Store {
    pub fn open(name: &str, p: &Profile) -> Result<Option<Self>> {
        let Some(path) = p.state_path(name) else {
            return Ok(None);
        };
        private_dir(path.parent().context("invalid state path")?)?;
        let _lock = lock(&PathBuf::from(format!("{}.lock", path.display())))?;
        let binding = json!({"protocol":p.protocol,"gateway":gateway(&p.server)?.as_str().trim_end_matches('/'),"username":p.username,"login_domain":p.login_domain,"auth_type":p.auth_type,"auth_group":p.auth_group});
        let mut data = Value::Null;
        if path.try_exists()? {
            let mut raw = vec![];
            private_file(&path, false)?
                .take(2097153)
                .read_to_end(&mut raw)?;
            ensure!(raw.len() <= 2097152, "oversized authentication state");
            #[cfg(windows)]
            let raw = crate::windows::protect(&raw, false)?;
            let v: Value = serde_json::from_slice(&raw)
                .map_err(|_| anyhow::anyhow!("invalid authentication state"))?;
            ensure!(
                v["version"] == 1 && v["binding"] == binding,
                "authentication identity mismatch"
            );
            data = v["data"].clone();
        }
        Ok(Some(Self {
            path,
            binding,
            _lock,
            data,
        }))
    }
    pub fn store(&self, data: Value) -> Result<()> {
        let bytes = serde_json::to_vec(
            &json!({"version":1,"saved_at":chrono::Utc::now().to_rfc3339(),"binding":self.binding,"data":data}),
        )?;
        ensure!(bytes.len() <= 2097152, "oversized authentication state");
        #[cfg(windows)]
        let bytes = crate::windows::protect(&bytes, true)?;
        save(&self.path, &bytes)
    }
    pub fn clear(self) -> Result<()> {
        if self.path.try_exists()? {
            std::fs::remove_file(self.path)?;
        }
        Ok(())
    }
}
pub fn http_builder(insecure: bool) -> Result<reqwest::ClientBuilder> {
    let mut client = reqwest::Client::builder();
    for root in extra_roots()? {
        client = client.add_root_certificate(reqwest::Certificate::from_der(&root)?);
    }
    Ok(client
        .https_only(true)
        .no_proxy()
        .danger_accept_invalid_certs(insecure)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(18)))
}
pub fn http(insecure: bool) -> Result<reqwest::Client> {
    Ok(http_builder(insecure)?.cookie_store(true).build()?)
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn envelope(kind: &str, body: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><config-auth client="vpn" type="{kind}" aggregate-auth-version="2"><version who="vpn">1.0</version><device-id>linux-64</device-id>{body}</config-auth>"#
    )
}
fn redirect(from: &Url, location: &str) -> Result<Url> {
    let next = from
        .join(location)
        .map_err(|_| anyhow::anyhow!("invalid gateway redirect"))?;
    ensure!(
        next.scheme() == "https"
            && next.host().is_some()
            && next.username().is_empty()
            && next.password().is_none()
            && next.fragment().is_none(),
        "unsafe gateway redirect"
    );
    Ok(next)
}
async fn post(
    c: &mut reqwest::Client,
    u: &mut Url,
    body: String,
    public: bool,
    insecure: bool,
) -> Result<String> {
    for hop in 0..=5 {
        let mut r = c
            .post(u.clone())
            .header("User-Agent", "AnyConnect-compatible Tunless")
            .header("Content-Type", "application/xml")
            .header("X-Transcend-Version", "1")
            .header("X-Aggregate-Auth", "1")
            .body(body.clone())
            .send()
            .await
            .map_err(Failure::http)?;
        if matches!(r.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            ensure!(hop < 5, "too many gateway redirects");
            let next = redirect(
                u,
                r.headers()
                    .get("location")
                    .context("missing redirect location")?
                    .to_str()?,
            )?;
            if next.origin() != u.origin() {
                ensure!(
                    public && !insecure,
                    "refusing cross-origin authentication redirect"
                );
                // An init request carries no credentials. Discard the whole
                // cookie jar, including parent-domain cookies, before replay.
                *c = http(false)?;
            }
            *u = next;
            continue;
        }
        ensure!(!r.status().is_server_error(), Failure::Network);
        ensure!(r.status().is_success(), Failure::LoginRequired);
        if let Some(token) = r
            .cookies()
            .find(|v| v.name() == "webvpn" && !v.value().is_empty())
        {
            return Ok(format!(
                "<config-auth><session-token>{}</session-token></config-auth>",
                xml(token.value())
            ));
        }
        let mut bytes = vec![];
        while let Some(chunk) = r.chunk().await.map_err(Failure::http)? {
            ensure!(
                bytes.len() + chunk.len() <= 2097152,
                "oversized gateway response"
            );
            bytes.extend_from_slice(&chunk);
        }
        return Ok(String::from_utf8(bytes)?);
    }
    bail!("too many gateway redirects")
}
pub async fn discover(server: &str, proto: &str) -> Result<Value> {
    ensure!(
        matches!(proto, "" | "atrust" | "anyconnect"),
        "unknown VPN protocol"
    );
    let mut u = gateway(server)?;
    let mut c = http(false)?;
    if proto != "anyconnect" {
        let v = c
            .get(u.join("/public/manifest")?)
            .send()
            .await?
            .json::<Value>()
            .await
            .unwrap_or_default();
        if v["code"] == 0 && v["data"]["capacities"].is_object() {
            let cfg = c
                .get(u.join(
                    "/passport/v1/public/authConfig?clientType=SDPClient&platform=Linux&lang=en-US",
                )?)
                .send()
                .await?
                .json::<Value>()
                .await?;
            let methods=cfg["data"]["authServerInfoList"].as_array().context("missing methods")?.iter().map(|m|json!({"type":m["authType"],"domain":m["loginDomain"],"name":m["authName"],"supported":matches!(m["authType"].as_str(),Some("auth/cas"|"auth/psw"))})).collect::<Vec<_>>();
            return Ok(
                json!({"server":u.as_str(),"protocol":"atrust","detected":true,"methods":methods}),
            );
        }
        ensure!(proto.is_empty(), "aTrust authentication discovery failed");
    }
    let text = post(&mut c, &mut u, envelope("init", ""), true, false).await?;
    let doc = roxmltree::Document::parse(&text).context("expected AnyConnect XML")?;
    ensure!(
        doc.root_element().has_tag_name("config-auth"),
        "unrecognized gateway"
    );
    let groups = doc
        .descendants()
        .filter(|n| n.attribute("name") == Some("group_list"))
        .flat_map(|n| n.children().filter_map(|v| v.attribute("value")))
        .collect::<Vec<_>>();
    Ok(
        json!({"server":u.as_str(),"protocol":"anyconnect","detected":true,"methods":[{"type":"password","name":"AnyConnect credentials","supported":true}],"groups":groups}),
    )
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Cookie {
    pub cookie: String,
    pub origin: String,
}
fn selected<'a>(
    node: roxmltree::Node<'a, 'a>,
    preferred: &str,
    interactive: bool,
) -> Result<&'a str> {
    let choices: Vec<_> = node
        .children()
        .filter(|v| v.has_tag_name("option"))
        .collect();
    let value = |n: roxmltree::Node<'a, 'a>| {
        n.attribute("value")
            .or_else(|| n.text())
            .unwrap_or_default()
    };
    if !preferred.is_empty() {
        return choices
            .iter()
            .find(|n| value(**n) == preferred || n.text() == Some(preferred))
            .map(|n| value(*n))
            .context("unknown authentication group");
    }
    if choices.len() == 1 {
        return Ok(value(choices[0]));
    }
    if let Some(choice) = choices
        .iter()
        .find(|n| matches!(n.attribute("selected"), Some("true" | "selected" | "1")))
    {
        return Ok(value(*choice));
    }
    ensure!(interactive && !choices.is_empty(), Failure::Challenge);
    for (i, choice) in choices.iter().enumerate() {
        eprintln!(
            "{}  {}",
            i + 1,
            choice
                .text()
                .unwrap_or_else(|| value(*choice))
                .replace(char::is_control, " ")
        );
    }
    let index = crate::setup::input("Select authentication option")?.parse::<usize>()?;
    Ok(value(
        *choices
            .get(index.wrapping_sub(1))
            .context("invalid authentication option")?,
    ))
}
pub async fn any_cookie(
    p: &Profile,
    s: Option<&Store>,
    password: &str,
    fresh: bool,
    interactive: bool,
) -> Result<Cookie> {
    let mut u = gateway(&p.server)?;
    let origin = u.origin().ascii_serialization();
    let cookie = std::env::var(&p.cookie_env).unwrap_or_default();
    if !cookie.is_empty() {
        return Ok(Cookie { cookie, origin });
    }
    if !fresh
        && let Some(data) = s.map(|s| &s.data)
        && let Some(v) = data["cookie"].as_str()
    {
        let saved = data["origin"].as_str().unwrap_or(&origin);
        ensure!(
            gateway(saved)?.origin().ascii_serialization() == saved,
            "invalid saved gateway origin"
        );
        return Ok(Cookie {
            cookie: v.into(),
            origin: saved.into(),
        });
    }
    ensure!(p.cookie_env.is_empty(), Failure::LoginRequired);
    let pass = if password.is_empty() {
        std::env::var(&p.password_env).unwrap_or_default()
    } else {
        password.into()
    };
    ensure!(!pass.is_empty(), Failure::LoginRequired);
    let mut c = http(p.insecure)?;
    let mut group = p.auth_group.clone();
    let selection = |g: &str| {
        if g.is_empty() {
            String::new()
        } else {
            format!("<group-select>{}</group-select>", xml(g))
        }
    };
    let mut body = envelope(
        "init",
        &format!(
            "<group-access>{}</group-access>{}",
            xml(u.as_str()),
            selection(&group)
        ),
    );
    let mut opaque = String::new();
    let mut sent_password = false;
    for round in 0..8 {
        let text = post(&mut c, &mut u, body, round == 0, p.insecure).await?;
        let doc = roxmltree::Document::parse(&text)
            .map_err(|_| anyhow::anyhow!("invalid authentication response"))?;
        ensure!(
            doc.root_element().has_tag_name("config-auth"),
            "unexpected authentication response"
        );
        if let Some(token) = doc
            .descendants()
            .find(|n| n.has_tag_name("session-token"))
            .and_then(|n| n.text())
        {
            return Ok(Cookie {
                cookie: token.trim().into(),
                origin: u.origin().ascii_serialization(),
            });
        }
        ensure!(
            !doc.descendants()
                .any(|n| n.has_tag_name("error") && n.text().is_some()),
            Failure::LoginRequired
        );
        let form = doc
            .descendants()
            .find(|n| n.has_tag_name("form"))
            .ok_or(Failure::LoginRequired)?;
        if let Some(action) = form.attribute("action").filter(|s| !s.is_empty()) {
            let next = redirect(&u, action)?;
            ensure!(
                next.origin() == u.origin(),
                "cross-origin form action refused"
            );
            u = next;
        }
        if let Some(node) = doc.descendants().find(|n| n.has_tag_name("opaque")) {
            opaque = text[node.range()].into();
        }
        let mut auth = String::new();
        let mut fields = 0;
        for node in form
            .descendants()
            .filter(|n| n.has_tag_name("input") || n.has_tag_name("select"))
        {
            let Some(name) = node.attribute("name") else {
                continue;
            };
            let ty = node.attribute("type").unwrap_or("text");
            if matches!(ty, "submit" | "reset" | "button")
                || matches!(name, "verify_pin" | "verify_password")
            {
                continue;
            }
            ensure!(
                name.len() <= 128
                    && name.starts_with(|v: char| v.is_ascii_alphabetic() || v == '_')
                    && name
                        .bytes()
                        .all(|v| v.is_ascii_alphanumeric() || b"_-.".contains(&v)),
                "invalid authentication field"
            );
            fields += 1;
            ensure!(fields <= 64, "too many authentication fields");
            if name == "group_list" {
                group = selected(node, &group, interactive)?.to_owned();
                continue;
            }
            let value = if node.has_tag_name("select") {
                selected(node, "", interactive)?.to_owned()
            } else if ty == "hidden" {
                node.attribute("value").unwrap_or_default().to_owned()
            } else if name == "username" {
                p.username.clone()
            } else if name == "password"
                && !sent_password
                && !matches!(node.attribute("second-auth"), Some("1" | "true"))
            {
                sent_password = true;
                pass.clone()
            } else {
                ensure!(interactive, Failure::Challenge);
                let answer = crate::setup::hidden_input(&format!("VPN {name}")).await?;
                ensure!(!answer.is_empty(), Failure::Challenge);
                answer
            };
            let key = match name {
                "answer" | "whichpin" | "new_password" => "password",
                _ => name,
            };
            auth.push_str(&format!("<{key}>{}</{key}>", xml(&value)));
        }
        if fields == 0 {
            ensure!(!sent_password, Failure::LoginRequired);
            sent_password = true;
            auth = format!(
                "<username>{}</username><password>{}</password>",
                xml(&p.username),
                xml(&pass)
            );
        }
        body = envelope(
            "auth-reply",
            &format!("{opaque}<auth>{auth}</auth>{}", selection(&group)),
        );
    }
    bail!(Failure::Challenge)
}
// Setup only. Inspect public certificates before sending tunnel authentication.
// Require explicit fingerprint confirmation for an otherwise untrusted leaf.
pub async fn confirm_nodes(
    name: &str,
    p: &mut Profile,
    endpoints: Vec<(String, u16)>,
    ask: fn(&str) -> Result<String>,
) -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use futures_util::{StreamExt, stream};
    use sha2::{Digest, Sha256};
    let profile = &*p;
    let mut probes = stream::iter(endpoints)
        .map(|(host, port)| async move {
            tokio::time::timeout(Duration::from_secs(6), async {
                if tls(profile, &host, port).await.is_ok() {
                    return Ok::<_, anyhow::Error>(None);
                }
                let inspection = Profile {
                    insecure: true,
                    ..profile.clone()
                };
                let conn = tls(&inspection, &host, port).await?;
                let leaf = conn
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|s| s.first())
                    .context("no peer certificate")?
                    .clone();
                Ok(Some((host, port, leaf)))
            })
            .await
        })
        .buffer_unordered(8);
    let mut found = std::collections::BTreeMap::new();
    while let Some(result) = probes.next().await {
        match result {
            Ok(Ok(None)) => return Ok(()),
            Ok(Ok(Some((host, port, leaf)))) => {
                found.insert(hex::encode_upper(Sha256::digest(&leaf)), (host, port, leaf));
            }
            _ => continue,
        }
    }
    drop(probes);
    ensure!(!found.is_empty(), "no reachable tunnel nodes");
    let dns = ask("Private tunnel DNS name from your administrator (empty to cancel)")?;
    host(&dns)?;
    ensure!(
        dns.parse::<std::net::IpAddr>().is_err(),
        "DNS name required"
    );
    let identity = ServerName::try_from(dns.clone())?;
    let mut pem = String::new();
    for (fingerprint, (host, port, leaf)) in found {
        let cert = certificate(&leaf)?;
        eprintln!(
            "{}:{}  {}  SHA-256 {}",
            host,
            port,
            cert.subject().to_string().escape_default(),
            fingerprint
        );
        Trust::Approved(vec![leaf.clone()]).verify_server_cert(
            &leaf,
            &[],
            &identity,
            &[],
            UnixTime::now(),
        )?;
        let answer = ask("Enter the verified SHA-256 fingerprint to pin this certificate")?;
        ensure!(
            answer.replace(':', "").eq_ignore_ascii_case(&fingerprint),
            "certificate not approved"
        );
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in STANDARD.encode(&leaf).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line)?);
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    let path = PathBuf::from(format!(
        "{}.certificates.pem",
        p.state_path(name).context("state file required")?.display()
    ));
    save(&path, pem.as_bytes())?;
    p.tunnel_certificate_file = "auto".into();
    p.tunnel_server_name = dns;
    Ok(())
}
