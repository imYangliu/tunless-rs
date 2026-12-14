use crate::config::*;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::net::IpAddr;
#[derive(Serialize)]
pub struct Route {
    pub via: String,
    pub host: String,
    pub port: u16,
    pub reason: &'static str,
    pub rule_index: usize,
    pub dns: &'static str,
    pub alternates: Vec<String>,
    pub address: String,
}
pub async fn resolve(c: &Config, h: &str, port: u16, via: &str, policy: &str) -> Result<Route> {
    let h = host(h)?;
    ensure!(
        port != 0 && (via.is_empty() != policy.is_empty()),
        "specify a port and exactly one of --via or --policy"
    );
    let literal = h.parse::<IpAddr>().ok();
    let select = |v: &str, reason, i, ips: Vec<IpAddr>| {
        let host = ips
            .first()
            .map(ToString::to_string)
            .unwrap_or(h.to_string());
        let address = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let dns = if literal.is_some() {
            "literal"
        } else if !ips.is_empty() {
            "system"
        } else if v == "direct" {
            "system_at_dial"
        } else {
            "backend"
        };
        Route {
            host,
            port,
            address,
            via: v.into(),
            reason,
            rule_index: i,
            dns,
            alternates: ips.iter().skip(1).map(ToString::to_string).collect(),
        }
    };
    if !via.is_empty() {
        c.via(via)?;
        return Ok(select(via, "fixed", 0, vec![]));
    }
    let domain = h.trim_end_matches('.').to_ascii_lowercase();
    let mut ips = literal.into_iter().collect::<Vec<_>>();
    for (i, r) in c
        .policies
        .get(policy)
        .with_context(|| format!("unknown policy {policy:?}"))?
        .rules
        .iter()
        .enumerate()
    {
        if literal.is_none() {
            if r.domain.trim_end_matches('.').eq_ignore_ascii_case(&domain) {
                return Ok(select(&r.via, "domain", i + 1, vec![]));
            }
            let suffix = r.domain_suffix.trim_matches('.').to_ascii_lowercase();
            if !suffix.is_empty() && (domain == suffix || domain.ends_with(&format!(".{suffix}"))) {
                return Ok(select(&r.via, "domain_suffix", i + 1, vec![]));
            }
        }
        if !r.cidr.is_empty() {
            if ips.is_empty() {
                ips = tokio::net::lookup_host((h, port))
                    .await?
                    .map(|a| a.ip().to_canonical())
                    .collect();
                ensure!(!ips.is_empty(), "system DNS failed")
            }
            let net = r.cidr.parse::<ipnet::IpNet>()?;
            let hits: Vec<_> = ips.iter().copied().filter(|ip| net.contains(ip)).collect();
            if !hits.is_empty() {
                return Ok(select(&r.via, "cidr", i + 1, hits));
            }
        }
    }
    Ok(select("direct", "unmatched", 0, ips))
}
