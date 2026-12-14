use crate::{
    cli::Doctor,
    config::*,
    daemon,
    failure::Failure,
    forward, routing,
    session::Runtime,
    status::{self, label, quote},
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::{Instant, timeout_at};

pub struct Report {
    value: Value,
    deadline: Instant,
}
impl Report {
    fn new(source: &str, budget: Duration) -> Self {
        Self {
            value: json!({"source":source,"version":1,"ok":true,"checks":[]}),
            deadline: Instant::now() + budget,
        }
    }
    fn checks(&mut self) -> &mut Vec<Value> {
        self.value["checks"].as_array_mut().unwrap()
    }
    pub fn check(&mut self, stage: &str, state: &str, message: &str) {
        self.checks()
            .push(json!({"stage":stage,"state":state,"message":message}));
    }
    pub fn fail(&mut self, stage: &str, code: &str, message: &str, advice: &str) {
        self.value["ok"] = json!(false);
        self.checks().push(
            json!({"stage":stage,"state":"failed","code":code,"message":message,"advice":advice}),
        );
    }
    pub async fn step<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        timeout_at(self.deadline, f).await?
    }
    pub fn tcp(&mut self, result: Result<()>) {
        match result {
            Ok(()) => self.check(
                "target_tcp",
                "ok",
                "Target TCP connection succeeded; no application data was sent.",
            ),
            Err(e) => {
                let code = match Failure::classify(&e) {
                    Failure::Timeout => "timeout",
                    Failure::Dns => {
                        return self.fail(
                            "target_tcp",
                            "dns",
                            "DNS could not resolve the target name.",
                            "Check the selected resolver and the VPN domain or DNS resources.",
                        );
                    }
                    _ => "connection_failed",
                };
                self.fail("target_tcp",code,
                    "Could not connect to the selected target TCP port.",
                    "Check target address, DNS, access permissions and whether the application is listening.");
            }
        }
    }
    async fn target(&mut self, rt: &Arc<Runtime>, h: &str, p: u16, via: &str, policy: &str) {
        let route = match self.step(routing::resolve(&rt.c, h, p, via, policy)).await {
            Ok(r) => r,
            Err(e) => {
                return self.fail(
                    "route",
                    match Failure::classify(&e) {
                        Failure::Timeout => "timeout",
                        Failure::Dns => "dns",
                        _ => "route",
                    },
                    &e.to_string(),
                    "Check the requested policy, rule order and DNS configuration.",
                );
            }
        };
        self.value["route"] = json!(route);
        self.check(
            "route",
            "ok",
            if self.value["source"] == "running_daemon" {
                "Selected from the running daemon configuration."
            } else {
                "Explicit direct route."
            },
        );
        let msg = match route.dns {
            "literal" => "Target is an IP literal; no DNS lookup is needed.",
            "system" => "System DNS results used during rule selection pin the TCP target address.",
            "system_at_dial" => "System DNS is delegated to the direct TCP dial.",
            _ => "DNS is delegated to the VPN backend; it is not independently verified here.",
        };
        self.checks()
            .push(json!({"stage":"dns","state":"info","code":route.dns,"message":msg}));
        if route.via == "direct" {
            self.check("vpn", "skipped", "The selected route is direct.")
        } else {
            if let Err(e) = self.step(rt.get(&route.via, "dial", "", false)).await {
                let kind = Failure::classify(&e);
                let (message, advice) = match kind {
                    Failure::LoginRequired | Failure::Challenge => (
                        "VPN authentication is missing, expired or requires interaction.",
                        format!("Run tunless login --via {}.", quote(&route.via)),
                    ),
                    Failure::Certificate => (
                        "Gateway certificate validation failed.",
                        "Check the server name, trust roots and certificate validity.".into(),
                    ),
                    _ => (
                        "VPN session initialization failed.",
                        format!("Check VPN {} and its service logs.", quote(&route.via)),
                    ),
                };
                return self.fail("vpn", kind.code(), message, &advice);
            }
            self.check(
                "vpn",
                "ok",
                "Selected VPN session initialized; target TCP is checked separately.",
            );
        }
        let result = self.step(rt.route(&route)).await.map(drop);
        self.tcp(result)
    }
    async fn diagnose(&mut self, a: &Doctor, path: &Path, target: Option<(&str, u16)>) {
        let c = match Config::load(path) {
            Ok(c) => c,
            Err(e) => {
                return self.fail(
                    "config",
                    "invalid_config",
                    &e.to_string(),
                    "Check the selected YAML file, field names and references.",
                );
            }
        };
        self.check("config", "ok", "Local YAML parsed and validated.");
        let mut ssh = a.ssh.as_deref();
        let mut via = a.via.as_deref();
        let mut forward = None;
        if let Some(key) = &a.forward {
            let Some(f) = c.forwards.get(key) else {
                return self.fail(
                    "forward",
                    "unknown_forward",
                    "No forwarding rule with that name exists.",
                    "Check forwards in the selected YAML.",
                );
            };
            self.check(
                "forward",
                "ok",
                "Found and validated the saved forwarding rule.",
            );
            if !f.ssh.is_empty() {
                ssh = Some(&f.ssh)
            } else {
                via = Some(&f.via)
            }
            forward = Some(f);
        }
        if let Some(key) = ssh {
            let Some(p) = c.ssh.get(key) else {
                return self.fail(
                    "ssh",
                    "unknown_ssh",
                    "No native SSH profile with that name exists.",
                    "Check ssh in the selected YAML.",
                );
            };
            via = Some(if p.via.is_empty() { "direct" } else { &p.via });
        }
        let file = quote(&path.to_string_lossy());
        if via == Some("direct") {
            self.check(
                "daemon",
                "skipped",
                "This direct-only probe does not require the VPN daemon.",
            );
        } else {
            let s =
                match self.step(status::snapshot(&c)).await {
                    Ok(s) => s,
                    Err(e) => return self.fail(
                        "daemon",
                        if Failure::classify(&e) == Failure::Timeout {
                            "timeout"
                        } else {
                            "service_unavailable"
                        },
                        "The configured Tunless service did not answer its status request.",
                        &format!(
                            "Run tunless serve --config {file}, or inspect the existing service."
                        ),
                    ),
                };
            self.value["profiles"] = s["profiles"].clone();
            self.value["listeners"] = s["listeners"].clone();
            self.check(
                "daemon",
                "ok",
                "Daemon answered. Profile states are snapshots, not target connectivity checks.",
            );
            self.checks().extend(status::warnings(&s, path));
        }
        let mut dest = a.args.first().map(String::as_str);
        if let Some(f) = forward {
            if f.direction != "remote" {
                if self
                    .step(async { Ok(tokio::net::TcpListener::bind(listen(&f.listen)?).await?) })
                    .await
                    .is_err()
                {
                    return self.fail(
                        "local_bind",
                        "bind_failed",
                        "Cannot bind local listener.",
                        "Choose a free loopback port.",
                    );
                }
                self.check(
                    "local_bind",
                    "ok",
                    "Temporarily bound and released the local listener.",
                );
            }
            dest = Some(&f.target);
        }
        if let Some(key) = ssh {
            return forward::probe(
                self,
                &c,
                key,
                dest,
                forward.filter(|f| f.direction == "remote"),
            )
            .await;
        }
        let endpoint = forward.map(|f| address(&f.target).unwrap());
        let Some((h, p)) = target.or_else(|| endpoint.as_ref().map(|(h, p)| (h.as_str(), *p)))
        else {
            return;
        };
        if via == Some("direct") {
            return self
                .target(
                    &Arc::new(Runtime::new(c, Default::default())),
                    h,
                    p,
                    "direct",
                    "",
                )
                .await;
        }
        let budget = self
            .deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_millis(10));
        let request = json!({"action":"diagnose","host":h,"port":p.to_string(),"via":via,"policy":a.policy,"timeout":budget.min(Duration::from_secs(60)).as_nanos() as u64});
        let reply = match self.step(daemon::control(&c, request)).await {
            Ok(v) => v,
            Err(e) => {
                return self.fail(
                    "daemon",
                    if Failure::classify(&e) == Failure::Timeout {
                        "timeout"
                    } else {
                        "daemon_probe"
                    },
                    "Daemon probe failed.",
                    "Check the running service and selected configuration.",
                );
            }
        };
        let d = &reply["diagnostic"];
        if d["version"] != 1 || !d["checks"].as_array().is_some_and(|v| !v.is_empty()) {
            return self.fail(
                "daemon",
                "daemon_unsupported",
                "The daemon did not return a diagnostic report.",
                "Restart the daemon with the current build.",
            );
        }
        for key in ["source", "route", "ok"] {
            if !d[key].is_null() {
                self.value[key] = d[key].clone()
            }
        }
        for mut check in d["checks"].as_array().unwrap().iter().cloned() {
            if matches!(check["code"].as_str(), Some("login_required" | "challenge")) {
                check["advice"] = json!(format!(
                    "Run tunless login --config {file} --via {}.",
                    quote(&label(&d["route"]["via"]))
                ));
            }
            self.checks().push(check);
        }
    }
}

pub async fn probe(
    rt: &Arc<Runtime>,
    h: &str,
    p: u16,
    via: &str,
    policy: &str,
    wait: Duration,
) -> Value {
    let mut report = Report::new("running_daemon", wait);
    report.target(rt, h, p, via, policy).await;
    report.value
}
pub async fn doctor(a: Doctor, path: &Path) -> Result<()> {
    ensure!(
        !a.timeout.is_zero() && Instant::now().checked_add(a.timeout).is_some(),
        "invalid diagnostic timeout"
    );
    let target = if a.via.is_some() || a.policy.is_some() {
        ensure!(
            a.args.len() == 2,
            "doctor --via/--policy requires HOST PORT"
        );
        let port = a.args[1].parse::<u16>()?;
        ensure!(port != 0, "invalid port");
        Some((host(a.args[0].trim_matches(['[', ']']))?, port))
    } else {
        ensure!(
            a.args.len() <= usize::from(a.ssh.is_some()),
            "provide --via, --policy, --ssh or --forward to select a target"
        );
        None
    };
    let mut report = Report::new("foreground", a.timeout);
    report.diagnose(&a, path, target).await;
    let r = report.value;
    if a.json {
        println!("{r}")
    } else {
        println!("Tunless doctor (source: {})", label(&r["source"]));
        for c in r["checks"].as_array().unwrap() {
            print!(
                "[{}] {}: {}",
                label(&c["state"]),
                label(&c["stage"]),
                label(&c["message"])
            );
            if c["code"].is_string() {
                print!(" [{}]", label(&c["code"]))
            }
            println!();
            if c["advice"].is_string() {
                println!("  Next: {}", label(&c["advice"]))
            }
        }
        let d = &r["route"];
        if d.is_object() {
            println!(
                "Route: via={} address={} reason={} rule={} dns={}",
                label(&d["via"]),
                label(&d["address"]),
                label(&d["reason"]),
                d["rule_index"].as_u64().unwrap_or_default(),
                label(&d["dns"])
            );
            if d["match"].is_string() {
                println!("  Matched: {}", label(&d["match"]))
            }
            if let Some(ips) = d["resolved"].as_array() {
                println!(
                    "  System DNS: {}",
                    ips.iter().map(label).collect::<Vec<_>>().join(", ")
                )
            }
        }
        for (n, v) in status::sorted(&r["profiles"]) {
            println!("Profile {n}: {} (observed state only)", label(v))
        }
        for (n, v) in status::sorted(&r["listeners"]) {
            println!("Listener {n}: {} (reported address, not probed)", label(v))
        }
    }
    ensure!(r["ok"] == true, "doctor found failed checks");
    Ok(())
}
