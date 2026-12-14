use crate::{VERSION, cli::Status, config::Config, daemon};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{
    fmt::Write,
    io::IsTerminal,
    path::Path,
    time::{Duration, Instant},
};
use unicode_width::UnicodeWidthStr;

pub fn size(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    for unit in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        v /= 1024.;
        if v < 1024. {
            return format!("{v:.1} {unit}");
        }
    }
    "—".into()
}
fn duration(n: i64) -> String {
    let n = n.max(0);
    if n >= 3600 {
        format!("{}h{}m{}s", n / 3600, n / 60 % 60, n % 60)
    } else if n >= 60 {
        format!("{}m{}s", n / 60, n % 60)
    } else {
        format!("{n}s")
    }
}
fn time(t: &Value) -> Option<DateTime<Utc>> {
    t.as_str()?.parse().ok()
}
pub fn label(v: &Value) -> String {
    v.as_str()
        .unwrap_or_default()
        .replace(char::is_control, "�")
}
pub fn quote(s: &str) -> String {
    if cfg!(windows) {
        format!("'{}'", s.replace('\'', "''"))
    } else {
        format!("{s:?}")
    }
}
pub fn warnings(r: &Value, path: &Path) -> Vec<Value> {
    let mut v = vec![];
    if r["config_stale"] == true {
        v.push(json!({"stage":"config_sync","state":"warn","code":"config_stale","message":"Saved VPN settings differ from the running service.","advice":format!("Run tunless restart --config {} to apply them. Restarting interrupts active connections.",quote(&path.to_string_lossy()))}));
    }
    if r["version_mismatch"] == true {
        v.push(json!({"stage":"version","state":"warn","code":"version_mismatch","message":format!("CLI {VERSION} and service {} differ.",label(&r["version"])),"advice":"Check the installed service executable and restart it with the current build."}));
    }
    v
}
pub async fn snapshot(c: &Config) -> Result<Value> {
    let mut r = daemon::control(c, json!({"action":"status"})).await?;
    if r["version"].as_str().is_some_and(|v| v != VERSION) {
        r["version_mismatch"] = json!(true);
        r["cli_version"] = json!(VERSION);
    }
    Ok(r)
}
pub fn sorted(map: &Value) -> Vec<(&String, &Value)> {
    let mut v: Vec<_> = map.as_object().into_iter().flatten().collect();
    v.sort_by_key(|x| x.0);
    v
}
fn render(r: &Value, prev: &Value, now: DateTime<Utc>, elapsed: f64, path: &Path) -> String {
    let age = |t: &Value| time(t).map_or("—".into(), |v| duration((now - v).num_seconds()));
    let mut out = format!(
        "Tunless {}   •   running   •   uptime {}\n\n",
        label(&r["version"]),
        age(&r["started_at"])
    );
    for w in warnings(r, path) {
        writeln!(
            out,
            "Warning [{}] {} {}",
            label(&w["code"]),
            label(&w["message"]),
            label(&w["advice"])
        )
        .unwrap();
    }
    let mut rows = vec![
        [
            "PROFILE", "PROTOCOL", "STATE", "TCP", "UDP", "ECHO", "SENT", "RECEIVED", "IN STATE",
        ]
        .map(String::from),
    ];
    let mut hints = String::new();
    for (n, d) in sorted(&r["details"]) {
        let mut state = label(&d["state"]);
        let reason = label(&d["reason"]);
        if !reason.is_empty() && state != reason {
            write!(state, " ({reason})").unwrap();
        }
        if d["state"] == "reconnecting"
            && let Some(at) = time(&d["retry_at"])
        {
            write!(
                state,
                " retry in {}",
                duration(((at - now).num_milliseconds() + 500) / 1000)
            )
            .unwrap();
        }
        if d["state"] == "login_required" {
            writeln!(
                hints,
                "\nSign in with tunless login --config {} --via {}",
                quote(&path.to_string_lossy()),
                quote(n)
            )
            .unwrap();
        }
        let t = &d["traffic"];
        let prior = &prev["details"][n]["traffic"];
        let count = |k: &str| t[k].as_u64().unwrap_or_default();
        let rates = prev["started_at"] == r["started_at"]
            && elapsed > 0.
            && ["bytes_sent", "bytes_received"]
                .iter()
                .all(|k| prior[k].as_u64().is_some_and(|old| count(k) >= old));
        let bytes = |k: &str| {
            let mut s = size(count(k));
            if rates {
                write!(
                    s,
                    " ({}/s)",
                    size(((count(k) - prior[k].as_u64().unwrap()) as f64 / elapsed) as u64)
                )
                .unwrap();
            }
            s
        };
        rows.push([
            n.replace(char::is_control, "�"),
            label(&d["protocol"]),
            state,
            count("tcp").to_string(),
            count("udp").to_string(),
            count("echo").to_string(),
            bytes("bytes_sent"),
            bytes("bytes_received"),
            age(&d["since"]),
        ]);
    }
    let widths: [usize; 9] =
        std::array::from_fn(|i| rows.iter().map(|r| r[i].width()).max().unwrap());
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            out.push_str(cell);
            if i != 8 {
                out.push_str(&" ".repeat(widths[i] + 3 - cell.width()));
            }
        }
        out.push('\n');
    }
    if rows.len() == 1 {
        out.push_str("No configured VPN profiles.\n");
    }
    let listeners = sorted(&r["listeners"]);
    if !listeners.is_empty() {
        out.push_str("\nMIXED PROXIES\n");
    }
    for (n, l) in listeners {
        writeln!(out, "  {}  {}", n.replace(char::is_control, "�"), label(l)).unwrap();
    }
    out + hints.as_str()
}
pub async fn run(a: Status, path: &Path) -> Result<()> {
    ensure!(
        (Duration::from_millis(250)..=Duration::from_secs(60)).contains(&a.interval),
        "watch interval must be 250ms to 1m"
    );
    let terminal = std::io::stdout().is_terminal();
    let mut last = Instant::now();
    let mut prev = Value::Null;
    for i in 1u64.. {
        let r = snapshot(&Config::load(path)?).await?;
        let now = Instant::now();
        if a.json || !terminal && !a.text && !a.watch {
            println!("{r}")
        } else {
            if terminal && a.watch {
                print!("\x1b[H\x1b[2J");
            }
            print!(
                "{}",
                render(&r, &prev, Utc::now(), (now - last).as_secs_f64(), path)
            );
        }
        if !a.watch || a.count.is_some_and(|n| i == u64::from(n)) {
            break;
        }
        prev = r;
        last = now;
        tokio::select! {_=daemon::shutdown()=>break,_=tokio::time::sleep(a.interval)=>()}
    }
    Ok(())
}

#[test]
fn aligned_units_rates_and_hints() {
    let now: DateTime<Utc> = "2026-01-01T00:01:01Z".parse().unwrap();
    let path = Path::new("my config");
    let mut r = json!({"version":"v1","started_at":"2026-01-01T00:00:00Z","version_mismatch":true,"config_stale":true,
    "listeners":{"lab":"127.0.0.1:8080"},"details":{
        "campus":{"protocol":"anyconnect","state":"login_required","traffic":{}},
        "实验室":{"protocol":"atrust","state":"reconnecting","reason":"network","retry_at":"2026-01-01T00:01:06Z","traffic":{"bytes_sent":2048,"bytes_received":2097152}}
    }});
    let mut prev = r.clone();
    prev["details"]["实验室"]["traffic"] = json!({"bytes_sent":0,"bytes_received":0});
    let text = render(&r, &prev, now, 2., path);
    for s in [
        "Tunless v1",
        "running",
        "uptime 1m1s",
        "IN STATE",
        "2.0 KiB (1.0 KiB/s)",
        "2.0 MiB (1.0 MiB/s)",
        "MIXED PROXIES",
        "127.0.0.1:8080",
        "retry in 5s",
        "(network)",
        "Sign in with tunless login",
        "[version_mismatch]",
        "[config_stale]",
    ] {
        assert!(text.contains(s), "{text}")
    }
    let col = |prefix: &str, key: &str| {
        text.lines()
            .find(|l| l.starts_with(prefix))
            .unwrap()
            .split_once(key)
            .unwrap()
            .0
            .width()
    };
    assert_eq!(col("PROFILE", "PROTOCOL"), col("实验室", "atrust"));
    assert_eq!(col("PROFILE", "PROTOCOL"), col("campus", "anyconnect"));
    r["started_at"] = json!("2026-01-01T00:00:01Z");
    assert!(!render(&r, &prev, now, 2., path).contains("/s)"));
}
