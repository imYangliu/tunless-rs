use crate::{
    VERSION,
    status::{label, size, sorted},
};
use anyhow::Result;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Action(&'static str, String);
#[derive(Debug, Default, PartialEq, Eq)]
struct Item {
    title: String,
    action: Option<Action>,
    children: Vec<Item>,
    checked: Option<bool>,
}
fn line(title: impl Into<String>) -> Item {
    Item {
        title: title.into(),
        ..Default::default()
    }
}
fn command(title: impl Into<String>, op: &'static str, value: &str) -> Item {
    Item {
        action: Some(Action(op, value.into())),
        ..line(title)
    }
}
#[derive(Default)]
struct Snapshot {
    configured: bool,
    running: bool,
    autostart: Option<bool>,
    reply: Value,
    busy: bool,
}
#[derive(Debug, PartialEq, Eq)]
struct View {
    state: String,
    tip: String,
    items: Vec<Item>,
}
fn safe(s: &str) -> String {
    s.replace(|c:char|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'),"�")
}
fn localized(s: &str) -> &'static str {
    match s {
        "idle" => "空闲",
        "connected" | "ready" => "已连接",
        "disconnected" => "已暂停",
        "logged_out" => "已退出登录",
        "connecting" => "连接中",
        "reconnecting" => "重新连接中",
        "disconnecting" => "断开中",
        "offline" => "网络离线",
        "login_required" => "需要登录",
        "failed" => "连接异常",
        "stopped" => "后台未启动",
        "unconfigured" => "尚未配置",
        "unavailable" => "后台不可用",
        _ => "未知",
    }
}
fn severity(s: &str) -> u8 {
    match s {
        "login_required" => 5,
        "failed" | "offline" | "unavailable" => 4,
        "connecting" | "reconnecting" | "disconnecting" => 3,
        "ready" | "connected" => 2,
        "disconnected" | "logged_out" => 1,
        _ => 0,
    }
}
fn profile(name: &str, p: &Value, running: bool) -> Vec<Item> {
    let state = label(&p["state"]);
    let busy = matches!(state.as_str(), "connecting" | "disconnecting");
    let active = running
        && matches!(
            state.as_str(),
            "ready" | "connected" | "reconnecting" | "offline" | "connecting"
        );
    let count = |k: &str| p["traffic"][k].as_u64().unwrap_or_default();
    let mut items = vec![
        line(format!(
            "{}    ·    {} 个连接",
            label(&p["protocol"]),
            count("tcp") + count("udp") + count("echo")
        )),
        line(format!(
            "↑ {}      ↓ {}",
            size(count("bytes_sent")),
            size(count("bytes_received"))
        )),
    ];
    if active {
        items.push(command("断开并暂停", "disconnect", name));
        if !busy {
            items.push(command("重新连接", "reconnect", name));
        }
    } else if !busy && !matches!(state.as_str(), "login_required" | "logged_out") {
        items.push(command("连接", "connect", name));
    }
    if !busy {
        items.push(if state == "ready" {
            command("重新认证…", "fresh", name)
        } else {
            command("登录认证…", "login", name)
        });
    }
    items
}
fn render(s: &Snapshot) -> View {
    let profiles = sorted(&s.reply["details"]);
    let mut state = "idle".to_owned();
    let mut active = 0;
    for (_, d) in &profiles {
        let next = label(&d["state"]);
        if next == "ready" {
            active += 1
        }
        if severity(&next) > severity(&state) {
            state = next
        }
    }
    if !s.running {
        state = "stopped".into()
    }
    if !s.configured {
        state = "unconfigured".into()
    }
    let mut tip = format!("Tunless  ·  {}", localized(&state));
    let multi = profiles.len() > 1;
    if multi {
        tip.push_str(&format!("  ·  {active}/{}", profiles.len()));
    }
    let mut items = vec![line(format!(
        "Tunless    {VERSION}    ·    {}",
        localized(&state)
    ))];
    if s.busy {
        items.push(line("操作进行中…"))
    }
    if !s.configured {
        items.push(command("运行配置向导…", "setup", ""))
    } else {
        if s.reply["version_mismatch"] == true {
            items.push(line("后台版本不同，建议先重启后台"))
        }
        if s.reply["config_stale"] == true {
            items.push(line("配置已更改，请重启后台"))
        }
        if !s.running {
            items.push(command("启动后台", "start", ""))
        }
        for (n, d) in profiles {
            let title = format!("{}    ·    {}", safe(n), localized(&label(&d["state"])));
            let children = profile(n, d, s.running);
            if multi {
                items.push(Item {
                    children,
                    ..line(title)
                })
            } else {
                items.extend([line(""), line(title)]);
                items.extend(children)
            }
        }
        let listeners = sorted(&s.reply["listeners"]);
        if !listeners.is_empty() {
            items.push(line(""));
        }
        for (n, v) in listeners {
            let addr = label(v);
            items.push(command(
                format!("复制代理地址    {}    {}", safe(n), safe(&addr)),
                "copy",
                &addr,
            ));
        }
        items.extend([
            line(""),
            command("打开配置文件", "config", ""),
            command("打开事件日志", "log", ""),
        ]);
    }
    if let Some(on) = s.autostart {
        items.push(Item {
            checked: Some(on),
            ..command("登录时启动托盘", "autostart", if on { "off" } else { "on" })
        });
    } else {
        items.push(line("无法查询登录启动设置"))
    }
    items.extend([line(""), command("退出托盘（保留后台）", "quit", "")]);
    View { state, tip, items }
}
#[derive(Default)]
struct Notices(BTreeMap<String, String>);
impl Notices {
    fn changed(&mut self, s: &Snapshot) -> Vec<String> {
        let mut messages = vec![];
        if !s.running {
            return messages;
        }
        self.0.retain(|k, _| s.reply["details"].get(k).is_some());
        for (name, p) in sorted(&s.reply["details"]) {
            let state = label(&p["state"]);
            if self.0.get(name) == Some(&state) {
                continue;
            }
            let text = match state.as_str() {
                "login_required" => "认证已过期或缺失，请在菜单中重新登录。",
                "failed" => "连接异常，请运行 tunless doctor。",
                "offline" => "网络离线。",
                "ready" if self.0.remove(name).is_some() => "已恢复连接。",
                "disconnected" | "logged_out" | "idle" => {
                    self.0.remove(name);
                    continue;
                }
                _ => continue,
            };
            if state != "ready" {
                self.0.insert(name.clone(), state);
            }
            messages.push(format!("{}  {text}", safe(name)));
        }
        messages
    }
}
fn demo() -> Snapshot {
    Snapshot {
        configured: true,
        running: true,
        autostart: Some(false),
        busy: false,
        reply: json!({"details":{
        "Campus":{"state":"ready","protocol":"atrust","traffic":{"tcp":2,"udp":1,"bytes_sent":32768}},
        "Lab":{"state":"login_required","protocol":"anyconnect"}},"listeners":{"Campus":"127.0.0.1:10808"}}),
    }
}
pub fn run(path: &Path, self_test: bool) -> Result<()> {
    if self_test {
        let s = demo();
        let v = render(&s);
        anyhow::ensure!(
            v.state == "login_required" && Notices::default().changed(&s).len() == 1,
            "tray model failed"
        );
        println!("{}", v.tip);
        return Ok(());
    }
    #[cfg(any(target_os = "macos", windows))]
    return desktop::run(path);
    #[cfg(not(any(target_os = "macos", windows)))]
    anyhow::bail!(
        "desktop menu supported on macOS and Windows ({})",
        path.display()
    )
}
#[cfg(any(target_os = "macos", windows))]
mod desktop;

#[cfg(test)]
mod tests {
    use super::*;
    fn has(items: &[Item], kind: &'static str, value: &str) -> bool {
        items.iter().any(|it| {
            it.action == Some(Action(kind, value.into())) || has(&it.children, kind, value)
        })
    }
    #[test]
    fn menu() {
        let mut s = demo();
        let v = render(&s);
        assert_eq!(v.state, "login_required");
        assert!(v.tip.ends_with("1/2"));
        assert_eq!(v.items.iter().filter(|i| !i.children.is_empty()).count(), 2);
        for (op, value) in [
            ("login", "Lab"),
            ("fresh", "Campus"),
            ("disconnect", "Campus"),
            ("copy", "127.0.0.1:10808"),
            ("autostart", "on"),
            ("quit", ""),
        ] {
            assert!(has(&v.items, op, value))
        }
        assert!(!has(&v.items, "disconnect", "Lab"));
        s.reply["details"]
            .as_object_mut()
            .unwrap()
            .shift_remove("Lab");
        let v = render(&s);
        assert!(v.items.iter().all(|i| i.children.is_empty()));
        assert!(v.items.iter().any(|i| i.title.contains("3 个连接")));
        assert!(v.items.iter().any(|i| i.title.contains("↑ 32.0 KiB")));
        s.reply["details"]["Campus"]["state"] = json!("disconnected");
        assert!(has(&render(&s).items, "connect", "Campus"));
        s.running = false;
        assert!(has(&render(&s).items, "start", ""));
        assert!(has(&render(&Snapshot::default()).items, "setup", ""));
    }
    #[test]
    fn states() {
        for (i, k) in [
            "idle",
            "logged_out",
            "ready",
            "reconnecting",
            "offline",
            "login_required",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(severity(k), i as u8);
            assert_ne!(localized(k), "未知");
        }
        assert_eq!(safe("a\n\u{202e}b"), "a��b");
        assert_eq!(localized("stopped"), "后台未启动");
        assert_eq!(localized("offline"), "网络离线");
    }
    #[test]
    fn transitions() {
        let mut s = demo();
        let mut n = Notices::default();
        for (state, count) in [
            ("login_required", 1),
            ("login_required", 0),
            ("offline", 1),
            ("reconnecting", 0),
            ("failed", 1),
            ("ready", 1),
            ("ready", 0),
            ("login_required", 1),
            ("logged_out", 0),
            ("ready", 0),
        ] {
            s.reply["details"]["Lab"]["state"] = json!(state);
            assert_eq!(n.changed(&s).len(), count);
            s.running = false;
            assert!(n.changed(&s).is_empty());
            s.running = true;
            assert!(n.changed(&s).is_empty());
        }
    }
}
