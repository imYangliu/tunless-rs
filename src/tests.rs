use crate::{atrust, auth::Store, browser, config::*, routing};
use serde_json::json;

fn isolated() -> tempfile::TempDir {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        root
    }
    #[cfg(windows)]
    {
        tempfile::tempdir().unwrap()
    }
}

#[test]
fn no_implicit_exposure() {
    for s in ["0.0.0.0:8080", "[::]:0", "192.0.2.1:1", "localhost:1"] {
        assert!(listen(s).is_err())
    }
    assert!(listen("0").unwrap().ip().is_loopback());
    for s in [
        "https://user@host",
        "http://host",
        "vpn.example/#secret",
        "vpn.example/?q=x",
    ] {
        assert!(gateway(s).is_err())
    }
    assert!(serde_yaml::from_str::<Config>("profiles: {test: {password: value}}").is_err());
    let c = Config::default();
    let mut f = Forward {
        direction: "remote".into(),
        via: "direct".into(),
        listen: "0".into(),
        target: "22".into(),
        ..Default::default()
    };
    assert!(c.validate_forward(&f).is_err());
    f.direction = "local".into();
    assert!(c.validate_forward(&f).is_ok());
    f.ssh = "unknown".into();
    assert!(c.validate_forward(&f).is_err());
}

#[test]
fn auth_state_is_exclusive_and_bound() {
    let root = isolated();
    let mut p = Profile {
        protocol: "anyconnect".into(),
        server: "vpn.example".into(),
        username: "abc".into(),
        auth_state_file: root.path().join("state").to_str().unwrap().into(),
        ..Default::default()
    };
    let s = Store::open("a", &p).unwrap().unwrap();
    s.store(json!({"cookie":"test-session"})).unwrap();
    assert!(Store::open("a", &p).is_err());
    drop(s);
    assert_eq!(
        Store::open("a", &p).unwrap().unwrap().data["cookie"],
        "test-session"
    );
    p.username = "other".into();
    assert!(Store::open("a", &p).is_err());
    p.username = "abc".into();
    p.server = "different.example".into();
    assert!(Store::open("a", &p).is_err());
}

#[cfg(unix)]
#[test]
fn reject_non_private_and_linked_state() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = isolated();
    let path = root.path().join("private");
    save(&path, b"test").unwrap();
    let link = root.path().join("other");
    symlink(&path, &link).unwrap();
    assert!(private_file(&link, false).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(private_file(&path, false).is_err());
}
#[test]
fn cas_callback_matches_gateway_and_domain() {
    let base = gateway("vpn.example").unwrap();
    let url = base
        .join("/passport/v1/auth/cas?sfDomain=lab&ticket=fixture")
        .unwrap();
    assert!(browser::validate(&base, &url, "lab", true).is_ok());
    assert!(browser::validate(&base, &url, "other", true).is_err());
    for bad in ["&ticket=x", "&sfDomain=lab", "#fragment"] {
        assert!(
            browser::validate(
                &base,
                &url::Url::parse(&format!("{url}{bad}")).unwrap(),
                "lab",
                true
            )
            .is_err()
        );
    }
    assert!(browser::validate(&gateway("other.example").unwrap(), &url, "lab", true).is_err());
}
#[tokio::test]
async fn routing_uses_first_match_and_pins_cidr() {
    let root = isolated();
    let path = root.path().join("config");
    save(
        &path,
        br#"profiles:
  vpn: {protocol: anyconnect, server: vpn.example}
policies:
  auto:
    rules:
      - {domain: public.example.org, via: direct}
      - {domain_suffix: example.org, via: vpn}
      - {cidr: 10.0.0.0/8, via: vpn}
"#,
    )
    .unwrap();
    let c = Config::load(&path).unwrap();
    let route = async |name: &str| routing::resolve(&c, name, 22, "", "auto").await.unwrap();
    assert_eq!(route("PUBLIC.example.org.").await.via, "direct");
    assert_eq!(route("a.example.org").await.dns, "backend");
    assert_eq!(route("10.2.3.4").await.rule_index, 3);
    assert_eq!(route("192.0.2.5").await.reason, "unmatched");
    assert!(
        routing::resolve(&c, "10.1.1.1", 22, "vpn", "auto")
            .await
            .is_err()
    );
    assert!(!c.yaml().unwrap().contains("default_profile"));
}
#[test]
fn atrust_ip_resource_scope() {
    let v = json!({"appInfo":[{"apps":[{"accessModel":"L3VPN","addressList":[{"protocol":"udp","host":"10.0.0.0/24","port":"52-54"}]}]}]});
    let ip = "10.0.0.5".parse().unwrap();
    assert!(atrust::allowed(&v, ip, 53, 17).is_some());
    assert!(atrust::allowed(&v, ip, 53, 6).is_none());
    assert!(atrust::allowed(&v, ip, 55, 17).is_none());
    assert!(atrust::allowed(&v, "10.0.1.5".parse().unwrap(), 53, 17).is_none());
}

#[test]
fn managed_ssh_alias_preserves_existing_config() {
    let root = isolated();
    let dir = root.path().join(".ssh");
    private_dir(&dir).unwrap();
    let main = dir.join("config");
    let existing = b"Host preserved\n  User existing\n";
    save(&main, existing).unwrap();
    let config = root.path().join("private config");
    let mut entry = crate::alias::Alias {
        name: "lab",
        via: "campus",
        host: "compute.example",
        user: "fixture",
        port: 22,
    };
    entry.install(root.path(), &config).unwrap();
    let after = std::fs::read(&main).unwrap();
    assert!(after.ends_with(existing));
    assert!(entry.install(root.path(), &config).is_err());
    entry.name = "preserved";
    assert!(entry.install(root.path(), &config).is_err());
    entry.name = "../bad";
    assert!(entry.install(root.path(), &config).is_err());
    assert_eq!(after, std::fs::read(&main).unwrap());
}
