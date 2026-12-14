# tunless-rs

[Tunless](https://github.com/imYangliu/tunless) 的**实验性独立 Rust 实现**。

提供一个 `tunless` 单文件可执行程序，CLI、后台、用户态 VPN 会话、混合代理与 SSH 转发均在 Rust 中独立实现。安装和运行无需 Go、OpenConnect、系统 TUN 或管理员权限。

> **定位说明**：本仓库为实验性实现，当前主力与默认发布版本仍为主仓库 [imYangliu/tunless](https://github.com/imYangliu/tunless)（Go 实现）。两版共用配置格式，各自启动自己的后台。同机 SSH 性能对照见 [PERFORMANCE.md](PERFORMANCE.md)。

## 构建和试用

需要稳定版 Rust（1.95+，edition 2024）、Cargo 和平台的 C 编译工具。在仓库根目录运行以下命令：

```sh
cargo build --release --locked
TUNLESS="$PWD/target/release/tunless"
"$TUNLESS" --help
"$TUNLESS" version
```

Windows 可执行文件为 `target\release\tunless.exe`。Unix 用户可以将单个可执行文件复制到自己的程序目录。注册用户服务前先固定程序路径。

首次试用建议用单独的配置目录和名称，避免与 Go 版复用同一 socket、监听端口和认证文件：

```sh
CFG="$HOME/.config/tunless-rust/config.yaml"
"$TUNLESS" setup vpn.example.edu --config "$CFG" --name campus-rs
"$TUNLESS" status --config "$CFG" --json
"$TUNLESS" doctor --config "$CFG" --via campus-rs host.internal.example 22
"$TUNLESS" stop --config "$CFG"
```

运行 `tunless setup` 打开完整向导。终端会隐藏密码输入。只在已向管理员核实证书指纹后确认专用隧道证书。SSH 别名和登录自启动均需主动选择。若后台已经运行，添加配置只会写入磁盘，运行 `tunless restart` 才会切换到新配置并中断现有连接。

## 功能与验证范围

| 能力 | Rust 实现和已有证据 |
| --- | --- |
| 配置 | 读取 Tunless YAML。支持 `setup`、`add`、`remove`、`profile`、`config`、`auth-info`。测试覆盖增删、端口修改、拒绝覆盖、配置过期、认证方式发现。 |
| AnyConnect | HTTPS XML 用户名密码、认证组或 cookie，CSTP 地址、MTU、DNS、保活和 DPD。回环测试覆盖登录、恢复、断线重连、SSH 传输、UDP、ICMP。 |
| aTrust | 密码、CAS、SID 缓存、周期刷新、资源和节点选择、TCP 与 IPv4 L3。模拟网关覆盖密码、模拟浏览器回调、TLS 固定证书、TCP、UDP 和 ICMP。 |
| 路由和代理 | 按域名、后缀或 CIDR 顺序分流，固定 VPN，SOCKS5 TCP/UDP、HTTP、CONNECT、SSH ProxyCommand。测试覆盖逐字节转发、半关闭、拒绝无授权目标。 |
| SSH | 原生密钥、密码环境变量、Unix SSH agent、`known_hosts`，正向与反向转发、共享会话、直接 VPN 转发。临时 SSH 服务验证了密钥认证、错误主机密钥拒绝、共享双向转发。 |
| 运维 | `serve`、`start`、`stop`、`restart`、`connect`、`disconnect`、`reconnect`、`login`、`logout`、`status`、`logs`、`ping`、`tcping`、`doctor`。支持监控、流量计数和后台配置变更提示。 |
| 系统集成 | launchd、systemd 用户服务、Windows 登录任务，macOS 和 Windows 托盘控制（基础静态菜单，仅构建检查）。 |

### 迁移边界

- 未在真实校园网关、真实浏览器 SSO、长期运行或外部 TUN 共存条件下验收。不同网关的额外 MFA、SAML、设备合规校验、aTrust 专有扩展和 0-RTT 不能保证兼容。遇到不支持的挑战会停止登录。AnyConnect 数据通道使用 TLS/CSTP，未实现 DTLS。
- 使用 Tokio、用户态 smoltcp 和 rustls。没有创建内核 TUN，也没有启用 TUN GSO/GRO、io_uring 或 eBPF。性能结果见[对照测试](PERFORMANCE.md)。
- 代理只监听回环。普通 HTTP 请求使用 `Connection: close`，不支持 Upgrade。HTTPS 通过 CONNECT 转发。策略的 CIDR 规则可能使用系统 DNS，固定 VPN 的目标解析只走 VPN 资源或隧道 DNS。
- 不保证 CLI 帮助文本、诊断字段、菜单布局、IPC 或认证文件的跨实现互换。不要同时启动两版管理同一个配置。Unix 上默认读取 `~/.config/tunless/config.yaml`，配置写操作要求父目录 0700、已有文件 0600。重新保存会规范化 YAML 并丢弃注释。
- TLS 默认使用 WebPKI 公共根证书，可以用 `SSL_CERT_FILE` 补充 PEM 信任根。aTrust 的 `tunnel_certificate_file` 限定为已确认的叶证书，还会检查 DNS 身份、有效期和用途。不会安装系统根证书。CAS 的专用浏览器会话与 VPN 认证状态分别保存，`logout` 不会退出浏览器中的身份提供商账号。

## 隔离测试

在仓库根目录按顺序执行。CLI 测试使用临时 HOME、独立 IPC、回环地址和临时身份。网关测试需要 Unix、Python 3.10+ 与 OpenSSL 3。浏览器替身仅实现测试所需的本地调试协议。SSH 测试另需在虚拟环境安装 AsyncSSH。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
cargo build --locked --release
python3 -B tests/smoke.py
python3 -B tests/gateways.py
python3 -m venv .audit/ssh-test
.audit/ssh-test/bin/python -m pip install asyncssh==2.24.2
.audit/ssh-test/bin/python -B tests/ssh.py
```

协议字段和公开常量参照主仓库中的 [aTrust 实现](https://github.com/imYangliu/tunless/tree/main/third_party/zju-connect/client/atrust)与 [AnyConnect 实现](https://github.com/imYangliu/tunless/tree/main/third_party/sing-openconnect)。运行时不调用任何 Go 代码或第三方 VPN 包。
