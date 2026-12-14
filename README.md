# tunless-rs

[Tunless](https://github.com/imYangliu/tunless) 的**实验性独立 Rust 实现**。

提供一个 `tunless` 单文件可执行程序，CLI、后台、用户态 VPN 会话、混合代理与 SSH 转发均在 Rust 中独立实现。运行无需 Go、OpenConnect、系统 TUN 或管理员权限。AnyConnect 的可选 DTLS 通道需要本机 OpenSSL 3 动态库。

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

运行 `tunless setup` 打开完整向导。每个子命令有独立的 `--help`。全局 `--config FILE` 可放在子命令前后。终端会隐藏密码输入。只在已向管理员核实证书指纹后确认专用隧道证书。SSH 别名和登录自启动均需主动选择。若后台已经运行，添加配置只会写入磁盘，运行 `tunless restart` 才会切换到新配置并中断现有连接。

## 功能与验证范围

| 能力 | Rust 实现和已有证据 |
| --- | --- |
| 配置 | 读取 Tunless YAML。支持 `setup`、`add`、`remove`、`profile`、`config`、`auth-info`。已有 YAML 按语法节点定位修改，保留注释、空行和未改动的内容。写入前重新解析、比对配置和原文件。测试覆盖增删、端口修改、拒绝覆盖、配置过期和认证方式发现。 |
| AnyConnect | HTTPS 跳转、多轮 XML 表单、认证组、密码、终端二次验证和 cookie 恢复。回环测试覆盖 CSTP 地址、MTU、DNS、DPD、流式 deflate、DTLS 1.2 数据与 UDP 不通时的回退。 |
| aTrust | 密码、CAS、SID 缓存、周期刷新、最长域名后缀、发布的 DNS 记录、AddrPretend 和 IPv4 L3。L3 重新握手分配的 IP 变化会触发会话重建。回环测试覆盖域名与 IP 两种 TCP 目的地址、模拟浏览器回调、固定证书、UDP 和 ICMP。 |
| 路由和代理 | 按域名、后缀或 CIDR 顺序分流，固定 VPN，SOCKS5 TCP/UDP、HTTP、CONNECT、SSH ProxyCommand。测试覆盖逐字节转发、半关闭、拒绝无授权目标。 |
| SSH | 原生密钥、密码环境变量、Unix SSH agent、Windows OpenSSH agent 本地命名管道、`known_hosts`，正向与反向转发、共享会话、直接 VPN 转发。Windows 优先使用 `SSH_AUTH_SOCK` 指定的本地管道，未设置时使用 `\\.\pipe\openssh-ssh-agent`。需在 Windows 上验证。 |
| 运维 | `serve`、`start`、`stop`、`restart`、`connect`、`disconnect`、`reconnect`、`login`、`logout`、`status`、`logs`、`ping`、`tcping`、`doctor`。支持状态表、流量速率、分阶段诊断、离线检测和唤醒恢复。 |
| 系统集成 | launchd、systemd 用户服务、Windows 登录任务。macOS 和 Windows 中文托盘每 2 秒读取配置、后台和登录启动状态。支持各 VPN 操作、复制代理地址、打开文件、独立自启动和状态通知。已测试菜单模型与通知转换，原生桌面操作待实机验证。 |

### 查看状态和定位故障

```sh
tunless status --text --config "$CFG"
tunless --config "$CFG" status --watch --interval 1s --count 5
tunless doctor --config "$CFG" --json --via campus-rs host.internal.example 22
tunless tray --self-test
```

- `status` 在终端显示表格。重定向时默认输出 JSON，`--text` 可强制显示表格。`--watch` 从第二个可比样本起显示速率，加 `--json` 则每行输出一个快照。重连时 `details` 包含 `reason`、`attempt` 和下一次重试时间 `retry_at`。
- `doctor` 按选择器检查配置、后台、路由、DNS、VPN 会话、目标 TCP、SSH 或转发。失败时返回非零退出码。JSON 报告的 `checks` 包含阶段、状态、消息和适用的错误码及建议。`dns` 的 `info` 仅说明解析方式。目标端口检查不发送应用数据。
- 后台每 3 秒枚举本机接口，连续两次观察到相同变化后处理。墙钟间隔超过 25 秒视为唤醒。网络错误按 1、2、4、8、16、32、60 秒退避。恢复联网后清理隧道 DNS 缓存并立即重试需要恢复的会话。空闲、已暂停、已退出登录和需要登录的配置不会自动启动。
- `tray --self-test` 仅检查展示模型。托盘使用每份配置单独的锁。托盘自启动使用独立的 `.tray` 后缀，退出托盘保留后台。Rust 版保留 `dev.tunless.rust.*`、`\\.\pipe\tunless-rust-*`、`rust-events.jsonl` 和 `browser-rust`。

### 迁移边界

- 未在真实校园网关、真实浏览器 SSO、长期运行或外部 TUN 共存条件下验收。不同网关的额外 MFA、SAML、设备合规校验、aTrust 专有扩展和 0-RTT 不能保证兼容。遇到不支持的挑战会停止登录。
- AnyConnect 每轮最多跟随 5 次 HTTPS 跳转，最多 8 轮表单。初始化跨来源跳转会清空 Cookie，含凭据的请求禁止跨来源重放。认证后的 HTTPS 来源随 cookie 保存并用于 CSTP。OTP 等额外输入需要交互终端。
- CSTP 支持带累计 Adler-32 校验的 deflate，解压上限为协商的 MTU。未实现 LZS 或 LZ4。DTLS 支持通过会话 ID 和主密钥恢复 DTLS 1.2 的 AES-GCM 套件。未实现 PSK-NEGOTIATE、旧版 DTLS 和独立 DTLS 重协商。DTLS 不可用、握手失败或 DPD 超时会回退至 TLS/CSTP，切换期间可能丢包。
- 可选 DTLS 动态加载 OpenSSL 3。macOS 使用 Homebrew 的 `/opt/homebrew/opt/openssl@3/lib` 或 `/usr/local/opt/openssl@3/lib`，Linux 使用 `libssl.so.3` 和 `libcrypto.so.3`，Windows x64 在程序目录查找 `libssl-3-x64.dll` 和 `libcrypto-3-x64.dll`。
- 使用 Tokio、用户态 smoltcp 和 rustls。没有创建内核 TUN，也没有启用 TUN GSO/GRO、io_uring 或 eBPF。性能结果见[对照测试](PERFORMANCE.md)。
- 代理只监听回环。普通 HTTP 请求使用 `Connection: close`，不支持 Upgrade。HTTPS 通过 CONNECT 转发。策略的 CIDR 规则可能使用系统 DNS，固定 VPN 的目标解析只走 VPN 资源或隧道 DNS。
- 不保证 CLI 帮助文本、诊断字段、菜单布局、IPC 或认证文件的跨实现互换。不要同时启动两版管理同一个配置。Unix 上默认读取 `~/.config/tunless/config.yaml`，配置写操作要求父目录 0700、已有文件 0600。复杂 YAML（如依赖别名的映射）无法安全定位或比对时会拒绝写入。
- TLS 默认使用 WebPKI 公共根证书，可以用 `SSL_CERT_FILE` 补充 PEM 信任根。aTrust 的 `tunnel_certificate_file` 限定为已确认的叶证书，还会检查 DNS 身份、有效期和用途。不会安装系统根证书。CAS 的专用浏览器会话与 VPN 认证状态分别保存，`logout` 不会退出浏览器中的身份提供商账号。

## 隔离测试

在仓库根目录按顺序执行。CLI 测试使用临时 HOME、独立 IPC、回环地址和临时身份。网关测试需要 Unix、Python 3.10+、C 编译器、pkg-config 和 OpenSSL 3 开发文件。测试会在临时目录编译 `tests/dtls_peer.c`，只与回环 UDP 套接字通信。浏览器替身仅实现测试所需的本地调试协议。SSH 测试另需在虚拟环境安装 AsyncSSH。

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
