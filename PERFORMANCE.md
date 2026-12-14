# 独立 Rust 与 Go 的 SSH 性能对照

2026-12-15 在同一台 Apple M5、macOS arm64 上完成两轮对照。Go 基线为 `2186a5f`，Rust 构建对应 `4a56a95`。两版各自运行 CLI 和常驻后台。工具链为 Go 1.27.3、Rust 1.99.1、Python 3.15.2。

**建议保留 Go 为默认版本。** 在两档模拟链路上，两版吞吐差异均小于 1.5%，Rust 从启动 ProxyCommand 到完成 SSH 认证多用约 21 至 43 ms。不限速回环中，Rust 的上传中位数为 Go 的 3.22 倍。这个优势在限速链路上没有重现。

## 结果

表中是两轮共 88 次正式测量的分组中位数。上传和下载均按 SSH 应用载荷计算，使用十进制 Mbps。时间单位为毫秒。每次测量都包含双向传输。原始数据见 [samples.csv](tests/samples.csv)。

| 模拟链路 | 每版次数 | Go 上传 | Rust 上传 | Go 下载 | Rust 下载 | Go 建连 | Rust 建连 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 不限速回环 | 18 | 664.07 | 2139.25 | 1103.58 | 1134.18 | 8.97 | 6.99 |
| 100 Mbps，RTT 20 ms | 12 | 92.92 | 94.28 | 92.66 | 92.30 | 117.16 | 160.49 |
| 500 Mbps，RTT 10 ms | 14 | 455.72 | 453.04 | 454.52 | 457.09 | 64.53 | 85.55 |

不限速结果受主机状态影响。两轮分别测得 Go 上传 732 和 546 Mbps，Rust 上传 2233 和 1966 Mbps。带限速时，两轮都观察到了类似的握手差距。还需抓取分阶段计时才能确认原因。

### 怎么测的

- 同一 SSH 测试程序分别启动两个版本的 `tunless proxy-command`，经各自的私有 IPC、VPN 后台、用户态 TCP 栈、AnyConnect CSTP 和 TLS 连接同一个本地测试网关。两侧协商到 TLS_AES_128_GCM_SHA256。两版都只为回环基准配置 `insecure: true`。单独的网关功能测试启用了证书校验。
- SSH 客户端校验临时主机密钥。计时从启动 ProxyCommand 开始，到 SSH 认证完成为止。VPN 会话已经预热，结果不含首次登录、浏览器或 MFA 耗时。本对照使用相同的外部 SSH 测试客户端，未测内置 SSH 转发的加密性能。
- 每档每版先丢弃一轮预热。使用固定随机种子打乱 Go 与 Rust 的运行顺序，每次 SSH 连接先各预热 2 MiB，再交替改变上传和下载的先后顺序。不限速、100 和 500 Mbps 三档的每方向载荷分别为 32、8 和 12 MiB。双方逐字节校验并等待回执。
- CSV 的 `run=1,2` 为正式测量。`run=3` 是额外 6 次单段丢包检查，每方向 1 MiB。每个连接累计上传约 2.5 MiB 时丢弃一个内层 TCP 段。六次均完成校验，未纳入吞吐汇总。`packets`、`payload`、`overlap` 和 `omitted` 是网关记录的上行 TCP 统计，含预热和协议开销。
- 文件大小约为 Go 23.8 MiB，Rust 10.2 MiB。Rust release 开启 strip，Go 沿用 `make build`。链接参数有差异。没有测量 CPU、内存、并发上限、真实广域网或 aTrust 性能。这里的差异包含不同 TCP 栈、TLS 库、运行时和程序实现的共同影响。

## 复现

在仓库根目录运行，使用 macOS 或 Linux。对照工具复用[实验分支的网关与 SSH 探针](https://github.com/imYangliu/tunless/tree/758216269a1a39844083799c0e1b780c10ab0f53/experiments/ssh-tunnel)，不运行原型客户端。Go 只用于构建基线和测试工具。将夹具解包在仓库的忽略目录内，以便读取根目录 go.mod。

```sh
cargo build --release --locked
# 并在主仓库 tunless 中运行 make build 后，通过 --go-bin 指定 Go 版二进制路径
python3 -B tests/compare.py --go-bin ../tunless/build/bin/tunless "$fixture/experiments/ssh-tunnel" > "$fixture/1.jsonl"
python3 -B tests/compare.py --go-bin ../tunless/build/bin/tunless "$fixture/experiments/ssh-tunnel" \
  --smoke --drop-one > "$fixture/drop.jsonl"
```

## 功能核查

Go 版通过仓库 verify 脚本及 `make check`。Rust 版通过格式、Clippy、7 项单元测试、CLI、TLS 模拟网关、CAS 浏览器替身、临时 SSH 服务和原有 ProxyCommand 数据流测试。Linux x86_64 和 Windows x86_64 GNU 目标通过 `cargo check --all-targets`，实际运行测试在 macOS arm64 上进行。

原样运行 `tests/equivalence.py` 未通过逐字比较。差异集中在三段帮助输出和初始状态。Rust 增加了实现标记、配置过期标志和状态时间，服务启动时间也随进程变化。用同一 Go 二进制运行两次同样会看到启动时间差异。测试中的二进制流、直连与分流、故障响应和停止清理一致。没有修改原测试来忽略这些差异。
