# Nowhere Killer

Nowhere Killer 是一个命令行工具，用于从 pcap、pcapng 文件或实时网络接口中被动识别 [Nowhere](https://github.com/NodePassProject/Nowhere) 的 NW3 握手。它支持 TCP 和 QUIC，默认只报告高置信度匹配，不需要共享密钥。

## 快速开始

需要 Rust 1.85 或更高版本以及 libpcap。macOS 自带 libpcap；Debian 和 Ubuntu 需安装 `libpcap-dev`。在仓库根目录构建，然后将 `capture.pcap` 换成自己的抓包文件：

```sh
cargo build --release --locked
./target/release/nowhere-killer scan capture.pcap
```

扫描结果会列出传输类型、客户端、服务端及命中的特征。要把事件保存为 JSONL，可使用 `--json`；每行是一个事件，扫描摘要会单独写到标准错误：

```sh
./target/release/nowhere-killer scan capture.pcapng --json > findings.jsonl
```

比较各档检出数时，可用 `--min-confidence low --json` 一次扫描，并用 `2> summary.json` 保存摘要。`by_transport_confidence` 按每条已报告流达到的最高置信度计数，例如 `summary.json` 中的 `by_transport_confidence["morph-quic"].high` 是最终达到 `high` 的 Morph QUIC 流数。`events` 包含置信度升级事件；`truncated_packets` 表示抓包记录中保存长度小于原始长度的包数，不包括完全没抓到的包。

## 实时抓包

先列出本机接口，再把示例中的 `en0` 换成要监听的接口。实时抓包需要该接口的抓包权限。

```sh
./target/release/nowhere-killer interfaces
sudo ./target/release/nowhere-killer live en0 --count 1000
```

`scan` 和 `live` 都支持 `-f` 指定 BPF 过滤表达式。例如，`-f 'host 192.0.2.10'` 保留该地址收发的流量。分析握手时应同时保留两个方向。

## 如何解读结果

| 报告中的 `transport` | 匹配依据 |
| --- | --- |
| `tls-tcp`、`quic` | 从 ClientHello 读取客户端声明的协议。只有 ALPN 列表仅含 `nw3`、版本声明与当前 Vector 的 TLS 1.3 配置一致且未声明 early data 时，才报 `high`。 |
| `morph-tcp`、`morph-quic` | 根据握手的双向流量形态推断。TCP 比对起始数据和后续记录长度；QUIC 比对连续报文的方向、长度和顺序。 |

`signals` 列出本次匹配的依据，`score` 是规则分数，不是识别概率。原生协议命中说明客户端声明了相应协议；Morph 命中则是统计判断。两者都不能单凭一次告警证明隧道已成功建立。

若希望查看默认门槛以下的线索，可用 `--min-confidence medium` 或 `--min-confidence low`。若抓包开始时握手已经结束，或丢包、TCP 段合并导致关键特征缺失，检测器可能没有输出。

## 测试与许可

运行 `cargo test --locked --all-targets` 可执行单元测试和基于合成抓包的 CLI 集成测试。项目使用 [GPL-3.0-only](LICENSE) 许可证。
