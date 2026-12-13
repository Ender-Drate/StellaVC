# 性能测试与实测结果

> 环境：Windows 11（AMD Ryzen 7 9800X3D，8C/16T），Go 1.27.5，服务端与客户端同机 loopback。
> 所有数字均由本仓库脚本实际跑出，原始输出见 `bench/results/perf-latest.txt`。
> loopback 数字**不代表**真实广域网表现：它排除 RTT、丢包与网卡限制，主要反映协议栈与用户态转发开销。

## 1. 方法

```powershell
pwsh -File bench/run.ps1 -BenchTime 2s
# 等价于：
go test ./test/perf/ -run xxx -bench . -benchtime 2s -count 1
```

| 基准 | 测量内容 |
| --- | --- |
| `BenchmarkTLSHandshake/{hybrid-required,classical-only}` | 真实 StellaVC TLS 配置下完整 TLS 1.3（含 mTLS 客户端证书）握手耗时与**字节数**（双向计数） |
| `BenchmarkTunnelThroughput/mtu{1280,1452}` | 通过 StellaVC 隧道上传 8 MiB 到本地 sink 的吞吐；同时用包装后的 UDP socket 统计**线上字节**，给出 `wire-pct-of-payload` |
| `BenchmarkSmallPackets` | 64 B 请求/响应往返（每包独占一次 QUIC 传输），报告 roundtrips/s |
| `BenchmarkUDPDatagram` | 1100 B UDP 数据报经 QUIC DATAGRAM 往返 |
| `BenchmarkRawTCPThroughput` | 无 VPN 的 loopback TCP 基线（同一进程、同一 sink），用于计算 StellaVC 的相对开销 |

说明：`wire-pct-of-payload` 只统计 UDP 载荷（QUIC 包）字节，不含 IP/UDP 头（每包 +28 B）。MTU 1280 时约每 1252 B 载荷一包，因此真实线上开销约为该值再加 2.2%。

## 2. 结果（2s benchtime，单次运行）

### 2.1 握手

| 策略 | 协商组 | 握手字节（双向合计） | 每连接握手耗时 |
| --- | --- | --- | --- |
| `hybrid-required` | X25519MLKEM768 | **3 935 B** | ≈ 0.87 ms |
| `classical-only` | X25519 | **1 797 B** | ≈ 1.44 ms |

- 混合握手比纯经典多 **2 138 B**（+119%）：一个 ML-KEM-768 公钥（1184 B）+ 密文（1088 B）与相关长度字段，扣除 X25519 公钥/点压缩后的净差。
- 耗时差异在本环境中被 TCP 拨号与调度噪声淹没（classical 反而更慢一次）；结论只取“混合模式的 CPU/字节开销可接受，握手仍在亚毫秒级”。
- 影响：DTLS/QUIC 初始包更大，若路径 MTU 为 1280 且网络丢包，握手可能多 1–2 个 RTT；服务端 `initial_packet_size` 默认 1280 已覆盖 IPv6 最小 MTU。

### 2.2 吞吐（8 MiB 单流，MTU 变体）

| 配置 | 吞吐 | 线上字节/载荷 |
| --- | --- | --- |
| StellaVC, MTU 1280 | **167 MB/s** | 102.8%（UDP 载荷层），含 IP/UDP 头约 +2.2% |
| StellaVC, MTU 1452 | **154 MB/s** | 102.8% |
| 无 VPN TCP 基线 | **2 153 MB/s** | — |

- StellaVC 吞吐约为裸 loopback TCP 的 **7.8%**：瓶颈是用户态 QUIC + 两次内存拷贝 + Go 调度，而不是密码学（AES-NI 下 AEAD 远快于该量级）。真实广域网（1 Gbps ≈ 125 MB/s）下 StellaVC 仍有余量。
- MTU 1452 未带来收益反而略降：loopback 无分片收益，而更大的 QUIC 包增加了拷贝粒度抖动；在真实路径上 1452 可减少每字节头部开销（约 0.2 个百分点），但需确认路径 MTU。
- 固定开销：每 QUIC 短包头约 1+4（PN）+16（AEAD tag）≈ 21–27 B，加 UDP/IP 28 B；MTU 1280 下每 1252 B 载荷约 50 B ≈ **4.0%**。

### 2.3 小包与 UDP

| 基准 | 结果 | 说明 |
| --- | --- | --- |
| 64 B 往返 | ≈ **7 900–9 400 roundtrips/s**（约 106–127 µs/次） | 每次一个 QUIC 包 + 一次读；受 Go 调度与 syscall 限制 |
| 1100 B UDP DATAGRAM | ≈ **3–9.5 MB/s**（差异来自同机并行任务） | 单包往返约 115–365 µs；UDP 无流控，丢包即丢 |

小包吞吐偏低（0.5–0.6 MB/s）是“每包一次系统调用/goroutine 唤醒”所致；若需要高频小包场景，可在应用层合并（本实现未做 Nagle 式聚合）。

## 3. 相对成本与取舍

- 混合握手字节 +119%，但会话密钥保护从“仅经典”提升到“经典或 PQ 任一安全即安全”。
- 可选填充（`padding.mode=buckets`）会把每个 UDP 数据报补到固定桶大小（默认 1280），带宽开销随实际载荷比例上升（小包场景可达数倍），默认关闭。
- 服务端 `rekey_after=1h` 会在连接空闲时重建混合握手；重连本身约 1 ms，代价可忽略，但**在途 TCP 流会中断**（见 08-limitations）。

## 4. 未做/未验证

- 未在真实广域网（高 RTT、丢包、抖动）与移动网络下测试；未测 10 Gbps 网卡饱和场景。
- 未与 WireGuard/OpenVPN 在同机对比（本机未安装其内核驱动/服务）；与主流实现的可比数据需要独立环境。
- 未测多客户端并发下的总吞吐（仅测 50 条并发流的正确性）。
- 数字为单次运行，存在 ±20% 波动（受同机后台任务影响）；复现请使用脚本并多次运行取中位数。

## 5. 仿真网络矩阵（RTT / 丢包 / MTU，2026-12-13）

条件：本机（Windows 11 / Ryzen 7 9800X3D）loopback 上叠加一个**用户态 UDP 损伤代理**（每方向固定时延、5% 随机丢包、保序发送），客户端经该代理连接本地服务端；单流传输 32 MiB（100 ms / 丢包场景为 16/2 MiB），UDP 为串行 ping-pong 50 次（1100 B）。

```
NVP_NETEM=1 go test ./test/perf -run TestNetemMatrix -v
```

| MTU | RTT | 丢包（每方向） | 握手 (ms) | 吞吐 (MB/s) | UDP 送达 |
| --- | --- | --- | --- | --- | --- |
| 1280 | 0 ms | 0% | 2.6 | 219.4 | 100% |
| 1280 | 20 ms | 0% | 82.9 | 63.0 | 100% |
| 1280 | 100 ms | 0% | 401.4 | 7.6 | 100% |
| 1280 | 20 ms | 5% | 83.6 | 0.24 | 90% |
| 1280 | 100 ms | 5% | 402.1 | 0.05 | 90% |
| 1452 | 20 ms | 0% | 82.9 | 62.5 | 100% |

解读与局限：

- **握手 ≈ 4×RTT**（TLS 1.3 + 客户端证书 + NVP HELLO/ACK），混合组本身没有额外 RTT；20 ms/100 ms 下分别为 83/401 ms。
- 吞吐在 20 ms 降到 63 MB/s、100 ms 降到 7.6 MB/s，符合 BDP 与慢启动的共同作用（8 MiB 流窗口 / 0.2 s = 40 MB/s 理论，实际受拥塞控制收敛速度限制）。
- **5% 每方向丢包（端到端约 9.75%）下吞吐塌到 0.24/0.05 MB/s**：QUIC 拥塞控制对随机丢包敏感，且本实现没有 FEC/抗丢包编码。这是 P1b 的主要优化点（拥塞控制策略、初始窗口、丢包恢复）。
- UDP 送达 100% / 90% 与设定丢包一致，说明 DATAGRAM 路径本身没有额外丢失。
- MTU 1280 与 1452 在无丢包 20 ms 下几乎相同（62–63 MB/s）；真实路径上需先确认 PMTU 再调大。
- 这是**仿真**，不是真实 ISP：时延由用户态代理逐包注入，不含运营商排队、抖动、突发丢包；数字用于相对比较与容量规划，不用于对外承诺。
- 同环境真实外网参考（**非 StellaVC**）：经本机 Clash Verge 代理访问 `speed.cloudflare.com`，RTT 0.32–0.74 s、下载约 3 MB/s，可视为当前出网链路的量级参考。
- 真实 `api.builddream.top:8443/udp` 未测：该端口按运营方要求未对外开放；需要真实网络列时再补。
## 6. 流控与缓冲调优（P1b，2026-12-13）

依据 §5：100 ms RTT 下单流仅 ~7.6 MB/s，5%/方向丢包下塌陷。P1b 把流控窗口与 relay 缓冲做成配置项并做 A/B 对比。

新增配置（默认值 = 调优前的行为，**不改变既有部署**）：

| 配置 | 默认 | 位置 |
| --- | --- | --- |
| `initial_stream_window` | 512 KiB | 服务端 `config.yaml` / 客户端 profile |
| `max_stream_window` | 8 MiB | 同上 |
| `initial_connection_window` | 2 MiB | 同上 |
| `max_connection_window` | 32 MiB | 同上 |
| `relay_buffer` | 32 KiB | 服务端 |

A/B 条件：仿真 20/100 ms RTT、无丢包、MTU 1280；上传 32/16 MiB、下载同样大小；**上传与下载使用独立连接**（避免上传后的流控/缓冲状态污染下载测量）。`tuned` = 4/32/16/128 MiB + relay 128 KiB；`windows-only` = 只调窗口；`relay-only` = 只把 relay 调到 128 KiB。

| 配置 | RTT | 上传 (MB/s) | 下载 (MB/s) |
| --- | --- | --- | --- |
| baseline | 20 ms | 60.7 | 62.5 |
| tuned | 20 ms | 66.9 | 64.9 |
| windows-only | 20 ms | 67.1 | 61.6 |
| relay-only | 20 ms | 61.8 | 60.5 |
| baseline | 100 ms | 7.59 | 7.60 |
| tuned | 100 ms | 8.30 | 8.28 |
| windows-only | 100 ms | 8.30 | 7.97 |
| relay-only | 100 ms | 7.97 | 7.96 |

结论：

- **流控窗口是唯一有效项**：20 ms +10%、100 ms +9%（上传），下载相近；收益来自初始窗口更快爬升，而不是上限不够（8 MiB 上限在 100 ms×1 Gbps 的 BDP≈12.5 MB 下确实偏小）。
- **relay 缓冲 32→128 KiB 无收益**（两 RTT 均与 baseline 持平），保持 32 KiB 默认，避免每流内存翻倍。
- 默认值暂不改变：收益 ~10% 且需要更多真实网络样本；高 BDP 链路（>100 ms 或多跳）建议在配置里显式启用 `tuned` 值。
- 未测/未改：内核 UDP 收发缓冲（Windows 无法可靠设置，需 Linux 主机验证）、丢包场景下的窗口调优、拥塞控制（quic-go 0.66 未暴露 CC 选择，仅 Reno/CUBIC 内部实现）。
## 7. h3/MASQUE 传输与 QUIC 对比（v1.1+）

h3 profile 的可选传输（`transport: h3`）在同一套用户态损伤工装下与默认 QUIC 对比（Windows 11 / Go 1.27.5 / loopback，单流上传，20/100 ms RTT，无丢包）：

| 传输 | RTT | 握手 | 单流吞吐 | UDP 送达 |
| --- | --- | --- | --- | --- |
| QUIC（默认，mTLS） | 20 ms | 84.4 ms | 63.06 MB/s | 100% |
| h3（令牌认证） | 20 ms | 41.9 ms | 55.86 MB/s | 100% |
| QUIC | 100 ms | 403.2 ms | 7.97 MB/s | 100% |
| h3 | 100 ms | 201.7 ms | 7.88 MB/s | 100% |

- h3 握手约为 QUIC 的一半：h3 = TLS 1.3（1 RTT）+ 首个 CONNECT；QUIC 还包含 NVP HELLO/ACK 与客户端证书（≈4 RTT）；
- 吞吐：20 ms 下 h3 低约 11%（HTTP/3 帧与每请求流开销），100 ms 下基本持平；UDP 送达无损；
- 回退路径（UDP 不可用 → HTTP/1.1 CONNECT over TLS）：TLS 握手 1.6 ms、隧道吞吐 665.74 MB/s（loopback），h3 探测失败到回退约 3.0 s；
- 数据来自 `test/perf`（`NVP_H3BENCH=1 go test ./test/perf -run TestH3VsQUIC`）与 `internal/server` 的 h3 测试，详见 [15-h3-masque-design.md](./15-h3-masque-design.md) §6.3；
- 仍为仿真/loopback，不代表真实 ISP；真实网络与主动探测对抗未评估。
## 8. `padding.mode=full` 的包长与开销

- 握手固定 1024B；UDP 数据报固定 **1200B**（`wire.MaxDatagramPayload`，受 MTU 上限约束）；
- 小包代价：64B 应用载荷 → 1200B StellaVC 数据报（约 18×）；大包（接近 1200B）几乎无额外开销；
- 只影响 UDP DATAGRAM 路径与握手；TCP 流（QUIC STREAM）内字节仍随业务变化；
- 实测（`internal/server/tm_batch2_test.go`）：`Datagram.Encode(64B payload, bucket=1200)` 长度为 1200B；e2e UDP 回显正常；
- 默认仍为 `padding.mode: off`；仅在确有包长分析威胁时启用。
## 10. 多端点切换与 pacing 实测

- 故障切换（主端点不可达、fallback 可用）：QUIC **3.014s**、h3 **3.002s**（单端点尝试上限 3s；含一次完整 fallback 握手）；
- pacing：`pacing_ms=5` 连发 5 个 UDP 数据报耗时 **22.1ms**（≥(5-1)×5ms），回显全部正常；
- jitter 未做吞吐测量；理论单关联 UDP 速率上限 ≈ `1000 / pacing_ms` 包/秒，平均延迟增加约 `jitter_ms/2`；
- 测试：`internal/server/tm_batch3_test.go`（`TestEndpointFailoverQUIC/H3`、`TestShapingPacing`）。