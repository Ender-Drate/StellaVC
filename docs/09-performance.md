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
