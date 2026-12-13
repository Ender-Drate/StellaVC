# 15 · h3/MASQUE 可选传输 profile 设计（P3）

> 时间：2026-12-13
> 状态：**设计稿，不包含实现**。默认传输（QUIC + mTLS + StellaVC 控制帧）保持不变。
> 结论先行：推荐做**可选的 HTTP/3（MASQUE）传输 profile**：ALPN 为 `h3`、UDP/443、同源提供 cover site、TCP 走 HTTP/3 CONNECT、UDP 走 CONNECT-UDP + capsules/datagrams；设备认证从 mTLS 换成 TLS 内的短生命周期能力令牌（与 P2b 续期句柄同源派生）。**明确接受**认证强度低于默认 mTLS，且不承诺绝对不可识别。

---

## 1. 目标与非目标

**目标**：让被动 DPI 看到的是"访问一个普通 HTTP/3 站点"；主动探测得到与普通 Web 服务一致的行为；实现可开关、可回退、可量化。

**非目标**：

- 不隐藏"使用 VPN"与服务端 IP；不抵抗定向主动探测/流量关联；
- 不引入自研混淆/加密；不做域前置、证书伪造；
- 不改变管理面（Passkey/TOTP/CSRF）与默认传输的安全属性。

## 2. 威胁模型增量

| 对手 | 能做什么 | 本 profile 的影响 |
| --- | --- | --- |
| 被动 DPI | 按 ALPN/端口/握手特征分类封锁 | 从 `stellavc/1` + 非 443 端口 + 客户端证书，变成 `h3` + 443/udp + 无客户端证书 |
| 主动探测器 | 主动连接服务端观察响应 | 返回 cover site 的 200/404/401，与普通站点一致 |
| 流量分析 | 体积/时序/连接模式 | 仍可推断"在用代理"；padding/整形只能缓解 |
| 服务端/托管商 | 看到真实目的地 | 不因传输层改变 |

## 3. 现状为什么会被识别

1. ALPN `stellavc/1`（ClientHello 明文可见）；
2. 服务端要求**客户端证书**（普通网站不会）；
3. 握手后是自定义帧，不是 HTTP/3 帧；
4. QUIC transport parameters 与主流浏览器/服务端不同；
5. 端口 8443/8444 而非 443；无 cover site；
6. 混合握手 ClientHello 明显偏大（ML-KEM 公钥）。

## 4. 路线对比

| 路线 | 做法 | 伪装强度 | 主要代价 |
| --- | --- | --- | --- |
| **A. MASQUE/HTTP-3（推荐）** | 真跑 h3：CONNECT（TCP）+ CONNECT-UDP（RFC 9298）+ capsules/datagrams | 高：DPI 看到的就是 h3 | 需要实现 h3 服务端代理语义；认证模型需改造 |
| B. WebTransport | h3 上的 WebTransport 会话承载流/数据报 | 中高，但 WebTransport 流量罕见、TP 指纹特殊 | 仍需 h3 基础设施；浏览器语义不贴合代理 |
| C. 仅改 ALPN/去 mTLS | 不实现 h3 帧，只伪装外层 | 低：主动探测/协议解析可识破 | 收益小，不建议 |

**选择 A**：标准协议、语义完整、有现成 building blocks（quic-go 的 capsule/datagram，Go 标准库的 h2 CONNECT 回退）。

## 5. 推荐架构

```
客户端 ── QUIC/UDP 443 (ALPN h3) ──▶ h3 服务端（同一进程，可选监听）
  GET /                → 200 cover site（静态页）
  GET /api/...         → 404/401（普通 Web 行为）
  CONNECT host:port    → TCP 双工隧道（HTTP/3 CONNECT）
  CONNECT-UDP ?target= → UDP 关联（RFC 9298 + capsules + H3 datagrams）
  认证：Authorization: Bearer <设备能力令牌>（TLS 内，短生命周期）
```

要点：

1. **认证**：不使用客户端证书（最强指纹之一），改为 TLS 内 bearer 令牌。令牌由 master key 派生（与 P2b `renew_handle` 同一机制，scope 不同），绑定 `deviceID + serial`，随证书续期自动轮换；服务端校验设备未吊销 + 订阅有效 + 限速。
2. **服务端身份**：客户端仍验证服务端证书（系统 CA 或 SPKI pin）；管理面证书/密钥体系不变。
3. **cover site**：同源提供真实静态站点；未认证探测得到 404/401；`/api/v1/sub` 等端点继续由现有 HTTPS 反代提供。
4. **端口**：UDP/443（nginx 用 TCP/443，不冲突）；可配置。
5. **传输参数对齐**：`InitialPacketSize` 1452/1500、流上限、idle timeout、GREASE；0-RTT/session ticket 是否开启需权衡"浏览器真实感"与"每次混合 KEM"（默认关闭，h3 profile 可配置并显式告警）。
6. **回退**：UDP 被封时用 **HTTP/2 CONNECT over TCP/443**（Go 标准库支持），日志显式记录降级；不允许回退到明文。

## 6. quic-go v0.66 能力核查（实现风险）

已核对模块源码：

| 能力 | 状态 |
| --- | --- |
| ALPN `h3`、`http3.Server` / `http3.Transport` | 内置 |
| HTTP/3 DATAGRAM（RFC 9297）、`EnableDatagrams` | 内置 |
| Capsule 协议解析/写入（`CapsuleParser`、`WriteCapsule`、`Capsule-Protocol`） | 内置 |
| 客户端 Extended CONNECT 能力探测（`WaitForExtendedConnect`） | 内置 |
| **服务端 CONNECT / CONNECT-UDP 请求处理** | **未内置**，需基于 `http3.RawServerConn` / `RequestStream` 实现，或引入 WebTransport 库 |
| HTTP/2 CONNECT（回退） | Go `net/http` 标准库支持（服务端 + 客户端） |

结论（P0 已实测）：**可行**。`http3.HTTPStreamer` 让 handler 接管流（读写 DATA 帧、收发 H3 datagram），`RequestStream` 让客户端发送 CONNECT / Extended CONNECT 并读取响应；P0 spike 已在 quic-go v0.66 上跑通 TCP CONNECT 与 CONNECT-UDP，**无需**第三方 WebTransport 库。详见 6.1。

## 7. 指纹对齐清单

- ALPN 仅 `h3`；TLS 1.3；混合组保持（不因伪装放弃 PQ）。
- 端口 443/udp；`InitialPacketSize` 与主流一致；`MaxIncomingStreams` 等 TP 贴近常见值。
- 无客户端证书；证书链长度正常；SNI 为 cover site 域名。
- 响应头：普通 `Server`、`Content-Type`、`Cache-Control`；错误页与站点一致。
- 可选：`client-fingerprint`（uTLS/uquic）——需单独评估维护成本，不作为首期依赖。
- 不隐藏：连接时长、体积分布、服务端 IP。

## 8. 认证与降级策略

- 令牌：`HMAC-SHA256(master, "h3-transport" | deviceID | serial)`，作用域仅传输；泄露后仅能用到该设备被吊销/续期为止；
- 服务端每请求校验：设备未吊销、订阅有效、令牌匹配、限速；
- 策略：h3 profile 至少保留混合 KE（`hybrid-required`），失败即拒绝，不静默降级到经典组或明文；h2 回退同样要求 TLS 1.3 + 混合组。
- 安全等级声明：h3 profile 的**设备认证强度低于默认 mTLS**（无客户端证书、无设备私钥持有证明），只作为抗 DPI 的可选模式，默认关闭。

## 9. 分阶段计划

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| P0（spike） | quic-go 上跑通 h3 CONNECT + CONNECT-UDP capsule 转发；确认服务端实现路径与工作量 | TCP/UDP 经 h3 隧道跑通；抓包 ALPN=h3、无 CertRequest |
| P1 | `transport: h3` 配置 + 服务端 h3 监听 + cover site + 令牌认证；客户端拨号与代理 | e2e：SOCKS/HTTP 经 h3 访问目标成功 |
| P2 | 指纹对齐（端口/TP/ALPN/错误页）、主动探测行为、`--debug` 指纹对比报告 | 主动探测返回与普通站点一致 |
| P3 | h2 CONNECT 回退、padding/定长、连接复用 | 回退可用且日志显式 |
| P4 | 评估：nDPI/Zeek/自建分类器；吞吐/延迟/CPU 对比 | 报告 + 残余风险写入 docs/08 |

## 10. 评估指标与已有基线

- 分类器：nDPI/Zeek 对 h3 profile 的判定（期望 QUIC/HTTP3，而非未知/VPN）；主动探测脚本（随机路径、错误令牌）；
- 性能：握手字节/RTT、单流吞吐、CPU；目标"额外开销 ≤ 10%，握手 RTT 不增加"作为 P1 验收；
- 已有真实测量（可直接作为对比基线）：
  - P1 仿真矩阵：20 ms RTT 单流 63 MB/s、100 ms RTT 7.6 MB/s；5%/方向丢包下 0.24/0.05 MB/s；
  - P2a：Ed25519 mTLS 握手 4 009 B / 0.52 ms，ML-DSA-65 20 877 B / 1.65 ms；
  - P2b：设备证书续期 3.0–4.7 ms、响应 1 927 B；客户端续期往返 5.6–13.4 ms。

## 11. 风险与合规

1. **不可保证不可识别**：MASQUE 流量占比低、目标集中本身就是特征；定向主动探测/流量关联无法消除。
2. **认证降级**：h3 profile 去掉 mTLS，设备私钥不再参与认证；必须以"可选 + 显式告警 + 默认关闭"呈现。
3. **托管商 AUP/法律**：伪装流量可能违反服务条款；cover site 需要真实内容与证书维护。
4. **实现风险**：quic-go 未内置服务端 CONNECT-UDP 处理；若 spike 失败需改用 WebTransport 或自研 framing（成本上升）。
5. **性能回归**：h3 帧 + capsule 封装会增加开销，需用 P1 工装量化。
6. **管理面不变**：Passkey/TOTP/CSRF/审计继续适用；h3 令牌不进入管理面。

## 12. P0 需要回答的问题

1. quic-go `RawServerConn` 是否能安全地接管 CONNECT-UDP 请求流并读写 capsules？并发/背压如何？
2. TCP CONNECT 在 quic-go http3 server 上如何暴露双工字节流？是否需自定义 `RequestStream` 处理？
3. CONNECT-UDP 与 H3 DATAGRAM 的关联（quarter stream ID）在 quic-go 中的 API 形态？
4. 客户端 `http3.Transport` 是否支持发送 CONNECT 与读取响应体作为隧道？不支持时的替代路径？
5. cover site 与代理端点同源时，探测者能否通过 SNI/证书/响应头区分？需要什么最小响应策略？

## 6.1 P0 spike 实测（2026-12-13，已通过）

代码：`test/h3spike/spike_test.go`（opt-in，默认 skip）

```
NVP_H3SPIKE=1 go test ./test/h3spike -run Spike -v -count=3
```

结果（Windows 11 / Go 1.27.5 / quic-go v0.66.0 / 本机 loopback）：

| 指标 | 值 |
| --- | --- |
| ALPN | `h3` ✅ |
| 客户端证书 | 0（服务端观测到 0，无 `CertificateRequest` 需求）✅ |
| QUIC + HTTP/3 握手 | 0.52–12.6 ms（首次冷启动 12.6 ms，热态约 1 ms） |
| 握手字节 | 4 608–4 640 B（客户端 UDP 收发合计） |
| TCP CONNECT 隧道 | 8 MiB echo 209–228 MB/s（loopback） |
| CONNECT-UDP（`:protocol=connect-udp` + H3 datagram） | 50/50 回显成功，平均 RTT 50 µs–1.07 ms |

实现要点（已验证可用）：

- 服务端：`http3.Server{EnableDatagrams: true}`；handler 收到 `CONNECT` 后 `WriteHeader(200)` + `Flush`，再用 `w.(http3.HTTPStreamer).HTTPStream()` 接管流做双工转发；Extended CONNECT 通过 `r.Proto == "connect-udp"` 区分。
- 客户端：`quic.DialAddr` + `http3.Transport.NewClientConn(conn)` → `ClientConn.OpenRequestStream` → `SendRequestHeader`（CONNECT；Extended CONNECT 设 `req.Proto="connect-udp"`）→ `ReadResponse` → 之后用 `Read/Write` 传字节、`SendDatagram/ReceiveDatagram` 传数据报。
- 未知风险已消除：不需要 `RawServerConn` 手写 framing，也不需要 WebTransport 库。

剩余待验证（P1 实现时处理）：认证令牌与 `CONNECT` 的绑定、cover site 与代理端点同源时的探测行为、h2 CONNECT 回退、QUIC transport parameters 指纹对齐。
## 6.2 P1a 服务端实现与实测（2026-12-13，已合并）

配置：

```yaml
transport: h3          # quic（默认）| h3
h3_listen: 0.0.0.0:443 # h3 模式默认值
```

服务端行为：

- ALPN `h3`；复用服务器证书与 `hybrid-required` 曲线策略；**不要求客户端证书**；
- cover site：`GET /` 返回普通静态页，未知路径 404，其它方法 405；
- 认证：请求头 `X-Device-Id` + `Authorization: Bearer <transport_token>`；令牌为 `HMAC-SHA256(master, "h3", deviceID, certSerial)`，随证书续期轮换；服务端校验设备未吊销 + 订阅有效；120 次/分钟/IP 限速；
- TCP：`CONNECT host:port` → `HTTPStreamer` 接管流，与上游双向转发；
- UDP：Extended CONNECT `:protocol=connect-udp` → H3 datagram ↔ 上游 UDP（当前为“请求目标 1:1 关联”，RFC 9298 的 capsule context 尚未实现）。

实测（`go test ./internal/server -run TestH3 -v`，Windows 11 / Go 1.27.5 / loopback，经真实服务端与令牌认证）：

| 指标 | 值 |
| --- | --- |
| ALPN | `h3` ✅ |
| 握手（客户端 UDP 收发） | 1.0 ms，4 661 B |
| TCP CONNECT 隧道吞吐（8 MiB echo） | 208.84 MB/s |
| CONNECT-UDP（50 × 1000 B） | 50/50 回显，平均 RTT 92 µs |
| cover site `GET /` | 200 + 普通 HTML ✅ |
| 未知路径 | 404 ✅ |
| CONNECT 无/错令牌、已吊销设备 | 401 ✅ |

剩余（P1b）：客户端 `transport: h3` 集成（拨号 + SOCKS/HTTP 代理）、`--no-h3`/回退策略；P2：h2 CONNECT 回退、cover site 可配置、capsule context、指纹对齐与主动探测评估。
## 6.3 P1b 客户端集成与 h3 vs QUIC 对比（2026-12-13）

客户端已支持 `transport: h3`：

- `internal/client/h3.go`：QUIC(h3) 拨号 → `http3.Transport.NewClientConn`；`CONNECT`（TCP 隧道）与 Extended CONNECT `:protocol=connect-udp`（datagram 隧道）；请求头自动附带 `X-Device-Id` 与 `Authorization: Bearer <transport_token>`；
- `Client.Connect()` 统一建连入口；`DialTCP/DialUDP/Close/Hybrid/SessionID/Transport` 按传输分支；
- `StreamConn`/`UDPConn` 增加通用连接适配，现有 SOCKS5/HTTP 代理代码零改动复用；
- CLI `sellavc-client run` 使用 `Connect()` 并在日志输出 transport。

e2e（`go test ./test/e2e -run TestH3ClientTunnel -v`）：h3 建连 1.6–2.1 ms；直连 TCP echo、HTTP CONNECT 代理、UDP CONNECT-UDP 全部通过。

同环境对比（`NVP_H3BENCH=1 go test ./test/perf -run TestH3VsQUIC -v`，用户态损伤代理，单流上传，Windows loopback）：

| 传输 | RTT | 握手 | 单流吞吐 | UDP 送达 |
| --- | --- | --- | --- | --- |
| QUIC（默认，mTLS） | 20 ms | 84.4 ms | 63.06 MB/s | 100% |
| **h3**（令牌认证） | 20 ms | **41.9 ms** | 55.86 MB/s | 100% |
| QUIC | 100 ms | 403.2 ms | 7.97 MB/s | 100% |
| **h3** | 100 ms | **201.7 ms** | 7.88 MB/s | 100% |

解读：

- **h3 握手约为 QUIC 的一半**：h3 = TLS 1.3（1 RTT）+ 首个 CONNECT；默认 QUIC 传输额外包含 NVP HELLO/ACK 与客户端证书（≈4 RTT）。这是预期内的权衡：h3 profile 的认证强度低于 mTLS；
- **吞吐**：20 ms 下 h3 低约 11%（HTTP/3 帧 + 每请求流开销），100 ms 下基本持平（-1%）；UDP 送达无损；
- 以上为 loopback + 用户态损伤仿真，不代表真实 ISP；真实网络待有对端环境时复测。

已知限制（写入 docs/08 待补）：

- h3 隧道**不支持半关闭**（`CloseWrite` 为 no-op），对要求半关闭的协议可能延长连接；
- CONNECT-UDP 目前按请求目标 1:1 关联，未实现 RFC 9298 capsule context；
- 尚未实现 h2 CONNECT 回退（UDP 被封时）；cover site 为内置页；TP/端口/错误页指纹对齐与主动探测评估在 P2。
## 6.5 同端口 ALPN cover 分发（默认 QUIC 端口，v1.1.x）

在不切换 `transport: h3` 的情况下，默认 QUIC 端口也会按 ALPN 分发：

- 客户端 ALPN 含 `h3` → 使用 **无客户端证书**的 TLS 配置，进入 cover-site handler（GET 200 / 未知 404 / 未授权 CONNECT 401）；
- 其它 ALPN（`stellavc/1`）→ 沿用 mTLS + StellaVC 控制帧，VPN 行为不变；
- 默认开启（`cover_on_quic: true`），可用 `cover_on_quic: false` 关闭；`h3_on_quic: true` 额外允许在该端口直接使用 h3 CONNECT/CONNECT-UDP 隧道（默认关闭，避免默认部署意外暴露弱认证通道）。

实测（`internal/server/tm_batch1_test.go`，Windows / loopback）：

| 项 | 值 |
| --- | --- |
| h3 探测握手（同端口） | 4.6 KB；冷启动 13.6 ms、热态 ~1 ms |
| h3 探测 GET / | 200 + cover page ✅ |
| h3 探测未知路径 | 404 ✅ |
| h3 探测 CONNECT（未授权 / 未开 h3_on_quic） | 401 ✅ |
| 同端口 `stellavc/1` VPN 客户端 | 连接 + TCP 转发正常 ✅ |
| `cover_on_quic: false` | h3 握手被拒（ALPN 不匹配）✅ |
| `h3_on_quic: true` | h3 CONNECT 隧道可用 ✅ |

此改动提升的是**主动探测/常规 h3 探测**的伪装面；对显式使用 `stellavc/1` 的定向探测仍会暴露客户端证书要求，被动 DPI 对 VPN 流量的 ALPN 识别也仍然存在。