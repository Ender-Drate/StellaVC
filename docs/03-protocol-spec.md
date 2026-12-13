# StellaVC/1 协议规范（字节级）

> 状态：**v1（ALPN `stellavc/1`）**。本文以 [00-design-brief.md](./00-design-brief.md) 第 4 节为骨架，并已逐行核对 `internal/wire/wire.go`、`internal/server/server.go`、`internal/server/session.go`。**与代码不一致处，以代码为准并更新本文**。
>
> 范围：应用层封装（控制帧、数据流帧、UDP 数据报、地址编码、错误码、状态机）。密码学握手、记录层加密、密钥派生**全部**由 QUIC v1 + TLS 1.3 提供，本文不重复定义，也不允许实现方自行替换。
>
> 约定：**所有多字节整数为大端序（network byte order）**；`u8/u16/u32/u64` 分别为无符号 8/16/32/64 位整数；`B` 为字节。保留字段必须置 0；未知/非法帧**必须**关闭连接（fail-closed）。

## 1. 传输栈与连接建立

```
应用层 StellaVC/1 帧
      │
QUIC 流（双向）/ QUIC DATAGRAM
      │
TLS 1.3（AEAD 加密、transcript、密钥调度）
      │
QUIC v1 包（包号、ACK、丢包恢复、连接迁移、PMTUD）
      │
UDP / IP
```

| 项 | 值 | 源码依据 |
| --- | --- | --- |
| ALPN | `stellavc/1` | `wire.ALPN`，`nvpcrypto` 中 `NextProtos` 双方一致 |
| QUIC 版本 | v1（RFC 9000） | quic-go v0.66.0 |
| TLS 版本 | 仅 1.3（`MinVersion = tls.VersionTLS13`） | `pki.go` |
| 0-RTT | **禁用**（`Allow0RTT: false`，`SessionTicketsDisabled: true`） | `server.go` / `pki.go` |
| 会话恢复 | 不用于 StellaVC；每次连接完整握手，重新做 ML-KEM 封装 | `SessionTicketsDisabled: true` |
| 传输参数 | `EnableDatagrams = cfg.UDP`（默认 true）；`MaxIdleTimeout` 默认 60s；`HandshakeIdleTimeout` 默认 10s；`MaxIncomingStreams` 默认 512；`MaxIncomingUniStreams = 16`；`InitialPacketSize = cfg.MTU`（默认 1280）；`KeepAlivePeriod = 0`（服务端不主动发 keep-alive） | `server.go` `quic.Config` |
| 接收窗口 | 流 512 KiB → 8 MiB；连接 2 MiB → 32 MiB | `server.go` |
| 握手超时 | 默认 10s（TLS + 控制握手） | `Config.HandshakeTimeout` |

### 1.1 握手顺序

```
客户端                                                   服务端
  │ ── QUIC Initial: ClientHello (ALPN stellavc/1, key_share) ────────────────▶ │
  │◀── ServerHello / EncryptedExtensions / Certificate / CertVerify / Finished
  │    客户端校验：TLS 1.3、ALPN、混合组策略、服务端证书链 + SPKI 固定值    │
  │ ── Finished ────────────────────────────────────────────────────────▶ │
  │    服务端校验：客户端证书链（部署 CA）、设备序列号、吊销/过期、降级防护  │
  │                                                                       │
  │ ══ 控制流（客户端发起的首个双向流）══                                  │
  │ ── 控制帧 HELLO（type=0x01）────────────────────────────────────────▶ │
  │◀─ 控制帧 HELLO_ACK（type=0x02）────────────────────────────────────── │
  │ ══ ESTABLISHED：数据流首帧 OPEN(type=0x07) / QUIC DATAGRAM ══          │
```

强制规则：

1. 客户端**必须**在 TLS 完成后打开首个双向流并立即发送 `HELLO`；该流为**控制流**，会话期间保持打开。
2. 服务端把**首个**客户端发起的双向流视作控制流；若首帧不是 `HELLO` → 以 QUIC 应用错误码 `0x06 protocol` 关闭连接。
3. 服务端在收到合法 `HELLO` 前**不得**处理任何数据流/数据报；数据流必须等到 `HELLO_ACK` 之后才被接受（客户端负责顺序）。
4. `HELLO` 校验失败（magic/版本/策略/能力位/填充声明）时，服务端**不发送** `HELLO_ACK`，直接以 QUIC 应用错误码关闭（见 §9）。v1 服务端只在成功时发送 `HELLO_ACK(status=0)`。

## 1.1 传输 profile 边界（v1.1+）

本文描述的是**默认传输**：QUIC v1 + TLS 1.3（ALPN `stellavc/1`）+ mTLS + StellaVC 控制帧（HELLO/HELLO_ACK/OPEN/…）。

v1.1 起另有**可选**的 h3/MASQUE profile（`transport: h3`，默认关闭）：它使用 HTTP/3（ALPN `h3`）、HTTP/3 `CONNECT` 与 Extended CONNECT `:protocol=connect-udp`，**不使用**本文定义的 StellaVC 控制帧；设备认证改为 TLS 内能力令牌，服务端证书/CA/pin 体系沿用。该 profile 的线格式、认证与回退语义见 [15-h3-masque-design.md](./15-h3-masque-design.md)，**不属于本文的字节级规范**。

## 2. 控制帧通用格式

控制流上所有帧（含数据流的 `OPEN`/`OPEN_REPLY` 首帧）使用统一封装：

```
 0        1        2        3        4                  ...
+--------+--------+--------+--------+--------+--------+--------+
| type   |      length (u16 BE)     | payload[length]          |
+--------+--------+--------+--------+--------+--------+--------+
  1B          2B                        0..4096 B
```

| 字段 | 类型 | 说明 | 源码 |
| --- | --- | --- | --- |
| `type` | u8 | 帧类型，见 §2.1 | `wire.Frame.Type` |
| `length` | u16 BE | payload 字节数，**上限 `MaxFrameLen = 4096`** | `wire.MaxFrameLen` |
| `payload` | bytes | 帧体 | — |

强制规则（由 `readFrame` + 各 switch 实现）：

1. 帧头 3 字节不完整 / payload 短读 → 关闭连接。
2. `length > 4096` → `wire.ErrTooLarge` → 关闭连接。
3. 未知 `type` → 关闭连接（fail-closed）。
4. 在控制流上收到 `OPEN`/`OPEN_REPLY`/`HELLO_ACK`（方向错误）→ 关闭连接。
5. 控制流上不得发送业务数据字节。

### 2.1 帧类型表

| type | 名称 | 方向 | 承载 | v1 实际使用情况（代码核对） |
| --- | --- | --- | --- | --- |
| `0x01` | `HELLO` | C→S | 控制流首帧 | 使用 |
| `0x02` | `HELLO_ACK` | S→C | 控制流首帧响应 | 仅成功时发送 |
| `0x03` | `PING` | C→S | 控制流 | 服务端支持（回 PONG），**客户端不发送**（保活由 QUIC `KeepAlivePeriod=20s` 承担） |
| `0x04` | `PONG` | S→C | 控制流 | 服务端可回，客户端有处理分支；实际不产生 |
| `0x05` | `CLOSE` | C→S | 控制流 | 服务端支持（收到即关连接），**客户端不发送**（直接关闭 QUIC） |
| `0x06` | `REKEY` | S→C | 控制流 | **双方均不发送**；服务端以 `0x03 rekey` 应用错误码关闭连接 |
| `0x07` | `OPEN` | C→S | 数据流首帧 | 使用 |
| `0x08` | `OPEN_REPLY` | S→C | 数据流首帧响应 | 使用 |

> 结论：v1 的控制流实际只用于 `HELLO`/`HELLO_ACK`；其余类型是为兼容/扩展保留的“已定义但未产生”帧。客户端收到未预期的控制帧只记录告警、不关闭连接（`client.controlLoop` default 分支）；服务端收到未预期的控制帧则 fail-closed 关闭连接。

## 3. HELLO（type=0x01，C→S）

payload 固定头 **45 字节**（`helloFixed`），`padding_mode=handshake` 时填充到 **1024 字节**（payload 长度 1024，帧总长 1027）：

| 偏移 | 大小 | 字段 | 值/说明 | 源码 |
| --- | --- | --- | --- | --- |
| 0 | 4 | `magic` | ASCII `"SVC1"` = `4E 56 50 31` | `wire.Magic` |
| 4 | 1 | `version` | 必须 `1`（`wire.Major`） | `Hello.Version` |
| 5 | 1 | `policy` | `0`=classical-only，`1`=hybrid-preferred，`2`=hybrid-required | `wire.Policy*` |
| 6 | 2 | `caps` | 能力位图（u16） | `wire.Cap*` |
| 8 | 32 | `nonce` | 客户端随机（`crypto/rand`），每连接不同 | `Hello.Nonce` |
| 40 | 1 | `padding_mode` | `0`=off，`1`=handshake，`2`=buckets | `wire.Pad*` |
| 41 | 2 | `padding_bucket` | buckets 目标长度，u16 | `Hello.PadBucket` |
| 43 | 2 | `pad_len` | 尾部填充字节数 = `payload总长 - 45` | 编码器自填 |
| 45 | `pad_len` | `padding` | **必须全 0** | 解码器强校验 |

`Hello.Encode` 规则：

- `padding_mode != handshake` → payload 45 字节，`pad_len = 0`。
- `padding_mode == handshake` → payload = `HandshakePadSize = 1024` 字节，`pad_len = 979`。
- 填充字节为 **0x00**；解码时若填充区存在任何非 0 字节 → `ErrBadFrame`（防止把 HELLO 当 covert channel）。

`wire.DecodeHello` 强校验（任一失败 → 关闭连接）：

| 校验 | 失败结果 |
| --- | --- |
| `len(payload) >= 45` | `ErrShortBuffer` |
| magic == `"SVC1"` | `ErrBadFrame` |
| `pad_len == len(payload)-45` | `ErrBadFrame` |
| 填充区全 0 | `ErrBadFrame` |
| `version == 1` | `unsupported version` |
| `policy <= 2` | `ErrBadFrame` |
| `caps &^ CapAllSupported == 0`（即无未定义位） | `ErrBadFrame` |

服务端在 `controlHandshake` 中额外校验（`internal/server/session.go`）：

| 条件 | 行为 |
| --- | --- |
| `hello.Policy == required` 且 TLS 协商非混合组 | 拒绝握手（关闭，应用错误码 `0x06 protocol`） |
| 服务端策略为 `hybrid-required` 且协商非混合组 | 拒绝握手 |
| `cfg.UDP == false` | 清除 `CapDatagram`，不启动 datagram 循环 |
| 客户端未声明 `CapPadding` 或服务端 `padding.mode=off` | 协商填充为 off |
| buckets 模式下 `padding_bucket < 256` 或 `> MaxDatagramPayload(1200)` | 拒绝握手 |

`padding_bucket` 仅在 `padding_mode=buckets` 时被检查，off/handshake 时忽略其值。

### 3.1 能力位（u16）

| bit | 名称 | 含义 | 源码 |
| --- | --- | --- | --- |
| 0 | `CapDatagram` | 支持 QUIC DATAGRAM（RFC 9221）承载 UDP | `wire.CapDatagram` |
| 1 | `CapPadding` | 支持填充协商 | `wire.CapPadding` |
| 2 | `CapUDPStream` | 支持 UDP 流式回退 | `wire.CapUDPStream` |
| 3 | `CapPlainOpen` | **保留，v1 必须为 0** | `wire.CapPlainOpen` |
| 4..15 | — | 未定义；`DecodeHello` 拒绝任何未定义位（`CapAllSupported` 之外的位都会被拒） | — |

协商结果 = `hello.Caps & CapAllSupported`，再按服务端配置裁剪（`cfg.UDP=false` 时去掉 `CapDatagram`）。**v1 不做“未知位忽略”**：客户端只能发送已定义位，否则服务端拒绝——这是偏保守的前向兼容策略（升级时由服务端/客户端同时支持新位后再协商）。

客户端构造 `caps` 的规则（`client.dialOnce`，实现核对）：

```go
caps := wire.CapUDPStream                    // 总是声明流式回退能力
if prof.UDP && connState.SupportsDatagrams.Remote {
    caps |= wire.CapDatagram                 // 仅当本地启用 UDP 且服务端支持 DATAGRAM
}
if paddingMode != off {
    caps |= wire.CapPadding
}
```

> 注意：客户端总是发送 `CapUDPStream`（作为可回退能力声明），并在服务端未确认 `CapDatagram` 时走流式回退（`DialUDP` 选择 `openUDPStream`）。

## 4. HELLO_ACK（type=0x02，S→C）

payload 固定头 **63 字节**（`ackFixed`），`padding_mode=handshake` 时填充到 **1024 字节**：

| 偏移 | 大小 | 字段 | 值/说明 | 源码 |
| --- | --- | --- | --- | --- |
| 0 | 1 | `status` | v1 固定 `0`（成功）。失败不发送 ACK，直接关闭连接 | `HelloAck.Status` |
| 1 | 1 | `policy_result` | `1`=混合组已协商，`0`=经典组 | `HelloAck.PolicyResult` |
| 2 | 16 | `session_id` | 服务端随机 16 字节，每连接唯一 | `Session.ID` |
| 18 | 32 | `server_nonce` | 服务端随机 32 字节 | `HelloAck.Nonce` |
| 50 | 2 | `caps` | 协商后能力位（u16） | `HelloAck.Caps` |
| 52 | 4 | `rekey_after` | 秒；`0` 表示不主动轮换 | `HelloAck.RekeyAfter` |
| 56 | 2 | `idle_timeout` | 秒（u16）；来自服务端 `idle_timeout` | `HelloAck.IdleTimeout` |
| 58 | 1 | `padding_mode` | 协商后的填充模式（不得超过客户端请求） | `HelloAck.PadMode` |
| 59 | 2 | `padding_bucket` | 协商后的 buckets 长度（u16） | `HelloAck.PadBucket` |
| 61 | 2 | `pad_len` | 尾部填充字节数 | 编码器自填 |
| 63 | `pad_len` | `padding` | **必须全 0**，解码器强校验 | — |

- 填充规则与 HELLO 一致：`padding_mode=handshake` 时 payload 补齐到 1024，`pad_len = 1024-63 = 961`。
- `idle_timeout` 由 `uint16(IdleTimeout.Seconds())` 截断（配置应 ≤ 65535s）；实际 QUIC 空闲超时以 `quic.Config.MaxIdleTimeout` 为准，此字段用于客户端诊断/展示。
- `rekey_after` 由 `uint32(RekeyAfter.Seconds())` 截断；`0` 表示禁用定时轮换。
- 服务端**不发送** `max_streams`/`max_udp_payload`：流上限由 QUIC 传输参数 `MaxIncomingStreams` 强制（默认 512），UDP 帧上限为常量 `wire.MaxDatagramPayload = 1200`。

### 4.1 握手报文示例

```
HELLO（policy=2 required, caps=DATAGRAM|PADDING, padding=buckets 1280）:
 01                     frame type = HELLO
 04 00                  payload length = 1024（handshake 填充时）
 4E 56 50 31            "SVC1"
 01                     version = 1
 02                     policy = hybrid-required
 00 05                  caps = CapDatagram | CapPadding
 <32B client nonce>
 02                     padding_mode = buckets
 05 00                  padding_bucket = 1280
 79 03                  pad_len = 889?（buckets 模式不填充，pad_len=0；此示例仅示位置）
```

> 注：`buckets` 模式下 HELLO 不填充，`pad_len = 0`，payload 长度 45；上例仅说明字段位置。实际 `handshake` 模式示例见下。

```
HELLO（policy=1, caps=DATAGRAM|PADDING, padding=handshake）:
 01 | 04 00 | "SVC1" | 01 | 01 | 00 03 | <32B nonce> | 01 | 00 00 | D3 03 | <979B 0x00>
                                                  pad_mode=1  bucket=0  pad_len=979
帧总长 = 3 + 1024 = 1027 字节
```

## 5. 数据流

### 5.1 流模型

- 每个 TCP 代理连接 = 一条新的客户端发起双向流，首帧为 `OPEN`（type=0x07）；`OPEN` 之后该流为**裸字节管道**，StellaVC 不再解析内容。
- 每条 UDP 关联优先使用 QUIC DATAGRAM（§8）；对端无 DATAGRAM 且支持 `CapUDPStream` 时用一条专用双向流承载（§8.2）。
- 服务端对非法首帧/非法地址/非法 `cmd` 回 `OPEN_REPLY` 失败并关闭该流（不影响控制流/其他流）。
- 流关闭语义：客户端关闭写方向 → 服务端 `CloseWrite` 出站 TCP；出站 EOF → 服务端关闭流；任一方向错误 → 双向关闭。
- 并发流上限：服务端 `cfg.MaxStreams`（默认 512）通过 QUIC `MaxIncomingStreams` 限制；`handleConn` 中另有 `sess.Streams >= MaxStreams` 的二次检查，超限直接 `stream.Close()`。

### 5.2 OPEN（type=0x07，C→S，数据流首帧）

payload：

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 1 | `cmd` | `0x01`=CONNECT（TCP），`0x02`=CONNECT_UDP（流式 UDP） |
| 1 | .. | `addr` | 地址编码，见 §7（含 atyp、地址、端口） |

- 无尾随字节：`DecodeOpen` 要求 `1 + addrLen == len(payload)`，多余/缺失均 `ErrBadFrame`。
- 之后（CONNECT）字节原样转发；（CONNECT_UDP）为 §8.2 的 u16 长度前缀 UDP 载荷帧。

### 5.3 OPEN_REPLY（type=0x08，S→C，数据流首帧响应）

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 1 | `status` | 见下表 |
| 1 | .. | `addr` | 服务端出站本地地址（`status=0` 时为已绑定地址；失败时由实现给出零值/占位地址） |

| status | 名称 | 含义 | 源码 |
| --- | --- | --- | --- |
| `0` | `StatusOK` | 出站连接建立成功 | `wire.StatusOK` |
| `1` | `StatusRefuse` | 策略/ACL 拒绝目标（**v1 服务端目前不会产生**，保留给出口策略） | `wire.StatusRefuse` |
| `2` | `StatusBadAddr` | 地址格式非法/不支持 | `wire.StatusBadAddr` |
| `3` | `StatusDialErr` | 目标不可达/连接失败 | `wire.StatusDialErr` |

成功后流进入双向字节转发。客户端把 `OPEN_REPLY` 映射为本地代理错误（§9.3）。

## 6. 控制流其它帧

### 6.1 PING / PONG（0x03 / 0x04）——已定义，v1 客户端不使用

- payload 长度与内容由发送方定义；服务端收到 `PING` 后**原样回显** payload 作为 `PONG`（`session.go` controlLoop）。
- 建议 payload 8 字节（u64 BE 随机数/时间戳），客户端可据此计算 RTT；协议不强制长度。
- **当前实现**：客户端不发 PING，也没有发出 PONG 的代码路径；保活由 QUIC 层 `KeepAlivePeriod = 20s` 自动发送 QUIC PING 包（不是 StellaVC 帧）。客户端控制循环保留 `FramePong` 处理分支（收到即忽略）。
- 因此 StellaVC 级 PING/PONG 在 v1 属于“保留未用”；不要依赖它做 RTT 测量。

### 6.2 CLOSE（0x05，C→S）——已定义，v1 客户端不使用

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 1 | `code` | 关闭原因，见下表；payload 可为空（默认 `CloseUserRequest`） |

| code | 名称 | 源码 |
| --- | --- | --- |
| `0` | `CloseUserRequest`（用户主动断开） | `wire.CloseUserRequest` |
| `1` | `CloseRekey`（为轮换而断开） | `wire.CloseRekey` |
| `2` | `CloseRevoked`（会话已吊销） | `wire.CloseRevoked` |
| `3` | `CloseShutdown`（服务端维护） | `wire.CloseShutdown` |
| `4` | `ClosePolicy`（策略原因） | `wire.ClosePolicy` |

v1 行为：服务端读取 `payload[0]` 后**忽略具体值**，以 `quic.Conn.CloseWithError(0, "client closed")` 关闭连接。客户端当前**不发送** CLOSE 帧，而是直接关闭 QUIC 连接（`StreamConn.Close` 等）。服务端→客户端方向**不发送** CLOSE 帧，而是直接以 QUIC 应用错误码（§9.1）关闭连接。

### 6.3 REKEY（0x06，S→C）——已定义，v1 未使用

- `wire.FrameRekey` 常量存在，客户端也有 `case wire.FrameRekey: go c.rekey(sess)` 处理分支，但**服务端从不发送**该帧。
- 实际轮换机制：服务端 `rekeyTimer` 在 `rekey_after` 到期后直接 `CloseWithError(AppErrRekey=0x03, "rekey required")`；客户端在下一次需要会话时（下一次 `DialTCP`/`DialUDP` 触发 `Session()`）发现旧会话已关闭，重建 QUIC 连接。**不会**在空闲时主动预重连。
- 保留该帧类型为未来“提前通知 + grace 窗口”的扩展点。

## 7. 地址编码

SOCKS 风格：`atyp(1B) + address + port(2B BE)`。

| atyp | 名称 | 编码 | 总长（含 atyp+port） | 源码 |
| --- | --- | --- | --- | --- |
| `0x00` | 非法/保留 | — | — | 解码 `ErrBadAddr` |
| `0x01` | IPv4 | 4 字节网络序 | 7 | `wire.AddrIPv4` |
| `0x03` | 域名 | `u8 len` + `len` 字节 | 2+len+2 | `wire.AddrDomain` |
| `0x04` | IPv6 | 16 字节网络序 | 19 | `wire.AddrIPv6` |
| `0x02`, `0x05..0xFF` | 保留 | — | — | 解码 `ErrBadAddr`，fail-closed |

域名规则（`wire.NewAddr` / `AppendTo`）：

- 长度 `1..255` 字节（u8 可表示，`NewAddr` 拒绝 `len>255` / `len==0`）；解码时 `len==0` → `ErrBadAddr`。
- wire 层**不做**字符集/IDNA 校验；实现应在调用前把国际化域名转为 **A-label**，并拒绝含 NUL/控制字符的域名。**服务端当前不做目标地址策略校验**（不拒绝私网/环回），见 08-limitations.md 的“出口策略”条目。
- 端口为 u16（`0..65535`）；wire 不拒绝 `0`，但语义非法，服务端 dial 会失败（返回 `StatusDialErr`）。
- `addr` 在 `OPEN`、`OPEN_REPLY`、UDP DATAGRAM 中均**完整携带**（DATAGRAM 每帧都带地址，不提供“省略地址”优化）。

## 8. UDP 数据面

### 8.1 DATAGRAM 帧（QUIC DATAGRAM，首选）

一条 QUIC DATAGRAM 携带一帧：

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 4 | `assoc_id` | u32 BE；由**客户端**分配，`0` 保留（服务端不强制拒绝 0，见下） |
| 4 | 1 | `flags` | v1 必须为 `0`；解码器当前不校验（保留给未来 FIN/分片） |
| 5 | 1 | `atyp` | 地址类型（§7） |
| 6 | .. | `address` | 目标/来源地址 |
| .. | 2 | `data_len` | u16 BE，UDP 载荷长度 |
| .. | `data_len` | `data` | UDP 载荷 |
| .. | .. | `padding` | 可选的 **0x00** 填充（buckets 模式），总帧长 ≤ `MaxDatagramPayload = 1200` |

规则（对应 `wire.Datagram.Encode/ReadDatagram`、`server/session.go`）：

- `assoc_id` 由客户端分配并在关联生命周期内唯一；服务端按 `(session, assoc_id)` 建表。
- 每帧都携带目标地址；服务端首次见到 `assoc_id` 时按地址 `DialUDP` 建关联；后续同 `assoc_id` **换目标地址会被拒绝**（防跨目标注入，`getAssoc` 返回 `udp association target mismatch`，该帧丢弃）。
- 服务端→客户端：`assoc_id` 沿用客户端分配值，地址为服务端视角的**来源地址**（`udpReadLoop`）。
- 关联空闲 **60s** 回收（15s 扫描间隔）；连接关闭时关联一并关闭。
- `flags` 当前恒为 0；v1 **没有 FIN 帧/显式关链**，关联靠空闲超时或连接关闭释放。
- 帧总长 > 1200 → `Encode` 返回 `ErrTooLarge`，服务端发送失败时**丢弃**（UDP 语义）；客户端侧同理由传输层丢弃。
- DATAGRAM 不可重传、不保证顺序；UDP 语义、可丢包。StellaVC 不宣称可靠 UDP。
- 解码失败（短包/坏地址/非零尾随填充）→ 服务端 `continue` **丢弃该帧**，不关闭连接（避免单个坏包 DoS 整条会话）。

### 8.2 流式回退（`CapUDPStream`，对端无 DATAGRAM 时）

在 `CONNECT_UDP`（`cmd=0x02`）的数据流上，每帧为：

```
+----------------+------------------+
| len (u16 BE)   | UDP payload[len] |
+----------------+------------------+
```

- 即 `wire.EncodeUDPStream`：仅 `u16 长度 + 载荷`，**不带** assoc/地址；目标地址由 `OPEN` 指定，一条流对应一个关联。
- 该回退走 QUIC 可靠流，具备重传/有序特性，**与 UDP 语义不完全一致**（丢包会重传、可能 HEAD-OF-LINE 阻塞）；仅用于兼容。
- **实现状态（已实现，代码核对）**：服务端 `proxyUDPStream`（`server/stream.go`）；客户端 `openUDPStream`（`client/client.go`，`DialUDP` 在无 DATAGRAM 时选回退），端到端测试 `test/e2e/udp_fallback_test.go::TestUDPStreamFallback`。回退关联的读写为 u16 帧，UDP 载荷上限 65535（单帧）。

## 9. 错误处理

### 9.1 QUIC 应用错误码（连接级）

服务端通过 `quic.Conn.CloseWithError(ApplicationErrorCode, reason)` 关闭连接；客户端通过错误码判断是否重连。

| code | 名称 | 触发场景 | 客户端处理 | 源码 |
| --- | --- | --- | --- | --- |
| `0x01` | `AppErrSessionRevoked` | 会话/设备被吊销（`RevokeSessionsForDevice`） | 停止自动重连，提示需重新签发 | `wire.AppErrSessionRevoked` |
| `0x02` | `AppErrPolicy` | 策略违规 | 停止重连，记录原因 | `wire.AppErrPolicy` |
| `0x03` | `AppErrRekey` | `rekey_after` 到期 | 立即新建 QUIC 连接（全新混合握手） | `wire.AppErrRekey` |
| `0x04` | `AppErrShutdown` | 服务端优雅退出 | 指数退避重连 | `wire.AppErrShutdown` |
| `0x05` | `AppErrVersion` | 版本不兼容 | 不重试，提示升级 | `wire.AppErrVersion` |
| `0x06` | `AppErrProtocol` | 协议违规/握手失败/控制流异常 | 不重试（或有限重试），记录日志 | `wire.AppErrProtocol` |
| `0x07` | `AppErrAuth` | 设备未知/认证失败 | 不重试，提示检查证书/设备状态 | `wire.AppErrAuth` |

### 9.2 数据流级状态（`OPEN_REPLY.status`）

见 §5.3。`status != 0` 只关闭当前数据流，不影响控制流；服务端仍可继续服务其他流。

### 9.3 客户端错误映射（本地代理）

| 场景 | SOCKS5 reply | HTTP CONNECT |
| --- | --- | --- |
| `StatusRefuse` (1) | `0x02 Connection not allowed by ruleset` | `403 Forbidden` |
| `StatusBadAddr` (2) | `0x08 Address type not supported` | `400 Bad Request` |
| `StatusDialErr` (3) | `0x05 Connection refused` / `0x04 Host unreachable` | `502 Bad Gateway` |
| TLS/证书/固定值失败 | `0x01 General SOCKS server failure` | `502` |
| 超时 | `0x06 TTL expired`（实现可用 `0x04`） | `504 Gateway Timeout` |

### 9.4 协议违规（fail-closed）

| 条件 | 动作 |
| --- | --- |
| HELLO magic/版本/策略/能力位/填充非法 | 关闭连接 `AppErrProtocol` |
| 首帧不是 HELLO / 控制流收到意外帧 | 关闭连接 `AppErrProtocol` |
| 控制帧长度 > 4096 | 关闭连接 |
| 未认证设备/吊销/过期证书 | TLS 层拒绝；应用错误码 `0x07 auth` |
| UDP 帧解码失败 | 丢弃该帧并计数（不关闭连接） |
| UDP 关联目标地址变化 | 丢弃该帧（`getAssoc` 错误） |
| 数据流 OPEN 地址非法 | `OPEN_REPLY(status=2)` + 关闭该流 |

## 10. 防重放（Replay Protection）

| 层次 | 机制 | 说明 |
| --- | --- | --- |
| QUIC 包 | 包号单调 + 包号使用窗口 | 重复包号被丢弃；每方向独立包号空间（RFC 9000 §12.3/§17.1） |
| TLS 1.3 记录 | AEAD nonce 由 QUIC 包号构造（RFC 9001 §5.3） | 重放/重排由记录层检测 |
| 握手 | 临时 ECDHE/KEM + transcript；`SessionTicketsDisabled=true` | 每条连接密钥不同；无 PSK 恢复，重放整个握手无法建立会话 |
| 0-RTT | **禁用**（`Allow0RTT: false`） | 不存在可重放的 0-RTT 早期数据 |
| 应用层 | `client_session_nonce` / `server_nonce` / `session_id` | 用于会话标识与日志关联；**不**作为额外抗重放机制（抗重放由传输层保证） |
| 数据面 | QUIC DATAGRAM 无重传 | 重放整个连接不可能（临时密钥不同）；重放单个包由包号拒绝 |

结论：重放攻击在传输层被拒绝；应用层不重复实现消息级防重放。若未来引入离线消息/可缓存指令，必须重新设计并更新本文。

## 11. 密钥轮换（rekey_after）

- 服务端在 `HELLO_ACK.rekey_after` 告知周期（默认 **3600s**，配置 `rekey_after`，允许 `0` 或 `>= 1m`）。
- 到期行为（`Session.rekeyTimer`）：
  1. 服务端直接 `CloseWithError(AppErrRekey=0x03, "rekey required")`，**不发送** `REKEY` 帧；
  2. 客户端控制循环读失败 → 标记会话关闭并失效；**下一次** `DialTCP`/`DialUDP` 调用 `Session()` 时新建 QUIC 连接（全新 TLS 1.3 混合握手，新 ML-KEM 共享秘密）；
  3. 在途流随旧连接关闭而中断，由应用层重试（v1 未实现 30s grace 窗口，见 08-limitations.md）。
- **不使用** TLS 1.3 `KeyUpdate` 作为主轮换手段：`KeyUpdate` 只更新流量密钥、不更新 KEM 秘密；重新握手才能获得新的 ML-KEM 共享秘密。
- 轮换失败处理：客户端重连需指数退避（实现为 100/200/400ms 三次尝试）；若持续失败，上报错误并停止（不得“无密钥继续通信”）。
- `rekey_after = 0` 表示禁用定时轮换；此时会话只在空闲超时/关闭时结束。

## 12. 版本协商

| 机制 | 规则 | 源码 |
| --- | --- | --- |
| ALPN | 只提供 `stellavc/1`；不匹配则 QUIC 握手失败（`no_application_protocol`） | `wire.ALPN` |
| 应用层版本 | `HELLO.version` 必须等于 `wire.Major = 1`；不等 → `DecodeHello` 返回 `unsupported version` → 关闭连接 | `wire.DecodeHello` |
| 无 minor 版本 | v1 不携带 minor；不兼容变更通过新 ALPN（`stellavc/2`）实现 | — |
| 能力位 | 未知位被**拒绝**（非忽略）：`caps &^ CapAllSupported != 0` → `ErrBadFrame`。升级时新增能力位需双方同时升级 | `wire.DecodeHello` |
| 升级顺序 | 先升级服务端（新版本接受旧客户端能力）再升级客户端；破坏性变更用新 ALPN 双栈过渡 | 见 07-deployment-ops.md |

服务端无法协商时统一以 `AppErrProtocol` 关闭（v1 无“版本不支持”专门帧）；`AppErrVersion` 保留给客户端侧/未来实现。客户端应对 `AppErrProtocol` 记录诊断（含服务端版本/ALPN 信息不可得，需日志辅助）。

## 13. 填充（Padding）

| 模式 | 值 | 行为 | 源码 |
| --- | --- | --- | --- |
| `off` | 0 | 无填充（**服务端默认**） | `wire.PadOff` |
| `handshake` | 1 | `HELLO`/`HELLO_ACK` payload 补齐到 **1024 字节**（帧总长 1027），填充为 0x00 | `wire.PadHandshake` |
| `buckets` | 2 | 将 UDP DATAGRAM 补齐到 `padding_bucket` 字节（0x00 填充）；`padding_bucket` 允许 `256..1200` | `wire.PadBuckets` |

协商规则（服务端 `controlHandshake`）：

- 客户端在 `HELLO.caps` 置 `CapPadding` 并在 `padding_mode` 请求；服务端 `cfg.padding.mode != off` 时才接受，否则协商为 off。
- 服务端直接把客户端请求值作为协商结果（`sess.padMode = hello.PadMode`），并在 `HELLO_ACK` 回填；当前实现**未强制**服务端配置的 mode 与客户端请求一致（配置 `handshake` 时客户端仍可请求 `buckets`），这属于运维注意点。
- buckets 模式下 `padding_bucket < 256` 或 `> 1200` → 拒绝握手。
- 填充内容为 **0x00**；接收方忽略填充。`wire.Datagram.ReadDatagram` 校验尾随填充全 0。
- 填充只缓解包长/握手指纹分析，不提供匿名性、不抵抗主动探测（见 02-threat-model.md §3.2）。
- 填充计入 1200 字节上限：`Encode` 在补齐后仍超 1200 则返回 `ErrTooLarge`。

## 14. MTU / PMTUD / 分片策略

| 项 | 策略 | 源码 |
| --- | --- | --- |
| QUIC 最小包 | 1200 字节（RFC 9000 §14） | quic-go |
| PMTUD | quic-go 执行 DPLPMTUD（RFC 8899）；不做 IP 分片 | quic-go |
| 初始包大小 | `cfg.MTU`，允许 `1200..1452`，默认 **1280**（IPv6 安全） | `server.Config` |
| UDP 帧上限 | `wire.MaxDatagramPayload = 1200` 字节（含 assoc/flags/addr/len/payload/填充） | `wire.go` |
| 应用层 UDP 分片 | **不实现**：无 IP 分片、无应用层 UDP 分片；超限帧丢弃 | — |
| TCP 流 | 不受单包 MTU 限制（QUIC 流分段） | quic-go |
| 数据报不重传 | DATAGRAM 丢失由应用层处理 | RFC 9221 |
| 降级 | 服务端 `cfg.UDP=false` 时清除 `CapDatagram`；此时客户端走 `CapUDPStream` 流式回退 | `session.go` / `client.go` |

**结论：** 大 UDP 载荷（> ~1180 字节）在 v1 会被丢弃；需要大 UDP 的应用应自行分片或改用 TCP 流。详见 08-limitations.md。

## 15. 状态机

### 15.1 客户端会话状态

```
  ┌────────┐  QUIC+TLS 握手   ┌────────────┐ TLS 成功/ALPN/固定值通过  ┌────────────┐
  │  IDLE  │────────────────▶│ CONNECTING │──────────────────────────▶│ HELLO_SENT │
  └────────┘                 └─────┬──────┘                            └─────┬──────┘
                                    │ 失败                                   │ HELLO_ACK(0)
                                    ▼                                        ▼
                              ┌──────────┐                            ┌────────────┐
                              │  CLOSED  │◀───────────────────────────│ ESTABLISHED│
                              └──────────┘   AppErrRekey/Shutdown/…   └─────┬──────┘
                                                                             │ 收到 AppErrRekey
                                                                             ▼
                                                                      ┌────────────┐
                                                                      │ RECONNECT  │→ 新 QUIC 连接 → HELLO_SENT
                                                                      └────────────┘
```

失败分类决定是否重试：

| 错误 | 重试策略 |
| --- | --- |
| TLS/证书/固定值/ALPN 失败 | 不重试（配置/身份问题） |
| `AppErrAuth` / `AppErrSessionRevoked` | 不重试 |
| `AppErrPolicy` / `AppErrProtocol` | 不重试或有限重试（避免放大错误） |
| `AppErrVersion` | 不重试，提示升级 |
| `AppErrRekey` | **立即**重建连接（新混合握手） |
| `AppErrShutdown`/网络超时 | 指数退避重试 |

### 15.2 服务端会话状态

```
  ┌───────────┐ TLS 握手完成   ┌─────────────┐ 首帧 HELLO 合法  ┌────────────┐
  │ AWAIT_QUIC│──────────────▶│ AWAIT_HELLO │─────────────────▶│ ESTABLISHED│
  └───────────┘               └──────┬──────┘                  └─────┬──────┘
                                     │ 超时/非法                       │ CLOSE/超时/错误/rekey
                                     ▼                                 ▼
                               ┌───────────┐                    ┌────────────┐
                               │  REJECTED │                    │  DRAINING  │（连接关闭）
                               └───────────┘                    └────────────┘
```

- `AWAIT_HELLO` 超时 = `HandshakeTimeout`（默认 10s）；超时/非法 → `CloseWithError(AppErrProtocol)`。
- `ESTABLISHED` 期间无流/无数据报超过 `idle_timeout` → QUIC 空闲关闭。
- `rekey_after` 到期 → `CloseWithError(AppErrRekey)` → `DRAINING`。

### 15.3 数据流状态

```
  ┌──────────┐ OPEN 合法/出站成功  ┌────────────┐  双向数据   ┌────────────┐
  │ OPEN_SENT│───────────────────▶│ OPEN_ACKED │───────────▶│ESTABLISHED │
  └────┬─────┘  OPEN_REPLY(0)      └────────────┘            └─────┬──────┘
       │ OPEN_REPLY(!0)                                            │ EOF/错误/超时
       ▼                                                           ▼
  ┌──────────┐                                              ┌──────────┐
  │STREAM_ERR│                                              │  CLOSED  │
  └──────────┘                                              └──────────┘
```

## 16. 常量汇总（与 `internal/wire` 对应）

```go
ALPN              = "stellavc/1"
Magic             = "SVC1"
Major             = 1
MaxFrameLen       = 4096
HandshakePadSize  = 1024
MaxDatagramPayload = 1200

// 控制帧
FrameHello=0x01 FrameHelloAck=0x02 FramePing=0x03 FramePong=0x04
FrameClose=0x05 FrameRekey=0x06 FrameOpen=0x07 FrameOpenReply=0x08

// 策略
PolicyClassicalOnly=0 PolicyPreferred=1 PolicyRequired=2

// 能力位（u16）
CapDatagram=1<<0 CapPadding=1<<1 CapUDPStream=1<<2 CapPlainOpen=1<<3（保留）

// 数据流命令
CmdConnect=0x01 CmdConnectUDP=0x02

// OPEN_REPLY
StatusOK=0 StatusRefuse=1 StatusBadAddr=2 StatusDialErr=3

// 地址类型
AddrIPv4=1 AddrDomain=3 AddrIPv6=4

// 应用错误码（QUIC connection error）
0x01 revoked / 0x02 policy / 0x03 rekey / 0x04 shutdown
0x05 version / 0x06 protocol / 0x07 auth

// 填充
PadOff=0 PadHandshake=1 PadBuckets=2
```

## 17. 一致性测试向量（供 `test/` 与 fuzz 使用）

| 用例 | 输入 | 期望 |
| --- | --- | --- |
| T-01 合法 HELLO v1 required（混合组） | §3 布局，policy=2，caps 合法 | 服务端回 `HELLO_ACK(status=0)`，`policy_result=1` |
| T-02 版本 2 | `version=2` | 关闭连接（`AppErrProtocol`），不发 ACK |
| T-03 bad magic | `"XXX1"` | 关闭连接，不发 ACK |
| T-04 控制帧超长 | `length=4097` | 关闭连接 |
| T-05 未知帧类型 | `type=0x7F` | 关闭连接 |
| T-06 填充区非 0 | handshake 模式下改一个填充字节 | `DecodeHello` 失败 → 关闭 |
| T-07 能力位未定义 | `caps=0xFFFF` | 关闭连接 |
| T-08 地址 atyp=2 | OPEN payload | `OPEN_REPLY(status=2)` |
| T-09 域名 len=0 | 地址编码 | `ErrBadAddr` → `OPEN_REPLY(status=2)` |
| T-10 UDP 帧 >1200 | 构造超限 | 丢弃（不关闭连接） |
| T-11 `hybrid-required` 下经典组 | `GODEBUG=tlsmlkem=0` 客户端 | TLS 握手失败 |
| T-12 0-RTT | 客户端尝试 0-RTT | 不生效（服务端 `Allow0RTT=false`） |
| T-13 rekey 超时 | 设置 `rekey_after=60s` | 到点连接被 `AppErrRekey` 关闭，客户端重连 |
| T-14 重放 DATAGRAM | 重放同一 QUIC 包 | 传输层丢弃，不重复处理 |

## 18. 参考规范

- RFC 9000 QUIC — https://www.rfc-editor.org/rfc/rfc9000
- RFC 9001 QUIC-TLS — https://www.rfc-editor.org/rfc/rfc9001
- RFC 9221 QUIC DATAGRAM — https://www.rfc-editor.org/rfc/rfc9221
- RFC 8446 TLS 1.3 — https://www.rfc-editor.org/rfc/rfc8446
- RFC 8899 DPLPMTUD — https://www.rfc-editor.org/rfc/rfc8899
- FIPS 203 ML-KEM — https://csrc.nist.gov/pubs/fips/203/final
- quic-go 文档 — https://pkg.go.dev/github.com/quic-go/quic-go
- Go `crypto/tls` — https://pkg.go.dev/crypto/tls
