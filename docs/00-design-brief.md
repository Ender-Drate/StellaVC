# StellaVC/1 设计与实现简报（内部工作基线）

> 本文件是团队协作的事实基线。所有文档、代码、测试必须与之对齐；若实现中发现基线有误，先改本文件并在变更记录中说明。

## 1. 环境事实

- 开发机：Windows 11，管理员账户 `discretization\ender_drate`，无 WSL，无 Docker。
- 工作目录：`D:\dsh_Workspaces\New-VPN-Protocol`。
- Go 工具链：`D:\dsh_Workspaces\New-VPN-Protocol\.tools\goroot\go\bin\go.exe`（go1.27.5 windows/amd64，从 go.dev 官方 zip 解压，非系统安装）。
  - 所有命令需先 `$env:PATH='D:\dsh_Workspaces\New-VPN-Protocol\.tools\goroot\go\bin;'+$env:PATH`。
- 网络：可直连国际互联网（proxy.golang.org / github.com 可达）。
- Go 标准库关键能力（已在本机验证）：
  - `crypto/mlkem`：ML-KEM-768/1024（FIPS 203）。
  - `crypto/mldsa`：ML-DSA（FIPS 204）。
  - `crypto/tls`：`X25519MLKEM768 = 4588`、`SecP256r1MLKEM768 = 4587`、`SecP384r1MLKEM1024 = 4589`、`MLKEM1024 = 514`；Go 1.24+ 默认组首选 X25519MLKEM768，可用 `GODEBUG=tlsmlkem=0` 关闭（测试降级时可用）。
- 依赖：`github.com/quic-go/quic-go v0.66.0`（`Conn`/`Stream` API，非旧 `Connection` 接口）、`modernc.org/sqlite`、`github.com/go-webauthn/webauthn v0.18.2`、`github.com/pquerna/otp v1.5.0`、`github.com/Microsoft/go-winio`、`golang.org/x/crypto`、`gopkg.in/yaml.v3`。

## 2. 技术选型（结论）

| 关注点 | 选择 | 理由 |
| --- | --- | --- |
| 传输 | QUIC v1（RFC 9000/9001），UDP | 0-RTT 禁用、内建流复用、无 TCP-over-TCP 问题、PMTUD、连接迁移 |
| 密码学载体 | TLS 1.3（Go `crypto/tls`） | 标准、经审计、AEAD/HKDF/transcript/密钥更新全部由协议栈保证，不自行发明 |
| 后量子密钥交换 | TLS 1.3 混合组 `X25519MLKEM768`（0x11EC） | 标准混合组（X25519 + ML-KEM-768），shared secret 由 TLS 1.3 HKDF 以 transcript 绑定派生；NIST FIPS 203 + draft-ietf-tls-ecdhe-mlkem |
| 数据面 AEAD | TLS 1.3 套件（AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305） | 硬件 AES-NI 加速；不自定义 AEAD |
| 双向认证 | 服务端 Ed25519 证书 + 客户端 SPKI 固定；客户端 Ed25519 证书由部署 CA 签发（mTLS） | 证书绑定进 TLS transcript；无公共 PKI，避免错误签发；CRL/吊销由线程内校验 |
| 长期身份 PQ | 暂不启用 ML-DSA 证书（Go x509 支持不完整），文档说明迁移路线 | 不夸大：混合 KE 不代表身份认证 PQ 安全 |
| 管理后台 | Go `net/http` + WebAuthn（Passkey，UV 必需）+ Argon2id 口令 + TOTP 二步 | 只用成熟库；禁止单因素 |
| 存储 | SQLite（modernc，纯 Go，CGO-free） | 单机可运维、可备份；审计日志哈希链 |
| 本地管理 | Unix socket（Linux，SO_PEERCRED）/ 命名管道（Windows，DACL Administrators） | 仅本机特权管理员 |
| 订阅 | HTTPS `GET /api/v1/sub/{token}`（JSON profile）与 `/api/v1/sub/{token}/clash`（mihomo YAML） | 令牌高熵、哈希存储、可撤销轮换 |
| Nextin | 见 §5 | 不自称原生兼容 |

## 3. 威胁模型（摘要）

- 对手：本地网络观察者、ISP、被动全局观察者、主动中间人、恶意订阅服务器、拿到订阅令牌者、拿到管理后台低权限会话者、离线解密者（记录密文等待量子计算机）。
- 不防御：终端被控、服务端被控、流量分析（仅做可选整形）、服务端元数据（目标地址必须可见）。
- 保证：
  - 机密性/完整性：TLS 1.3 AEAD + 每连接临时密钥；混合组下经典与 PQ 任一安全即会话安全。
  - 前向保密：ECDHE/KEM 临时密钥；握手后密钥不落盘。
  - 身份：客户端固定服务端 SPKI；服务端以 CA 校验客户端证书并检查吊销。
  - 防重放：QUIC 包号 + TLS 1.3；0-RTT 禁用。
  - 防降级：`hybrid-required` 双方只提供混合组；`hybrid-preferred` 记录并告警降级；降级到经典需管理员授权（设备级 `require_hybrid` 标志）。
  - 元数据：服务器 IP、端口、包大小/时序、连接存在性、SNI（若用域名）不可避免，文档列明。

## 4. 协议要点（StellaVC/1）

- ALPN：`stellavc/1`。QUIC 传输参数：`EnableDatagrams=true`，0-RTT 关闭，`MaxIdleTimeout` 可配。
- 控制流：客户端打开首个双向流（stream 0），发送 `HELLO`：
  - `magic "SVC1"`、`version`、`policy`（0=classical-only,1=preferred,2=required）、`capabilities`（bit0 datagram, bit1 padding, bit2 udp-stream）、`client_session_nonce(32B)`、`padding` 参数。
  - 服务端 `HELLO_ACK`：`status`、`session_id(16B)`、`server_nonce(32B)`、协商能力、`max_streams`、`idle_timeout`、`rekey_after`、`policy_result`（是否混合）、`padding` 确认。控制流保持打开用于 `PING`/`CLOSE`/`REKEY`。
- 控制帧格式：`u8 type | u16 len | payload`，长度上限 4096，未知类型必须关闭连接（fail-closed）。
- 数据流：每个 TCP 连接一条双向流。首帧 `OPEN`：`u8 cmd(0x01 CONNECT,0x02 CONNECT_UDP) | atyp(u8) | addr | port(u16)`，随后是裸字节流。服务端 `OPEN_REPLY`：`u8 status(0=ok,1=refused,2=policy,3=badaddr) | bound addr`。
- UDP：QUIC DATAGRAM（RFC 9221），帧格式 `u32 assoc_id | u8 flags | addr | payload`；对端不支持 datagram 时按能力位回退到流式封装（同一帧格式）。
- 目标地址类型：`atyp 1=IPv4(4B) 3=域名(len u8) 4=IPv6(16B)`。
- 密钥轮换：服务端 `rekey_after`（默认 1h）到点发 `CLOSE(rekey)`，客户端立即新建 QUIC 连接（全新混合握手），不中断既有流（客户端在旧连接上收到 CLOSE 后短暂保留 30s 供在途数据完成，然后关闭）。
- 错误码（应用层）：`0x01 session revoked`、`0x02 policy violation`、`0x03 rekey`、`0x04 shutdown`、`0x05 version`。
- 填充：`padding.mode=off|handshake|buckets`；`handshake` 将 HELLO/HELLO_ACK 填到 1024B；`buckets` 将 UDP datagram 填到 1280B（可配 128/256/512/1024/1280）。默认 off。

## 5. Nextin 结论（已核实）

- Nextin 是 iOS/iPadOS/Apple TV 客户端（App Store id6754002454），内核基于 Clash/mihomo，支持 VLESS/Reality、Trojan、VMess、SS/SSR、Hysteria2、TUIC、Masque；订阅格式为 Clash/Mihomo YAML、节点 URI 文本、Base64、`clash://`/`nextin://` deep link。
- 因此：**Nextin 无法导入 StellaVC 自定义协议**，不得伪装成 vmess/vless URI。
- 两条桥接路径（均不削弱混合保护）：
  1. `stellavc-bridge`：局域网内任意 Linux/Windows/macOS 主机运行 StellaVC 客户端 + SOCKS5/HTTP 监听；Nextin 以 `type: socks5` 节点指向该主机（需同一局域网；适用于 Apple TV + 家庭网关/软路由）。
  2. 服务端可选兼容平面：标准 **Trojan over TLS 1.3**（Nextin 原生支持），服务端强制 TLS 组 = 仅混合组，若客户端不支持则握手失败（可见失败，不静默降级）。此平面身份为 Trojan 口令，弱于 StellaVC 的 mTLS，文档标注为兼容模式。
- 订阅接口按上述两条路径分别生成 YAML；令牌不写入日志、`Cache-Control: no-store`。

## 6. 目录约定

```
cmd/stellavc-server     服务端守护进程（QUIC + 订阅 + 管理后台 + 本地控制 socket）
cmd/stellavc-client     客户端（SOCKS5 / HTTP / TUN）
cmd/stellavc-bridge     局域网桥（SOCKS5/HTTP -> StellaVC）
cmd/stellavcctl         本地/SSH 管理 CLI
internal/wire      StellaVC 帧与地址编码
internal/svccrypto 证书、SPKI 固定、策略、密钥卫生
internal/server    服务端核心
internal/client    客户端核心
internal/store     SQLite 存储层
internal/admin     管理后台（WebAuthn/TOTP/CSRF/限速）
internal/control   本地控制协议
internal/compat    Trojan 兼容平面
internal/sub       订阅生成
docs/              文档
test/              集成/验收测试
bench/             性能脚本与结果
```

## 7. 验收标准（可执行）

- `go test ./...` 全绿；`go vet ./...` 无告警。
- 集成测试：启动服务端 + 客户端，通过 SOCKS5 访问 HTTP 服务端；篡改/重放/降级/未认证用例全部拒绝。
- 性能脚本在本机产出 JSON 结果并写入 `bench/results/`。
- 文档覆盖：架构、威胁模型、协议规范、部署、运维、安全审计清单、未实现项。
