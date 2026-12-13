# StellaVC/1 系统架构设计

> 本文描述 StellaVC/1（New VPN Protocol v1）的整体架构、组件职责、数据流与信任边界。协议消息格式、字节级编码、状态机见 [03-protocol-spec.md](./03-protocol-spec.md)；威胁与保证见 [02-threat-model.md](./02-threat-model.md)；实现现状与未实现项见 [08-limitations.md](./08-limitations.md)。
>
> 事实基线：[00-design-brief.md](./00-design-brief.md)。本文档随 `internal/` 与 `cmd/` 源码同步，写作时已逐包核对；与代码不一致处以代码为准并回改本文。

## 1. 设计目标与非目标

### 1.1 目标

| 编号 | 目标 | 可验证方式 |
| --- | --- | --- |
| G1 | 端到端内容机密性与完整性，不自研密码学 | 全部数据面由 TLS 1.3 AEAD 保护，代码不实现 AEAD/HKDF |
| G2 | 后量子混合密钥交换，抗“先记录后解密” | TLS 1.3 混合组 `X25519MLKEM768` 默认首选，`hybrid-required` 策略下不接受经典组 |
| G3 | 双向身份认证，无公共 PKI 依赖 | 服务端 Ed25519 证书 + 客户端 SPKI 固定；客户端 Ed25519 证书由部署 CA 签发 |
| G4 | 单机可运维：一个二进制、SQLite、无外部依赖 | `cmd/stellavc-server` 单进程同时提供 QUIC、订阅、后台、本地控制 |
| G5 | 可解释的元数据边界 | 文档明确列出不可避免元数据与“服务端必须知道目标地址” |
| G6 | 渐进式抗审查（非强匿名） | 填充模式、端口/域名可配；不承诺匿名性 |

### 1.2 非目标

- 不提供匿名性（不是 Tor 类系统）：服务端知道真实客户端 IP，也知道目标地址。
- 不承诺绝对量子安全：长期身份（Ed25519 证书）不是 PQ 安全，见 §8 与 [02-threat-model.md](./02-threat-model.md)。
- 不隐藏“存在一条 VPN 连接”这一事实；不对抗具备全网流量分析能力的被动观察者。
- 不实现自定义加密算法、不实现自定义握手：握手与记录层完全交给 Go `crypto/tls`。
- 不兼容任意第三方协议客户端；Nextin 兼容只能经桥接或 Trojan 兼容平面（见 §7 与 04-nextin.md）。

## 2. 组件总览

```
                         ┌──────────────────────────────────────────────────────────────┐
                         │                       服务端主机 (Linux)                       │
                         │                                                              │
  ┌──────────────┐       │   ┌──────────────────────────────┐    ┌─────────────────────┐  │
  │ 浏览器/管理员 │──HTTPS──▶│ 管理后台 HTTP (internal/admin) │───▶│  SQLite (internal/  │  │
  │ (Passkey/TOTP)│  :8443 │  Passkey + TOTP + CSRF + 限速  │    │  store, single file)│  │
  └──────────────┘       │   └──────────────────────────────┘    └─────────┬───────────┘  │
                         │                                                │              │
  ┌──────────────┐       │   ┌──────────────────────────────┐             │              │
  │  stellavcctl      │─unix───▶│ 本地控制 socket (internal/    │─────────────┤              │
  │ (SSH/本机)   │ socket │ control, SO_PEERCRED/命名管道)│             │              │
  └──────────────┘       │   └──────────────────────────────┘             │              │
                         │                                                │              │
                         │   ┌──────────────────────────────┐    ┌────────┴──────────┐   │
                         │   │ 订阅 HTTP (internal/sub)      │    │ 配置/证书/密钥     │   │
                         │   │ GET /api/v1/sub/{token}[/clash]│   │ internal/svccrypto│   │
                         │   └──────────────────────────────┘    └────────┬──────────┘   │
                         │                                                │              │
                         │   ┌────────────────────────────────────────────▼──────────┐   │
  ┌──────────────┐  UDP  │   │  QUIC 监听 (quic-go) → 服务端核心 (internal/server)       │   │
  │ StellaVC 客户端    │◀─────▶│   │  ALPN "stellavc/1" · TLS 1.3 · 混合组 · mTLS · datagram     │   │
  │ cmd/stellavc-client│ :443  │   └───────────────────────────┬───────────────────────────┘   │
  └──────┬───────┘       │                               │ 出站 TCP/UDP               │
         │               │                               ▼                            │
  ┌──────▼───────┐       │                        ┌─────────────┐                     │
  │ 本地应用      │       │                        │ 目标服务器   │                     │
  │ (SOCKS5/HTTP/ │       │                        └─────────────┘                     │
  │  TUN)        │       │                                                              │
  └──────┬───────┘       └──────────────────────────────────────────────────────────────┘
         │
  ┌──────▼───────┐       可选：Trojan over TLS 1.3 兼容平面 (internal/compat)
  │ Nextin 等     │◀───────────────── 仅混合组 TLS，客户端不支持则握手失败
  │ Clash 系客户端 │
  └──────────────┘
```

### 2.1 代码模块与职责

| 模块 | 职责 | 允许依赖 |
| --- | --- | --- |
| `cmd/stellavc-server` | 组装：读配置 → 初始化 store/证书 → 启 QUIC 监听、订阅 HTTP、管理后台、本地控制 socket；信号处理与优雅退出 | internal/* |
| `cmd/stellavc-client` | 本地代理入口（SOCKS5 / HTTP CONNECT / TUN）、连接池、rekey 迁移、本地路由规则 | internal/client, internal/wire, internal/svccrypto |
| `cmd/stellavc-bridge` | 局域网桥：SOCKS5/HTTP 监听 → StellaVC 客户端核心（供 Nextin 等 Clash 系客户端使用） | internal/client |
| `cmd/stellavcctl` | 通过 unix socket / 命名管道执行管理操作（签发/吊销/轮换/查看状态/重置管理员） | internal/control |
| `internal/wire` | 帧编解码、地址编码、错误码、常量；无 I/O 依赖，可单测/fuzz | 标准库 |
| `internal/svccrypto` | 证书生成/加载、SPKI 固定、CA 校验、吊销检查、TLS 组策略、密钥文件权限与擦除 | 标准库, quic-go |
| `internal/server` | 会话管理、控制流状态机、数据流转换、UDP 关联表、设备签发与订阅 profile、审计事件 | wire, nvpcrypto, store, client |
| `internal/client` | 拨号、握手、控制流、流/数据报封装、重连与 rekey、代理协议适配 | wire, nvpcrypto |
| h3/MASQUE profile（可选） | `internal/server/h3.go`、`internal/server/fallback.go`、`internal/client/h3.go`、`internal/client/fallback.go`：HTTP/3 CONNECT/CONNECT-UDP、cover site、能力令牌认证、HTTPS CONNECT 回退 | 见 [15-h3-masque-design.md](./15-h3-masque-design.md) |
| `internal/store` | SQLite schema、迁移、用户/设备/令牌/审计哈希链 | modernc.org/sqlite |
| `internal/admin` | Web 后台：Passkey/TOTP 登录、CSRF、Cookie、会话、限速、审计 | store, nvpcrypto |
| `internal/control` | 本地控制协议（JSON 行协议、按 OS peer 身份鉴权、命令路由）；`stellavcctl` 客户端 | store, server（经接口） |
| `internal/admin` | Web 后台：Passkey/TOTP 登录、CSRF、Cookie、会话、限速、审计、设备/订阅页面 | store |
| `internal/compat` | 可选 Trojan over TLS 1.3 兼容平面（强制混合组；默认关闭） | 标准库 |
| `internal/sub` | 订阅 JSON / Clash YAML 渲染；令牌校验与轮换 | store, client 配置模型 |
| `test/` | 集成与验收测试（握手、篡改、重放、降级、未认证） | 全部 |
| `bench/` | 性能脚本与结果 JSON | 全部 |

依赖方向约束：`wire` 不依赖任何内部包；`nvpcrypto` 不依赖 `server`/`client`；`cmd/*` 只做组装，不含协议逻辑。这样保证协议层可独立测试与 fuzz。

## 3. 核心数据流

### 3.1 一次 TCP 代理请求（客户端 → 服务端 → 目标）

```
应用        stellavc-client                        stellavc-server                  目标站点
 │ SOCKS5 CONNECT example.com:443 │                │                         │
 │───────────────────────────────▶│                │                         │
 │                                │ QUIC 新建双向流 │                         │
 │                                │ OPEN(atyp=3,   │                         │
 │                                │  example.com,  │                         │
 │                                │  port=443)     │                         │
 │                                │───────────────▶│ 校验地址（禁连内网）      │
 │                                │                │ TCP dial ──────────────▶│
 │                                │   OPEN_REPLY(status=0)                    │
 │                                │◀───────────────│                         │
 │                                │ 裸字节流双向转发（TLS 1.3 AEAD 保护）      │
 │◀──────────────────────────────▶│◀──────────────▶│◀───────────────────────▶│
```

要点：
- 每条 TCP 连接一条独立 QUIC 双向流，天然多路复用，无队头阻塞；不存在 TCP-over-TCP。
- 首帧 `OPEN` 之后该流即为“裸字节管道”，代理字节原样透传，StellaVC 不再对内容做任何解析。
- 服务端解析目标地址后直接 `net.Dial`（TCP）或 `net.DialUDP`（UDP）。**当前实现没有目标地址 ACL/出口策略**：不会拒绝环回、私网、链路本地等地址，`OPEN_REPLY(status=1 policy)` 目前也不会被产生。这在“服务端有公网 IP + 设备已认证”时等价于一个受认证的开放代理（SSRF 面），部署时应配合主机防火墙/网络策略限制服务端可达范围，并关注 08-limitations.md。

### 3.2 一次 UDP 转发

```
应用 UDP 包 → stellavc-client 按 (目标地址) 建关联 assoc_id
            → QUIC DATAGRAM 帧 [u32 assoc_id | flags | addr | port | payload]
            → stellavc-server 查关联表 → UDP socket 发出
反过来：目标回包 → server 关联表命中 assoc_id → QUIC DATAGRAM 回客户端
```

- 对端未协商 datagram 能力位时，回退到“流式封装”：用一条双向流承载同一帧格式，帧长前缀由流边界提供。该回退路径语义一致，性能较差，默认不启用。
- DATAGRAM 不可重传、不保证有序；UDP 语义即如此，文档不宣称可靠 UDP。

### 3.3 握手与密钥生命周期（摘要）

```
客户端                                               服务端
  │ QUIC Initial（TLS 1.3 ClientHello，混合组，ALPN stellavc/1）│
  │─────────────────────────────────────────────────────▶│
  │◀─────────────────────────────────────────────────────│
  │ 证书验证：服务端 Ed25519 SPKI 固定                    │ 客户端证书校验 + 吊销检查
  │ 控制流：HELLO                                         │
  │─────────────────────────────────────────────────────▶│
  │◀─────────────────────────────────────────────────────│
  │ 控制流：HELLO_ACK（session_id, server_nonce,          │
  │   max_streams, idle_timeout, rekey_after, policy_result）│
  │ ......... 数据流/数据报（ESTABLISHED） .........       │
  │◀────────────────── rekey_after 到点 ──────────────────│
  │◀──────────── 控制流 CLOSE(reason=rekey) ──────────────│
  │ 新 QUIC 连接（全新混合握手）；旧连接保留 30s 清在途     │
```

- **0-RTT 全程禁用**：quic-go 配置中不启用 `Allow0RTT`，且不使用会话票据恢复；不存在可重放的首包。
- **rekey** 不是 TLS KeyUpdate，而是“新连接 + 全新混合握手”，因此每次密钥轮换都获得新的 ML-KEM 共享秘密。
- 握手完成后任何密钥材料不落盘；只有长期身份私钥与 TLS 证书在磁盘上，权限 0600/0700。

### 3.4 会话与身份的数据流

| 数据 | 产生方 | 存放位置 | 生命周期 |
| --- | --- | --- | --- |
| 服务端长期私钥（Ed25519） | 部署时 `stellavcctl`/初始化生成 | 服务端磁盘（0600），不进数据库 | 长期；轮换需重新签发/固定 |
| 客户端长期私钥/证书 | 部署 CA 签发 | 客户端磁盘（0600） | 长期；按吊销策略轮换 |
| 部署 CA 私钥 | 部署时生成 | 离线保存（推荐） | 长期；泄漏则整体重签 |
| 订阅令牌 | 服务端生成（高熵） | 仅存 SHA-256 哈希于 SQLite | 可轮换/吊销 |
| 管理会话 | 服务端签发 | 仅 Cookie（HttpOnly/Secure/SameSite=Strict），服务端存哈希 | 短（默认 30 分钟空闲 / 12 小时绝对） |
| TOTP 种子 | 管理员绑定 | SQLite 加密存（密钥与库分离） | 长期；可重置 |
| 审计日志 | 各组件 | SQLite，哈希链 | 追加写；按保留策略归档 |

## 4. 信任边界

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 边界 A：客户端本机                                                           │
│  - 本机应用 ↔ stellavc-client：无认证（本机进程即可用本地代理）                     │
│  - stellavc-client 的配置/私钥文件：受操作系统文件权限保护                          │
│  - 假设：本机未被攻陷；被攻陷则保护失效（见 02-threat-model.md）               │
└─────────────────────────────────────────────────────────────────────────────┘
        │ 边界 B：公网 UDP（QUIC/TLS 1.3，唯一数据面）
┌───────▼─────────────────────────────────────────────────────────────────────┐
│ 公网：不可信。被动观察、主动篡改、重放、降级尝试都按“会发生”设计。             │
└───────┬─────────────────────────────────────────────────────────────────────┘
        │ 边界 C：服务端进程
┌───────▼─────────────────────────────────────────────────────────────────────┐
│  - QUIC 监听 ↔ 服务端核心：已认证的 mTLS 对端，仍按不可信输入解析               │
│  - 管理后台 ↔ store：已登录管理员会话，特权操作二次确认                         │
│  - 本地控制 socket ↔ 核心：仅本机特权用户（SO_PEERCRED uid 检查 / 命名管道 DACL）│
│  - 服务端进程被攻陷 = 全部保护失效（目标地址、明文流、密钥都可被读取）          │
└─────────────────────────────────────────────────────────────────────────────┘
        │ 边界 D：出站网络
┌───────▼─────────────────────────────────────────────────────────────────────┐
│ 目标服务器：只看到服务端 IP 与出站连接；看不到真实客户端 IP（除非目标地址本身  │
│ 是客户端内网、或应用层自己泄露）。服务端是客户端流量的“出口”。                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

关键信任假设（必须成立，否则安全性质不成立）：

1. 客户端与服务端的操作系统与二进制未被攻陷；私钥文件未被读取。
2. 用户正确核验服务端 SPKI 固定值；固定值来自可信渠道（不是同一个订阅链接）。
3. 部署 CA 私钥保密；客户端证书签发只授予已知设备。
4. 管理员不把 Passkey/TOTP/控制 socket 暴露到公网。
5. 时钟大致准确（证书有效期、TOTP、会话过期依赖时钟）。

## 5. 进程与部署形态

### 5.1 单进程服务端

`stellavc-server serve` 一个进程内并发运行以下入口（默认值来自 `server.DefaultConfig` + `cmd/stellavc-server`，实现核对）：

| 入口 | 默认绑定 | 鉴权 | 实现状态 |
| --- | --- | --- | --- |
| QUIC 数据面 | `0.0.0.0:8443/udp` | TLS 1.3 + mTLS + ALPN `stellavc/1` | ✅ `internal/server` |
| h3 数据面（可选） | `transport: h3` 时 `h3_listen`（默认 `0.0.0.0:443/udp`）；可选 `fallback_listen`（TCP TLS） | TLS 1.3 + ALPN `h3` + 设备能力令牌（默认关闭） | ✅ `internal/server/h3.go`、`fallback.go`（见 15） |
| 管理后台 | `127.0.0.1:8081/tcp`（生产经 TLS 反代） | Passkey（UV required）或 口令+Argon2id+TOTP | ✅ `internal/admin`（含内嵌模板/静态资源） |
| 订阅 HTTP | `127.0.0.1:8082/tcp`，路径 `/api/v1/sub/{token}[/{yaml,json,clash}]`、`/healthz` | 订阅令牌（高熵、哈希存储、30/min/IP 限速） | ✅ `internal/server/subscription.go` |
| 本地控制 | `<state_dir>/control.sock`（Linux）/命名管道（Windows） | SO_PEERCRED uid / 管道 DACL | ✅ `internal/control` |
| 指标 | `metrics_listen`（默认关闭） | 仅环回 | ✅ `server.MetricsHandler`（Prometheus 文本，`stellavc_*`） |
| Trojan 兼容平面 | `0.0.0.0:443/tcp`，默认关闭 | 共享口令（弱于 mTLS） | ✅ `internal/compat`（可选） |

环境事实：开发机为 Windows 11，**无 WSL、无 Docker**；Linux 部署件需交叉编译（`GOOS=linux`）。

生产建议：QUIC 直接对外；HTTP 类入口置于反向代理或仅绑环回；管理后台绝不直接监听公网。

### 5.2 客户端形态

| 形态 | 入口 | 当前实现状态 |
| --- | --- | --- |
| SOCKS5 | `socks_listen`（如 `127.0.0.1:1080`），支持 CONNECT 与 UDP ASSOCIATE（DATAGRAM；无 DATAGRAM 时流式回退） | **已实现**（`client/proxy.go`、`client/openUDPStream`） |
| HTTP 代理 | `http_listen`，支持普通 HTTP 与 `CONNECT` | **已实现**（`client/proxy.go`） |
| TUN 模式 | 创建虚拟网卡接管全流量（Linux `CAP_NET_ADMIN`；Windows 需管理员 + TUN 驱动） | **未实现**（`Profile` 无 TUN 配置项；见 08-limitations.md） |
| 桥模式（`stellavc-bridge`） | 局域网 SOCKS5/HTTP → StellaVC | `cmd/stellavc-bridge`，见 04-nextin.md / 08 |

客户端 profile（`client.Profile`）同时是订阅 JSON 载荷，含 `server`、`server_name`、`pin`、`policy`、`ca_pem`、`cert_pem`、`key_pem`、`socks_listen`、`http_listen`、`udp`、`mtu`、`padding`。**profile 含设备私钥**，必须按秘密管理（0600，订阅 URL 等同凭据）。

### 5.3 资源与并发模型（实现核对）

- 每 TCP 连接：一条 QUIC 双向流 + 服务端一个出站 TCP socket；服务端用 32 KiB 缓冲池 `io.CopyBuffer` 双向转发；`OPEN` 读取超时 15s、出站 dial 超时 10s。
- 每 UDP 关联：客户端随机 `assoc_id`（u32）+ 服务端一个 `net.UDPConn`；服务端 60s 空闲回收（15s 扫描）。
- 并发上限：服务端 `max_streams`（默认 512）经 QUIC `MaxIncomingStreams` 强制，另有会话级计数器二次检查；`max_connections` 默认 0（不限）。
- 流/连接接收窗口：流 512 KiB→8 MiB，连接 2 MiB→32 MiB。
- 优雅退出：`Server.Close` 遍历会话以应用错误码 `0x04 shutdown` 关闭，再关监听与数据库。
- 客户端：`MaxIdleTimeout 75s`、`KeepAlivePeriod 20s`、重连指数退避 100/200/400ms；每会话最多 3 次 `OPEN` 尝试。

## 6. 配置分层

```
内置默认值（代码常量，安全优先）
        │ 被覆盖
命令行动参数（--config, --listen, …）
        │ 被覆盖
配置文件（server.yaml / client.yaml，0600）
        │ 被覆盖
环境变量（仅限非秘密项，如 STELLAVC_LOG_LEVEL）
```

原则：
- 秘密（私钥、TOTP 种子、CA 口令）只从文件/交互式输入读取，不从命令行参数读（避免出现在 `ps`/shell history）。
- 服务端启动时校验（`Config.Validate`，fail-closed）：策略合法、监听地址可解析、`state_dir` 非空、填充模式/桶值合法、MTU 1200..1452、`rekey_after` 为 0 或 ≥1m、Trojan 兼容平面开启时口令 ≥16 字符、管理面非环回时必须有 `admin_origin`。任一失败拒绝启动。
- 注意：配置解析使用 `yaml.Unmarshal`（`server.LoadConfig`/`client.LoadProfile`），**未知字段会被静默忽略**，并非严格模式；运维需在升级后复核配置键（见 08-limitations.md）。

## 7. 与 Nextin/Clash 生态的边界

- StellaVC 客户端本身**不是** Clash/mihomo 内核，不实现 Clash 配置语义。
- 兼容只有两条明确路径（详见 04-nextin.md 与 [08-limitations.md](./08-limitations.md)）：
  1. `stellavc-bridge`：本机/局域网内运行 StellaVC 客户端，暴露 SOCKS5；Nextin 以 `type: socks5` 使用。安全性与 StellaVC 客户端一致（混合握手仍在）。
  2. 服务端可选 `internal/compat` 的 **Trojan over TLS 1.3** 平面：强制仅混合组，客户端不支持则握手失败（可见失败，不静默降级）。该平面身份是 Trojan 口令，弱于 mTLS，默认关闭，文档标注为兼容模式。
- 订阅接口分别渲染两种路径所需的配置；令牌不写日志。

## 8. 长期身份与 PQ 迁移路线（架构视角）

| 阶段 | 长期身份 | 密钥交换 | 说明 |
| --- | --- | --- | --- |
| 当前（v1） | Ed25519 证书（非 PQ） | X25519MLKEM768 混合（PQ） | 会话抗“先记录后解密”；身份认证只抗经典对手 |
| 过渡 | Ed25519 + ML-DSA 双证书/双签名（若库支持） | 混合 | Go `crypto/x509` 对 ML-DSA 证书支持不完整，暂不启用 |
| 目标 | ML-DSA（FIPS 204）证书，保留 Ed25519 兼容 | 混合 | 需 x509/tls/生态支持；见 08-limitations.md |

因此任何“StellaVC 是后量子安全 VPN”的表述都应改为：**“密钥交换为经典+PQ 混合，经典与 PQ 任一安全即会话机密性成立；长期身份认证目前不是 PQ 安全。”**

## 9. 可观测性

- 日志：结构化（key=value 或 JSON），默认不记录目标域名、URL、令牌、密钥、Cookie；需要排障时仅记录连接 ID 与错误类别。
- 指标（可选）：会话数、流数、UDP 关联数、握手失败分类（版本/证书/策略/超时）、降级事件计数。
- 审计：管理操作与安全事件进 SQLite 审计表，哈希链防篡改（见 05-admin-auth.md §9）。

## 10. 相关文档

- [00-design-brief.md](./00-design-brief.md) 设计与实现基线
- [02-threat-model.md](./02-threat-model.md) 威胁模型、保证与剩余风险
- [03-protocol-spec.md](./03-protocol-spec.md) StellaVC/1 字节级协议规范
- [05-admin-auth.md](./05-admin-auth.md) 管理后台认证与审计
- [06-security-audit.md](./06-security-audit.md) 自测与独立审计清单
- [07-deployment-ops.md](./07-deployment-ops.md) 部署与运维
- [08-limitations.md](./08-limitations.md) 未实现项与已知限制
