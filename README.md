# StellaVC — 后量子混合加密 VPN

StellaVC/1 是一套自定义的 VPN 协议与完整实现：QUIC 传输 + TLS 1.3 + 标准混合后量子密钥交换（`X25519MLKEM768`）、双向证书认证、可撤销订阅、Passkey/TOTP 双因素管理后台与本地特权 CLI。

> 本项目的安全目标、威胁模型与剩余风险见 [docs/02-threat-model.md](docs/02-threat-model.md)。我们**不**声称"绝对匿名"或"任何观察者都无法分析流量"。

## 特性

| 能力 | 实现 |
| --- | --- |
| 传输 | QUIC v1（RFC 9000/9001，quic-go），UDP，DPLPMTUD，0-RTT 禁用 |
| 可选传输 | `transport: h3`（HTTP/3、ALPN `h3`、CONNECT/CONNECT-UDP、cover site、TLS 内能力令牌）；UDP 被封时 HTTPS CONNECT 回退。默认关闭，见 [docs/15-h3-masque-design.md](docs/15-h3-masque-design.md) |
| 密钥交换 | TLS 1.3，默认组 `X25519MLKEM768`（经典 + ML-KEM-768，FIPS 203） |
| 数据加密 | TLS 1.3 AEAD：AES-128/256-GCM、ChaCha20-Poly1305（AES-NI 加速） |
| 身份认证 | 服务端 Ed25519 证书 + SPKI 固定；客户端 Ed25519 证书（部署 CA 签发，mTLS） |
| 三种策略 | `hybrid-required`（默认）/ `hybrid-preferred` / `classical-only`（显式兼容，显著告警） |
| 防降级 | 协商组纳入 TLS transcript；曾用混合组的设备回退经典必须管理员授权，否则拒绝 |
| 会话管理 | 撤销（立即断链）、定期重新握手（默认 1h，空闲时执行） |
| 传输复用 | 每 TCP 连接一条 QUIC 流；UDP 走 QUIC DATAGRAM（RFC 9221），可回退流式封装 |
| 订阅 | 高熵令牌（32B，哈希存储）、过期、设备绑定、撤销/轮换、`Cache-Control: no-store` |
| 证书生命周期 | 设备证书默认 30 天；`POST /api/v1/renew/<deviceID>` 能力句柄续期；客户端启动自动续期并原子写回 profile；吊销/到期对在线会话与隧道强制生效（见 [docs/14-certificate-lifecycle.md](docs/14-certificate-lifecycle.md)） |
| 管理后台 | 仅 Passkey（UV 必需）或 密码(Argon2id)+TOTP；CSRF 双提交、安全 Cookie、限速、哈希链审计 |
| 本地管理 | `stellavcctl` 经 Unix socket（0600 + SO_PEERCRED）/ Windows 命名管道（DACL: Administrators+SYSTEM） |
| Nextin | 不自称兼容；提供局域网桥与可选 Trojan/TLS1.3 兼容平面（见 [docs/04-nextin.md](docs/04-nextin.md)） |

## 架构

```
        客户端 (Windows/Linux)                         服务器 (Linux)
┌──────────────────────────────┐              ┌──────────────────────────────────┐
│ 应用 → SOCKS5/HTTP/TUN        │              │  QUIC 监听 (TLS1.3 + mTLS)        │
│   ↓                           │   QUIC/UDP   │   ↓                              │
│ stellavc-client: 流复用 / 控制帧 ──┼─────────────▶│ 会话认证（CA + 吊销 + 降级守卫）  │
│   TLS1.3 X25519MLKEM768       │              │  TCP 转发 / UDP DATAGRAM 转发     │
└──────────────────────────────┘              │ 订阅 HTTPS │ 管理后台 │ 控制 socket│
                                              └──────────────────────────────────┘
```

组件与信任边界详见 [docs/01-architecture.md](docs/01-architecture.md)。

## 快速开始（本机开发）

需要 Go 1.27+（本仓库自带便携工具链于 `.tools/goroot`，命令前请把其 `go/bin` 加入 `PATH`）。

```powershell
$env:PATH = "D:\dsh_Workspaces\New-VPN-Protocol\.tools\goroot\go\bin;" + $env:PATH
go build ./cmd/...

# 1. 初始化服务端（生成 CA、服务端证书、master key、SQLite）
./stellavc-server.exe init --state-dir state --listen 0.0.0.0:8443 `
    --server-name vpn.example.com --policy hybrid-required `
    --admin-origin https://vpn.example.com --admin-rpid vpn.example.com

# 2. 启动（QUIC + 订阅 127.0.0.1:8082 + 控制通道）
./stellavc-server.exe serve --config state/config.yaml

# 3. 另一个终端：创建管理员并拿到一次性引导链接（10 分钟有效）
./stellavcctl.exe --state-dir state admin init admin1

# 4. 浏览器打开该链接：设置密码 + 绑定 TOTP 或 Passkey
#    之后在后台创建设备，或在 CLI：
./stellavcctl.exe --state-dir state device create --user admin1 --name laptop

# 5. 客户端拉取订阅并运行本地 SOCKS5/HTTP
./stellavc-client.exe fetch --url https://vpn.example.com/api/v1/sub/<token> --out me.yaml
./stellavc-client.exe run --profile me.yaml --socks 127.0.0.1:1080 --http 127.0.0.1:8080
```

客户端配置里的 `pin` 是服务端 SPKI 的 SHA-256；`ca_pem` 用于链校验，二者同时校验。

## 构建与测试

```powershell
go vet ./...
go test ./... -count=1                  # 单元 + 集成 + 端到端
go test ./internal/wire -run xxx -fuzz FuzzReadDatagram -fuzztime 30s
pwsh -File bench/run.ps1 -BenchTime 2s  # 性能测试，结果写入 bench/results/
go build -o dist/stellavc-server ./cmd/stellavc-server   # 交叉编译见 docs/07
```

## 性能（本机 loopback 实测）

| 指标 | 结果 |
| --- | --- |
| TLS 1.3 握手（mTLS） | 混合 `X25519MLKEM768`：3 935 B / ≈0.87 ms；纯经典 X25519：1 797 B / ≈1.4 ms |
| 单流吞吐（8 MiB） | MTU 1280：167 MB/s；MTU 1452：154 MB/s（无 VPN baseline 2 153 MB/s） |
| 每字节线上开销 | UDP 载荷层 +2.8%，含 IP/UDP 头约 +5% |
| 64 B 往返 | ≈7 900–9 400 次/秒 |
| UDP DATAGRAM（1100 B） | ≈3–9.5 MB/s（波动大） |

方法与原始数据见 [docs/09-performance.md](docs/09-performance.md) 与 `bench/results/`。

## 目录

```
cmd/stellavc-server    服务端（QUIC + 订阅 + 控制通道 + 兼容平面）
cmd/stellavc-client    客户端（SOCKS5 / HTTP / TUN）
cmd/stellavc-bridge    局域网桥（Nextin 桥接路径 1）
cmd/stellavcctl        本地特权管理 CLI
internal/wire     帧格式、地址编码、握手载荷、数据报
internal/svccrypto 证书、SPKI 固定、策略强制
internal/server   服务端核心（认证、转发、会话、订阅、控制命令）
internal/client   客户端核心（会话、SOCKS5、HTTP、UDP）
internal/admin    管理后台（WebAuthn/TOTP/CSRF/限速/审计）
internal/control  本地控制通道（Unix socket / 命名管道）
internal/compat   Trojan-over-TLS1.3 兼容平面
internal/sub      Nextin/Clash YAML 渲染
internal/store    SQLite 存储（哈希链审计、静态加密）
docs/             架构、威胁模型、协议规范、部署、限制
test/             端到端与性能测试
```

## Nextin

Nextin 基于 Clash/mihomo，只接受 Clash YAML / 节点 URI，**无法导入 StellaVC 自定义协议**。本项目提供两条显式桥接：

1. **局域网桥**：`stellavc-bridge` 在常开主机上监听 SOCKS5，Nextin 用 `type: socks5` 节点指向它；
2. **服务端兼容平面**：可选的标准 Trojan over TLS 1.3（`trojan_enable: true`），TLS 组跟随策略，客户端不支持混合组则握手失败（可见失败，不静默降级）。

兼容平面已用 **mihomo v1.19.34（Nextin 内核）实测通过**：协商组 `X25519MLKEM768`，HTTP 200，UDP 回显正常（`bench/compat_mihomo.ps1`，结果 `PASS`）。Nextin App 本体仍需在真机上按其导入步骤验证。

详见 [docs/04-nextin.md](docs/04-nextin.md)。

## 已知限制

- 未做独立第三方安全审计；自测不等于安全证明（见 [docs/06-security-audit.md](docs/06-security-audit.md)）。
- 长期身份（Ed25519 证书）不是后量子安全的；混合 KE 只保护会话密钥。
- 服务端为转发必须知道目标地址；单服务器不提供流量隐藏或匿名保证。
- 重新握手会中断该连接上的活动 TCP 流（服务端在空闲时执行 rekey）。
- Windows TUN 模式需要管理员权限安装 wintun 驱动，默认仅启用 SOCKS5/HTTP。
- Nextin 兼容平面（可选）：**按设备派生 Trojan 口令**（随订阅下发），吊销/到期即时拒绝并断开已建连接；TLS 后的浏览器/探测流量返回 cover site。仍弱于 StellaVC 的 mTLS（口令在订阅中），不需要时保持 `trojan_enable: false`。
- `stellavcctl admin disable <user>` 只禁用后台登录，**不吊销该用户的 VPN 设备**；要切断访问请用 `device revoke`。
- `sub revoke` 只吊销订阅（停止下发 profile），不吊销设备证书；设备在证书有效期内仍可连接。
- h3 profile 为可选抗 DPI 传输：认证强度低于 mTLS；CONNECT-UDP 未实现 RFC 9298 capsule context；不支持半关闭；无 uTLS/QUIC 参数逐项对齐；**不承诺绝对不可识别**。\r\n- 多端点 `server_fallbacks` 只提高可用性（单端点尝试 3s），所有端点被封锁仍不可用；`shaping.pacing_ms/jitter_ms` 仅作用于 UDP 数据报，不整形 TCP/QUIC 流。\r\n- 按域名连接时 TLS SNI 仍可见；可用 **IP 直连 + IP SAN** 免 SNI（服务端 IP 仍暴露）。`padding.mode=full` 可让 UDP 数据报定长，但小包开销大（64B→1200B）。

完整清单：[docs/08-limitations.md](docs/08-limitations.md)。

## 贡献

本仓库的改动流程是**强制**的：先开 Issue，再从 `origin/main` 切分支，发 PR（正文 `Closes #N`），自查 review，最后 squash 合并。`main` 已开启分支保护，禁止直接推送；详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 文档

| 文件 | 内容 |
| --- | --- |
| [docs/00-design-brief.md](docs/00-design-brief.md) | 设计基线（环境、选型、协议骨架） |
| [docs/01-architecture.md](docs/01-architecture.md) | 组件、数据流、信任边界 |
| [docs/02-threat-model.md](docs/02-threat-model.md) | 对手能力、安全保证、剩余风险 |
| [docs/03-protocol-spec.md](docs/03-protocol-spec.md) | 字节级协议规范与状态机 |
| [docs/04-nextin.md](docs/04-nextin.md) | Nextin 兼容性调研与两条桥接路径 |
| [docs/05-admin-auth.md](docs/05-admin-auth.md) | 管理后台认证与安全设计 |
| [docs/06-security-audit.md](docs/06-security-audit.md) | 自测清单、依赖审计、独立审计要求 |
| [docs/07-deployment-ops.md](docs/07-deployment-ops.md) | Linux 部署、升级、备份、故障排查 |
| [docs/08-limitations.md](docs/08-limitations.md) | 未实现项与剩余风险 |
| [docs/09-performance.md](docs/09-performance.md) | 性能测试方法、实测数据与开销分析 |
| [docs/10-deployment-cookbook.md](docs/10-deployment-cookbook.md) | 场景化部署手册（单机/反代/NAT/云/容器/多实例/排障） |
| [docs/13-mldsa-spike.md](docs/13-mldsa-spike.md) | ML-DSA-65 身份 spike（体积/握手实测，未接配置） |
| [docs/14-certificate-lifecycle.md](docs/14-certificate-lifecycle.md) | 设备证书 30 天、能力句柄续期、吊销/到期强制执行 |
| [docs/15-h3-masque-design.md](docs/15-h3-masque-design.md) | 可选 h3/MASQUE 抗 DPI 传输：设计、实测、回退与限制 |
