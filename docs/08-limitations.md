# 未实现项、守卫条件与剩余风险（诚实清单）

> 本文件的唯一目的：**阻止把未实现的东西说成已实现**。发布前必须逐项核对；任何“保证”若在 [02-threat-model.md](./02-threat-model.md) 或各文档中没有对应实现/验证记录，都不得对外宣传。
>
> **自测 ≠ 安全证明**：单元测试、fuzz、竞态检测、性能基准只能发现已知类别的问题，不能证明密码学实现与协议逻辑无缺陷，也不能替代独立第三方审计（见 [06-security-audit.md](./06-security-audit.md) §10）。

## 0. 一句话结论

StellaVC/1 是一个**可构建、可运行、有较完整自测的原型/自用系统**：QUIC + TLS 1.3 混合后量子密钥交换、mTLS 双向认证、TCP/UDP 代理（DATAGRAM 与流式回退）、订阅、Passkey/TOTP 管理后台、本机 CLI、可选的 Trojan 兼容平面都已实现；但**未做独立安全审计**、**无 TUN/系统级接管与 kill switch**、**无流量混淆/匿名性**、**长期身份不抗量子**，并仍有若干必须由部署方/审计方确认的缺口（§3）。对外只能定位为“实验性/内部使用，发布前需独立审计”。

## 1. 验证与证据（写作时快照）

| 检查 | 结果 | 证据 |
| --- | --- | --- |
| `go build ./...` | ✅ 通过（Windows amd64；另交叉编译 linux/amd64 全部 4 个二进制成功） | 全包构建成功；`dist/linux-amd64/` |
| `go vet ./...` | ✅ 通过（0 告警） | — |
| `go test ./...` | ✅ 全绿：`internal/admin`、`internal/compat`、`internal/store`、`internal/svccrypto`、`internal/wire`、`internal/sub`、`test/e2e` 全部 ok（`go test ./... -count=1`） | 本地运行输出 |
| 依赖审计 | ✅ `govulncheck ./...`：**No vulnerabilities found** | `bench/govulncheck.txt` |
| fuzz | ✅ 已有 3 个目标：`FuzzReadDatagram`/`FuzzDecodeHello`/`FuzzReadAddr`；10s 实测约 780 万次执行无崩溃 | `internal/wire/wire_test.go` |
| 性能基准 | ✅ `bench/results/perf-latest.txt`：TLS 握手 hybrid≈0.87ms/3935B、classical≈1.44ms/1797B；隧道吞吐 MTU1280≈167MB/s、MTU1452≈154MB/s（无 VPN 基线 2153MB/s）；小包≈7927–9397 往返/s；UDP DATAGRAM≈3–9.5MB/s（Windows/loopback） | `bench/results/`、`test/perf/perf_test.go`、`docs/09-performance.md` |
| 集成测试 | ✅ 覆盖：混合握手 TCP/UDP、classical-only、降级守卫（管理员授权）、pin 错误、未知 CA、设备吊销、运行中会话撤销、并发 50 流、订阅 200/410/no-store、令牌不回显、QUIC 包篡改被拒、重复（重放）包不影响会话、UDP 流式回退 | `test/e2e/*_test.go` |
| 管理后台测试 | ✅ auth/webauthn/bootstrap/console 单测通过；另有真实 `stellavc-server serve` 冒烟：bootstrap→密码→TOTP→登录→dashboard，CLI 重置 TOTP 后旧会话立即 302 | `internal/admin/*_test.go` |
| 独立审计 | ❌ **未做** | — |
| 跨平台验证 | ⚠️ Windows 11 loopback 实测；CI（`.github/workflows/release.yml`）在 `ubuntu-26.04` 上跑通 `go vet` + `go test ./...`（含 `test/e2e`）并原生构建 linux/amd64（run `48932549421`）；**仍未在物理 Linux 主机上做安装/systemd/真实网络性能验证** | `.github/workflows/release.yml`、`bench/results/` |
| 版本管理 | ✅ 版本由 release workflow 通过 `-ldflags "-X main.version=<tag>"` 注入；本地 `go build` 默认显示 `dev` | `stellavc-server version` |

## 2. 与设计基线（00-design-brief.md）的偏差

实现按代码修正了基线；以下偏差**已确认**，文档以代码为准：

| # | 设计基线 | 实际实现 | 影响 |
| --- | --- | --- | --- |
| D1 | 数据流首帧为裸 `OPEN` | `OPEN`/`OPEN_REPLY` 是控制帧（type `0x07`/`0x08`） | 解析按帧处理（见 03） |
| D2 | HELLO 约 51B，含 minor/version/padding/mtu_hint | HELLO 定长 **45B**：magic(4)+version(1)+policy(1)+caps(2)+nonce(32)+padmode(1)+padbucket(2)+padlen(2)；无 minor/mtu_hint | 版本协商仅 major；MTU 无协议协商 |
| D3 | HELLO_ACK 含 max_streams/max_udp_payload/版本范围 | HELLO_ACK 定长 **63B**：status+policy_result+session_id(16)+nonce(32)+caps(2)+rekey_after(4)+idle_timeout(2)+padmode(1)+padbucket(2)+padlen(2) | 流上限走 QUIC 参数；UDP 上限常量 1200 |
| D4 | rekey 优雅：REKEY + 30s grace | 服务端到点直接 `CloseWithError(0x03 rekey)`；无 REKEY 帧/grace；在途流中断，客户端下一次请求才重连 | 见 §3.2 |
| D5 | 默认 hybrid-required | `server.DefaultConfig` 为 `hybrid-preferred`；客户端空策略映射 required | 生产必须显式 required |
| D6 | 握手填充随机字节 | 填充为 0x00 且解码强校验非 0 即拒 | 无安全影响；削弱“随机化”表述 |
| D7 | UDP 无 DATAGRAM 时流式回退 | ✅ 已实现（服务端 `proxyUDPStream`、客户端 `openUDPStream`、`TestUDPStreamFallback`） | 回退走可靠流，语义与纯 UDP 不同 |
| D8 | buckets 档 128/256/512/1024/1280 | 服务端校验 `256..1200`；客户端 profile 校验 `256..1400` | 上下限不一致，128 档不可用于会话 |
| D9 | 错误码为 CLOSE.reason | 实际是 QUIC 应用错误码 0x01..0x07；CLOSE 帧保留但客户端不发送 | 见 03 §9.1 |
| D10 | 订阅 `/api/v1/sub/{token}` 与 `/clash` | ✅ 已实现（含 `/json`、限速 30/min/IP、`no-store`） | — |
| D11 | 优雅关闭用 CLOSE 帧 | 客户端直接关 QUIC；服务端用应用错误码关闭 | 行为差异 |

## 3. 功能缺口（未实现 / 未生效）

### 3.1 客户端与代理形态

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| TUN 模式（系统级接管全流量） | **未实现** | 只能用 SOCKS5/HTTP 代理；无全局路由接管 |
| kill switch / 泄漏保护 | **未实现** | 代理断开时应用可绕过（取决于应用是否尊重系统代理） |
| Windows 服务/守护进程、GUI | 未实现 | `stellavc-client` 是控制台程序 |
| 本地代理认证 | 未实现（SOCKS5/HTTP 无认证） | 绑定 `127.0.0.1` 时风险有限；`stellavc-bridge --allow-lan` 在 LAN 上等同开放代理（代码有 `--allow-lan` 门禁与警告） |
| 客户端重连预热 | 未实现 | rekey 后不主动预连接，下一次请求才重连 |

### 3.2 协议与传输

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| `REKEY` 帧 | 只定义未发送 | 无法提前通知迁移；rekey 时刻断连 |
| rekey grace 窗口 | 未实现 | 在途 TCP 流被中断（长连接如 SSH 会断） |
| StellaVC 级 PING/PONG | 服务端支持回显，客户端不发送（保活靠 QUIC `KeepAlivePeriod=20s`） | 控制流实际只用于 HELLO/HELLO_ACK |
| CLOSE 帧 | 服务端支持，客户端不发送 | 关闭原因用 QUIC 错误码代替 |
| UDP 应用层分片 | 未实现 | 超过 1200B 的 UDP 帧被丢弃（DATAGRAM 路径）；流式回退可承载更大载荷但语义变为可靠流 |
| 目标地址出口策略/ACL | **未实现** | 已认证设备可让服务端访问任意可达目标（SSRF/开放代理面）；`StatusRefuse` 永不产生 |
| 连接限速/单 IP 并发限制 | 未实现；`max_connections` 仅按活跃会话数粗略上限 | 单设备可打满服务端资源；需前置防火墙/反代限速 |
| 域名 IDNA/字符校验 | 未实现（wire 只校验长度） | 非 ASCII 域名行为不确定 |
| 版本 minor / 版本协商帧 | 未实现 | 破坏性变更只能换 ALPN |
| 反审查/流量伪装 | 未实现（无 ECH/域前置/指纹伪装/恒定速率/cover traffic） | 可被 DPI/主动探测识别；IP/端口可被封 |

### 3.3 密码学与身份

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| 长期身份 PQ（ML-DSA 证书） | **未实现**；仅 Ed25519 | 量子对手可伪造身份签名（会话密钥仍混合安全）；迁移路线见 02 §5.4 |
| 双证书/双签名过渡 | 未实现 | 无法渐进迁移 |
| CRL/OCSP | 未实现 | 吊销只在服务端握手时查库；客户端不检查服务端吊销 |
| CA 私钥离线 | 非默认（`init` 把 `ca.key` 写在 state_dir/pki） | 默认 CA 与在线服务同机，需运维手工离线化 |
| 服务端证书多 pin/过渡 | 未实现 | 换服务端证书（SPKI 变化）会一次性断掉所有未更新 profile 的客户端 |
| 密钥内存擦除 | 未实现（Go GC 限制） | 进程内存 dump 可取密钥；不宣称“内存安全” |
| 证书有效期自动轮换 | 未实现 | 服务端证书 1 年、设备证书默认 90 天，需手工重签 |

### 3.4 管理后台与 CLI

已实现（实现核对）：Passkey 登录/注册（UV required、resident key、一次性 challenge、计数器回退 fail-closed）、口令 Argon2id + TOTP 两路径、pre-auth 5 分钟、CSRF（精确 Origin + 双提交 + 会话哈希）、Cookie 属性（HttpOnly/`__Host-`/SameSite=Strict）、滑动 30m + 绝对 12h 会话、双维度限速（5 次失败起指数退避，1m→1h）、CSP/HSTS、审计哈希链、bootstrap 引导、`stellavcctl` 全套命令、本机控制通道（Linux SO_PEERCRED；Windows 管道 DACL=SYSTEM+Administrators+服务账户 SID）。

仍存在的缺口：

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| 细粒度 RBAC | 未实现（单 `is_admin`） | 所有管理员权限相同 |
| 恢复码 | 未实现 | TOTP/Passkey 丢失必须走本机 CLI 重置 |
| 限速持久化 | 未实现（内存，重启清零；无跨进程/全局限速） | 重启后暴力窗口重置 |
| 控制通道二次确认 | 服务端协议无确认参数；`stellavcctl` 交互层有 y/N 与 `RESET`（`--yes` 可跳过） | 能执行该 uid 代码的进程可直接调用控制 socket；依赖 OS 权限 |
| 危险操作 re-auth（Web） | **未实现**：高危变更仅依赖已登录会话 + CSRF；CLI 有 y/N 与 `RESET` 确认 | 会话被盗时可执行高危操作（CSRF/XSS 仍被阻断） |

### 3.5 存储与运维

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| 备份命令 | 未实现（文档给 `VACUUM INTO`/冷备方案） | 需运维自建 |
| DB schema 迁移框架 | 未实现（仅 `CREATE TABLE IF NOT EXISTS`） | 未来 schema 变更需手工迁移 |
| 审计日志保留/归档 | 未实现（无自动清理/归档） | 无限增长；哈希链无外部锚点，无法防“有写权限者整链重写” |
| master key KMS/HSM | 未实现（明文 0600 文件） | 主机被控即失守；备份需与 DB 分开加密 |
| 日志轮转/集中收集 | 未配置（交给 journald） | 需运维自建 |
| 打包（deb/rpm/容器） | 未提供 | 只有源码构建 + systemd 示例 |
| 升级兼容窗口 | 仅 ALPN 设计；无旧客户端并行实测 | 破坏性升级需维护窗口 |

### 3.6 订阅与 Nextin

| 缺口 | 状态 | 影响 |
| --- | --- | --- |
| 订阅令牌轮换宽限期 | 未实现（`sub rotate`/后台轮换立即吊销旧令牌） | 用户必须立即换配置 |
| 订阅 URL 令牌在路径中 | 设计如此 | 反代/访问日志必须脱敏；`no-store` 已设置 |
| `stellavc-client fetch` | `--insecure` 可关校验（有警告）；最低 TLS 1.2 | 供应链/中间人风险由操作者承担 |
| Clash/Nextin 渲染 | ✅ 已实现（trojan 兼容节点或 socks5 桥节点；trojan fingerprint 为**证书 DER SHA-256**，非 SPKI） | **Nextin 不能原生导入 StellaVC 协议**；只能桥接或走弱身份 Trojan 兼容平面（见 04-nextin.md） |
| Trojan 兼容平面 | ✅ 已实现（标准协议、TLS1.3 only、策略一致的混合组、口令常量时间比较、TCP/UDP、连接/失败限速）；**与 mihomo v1.19.34（Nextin 内核）互操作实测 PASS**：`X25519MLKEM768`、HTTP 200、UDP 回显 | 身份为**共享口令**：无逐设备身份、无吊销、可被在线猜测（有限速）；无 masquerade/HTTPS 回落；UDP 无 FRAG；每 IP 限速阈值为内置常量。默认关闭，弱于 StellaVC。若客户端 Go<1.24 则 hybrid-required 下握手失败（设计如此） |
| `stellavc-bridge` LAN 暴露 | 实现有 `--allow-lan` 门禁 + 警告 | 无认证 SOCKS5；LAN 内任何设备可用 |

### 3.7 测试、审计与发布

| 缺口 | 状态 |
| --- | --- |
| 独立第三方安全审计 | **未做**（发布前置条件，见 06 §10） |
| fuzz 覆盖 | 仅 wire 层 3 个目标；HELLO_ACK/OPEN/OPEN_REPLY/控制帧长度等目标未覆盖 |
| 单元测试覆盖 | `store`/`nvpcrypto`/`wire`/`admin`/`compat`/`sub` 已有单测；`internal/server`、`internal/client` 仍主要靠 e2e 间接覆盖 |
| 竞赛/模糊/渗透测试 | 未做 |
| 跨平台/内核版本矩阵 | 未验证（仅 Windows 11 loopback） |
| IPv6 双栈 | 未验证；默认 `listen: 0.0.0.0`（IPv4） |
| 供应链（签名发布/SBOM） | 无签名、无 SBOM 产物 |
| 漏洞响应通道 | 文档已写（06 §12），未建立实际通道 |

## 4. 剩余风险（接受并记录）

1. **流量分析**：加密≠不可识别；包长/时序/连接存在性仍暴露。
2. **非匿名**：服务端知道客户端 IP 与目标地址（代理架构必需）。
3. **服务端/终端被控**：不在防御范围。
4. **身份非 PQ**：Ed25519 长期身份可被量子对手伪造（会话密钥仍混合安全）。
5. **TOFU**：pin/CA 若与订阅同源被篡改，中间人可冒充；部署需带外核验。
6. **无独立审计**：发布前必须完成，Critical/High 清零。
7. **出口无 ACL**：服务端可能被用作内网探测跳板；须网络层限制。
8. **默认策略为 preferred**：若运维不改 required 且关闭用户 `require_hybrid`，可能接受经典组（有告警/审计，但不是硬拒绝）。
9. **rekey 断连**：默认 1 小时一次强制重连，长连接中断。
10. **兼容平面弱身份**：Trojan 共享口令一旦泄漏即全体可用；只能作为兼容过渡。
11. **单机 SQLite**：单写者、无横向扩展；大规模多用户未验证。

## 5. 平台支持矩阵（诚实版）

| 平台 | 服务端 | 客户端（SOCKS5/HTTP） | TUN | 状态 |
| --- | --- | --- | --- | --- |
| Windows 11 x64 | 可编译/本机测试 | ✅（开发机验证） | ✖ 未实现 | 开发环境 |
| Linux x86_64 | 可交叉编译；systemd 文档 | ✅（代码跨平台） | ✖ 未实现 | **未在真实 Linux 验证** |
| macOS | 可编译 | 理论 ✅ | ✖ | 未验证 |
| iOS/Android | ✖ | ✖ | ✖ | 通过 Nextin + `stellavc-bridge`/Trojan 兼容平面间接使用（见 04） |

IPv6：QUIC 层支持，但默认监听 `0.0.0.0:8443` 只绑 IPv4；IPv6-only、双栈、NAT64 均未验证。

## 6. 宣传红线（违反即视为文档造假）

**禁止：** “绝对安全”“军事级加密”“完全匿名”“后量子安全 VPN”“无法被探测/封锁”“零日志”。

**允许（须带上下文）：**

- “TLS 1.3 + 混合后量子密钥交换（X25519MLKEM768）：经典与 PQ 任一安全即会话机密性成立。”
- “长期身份认证为 Ed25519 证书，**不是**后量子安全；迁移路线见 02 §5.4。”
- “代理型隐私增强：目标站点看不到客户端真实 IP；**服务端知道**客户端身份与目标地址。”
- “不是匿名网络；不承诺抗流量分析或 DPI。”
- “实验性/内部使用；发布前需独立安全审计。”

## 7. 重新评估触发条件

- 完成独立审计 / 修复 Critical/High 后；
- 实现 TUN、kill switch、流量伪装、ML-DSA 身份、出口 ACL 后；
- 修改 rekey、ALPN/版本、填充、UDP 分片策略后；
- 依赖大版本升级（quic-go、Go crypto/tls、modernc/sqlite、go-webauthn、pquerna/otp）；
- 发生安全事件/漏洞披露；
- 部署规模或威胁模型变化（公网多租户、合规要求）。

## 8. 参考

- [00-design-brief.md](./00-design-brief.md) 设计基线（偏差见 §2）
- [02-threat-model.md](./02-threat-model.md) 威胁模型与保证
- [03-protocol-spec.md](./03-protocol-spec.md) 协议规范
- [06-security-audit.md](./06-security-audit.md) 自测与独立审计要求
- [07-deployment-ops.md](./07-deployment-ops.md) 部署运维

## h3 传输 profile（可选，默认关闭）

- **认证强度低于默认传输**：h3 模式不使用客户端证书，改用 TLS 内的短周期能力令牌；设备私钥不参与认证，令牌泄露窗口受证书续期周期限制；
- **不支持半关闭**：隧道 `CloseWrite` 为 no-op，依赖半关闭的协议可能延迟结束；
- **CONNECT-UDP 未实现 RFC 9298 capsule context**：当前按请求目标 1:1 关联；
- **无 h2 CONNECT 回退**：UDP 被封时 h3 不可用（回退在 P2）；
- cover site 为内置静态页；QUIC transport parameters/端口/错误页的指纹对齐与主动探测评估尚未完成；
- 不承诺不可识别：MASQUE 流量占比低、服务端 IP 与连接模式仍可被观测。
## h3 回退与 cover site

- 回退仅承载 TCP；SOCKS5 UDP ASSOCIATE 在回退模式下会明确失败；
- `cover_dir` 由运维提供真实站点内容；不要放与产品相关的文件；
- 未做 QUIC/ClientHello 指纹逐项对齐（uTLS/uquic 方案未引入）。