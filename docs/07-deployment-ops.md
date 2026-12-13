# 部署与运维手册

> 适用对象：Linux 服务端运维（systemd）、管理员、以及客户端分发。协议与安全前提见 [03-protocol-spec.md](./03-protocol-spec.md)、[02-threat-model.md](./02-threat-model.md)。
>
> 事实依据：`internal/server/config.go`（配置项与默认值）、`internal/server/paths.go`（状态目录布局、`init`、SPKI）、`internal/store`（SQLite schema/WAL/审计链）、`internal/sub`（订阅渲染）。命令名以最终 `cmd/stellavc-server`、`cmd/stellavcctl` 实现为准；本文在发布前逐项核对。

## 1. 部署拓扑与前置条件

```
                        Internet
                           │ UDP/443（QUIC，唯一数据面）
                   ┌───────▼────────┐
                   │ stellavc-server      │  systemd, user stellavc, no shell
                   │  ├ QUIC :8443   │
                   │  ├ admin :8081  │ 127.0.0.1 only
                   │  ├ sub   :8082  │ 127.0.0.1 only (反代对外)
                   │  └ unix socket  │ /run/stellavc/control.sock (0600)
                   └───────┬────────┘
                           │ 出站 TCP/UDP
                     目标站点
```

前置条件：

- Linux kernel ≥ 5.x（QUIC/UDP 正常）、`systemd`、`ca-certificates`。
- 一个公网 UDP 端口（默认 8443，可改 443；<1024 需 `CAP_NET_BIND_SERVICE`）。
- 域名（用于服务端证书 SAN 与 WebAuthn RP ID；**RP ID 必须是域名，不能是 IP**）。
- 若管理后台/订阅需公网访问：前置 Nginx/Caddy TLS 反代，仅代理到 `127.0.0.1`。
- 时间同步（`systemd-timesyncd`/chrony）：证书、TOTP、会话均依赖时钟。

## 2. 安装与初始化

### 2.1 构建

```bash
# 在源码目录（Go 1.27+）
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go build -trimpath -ldflags="-s -w" -o stellavc-server ./cmd/stellavc-server
go build -trimpath -ldflags="-s -w" -o stellavc-client ./cmd/stellavc-client
go build -trimpath -ldflags="-s -w" -o stellavcctl     ./cmd/stellavcctl
go build -trimpath -ldflags="-s -w" -o stellavc-bridge ./cmd/stellavc-bridge
install -m 0755 stellavc-server stellavc-client stellavcctl stellavc-bridge /usr/local/bin/
```

### 2.2 创建系统用户与目录

```bash
sudo useradd --system --home /var/lib/stellavc --shell /usr/sbin/nologin stellavc
sudo install -d -m 0700 -o stellavc -g stellavc /var/lib/stellavc
sudo install -d -m 0700 -o stellavc -g stellavc /var/lib/stellavc/pki /var/lib/stellavc/db
sudo install -d -m 0750 -o root -g stellavc /etc/stellavc
```

### 2.3 配置

`/etc/stellavc/server.yaml`（全部字段见 §3；**权限 0600，属主 stellavc**）：

```yaml
listen: 0.0.0.0:8443          # QUIC UDP 监听
policy: hybrid-required       # 代码默认值（v1.1.x 起）；preferred/classical-only 需显式配置并承担风险
state_dir: /var/lib/stellavc       # master.key / db / pki 都在这里
server_name: vpn.example.com  # 客户端 TLS ServerName 与证书 SAN
public_addr: vpn.example.com:8443
extra_sans: ["vpn.example.com"]
admin_listen: 127.0.0.1:8081  # 仅环回；管理后台 HTTP（实现状态见 08）
admin_rpid: vpn.example.com   # WebAuthn RP ID（域名！不能是 IP）
admin_origin: https://admin.example.com
subscription_listen: 127.0.0.1:8082   # 订阅 HTTP；经反代对外
subscription_base_url: https://vpn.example.com
rekey_after: 1h
idle_timeout: 60s
handshake_timeout: 10s
padding:
  mode: handshake             # off | handshake | buckets | full（full=握手+UDP 定长）
  bucket: 1280
udp: true
mtu: 1280                     # 1200..1452
max_streams: 512
max_connections: 0            # 0 = 不限（>0 时按活跃会话数拒绝新连接）
metrics_listen: 127.0.0.1:9090  # Prometheus /metrics（仅环回）
log_level: info
trojan_enable: false          # 兼容平面默认关闭；启用后设备级口令随订阅下发
trojan_listen: 0.0.0.0:443
clash_bridge: ""              # 可选：LAN 上 stellavc-bridge 的 host:port，用于渲染 Clash 节点
transport: quic              # quic（默认）| h3（可选 HTTP/3 profile，见 docs/15）
extra_endpoints: []           # 额外公开端点 host:port（写入 profile server_fallbacks）
shaping: {pacing_ms: 0, jitter_ms: 0}  # 下发客户端的 UDP pacing/jitter（0=关闭）
h3_listen: 0.0.0.0:443       # transport=h3 时的 UDP 监听（默认 0.0.0.0:443）
cover_dir: ""                # 可选：h3/回退共用的静态站点目录（内置页为空时使用）
cover_on_quic: true          # 默认 QUIC 端口对 h3 ALPN 探测返回 cover site
h3_on_quic: false            # 是否允许在 QUIC 端口上使用 h3 CONNECT 隧道
fallback_listen: ""          # 可选：HTTPS CONNECT 回退（TCP TLS），如 0.0.0.0:8445
fallback_public_addr: ""     # 回退对外 URL，如 https://vpn.example.com:8445
device_cert_ttl: 720h        # 设备证书有效期（默认 30 天，1h..8760h）
device_renew_window: 168h    # 到期前可续期窗口（默认 7 天，1m..device_cert_ttl）
initial_stream_window: 524288
max_stream_window: 8388608
initial_connection_window: 2097152
max_connection_window: 33554432
relay_buffer: 32768
```

### 2.4 初始化状态目录（只做一次）

```bash
sudo -u stellavc /usr/local/bin/stellavc-server init \
  --state-dir /var/lib/stellavc \
  --listen 0.0.0.0:8443 \
  --server-name vpn.example.com \
  --policy hybrid-required \
  --subscription-base-url https://vpn.example.com \
  --admin-origin https://admin.example.com \
  --admin-rpid vpn.example.com \
  --admin-listen 127.0.0.1:8081 \
  --subscription-listen 127.0.0.1:8082
# 兼容平面（可选，默认关）：
#   --trojan-enable --trojan-listen 0.0.0.0:443 --trojan-password '<高熵口令>'
```

`init` 会创建（`internal/server/paths.go`，实现核对）：

| 路径 | 内容 | 权限 |
| --- | --- | --- |
| `/var/lib/stellavc/master.key` | 32 字节主密钥，hex 存储 | 0600 |
| `/var/lib/stellavc/pki/ca.crt` / `ca.key` | 部署 CA（Ed25519 自签，10 年） | 0600 |
| `/var/lib/stellavc/pki/server.crt` / `server.key` | 服务端证书（1 年，含 SAN） | 0600 |
| `/var/lib/stellavc/db/stellavc.db` | SQLite（WAL 模式） | 0600 |
| `/var/lib/stellavc/config.yaml` | 配置副本（可复现；`serve` 默认读取它） | 0600 |
| `/var/lib/stellavc/control.sock` | 本机控制 socket（运行时创建，0600） | 0600 |

- `init` 默认拒绝覆盖已初始化目录；仅测试环境用 `--force`（会丢数据/旧 CA，并改变服务端 pin）。
- **初始化后立即备份 `master.key`**：它加密 TOTP 种子与设备私钥；丢失则这些数据无法解密。
- 打印服务端 SPKI 固定值（分发给客户端/写入订阅）：

```bash
sudo -u stellavc /usr/local/bin/stellavc-server pin --state-dir /var/lib/stellavc
# 输出 64 hex 字符（SHA-256 over DER SPKI）；这是公开值，可安全分发
```

### 2.5 首次管理员引导

首次部署没有管理员账户，需通过本机 CLI 创建**一次性 bootstrap 链接**（不经网络自助注册）：

```bash
sudo -u stellavc /usr/local/bin/stellavcctl --state-dir /var/lib/stellavc admin init admin
# 期望输出 {"url":"https://admin.example.com/bootstrap/<token>","username":"admin","expires":"10m"}
# 在本机浏览器打开该 URL，用 Passkey（或口令+TOTP）完成绑定
```

说明（实现核对）：

- `admin init` 在服务端控制路由中已实现，admin 平面已接入 `cmd/stellavc-server serve`；bootstrap 链接 **10 分钟有效、一次性**，过期后重新执行 `admin init`。
- 引导流程强制两因素：先设置口令（Argon2id），再绑定 TOTP 或注册 Passkey（UV required），满足后才能完成引导并建立会话。
- bootstrap token 只存 SHA-256；输出 URL 只出现一次，禁止写入日志/工单。
- 之后的管理操作优先用 `stellavcctl`（SSH/本机）或 Web 后台；禁止把控制 socket 暴露到网络。

## 3. 配置项参考（`server.Config`，实现核对）

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `listen` | `0.0.0.0:8443` | QUIC UDP 监听地址 |
| `policy` | `hybrid-required` | `hybrid-required` / `hybrid-preferred` / `classical-only`（后两者需显式配置） |
| `state_dir` | `state` | 状态目录（master.key/db/pki） |
| `admin_listen` | `127.0.0.1:8081` | 管理 HTTP 监听；非环回时必须配置 `admin_origin` |
| `admin_rpid` | `localhost` | WebAuthn RP ID（域名；生产必须改） |
| `admin_origin` | `http://127.0.0.1:8081` | WebAuthn 精确 origin；生产必须 `https://…` |
| `subscription_base_url` | 空 | 订阅链接基址（为空时按 `subscription_listen` 推导） |
| `subscription_listen` | `127.0.0.1:8082` | 订阅 HTTP 监听（`/api/v1/sub/`、`/healthz`）；经反代对外 |
| `public_addr` | 空 | 下发给客户端的 `host:port`（为空由 `server_name:listen` 推导） |
| `clash_bridge` | 空 | LAN 上 `stellavc-bridge` 的 `host:port`，用于渲染 Clash socks5 节点 |
| `server_name` | `localhost` | 客户端连接名/证书 SAN |
| `extra_sans` | 空 | 额外证书 SAN（域名或 IP） |
| `rekey_after` | `1h` | 密钥轮换周期；`0` 禁用；`>=1m` |
| `idle_timeout` | `60s` | QUIC 空闲超时 |
| `handshake_timeout` | `10s` | TLS + 控制握手超时 |
| `padding.mode` | `off` | `off`/`handshake`/`buckets`/`full`；`full` = 握手固定 1024B + 每个 UDP 数据报固定 1200B（小包开销大） |
| `padding.bucket` | `1280` | buckets 目标（服务端校验 256..1400；会话内实际 256..1200）；`full` 忽略并固定为 1200 |
| `udp` | `true` | 启用 QUIC DATAGRAM UDP 代理 |
| `mtu` | `1280` | 初始 QUIC 包大小（1200..1452） |
| `max_streams` | `512` | 每连接并发流上限 |
| `max_connections` | `0` | 并发连接上限（0=不限；>0 时按活跃会话拒绝新连接） |
| `transport` | `quic` | `quic`（默认，StellaVC/1 + mTLS）或 `h3`（可选 HTTP/3 profile） |
| `h3_listen` | 空（h3 模式默认 `0.0.0.0:443`） | h3 的 UDP 监听地址 |
| `fallback_listen` | 空 | HTTPS CONNECT over TLS 回退监听（TCP），仅 h3 模式可选 |
| `fallback_public_addr` | 空 | 回退对外 URL（profile 的 `fallback_url`） |
| `extra_endpoints` | 空 | 额外公开 `host:port` 端点（最多 16 个），写入 profile 的 `server_fallbacks` |
| `shaping.pacing_ms` | `0` | 客户端 UDP 发送最小间隔（0..1000ms，0 关闭） |
| `shaping.jitter_ms` | `0` | 客户端 UDP 每包随机延迟 0..N ms（0..1000） |
| `cover_dir` | 空 | h3/回退共享的静态 cover site 目录（为空用内置页） |
| `cover_on_quic` | `true` | 在默认 QUIC 端口上对 h3 ALPN 探测返回 cover site（VPN 仍走 mTLS） |
| `h3_on_quic` | `false` | 允许在默认 QUIC 端口上使用 h3 CONNECT 隧道（默认关闭） |
| `device_cert_ttl` | `720h` | 新设备证书有效期（1h..8760h） |
| `device_renew_window` | `168h` | 到期前可续期窗口（1m..device_cert_ttl） |
| `initial_stream_window` | `524288` | QUIC 流初始接收窗口 |
| `max_stream_window` | `8388608` | QUIC 流最大接收窗口 |
| `initial_connection_window` | `2097152` | QUIC 连接初始接收窗口 |
| `max_connection_window` | `33554432` | QUIC 连接最大接收窗口 |
| `relay_buffer` | `32768` | 每流转发缓冲（16KiB..1MiB） |
| `metrics_listen` | 空 | Prometheus 文本指标监听（`/metrics`，`stellavc_*` 计数器）；仅环回 |
| `log_level` | `info` | `debug`/`info`/`warn`/`error` |
| `trojan_enable` | `false` | 可选 Trojan 兼容平面（默认关闭） |
| `trojan_listen` | `0.0.0.0:443` | 兼容平面 TCP 监听 |
| `trojan_password` | 空 | 可选 **legacy 共享口令**（≥16 字符）；新部署留空，仅使用随订阅下发的**设备级** Trojan 口令 |

**启动即失败（fail-closed）** 的条件（`Config.Validate`）：策略非法、监听地址非法、`state_dir` 为空、填充模式/桶值非法、MTU 越界、`rekey_after` 在 (0,1m)、`trojan_enable` 但无机监听/口令过短、`admin_listen` 非环回且未设 `admin_origin`、`transport` 非 quic/h3、`h3_listen`/`fallback_listen` 地址非法、`device_cert_ttl`/`device_renew_window` 越界或窗口大于 TTL、流控窗口/`relay_buffer` 越界、`extra_endpoints` 非 host:port 或超过 16 个、`shaping` 取值超出 0..1000。

## 4. systemd 单元（服务端）

`/etc/systemd/system/stellavc-server.service`：

```ini
[Unit]
Description=StellaVC/1 VPN server
Documentation=https://example.com/stellavc/docs
After=network-online.target time-sync.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=simple
User=stellavc
Group=stellavc
ExecStart=/usr/local/bin/stellavc-server serve --config /etc/stellavc/server.yaml
Restart=on-failure
RestartSec=3s
TimeoutStopSec=30s
KillSignal=SIGTERM

# ---- 权限分离与加固 ----
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
UMask=0077
LimitNOFILE=65536
ReadWritePaths=/var/lib/stellavc /run/stellavc
StateDirectory=stellavc
RuntimeDirectory=stellavc
RuntimeDirectoryMode=0750

[Install]
WantedBy=multi-user.target
```

说明：

- QUIC 只监 UDP ⇒ 通常**不需要** `CAP_NET_ADMIN`；仅当端口 <1024 时需要 `CAP_NET_BIND_SERVICE`（`AmbientCapabilities` 已给）。
- `MemoryDenyWriteExecute=yes` 对 Go 二进制通常可用；若启动失败先去掉该项排查。
- `ProtectSystem=strict` 下唯一可写路径由 `ReadWritePaths`/`StateDirectory` 提供。
- 反向代理（管理后台/订阅）单独配置，例如 Caddy/Nginx：

```nginx
# 仅示意：必须用有效证书，且只代理到环回
server {
    listen 443 ssl http2;
    server_name admin.example.com;
    ssl_certificate     /etc/ssl/fullchain.pem;
    ssl_certificate_key /etc/ssl/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / { proxy_pass http://127.0.0.1:8081; }
}
```

**不要**把 QUIC 端口（UDP）暴露给反向代理；QUIC 必须由 `stellavc-server` 直接监听公网 UDP。

### 4.1 启动与验证

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now stellavc-server
sudo systemctl status stellavc-server
sudo journalctl -u stellavc-server -n 100 --no-pager

# 验证 UDP 监听
ss -lnup | grep 8443
# 验证 admin/subscription/metrics 仅环回（按实际启用项）
ss -lntp | grep -E '8081|8082|9090'
# 查询运行状态（本机 socket）
sudo -u stellavc /usr/local/bin/stellavcctl --state-dir /var/lib/stellavc status
# 订阅健康检查（本机）
curl -s http://127.0.0.1:8082/healthz
# 指标（若启用 metrics_listen）
curl -s http://127.0.0.1:9090/metrics | grep stellavc_
```

> 服务端启动顺序（`cmd/stellavc-server` `serve`）：QUIC 监听 → 订阅 HTTP → 本机控制 socket →（可选）Trojan 兼容平面 → 进入 Serve 循环。任一监听失败即退出。

## 5. 证书与 CA 管理

### 5.1 资产与有效期

| 资产 | 位置 | 有效期 | 轮换影响 |
| --- | --- | --- | --- |
| 部署 CA（Ed25519） | `pki/ca.{crt,key}` | 10 年 | 换 CA 需重签服务端证书 + **所有客户端证书** + 更新客户端 `ca_pem` |
| 服务端证书 | `pki/server.{crt,key}` | 1 年 | 换证书会改变 SPKI → **必须同步更新所有客户端的 pin**（或经订阅自动下发） |
| 设备证书（客户端） | 服务端库 + 客户端 profile | 默认 30 天（`device_cert_ttl`，1h..365d） | 到期前可经 `POST /api/v1/renew/<deviceID>` 续期（能力句柄，旧序列号立即失效）；吊销/到期对在线会话与 h3/回退隧道强制生效 |
| 订阅令牌 | 服务端库（仅哈希） | 可配（建议与设备 TTL 对齐，例如 30 天） | 可独立轮换；吊销订阅只停止下发 profile，不影响设备证书有效性 |

> 设备证书续期：profile 携带 `renew_url` + `renew_handle`；客户端启动时若剩余寿命 ≤ 一半会自动续期并原子写回 profile（`--no-renew` 关闭）。服务端亦可手工触发：`curl -X POST -H "X-Renew-Handle: <handle>" <renew_url>`。详见 [14-certificate-lifecycle.md](./14-certificate-lifecycle.md)。

### 5.2 服务端证书续期（推荐流程，不断服）

1. 用现有 CA 签发**新服务端密钥对**（新 SPKI）→ 得到新 pin。
2. 将新证书/私钥放入 `pki/`（如 `server-new.{crt,key}`），保留旧文件。
3. 灰度：先让部分客户端 profile 更新为新 pin；验证连接日志 `group=` 正常。
4. 切换服务端证书文件 → `systemctl reload/restart stellavc-server`。
5. 客户端 pin 更新窗口内，**旧 pin 的客户端会连接失败**——因此更稳妥的顺序是：先给客户端下发新 pin 配置（若客户端支持多 pin/过渡），再切服务端；或选择低峰期 + 强制重新分发订阅。
6. 旧证书到期后删除；审计 `cert.rotate`。

> 简化做法（可接受但会有断连）：同一天内完成“服务端换证 + 客户端换 profile + 订阅刷新”，选择维护窗口执行。

### 5.3 客户端证书签发/吊销

```bash
# 签发设备：本机/SSH 特权通道（输出含一次性私钥/证书/订阅令牌，只显示一次）
sudo -u stellavc /usr/local/bin/stellavcctl --state-dir /var/lib/stellavc \
  device create --user alice --name laptop
#   不写 --ttl-hours 时使用 device_cert_ttl（默认 720h/30 天）

# 之后用户通过输出的 subscription_url 拉取 profile：
#   stellavc-client fetch --url 'https://vpn.example.com/api/v1/sub/nvpsub_...' --out profile.yaml
# 服务端生成设备密钥对、证书（CN=device:<id>），私钥加密存库（AES-256-GCM），
# 通过订阅 profile 一次性下发（profile 含 ca_pem/cert_pem/key_pem/pin，
# 以及 renew_url/renew_handle；客户端启动时可自动续期）。
# 手动续期（profile 里的 renew_handle 可在运维侧代用，注意仍是敏感能力）：
#   curl -X POST -H "X-Renew-Handle: <renew_handle>" https://vpn.example.com/api/v1/renew/<device-id>
# 吊销：
sudo -u stellavc /usr/local/bin/stellavcctl --state-dir /var/lib/stellavc device revoke <device-id>
#   → devices.revoked_at 置位；QUIC 新握手拒绝，已建立会话关闭；
#     h3/HTTPS CONNECT 新连接 401，已建立隧道关闭；该设备订阅令牌一并吊销
```

> 安全提示：`device create` 的输出包含设备私钥与订阅令牌，等同凭据。不要粘贴进聊天/工单/日志；通过安全渠道交付并让用户立即保存（0600）。

吊销/到期即时性（v1.1.1+）：服务端在认证时查库校验吊销与过期（QUIC 的 `VerifyConnection`、h3/回退的每次 CONNECT），因此**新连接立即拒绝**；已建立会话/隧道由吊销流程关闭，证书到期则由定时器关闭。客户端侧无 CRL 分发，也不会主动校验服务端吊销（服务端为主）。详见 [14-certificate-lifecycle.md](./14-certificate-lifecycle.md) §10。

### 5.4 CA 私钥保护

- 生产建议：CA 私钥**离线**保存（加密 U 盘/HSM），仅在签发设备时临时使用。
- 若 CA 私钥与 `stellavc-server` 同机：至少 `0600` + 单独备份 + 监控读取（auditd/文件完整性）。
- CA 私钥泄漏 = 攻击者可签发任意客户端证书 → **必须立即换 CA 并重签所有设备**（计划见 08-limitations.md 的应急流程）。

### 5.5 可选：Nextin 兼容平面（Trojan over TLS 1.3，`internal/compat`）

默认关闭。启用后在与 QUIC 不同的 TCP 端口上提供**标准 Trojan** 协议（供 Nextin/Clash/mihomo 使用）；它**不是** StellaVC，安全性更弱：

```yaml
trojan_enable: true
trojan_listen: 0.0.0.0:443       # 需要 TCP 443
cover_dir: /var/lib/stellavc/cover   # 可选：浏览器/探测看到的 cover site（与 h3 共用）
# trojan_password: ""            # 可选 legacy 共享口令；新部署留空，只用设备级口令
clash_bridge: "192.168.1.10:1080"  # 若另用 stellavc-bridge，可在 Clash 订阅中渲染 socks5 节点
```

实现事实（`internal/compat`）：

| 项 | 事实 |
| --- | --- |
| 协议 | 标准 Trojan（`hex(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF`），非自研 |
| 身份 | **设备级口令**（服务端按凭据反查设备，口令随订阅下发）；可选 legacy 共享口令；无 mTLS |
| 生命周期 | 已吊销/已过期设备：新连接拒绝；**已建立连接在吊销/证书到期时由服务端关闭** |
| 隐匿 | TLS ALPN `http/1.1`；非 Trojan 的 HTTP 请求返回 cover site（`GET /` 200、未知路径 404、HEAD 正常），不再"连上就断" |
| TLS | 仅 TLS 1.3；`CurvePreferences` 与服务端 StellaVC 策略一致（required 下只给混合组，客户端不支持则**可见失败**，不静默降级） |
| 会话恢复 | `SessionTicketsDisabled=true`（避免 PSK 跳过 ML-KEM 封装） |
| 限制 | 默认空闲 60s、最大并发 1024、鉴权失败限速（10 次/分钟/IP → 封 5 分钟）、UDP 帧 ≤8192B |
| 日志 | 不记录口令、凭据摘要、请求头；认证成功的设备连接会记录 device ID |
| 风险 | 口令随订阅下发（订阅泄漏=该设备可用，可吊销/轮换）；legacy 共享口令不受设备生命周期约束；**不可替代 StellaVC**（见 08-limitations.md） |

运维建议：兼容平面与 StellaVC 主平面**分端口**部署；若仅为 Apple TV 等设备做桥接，优先 `stellavc-bridge + socks5` 节点（保留 StellaVC 的 mTLS）。`cover_dir` 设为真实站点内容可进一步降低探测可识别性。

> 残余风险：设备级口令仍弱于 mTLS（无客户端证书、口令可被转发）；如配置了 legacy `trojan_password`，它与设备/订阅无关，吊销设备不会使它失效——新部署请留空。需要彻底关闭兼容平面时设 `trojan_enable: false`。

### 5.6 可选：h3/MASQUE 传输（`transport: h3`）

仅在需要对抗 DPI/封锁时启用；默认 `transport: quic` 不变。设计、实测与威胁模型见 [15-h3-masque-design.md](./15-h3-masque-design.md)。

```yaml
transport: h3
h3_listen: 0.0.0.0:443           # UDP
cover_dir: /var/lib/stellavc/cover   # 可选：真实静态站点；为空用内置页
fallback_listen: 0.0.0.0:8445        # 可选：UDP 被封时的 HTTPS CONNECT 回退
fallback_public_addr: https://vpn.example.com:8445
```

- 防火墙/安全组：放行 **UDP 443**（h3）；若启用回退，再放行 **TCP 8445**（或你配置的端口）。
- 客户端无需改命令行：订阅 profile 自带 `transport`/`transport_token`/`fallback_url`，`stellavc-client run` 自动选择；日志会打印 `transport=h3` 或 `transport=h3-fallback`。
- 快速验证：`curl -k --http3-only https://vpn.example.com:443/`（需支持 h3 的 curl）应返回 cover page；未带令牌的 CONNECT 应 401。
- **同端口 cover（默认开）**：即使 `transport: quic`，默认 QUIC 端口也会按 ALPN 分发——h3 探测得到 cover site，`stellavc/1` 客户端仍走 mTLS；`h3_on_quic: true` 时才允许在该端口直接用 h3 隧道。
- 认证：TLS 内能力令牌（`X-Device-Id` + `Authorization: Bearer`），**强度低于 mTLS**；设备吊销/到期同样强制生效（见 14 §10）。
- 限制：回退仅 TCP、切换约 3 秒；CONNECT-UDP 未实现 RFC 9298 capsule context；不支持半关闭；未做 uTLS/QUIC transport parameters 逐项对齐；不承诺不可识别。

### 5.7 免 SNI（IP 直连）与定长填充

**IP 直连免 SNI**：客户端按 IP（而不是域名）连接服务端时，Go TLS 不发送 SNI 扩展；证书需包含该 IP 的 SAN，且仍由 CA + SPKI pin 校验。

```bash
# 初始化时把公网 IP 写入证书 SAN（可逗号分隔多个）
stellavc-server init ... --extra-sans "203.0.113.7"
# 或事后在 config.yaml 的 extra_sans 中加入并重签服务端证书（换证书会换 pin）
```

客户端 profile 中把 `server` 设为 `<公网IP>:8443`、`server_name` 设为同一 IP 即可；注意这会让服务端 IP 更直接地暴露在连接目标上（见 02 §3.3）。

**定长填充**（`padding.mode: full`）：握手固定 1024B，所有 UDP 数据报固定 1200B；代价是小包开销显著（64B 载荷 → 1200B 线上数据报，约 18×）。TCP/QUIC 流内字节仍随业务变化，只降低包长分析价值，不消除。

### 5.8 多端点故障切换与 UDP pacing

**多端点**：`extra_endpoints: ["203.0.113.8:8443", "198.51.100.9:443"]` 会写入订阅 profile 的 `server_fallbacks`。客户端先试 `server`，单端点尝试上限 3s，失败后按顺序尝试 fallback；所有端点必须属于同一部署（同一 CA、`server_name`、pin），否则校验失败。

```yaml
# 服务端
extra_endpoints: ["203.0.113.8:8443", "198.51.100.9:443"]
# 客户端 profile 由订阅自动带出：
# server_fallbacks: ["203.0.113.8:8443", "198.51.100.9:443"]
```

**UDP pacing/jitter**：profile 的 `shaping: {pacing_ms: 5, jitter_ms: 2}` 对**代理的 UDP 数据报发送**生效（QUIC DATAGRAM 与 h3 CONNECT-UDP 共用同一语义）：最小间隔 pacing、每包额外随机 0..jitter 延迟。它不作用于 TCP/QUIC 流，也不提供恒定速率；pacing=5ms 意味着单关联 UDP 速率上限约 200 包/秒，jitter 会增加平均延迟（约 jitter/2）。默认 0（关闭）。

## 6. 备份与恢复

### 6.1 需要备份的数据

| 数据 | 是否加密 | 备份要求 |
| --- | --- | --- |
| `master.key` | 否（密钥本身） | **必须**；与数据库分开加密保存 |
| `db/stellavc.db`（+ WAL/SHM） | 部分字段 AES-GCM 加密 | 在线备份（见下） |
| `pki/ca.{crt,key}` | 否 | **必须**；离线加密保存 |
| `pki/server.{crt,key}` | 否 | 必须（可由 CA 重签，但 pin 会变） |
| `/etc/stellavc/server.yaml` | 含 `trojan_password` | 必须；0600 加密保存 |

**恢复前提：`master.key` 与 `stellavc.db` 必须成对恢复**，否则 TOTP 种子/设备私钥无法解密（数据库可打开但相关功能失效）。

### 6.2 在线备份（SQLite WAL 一致性）

推荐 `VACUUM INTO`（SQLite ≥3.27，modernc 支持；不锁写）：

```bash
# 方式 A：用 sqlite3 CLI（多数发行版可安装）
sudo -u stellavc sqlite3 /var/lib/stellavc/db/stellavc.db "VACUUM INTO '/var/backups/stellavc/stellavc-$(date +%F).db';"

# 方式 B：无 sqlite3 时用 Go 一次性工具（示例，放在 /usr/local/bin）
cat >/tmp/stellavc-backup.go <<'EOF'
package main
import ("database/sql"; "fmt"; "os"; _ "modernc.org/sqlite")
func main() {
  if len(os.Args) != 3 { fmt.Fprintln(os.Stderr, "usage: stellavc-backup <db> <out>"); os.Exit(2) }
  db, err := sql.Open("sqlite", "file:"+os.Args[1]+"?_pragma=busy_timeout(5000)")
  if err != nil { panic(err) }
  defer db.Close()
  if _, err := db.Exec("VACUUM INTO ?", os.Args[2]); err != nil { panic(err) }
}
EOF
# 在源码模块内构建需 networking；生产机可预编译好二进制
```

方式 C（停机冷备，最稳）：

```bash
sudo systemctl stop stellavc-server
sudo cp -a /var/lib/stellavc/db/stellavc.db /var/backups/stellavc/stellavc-$(date +%F).db
sudo cp -a /var/lib/stellavc/master.key /var/backups/stellavc/master.key.$(date +%F)
sudo cp -a /var/lib/stellavc/pki /var/backups/stellavc/pki.$(date +%F)
sudo systemctl start stellavc-server
```

备份后校验：`sqlite3 backup.db "PRAGMA integrity_check;"` → `ok`；并校验审计链（起临时实例或 `stellavcctl audit verify` 指向备份）。

### 6.3 恢复演练（每季度至少一次）

```bash
# 1) 停服
sudo systemctl stop stellavc-server
# 2) 还原（先备份现场）
sudo -u stellavc cp -a /var/backups/stellavc/stellavc-YYYY-MM-DD.db /var/lib/stellavc/db/stellavc.db
sudo -u stellavc cp -a /var/backups/stellavc/master.key.YYYY-MM-DD /var/lib/stellavc/master.key
sudo chmod 0600 /var/lib/stellavc/master.key
# 3) 启动并校验
sudo systemctl start stellavc-server
sudo -u stellavc stellavcctl audit verify                 # 期望 OK
sudo -u stellavc stellavcctl device ls | head             # 设备仍在
curl -sk https://admin.example.com/ -o /dev/null -w '%{http_code}\n'  # 期望 200/302
# 4) 用测试客户端连接，确认握手正常（group=混合）
```

回滚规则：恢复旧数据库会**丢失恢复点之后**的审计/设备/订阅变更；必须在审计中记录 `restore` 事件与时间点，并检查是否有令牌在期间泄漏需要轮换。

## 7. 升级流程

### 7.1 兼容窗口定义

- v1 协议无 minor 版本：**破坏性变更 = 新 ALPN（`stellavc/2`）**，服务端可同时监听/接受多个 ALPN 进行过渡（v1 当前只支持 `stellavc/1`）。
- 同一 ALPN 内，能力位是唯一协商扩展点；新增能力位要求双方都升级后才会协商（旧客户端不发送新位，安全不受影响，只是功能不启用）。
- 兼容窗口：**至少保留一个次版本的旧 ALPN/旧客户端支持**，即“服务端先升级、客户端后升级”期间旧客户端必须可用。

### 7.2 推荐步骤（先服务端后客户端）

```
1. 备份（§6）并记录当前版本/配置
2. 在预发环境跑 go test ./... + 客户端连通性 + 管理后台登录
3. 构建新二进制，校验哈希/签名
4. 维护窗口：systemctl stop stellavc-server → 替换二进制 → start
5. 验证：`stellavc-server version`（应与发布 tag 一致）；journalctl 无 error；ss -lnup；stellavcctl status；测试客户端握手（混合组）
6. 观察 24h：握手失败率、AuthFailures、Downgrades、会话数
7. 分发新客户端/订阅 profile（客户端自动更新或用户重新导入订阅）
8. 旧版本客户端在窗口内继续可用；窗口结束后可移除旧兼容逻辑
```

> v1.1.0+ 行为变更：设备证书默认有效期由 90 天改为 **30 天**（`device_cert_ttl` 可调），profile 新增 `transport`/`transport_token`/`fallback_url`/`renew_url`/`renew_handle`；旧客户端忽略未知字段，新客户端兼容旧 profile。已过期设备在 v1.1.1+ 升级后会立即失去访问（包括在线会话/隧道），需要续期或重新签发。

回滚：保留旧二进制（`stellavc-server.prev`）与配置/数据库备份；回滚数据库需评估审计链断点。

### 7.3 客户端升级

- 代理模式（SOCKS5/HTTP）：无特权，直接替换二进制/重启即可。
- TUN 模式：Windows 需管理员与 TUN 驱动（Wintun），升级时可能短暂断网。
- profile（含设备证书/私钥）由订阅下发；升级客户端后**重新拉取订阅**即可。
- 客户端版本兼容性检查：`HELLO` 版本/能力位不匹配会被服务端拒绝（`AppErrProtocol`），日志会明确记录——不接受“静默降级到旧协议”。

## 8. 订阅令牌管理

### 8.1 生命周期

| 操作 | 说明 |
| --- | --- |
| 创建 | 为设备生成令牌（`nvpsub_` + 43 字符 base64url，256-bit 熵），**只返回一次**；库中只存 SHA-256 + 前缀 |
| 分发 | 订阅 URL `https://vpn.example.com/api/v1/sub/{token}`（默认 YAML profile；`/json`、`/clash`）；`Cache-Control: no-store` |
| 轮换 | `stellavcctl sub rotate <device-id>`：**立即**吊销该设备全部旧令牌并生成新令牌（当前无宽限期，旧令牌立即失效）；新令牌只返回一次 | 
| 吊销 | `stellavcctl sub revoke --device <id>` 或 `--subscription <id>`：立即失效（接口 404/410）；**只影响订阅下发，不吊销设备证书**；若要让设备失去 VPN 访问，用 `device revoke` |
| 到期 | `expires_at` 到点后拒绝 |

### 8.2 防泄漏

- 订阅令牌 = 可获取设备私钥的凭据（profile 含 `key_pem`），**等同密码**。
- 反代/访问日志必须关闭 URI 查询/路径记录，或对 `/api/v1/sub/` 路径脱敏；`journald` 不记录完整 URL。
- 客户端拉取：`stellavc-client fetch --url <url> --out profile.yaml`；默认走系统 CA 校验（`--ca` 可加私有 CA），`--insecure` 会**关闭校验并打印警告**，仅限隔离测试环境。
- 泄漏处置：`stellavcctl sub rotate` 轮换该设备令牌 → 旧令牌立即失效 → 若 profile 已泄露，**吊销设备证书并重签**（因为私钥已暴露，仅换订阅不够）。
- 巡检：`stellavcctl device list` 查看有效期/最后协商组；到期前重签或轮换。
- 反代配置示例（Nginx：不记录订阅路径/查询）：

```nginx
location /api/v1/sub/ { proxy_pass http://127.0.0.1:8082; access_log off; }
```

## 9. 监控与告警

- `metrics_listen` 开启后抓取 Prometheus 文本指标（`server.MetricsHandler`，实现核对）：
  - `stellavc_connections_total`、`stellavc_sessions_active`
  - `stellavc_handshakes_hybrid_total`、`stellavc_handshakes_classical_total`
  - `stellavc_downgrades_total`（**>0 即告警**）、`stellavc_auth_failures_total`
  - `stellavc_streams_open`、`stellavc_streams_total`、`stellavc_bytes_in_total`、`stellavc_bytes_out_total`、`stellavc_udp_datagrams_total`
  - `stellavc_policy`（0=classical-only，1=preferred，2=required）
- 抓取示例：`curl -s http://127.0.0.1:9090/metrics | grep stellavc_`
- `stellavcctl --state-dir /var/lib/stellavc status` 可快速查看同一组计数（`sessions/hybrid/classical/downgrade/bytes`）。
- 日志：`journalctl -u stellavc-server`；建议接入集中日志（脱敏）。
- 建议告警：`stellavc_downgrades_total` 增长、`stellavc_auth_failures_total` 突增、混合握手占比下降、审计校验失败、磁盘 >85%、证书剩余 <30 天。

## 10. 故障排查表

| 症状 | 可能原因 | 排查/修复 |
| --- | --- | --- |
| 客户端 TLS 握手失败 | pin 不匹配 / 服务端证书更换未更新客户端 | 比对 `stellavc-server pin` 与 profile `pin`；重新分发订阅 |
| `no_application_protocol` / ALPN 失败 | 版本不匹配 / 客户端不是 StellaVC | 确认客户端版本；禁止用普通 QUIC 客户端探测 |
| `hybrid required` 但协商经典 | 客户端 `GODEBUG=tlsmlkem=0` / 旧客户端/中间盒 | 检查客户端环境变量；升级客户端；抓包看 supported_groups |
| 连接建立后立刻断开（0x01） | 设备被吊销/证书过期 | 后台检查设备状态；重签或恢复设备 |
| 连接立刻断开（0x06） | 协议不匹配/HELLO 非法/控制流异常 | 服务端 debug 日志；确认客户端/服务端版本一致 |
| 连接约 1 小时后断开 | `rekey_after` 到点（正常） | 客户端应自动重连；若反复失败查客户端重连逻辑 |
| UDP 不通 | 防火墙未放行 UDP / 中间盒限制 UDP | `ss -lnup`；`nc -u` 探测；改端口/换网络 |
| UDP 大包丢失 | 帧上限 1200 字节；无分片 | 应用层分片或改 TCP；见 08-limitations.md |
| `OPEN_REPLY status=1` | 策略/ACL 拒绝目标（v1 服务端目前不会产生该状态；保留） | 若未来实现出口策略，检查策略配置；当前实现请关注 08-limitations.md |
| `OPEN_REPLY status=3` | 目标不可达/DNS 失败 | 服务端出站网络/DNS 检查 |
| 管理后台登录页报 WebAuthn 错误 | `admin_rpid`/`admin_origin` 与访问域名不一致 | 严格匹配 scheme+host+port；RP ID 必须是域名 |
| 管理后台 401 循环 | 时钟偏差 / Cookie 被清除 / 反代改写 Host | 校时；检查反代 `Host`/`X-Forwarded-*`；Cookie 属性 |
| 审计链校验失败 | 数据库被改/恢复错位/并发写入 bug | 立即停写、保留现场、比对备份；见 06 §8 |
| 磁盘写满 | WAL 增长/日志未轮转/审计无归档 | 清理日志、检查 `db` 大小、归档审计（见 08-limitations.md） |
| 启动报 `state directory not initialised` | 未执行 `init` 或 `state_dir` 配置错误 | 执行 `stellavc-server init`；检查路径权限 |
| 启动报证书/私钥不匹配 | pki 文件替换错误 | 重新签发并核对 `cert`/`key` |
| `Too many open files` | `LimitNOFILE` 过小/连接泄漏 | 提高限制；检查会话回收 |

## 11. 参考

- 场景化部署手册（单机/反代/NAT/云/容器/多实例/排障）：[10-deployment-cookbook.md](./10-deployment-cookbook.md)
- systemd 执行环境加固 — https://www.freedesktop.org/software/systemd/man/systemd.exec.html
- SQLite `VACUUM INTO` — https://www.sqlite.org/lang_vacuum.html#vacuuminto
- SQLite 在线备份 API — https://www.sqlite.org/backup.html
- quic-go — https://pkg.go.dev/github.com/quic-go/quic-go
- RFC 9000 QUIC — https://www.rfc-editor.org/rfc/rfc9000
