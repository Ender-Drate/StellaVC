# StellaVC 部署手册（场景化 cookbook）

> 本文是 [07-deployment-ops.md](./07-deployment-ops.md) 的**从零开始、按真实部署形态展开**的补充：每个场景按
> **场景 → 决策表 → 可复制命令 → 如何验证 → 失败回退**组织。协议与安全前提见 [03-protocol-spec.md](./03-protocol-spec.md)、
> [02-threat-model.md](./02-threat-model.md)；未实现项见 [08-limitations.md](./08-limitations.md)。
>
> **事实基线**：本文所有命令/字段/路径均按仓库当前代码核对：
> `internal/server/config.go`（server YAML 字段与默认值）、`cmd/stellavc-server/main.go`（`init`/`serve`/`pin` flag）、
> `cmd/stellavcctl/main.go`（管理命令）、`cmd/stellavc-client/main.go`（`run`/`fetch`）、`cmd/stellavc-bridge/main.go`、
> `internal/server/paths.go`（state 目录布局）、`internal/server/subscription.go`（订阅接口与状态码）、
> `internal/server/metrics.go`（指标名）、`internal/control`（控制通道）、`deploy/stellavc-server.service`。
>
> **诚实声明**：本机（Windows 11）**没有 Docker、没有真实 Linux 主机、没有云账号**。文中标注“**未实测**”的段落是
> 依据标准工具文档与代码行为编写的，读者在目标环境执行前应先做冒烟验证；本文不伪造任何命令输出。

## 0. 覆盖矩阵（对应 issue #9 的 25 项）

| # | Issue 场景 | 本文位置 |
| --- | --- | --- |
| 1 | 前置检查 | §1 |
| 2 | 单机最小可行（loopback） | §2 |
| 3 | 公网单机（域名、systemd、防火墙、SELinux/AppArmor） | §3 |
| 4 | 反向代理暴露管理面（Caddy/Nginx、WebAuthn 约束、禁缓存） | §4 |
| 5 | 家庭宽带 / NAT / CGNAT | §5 |
| 6 | 云厂商差异（AWS/GCP/Azure/阿里云/Oracle） | §6 |
| 7 | IPv6-only / 双栈 / Happy Eyeballs | §7 |
| 8 | 容器（Docker/Podman/compose） | §8（未实测） |
| 9 | Kubernetes（UDP Service、SQLite 单写约束） | §9（未实测） |
| 10 | Windows 服务端/客户端 | §10（未实测） |
| 11 | Linux 客户端 systemd | §11 |
| 12 | 多实例与高可用 | §12 |
| 13 | 备份 / 恢复 / 迁移 | §13 |
| 14 | 证书生命周期（pin 变化的坑） | §14 |
| 15 | 订阅分发（缓存、轮换、日志） | §15 |
| 16 | Nextin 两条路径（bridge / Trojan 兼容平面） | §16 |
| 17 | 监控与告警 | §17 |
| 18 | 性能与内核调优 | §18 |
| 19 | 故障排查手册 | §19 |
| 20 | 安全加固清单 | §20 |
| 21 | 离线 / 内网部署 | §21 |
| 22 | 其他架构（arm64/riscv64、自建 runner） | §22（未实测） |
| 23 | 升级 / 回滚 | §23 |
| 24 | 账号生命周期 | §24 |
| 25 | 合规与风险边界 | §25 |

额外补充：systemd/journald（§3.3、§11、§17）、UDP 探测（§19.2）、时钟同步（§19.4）、state 权限与备份（§1.3、§13）、
`admin_origin`/`admin_rpid` 约束（§4.1）、WebAuthn HTTPS/localhost（§4.1）、pin 轮换（§14）、`rekey_after` 断流（§19.5）、
`hybrid-required` 失败现象（§19.3）、订阅 401/404/410 区分（§15.3）、Nextin 两条路径完整部署（§16）。

## 1. 前置检查

### 1.1 容量与内核

| 项目 | 最低 | 建议 | 说明 |
| --- | --- | --- | --- |
| CPU | 1 vCPU | 2 vCPU | QUIC + 加解密在用户态；性能参考 [09-performance.md](./09-performance.md) |
| 内存 | 256 MiB | 1 GiB | 并发流/连接越多占用越高 |
| 磁盘 | 1 GiB | 10 GiB+ | SQLite WAL + 审计日志会持续增长（无自动归档，见 08） |
| 内核 | 5.x | 6.x | QUIC 走标准 UDP socket，不需要内核模块 |
| 架构 | amd64 | amd64/arm64 | 其他架构见 §22 |

### 1.2 网络与端口

| 端口 | 协议 | 用途 | 默认绑定 |
| --- | --- | --- | --- |
| 8443 | **UDP** | QUIC 数据面（唯一必需公网端口） | `0.0.0.0:8443` |
| 8081 | TCP | 管理后台 | `127.0.0.1:8081` |
| 8082 | TCP | 订阅接口 | `127.0.0.1:8082` |
| 9090 | TCP | Prometheus 指标（可选） | 关闭（配置后建议 `127.0.0.1`） |
| 443 | TCP | 仅当启用 Nextin Trojan 兼容平面 | 关闭（`trojan_enable: false`） |
| `control.sock` | Unix socket | 本机管理 CLI | `<state_dir>/control.sock`（0600） |

> 关键认知：**QUIC 走 UDP**，不是 TCP。只放行 TCP 443 的部署一定握手失败；反向代理也**不能**转发 UDP。

### 1.3 时钟、权限、磁盘

```bash
# 时钟（TOTP/证书/会话都依赖它）
timedatectl status
chronyc tracking 2>/dev/null || true

# 内核与发行版
uname -a
cat /etc/os-release | head -3

# 磁盘
df -h /var/lib /etc

# 权限（state 目录必须 0700、属主=服务用户）
sudo ls -ld /var/lib/stellavc 2>/dev/null || true
```

```powershell
# Windows 端（客户端/服务端通用）
Get-Date; w32tm /query /status | Select-Object -First 6
Get-NetFirewallProfile | Select-Object Name,Enabled
```

**失败回退**：时钟偏差 > 1 分钟时不要继续部署（TOTP 与证书验证都会出问题）；先修复 NTP。

## 2. 场景 1：本机 loopback 最小可行（开发/验证）

**决策**：只在本机验证协议与 UI，不暴露公网；用 `localhost` 作为 WebAuthn RP ID（浏览器允许 `http://localhost` 使用 WebAuthn）。

```powershell
# Windows：把 Go 的 bin 加入 PATH（也可用你本机的便携工具链目录）
$env:PATH = "$(go env GOROOT)\bin;" + $env:PATH
$env:CGO_ENABLED = "0"
go build ./cmd/...

# 1) 初始化（生成 master.key / CA / 服务端证书 / SQLite / config.yaml）
.\stellavc-server.exe init --state-dir .\state --listen 127.0.0.1:8443 `
  --server-name localhost --policy hybrid-required `
  --admin-origin http://localhost:8081 --admin-rpid localhost

# 2) 启动（QUIC + admin 127.0.0.1:8081 + 订阅 127.0.0.1:8082 + 控制 socket）
.\stellavc-server.exe serve --config .\state\config.yaml

# 3) 另一个终端：创建管理员并拿一次性 bootstrap 链接（10 分钟）
.\stellavcctl.exe --state-dir .\state admin init admin
# 浏览器打开输出的 http://localhost:8081/bootstrap?token=... → 设密码 + 绑定 TOTP/Passkey

# 4) 创建设备，拿到订阅 URL
.\stellavcctl.exe --state-dir .\state device create --user admin --name dev1

# 5) 客户端拉订阅并起本地 SOCKS/HTTP
.\stellavc-client.exe fetch --url http://127.0.0.1:8082/api/v1/sub/nvpsub_... --out .\dev1.yaml
.\stellavc-client.exe run --profile .\dev1.yaml --socks 127.0.0.1:1080 --http 127.0.0.1:8080
```

**验证**：

```bash
curl --socks5-hostname 127.0.0.1:1080 -sS -I https://example.com | head -1   # 期望 HTTP/2 200 或 301
curl -sS -x http://127.0.0.1:8080 http://example.com -o /dev/null -w '%{http_code}\n'
curl -sS http://127.0.0.1:8082/healthz      # 期望 ok
.\stellavcctl.exe --state-dir .\state status # hybrid/classical/sessions 计数
```

**失败回退**：客户端报证书/pin 错误 → `stellavc-server pin --state-dir state` 与 profile 的 `pin` 对比；重新 `fetch` 订阅。
本机防火墙若拦截 loopback 属异常，检查安全软件。

## 3. 场景 2：公网单机（Linux + systemd）

### 3.1 决策表

| 决策点 | 选项 | 推荐 |
| --- | --- | --- |
| 域名 | 用域名（A/AAAA） / 仅 IP | **域名**（证书 SAN、WebAuthn RP ID 都更顺） |
| QUIC 端口 | UDP 443 / UDP 8443 | 8443 起步，被封再试 443 |
| QUIC 端口与 Trojan | 共用 443（UDP+TCP 不同协议可以共存） | 分开：QUIC 8443/udp，Trojan 443/tcp |
| 防火墙 | nftables / ufw / firewalld | 三选一，下文都给 |
| 管理面 | 环回 + 反代 / 环回仅 SSH 隧道 | 反代（§4）或 SSH 隧道 |
| 运行方式 | systemd / 容器 | systemd（§8 容器未实测） |

### 3.2 安装与初始化（Linux）

```bash
# 构建（在源码目录；Linux 上 CGO=0 得到静态二进制）
export CGO_ENABLED=0
go build -trimpath -ldflags "-s -w" -o /tmp/build/stellavc-server ./cmd/stellavc-server
go build -trimpath -ldflags "-s -w" -o /tmp/build/stellavc-client ./cmd/stellavc-client
go build -trimpath -ldflags "-s -w" -o /tmp/build/stellavcctl     ./cmd/stellavcctl
go build -trimpath -ldflags "-s -w" -o /tmp/build/stellavc-bridge ./cmd/stellavc-bridge
sudo install -m 0755 /tmp/build/stellavc-* /usr/local/bin/

# 系统用户与目录（state 目录含私钥，必须 0700）
sudo useradd --system --home /var/lib/stellavc --shell /usr/sbin/nologin stellavc
sudo install -d -m 0700 -o stellavc -g stellavc /var/lib/stellavc
sudo install -d -m 0750 -o root -g stellavc /etc/stellavc

# 初始化：注意 --server-name 必须是客户端能解析的域名，且写进证书 SAN
sudo -u stellavc /usr/local/bin/stellavc-server init \
  --state-dir /var/lib/stellavc \
  --listen 0.0.0.0:8443 \
  --server-name vpn.example.com \
  --policy hybrid-required \
  --public-addr vpn.example.com:8443 \
  --subscription-base-url https://vpn.example.com \
  --admin-origin https://admin.example.com \
  --admin-rpid example.com \
  --admin-listen 127.0.0.1:8081 \
  --subscription-listen 127.0.0.1:8082

# 把生成的可复现配置放到 /etc（保留 state 内的副本也可以）
sudo install -m 0600 -o stellavc -g stellavc \
  /var/lib/stellavc/config.yaml /etc/stellavc/server.yaml

# 打印 SPKI pin（公开值，用于客户端固定）
sudo -u stellavc /usr/local/bin/stellavc-server pin --state-dir /var/lib/stellavc
```

> `admin_rpid` 必须是**域名**（不能是 IP），且与 `admin_origin` 的主机名相同或是其父域：
> 例如 origin `https://admin.example.com` 时 rpid 可用 `example.com` 或 `admin.example.com`；用错会导致 Passkey 注册/登录失败。

### 3.3 systemd 与 journald

仓库自带单元：`deploy/stellavc-server.service`（不随 `go install` 安装，需手动复制）：

```bash
sudo install -m 0644 deploy/stellavc-server.service /etc/systemd/system/stellavc-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now stellavc-server

# 如果 QUIC 端口 <1024（例如 UDP 443），给二进制绑定低端口能力：
sudo systemctl edit stellavc-server
# 在 override 中加入：
#   [Service]
#   AmbientCapabilities=CAP_NET_BIND_SERVICE
#   CapabilityBoundingSet=CAP_NET_BIND_SERVICE
sudo systemctl daemon-reload && sudo systemctl restart stellavc-server
```

**验证**：

```bash
systemctl is-active stellavc-server
ss -lnup | grep 8443
sudo journalctl -u stellavc-server -n 80 --no-pager -o cat
sudo journalctl -u stellavc-server -f          # 实时日志（slog text：time= level= msg= ...）
```

### 3.4 防火墙三选一

**方案 A：nftables（现代发行版推荐）**

> 远程 SSH 会话里直接 `nft add chain ... policy drop` 有锁死风险：先写文件、再用 `nft -f` 原子加载。

```bash
sudo tee /etc/nftables.d/stellavc.nft >/dev/null <<'EOF'
table inet stellavc {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    udp dport 8443 accept comment "stellavc QUIC"
    tcp dport 22 accept comment "ssh"
    # 管理/订阅/指标保持环回：不加放行规则即可（反代走本机回环）
  }
}
EOF
sudo nft -f /etc/nftables.d/stellavc.nft
sudo nft list table inet stellavc
# 持久化：Debian/Ubuntu 把 include 加到 /etc/nftables.conf；RHEL 用 nftables.service（路径可能不同）
```

**方案 B：ufw（简单）**

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 8443/udp comment 'stellavc quic'
sudo ufw enable
sudo ufw status verbose
```

**方案 C：firewalld（RHEL 系）**

```bash
sudo firewall-cmd --permanent --add-port=8443/udp
sudo firewall-cmd --permanent --remove-service=cockpit 2>/dev/null || true
sudo firewall-cmd --reload
sudo firewall-cmd --list-all
```

> 若启用 Trojan 兼容平面，额外放行 `443/tcp`（仅该兼容端口）。**不要**放行 8081/8082/9090 到公网。

### 3.5 SELinux / AppArmor

```bash
# SELinux（RHEL/Fedora）：给非标准端口打标签（以 UDP 8443 为例）
sudo semanage port -a -t dns_port_t -p udp 8443 2>/dev/null || \
  sudo semanage port -m -t dns_port_t -p udp 8443
# 注意：SELinux 默认不允许非标签端口，nmap 通但服务起不来时先查 audit.log
sudo ausearch -m avc -ts recent

# AppArmor（Debian/Ubuntu）：自定义二进制通常走 unconfined；若启用 profile 需放行
# /var/lib/stellavc/** rwk、/run 等，按 aa-logprof 提示交互生成（未实测）
```

**失败回退**：服务起不来时先 `journalctl -u stellavc-server`；若看到 `permission denied` 且非 root 文件权限问题，检查 SELinux/AppArmor 再排查端口绑定。回退顺序：临时 `setenforce 0`（仅排障）→ 定位 → 恢复 enforcing。

### 3.6 验收清单（公网单机）

```bash
# 1) 端口在监听
sudo ss -lnup | grep 8443
# 2) 从外部网络验证 UDP 可达（在另一台机器执行）
nmap -sU -p 8443 vpn.example.com
# 3) 客户端端到端
stellavc-client fetch --url https://vpn.example.com/api/v1/sub/nvpsub_... --out p.yaml
stellavc-client run --profile p.yaml --socks 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 -sS https://example.com -o /dev/null -w '%{http_code}\n'
# 4) 服务端指标（若启用 metrics）
curl -s http://127.0.0.1:9090/metrics | grep -E 'stellavc_(handshakes|downgrades|sessions)'
```

**失败回退**：客户端握手失败但 `ss` 显示监听 → 90% 是云安全组/主机防火墙/上游 NAT 没放行 **UDP**；见 §19.2。

## 4. 场景 3：反向代理暴露管理后台与订阅

### 4.1 决策表与 WebAuthn 硬约束

| 决策点 | 选项 | 说明 |
| --- | --- | --- |
| 反代 | Caddy（自动 HTTPS） / Nginx（手动证书） | 二选一，下文都给 |
| 暴露范围 | 只暴露 admin + subscription / 也暴露 metrics | metrics 建议保持环回或独立鉴权 |
| 域名 | `admin.example.com`（admin）、`vpn.example.com`（订阅同域路径） | `admin_origin` 必须与浏览器地址栏**完全一致**（scheme+host+port） |
| 订阅路径 | `/api/v1/sub/` | 关闭访问日志或脱敏 |

硬约束（来自 `internal/admin/config.go` 校验）：

- `admin_origin` 必须是 `http(s)://host[:port]`，**不能带 path/query/fragment**；且其 host 必须等于 `admin_rpid` 或是 `admin_rpid` 的子域。
- 浏览器只有在 **HTTPS** 或 **`http://localhost`** 下才允许 WebAuthn；公网 HTTP 下 Passkey 一定失败。
- `admin_origin` 以 `https://` 开头时，Cookie 自动加 `Secure` 与 `__Host-` 前缀（`internal/server/main` 中 `SecureCookies: strings.HasPrefix(admin_origin,"https://")`）。
- 反代**不要**改写 Host 到 `127.0.0.1` 后丢失原始 Host（Go 侧不信任 `X-Forwarded-For`，但 CSRF 校验的是 `Origin` 头，浏览器会带公网 origin）；至少 `proxy_set_header Host $host`。
- 订阅响应含设备私钥，必须 `Cache-Control: no-store`，且反代不得缓存/压缩落盘。

### 4.2 方案 A：Caddy（自动证书）

`/etc/caddy/Caddyfile`：

```caddy
admin.example.com {
    encode zstd gzip
    # 管理后台：只反代到环回
    reverse_proxy 127.0.0.1:8081 {
        header_up Host {host}
    }
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
    }
}

vpn.example.com {
    # 订阅接口：关闭访问日志，避免令牌进日志（Caddy 的 log 是站点级指令）
    log {
        output discard
    }
    @sub path /api/v1/sub/*
    handle @sub {
        reverse_proxy 127.0.0.1:8082
        header Cache-Control "no-store"
    }
    handle /healthz {
        reverse_proxy 127.0.0.1:8082
    }
    handle {
        respond "not found" 404
    }
}
```

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

### 4.3 方案 B：Nginx

```nginx
# /etc/nginx/conf.d/stellavc.conf
server {
    listen 443 ssl http2;
    server_name admin.example.com;
    ssl_certificate     /etc/letsencrypt/live/admin.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/admin.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    client_max_body_size 2m;
    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
server {
    listen 443 ssl http2;
    server_name vpn.example.com;
    ssl_certificate     /etc/letsencrypt/live/vpn.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vpn.example.com/privkey.pem;
    location /api/v1/sub/ {
        proxy_pass http://127.0.0.1:8082;
        proxy_set_header Host $host;
        proxy_no_cache 1;
        proxy_cache_bypass 1;
        add_header Cache-Control "no-store" always;
        access_log off;          # 令牌在 URL path 中，不能进访问日志
    }
    location = /healthz { proxy_pass http://127.0.0.1:8082; }
    location / { return 404; }
}
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4.4 验证

```bash
# 1) origin 与证书
curl -sSI https://admin.example.com/login | head -5      # 期望 200 与 HSTS
curl -sS  https://vpn.example.com/healthz                 # 期望 ok
# 2) 订阅 no-store
curl -sSI https://vpn.example.com/api/v1/sub/nvpsub_xxx | grep -i cache-control
# 3) WebAuthn：浏览器打开 https://admin.example.com/login → 注册 Passkey 成功
# 4) 反代后的真实 IP 在后台不可得（clientIP 用 RemoteAddr=127.0.0.1）：
#    这是预期行为；需要真实 IP 时看反代日志（且订阅路径不要记日志）
```

**失败回退**：WebAuthn 报 `origin/RP ID` 错误 → 核对 `admin_origin` 与访问 URL 逐字符一致（含端口）、`admin_rpid` 是域名且为 origin 的父域；Cookie 未生效 → 检查 HTTPS 与反代是否改写 Host。回退到 SSH 隧道直连环回：`ssh -L 8081:127.0.0.1:8081 user@vps`，浏览器访问 `http://localhost:8081`（此时 `admin_origin` 需临时改为 `http://localhost:8081` 并重启）。

## 5. 场景 4：家庭宽带 / NAT / CGNAT

### 5.1 判定

```bash
# 在服务器上查看默认路由的源地址
ip route get 1.1.1.1
# 对比公网 IP（外部查询）；若两者不一致，很可能在 NAT 之后
curl -s https://api.ipify.org; echo
```

| 情形 | 可入站 | 方案 |
| --- | --- | --- |
| 公网 IPv4 + 可端口转发 | ✅ | 路由/光猫做 UDP 端口转发 + DDNS |
| 公网 IPv4 但运营商封 UDP | ❌ 部分 | 换端口（8443→443/53/随机高位）或换 IPv6 |
| CGNAT（无公网 IPv4） | ❌ | **优先 IPv6**（§7）；否则公网 VPS 中转（下文） |
| 只有内网测试 | ✅ loopback | 用 §2 的本机模式 |

### 5.2 端口转发（家庭路由）

1. 光猫/路由管理页：端口转发（NAT）→ 外部 UDP 8443 → 内网主机 `192.168.1.x:8443`。**TCP 不需要转**（管理/订阅不要暴露到公网）。
2. **关闭 UPnP**：UPnP 可被内网任意程序开洞，且映射不稳定；手动转发更可控。
3. DDNS：`vpn.example.com` 指向动态公网 IP（CNAME 到 DDNS 域名）；证书用 DNS-01 或让 Caddy 用 DNS challenge 自动续期（未实测）。
4. 验证：

```bash
# 在家庭网络之外的机器执行
nmap -sU -p 8443 vpn.example.com
# 或（服务器本机抓包，看是否收到外部包）
sudo tcpdump -ni any udp port 8443 -c 20
```

**失败回退**：NAT 映射不生效 → 检查光猫是否为桥接/双重 NAT（路由 WAN 口地址是否为私网）；双重 NAT 需在外层也做转发，或改桥接。

### 5.3 CGNAT 的替代路径（均未实测）

- **IPv6 直连**：运营商给 IPv6 时，用 AAAA + `listen: [::]:8443`（§7），设备侧需能访问 IPv6。
- **公网 VPS 中继**：租带公网 IPv4 的 VPS，用 WireGuard/FRP 把 UDP 8443 转发到家庭内网服务；注意：
  - 中继机能看到所有加密流量，但**看不到内容**（TLS 1.3 + 混合 KE 仍在端到端）；
  - 增加 RTT 与单点故障；中继配置不在 StellaVC 内，属额外运维面；
  - 不要用“免费 UDP 转发”类公共服务转发生产流量。
- 不建议把管理后台/订阅经 CGNAT 暴露；管理面最好只经 SSH 隧道或内网。

## 6. 场景 5：云厂商安全组差异

> 以下控制台步骤为**通用描述，未实测**；以各厂商当前 UI 为准。共同点：**入站放行 UDP/8443，出站默认全放行**。

| 厂商 | 位置 | 要点 |
| --- | --- | --- |
| AWS | EC2 → Security Groups → Inbound | 加 `Custom UDP` 8443，源 `0.0.0.0/0`（不要只加 TCP）；EC2 默认出站全通 |
| GCP | VPC → Firewall → Ingress | 规则 target 用网络标签，协议 `udp:8443`；GCP 默认拒绝入站、允许出站 |
| Azure | VM → Networking → NSG | 入站规则 `UDP` 8443，优先级数字小；注意 VM 内 OS 防火墙也要放行 |
| 阿里云 | ECS → 安全组 → 入方向 | 协议类型选**自定义 UDP**、端口 8443、授权对象 `0.0.0.0/0`；经典网络旧实例另有策略 |
| Oracle Cloud | VCN → Security Lists **和** NSG 两处都要 | + 部分 Oracle 镜像自带 iptables 规则，需额外 `iptables -I INPUT -p udp --dport 8443 -j ACCEPT` |

云上额外坑：

- **公网 IP 是 NAT 映射**：`public_addr` 必须配置为客户端可达的 `域名:8443`，不要依赖 `listen` 推导。
- **出站限制**：少数企业安全组/云防火墙默认拒绝出站，会导致服务端无法连目标站点（表现为 `OPEN_REPLY status=3`）。
- **UDP 不是“高级”功能**：某些厂商的“安全组模板”只写 TCP，务必单独加 UDP 规则。
- **IPv6**：云 VPC 若未分配 IPv6，不要配 AAAA。

验证（在云主机外）：

```bash
nmap -sU -p 8443 <公网IP或域名>
```

**失败回退**：`nmap` 显示 `open|filtered` 并不一定是通（UDP 无响应很正常）；以客户端实际握手与服务器 `tcpdump` 为准。仍不通 → 依次排查：云安全组 → 云防火墙 → 主机防火墙 → 服务监听地址（是否绑到 `127.0.0.1`）。

## 7. 场景 6：IPv6-only / 双栈 / Happy Eyeballs

| 目标 | 配置 |
| --- | --- |
| 只 IPv6 | `listen: "[::]:8443"`；DNS 只发 AAAA；`server_name` 用域名；证书 SAN 含域名 |
| 双栈 | `listen: "0.0.0.0:8443"` 只绑 v4；要双栈用 `listen: "[::]:8443"`（Linux 上 Go 默认 v6 socket 接受 v4-mapped，具体取决于 `net.ipv6.bindv6only`） |
| 客户端走 IPv6 | profile `server: "[2001:db8::1]:8443"` 或域名 AAAA；`server_name` 必须与证书 SAN 匹配 |

```yaml
# 服务端：只 IPv6 / 双栈
listen: "[::]:8443"
server_name: vpn.example.com
extra_sans: ["vpn.example.com", "2001:db8::10"]
public_addr: "vpn.example.com:8443"
```

```bash
# 验证监听与连通
ss -lnup | grep 8443
curl -6 -sS http://[::1]:8082/healthz 2>/dev/null || true
# 从外部 IPv6 网络
nmap -6 -sU -p 8443 vpn.example.com
```

约束与坑：

- 默认 `listen: 0.0.0.0:8443` **只绑 IPv4**；IPv6-only 环境必须改监听地址。
- 用 IPv6 字面量连接时，TLS `ServerName` 默认取主机（字面量 IP），证书需有对应 **IP SAN**（`extra_sans` 加该 IP），否则握手失败。更推荐 DNS 名称。
- Happy Eyeballs：客户端用域名时由 Go/quic-go 解析并尝试地址（实现上依赖解析结果）；**未专门实测双栈切换时延**。若双栈环境偶发慢，先试 `GODEBUG=netdns=go` 固定 Go 解析器定位。
- `public_addr` 写 IPv6 时用方括号：`"[2001:db8::10]:8443"`。

**失败回退**：IPv6 不通但 IPv4 通 → 保留双栈并优先 A 记录；确认运营商/云是否真的给 IPv6 入站；必要时回退到 IPv4 + NAT（§5）。

## 8. 场景 7：容器（Docker / Podman / compose）— **未实测**

> 本机无 Docker，以下基于标准 Docker/Podman 行为编写，**未实跑**。仓库文件：`deploy/docker/Dockerfile`、`deploy/docker/compose.yaml`。

### 8.1 决策表

| 决策 | 说明 |
| --- | --- |
| 基础镜像 | builder `golang:1.27`；运行 `gcr.io/distroless/static-debian12:nonroot`（无 shell、非 root） |
| 网络 | 必须发布 **UDP** 8443；管理/订阅默认容器内环回，需要时映射到宿主 127.0.0.1 |
| 持久化 | 卷挂到 `/var/lib/stellavc`（master.key/pki/db/config 全在里面） |
| 用户 | uid/gid 65532（distroless nonroot）；宿主卷必须允许该 uid 写 |
| 只读根 | `read_only: true` + tmpfs `/tmp`；state 卷可写即可 |
| 管理后台 | 容器内 `admin_listen` 默认 127.0.0.1，**映射不出来**；要访问需改 `0.0.0.0:8081` 并只映射到宿主 127.0.0.1 |

### 8.2 构建与首次初始化

```bash
# 构建（仓库根目录）
docker build -f deploy/docker/Dockerfile -t stellavc:1.1.1 .
# 或 compose
docker compose -f deploy/docker/compose.yaml build

# 准备可写 state 目录（distroless nonroot = 65532）
mkdir -p deploy/docker/state
sudo chown 65532:65532 deploy/docker/state
sudo chmod 700 deploy/docker/state

# 首次初始化（一次性容器）
docker run --rm -v "$PWD/deploy/docker/state:/var/lib/stellavc" stellavc:1.1.1 \
  init --state-dir /var/lib/stellavc \
  --server-name vpn.example.com --policy hybrid-required \
  --public-addr vpn.example.com:8443 \
  --admin-origin https://admin.example.com --admin-rpid example.com
```

### 8.3 启动与验证

```bash
docker compose -f deploy/docker/compose.yaml up -d
docker compose -f deploy/docker/compose.yaml logs -f --tail 50
ss -lnup | grep 8443                       # 宿主机应看到 8443/udp 映射
docker compose -f deploy/docker/compose.yaml exec stellavc \
  stellavcctl --state-dir /var/lib/stellavc status
docker compose -f deploy/docker/compose.yaml exec stellavc \
  stellavcctl --state-dir /var/lib/stellavc admin init admin
```

**已知坑**：

- 卷权限：宿主目录属主不是 65532 → 容器启动时报 `permission denied`（`master.key` 读取失败）。
- 端口：compose 只映射 UDP；若在 compose 里写了 `8443:8443`（默认 TCP）会连不上。
- `--force` 会重建 CA/master.key（毁掉既有设备与加密数据），容器里尤其危险。
- Podman rootless：`podman run -p 8443:8443/udp` 需要 rootless 端口映射支持；或 `--network=host`（未实测）。
- 容器内 `/healthz` 只有订阅端口；没有 admin 健康检查端点。

**失败回退**：`docker compose down` 后回到二进制部署；state 卷可直接复制到宿主机用 `stellavc-server serve --state-dir <dir>` 接管（数据库 WAL 需先停容器）。

## 9. 场景 8：Kubernetes — **未实测**

> 未在 K8s 集群验证。核心约束来自实现：SQLite 单文件 + 单写者 + 本地 state 目录，因此**只能单副本**。

| 组件 | 配置 | 说明 |
| --- | --- | --- |
| Deployment/StatefulSet | `replicas: 1`，`strategy: Recreate` | 不能滚动多副本 |
| Volume | PVC `ReadWriteOnce`，挂 `/var/lib/stellavc` | 不能用 RWX 共享给多 pod |
| Service | `port: 8443, protocol: UDP` | ClusterIP/LoadBalancer 均可；Ingress 只支持 TCP/HTTP，**不能承载 QUIC** |
| 对外暴露 | `type: LoadBalancer`（UDP）或节点端口 + 云 LB UDP | 确认 LB 支持 UDP |
| 管理/订阅 | ClusterIP + Ingress（HTTP） | 注意 Ingress 只代理 TCP；`admin_origin` 用外部域名 |
| 初始化 | 一次性 Job 或 `kubectl exec` 运行 `init` | 必须先初始化再起 serve |
| 探针 | 无 UDP 健康检查；可对订阅端口做 TCP `httpGet /healthz` | admin 无健康端点 |

最小示例（**未实测**，字段以实际集群为准）：

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: stellavc-state}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 5Gi}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: stellavc}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: stellavc}}
  template:
    metadata: {labels: {app: stellavc}}
    spec:
      containers:
        - name: stellavc
          image: stellavc:1.1.1   # 需先自行构建/推送镜像（见 §8.2）
          args: ["serve", "--state-dir", "/var/lib/stellavc"]
          ports:
            - {containerPort: 8443, protocol: UDP}
          volumeMounts: [{name: state, mountPath: /var/lib/stellavc}]
      volumes:
        - name: state
          persistentVolumeClaim: {claimName: stellavc-state}
---
apiVersion: v1
kind: Service
metadata: {name: stellavc}
spec:
  type: LoadBalancer
  selector: {app: stellavc}
  ports:
    - {name: quic, port: 8443, targetPort: 8443, protocol: UDP}
```

**失败回退**：UDP LB 不可用时改为 NodePort/主机网络（`hostNetwork: true`），或退回单机 systemd；多副本会让两个进程写同一 SQLite → **禁止**。

## 10. 场景 9：Windows 服务端 / 客户端 — **未实测**

### 10.1 Windows 服务端

StellaVC 没有内置 Windows 服务封装（`stellavc-server` 是控制台程序）。可选：

1. **计划任务（登录后/开机运行）**（简单，未实测）：

```powershell
$exe = "C:\stellavc\stellavc-server.exe"
$act = New-ScheduledTaskAction -Execute $exe -Argument "serve --config C:\stellavc\state\config.yaml"
$trg = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "stellavc-server" -Action $act -Trigger $trg `
  -User "SYSTEM" -RunLevel Highest -Description "StellaVC VPN server"
Start-ScheduledTask -TaskName "stellavc-server"
```

2. **NSSM / WinSW 等包装器**（未实测）：把 `serve --config ...` 包成服务，设置失败重启。
3. 防火墙：

```powershell
New-NetFirewallRule -DisplayName "StellaVC QUIC" -Direction Inbound `
  -Protocol UDP -LocalPort 8443 -Action Allow
# 管理/订阅不要放行公网；若需局域网访问，限定 RemoteAddress 为内网网段
New-NetFirewallRule -DisplayName "StellaVC admin (LAN)" -Direction Inbound `
  -Protocol TCP -LocalPort 8081 -RemoteAddress 192.168.0.0/16 -Action Allow
```

4. 目录 ACL（state 含私钥）：

```powershell
icacls C:\stellavc\state /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

### 10.2 Windows 客户端

```powershell
# 拉订阅 + 运行本地代理
.\stellavc-client.exe fetch --url https://vpn.example.com/api/v1/sub/nvpsub_... --out me.yaml
.\stellavc-client.exe run --profile me.yaml --socks 127.0.0.1:1080 --http 127.0.0.1:8080

# 开机自启（当前用户登录后）：计划任务
$act = New-ScheduledTaskAction -Execute "C:\stellavc\stellavc-client.exe" `
  -Argument "run --profile C:\stellavc\me.yaml --socks 127.0.0.1:1080 --http 127.0.0.1:8080"
$trg = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "stellavc-client" -Action $act -Trigger $trg
```

已知：**Windows TUN 未实现**（见 08），所以只有 SOCKS5/HTTP 代理；不要期待全局接管或 kill switch。

**失败回退**：服务未启动时 `Get-ScheduledTaskInfo` 看 LastTaskResult；防火墙 `Get-NetFirewallRule`；事件查看器 `Microsoft-Windows-TaskScheduler`。

## 11. 场景 10：Linux 客户端 systemd 用户单元

**决策**：客户端无特权，用 **user unit**（systemd --user），不占 root；适合常开桌面/小主机。

`~/.config/systemd/user/stellavc-client.service`：

```ini
[Unit]
Description=StellaVC client (SOCKS5/HTTP proxy)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/stellavc-client run --profile %h/.config/stellavc/me.yaml --socks 127.0.0.1:1080 --http 127.0.0.1:8080
Restart=on-failure
RestartSec=3s
# profile 含设备私钥
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
```

```bash
mkdir -p ~/.config/stellavc ~/.local/bin
install -m 0755 stellavc-client ~/.local/bin/
# profile 必须 0600
chmod 600 ~/.config/stellavc/me.yaml
systemctl --user daemon-reload
systemctl --user enable --now stellavc-client
systemctl --user status stellavc-client

# 让用户服务在未登录时也运行（可选）
sudo loginctl enable-linger "$USER"
```

**验证**：

```bash
systemctl --user is-active stellavc-client
journalctl --user -u stellavc-client -n 50 --no-pager
curl --socks5-hostname 127.0.0.1:1080 -sS -I https://example.com | head -1
```

**失败回退**：`restart` 无效时直接前台运行 `stellavc-client run --profile ... --debug` 看错误；profile 权限/路径错误是最常见原因（跑在 systemd 里没有 shell 展开）。

## 12. 场景 11：多实例与高可用

**事实约束**（见 08 §3.5）：SQLite 单写者；state 目录（master.key/pki/db）必须唯一；服务端无集群复制。

| 需求 | 可行方案 | 不可行/禁忌 |
| --- | --- | --- |
| 多区域 | **各自独立部署**（各自 CA/设备/订阅） | 不能用共享 RWX 卷共享同一个 state |
| 单机故障切换 | 冷备：备份→新机恢复→改 DNS/弹性 IP | 热双活、同 state 双进程 |
| 扩容带宽 | 换更大带宽的机器/独立部署分流 | 多副本共享 SQLite |
| 滚动升级 | 维护窗口单机替换（§23） | 两台同时跑同一 state |

**冷备切换流程**：

```bash
# 主机 A 故障前的最新备份（§13）
scp backup/stellavc-YYYYMMDD.db backup/master.key backup/pki.tar.gz hostB:/tmp/
# 在主机 B 恢复后，把 DNS A/AAAA 记录或云弹性 IP 指向 B
# 客户端无需改配置（域名不变）；证书与 pin 不变（state 相同）
```

**回退**：DNS 切回原 A 记录（TTL 提前调小，例如 60s）；保留 A 机的 state 备份。

## 13. 场景 12：备份 / 恢复 / 迁移演练

**必须备份**：`master.key`、`pki/ca.key`、`pki/server.key`、`db/stellavc.db`、`config.yaml`。**master.key 与 DB 必须成对**。

### 13.1 在线备份（不停服）

```bash
sudo install -d -m 0700 /var/backups/stellavc
# SQLite 在线一致性备份（需要 sqlite3；WAL 模式下 VACUUM INTO 安全）
sudo -u stellavc sqlite3 /var/lib/stellavc/db/stellavc.db \
  "VACUUM INTO '/var/backups/stellavc/stellavc-$(date +%F-%H%M).db';"

# 私钥与配置（离线加密保存！例如 gpg 或加密 U 盘）
sudo tar -C /var/lib/stellavc -czf /var/backups/stellavc/keys-$(date +%F).tgz master.key pki config.yaml
sudo chmod 600 /var/backups/stellavc/*
```

> 没有 sqlite3 CLI 时用停机冷备：`systemctl stop stellavc-server` → `cp -a db/stellavc.db*` 与
> `master.key`、`pki/` → `systemctl start`。在线备份优先 `VACUUM INTO`（WAL 一致、不锁写）。

### 13.2 恢复

```bash
sudo systemctl stop stellavc-server
sudo -u stellavc cp -a /var/backups/stellavc/stellavc-YYYY-MM-DD.db \
  /var/lib/stellavc/db/stellavc.db
sudo -u stellavc cp -a /var/backups/stellavc/master.key /var/lib/stellavc/master.key
sudo chmod 0600 /var/lib/stellavc/master.key
sudo systemctl start stellavc-server

sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc audit verify  # 期望 OK
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc device list
```

### 13.3 迁移到新主机

1. 新机装同版本二进制 + 建 `stellavc` 用户（同 UID 更省事）。
2. 拷贝 `master.key`、`pki/`、`db/stellavc.db`、`config.yaml`（或 `/etc/stellavc/server.yaml`）。
3. `chown -R stellavc:stellavc /var/lib/stellavc && chmod 700`。
4. 新机先改 DNS/弹性 IP 的另一条 A 记录做灰度（或直接维护窗口切换）。
5. 验证 §3.6 全部通过后，再销毁旧机。

**演练频率**：每季度至少恢复一次到临时目录并用 `stellavcctl audit verify` 验证。

**失败回退**：恢复后审计链断裂 → 说明备份不是同一时刻的 DB/或恢复错位；立即回退到旧 DB 备份并保留现场。

## 14. 场景 13：证书生命周期（含 pin 变化的坑）

### 14.1 资产表

| 资产 | 位置 | 默认有效期 | 轮换影响 |
| --- | --- | --- | --- |
| 部署 CA | `pki/ca.crt`/`ca.key` | 10 年 | 换 CA = 重签服务端 + **全部设备证书** + 更新所有 profile |
| 服务端证书 | `pki/server.crt`/`server.key` | **1 年** | pin 是 SPKI SHA-256：换密钥即换 pin |
| 设备证书 | 服务端 DB + profile | 默认 `device_cert_ttl` = 720h（30 天），可由 `device create --ttl-hours` 覆盖 | 到期前能力句柄自动续期；吊销/到期强制生效（含在线会话/隧道） |
| 订阅令牌 | 服务端 DB（哈希） | 创建时默认 90 天（与证书独立，建议与设备 TTL 对齐） | 与证书独立；吊销订阅不吊销设备 |

### 14.2 服务端证书续期：先理解 pin 的坑

- 客户端 profile 里 `pin` = 服务端证书公钥的 SHA-256（SPKI），与**证书内容无关**：只要**私钥不变**，重新签发的证书 SPKI 不变、pin 不变。
- 仓库**没有**“用同一 server.key 重签服务端证书”的 CLI（`init` 会同时重建 CA/master.key，**绝对不能**用于续期，见 §14.4）。
- 因此现实做法（按推荐序）：

| 方案 | 做法 | 代价 |
| --- | --- | --- |
| A. 同 key 重签（未实测） | 用现有 `pki/server.key` + CA 私钥签一张新证书（需自行写 Go 脚本调用 `internal/svccrypto`，或 openssl + Ed25519 不直接支持→用 Go） | pin 不变，客户端无感；需自写工具 |
| B. 换 key，维护窗口换证 | 新 `server.key/crt` → 重启 → 所有客户端重新 `fetch` 订阅拿到新 pin | 旧 pin 客户端**立即失败**；必须提前通知 |
| C. 换 CA 全量重签 | 不推荐，除非 CA 泄漏/到期 | 所有设备重签、profile 全部重发 |

方案 B 的操作顺序（尽量缩短断连）：

```bash
# 1) 维护窗口前：记录并备份现有 pki
sudo tar -C /var/lib/stellavc -czf /root/pki-backup-$(date +%F).tgz pki master.key

# 2) 注意：目前只能用 init --force 会毁 CA/master.key，禁止！
#    换证需手工生成同 CA 签发的新 server 证书（工具需自行准备，未实测）。

# 3) 替换 pki/server.{crt,key} 后重启
sudo systemctl restart stellavc-server
sudo -u stellavc stellavc-server pin --state-dir /var/lib/stellavc   # 新 pin

# 4) 客户端重新拉订阅（订阅 profile 会带新 pin）
stellavc-client fetch --url https://vpn.example.com/api/v1/sub/nvpsub_... --out me.yaml
stellavc-client run --profile me.yaml
```

### 14.3 设备证书轮换 / 吊销

```bash
# 轮换 = 新建设备 + 下发新 profile + 吊销旧设备
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc \
  device create --user alice --name laptop-2027 --ttl-hours 8760
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc \
  device revoke <old-device-id>

# 吊销即时生效：TLS 握手拒绝 + 在线会话被 0x01 关闭 + 该设备订阅令牌一并吊销
```

### 14.4 ⚠️ `init --force` 是灾难开关

`--force` 会重新生成 **master.key 和 CA**：

- 老 `master.key` 加密的 TOTP 种子/设备私钥 → 新 key 无法解密（管理后台 TOTP、存量设备私钥全废）；
- 老 CA 签发的设备证书 → 新 CA 不再信任；
- 服务端 SPKI 变化 → 所有 pin 失效。

**绝不要在已有生产数据的目录上执行 `init --force`**，除非你明确要“整库重置 + 全量重签”并已备份。

**失败回退**：换证后客户端大面积报 pin mismatch → 立即把 `pki/` 还原到备份并重启（旧 pin 恢复）；确认客户端 profile 更新后再重新安排切换。

## 15. 场景 14：订阅分发（缓存、轮换、日志、状态码）

### 15.1 接口与行为

| 路径 | 返回 | 说明 |
| --- | --- | --- |
| `GET /api/v1/sub/{token}` | YAML profile | 默认格式；含 `ca_pem`/`cert_pem`/`key_pem`/`pin`/`server`/`policy` |
| `GET /api/v1/sub/{token}/json` | JSON profile | 同上 |
| `GET /api/v1/sub/{token}/clash` | Clash/mihomo YAML | 需配置 `trojan_enable` 或 `clash_bridge`，否则 409/Conflict |
| `GET /healthz` | `ok` | 健康检查 |
| `POST` 等 | 405 | 仅允许 GET/HEAD |

- 令牌格式固定：`nvpsub_` + 43 个 base64url 字符（历史前缀，改名后仍保留）；服务端只存 SHA-256。
- 限速：**30 次/分钟/IP**（内存滑动窗口），超出 429。
- 响应头：`Cache-Control: no-store`、`Pragma: no-cache`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`。

### 15.2 反代缓存与日志

```nginx
location /api/v1/sub/ {
    proxy_pass http://127.0.0.1:8082;
    proxy_no_cache 1;
    proxy_cache_bypass 1;
    add_header Cache-Control "no-store" always;
    access_log off;   # 令牌在 path 中，不能落访问日志
}
```

- CDN/云 WAF：**不要**把 `/api/v1/sub/` 配缓存规则；若必须经 CDN，关闭 caching 并确认回源携带原始 path。
- 日志脱敏：journald 不应记录完整 URL（应用本身不记录 token；但反代/网关可能记录）。

### 15.3 状态码区分（401 / 404 / 410 / 429）

| 状态 | 来源 | 含义 | 处理 |
| --- | --- | --- | --- |
| **200** | 应用 | 正常 | — |
| **404** | 应用 | 令牌格式非法或**未知令牌**（服务端不区分“不存在/格式错”，防枚举） | 检查复制是否完整；确认令牌未被轮换 |
| **410 Gone** | 应用 | 令牌**已吊销**、已过期，或绑定的设备已吊销/过期 | 重新签发/轮换（§15.4） |
| **429** | 应用 | 超限（30/min/IP） | 等待重试；检查是否被扫描/NAT 后多设备共享出口 IP |
| **401** | **反代/网关**（应用本身不发 401） | 你的 Nginx/Caddy/Cloudflare Access 加了 Basic Auth / SSO | 用正确的认证头或改为内网直连 |
| **403** | 反代/WAF | IP 白名单/WAF 拦截 | 检查反代/WAF 规则 |
| **405** | 应用 | 用了 POST/HEAD 以外的方法 | 用 GET |

> 验证命令：`curl -sS -o /dev/null -w '%{http_code}\n' https://vpn.example.com/api/v1/sub/nvpsub_xxx`

### 15.4 轮换（当前无宽限期）

```bash
# 轮换：立即吊销该设备所有旧令牌并生成新令牌（只显示一次）
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc sub rotate <device-id>

# 吊销：按设备或按订阅 ID
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc sub revoke --device <device-id>
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc sub revoke --subscription <sub-id>
```

**注意**：轮换后**旧 URL 立即 410**，客户端必须立刻换新 URL（没有 24h 宽限期，见 08）。建议：先发新令牌给用户 → 用户更新 → 再吊销旧令牌？当前 `sub rotate` 一步完成（旧即失效），所以适合“维护窗口 + 集中换发”。

**失败回退**：误吊销 → 重新 `sub rotate` 生成新令牌；误删设备 → `device create` 重签（旧设备不可恢复）。

## 16. 场景 15：Nextin 两条桥接路径

> Nextin 基于 Clash/mihomo，**不能**导入 StellaVC 自定义协议（见 [04-nextin.md](./04-nextin.md)）。两条显式路径：局域网 SOCKS5 桥 / 服务端 Trojan 兼容平面。

### 16.1 路径一：`stellavc-bridge`（软路由/树莓派/常开主机）

**架构**：Apple 设备 --SOCKS5(明文局域网)--> 桥主机 --StellaVC/1(混合后量子 mTLS)--> 服务器。

**决策表**：

| 决策 | 建议 |
| --- | --- |
| 部署位置 | 软路由（OpenWrt，arm）、树莓派（arm64）、NAS、常开 PC |
| 监听地址 | **绑到局域网 IP**，如 `192.168.1.10:1080`；不要 `0.0.0.0` |
| 认证 | 当前 SOCKS5 **无认证**（代码只支持 no-auth）→ 必须用防火墙限制来源网段 |
| 设备证书 | 给桥单独建一个设备（如 `bridge-home`），不要复用个人设备 |
| UDP | Nextin `udp: true` 依赖 SOCKS5 UDP ASSOCIATE（bridge 支持）；但局域网段明文 |

**部署命令**：

```bash
# 1) 在软路由/树莓派上装二进制（以 arm64 为例，未实测交叉编译产物运行）
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o stellavc-bridge ./cmd/stellavc-bridge
scp stellavc-bridge root@192.168.1.10:/usr/local/bin/

# 2) 给桥设备签发证书并拿订阅
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc \
  device create --user admin --name bridge-home --ttl-hours 8760
# 在桥主机上拉 profile：
stellavc-client fetch --url https://vpn.example.com/api/v1/sub/nvpsub_... --out /etc/stellavc/bridge.yaml
chmod 600 /etc/stellavc/bridge.yaml

# 3) 运行（必须加 --allow-lan 才会绑非环回地址）
stellavc-bridge --profile /etc/stellavc/bridge.yaml \
  --listen 192.168.1.10:1080 --allow-lan

# 4) systemd 单元（/etc/systemd/system/stellavc-bridge.service）
#   [Service]
#   ExecStart=/usr/local/bin/stellavc-bridge --profile /etc/stellavc/bridge.yaml --listen 192.168.1.10:1080 --allow-lan
#   Restart=on-failure
#   User=stellavc
```

**Nextin 侧 YAML（由服务端 `/clash` 渲染的等价形态）**：

```yaml
mixed-port: 7890
log-level: info
mode: rule
proxies:
  - name: 家庭桥接
    type: socks5
    server: 192.168.1.10
    port: 1080
    udp: true
proxy-groups:
  - name: PROXY
    type: select
    proxies: [家庭桥接, DIRECT]
rules:
  - MATCH,PROXY
```

**验证**：

```bash
# 桥本机：监听存在
ss -lntp | grep 1080
# 同网段另一台机器（Linux）
curl --socks5-hostname 192.168.1.10:1080 -sS -I https://example.com | head -1
# 桥日志：应出现 session established（group=X25519MLKEM768）
journalctl -u stellavc-bridge -n 30
```

**防火墙（桥主机）**：只允许家庭 LAN 网段访问 1080：

```bash
sudo nft add rule inet filter input ip saddr 192.168.1.0/24 tcp dport 1080 accept
sudo nft add rule inet filter input tcp dport 1080 drop
```

**风险**：局域网段是明文 SOCKS5，同网段可嗅探/复用；只在内网部署，绝不要把 1080 映射到公网。

**失败回退**：Nextin 节点超时 → 桥是否运行、防火墙、IP 是否正确；能连但所有站点失败 → 桥到服务端的 mTLS/混合握手失败，看桥日志（证书/pin/策略）。

### 16.2 路径二：服务端 Trojan-over-TLS 1.3 兼容平面

**决策表**：

| 决策 | 建议 |
| --- | --- |
| 端口 | 独立 TCP 端口（示例 443），与 QUIC 8443/udp 分开 |
| 口令 | ≥16 字符高熵，专用，不复用任何其它凭据 |
| 证书 | 复用 `pki/server` 证书；Nextin 可用整证书 SHA-256 `fingerprint` 固定 |
| 策略 | 跟随服务端 `policy`；`hybrid-required` 下客户端 TLS 栈不支持混合组会**可见失败**（设计目标） |
| 安全定位 | **弱于 StellaVC**：单口令、无设备身份/吊销；仅兼容过渡 |

**服务端配置**：

```yaml
trojan_enable: true
trojan_listen: 0.0.0.0:443
trojan_password: "<至少 16 字符的高熵口令>"
# 可选：让 /clash 订阅渲染 socks5 桥节点
clash_bridge: "192.168.1.10:1080"
```

```bash
sudo systemctl restart stellavc-server
sudo journalctl -u stellavc-server -n 20 | grep -i compat   # 期望 listening ... policy=hybrid-required
# 防火墙放行兼容端口（仅该 TCP 端口）
sudo ufw allow 443/tcp comment 'stellavc trojan compat'
```

**Nextin 侧 YAML**（由 `/api/v1/sub/{token}/clash` 渲染；`fingerprint` 为**整张证书 DER 的 SHA-256**，不是 SPKI）：

```yaml
proxies:
  - name: 兼容平面
    type: trojan
    server: vpn.example.com
    port: 443
    password: <compat 口令>
    sni: vpn.example.com
    udp: true
    # fingerprint: AA:BB:...   # 可选，见下方 openssl 命令
```

```bash
# 生成整证书 SHA-256 指纹（mihomo fingerprint 格式）
openssl x509 -in /var/lib/stellavc/pki/server.crt -noout -fingerprint -sha256
# 期望 SHA256 Fingerprint=AA:BB:...（大写冒号）；把它填进 Nextin 的 fingerprint
```

**验证（本仓库已提供兼容性脚本，Windows）**：

```powershell
powershell -ExecutionPolicy Bypass -File bench/compat_mihomo.ps1 -SkipDownload
# 期望输出 RESULT: PASS；覆盖：混合组 X25519MLKEM768、HTTP 200、UDP 回显
# 注意：这是 mihomo（Nextin 内核）互操作，不是 Nextin App 真机导入
```

**口令轮换**：当前没有运行时热更新，必须改配置后重启（会断开所有兼容平面连接）：

```bash
sudo sed -i 's/^trojan_password:.*/trojan_password: "<新口令>"/' /etc/stellavc/server.yaml
sudo systemctl restart stellavc-server
# 然后重新生成/分发 clash 订阅（若用了服务端托管）
```

**失败回退**：Nextin 握手失败 → 客户端 TLS 栈不支持 `X25519MLKEM768`（Go<1.24）；**不要**把服务端降级到 classical（那会丢 PQ 保护且组件策略可能拒绝）——改用路径一。临时调试可 `skip-cert-verify: true`（不推荐，仅定位证书问题）。

## 17. 场景 16：监控与告警

### 17.1 指标端点

```yaml
metrics_listen: 127.0.0.1:9090
```

```bash
curl -s http://127.0.0.1:9090/metrics | grep -E '^stellavc_'
```

关键指标：`stellavc_handshakes_hybrid_total`、`stellavc_handshakes_classical_total`、`stellavc_downgrades_total`（>0 告警）、
`stellavc_auth_failures_total`、`stellavc_sessions_active`、`stellavc_streams_open`、`stellavc_policy`（0/1/2）。

⚠️ 指标端口**没有鉴权**：只绑环回，或经带认证的反代/内网抓取。

### 17.2 journald 与日志

```bash
# 结构化文本日志（slog）：time= level= msg= 及键值
journalctl -u stellavc-server --since '1 hour ago' -o cat | grep -E 'handshake|downgrade|session'
# 只保留 30 天（系统级）
sudo journalctl --vacuum-time=30d
# 持久化日志（重启不丢）
sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald
```

注意日志边界：不记录内容/令牌/私钥；`session.connect` 会记录设备与会话 ID（不含目标地址）；排障可用 `--debug`（`serve --debug`）但不要长期开。

### 17.3 建议告警规则（示意）

| 条件 | 级别 | 含义 |
| --- | --- | --- |
| `stellavc_downgrades_total` 增长 | 高 | 有人尝试降级/客户端旧 |
| `stellavc_auth_failures_total` 快速增加 | 中 | 证书错误/扫描/设备被吊销 |
| `stellavc_handshakes_classical_total` > 0 且 policy=2 | 高 | 不应出现（required 下） |
| `stellavc_sessions_active` = 0 持续 | 中 | 客户端全掉线 |
| 磁盘 > 85% 或 DB 文件增长异常 | 高 | WAL/审计增长 |
| `stellavcctl audit verify` 失败 | 极高 | 审计链断裂（见 19.7） |

### 17.4 fail2ban / 入侵防护

⚠️ **未实测**：应用日志格式固定但事件类型分散（admin 失败写审计表而非总是写日志），没有现成 filter。
建议优先用：`stellavcctl audit tail` 审计巡检 + 反向代理层限速/IP 白名单；若坚持用 fail2ban，需要自定义 filter 匹配
`stellavc-server` 日志中的 `handshake failed`/`auth` 关键字（先 `journalctl` 采样确认格式再写规则）。

## 18. 场景 17：性能与内核调优

### 18.1 参考数据（loopback，见 09）

- 握手字节：hybrid ≈ 3935 B、classical ≈ 1797 B；单流吞吐 ≈ 167 MB/s（MTU1280）。
- 真机广域网瓶颈通常是 RTT/丢包与 UDP 缓冲，而不是加密本身。

### 18.2 sysctl（Linux）

`/etc/sysctl.d/99-stellavc.conf`：

```ini
# UDP 缓冲：quic-go 需要较大 socket buffer（高 BDP）
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
# UDP 队列与 backlog
net.core.netdev_max_backlog = 16384
net.ipv4.udp_mem = 65536 131072 262144
# 可选：允许更多本地端口（客户端/服务端出站连目标时用）
net.ipv4.ip_local_port_range = 10240 65535
```

```bash
sudo sysctl --system
sysctl net.core.rmem_max
```

**验证**：启动日志若有 `connection doesn't allow setting of receive buffer size` 提示（quic-go 在非 UDPConn 包装时报），说明缓冲未生效或用了自定义 packet conn；用大文件传输观察吞吐。`LimitMEMLOCK`/`LimitNOFILE`（systemd 单元已含 `LimitNOFILE=1048576`，07 也给了 `LimitMEMLOCK=infinity`）。

### 18.3 MTU / PMTUD / GSO

- 服务端 `mtu: 1280`（IPv6 最小安全值）；路径确定可 1452 再试。
- 客户端 profile `mtu` 同样 1200..1452；遇到“能握手但大包卡死”先降 1200。
- QUIC 自带 DPLPMTUD；**不要**用 `iptables -f`/强制 DF 之外的手段改分片（QUIC 不应被 IP 分片）。
- GSO/GRO：现代 Linux 网卡默认开启有助吞吐；虚拟化环境若吞吐异常，检查 `ethtool -k eth0 | grep -E 'generic|tcp-segmentation'`（未实测）。

### 18.4 并发与资源

```yaml
max_streams: 512          # 每连接并发流
max_connections: 0        # 0=不限；生产建议设上限（如 2000）
idle_timeout: 60s
rekey_after: 1h           # 0=禁用（会延长单密钥寿命，见 08）
padding:
  mode: off               # buckets 有带宽开销，默认关
```

**失败回退**：调优后出现不稳定 → 恢复默认（sysctl 配置删除 + `sysctl --system`；配置改回 `mtu:1280`、`max_connections:0`）。

## 19. 场景 18：故障排查手册

### 19.1 快速三角定位

```
客户端报错？
 ├─ 连接都没建立（dial/timeout） → UDP 网络（§19.2）或端口/防火墙
 ├─ TLS 失败 → 证书/pin/SNI/策略（§19.3）
 ├─ 握手成功但业务失败 → OPEN_REPLY 状态/目标不可达/DNS（§19.6）
 ├─ 一段时间后断 → rekey（§19.5）
 └─ 管理后台问题 → WebAuthn origin/RP/时钟（§19.4）
```

### 19.2 UDP 端口探测（重要）

```bash
# 服务端本机
sudo ss -lnup | grep 8443
# 远端：nmap（UDP 无响应很正常，"open|filtered" 不能说明失败）
nmap -sU -p 8443 vpn.example.com
# nc（注意：UDP 的 "succeeded" 很不可靠，不能作为唯一证据）
nc -u -v -z -w 3 vpn.example.com 8443
# 最可靠：服务端抓包看是否收到外部 UDP 包
sudo tcpdump -ni any udp port 8443 -c 20
# 带宽/丢包路径验证（需两端 iperf3）
iperf3 -s                                # 服务端
iperf3 -c vpn.example.com -u -b 100M -t 10   # 外部
```

若抓不到包：云安全组 → 主机防火墙 → 上游 NAT/运营商 → 客户端网络是否禁 UDP。

### 19.3 `hybrid-required` 与经典客户端的失败现象

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 客户端 `tls: handshake failure` / 服务端日志 `handshake_failed` | 客户端不支持混合组（Go<1.24 或 `GODEBUG=tlsmlkem=0`） | 升级客户端；检查环境变量；不要降级服务端 |
| metrics `stellavc_handshakes_classical_total` 增加（policy=2 时） | 中间盒/客户端异常 | 抓包看 supported_groups；排查 |
| `stellavc_downgrades_total` 增加 | 设备曾用混合组后又降级 | 查看服务端日志 `downgrade`；`stellavcctl device list` 看 last_group |
| 客户端报 `server claims hybrid but TLS negotiated ...` | 协议不一致/中间盒篡改 | 检查链路；确认两端版本 |

```bash
# 复现：用纯经典组客户端连 required 服务端（仅排障环境）
GODEBUG=tlsmlkem=0 stellavc-client run --profile classic-test.yaml --debug
```

### 19.4 时钟同步（TOTP/证书依赖）

```bash
timedatectl status
chronyc tracking
# 偏差 > 1s 时
sudo chronyc makestep 2>/dev/null || sudo systemctl restart systemd-timesyncd
```

TOTP 允许 ±1 个 30s 步长；偏差 >30s 会登录失败并记录失败事件。容器/虚拟机挂起恢复后重点检查时钟。

### 19.5 `rekey_after` 断流

- 现象：连接约每 1 小时断开一次；长连接（SSH/下载）中断，下一次请求自动重连。
- 原因：服务端到点 `CloseWithError(0x03 rekey)`；当前**没有 grace 窗口**（08）。
- 处理：

```yaml
rekey_after: 0     # 临时禁用（建议只在排障时；会延长单密钥寿命）
# 或调大：rekey_after: 6h
```

- 客户端侧无需配置；重连由下一次 `DialTCP/DialUDP` 触发。

### 19.6 总表

| 症状 | 可能原因 | 排查/修复 |
| --- | --- | --- |
| 客户端 dial 超时 | UDP 未放行/NAT 未转发/服务未监听 | §19.2 |
| TLS 握手失败 | pin/证书/SNI/策略 | 对比 `stellavc-server pin` 与 profile `pin`；重新 fetch；检查 `server_name` 与 SAN |
| `no_application_protocol` | ALPN 不匹配/不是 StellaVC 客户端 | 用官方客户端；确认版本 |
| 连接后立即断（0x01） | 设备吊销/过期 | `stellavcctl device list`；重签 |
| 连接后立即断（0x06） | 协议错误/HELLO 非法 | 服务端 `--debug` 日志；版本一致性 |
| `OPEN_REPLY status=3` | 目标不可达/DNS 失败 | 服务端出站网络/DNS；`dig` 测试 |
| 浏览器代理部分失败 | 应用不走系统代理/QUIC(HTTP/3) UDP 未走代理 | 换支持 UDP 的客户端/SOCKS5 UDP；关闭浏览器 QUIC |
| 管理后台 401 循环 | 时钟/Cookie/反代 Host | 校时；检查 `admin_origin`；Cookie Secure |
| WebAuthn 注册失败 | 非 HTTPS 且非 localhost / origin/RP 不匹配 | §4.1 |
| bootstrap 链接失效 | 超过 10 分钟/已用过 | 重新 `stellavcctl admin init <user>` |
| 订阅 404 | 令牌格式错/未知 | 核对完整 URL；是否已轮换 |
| 订阅 410 | 吊销/过期/设备不可用 | 重新签发/轮换（§15.4） |
| 订阅 429 | 超 30/min/IP | 等待；排查扫描；NAT 共享出口 IP |
| 订阅 401 | 反代加了认证 | 用正确认证或内网直连 |
| `stellavcctl ... server not running` | 服务未启动/state-dir 不匹配/socket 权限 | `systemctl status`；`--state-dir` 必须与 `state_dir` 相同 |
| 审计链断裂 | DB 被改/恢复错位/磁盘故障 | 停写、保留现场、比对备份、`audit verify` 记录 seq |
| 磁盘写满 | WAL/审计增长/日志未轮转 | 清理日志；检查 `db/stellavc.db*`；归档审计 |
| 启动报 `state directory not initialised` | 未 init/state_dir 错 | 执行 init；检查权限 |
| 启动报 bind 失败 | 端口占用/低端口权限 | `ss -lnup`；systemd 加 `CAP_NET_BIND_SERVICE` |
| MTU 黑洞（握手成功但大包卡死） | 路径 MTU 偏小/中间盒丢大包 | 客户端 `mtu: 1200`；确认 PMTUD 未被阻断 |
| QUIC 被阻断 | 运营商/网络封 UDP | 换端口/IP；没有 TCP 回退（08） |

### 19.7 审计链断裂应急

```bash
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc audit verify
# 输出 "audit chain broken at seq N" 时：
sudo systemctl stop stellavc-server
sudo cp -a /var/lib/stellavc/db/stellavc.db /root/audit-broken-$(date +%F).db
# 与最近备份比对；确认是“备份恢复错位”还是“被人为改库”
# 恢复后写一条 restore 审计（在恢复流程中执行），并轮换可能泄漏的令牌/设备证书
```

## 20. 场景 19：安全加固清单（部署完成即检查）

- [ ] 管理后台 `admin_listen` 仅 `127.0.0.1`；或反代 + 仅内网/SSO，绝不裸奔公网。
- [ ] SSH：仅密钥登录，禁 root 密码登录，fail2ban（可选）。
- [ ] 防火墙只开 UDP/8443（+ 可选 TCP/443 兼容平面）；若启用 h3，再开 UDP/443 与可选 TCP 回退端口，其余默认拒绝。
- [ ] `state_dir` 0700、`master.key`/`pki/*.key` 0600、属主服务用户。
- [ ] `policy: hybrid-required`（生产）；`classical-only` 仅排障。
- [ ] 客户端 pin 通过**带外渠道**核验（不依赖同一订阅链接）；profile 0600。
- [ ] `master.key`、CA 私钥离线加密备份；与 DB 分开保存。
- [ ] 审计链每日校验（`audit verify`），失败告警。
- [ ] 日志不记录订阅令牌/私钥/内容；反代关闭订阅路径访问日志。
- [ ] 不启用 `trojan_enable`，除非确实需要 Nextin 兼容；启用则高熵口令 + 独立端口 + 监控。
- [ ] 桥（`stellavc-bridge`）只绑内网 IP + 防火墙限制网段；**不**映射公网。
- [ ] 定期升级依赖与二进制；关注 `govulncheck`（见 06）。
- [ ] 时钟同步；证书到期监控（服务端 1 年/设备默认 30 天；客户端自动续期，仍需监控续期失败）。
- [ ] 明确告知用户：不是匿名网络，服务端知道目标地址（02）。
- [ ] 未做独立安全审计 → 不对外宣称“安全/后量子安全”。

**回退**：加固后服务不可用，按“最近一次变更”回退（先恢复 07 的 systemd 单元或旧配置），再逐项定位。

## 21. 场景 20：离线 / 内网部署

| 约束 | 做法 |
| --- | --- |
| 目标机无外网 | 在联网构建机准备产物：4 个二进制 + `deploy/stellavc-server.service` + 文档 |
| Go 模块离线 | 构建机 `go mod vendor` 后把 `vendor/` 一起带走，目标机 `go build -mod=vendor`（若目标机不装 Go，则只带静态二进制） |
| 镜像离线 | `docker save`/`podman save` 导出镜像后 `load`（未实测） |
| 无外网 NTP | 内网 NTP 源（chrony server）；或部署前手工校时并禁用 NTP（不推荐，证书/TOTP 会漂） |
| 订阅分发 | 内网反代或直接文件分发 profile（注意令牌/私钥安全） |
| 依赖审计 | 联网环境跑 `govulncheck` 并记录（见 06） |

```bash
# 构建机
go mod vendor
tar czf stellavc-offline.tar.gz vendor/ go.mod go.sum cmd/ internal/ deploy/ docs/ README.md
# 目标机
tar xzf stellavc-offline.tar.gz -C /opt/stellavc-src
cd /opt/stellavc-src && CGO_ENABLED=0 go build -mod=vendor ./cmd/...
```

**注意**：`vendor/` 体积大且含第三方代码；只在离线需要时携带，不要提交进仓库（仓库未提交 vendor）。

## 22. 场景 21：其他架构（arm64 / riscv64 / 自建 CI）— **未实测**

```bash
# 交叉编译（构建机任意平台）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64  go build -trimpath -ldflags "-s -w" -o dist/linux-arm64/ ./cmd/...
CGO_ENABLED=0 GOOS=linux GOARCH=armv7  go build -trimpath -ldflags "-s -w" -o dist/linux-armv7/ ./cmd/...
CGO_ENABLED=0 GOOS=linux GOARCH=riscv64 go build -trimpath -ldflags "-s -w" -o dist/linux-riscv64/ ./cmd/...

# 校验架构
file dist/linux-arm64/stellavc-server
```

已知：

- 仓库 CI（`.github/workflows/release.yml`）当前只构建 **linux/amd64 与 windows/amd64** 发布包；arm64 需自行构建。
- `modernc.org/sqlite` 纯 Go，理论支持 arm64/riscv64；riscv64 的 quic-go/Go 支持需实测（**未实测**）。
- 软路由（OpenWrt/musl）可用 `CGO_ENABLED=0` 静态二进制；OpenWrt 的 init 是 procd 而非 systemd，需自写 `/etc/init.d/stellavc-bridge`（未实测）。
- 自建 runner：CI 用 SHA-256 对象格式仓库（`git init --object-format=sha256`），自建 runner 需支持该格式（见 workflow 注释）。

**失败回退**：交叉编译产物无法启动时先在目标机用同架构 `go build` 复现；musl 环境优先静态二进制。

## 23. 场景 22：升级 / 回滚

**原则：先服务端、后客户端；破坏性变更用新 ALPN；保留回滚二进制与 DB 备份。**

```bash
# 1) 备份 + 记录版本
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc status > /root/status-before.txt
sudo cp -a /var/lib/stellavc/db/stellavc.db /root/stellavc-$(date +%F).db
md5sum /usr/local/bin/stellavc-server

# 2) 维护窗口：替换二进制
sudo systemctl stop stellavc-server
sudo cp /usr/local/bin/stellavc-server /usr/local/bin/stellavc-server.prev
sudo install -m 0755 /tmp/stellavc-server-new /usr/local/bin/stellavc-server
sudo systemctl start stellavc-server

# 3) 验证
stellavc-server version
sudo journalctl -u stellavc-server -n 50 --no-pager
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc status
# 客户端冒烟：fetch + run + curl

# 4) 观察 24h：handshake rejects / auth failures / downgrades / CPU
```

**回滚**：

```bash
sudo systemctl stop stellavc-server
sudo install -m 0755 /usr/local/bin/stellavc-server.prev /usr/local/bin/stellavc-server
sudo systemctl start stellavc-server
# 若新版本改过数据库 schema（当前无迁移框架，见 08），必须同时还原 DB 备份；
# 回滚 DB 会丢审计/设备变更，需记录 restore 审计并评估令牌轮换
```

**兼容窗口**：v1 无 minor 版本，破坏性变更 = 新 ALPN；服务端需同时接受旧 ALPN 的过渡期（当前实现只支持 `stellavc/1`，所以跨大版本升级必须协调客户端）。

**客户端升级**：替换二进制后重新 `fetch` 订阅（profile 格式可能扩展）；旧 profile 通常仍可读（未知字段被忽略，见 08）。

## 24. 场景 23：账号生命周期

| 事件 | 操作（全部本机/SSH 特权 CLI） |
| --- | --- |
| 入职 | `stellavcctl device create --user alice --name laptop`（默认 30 天，可 `--ttl-hours` 覆盖）→ 安全交付订阅 URL |
| 新设备 | 同上（每设备一证书，禁止共用 profile） |
| 设备丢失 | `stellavcctl device revoke --device <id>`（立即断 QUIC 会话 + h3/回退隧道 + 吊销订阅）→ 重新签发 |
| 离职 | `device list` 找到其设备逐一 `device revoke --device <id>`；`admin disable <user>`；注意 **admin disable 不会吊销设备**，须先 revoke 设备 |
| 管理员新增 | `stellavcctl admin init <user>` → 一次性 bootstrap → 绑定 Passkey/TOTP |
| 管理员禁用 | `stellavcctl admin disable <user>`（踢掉 web + VPN 会话；**不吊销设备**，设备仍可用新连接重连，需要时先 `device revoke`） |
| 忘记 TOTP | `stellavcctl auth reset-totp <user>` → 重新绑定 |
| Passkey 丢失 | `stellavcctl auth reset-passkeys <user>` → 重新注册 |
| 全部凭据丢失/疑似泄漏 | `stellavcctl auth reset-all <user>`（要求输入 `RESET`）→ `admin init` 重新引导 |
| 年度权限复核 | `admin list`、`device list`、`audit tail --limit 200` 抽查 |

验证：

```bash
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc device list
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc admin list
sudo -u stellavc stellavcctl --state-dir /var/lib/stellavc audit tail --limit 20
```

**回退**：误 revoke 设备无法恢复（证书在 DB 中标记 revoked；可 `device create` 重发）；误 disable 管理员可 `admin enable`；`auth reset-all` 不可回退，需重新引导。

## 25. 场景 24：合规与风险边界（部署前必须告知使用方）

- **不是匿名网络**：服务端必须知道客户端身份（mTLS 设备证书）与**目标地址**（代理架构必需）；服务器运营者可见元数据（02）。
- **不做流量伪装**：可被 DPI/主动探测识别；IP/端口可能被封；无 TCP 回退。
- **不承诺抗量子身份**：混合 KE 保护会话密钥；长期身份是 Ed25519，非 PQ（02 §5.4）。
- **无独立安全审计**：自测 ≠ 安全证明（06）；对外不得宣称“安全/后量子安全”。
- **日志与数据**：审计日志无限增长且无自动归档；订阅令牌在 URL 中；目标地址不在应用日志中，但服务端内存/运营者可见。
- **托管商 AUP**：VPS 服务商可能禁止 VPN/代理类流量，部署前确认条款；被封号/停机属运维风险。
- **法律**：使用与部署 VPN 的合法性依司法辖区而定；本软件不提供合规建议。
- **数据保留**：按当地法律/组织政策设定审计保留期；删除数据前先备份/记录。
- **事件响应**：预留 `stellavcctl` 本机通道与 CA 备份；证书泄漏按 §14 处理。

## 26. 命令速查与文件布局

### 26.1 命令速查（与代码一致）

```text
stellavc-server init  [--state-dir DIR] [--listen ADDR] [--server-name NAME] [--policy MODE]
                      [--subscription-base-url URL] [--public-addr HOST:PORT]
                      [--admin-origin URL] [--admin-rpid DOMAIN]
                      [--admin-listen ADDR] [--subscription-listen ADDR]
                      [--trojan-enable] [--trojan-listen ADDR] [--trojan-password PASS] [--force]
stellavc-server serve [--config FILE] [--state-dir DIR] [--debug]
stellavc-server pin   [--state-dir DIR]
stellavc-server version

stellavc-client run   --profile FILE [--socks ADDR] [--http ADDR] [--debug]
stellavc-client fetch --url URL --out FILE [--ca FILE] [--insecure]
stellavc-client version

stellavc-bridge --profile FILE [--listen ADDR] [--http ADDR] [--allow-lan] [--debug]
stellavc-bridge version

stellavcctl [--state-dir DIR] [--yes] <command>
  status
  admin init <username>            # 创建/引导管理员，输出一次性 bootstrap URL（10 分钟）
  admin list
  admin disable <username>
  admin enable <username>
  auth show <username>
  auth reset-totp <username>
  auth reset-passkeys <username>
  auth reset-all <username>        # 需输入 RESET 二次确认
  sessions revoke [username]       # 省略 username 表示全部管理员
  device create --user U --name N [--ttl-hours H]
  device list
  device revoke <device-id>
  sub rotate <device-id>
  sub revoke --device <id> | --subscription <id>
  audit verify
  audit tail [--limit N]
```

### 26.2 state 目录布局（`internal/server/paths.go`）

```text
<state_dir>/
├── master.key          # 32B hex，AES-256-GCM 静态加密密钥（0600）
├── config.yaml         # init 写出的可复现配置（0600）
├── control.sock        # 本机控制 socket（运行时，0600）
├── db/
│   └── stellavc.db     # SQLite（WAL 模式，含 -wal/-shm）
└── pki/
    ├── ca.crt / ca.key         # 部署 CA（Ed25519，10 年）
    └── server.crt / server.key # 服务端证书（1 年）+ 私钥
```

### 26.3 错误/状态码速查

| 代码 | 含义 |
| --- | --- |
| QUIC 应用错误 `0x01` | 会话被吊销 |
| `0x02` | 策略违规 |
| `0x03` | rekey（到点重建连接） |
| `0x04` | 服务端关闭（维护） |
| `0x05` | 版本不兼容 |
| `0x06` | 协议错误/握手失败 |
| `0x07` | 认证失败（未知设备/证书无效） |
| 订阅 200/404/410/429 | OK / 未知令牌 / 吊销或过期 / 限速 |
| 订阅 401/403 | 反代认证/WAF（应用本身不返回 401） |

## 27. 未实测清单（执行前请冒烟验证）

| 场景 | 状态 | 原因 |
| --- | --- | --- |
| Docker / Podman / compose 构建与运行 | **未实测** | 开发机无 Docker |
| Kubernetes 部署（UDP Service/LB/PVC） | **未实测** | 无集群 |
| Windows 服务封装（计划任务/NSSM）、Windows 服务端 | **未实测** | 未在 Windows Server 上部署 |
| arm64 / armv7 / riscv64 运行 | **未实测** | 仅交叉编译，无设备 |
| systemd user unit（Linux 客户端） | 命令与单元为通用写法，未实测 | 本机无 Linux 桌面 |
| 云厂商控制台安全组具体步骤 | **未实测** | 无云账号；仅通用描述 |
| Caddy/Nginx 自动签发与反代 | 配置按标准写法给出，未实测 | 本机无公网域名/证书 |
| CGNAT 穿透（VPS 中继/WireGuard） | **未实测** | 无 CGNAT 环境；需额外组件 |
| nftables/ufw/firewalld/SELinux/AppArmor | 命令为标准系统工具写法，未实测 | 开发机为 Windows |
| fail2ban 规则 | **未实测** | 无现成 filter；需采样日志 |
| `init --force` 灾难恢复演练 | 文档说明了风险，未实跑 | 会破坏数据 |
| 服务端证书“同 key 重签”保 pin | **未实测** | 仓库未提供该 CLI，需自写工具 |
| Nextin App 真机导入 | **未实测** | 只验证了 mihomo 内核（04 §16） |
| OpenWrt procd 启动脚本 | **未实测** | 无 OpenWrt 设备 |
| 云厂商 UDP LB / 容器 UDP 映射 | **未实测** | 无对应环境 |

## 28. 场景 25：可选 h3/MASQUE 传输（v1.1+）

适用：默认 UDP 8443 被 DPI 干扰/封锁、但允许 UDP/443 的场景。**默认不启用**，保持 `transport: quic`。

| 步骤 | 操作 |
| --- | --- |
| 1 | 服务端配置 `transport: h3`、`h3_listen: 0.0.0.0:443`；可选 `cover_dir`、`fallback_listen` + `fallback_public_addr` |
| 2 | 重启服务；`ss -lnup` 确认 UDP/443 监听；日志无报错 |
| 3 | 安全组/防火墙放行 UDP/443；启用回退时另放行 TCP `fallback_listen` 端口 |
| 4 | 客户端重新拉取订阅（profile 含 `transport`/`transport_token`/`fallback_url`） |
| 5 | `stellavc-client run`：日志应显示 `transport=h3`；封 UDP 后应显示 `transport=h3-fallback` |
| 6 | 验证：`curl --http3 https://<域名>:443/` 应返回 cover page；无令牌 CONNECT 应 401 |

注意：

- h3 用 TLS 内能力令牌认证，**强度低于默认 mTLS**；设备吊销/到期仍会强制生效（新连接拒绝、隧道关闭）；
- 回退为 **HTTP/1.1 CONNECT over TLS**，仅承载 TCP（UDP 明确失败），h3 探测失败到回退约 3 秒；
- `cover_dir` 必须是真实站点内容，不含任何产品标识；`/` 返回 `index.html`，无目录列表；
- 不承诺不可识别：CONNECT-UDP 未实现 RFC 9298 capsule context、无半关闭、无 uTLS/QUIC 参数逐项对齐；
- 排障：确认 UDP/443 真实可达、`transport: h3` 已生效、设备证书/订阅有效、客户端版本 ≥ v1.1.0。

## 29. 参考

- [07-deployment-ops.md](./07-deployment-ops.md) 基础部署/运维/备份/升级细节
- [08-limitations.md](./08-limitations.md) 未实现项与剩余风险（TUN、rekey、ACL 等）
- [04-nextin.md](./04-nextin.md) Nextin 两条桥接路径、YAML 字段与 mihomo 实测
- [02-threat-model.md](./02-threat-model.md) 元数据边界与“不是匿名网络”的说明
- [09-performance.md](./09-performance.md) 性能数据与调优依据
- systemd 执行环境加固：<https://www.freedesktop.org/software/systemd/man/systemd.exec.html>
- SQLite `VACUUM INTO`：<https://www.sqlite.org/lang_vacuum.html#vacuuminto>
- quic-go（UDP buffer/PMTUD 说明）：<https://pkg.go.dev/github.com/quic-go/quic-go>
- Caddy HTTPS：<https://caddyserver.com/docs/automatic-https>
- Nginx 反向代理：<https://nginx.org/en/docs/http/ngx_http_proxy_module.html>
