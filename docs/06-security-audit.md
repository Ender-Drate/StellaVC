# 安全自测与独立审计清单

> 本文给出**可执行**的安全验证命令与流程。先明确边界：
>
> **自测 ≠ 安全证明。** 仓库内的单元测试、fuzz、race、漏洞扫描只能发现已知类别的问题；它们不能证明密码学实现正确、不能证明协议无逻辑漏洞、不能替代独立第三方审计。对外发布前必须完成 §10 的独立审计。
>
> 关联文档：[02-threat-model.md](./02-threat-model.md)（威胁与保证）、[03-protocol-spec.md](./03-protocol-spec.md)（协议）、[08-limitations.md](./08-limitations.md)（已知缺口）。

## 1. 验证环境

### 1.1 开发机（Windows 11，本项目实测环境）

```powershell
# 本项目使用 go.dev 官方 zip 解压的 go 工具链（非系统安装）
$env:PATH = 'D:\dsh_Workspaces\New-VPN-Protocol\.tools\goroot\go\bin;' + $env:PATH
$env:CGO_ENABLED = '0'          # modernc.org/sqlite 为纯 Go，无需 CGO
go version                      # 期望 go1.27.5 windows/amd64
go env GOOS GOARCH
```

### 1.2 CI / 生产构建（Linux）

```bash
export CGO_ENABLED=0
go version
go env GOOS GOARCH
# 交叉编译示例
GOOS=linux GOARCH=amd64 go build -trimpath -o /tmp/stellavc-server ./cmd/stellavc-server
```

> 注意：所有命令在仓库根目录（`go.mod` 所在目录）执行；`./...` 覆盖全部包，但排除 `.tools/`（不在模块内）。

## 2. 静态检查

```bash
# 1) 官方 vet（必须 0 告警）
go vet ./...

# 2) 编译所有包与测试（必须成功）
go build ./...
go test -run '^$' ./...          # 只编译测试，不运行

# 3) 格式检查（必须无输出）
gofmt -l .
# 或已验证的现代写法：go fmt ./... 后 git diff --exit-code

# 4) 依赖清单与许可（人工审查）
go list -m all
go mod verify
go mod graph | head
```

可选的增强检查（CI）：

```bash
# staticcheck（若允许安装；不在 go.mod 依赖内）
go install honnef.co/go/tools/cmd/staticcheck@latest
staticcheck ./...

# 检查硬编码秘密/危险调用（示例规则，按需扩展）
grep -rnE '(AKIA[0-9A-Z]{16}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY)' --include='*.go' --include='*.yaml' .
grep -rn 'InsecureSkipVerify' --include='*.go' .   # 期望无结果
grep -rn 'Allow0RTT' --include='*.go' .            # 期望无 true
```

## 3. 依赖漏洞扫描

```bash
# Go 官方漏洞数据库（必须安装 go 1.18+ 自带的 govulncheck）
go install golang.org/x/vuln/cmd/govulncheck@latest
# 或直接：
$env:PATH + $(go env GOPATH)/bin ; govulncheck ./...

# 期望：No vulnerabilities found；若有，按 §12 流程处置
```

补充：

```bash
# 只读地检查关键依赖版本
go list -m -u all
# quic-go / crypto/tls / modernc.org/sqlite / go-webauthn / pquerna/otp 需保持安全更新
```

**注意：** `go.mod` 当前把直接依赖标为 `// indirect` 是 `go mod tidy` 的整理结果，不影响漏洞扫描；禁止为“好看”而手工编辑 `go.mod`（本项目约定：不运行 `go mod tidy`，依赖变更由主 agent 统一处理）。

## 4. 单元测试与竞态检测

```bash
# 1) 全量测试
go test ./...

# 2) 竞态检测（必须全绿；-race 需要 CGO？——不需要，纯 Go race runtime 在 GOOS/GOARCH 支持时可用）
go test -race -count=1 ./...

# 3) 关键包重复运行，暴露偶发问题
go test -race -count=20 ./internal/wire/... ./internal/store/... ./internal/server/...

# 4) 覆盖率（仅参考，覆盖率≠安全性）
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | tail -1
go tool cover -html=coverage.out -o coverage.html
```

验收门槛（建议，写进发布检查表）：

| 包 | 要求 |
| --- | --- |
| `internal/wire` | 行覆盖 ≥ 85%，解码路径必须覆盖短读/超长/非法地址/非 0 填充（已有 `wire_test.go`） |
| `internal/store` | 覆盖密码哈希校验、TOTP step 重放、审计链篡改检测 |
| `internal/svccrypto` | 覆盖 SPKI 固定、混合组策略、DowngradeError |
| `internal/server`/`internal/client` | 覆盖握手失败分类、rekey、吊销（e2e 已覆盖主要路径） |
| `internal/sub` | 覆盖令牌不落盘/不打印（已有 `clash_test.go`） |
| `internal/admin` | 覆盖 CSRF、Cookie 属性、UV、限速、锁定、会话过期（已有 auth/webauthn/bootstrap/console 测试） |
| `internal/compat` | 覆盖 Trojan 头/凭据/限速/UDP（已有 compat 测试） |

### 4.1 性能基准（非安全，但用于发现资源耗尽）

```powershell
# Windows（本项目实测环境）
pwsh -File bench/run.ps1 -BenchTime 1s
# 或直接跑 go benchmark
go test ./test/perf/ -run xxx -bench . -benchtime 1s -count 1
```

基准覆盖：TLS 握手延迟/字节数、隧道吞吐、小包、UDP datagram（`bench/run.ps1` 输出到 `bench/results/perf-<timestamp>.txt`）。
已产出结果（`bench/results/perf-latest.txt`，Windows/loopback）：TLS 握手 hybrid≈0.87ms/3935B，classical≈1.44ms/1797B；隧道吞吐 MTU1280≈167MB/s、MTU1452≈154MB/s（`wire-pct-of-payload`≈102.8%）；小包≈7927 往返/s；UDP DATAGRAM≈3.02MB/s。
安全视角关注：握手 CPU/内存放大、UDP 帧大小上限、并发流下的内存增长；结果不作为“性能达标”承诺。

## 5. Fuzz 测试

对**所有解析不可信输入的 wire 层**做 fuzz；目标函数应保证“任意输入不 panic、不越界、不无限循环”。

```bash
# 列出仓库内的 fuzz 目标（若尚未定义，见下方要求）
grep -rn 'func Fuzz' --include='*_test.go' .
```

要求至少覆盖以下目标（若仓库暂无对应用例，属于**测试缺口**，必须在发布前补齐或明确接受）：

| Fuzz 目标 | 输入 | 断言 |
| --- | --- | --- |
| `FuzzDecodeHello` | 任意字节 | 不 panic；错误可控；pad_len 校验 |
| `FuzzDecodeHelloAck` | 任意字节 | 不 panic；填充校验 |
| `FuzzReadAddr` | 任意字节 | 不 panic；不越界读 |
| `FuzzReadFrame` | 任意字节 | 长度上限、短读处理 |
| `FuzzDecodeOpen` / `FuzzDecodeOpenReply` | 任意字节 | cmd/地址校验、尾随字节拒绝 |
| `FuzzReadDatagram` | 任意字节 | 截断、坏地址、非 0 填充 |
| `FuzzDecodeReadDatagram` | 任意字节 | 尾部长度/填充 |
| `FuzzEncodeDecodeRoundTrip` | 合法结构 | 编码后解码等价 |

运行示例（每目标建议 ≥ 60s，CI 用 `-fuzztime=30s`）：

```bash
go test -run '^$' -fuzz '^FuzzDecodeHello$' -fuzztime=60s ./internal/wire/
go test -run '^$' -fuzz '^FuzzReadDatagram$' -fuzztime=60s ./internal/wire/
go test -run '^$' -fuzz '^FuzzReadAddr$' -fuzztime=60s ./internal/wire/
# 崩溃时 go test 会写出 testdata/fuzz/<目标>/<hash>，提交该 crasher 作为回归用例
```

**仓库现状（实现核对）**：`internal/wire/wire_test.go` 已提供 3 个 fuzz 目标：`FuzzReadDatagram`、`FuzzDecodeHello`、`FuzzReadAddr`；10s 实测约 780 万次执行、无崩溃（主 agent 报告）。下表中其余目标**尚未实现**，发布前需补齐或由审计方确认风险可接受：

| 已实现 | 待补 |
| --- | --- |
| `FuzzDecodeHello`（magic/版本/policy/caps/填充校验） | `FuzzDecodeHelloAck` |
| `FuzzReadAddr`（atyp/长度/越界） | `FuzzReadFrame` |
| `FuzzReadDatagram`（截断/坏地址/非零填充） | `FuzzDecodeOpen`/`FuzzDecodeOpenReply` |

## 6. 密码学与 TLS 组协商验证

### 6.1 确认默认策略与混合组

```bash
# 查看默认配置（源码级）
grep -n 'Policy\|CurvePreferences\|X25519MLKEM768\|SessionTicketsDisabled' internal/svccrypto/policy.go internal/svccrypto/pki.go
# 期望：Required 只给 X25519MLKEM768；Preferred 先混合后经典；SessionTicketsDisabled=true
```

服务端启动日志应输出策略；连接后 `Stats()`/日志中的 `group=` 与 `hybrid=` 字段应显示混合组（如 `X25519MLKEM768`，Go 常量 4588）。

### 6.2 降级攻击复现（必须失败/可见）

**复现 A：禁用 ML-KEM 的客户端连 `hybrid-required` 服务端，必须握手失败。**

```powershell
# 1) 服务端配置 minimum policy（示例 server.yaml）
#    policy: hybrid-required
# 2) 客户端使用 GODEBUG 关闭 ML-KEM（仅测试！）
$env:GODEBUG = 'tlsmlkem=0'
go run ./cmd/stellavc-client --config .\client.yaml
# 期望：TLS 握手失败；服务端日志 handshake_failed；metrics.HandshakeRejects 增加
# 反向确认：不带 GODEBUG 时同一配置可连通

# 3) 检查服务端指标（若启用 metrics_listen）
curl -s http://127.0.0.1:9090/metrics | grep -E 'stellavc_(handshake|downgrade)'
```

**复现 B：`hybrid-preferred` 下降级可见。**

```powershell
# 服务端 policy: hybrid-preferred；客户端 GODEBUG=tlsmlkem=0
# 期望（按设计）：连接成功但服务端记录 downgrade 告警/审计；
# 若实现拒绝握手，则记录为“偏好策略实际等同 required”，见 08-limitations.md（需最终代码核对）
```

**复现 C：中间人改写 ClientHello 删除混合组。**

```bash
# 在受控环境中用代理/脚本修改 ClientHello 的 supported_groups，删除 0x11EC
# 期望：hybrid-required 服务端拒绝；preferred 服务端记录降级事件
# 该测试需要 TLS 中间人工具（如 mitmproxy + 自定义脚本），仅限隔离测试网
```

### 6.3 固定值与证书校验

```bash
# 用错误 pin 的 profile 连接，必须拒绝
# 1) 修改 client.yaml 的 pin 一位
# 2) 期望：VerifyConnection 返回 pin mismatch；客户端退出
# 3) 用正确 pin 连接成功

# 证书过期/吊销设备：吊销设备后重连，必须失败（应用错误码 0x07 auth / 0x01 revoked）
```

### 6.4 0-RTT 与重放

```bash
# 代码层确认
grep -n 'Allow0RTT' internal/server/server.go     # 期望 Allow0RTT: false
grep -n 'SessionTicketsDisabled' internal/svccrypto/pki.go  # 期望 true
```

抓包复现（tcpdump）：重放同一 QUIC 包，服务端应丢弃；重放整个连接握手应因包号/密钥不同而失败。

## 7. 协议攻击用例（集成测试，仓库已实现部分）

现有端到端用例（`test/e2e/`，实现核对）：

| 文件 | 用例 | 覆盖点 |
| --- | --- | --- |
| `e2e_test.go` | `TestHybridTCPProxy` | 混合组 + TCP 代理 + `HybridHandshakes` 指标 |
| `e2e_test.go` | `TestHybridUDPProxy` | QUIC DATAGRAM UDP 往返 |
| `e2e_test.go` | `TestWrongPinRejected` | SPKI 固定值错误 → 连接失败 |
| `e2e_test.go` | `TestRevokedDeviceRejected` | 吊销设备 → TLS 拒绝 |
| `e2e_test.go` | `TestServerRevokesLiveSession` | 已建立会话被 `0x01 revoked` 关闭 |
| `e2e_test.go` | `TestManyConcurrentStreams` | 50 并发流 |
| `e2e_test.go` | `TestTokenHashNeverStoredPlain` | 令牌只存哈希、前缀不泄露 |
| `policy_test.go` | `TestHybridDowngradeGuard` | 设备曾用混合组后禁止静默降级；管理员授权后允许并计数 |
| `policy_test.go` | `TestHybridRequiredRejectsClassicalPeer` | required 下经典组失败 |
| `policy_test.go` | `TestClassicalOnlyModeStillWorks` | 显式兼容模式可用且可审计 |
| `policy_test.go` | `TestSubscriptionEndpoint` | 订阅 YAML、`no-store`、吊销后 410 |
| `policy_test.go` | `TestSubscriptionTokenNotInResponseOrLogs` | profile 不回显订阅令牌 |
| `policy_test.go` | `TestDeviceCertRejectedAfterExpiry` | 未知 CA 签发的客户端证书被拒 |
| `tamper_test.go` | `TestTamperedPacketsAreRejected` | 中间人篡改 QUIC 包 → 隧道不可用 |
| `tamper_test.go` | `TestReplayedPacketsDoNotBreakSession` | 重复/重放 QUIC 包被丢弃，会话继续 |
| `udp_fallback_test.go` | `TestUDPStreamFallback` | 无 DATAGRAM 时 UDP 流式回退 |

此外：`internal/admin/*_test.go`（auth/webauthn/bootstrap/console/admin）、`internal/compat/*_test.go`（trojan/server/limits）、`internal/wire/wire_test.go`、`internal/sub/clash_test.go` 均有单测。

运行：

```bash
go test -v ./test/e2e/
go test -v -run 'TestHybridDowngradeGuard|TestHybridRequiredRejectsClassicalPeer' ./test/e2e/
go test -race -count=1 ./test/e2e/
```

**尚未自动化**（需人工/新增测试覆盖，属于发布前缺口）：

| 用例 | 操作 | 通过标准 |
| --- | --- | --- |
| 未认证连接 | 不提供客户端证书 | TLS 失败；服务端 `AuthFailures` 增加 |
| 篡改 HELLO | 改 magic/version/policy/caps | 连接被 `0x06 protocol` 关闭，无 ACK |
| 超长控制帧 | length=4097 | 连接关闭 |
| 未知控制帧 | type=0x7F | 连接关闭 |
| 非法地址 | atyp=2 / 域名长度 0 | `OPEN_REPLY(status=2)` |
| UDP 超限 | 帧 > 1200 | 丢弃并计数，不崩溃 |
| UDP 关联换目标 | 同 assoc_id 不同地址 | 该帧丢弃（target mismatch） |
| 重放数据报 | 重放抓到 QUIC 包 | 传输层丢弃 |
| rekey 到期 | `rekey_after=60s` | 连接被 `0x03` 关闭，下一次请求重连成功 |
| 版本不匹配 | HELLO version=2 | 连接被 `0x06` 关闭 |
| 并发流超限 | 超过 `max_streams` | 新流被拒绝，已有流不受影响 |
| 0-RTT 尝试 | 客户端尝试 0-RTT | 服务端不接受（`Used0RTT` 检查） |

## 8. 管理面安全测试

```bash
# 1) Cookie 属性（浏览器 DevTools 或 curl -v 检查 Set-Cookie）
curl -kv https://admin.example.com/auth/password/begin 2>&1 | grep -i set-cookie
# 期望：HttpOnly; Secure; SameSite=Strict; Path=/；无 Domain

# 2) CSRF：不带 X-CSRF-Token 的 POST 必须 403
curl -kv -X POST https://admin.example.com/devices/revoke -d 'id=x' | grep -E '403|Forbidden'
# 期望：403，且审计 security.csrf.reject

# 3) 登录限速：连续失败 6 次
for i in $(seq 1 6); do curl -s -o /dev/null -w '%{http_code}\n' -X POST https://admin.example.com/auth/password/begin -d 'username=a&password=bad'; done
# 期望：前 5 次 401，之后 429；审计 auth.rate_limited

# 4) TOTP 重放：同一验证码使用两次，第二次必须失败
# 5) Passkey UV：用不支持 UV 的认证器注册/登录，必须失败（UserVerification=Required）
# 6) 计数器回退：伪造 sign_count 小于已存的断言，必须失败
# 7) 审计链：
stellavcctl audit verify        # 期望 OK
# 手工篡改测试（仅测试库副本）：UPDATE audit SET detail='x' WHERE seq=2;
# 再次 verify，期望 "audit chain broken at seq 2"

# 8) 会话超时：空闲 30 分钟后请求必须 401；绝对 12 小时后必须重新登录
# 9) 登出：/logout 后旧 Cookie 必须失效
```

## 9. 部署面检查（生产）

```bash
# 服务端权限/加固
systemctl cat stellavc-server
systemd-analyze security stellavc-server.service        # 目标 exposure 低
ls -ld /var/lib/stellavc /var/lib/stellavc/pki /var/lib/stellavc/db
# 期望：0700 目录；master.key/server.key 0600；属主 stellavc:stellavc
ss -lntup | grep -E 'stellavc|:8443|:8081|:8444'        # 确认 admin 仅 127.0.0.1
# 数据面必须 UDP；确认防火墙放行
nft list ruleset | grep -E '8443|stellavc' || iptables -S | grep 8443
```

## 10. 独立第三方审计（发布前置条件）

**结论：自测通过不代表可以对外宣称“安全”。发布前必须完成独立审计。**

### 10.1 审计范围（建议）

1. **威胁模型评审**：02-threat-model.md 的保证/非保证是否与现实一致；是否存在被夸大的安全声明。
2. **协议设计评审**：03-protocol-spec.md 的帧格式、状态机、错误处理、版本协商、填充、rekey、防重放；特别是“fail-closed”是否在所有路径成立。
3. **密码学评审**：TLS 1.3/QUIC 配置、混合组策略、证书固定、CA 校验、密钥卫生；确认无自研密码学。
4. **代码审计**：Go 代码（尤其 `internal/wire`、`internal/server`、`internal/client`、`internal/admin`、`internal/svccrypto`）；内存安全/竞态/资源耗尽；SQL 注入；XSS/CSRF。
5. **渗透测试**：协议级模糊测试、重放/降级/中间人、管理后台认证绕过、限速绕过、会话固定。
6. **运维审计**：systemd 加固、文件权限、备份加密、日志脱敏、审计链。

### 10.2 交付物要求

| 交付物 | 内容 |
| --- | --- |
| 审计报告 | 发现分级（Critical/High/Medium/Low）、复现步骤、影响、修复建议 |
| 修复验证报告 | 每条发现的状态（已修复/接受风险/误报）与复核证据 |
| 残余风险声明 | 审计后仍接受的风险清单（与 08-limitations.md 对齐） |
| 公开声明 | 只允许使用“已通过 X 机构审计（范围/日期）”表述；禁止“绝对安全/后量子安全”等夸大 |

### 10.3 时间线与门槛

```
代码冻结 → 自测（§2–§9 全绿）→ 独立审计（2–4 周）→ 修复 → 复核 → 发布
                                              │
                                              └─ Critical/High 未清零：不得发布
```

**明确禁止的宣传：** “军事级加密”“绝对安全”“完全匿名”“后量子安全 VPN”。
允许的表述：“TLS 1.3 + 混合后量子密钥交换（经典与 PQ 任一安全即会话安全）”“长期身份认证为 Ed25519，暂不抗量子”“不是匿名网络”。

## 11. 手工检查清单（发布前逐项打勾）

- [ ] `go vet ./...` 0 告警
- [ ] `go test ./...` 全绿；`go test -race` 全绿
- [ ] `govulncheck ./...` 无已知漏洞（或有处置记录）
- [ ] fuzz 目标齐全且各运行 ≥ 60s 无崩溃
- [ ] 无 `InsecureSkipVerify`、无 `Allow0RTT: true`、无自研 AEAD/HKDF
- [ ] 默认策略为 `hybrid-required`（或明确记录为 preferred 的理由）
- [ ] 0-RTT 与 TLS 会话票据关闭
- [ ] 证书固定值在订阅/部署文档中有带外核验步骤
- [ ] 管理后台仅环回/内部网络；Cookie 属性齐全；CSRF 生效
- [ ] 登录限速/锁定实测生效
- [ ] 审计链校验通过；敏感事件均已记录
- [ ] 日志脱敏抽查（令牌/密钥/内容不出现在日志）
- [ ] 备份/恢复演练通过（07-deployment-ops.md §6）
- [ ] 08-limitations.md 与实现一致，未实现项未被宣传
- [ ] 独立审计完成，Critical/High 已清零

## 12. 漏洞响应流程

1. **报告**：安全邮箱/私有 issue（不在公开 issue 讨论可利用细节）。
2. **确认**：48h 内确认收到；评估严重性（CVSS + 影响面）。
3. **修复**：Critical/High 优先；提供缓解措施（配置/临时禁用）。
4. **披露**：修复发布后协调披露；给用户升级窗口。
5. **记录**：审计日志/发布说明中记录（不泄露利用细节）。
6. **根因**：更新威胁模型/测试用例/本文清单，防止回归。

## 13. 参考

- Go 漏洞数据库 — https://vuln.go.dev/
- govulncheck — https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
- Go fuzzing — https://go.dev/doc/fuzz/
- Go race detector — https://go.dev/doc/articles/race_detector
- OWASP ASVS — https://owasp.org/www-project-application-security-verification-standard/
- quic-go — https://pkg.go.dev/github.com/quic-go/quic-go
- RFC 8446 TLS 1.3 — https://www.rfc-editor.org/rfc/rfc8446

## 13. 版本范围说明（v1.1+）

- 本文的审计方法、自测清单与独立审计要求以 v1.0.x 的默认传输（QUIC + mTLS）与管理工作台为基线；
- v1.1 新增的可选 h3/MASQUE 传输（`transport: h3`）、HTTPS CONNECT 回退、设备证书续期端点属于**增量代码**，目前只有仓库内单测/e2e 与实测（见 14、15），**尚未纳入独立第三方审计范围**；
- 设备吊销/到期在两条传输上的强制执行（v1.1.1）有回归测试（`TestH3ExpiredDeviceRejected`、`TestH3TunnelClosedOnRevoke`、`TestDeviceExpiryRejectsQUIC` 等），但同样不替代独立审计。