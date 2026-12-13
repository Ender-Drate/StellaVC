# 14 · 设备证书生命周期：短证书、续期与吊销（P2b-1）

> 时间：2026-12-13
> 结论先行：设备证书默认 **30 天**，在到期前 **7 天**内可用订阅令牌换取全新证书/密钥；**旧序列号立即失效**；撤销的设备/订阅在订阅与续期端点返回 **410**。客户端自动续期与 profile 持久化放在 P2b-2。

---

## 1. 背景

- 之前设备证书与订阅都按 **90 天**签发，且没有续期通道：证书泄露的暴露窗口长，轮换只能重新发设备；
- P2a 证明 ML-DSA-65 身份可用，但证书体积从 ~600 B 增到 ~5.5 KB，生命周期管理需要自动化；
- 目标：**短 TTL + 一键续期 + 明确吊销语义**，为"设备证书可频繁轮换"打基础。

## 2. 配置

| 配置 | 默认 | 范围 | 说明 |
| --- | --- | --- | --- |
| `device_cert_ttl` | 720h（30 天） | 1h..8760h | 新签发设备证书的有效期 |
| `device_renew_window` | 168h（7 天） | 1m..`device_cert_ttl` | 剩余有效期低于该值时允许续期 |

零值表示使用默认；旧 `config.yaml` 不需要修改。

## 3. 续期协议

```
POST /api/v1/renew/<deviceID>
X-Renew-Handle: <profile.renew_handle>
```

续期**不使用订阅令牌**：profile 里携带一个由 master key 派生的能力句柄（`HMAC-SHA256(master, "renew" | deviceID | certSerial)`），只能用于该设备续期，且随证书序列号变化自动轮换。这样 profile 不再包含长期订阅令牌（e2e 的 "token 不得出现在响应体" 约束保持成立）。

| 步骤 | 规则 | 失败响应 |
| --- | --- | --- |
| 方法 | 仅 POST | 405 |
| 设备 | 存在于 DB 且未吊销 | 404 / 410 |
| 能力句柄 | `X-Renew-Handle` 恒定时间比较当前 `deviceID+serial` 派生值 | 401 |
| 订阅 | 该设备存在未撤销、未过期的订阅 | 410 |
| 到期窗口 | `now + device_renew_window >= device.ExpiresAt` | 409 |
| 限速 | 6 次/分钟/IP | 429 + `Retry-After` |
| 签发 | 沿用原 Subject CN，新密钥 + 新证书，TTL=`device_cert_ttl` | 500 |
| 持久化 | 原子替换 `devices.serial / cert_pem / key_enc / expires_at` | 500 |
| 审计 | `device.renew`（设备 ID、新序列号前缀、到期时间） | — |

成功响应：`application/json` 的完整客户端 profile，含**新**证书/私钥、`pin`、CA、轮换后的 `renew_url` 与 `renew_handle`，`Cache-Control: no-store`。旧句柄随旧序列号一起失效。

## 4. 实测（本机单元测试，Windows 11 / Go 1.27.5）

| 指标 | 值 |
| --- | --- |
| 续期处理耗时（含 Ed25519 生成/X.509 签发/DB 更新） | 3.0–4.7 ms（3 次采样） |
| 响应 body | 1 927 B |
| 续期后 `renew_handle` | 已轮换（旧句柄不再有效）✅ |
| 旧证书 `authenticate` | 失败（`unknown device certificate`）✅ |
| 新证书 `authenticate` | 成功 ✅ |
| 无订阅 / 设备吊销 | 410 ✅ |
| 错误/缺失句柄 | 401 ✅ |
| 限速 | 第 7 次续期 429 ✅ |
| 未到期续期 | 409 ✅ |
| 订阅响应体不含订阅令牌 | e2e `TestSubscriptionTokenNotInResponseOrLogs` 通过 ✅ |

复现：

```
go test ./internal/server -run 'TestCertificateRenewal' -v -count=3
go test ./internal/store  -run TestRenewDeviceCert -v
```

## 5. 安全性质与边界

1. **旧证书立即失效**：认证按证书序列号查 DB，续期替换后旧序列号查不到，下一次握手即被拒绝。
2. **已建立的会话不会被强制断开**（设计取舍：避免续期导致闪断）；连接自然结束后，重连必须使用新证书。
3. **服务端持有设备私钥**（与现有签发模型一致）；profile 泄露者可在到期窗口内用能力句柄续期，句柄随证书轮换自动失效。缓解：订阅/设备撤销（410）、限速、审计、把窗口设小。
4. **续期不延长订阅**：订阅到期时间不变；订阅过期后端点返回 410，必须重新签发设备/订阅。
5. **吊销 ≠ 续期**：吊销设备后订阅与续期都返回 410；续期只换证书，不解除吊销。
6. **时钟**：判定依赖服务端时钟；客户端自动续期（P2b-2）应留出重试余量。
7. **没有面向客户端的 CRL/OCSP**：吊销是服务端判定，客户端通过 410/握手失败感知。

## 6. 运维建议

- 默认 30 天 / 7 天窗口适合大多数部署；高安全场景可用 7 天 / 1 天，但要监控续期频率与失败率；
- 告警：`device.renew` 数量异常、409 激增（客户端过早续期）、410 激增（吊销或订阅过期）；
- 升级/迁移：`state/` 中设备记录被原地更新，升级只换二进制、不要 `init`；
- 审计链会记录 `device.renew`，`audit verify` 应保持通过。

## 7. 客户端自动续期（P2b-2，已实现）

- `stellavc-client run` 启动时解析 profile 内证书：若带 `renew_url`/`renew_handle` 且剩余寿命 ≤ 总寿命一半（`Profile.NeedsRenewal`），自动 `POST renew_url`（`X-Renew-Handle`）；
- 成功后把新 profile（新证书/私钥/句柄）用临时文件 + rename **原子写回**原路径（0600），并用新证书建立会话；
- 响应必须保持服务端身份不变（`server`/`server_name`/`pin`/`ca_pem`/`policy`），否则整个响应被拒绝——防止被篡改的续期端点替换服务器；
- 失败处理：`409` 视为未到期（debug 日志）；其它错误记 warning 并继续用当前证书；证书到期后连接会**明确失败**，不静默降级；
- `--no-renew` 可关闭自动续期；
- 实测（本机 httptest + Ed25519）：续期往返 **5.6–13.4 ms**，写回后的 profile 文件 **1 970 B**，续期后新证书 QUIC 握手成功、旧证书立即失败（`TestCertificateAutoRenew`）。

限制：目前只**在启动时**尝试一次；长驻进程若证书在运行期间到期，需要重启客户端来触发续期（后续可加定时器 + 客户端热重载）。

## 8. 与 ML-DSA 的关系

- 续期路径与身份算法无关；启用 ML-DSA-65 后每次续期响应约 +5 KB（证书 5.5 KB 级别），30 天一次可忽略，1 天级 TTL 需评估移动网络流量与握手体积。

## 9. 未做（后续）

- 常驻进程运行期续期（目前仅启动时尝试一次，无定时器/热重载）；
- 密钥持有证明（客户端生成密钥 + CSR，服务端不持私钥）；
- 续期后强制断开旧会话；
- 面向客户端的 CRL/OCSP；
- ML-DSA 身份配置开关（P2a 已提供底层 API，未接配置/CLI）。

## 10. 吊销与到期的在线强制执行（v1.1.x 起）

两条数据传输通道都按"设备证书"执行访问控制，行为如下：

| 场景 | 默认 QUIC + mTLS | h3 / HTTPS CONNECT 回退 |
| --- | --- | --- |
| 新连接：证书已吊销 | 握手期拒绝（`authenticate` 查 DB） | 每次 `CONNECT` 认证拒绝（401） |
| 新连接：证书已过期 | 握手期拒绝（`dev.Expired`） | 每次 `CONNECT` 认证拒绝（401） |
| 已建立的连接：设备被吊销 | `RevokeSessionsForDevice` 关闭会话 | 已登记的隧道被关闭（新隧道 401） |
| 已建立的连接：证书到期 | 会话建立时按 `dev.ExpiresAt` 设定时器，到期关闭 | 隧道登记时按 `dev.ExpiresAt` 设定时器，到期关闭 |
| 证书仍在有效期 | 正常握手/转发 | 正常握手/转发 |
| 订阅已过期 | 不检查（设备证书即授权） | 拒绝（h3 额外要求存在有效订阅） |

实现要点：

- QUIC：`handleConn` 在 `authenticate` 已校验吊销/过期的基础上，注册会话后按 `dev.ExpiresAt` 启动定时器，到期 `Close(AppErrAuth)`；
- h3/回退：`h3Authorize` 增加 `dev.Expired(now)` 检查；服务端维护每个设备的隧道登记表（`registerH3Tunnel`），吊销时由 `RevokeSessionsForDevice` 一并关闭，到期由定时器关闭；
- 所有关闭均为服务端主动断开，不影响其他设备。

回归测试：`TestH3ExpiredDeviceRejected`、`TestH3TunnelClosedOnRevoke`、`TestH3TunnelClosedOnExpiry`、`TestFallbackExpiredRejected`、`TestFallbackTunnelClosedOnRevoke`、`TestDeviceExpiryRejectsQUIC`。