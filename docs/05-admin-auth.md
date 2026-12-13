# 管理后台认证与审计设计

> 范围：管理后台（`internal/admin`）的登录、会话、CSRF、Cookie、限速、审计，以及 SSH/本机 CLI（`stellavcctl` + `internal/control`）的重置流程。
>
> 事实依据：`internal/store`（schema、Argon2id、TOTP、会话、审计哈希链）、`internal/server/config.go`（`admin_rpid`/`admin_origin`）、`github.com/go-webauthn/webauthn v0.18.2`、`github.com/pquerna/otp v1.5.0`。凡标注“实现核对”的条目，在写本文时已对照源码；最终以仓库代码为准，并在 08-limitations.md 记录未实现部分。
>
> 安全定位：管理后台是**最高权限入口**（可签发/吊销设备、轮换订阅、读取审计）。因此默认只绑环回（`admin_listen: 127.0.0.1:8081`），前端必须经 TLS 反代；**禁止**直接暴露公网。

## 0. 设计原则（先于机制）

1. **禁止单因素**：任何管理操作都必须经过“Passkey”或“口令 + TOTP”两条路径之一；不存在仅口令登录。
2. **默认拒绝**：未认证一律 401；认证后按角色/权限检查；未知路由 404（不泄露内部结构）。
3. **秘密不落前端、不进日志**：私钥、TOTP 种子、会话令牌、CSRF 令牌明文只在内存与 Cookie 中；日志只记前缀/哈希。
4. **可追溯**：所有认证事件与管理操作写审计日志（哈希链防篡改）。
5. **fail-closed**：WebAuthn 校验失败、CSRF 失败、限速命中、数据库错误 → 拒绝，不放行。
6. **最小暴露**：管理会话 Cookie `HttpOnly + Secure + SameSite=Strict`；管理面不提供跨域能力。

## 1. 认证方式总览

| 路径 | 第一因素 | 第二因素 | 适用场景 | 强度 |
| --- | --- | --- | --- | --- |
| A. Passkey（WebAuthn） | Passkey 私钥（设备内置/安全密钥） | UV（用户验证，必须） | 日常管理、推荐默认 | 高（抗钓鱼） |
| B. 口令 + TOTP | 口令（Argon2id 哈希） | TOTP（6 位，30s 步长） | Passkey 丢失/新设备首次绑定前的过渡 | 中高（可被钓鱼/中间人，依赖 TLS） |

两条路径成功后都创建**同一种服务端会话**（`admin_sessions`），差异记录在 `auth_method` 字段（`passkey` / `password+totp`），审计中可区分。

### 1.1 Passkey 登录（路径 A）

```
浏览器                        管理后台 (internal/admin)                WebAuthn 库 / 存储
  │ GET /login                    │                                        │
  │◀── 登录页（无秘密）            │                                        │
  │ POST /auth/passkey/begin      │                                        │
  │   {username?}                 │                                        │
  │──────────────────────────────▶│ 生成 challenge（32B 随机，一次性）       │
  │                               │ 保存 challenge（服务端会话/短 TTL）      │
  │◀── PublicKeyCredentialRequestOptions（challenge, rpId, allowCredentials, userVerification=required）
  │ 浏览器调用平台 authenticator   │                                        │
  │ （Touch ID / Windows Hello / 安全密钥；UV 必须完成）                     │
  │ POST /auth/passkey/finish     │                                        │
  │   {credential assertion}      │                                        │
  │──────────────────────────────▶│ 校验：challenge 匹配且未用过              │
  │                               │ 校验：origin == admin_origin             │
  │                               │ 校验：RP ID hash == SHA-256(admin_rpid)  │
  │                               │ 校验：type=webauthn.get、UV flag=1       │
  │                               │ 校验：签名（credential public key）       │
  │                               │ 校验：sign_count 单调（防克隆）           │
  │                               │ 查用户/凭据、写审计 auth.passkey.login    │
  │                               │ 创建会话（token + csrf）                  │
  │◀── Set-Cookie: stellavc_admin=…; HttpOnly; Secure; SameSite=Strict; Path=/
  │     302 → /dashboard          │                                        │
```

校验清单（缺一不可，任一失败 → 401 + 审计 `auth.passkey.fail`）：

| 校验项 | 规则（实现核对） |
| --- | --- |
| Challenge | `BeginDiscoverableLogin` 生成 SessionData，存**内存** challenge store，随机 id 放 `stellavc_wa` Cookie；**一次性消费**、TTL **5 分钟**；cookie 缺失/过期/已用 → 401 |
| RP ID | 必须等于配置的 `admin_rpid`（**域名，不允许 IP**）；origin 主机必须是 RP ID 或其子域（`admin/config.go`） |
| Origin | 必须精确等于配置的 `admin_origin`/`rp_origin`（scheme+host+port，不含 path/query/fragment） |
| Type | `webauthn.get`（只允许断言，非注册） |
| UV | `UserVerification: VerificationRequired` + 断言时 UV 标志必须为 true |
| Resident Key | 注册强制 `ResidentKeyRequirementRequired`（支持无用户名 Passkey 登录） |
| Attestation | `PreferNoAttestation`（默认不要求硬件证明；企业可改） |
| 签名 | 用该凭据公钥验证（go-webauthn 完成，禁止自实现） |
| 凭据 ID | 必须存在于 `webauthn_credentials` 且属于解析出的用户 |
| 计数器 | `sign_count` 回退（`CloneWarning`）→ **fail-closed** 拒绝，审计 `security.passkey.clone_warning` |
| 用户状态 | `users.disabled=1` → 拒绝（`userByHandle` 检查） |
| 限速 | begin/finish 都按 IP 走 limiter；超限 429 + `Retry-After` |

凭据登记（注册）流程额外要求：已登录管理员会话（路径 A/B 均可）+ 重新验证（re-auth），并校验 `attestation`（默认 `none`，不强制硬件证明；企业可配 `direct`）。`aaguid/transports/backup_eligible/backup_state` 一并入库，便于识别同步型 Passkey（iCloud/Google 密码管理器）与硬件密钥。

### 1.2 口令 + TOTP 登录（路径 B）

```
POST /auth/password  {username, password}
   ├─ 恒定时间比较 Argon2id；未知用户也执行一次 dummy 哈希（防用户名枚举计时，admin.New 预生成）
   ├─ 失败：审计 auth.password.fail + 限速计数；返回统一错误「用户名或密码错误」
   └─ 成功且 totp_enabled=1 → 签发 **pre-auth Cookie**（stellavc_pre，HMAC-SHA256 签名，5 分钟）：
        payload = {用户ID, 过期时间}；不创建会话、不是登录完成
POST /auth/totp  {code}（必须携带 stellavc_pre）
   ├─ 校验 TOTP：RFC 6238，HMAC-SHA1，6 位，30s 步长，±1 步漂移
   ├─ 防重放：totp_used_step，同一 step 只能使用一次（store.MarkTOTPStep）
   ├─ 失败：审计 auth.totp.fail + 限速；连续失败锁定（指数退避）
   └─ 成功：创建会话（auth_method="password+totp"），删除旧会话（防会话固定），审计 auth.login
```

关键约束（`internal/admin/session.go`，实现核对）：

- 口令**单独不能创建会话**；TOTP 不能脱离前置口令检查使用。
- pre-auth Cookie：`HttpOnly; Secure(HTTPS); SameSite=Strict`，5 分钟过期；签名密钥为进程内随机 32 字节（重启即失效，需重新登录）。
- 登录成功时 `createSession` 先 `DeleteSessionsForUser`，再签发新 token/CSRF（会话固定防护）。

口令存储（`store.HashPassword`，实现核对）：

| 参数 | 值 | 说明 |
| --- | --- | --- |
| 算法 | Argon2id（RFC 9106） | PHC 字符串 `$argon2id$v=19$m=65536,t=3,p=4$salt$hash` |
| 内存 | 64 MiB（65536 KiB） | 交互式登录推荐档 |
| 迭代 | 3 次 | — |
| 并行度 | 4 | — |
| 盐 | 16 字节随机 | 每用户独立 |
| 输出 | 32 字节 | `subtle.ConstantTimeCompare` 比较 |
| 最小长度 | 8 字符 | `HashPassword` 强制；建议部署时要求 12+ |

TOTP 存储（实现核对）：

- 种子以 **AES-256-GCM** 加密后存 `users.totp_secret_enc`，密钥来自 `state_dir/master.key`（32 字节，0600），**不在数据库内**。
- `users.totp_used_step` 记录最后接受的步长，防同一验证码重放。
- TOTP 只在绑定/验证时解密到内存，禁止写入日志/审计。

### 1.3 首次引导与 TOTP/Passkey 绑定（实现核对：`internal/admin/bootstrap.go`）

管理员账户通过 `stellavcctl admin init <user>` 生成**一次性 bootstrap 链接**（10 分钟）后，在浏览器完成强制引导；服务端按阶段推进，**任一阶段不满足都不创建会话**：

```
stage=password      ：账户无口令 → 设置口令（≥8 字符，两次确认；Argon2id 入库）
stage=secondfactor  ：口令已设但无 TOTP 且无 Passkey →
                        A) TOTP 绑定：生成 20B Base32 种子 + otpauth:// URI（仅当前响应）；
                           用户输入 6 位码验证后 SetTOTP(encrypted, enabled=true)
                        B) 或 Passkey 注册（token 绑定 challenge，UV required，resident key）
stage=finish        ：口令 + 第二因素齐备 → 消费 bootstrap token → 创建会话（auth_method=bootstrap）
```

安全细节：

- bootstrap token 只存 **SHA-256** 于 `settings` 表（键 `bootstrap.<hash>`），原始 token 只在 CLI 输出的 URL 中出现一次；`finish` 后立即删除记录。
- 未确认的 TOTP 种子只保存在**内存**（`totpPending`，10 分钟 TTL），确认后才用 master key AES-256-GCM 封装入库。
- 引导页与提交接口走 `routePublic`/`routePublicCSRF`：无会话，但强制 Origin + 双提交 CSRF；challenge 与 token hash 绑定，防跨 token 重放。
- 引导完成后必须重新登录（会话由 `completeLogin` 直接创建，且先吊销旧会话）。
- 恢复码：v1 **未实现**一次性恢复码；丢失 TOTP/Passkey 设备需走 §7 的 CLI/SSH 重置。

## 2. 会话（Session）设计

### 2.1 存储结构（`admin_sessions`，实现核对）

| 字段 | 含义 |
| --- | --- |
| `id` | 会话 ID（128-bit hex，服务端内部） |
| `user_id` | 所属管理员 |
| `token_hash` | Cookie 令牌的 SHA-256（**只存哈希**，唯一索引） |
| `csrf_hash` | CSRF 令牌的 SHA-256 |
| `auth_method` | `passkey` / `password+totp` |
| `ip` / `user_agent` | 登录来源（审计/风险展示） |
| `created_at` / `last_seen` / `expires_at` | 时间戳 |

会话令牌：32 字节 `crypto/rand` → base64url（≥256 bit 熵），仅在 `Set-Cookie` 中返回一次；数据库只存 SHA-256，泄漏数据库不足以冒用会话。

### 2.2 Cookie 属性（实现核对）

四类 Cookie（`internal/admin/session.go`）：

| Cookie | 用途 | HttpOnly | Secure | SameSite | 生命周期 |
| --- | --- | --- | --- | --- | --- |
| `stellavc_session` | 已登录会话令牌 | **是** | HTTPS 时是 | Strict | 空闲 30m（滑动续期） |
| `stellavc_csrf` | CSRF 双提交令牌（页面 JS 需读取） | **否**（刻意） | HTTPS 时是 | Strict | 空闲 30m |
| `stellavc_pre` | 口令通过后的 pre-auth 状态（HMAC-SHA256 签名，含 userID+过期） | 是 | HTTPS 时是 | Strict | **5 分钟** |
| `stellavc_wa` | WebAuthn challenge 关联（注册/登录） | 是 | HTTPS 时是 | Strict | 5 分钟 |

通用属性：

| 属性 | 值 | 理由/源码 |
| --- | --- | --- |
| 名称前缀 | `SecureCookies=true` 时加 `__Host-`（如 `__Host-stellavc_session`） | `__Host-` 要求 Secure + Path=/ + 无 Domain |
| `Secure` | 任一配置 origin 为 `https://` 时**强制开启**（`normalize` 中不可静默降级） | 防明文泄露 |
| `SameSite` | `Strict` | 防 CSRF 第一道防线 |
| `Path` | `/` | — |
| `Domain` | **不设置** | 限制到单主机 |
| `Max-Age` | 会话/CSRF = `SessionIdle`（默认 1800s）；pre-auth = 300s | 与数据库过期时间一致 |
| 值 | 会话/CSRF = 32B `crypto/rand` base64url；pre-auth = HMAC 签名串 | 不可预测/可验证 |

服务端每次请求：取 `stellavc_session` → SHA-256 → 查 `admin_sessions.token_hash` → 校验滑动过期、**绝对过期（`created_at + SessionAbsolute`）**、用户未禁用 → `TouchSession` 续期 → 刷新 Cookie `Max-Age`。过期会话在发现时即删除。

### 2.3 超时策略（实现核对）

| 策略 | 默认值 | 行为 |
| --- | --- | --- |
| 空闲超时（滑动） | **30 分钟** | 每次请求 `TouchSession(ttl)` 续期；超过未活动过期 |
| 绝对超时 | **12 小时** | `authenticate` 中校验 `created_at + SessionAbsolute`，到期删除会话并强制重登 |
| pre-auth 中间态 | **5 分钟** | `stellavc_pre` HMAC 签名 + 过期时间；过期后必须重新输入口令 |
| WebAuthn challenge | **5 分钟** | 一次性 challenge 存储，带 TTL |
| bootstrap 链接 | **10 分钟** | 一次性管理员初始化链接 |
| 危险操作再验证 | 设计中（见 §3.3） | 以最终 admin 处理函数为准（08-limitations.md 标注） |
| 并发会话上限 | 设计值 5 | 登录时先吊销该用户全部旧会话（`DeleteSessionsForUser`）——实际策略是“单会话”，比上限更严格 |
| 注销 | `POST /logout` | 删除会话记录 + 清 Cookie（`Max-Age=-1`） |
| 口令/TOTP/Passkey 变更 | — | 踢掉该用户其它会话 |

> 实现核对：`session.go` 已实现滑动 + 绝对过期、会话固定防护（登录先删旧会话）、Cookie 刷新；`store.CountSessions` 存在但当前未做“并发上限”拒绝逻辑（单会话策略已足够严格）。

## 3. CSRF 防护

### 3.1 双提交（Double Submit）模式（实现核对）

- 登录成功时生成 32B 随机 CSRF 令牌；`csrf_hash = SHA-256(token)` 存入会话；令牌本身放入**非 HttpOnly** Cookie `stellavc_csrf`（`SameSite=Strict; Secure`）供页面 JS 读取。
- 所有**状态变更**请求（POST/PUT/PATCH/DELETE）必须携带请求头 `X-CSRF-Token`（JSON API）或表单字段 `csrf`（HTML 表单）；`checkCSRF` 依次校验：
  1. `Origin` 头**必须存在且精确等于**配置的 `admin_origin`（缺失即拒绝）；
  2. 令牌与 `stellavc_csrf` Cookie 恒定时间相等；
  3. 已登录请求：`SHA-256(令牌) == session.csrf_hash`。
- **`Origin: null` 的兼容处理（v1.0.5 起）**：部分浏览器环境（sandbox/注入/特殊代理）会把不透明来源序列化为字面量 `null`。此时**跳过 Origin 精确匹配**，但必须完整通过上面第 2、3 步的双提交校验，并写审计 `security.csrf.null_origin_allowed`（含 origin 原值）。安全依据：攻击者页面读不到受害者的 CSRF Cookie，无法伪造匹配令牌；Origin 只是附加层。缺失 `Origin` 与任何其它不匹配的 Origin 仍然拒绝。
- GET 请求不得产生副作用（`isMutating` 只对非 GET/HEAD/OPTIONS 生效）。
- 校验失败 → 403 + 审计 `security.csrf.reject`（记录路径、原因、IP，不记录令牌）。

```
POST /devices/revoke
Origin: https://admin.example.com
Cookie: __Host-stellavc_session=<session>; __Host-stellavc_csrf=<csrf>
X-CSRF-Token: <csrf>
→ 服务端：Origin == 配置值？Cookie == 头？SHA-256(token) == session.csrf_hash？
```

### 3.2 为什么还需要 Origin/CSP 校验

双提交本身无法防“同站 XSS 读取 CSRF Cookie”与“子域 Cookie 注入”。因此叠加：

1. `SameSite=Strict`：跨站请求不带 Cookie。
2. **精确 Origin 校验**：`checkCSRF` 对所有变更请求强制 `Origin` 精确匹配（不再依赖 `Sec-Fetch-Site`/`Referer`）。
3. `Content-Security-Policy`（`internal/admin/admin.go` securityHeaders）：`default-src 'self'`；`script-src 'self' 'nonce-<随机>'`（无内联脚本、无外域）；`style-src 'self' 'unsafe-inline'`；`connect-src 'self'`；`frame-ancestors 'none'`；`base-uri 'self'`；`form-action 'self'`。
4. 响应头：`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`、删除 `Server` 头；HTTPS origin 时加 `Strict-Transport-Security: max-age=31536000; includeSubDomains`。
5. `admin_origin` 与 `admin_rpid` 校验：origin 必须是 RP ID 本身或其子域，不允许带 path/query/fragment（`admin/config.go`）。

### 3.3 危险操作二次确认（re-auth + confirm）

以下操作属于高危，需要“有效会话 + 明确的二次交互”：

- 吊销设备 / 吊销全部会话
- 轮换订阅令牌
- 重置管理员凭据 / 删除用户
- 修改 `admin_rpid` / `admin_origin` / TLS 策略
- 导入/替换 CA 或服务端证书

当前实现：

- **本机 CLI（已实现）**：变更命令调用 `confirm()`（y/N）；`auth reset-all` 调用 `confirmDanger()` 要求人工输入 `RESET`；`--yes` 可跳过（自动化时慎用）。
- **Web 后台（实现核对）**：所有变更请求强制精确 Origin + 双提交 CSRF；但**高危操作没有独立的 re-auth（重新输入 TOTP/Passkey）实现**，仅依赖已登录会话。这是已知缺口（见 08-limitations.md §3.4）。
- 二次确认目的：防 CSRF/XSS 之外的“误操作 + 被盗会话”。所有确认动作写审计。

## 4. 限速与账户锁定

### 4.1 登录限速（`internal/admin/ratelimit.go`，实现核对）

实现为**内存内、双维度（来源 IP + 账户名）指数退避**：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| 触发阈值 `failures` | **5 次**连续失败 | 达到后开始锁定 |
| 首次锁定时长 `base` | **1 分钟** | `base << (failures-5)` |
| 锁定时长上限 `max` | **1 小时** | 指数退避封顶 |
| 维度 | 来源 IP + 账户名 | 两者任一被锁即拒绝 |
| 成功登录 | 清空该 IP 与账户的失败计数 | 避免永久惩罚 |
| 清理 | 条目数 ≥4096 时清理已过期桶 | 防内存无限增长 |

规则：

- 锁定期间即使口令正确也拒绝（返回统一的“尝试过多，请稍后”语义，不给攻击者精确剩余时间之外的额外信息）。
- 反枚举：`passwordLogin` 对未知用户也执行一次 `dummyHash` 校验（`admin.New` 预生成随机口令哈希），使计时与真实用户一致。
- 登录失败一律“用户名或密码错误”；TOTP 阶段失败也计同维度失败。
- 审计所有拒绝事件（`security.csrf.reject`、认证失败等；以最终 handler 实现为准）。
- **局限**：进程重启清零、无持久化黑名单、无全局/全账户总请求限速（见 08-limitations.md）。

### 4.2 账户状态

| 状态 | 含义 | 解除方式 |
| --- | --- | --- |
| active | 正常 | — |
| disabled | 管理员禁用（`users.disabled=1`） | `stellavcctl admin enable` 或后台（需操作者已认证） |
| rate-limited | 限速临时锁定（内存） | 自动到期；或等待进程清理 |

> `locked`/`totp_pending` 是流程状态而非持久列：TOTP 未绑定时口令通过只得到 5 分钟 pre-auth，不创建会话。

## 5. 管理 API 鉴权与授权

### 5.1 路由与守卫（`internal/admin/admin.go`，实现核对）

所有路由经 `guard(kind)` 包装，四类守卫：

| kind | 含义 | 行为 |
| --- | --- | --- |
| `routePublic` | 公开页面/静态资源 | 无认证、无 CSRF（GET） |
| `routePublicCSRF` | 登录/引导接口 | 无认证，但强制 Origin + 双提交 CSRF |
| `routePage` | 已登录 HTML 页面 | 未登录 302 → `/login`；变更操作强制 CSRF |
| `routeAPI` | 已登录 JSON API | 未登录 401；变更操作强制 CSRF |

主要路由（实现核对）：

| 方法 | 路径 | 守卫 |
| --- | --- | --- |
| GET | `/login`、`/login/2fa` | public |
| POST | `/auth/password`、`/auth/totp` | public + CSRF |
| POST | `/auth/passkey/begin`、`/auth/passkey/finish` | public + CSRF |
| GET/POST | `/bootstrap`、`/bootstrap/passkey/{begin,finish}` | public（一次性 token）+ CSRF |
| POST | `/logout` | page |
| GET | `/dashboard`、`/admins`、`/devices`、`/devices/new`、`/devices/{id}`、`/devices/{id}/subscriptions`、`/passkeys`、`/totp`、`/audit` | page |
| POST | `/devices`、`/devices/{id}/revoke`、`/devices/{id}/config`、`/devices/{id}/subscriptions/rotate`、`/subscriptions/{id}/revoke` | page + CSRF |
| POST | `/passkeys/begin`、`/passkeys/finish` | api + CSRF |
| POST | `/passkeys/{id}/delete`、`/totp/{enable,confirm,disable}`、`/sessions/revoke-all` | page + CSRF |
| GET | `/static/*` | public（嵌入静态资源） |

### 5.2 授权与秘密边界

- 权限模型：v1 采用单角色 `is_admin`（`users.is_admin=1`）；**未实现细粒度 RBAC**（见 08-limitations.md）。
- 管理端**不会**返回任何秘密：设备私钥、TOTP 种子、会话令牌哈希、master key 均不可读；设备私钥仅在**一次性**下载/订阅 profile 中提供（`pendingIssue` 只在内存保存，磁盘不落）。
- 敏感列表默认只展示令牌**前缀**（`nvpsub_xxxxxxxx…`，`store.TokenDisplay`），完整令牌只在创建/轮换响应中显示一次，且响应 `Cache-Control: no-store`。
- 安全响应头（CSP nonce、HSTS、DENY、nosniff、no-referrer、no-store）+ 禁止代理缓存。
- `X-Forwarded-For` **不被信任**（`clientIP` 用 `RemoteAddr`）：反代若需真实 IP，必须在受控网络内另行处理，不能信任客户端头。

## 6. 审计日志与哈希链

### 6.1 记录内容（`audit` 表，实现核对）

| 字段 | 说明 |
| --- | --- |
| `seq` | 自增序号（主键） |
| `ts` | Unix 秒（UTC） |
| `actor` | 操作者：`admin:<user_id>` / `system` / `cli:<uid>` |
| `action` | 动作名，如 `session.connect`、`auth.login`、`device.revoke`、`sub.rotate` |
| `target` | 目标对象 ID（设备/用户/订阅） |
| `detail` | 结构化细节（**不得含秘密**） |
| `prev_hash` | 上一条 `hash` |
| `hash` | `SHA-256(prev_hash || "\x00" || seq || "\x00" || ts || "\x00" || actor || "\x00" || action || "\x00" || target || "\x00" || detail)` |

### 6.2 哈希链校验

- 写入：事务内取上一条 `hash` → 计算本条 → 插入（`AppendAudit`）。
- 校验：`VerifyAuditChain()` 从头重算每条 `prev_hash` 与 `hash`，发现第一个断点返回 `audit chain broken at seq N`。
- 建议：`stellavcctl audit verify` 定时（如每小时）执行并上报；发现断裂立即告警（数据库被篡改/恢复错位）。
- 局限：哈希链防**删改**，但**不能防**“拿到数据库写权限的攻击者从断点后重写整条链”（无外部锚点）。需要更强保证时，定期把链头 `hash` 打印/导出到独立日志系统（未来工作，见 08-limitations.md）。

### 6.3 必须记录的事件

| 类别 | 事件 |
| --- | --- |
| 认证 | 登录成功/失败（passkey/password/totp）、登出、re-auth、限速、锁定 |
| 账户 | 创建/禁用/启用/删除、口令修改、TOTP 绑定/重置、Passkey 添加/删除 |
| 设备 | 签发、吊销、恢复、证书续期 |
| 订阅 | 创建、轮换、吊销 |
| 网络 | `session.connect`（设备、会话、组、是否混合、远端 IP）、`session.revoke`、降级告警 |
| 配置 | 策略/填充/MTU/监听地址变更、CA/证书替换 |
| 运维 | 启动/停止/升级标记、备份/恢复、审计校验结果 |

**禁止**写入审计的内容：口令、TOTP 种子/验证码、Passkey 私钥/断言原文、会话令牌、订阅令牌完整值、设备私钥、流量内容、目标域名（如合规要求记录，需单独脱敏评估）。

## 7. SSH / 本机 CLI 控制通道与凭据重置（`stellavcctl` + `internal/control`，实现核对）

### 7.1 鉴权（本机特权，从不是网络可达）

| 平台 | 载体 | 鉴权（代码核对） |
| --- | --- | --- |
| Linux | Unix domain socket `<state_dir>/control.sock`，chmod **0600** | `SO_PEERCRED`：仅 `uid==0` 或 socket 属主 uid 可连接；不满足则关闭连接 |
| 其它 Unix（macOS 等） | 同上 | `peerAllowed` 在非 Linux 上直接放行（依赖文件系统 0600 权限） |
| Windows | 命名管道 `\\.\pipe\stellavc-control-<sha256(小写 state_dir)[:8]>` | DACL = **SYSTEM + Administrators + 运行服务账户的 SID**（`currentUserSID` 动态加入）；其他主体验证失败 |
| SSH | 管理员 SSH 登录后运行 `stellavcctl`（等价本机特权） | SSH 层密钥/口令；建议禁用密码登录 |

- 控制协议为 **JSON 行协议**：`Request{cmd,args}` / `Response{ok,data,error}`；每条命令 30s 超时，连接 60s 截止。
- 控制面**不监听 TCP**，无 bearer token；鉴权完全由操作系统 peer 身份完成。即使 Web 后台不可用，仍可通过本机/SSH 恢复。
- 威胁提示：**任何能以该 uid 执行代码的进程**都可调用全部控制命令（服务端协议层没有二次确认/审批）。因此服务器上不应运行不可信的第三方程序；交互式确认应在 `stellavcctl` 客户端实现（见 §7.3）。

### 7.2 命令表（`Server.ControlRouter`，实现核对）

| 命令 | 参数 | 作用 | 审计 action |
| --- | --- | --- | --- |
| `status` | — | 监听地址、公开地址、策略、pin、会话/握手指标、降级计数 | —（只读） |
| `admin.init` | `username` | 创建（若不存在）管理员并签发**一次性 bootstrap 链接**（10 分钟有效） | `admin.bootstrap` |
| `admin.list` | — | 列出管理员（是否设口令/TOTP、Passkey 数、会话数） | —（只读） |
| `auth.show` | `username` | 查看某管理员认证因子状态（无秘密） | —（只读） |
| `auth.reset-totp` | `username` | 清除 TOTP 并踢掉其 web 会话 | `auth.reset_totp` |
| `auth.reset-passkeys` | `username` | 删除全部 Passkey 并踢会话 | `auth.reset_passkeys` |
| `auth.reset-all` | `username` | 清口令 + 清 TOTP + 删 Passkey + 踢会话 | `auth.reset_all` |
| `admin.disable` / `admin.enable` | `username` | 禁用/启用管理员；同时踢 web 会话与 VPN 会话 | `admin.disable/enable` |
| `sessions.revoke` | `username`（空=全部） | 吊销 web 会话 | `sessions.revoke(_all)` |
| `device.create` | `username, name, ttl_hours` | 签发设备证书 + 设备记录 + 订阅令牌；返回一次性 `key_pem`/令牌 | `device.create` |
| `device.list` | — | 设备列表（含最后协商组/是否混合） | —（只读） |
| `device.revoke` | `device_id` | 吊销设备、关闭其 VPN 会话、吊销其订阅 | `device.revoke` |
| `sub.rotate` | `device_id` | 吊销旧订阅并生成新令牌（只返回一次） | `sub.rotate` |
| `sub.revoke` | `subscription_id` 或 `device_id` | 吊销订阅 | `sub.revoke` |
| `audit.verify` | — | 校验审计哈希链 | —（只读） |
| `audit.tail` | `limit` | 最近审计条目（最新在前） | —（只读） |

> 实现核对说明：`stellavcctl` 的具体子命令名/交互提示以 `cmd/stellavcctl` 为准；上表是**服务端控制协议**的命令名。注意 `device.create` 与 `sub.rotate` 的响应包含**一次性秘密**（设备私钥/订阅令牌），`stellavcctl` 必须直接显示给操作者而不得写入日志或历史文件（也不得进入审计 detail）。

### 7.3 管理员凭据重置流程（推荐）

场景：Passkey 全部丢失 / 换设备 / TOTP 丢失。

```bash
# 0) 全局参数：--state-dir DIR；--yes 跳过确认（危险，仅自动化场景）
# 1) 查看当前因子（无秘密）
sudo -u stellavc stellavcctl auth show alice

# 2) 重置（三选一，按丢失范围；均会踢掉该管理员的 web 会话并写审计）
sudo -u stellavc stellavcctl auth reset-passkeys alice   # 只丢 Passkey
sudo -u stellavc stellavcctl auth reset-totp     alice   # 只丢 TOTP
sudo -u stellavc stellavcctl auth reset-all      alice   # 全丢/怀疑泄露：需人工输入 RESET 确认

# 3) 重新引导：签发一次性 bootstrap 链接（10 分钟有效）
sudo -u stellavc stellavcctl admin init alice
# 输出 {"url":"https://admin.example.com/bootstrap/<token>","username":"alice","expires":"10m"}
# 在本机浏览器打开该 URL，优先绑定 Passkey（或口令+TOTP）
```

强制规则（设计 + 实现核对）：

1. 重置只影响**已存在**账户；`admin.init` 可创建账户，但必须经本机特权通道，且 bootstrap 链接一次性 + 10 分钟过期。
2. 重置后必须踢掉该管理员所有 web 会话（`DeleteSessionsForUser`，已实现）；`admin.disable/enable` 还会关闭其 VPN 会话。
3. 输出**不含**新的持久秘密；唯一一次性输出是 bootstrap URL（含一次性 token）与 `device.create`/`sub.rotate` 的凭据，显示一次即丢弃。
4. 审计记录 actor=`stellavcctl`、action、目标与计数，不记录秘密。
5. **二次确认（实现核对）**：`stellavcctl` 对变更命令调用 `confirm()`（y/N）；`auth reset-all` 用 `confirmDanger()` 要求输入 `RESET` 才继续；`--yes/-y` 可跳过所有确认。服务端控制协议本身不校验确认参数，因此“任何能执行该 uid 代码的进程”仍可直接调用控制 socket（防护依赖 OS 权限，见 §7.1）。
6. 控制协议层没有失败计数/速率限制；本机特权通道优先用操作系统权限与 SSH 访问控制约束。

### 7.4 其它运维命令示例

```bash
stellavcctl status                 # 只读状态
stellavcctl audit verify           # 哈希链校验（失败即退出非 0）
stellavcctl audit tail --limit 50  # 最近审计
stellavcctl device create --user alice --name laptop            # 默认 device_cert_ttl（30 天）
stellavcctl device revoke --device <id>
stellavcctl sub rotate --device <id>
```

## 8. 不得输出秘密（输出约束清单）

| 场景 | 允许输出 | 禁止输出 |
| --- | --- | --- |
| 订阅创建/轮换 | 一次性完整令牌（响应体，`no-store`）+ 前缀 | 之后的任何接口/日志/审计中出现完整令牌 |
| 设备签发 | 一次性 profile/证书 PEM（给客户端） | 私钥写入日志/后台页面/审计 |
| TOTP | 绑定时的 `otpauth://` URI | 种子明文、验证码 |
| Passkey | 凭据 ID/名称/创建时间/最后使用 | 公钥以外不提供；禁止私钥（本就不可得） |
| CLI | 状态、统计、前缀、哈希 | 私钥、种子、会话令牌、master key |
| 错误信息 | 类别（如“认证失败”） | 具体校验失败细节（可写日志，不回显给未认证者） |
| 日志 | 设备 ID、会话 ID、错误类别 | 内容、目标域名（除非显式开启 debug 且脱敏）、令牌、Cookie |

默认日志脱敏字段：`Authorization`、`Cookie`、`Set-Cookie`、`token`、`password`、`totp`、`key`、`pin`（pin 可公开但避免误入日志）。

## 9. 威胁 → 控制映射（管理层）

| 威胁 | 控制 |
| --- | --- |
| 钓鱼窃取口令 | Passkey（origin 绑定）优先；口令路径强制 TOTP；HSTS/证书固定 |
| 窃取 Cookie | HttpOnly + Secure + SameSite=Strict + 服务端哈希存储 + 短超时 |
| CSRF | 双提交 + SameSite + Origin 校验 |
| XSS | CSP + 模板自动转义 + 无内联脚本 |
| 暴力破解 | 双维度限速 + 锁定 + Argon2id 成本 |
| 会话固定 | 登录后重新生成会话 ID/令牌 |
| 权限提升 | 单角色 + 敏感操作 re-auth + 本机 socket 鉴权 |
| 审计篡改 | 哈希链 + 定期校验 + 链头外部锚定（待实现） |
| 数据库泄漏 | 口令 Argon2id、TOTP AES-GCM（master key 分离）、会话/令牌只存哈希 |

## 10. 验收对照（用户要求 → 本文位置）

| 要求 | 位置 |
| --- | --- |
| Passkey（WebAuthn，UV 必须，RP ID/origin/challenge/签名/计数器校验） | §1.1 |
| 第一因素 + Argon2id + TOTP 两条登录路径 | §1.2、§1.3 |
| CSRF 双提交 | §3 |
| Cookie 属性 | §2.2 |
| 会话超时 | §2.3 |
| 限速/锁定 | §4 |
| 审计日志哈希链 | §6 |
| SSH/本机 CLI 重置与二次确认 | §7 |
| 不得输出秘密 | §8 |

## 12. 实现状态对照（写作时快照，发布前复核）

> 原则：文档描述目标设计，但**不得把未实现功能说成已实现**。下表在文档终稿时与仓库核对；最终以 08-limitations.md 的“实现状态总表”为准。

| 能力 | 状态 | 依据 |
| --- | --- | --- |
| Argon2id 口令哈希/校验（PHC 格式、恒定时间比较、未知用户 dummy 哈希） | ✅ 已实现 | `store.HashPassword`/`VerifyPassword`；`admin.dummyHash` |
| TOTP 加密存储 + ±1 步校验 + step 防重放 | ✅ 已实现 | `store.SetTOTP`/`TOTPStep`；`admin.verifyTOTP` |
| Passkey 登录/注册（UV required、resident key、一次性 challenge、计数器回退 fail-closed） | ✅ 已实现 | `admin/webauthn.go`、`auth.go` |
| 会话存储（token/csrf 仅存哈希、滑动+绝对过期、会话固定防护） | ✅ 已实现 | `admin/session.go`、`store` |
| CSRF（精确 Origin + 双提交 + 会话哈希匹配） | ✅ 已实现 | `admin/session.go` |
| 登录限速（IP+账户双维度、指数退避、Retry-After） | ✅ 已实现（内存） | `admin/ratelimit.go` |
| 审计哈希链 + 校验 + 敏感操作审计 | ✅ 已实现 | `store.AppendAudit`/`VerifyAuditChain`；`admin.audit` |
| 本机控制通道（Unix SO_PEERCRED / Windows 管道 DACL） | ✅ 已实现 | `internal/control` |
| CLI 管理命令（init/reset/device/sub/audit） | ✅ 已实现 | `cmd/stellavcctl`、`server.ControlRouter` |
| 管理后台 HTTP 路由与模板 | ✅ 已实现（含内嵌模板/静态资源、CSP nonce、安全响应头） | `admin/admin.go`、`admin/templates/*.html`、`admin/static/webauthn.js` |
| `cmd/stellavc-server` 挂载 admin 平面 | ✅ 已实现（`admin.New` + `SetAdminBootstrap` + 监听 `admin_listen`） | `cmd/stellavc-server/main.go` |
| 单元/集成测试 | ✅ admin 有 auth/webauthn/bootstrap/console/admin 测试；e2e 覆盖降级/订阅/篡改/重放 | `internal/admin/*_test.go`、`test/e2e/*_test.go` |
| 双重确认交互 | ✅ `stellavcctl` 实现 y/N + `RESET` 确认；`--yes` 可跳过 | `cmd/stellavcctl/main.go` |
| 绝对 12h 会话上限 | ✅ 已实现 | `admin/authenticate` 校验 `created_at + SessionAbsolute` |

## 13. 参考

- WebAuthn Level 2（W3C）— https://www.w3.org/TR/webauthn-2/
- WebAuthn Level 3（草案）— https://www.w3.org/TR/webauthn-3/
- go-webauthn 文档 — https://pkg.go.dev/github.com/go-webauthn/webauthn
- RFC 6238 TOTP — https://www.rfc-editor.org/rfc/rfc6238
- RFC 9106 Argon2 — https://www.rfc-editor.org/rfc/rfc9106
- pquerna/otp — https://pkg.go.dev/github.com/pquerna/otp
- OWASP Session Management Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP CSRF Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
