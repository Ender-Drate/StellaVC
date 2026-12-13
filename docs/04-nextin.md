# 04 · Nextin 兼容性与桥接方案

> 任务：核实 Nextin（iOS/iPadOS 代理客户端，Clash Meta 内核）的官方订阅格式与协议支持，
> 给出 StellaVC/1 在 Nextin 上的可行接入方式。
>
> 调研/访问日期：**2026-12-12**（Asia/Hong_Kong）。所有 URL 的正文均为当日直接抓取；
> 版本号、协议清单、页面口径可能随 Nextin 更新变化，引用时请以当日快照为准。
>
> 相关实现：`internal/sub/clash.go`（Clash/Mihomo YAML 渲染，本任务交付）。
> 设计基线：`docs/00-design-brief.md` §5。

---

## 1. 结论摘要

1. **Nextin 无法导入 StellaVC/1 自定义协议。** Nextin 是 Clash Meta（mihomo）内核的订阅/连接工具，
   只解析 Clash 协议族（Shadowsocks / VMess / VLESS / Trojan / Hysteria2 / TUIC …）和这些协议的
   节点 URI；StellaVC 是自研的 QUIC + TLS 1.3 混合后量子 + mTLS 协议，不在其协议清单内。
   **不得**把 StellaVC 伪装成 `vmess://`/`vless://` URI 或伪装成其他内核协议，也**不得**在文档或营销中
   声称“Nextin 原生支持 StellaVC”。
2. **可行接入只有两条桥接路径**，二者都不改变 StellaVC 协议本身：
   - **路径一（局域网桥）**：常开主机运行 `stellavc-bridge`（StellaVC 客户端 + SOCKS5 监听），Nextin 用
     `type: socks5` 节点指向该主机。适用于家庭网关/软路由/树莓派/常开 PC + Apple 设备同一局域网。
   - **路径二（服务端可选兼容平面）**：服务端额外提供 **Trojan over TLS 1.3** 平面（Nextin 原生支持
     Trojan），服务端**强制只提供混合 TLS 组** `X25519MLKEM768`；客户端不支持则 TLS 握手失败
     （**可见失败，不静默降级**）。该平面用 Trojan 口令认证，弱于 StellaVC 的 mTLS，仅作兼容模式。
     > ⚠️ 边界（v1.1.x 起已加固）：兼容平面现在**默认使用设备级 Trojan 口令**——每个设备从服务端派生独立口令并随订阅下发，服务端按凭据反查设备；`device revoke` 会立即拒绝新连接并切断该设备已有的兼容连接，设备证书到期也会断开。全局 `trojan_password` 仅作为可选的手动/legacy 口令保留（可留空只用设备级），仍不受设备生命周期约束。另外，TLS 后的非 Trojan 流量（浏览器/主动探测）会得到 cover site 页面而非直接断连。它仍弱于 StellaVC 的 mTLS（口令在订阅里、无前向身份），只作兼容模式。
3. 订阅侧统一由 `internal/sub` 渲染 Clash/Mihomo YAML：`proxies` + `proxy-groups`（`PROXY` 手动选择，
   含全部节点 + `DIRECT`）+ `rules`（默认 `MATCH,PROXY`），节点名去重、YAML 安全转义、不写入任何
   服务端管理凭据。

---

## 2. 信息源与核验记录

| # | 信息源 | 用途 | 访问方式 / 备注 | 访问日期 |
| --- | --- | --- | --- | --- |
| 1 | <https://wiki.nextinnet.com/guide/subscriptions> | 支持的导入格式、支持的节点协议、YAML 最小结构 | 直接 GET，HTTP 200，抓取正文 | 2026-12-12 |
| 2 | <https://wiki.nextinnet.com/guide/quick-start> | 导入订阅 → 选节点 → 允许 VPN → 连接 的步骤 | 直接 GET，HTTP 200 | 2026-12-12 |
| 3 | <https://wiki.nextinnet.com/guide/import-errors> | 导入失败错误码与排查 | 直接 GET，HTTP 200 | 2026-12-12 |
| 4 | <https://wiki.nextinnet.com/guide/deeplink> | `clash://` / `nextin://` deep link 格式 | 直接 GET，HTTP 200 | 2026-12-12 |
| 5 | <https://wiki.nextinnet.com/guide/nodes> | 单节点导入入口、手动表单协议清单（含 SOCKS5） | 直接 GET，HTTP 200 | 2026-12-12 |
| 6 | <https://wiki.nextinnet.com/guide/subscription-management> | 订阅管理、更新/自动更新、本地配置 | 直接 GET，HTTP 200 | 2026-12-12 |
| 7 | <https://wiki.nextinnet.com/guide/lan-proxy-sharing> | Nextin 反向的「局域网代理共享」能力（对照，非本方案的桥） | 直接 GET，HTTP 200 | 2026-12-12 |
| 8 | <https://nextinnet.org/> | Nextin 使用文档中心（导航、站点边界说明） | 直接 GET，HTTP 200 | 2026-12-12 |
| 9 | <https://nextinnet.org/guides/supported-formats/> | 订阅格式判断标准、YAML 最小判断 | 直接 GET，HTTP 200；页面标注「最后核验 2026-06-05」 | 2026-12-12 |
| 10 | <https://nextinnet.org/troubleshooting/subscription-import-failed/> | 导入失败分层排查（链接/内容/结构/Node UA/加密） | 直接 GET，HTTP 200 | 2026-12-12 |
| 11 | <https://nextinnet.org/download/> | 平台适用范围（iPhone/iPad/Apple TV/Apple Silicon Mac） | 直接 GET，HTTP 200 | 2026-12-12 |
| 12 | <https://apps.apple.com/tw/app/nextin/id6754002454> | App Store 商品页（应用身份） | **直接抓取被重定向到 App Store 商店首页**（地域/反爬），无法取到商品页正文；改用 #13 核验 | 2026-12-12 |
| 13 | <https://itunes.apple.com/lookup?id=6754002454&country=tw> | Apple 官方 iTunes Lookup JSON：应用名、开发者、bundleId、版本、描述（协议清单） | 直接 GET，HTTP 200，JSON 解析成功 | 2026-12-12 |
| 14 | <https://wiki.metacubex.one/config/proxies/socks/> | `type: socks5` 出站字段语义（`username`/`password`/`udp`） | 直接 GET，HTTP 200；mihomo 官方文档，Nextin 内核为 Clash Meta，字段同源 | 2026-12-12 |
| 15 | <https://wiki.metacubex.one/config/proxies/trojan/> | `type: trojan` 出站字段语义（`password` 必填、`sni`、`udp`） | 直接 GET，HTTP 200 | 2026-12-12 |
| 16 | <https://wiki.metacubex.one/config/proxies/tls/> | `fingerprint`（完整证书 SHA-256 指纹）与 TLS 相关字段语义 | 直接 GET，HTTP 200 | 2026-12-12 |

补充说明：

- `wiki.nextinnet.com` 是 Nextin Docs 站（含「机场主说明」），`nextinnet.org` 是配套的 Nextin 使用
  文档站（页面明确自称只写使用说明/排错、不出售节点）。两者在“支持格式/协议”上的口径一致；
  **应用身份、版本、App Store 描述以 #13 的 Apple 官方 JSON 为准**。
- #12 的直接抓取失败是 Apple 的商店跳转行为（返回 `/cn/iphone/today` 首页内容），因此
  App Store 商品页 URL 仅作链接引用，正文事实取自 #13，并在此明确标注。这是本次核验的**唯一缺口**。
- #14–#16 是 Nextin 所用内核的上游文档，不是 Nextin 官方页面；用于解释字段语义，不用于证明
  Nextin 支持某协议。

---

## 3. Nextin 是什么（已核验事实）

来自 Apple iTunes Lookup JSON（#13，2026-12-12 快照）：

| 项 | 值 |
| --- | --- |
| 应用名 / trackName | Nextin |
| App Store ID / trackId | 6754002454 |
| Bundle ID | `com.Tommy.Nextin` |
| 开发者 / sellerName | NEXTIN INC |
| 版本 | 1.4.2（currentVersionReleaseDate 2026-11-13） |
| 首次发布 | 2025-11-18 |
| 最低系统 | iOS 15.0（`minimumOsVersion`） |
| 支持设备（lookup 返回） | iPhone / iPad / iPod touch（`iosUniversal`） |
| 描述要点 | “Proxy client powered by Clash”，内建 **Clash Meta 内核** |
| 商店价格 | 免费 |

描述中列出的协议（App Store 原文）：VLESS / VLESS XTLS / Reality、AnyTLS、Trojan / Trojan XTLS、
VMess、Shadowsocks、ShadowsocksR、Hysteria / Hysteria2、TUIC、Masque。

平台说明（诚实标注）：

- Apple 官方 JSON 的 `supportedDevices` 只含 iPhone/iPad/iPod，`appletvScreenshotUrls` 为空；
  **本次未在 Apple 官方接口中核验到 tvOS 版本条目**。
- `nextinnet.org/download/`（#11）在正文中把 Apple TV、Apple Silicon Mac 纳入适用范围，并要求
  “按 App Store 页面说明判断”。因此：**iOS/iPadOS 已核实；Apple TV / Apple Silicon Mac 的可用性请按
  用户所在地区 App Store 商品页核验**，本文件不把它写成确定性结论。

对 StellaVC 的影响：Nextin 是**消费 Clash 配置的客户端**，不是可插协议的内核；它没有“导入自定义协议”
入口，也不支持用户自带传输层/密码学栈。

---

## 4. 支持的订阅 / 导入格式（官方口径）

来源 #1（wiki）与 #9（nextinnet.org）一致：

| 导入格式 | 内容要求 | 适用场景 |
| --- | --- | --- |
| 远程订阅链接 | `http://` / `https://`，**最终返回配置文本** | 服务商提供订阅 URL |
| Clash/Mihomo YAML | 完整 YAML，**至少包含 `proxies` 和 `proxy-groups`** | 自己维护完整配置 |
| 节点链接 / 节点订阅文本 | 一行或多行节点 URI，**明文或 Base64 文本** | 从其他客户端迁移节点 |
| Deep Link | `clash://` 或 `nextin://` 链接 | 网页按钮、二维码、其他 App 一键导入 |

要点：

- **远程订阅链接**最终会被解析为：标准 Clash/Mihomo YAML；或可转换的节点订阅文本（多行
  `ss://`、`vmess://`、`vless://` 等）；或 Base64 编码后的节点订阅文本（来源 #1）。
  链接若返回登录页、套餐页、验证码页、HTML、JSON 报错或空内容，导入必然失败（来源 #3、#10）。
- **节点 URI 前缀**（来源 #1「支持的节点协议」）：`ss://`、`ssr://`、`vmess://`、`vless://`、
  `trojan://`、`hysteria://`、`hysteria2://`、`tuic://`、`anytls://`、`socks://`、`socks5://`、
  `http://`、`https://`（作为节点时）、`snell://`、`ssh://`。
- **Deep Link 格式**（来源 #4）：
  - `clash://install-config?url=<URL-encoded 订阅链接>`
  - `nextin://install-config?url=<URL-encoded 订阅链接>`
  - `url` 参数必须是 URL 编码后的 `http://`/`https://` 链接；
  - 另支持 `nextin://install?module=rewrite|subscription-template|node-detection&url=...` 导入
    重写模块/订阅模板/节点检测脚本。
  - Deep Link 只是**导入配置**，不代表自动连接或自动信任证书。
- **导入入口**（来源 #2、#5）：
  - 首页输入框：粘贴订阅链接或站点识别码 →「下一步」→ 下载解析；
  - 右上角 `+` →「添加节点」→ 从剪贴板导入节点链接 / 扫码导入 / 手动填写协议表单；
  - 手动表单协议（来源 #5）包含 **SOCKS5**、HTTP、Snell、WireGuard、Masque、TUIC、SSR、SSH、
    Mieru、Sudoku、AnyTLS、TrustTunnel、GOST Relay、OpenVPN、Tailscale 等（以当前 App 版本和
    内核校验为准）。

---

## 5. 支持的协议：URI 清单与 YAML `type` 的对应

| 协议 | Nextin 是否支持 | 依据 | YAML `type:`（mihomo 内核） |
| --- | --- | --- | --- |
| Shadowsocks | 是 | #1、#13 | `ss` |
| ShadowsocksR | 是 | #1、#13 | `ssr` |
| VMess | 是 | #1、#13 | `vmess` |
| VLESS（含 XTLS / Reality） | 是 | #1、#13 | `vless`（`reality-opts` 等） |
| Trojan（含 XTLS） | 是 | #1、#13 | `trojan` |
| Hysteria / Hysteria2 | 是 | #1、#13 | `hysteria` / `hysteria2` |
| TUIC | 是 | #1、#13 | `tuic` |
| AnyTLS | 是 | #1、#13 | `anytls` |
| **SOCKS5** | 是 | #1（URI 前缀 `socks5://`）、#5（手动表单含 SOCKS5） | **`socks5`**（#14） |
| HTTP / HTTPS 代理 | 是 | #1 | `http` |
| Snell / SSH | 是 | #1 | `snell` / `ssh` |
| Masque | 是 | #13 | `masque` |
| **StellaVC/1（自研）** | **否** | 不在 #1/#13 任何清单内，且无自定义协议扩展机制 | 无 |

字段语义来源（mihomo 上游文档，Nextin 内核为 Clash Meta）：

- `type: socks5`：`name`/`type`/`server`/`port` 必填；`username`、`password`、`udp` 可选（#14）。
- `type: trojan`：`name`/`type`/`server`/`port`/**`password` 必填**；`sni`、`skip-cert-verify`、
  `udp`、`fingerprint` 等可选；`tls` 由 trojan 协议强制启用（#15、#16）。
- `fingerprint` 是**完整证书的 SHA-256 指纹**（`openssl x509 -noout -fingerprint -sha256` 的输出），
  不是公钥指纹；与 `client-fingerprint`（uTLS 客户端指纹）不是一回事（#16）。

> 标注：wiki 的「支持的节点协议」表是 **URI 前缀**清单，并未逐字承诺 YAML 里某个 `type:` 值可用。
> 本文件把 `socks5`/`trojan` 作为 YAML 出站类型使用，依据是：Nextin 内核是 Clash Meta（#13）、
> mihomo 官方文档定义了这两个 `type`（#14/#15）、且 Nextin 手动表单单列 SOCKS5（#5）。
> 这是**内核层推断 + 官方表单佐证**，不是 wiki 的逐字承诺。

---

## 6. Clash/Mihomo YAML 的必填结构与要求

来源 #1、#9、#3、#10 综合：

1. **`proxies` 必须存在且非空**，每个节点至少 `name`、`type`、`server`、`port`，并按协议补必填字段
   （如 ss 的 `cipher`/`password`、trojan 的 `password`、vmess 的 `uuid` 等）。
2. **`proxy-groups` 必须存在**，标准写法是 `type: select`，`proxies` 列出组内可见节点。
   Nextin 的「选择节点」页面展开的就是策略组，所以**没有分组时节点虽然存在但不便于选择**。
3. **`rules` 必须能让最终匹配落到某个分组**，最小可用形态是 `MATCH,<分组名>`。
4. **节点名必须唯一**：`proxies[*].name` 是策略组与规则引用节点的唯一键；重名会让节点被覆盖或
   无法选中（#9「判断标准」明确要求节点名不重复）。
5. **YAML 必须能被常规 YAML 解析器读取**：缩进、冒号、引号正确；文件扩展名 `.yaml` 不代表内容合法。
6. **编码用 UTF-8**（#3「内容无法识别/文件编码不支持」）；不要导入压缩包、图片、网页文件。
7. **`dns` 段可缺省**：缺少时 Nextin 会尝试补默认 DNS，但**不要依赖它修复严重缺项**（#1、#9）。
8. **配置不能过大**：超过 App 上限会提示「配置内容过大」，自维护时应精简，不要把大型规则集
   展开成成千上万条明文规则（#3）。
9. 服务商侧（也就是我们）需要注意：Node UA 若做客户端白名单，必须让 Nextin 拿得到 **Clash/Mihomo
   结构**（nextinnet.org 提到 `meta/xxxx`、`clash/xxxx` 这类 UA）；**不要按 UA 返回 403**，否则
   Nextin 报错但用户无法自助修复（#10）。
10. Nextin 以 **VPN（TUN）方式**接管流量：`mixed-port`/`port`/`socks-port` 等入站字段不是导入所必需，
    保留它们只是为了让同一份 YAML 也能被标准 Clash 客户端直接使用；实际入站由 App 自身控制。

最小合法示例（#1 原文，`ss` 节点）：

```yaml
proxies:
  - name: "example"
    type: ss
    server: example.com
    port: 443
    cipher: chacha20-ietf-poly1305
    password: "password"

proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "example"

rules:
  - MATCH,节点选择
```

---

## 7. 导入与连接的实际操作步骤

依据 #2（quick-start）、#5（nodes）、#6（subscription-management）：

### 7.1 导入订阅链接（最常用）

1. 从服务商后台复制**明确标注为 Clash / Mihomo** 的订阅链接（`http://` 或 `https://`，能直接返回
   配置文本；不要用登录页、套餐页、支付页）。
2. 打开 Nextin，在「输入站点识别码或订阅链接」输入框粘贴。
3. 点击「下一步」，等待下载和解析（链接前后空白会被清理）。
4. 重复导入同一订阅时，App 会识别已有配置并提示切换，不会重复添加。

### 7.2 导入本地 YAML / 单个节点

- 本地 YAML：通过导入入口选择配置文本/文件（本地配置无远程更新来源，可手动编辑）。
- 单节点：右上角 `+` →「添加节点」→
  - 「从剪贴板导入节点链接」（可一次多行，如 `trojan://…`）；
  - 「扫码导入节点链接」；
  - 「手动填写」：选 `Protocol`、填名称/地址/端口与协议字段后保存。
- 重复节点不会反复添加；**名称不同但连接参数相同的节点也可能被判重**（#5）。

### 7.3 选择节点并连接

1. 导入成功后，主页点「选择节点」，展开策略组，选择具体节点或自动选择组；需要时刷新延迟。
2. 返回主页，点击中央连接按钮。
3. 首次连接时在系统弹窗中**允许 Nextin 添加 VPN 配置**并完成系统认证。
4. 状态变为「已连接」后，再用浏览器或其他 App 访问目标服务；再次点击按钮断开。
5. 默认先走**规则模式**；主页可切换订阅、节点与模式。

### 7.4 更新订阅

- 个人中心「服务配置」中长按/左滑配置 →「更新订阅」；节点页也有更新入口。
- 编辑页可改名称/链接、开启「自动更新订阅」。
- 「一键还原」只清空自定义名称与本地覆写，**不会删除**订阅链接；与「更新订阅」不同。

### 7.5 Deep Link 一键导入

- `clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml`
- `nextin://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml`
- 适配网页按钮/二维码；导入后仍需手动选节点并连接，且需用户确认来源。

---

## 8. 常见失败原因与排查

来源 #3（wiki「导入错误与解决办法」）与 #10（nextinnet.org 排错）。

### 8.1 错误码速查

| 提示 / 错误码 | 含义 | 处理 |
| --- | --- | --- |
| HTTP 403 | 服务器拒绝访问，常见于服务商**客户端白名单** | 确认服务商是否允许 Nextin/Clash；重新复制完整链接 |
| HTTP 401 | 需要身份验证，订阅密钥缺失/失效 | 重新登录服务商用户中心取最新链接 |
| HTTP 404 | 地址不存在，链接被截断或已更换 | 重新复制最新链接 |
| HTTP 429 | 请求过于频繁 | 停止反复点击，等待后重试 |
| HTTP 5xx（500–504） | 服务端/上游异常、维护、过载 | 查公告、稍后重试；本地改 YAML 无法修复 |
| 不是有效的 Clash 配置 / YAML | 内容无法作为配置解析 | 重新导出 Clash/Mihomo 订阅；检查 `proxies`/`proxy-groups` |
| 超时 / 网络错误 / 无法找到服务器 | 下载未完成、DNS、网络不可达 | 换网络重试，核对域名 |
| HTTPS 证书校验失败 | 手机时间错误或服务端证书问题 | 校准时间；**不要**为导入关闭证书校验 |
| 文件为空 / 内容无法识别 / 编码不支持 | 空文件、非 UTF-8、导入压缩包或网页 | 重新导出 UTF-8 文本配置 |
| 未识别到可导入的节点链接 | URI 被截断、混入说明文字、协议不支持 | 核对 URI 前缀清单，逐行检查 |
| 配置内容过大 | 超过 App 上限 | 精简订阅，不要展开大型规则集 |
| 订阅解密失败 / 缺少订阅密码 | 服务商启用了订阅加密，参数不匹配 | 向服务商确认密码/secret |

### 8.2 分层排查流程

1. **看最终返回内容，而不是只看 URL**：把订阅链接粘到浏览器打开。
   - 看到服务商网页、套餐页、登录页 → 不是订阅链接；
   - 看到验证码、错误页、空白 → 客户端同样解析不了；
   - 看到 YAML 或多行节点 URI → 进入第 2 步。
2. **检查结构**：
   - YAML：有 `proxies`、`proxy-groups`，`rules` 能指向分组；能被常规 YAML 解析器回读；
   - 节点文本：每行是完整 URI，未被截断、没混入说明文字；
   - Base64：解码后是节点 URI 列表（解码失败或还是网页 → 无效）。
3. **检查服务商侧**：后端 API 对用户所在网络可达（不只是服务器本机）、Panel Type 与实际面板一致、
   Node UA 使用 `meta/xxxx` 或 `clash/xxxx` 之类返回 Clash/Mihomo 结构、订阅加密参数一致（#10）。
4. **清理脏字符**：去掉链接前后空格、换行、聊天软件附加字符；核对是否被截断。
5. 仍失败：把**错误码、提示文字、时间、Wi-Fi/移动网络、操作步骤**发给服务商；截图前遮住订阅链接
   与口令（订阅链接本身就是访问凭据）。

### 8.3 最容易踩的坑

- 把服务商**登录页/购买页**当订阅（必然「不是有效的 Clash YAML」）。
- 链接返回 **HTML 错误页**（403/502 页面）而不是配置文本。
- 自维护 YAML 缺 `proxies` 或 `proxy-groups`、缩进错误、节点重名、策略组引用不存在的节点。
- 导入压缩包/图片；文件不是 UTF-8。
- 在**地区不符的 App Store** 查找/更新 App，或把 iOS 教程套到 tvOS/macOS（#11）。

---

## 9. 为什么 StellaVC 不能直接导入（明确结论）

- Nextin 的协议集合由 **Clash Meta 内核**决定（#13 描述、#14/#15 mihomo 协议文档），是一组固定的
  代理协议实现；**没有“自定义协议/插件协议”导入入口**，订阅格式只有 Clash YAML 与节点 URI（#1）。
- StellaVC/1 是自研协议：QUIC（RFC 9000/9001）+ TLS 1.3 混合后量子 `X25519MLKEM768` + 双向证书认证
  （服务端 Ed25519 证书 + 客户端 mTLS），应用层有自己的 `HELLO`/`HELLO_ACK`、数据帧、UDP DATAGRAM
  封装与错误码（见 `docs/03-protocol-spec.md`）。Nextin 没有任何字段能表达“用 QUIC 跑 StellaVC 帧”、
  “校验证书 SPKI”“走混合后量子组”这些语义。
- 节点 URI 清单（#1）与 App Store 协议清单（#13）里**都不存在 StellaVC**；把 StellaVC 包装成 `vmess://`/`vless://`
  只会得到“能导入但连不上”的假节点，属于错误配置与对外失实宣传。

**禁止事项（本项目红线）：**

1. 不得把 StellaVC 流量伪装成 VMess/VLESS/其他协议格式；
2. 不得声称“Nextin 支持 StellaVC”或“StellaVC 已兼容 Nextin”；
3. 不得为了让 YAML 看起来“被支持”而伪造 `type:` 或塞入无意义字段；
4. 对外只描述**桥接**：Nextin 连的是 SOCKS5 桥或 Trojan 兼容平面，StellaVC 保护的是桥/服务端之间那一跳。

---

## 10. 桥接路径一：局域网 `stellavc-bridge` + `type: socks5`

### 10.1 架构

```
Apple 设备（Nextin）               同一局域网（Wi-Fi/有线）           常开主机（软路由 / 树莓派 / 常开 PC）
┌──────────────────────┐  SOCKS5/TCP  ┌─────────────────────────────────────────────┐
│ Nextin（Clash Meta） │ ───────────▶ │ stellavc-bridge                                  │
│ 节点：type: socks5   │ 192.168.1.10 │  ├─ SOCKS5 监听（默认 0.0.0.0:1080）          │
│ （家庭桥接）          │    :1080     │  └─ StellaVC 客户端核心（mTLS + 混合后量子 KE）    │
└──────────────────────┘              └──────────────────┬──────────────────────────┘
                                                          │ QUIC/UDP 443（StellaVC/1）
                                                          ▼
                                                   StellaVC/1 服务端（公网）
```

- Apple 设备到桥之间：普通 SOCKS5（局域网内，**不加密**）。
- 桥到服务端：完整 StellaVC/1（TLS 1.3 混合 KE + mTLS + AEAD）。
- 适用：家庭网关/软路由/树莓派/常开 PC 与 Apple 设备在同一局域网；Apple TV 这类不能装 StellaVC 客户端
  的设备也能用。

### 10.2 配置步骤

1. 在常开主机上部署 `stellavc-bridge`（规划位置 `cmd/stellavc-bridge`；按简报 §6 目录约定）。它 =
   StellaVC 客户端核心 + SOCKS5 服务端：
   - 用部署 CA 签发的客户端证书完成 mTLS；
   - 监听 `0.0.0.0:1080`（或自定义端口），**只绑定到局域网接口**；
   - 建议启用 SOCKS5 用户名/口令认证（仅局域网防御，不是 StellaVC 的替代身份）。
2. 在 Nextin 中导入订阅（推荐由服务端 `GET /api/v1/sub/{token}/clash` 生成，见 §12），或手动添加
   节点：`Protocol: SOCKS5`，地址=桥主机局域网 IP，端口=1080，填用户名/口令。
3. 连接后验证：选择该节点 → 主页连接 → 浏览器访问 `https://example.com` 是否成功；在桥主机上
   看 StellaVC 连接日志与 SOCKS5 连接日志。

### 10.3 Nextin 侧 YAML（由 `internal/sub` 渲染，等价形态）

```yaml
mixed-port: 7890
log-level: info
mode: rule
proxies:
    - name: 家庭桥接
      type: socks5
      server: 192.168.1.10
      port: 1080
      username: bridge          # 可选；与 password 成对出现
      password: <随机口令>       # 可选；不要复用任何 StellaVC/管理凭据
      udp: true                 # 仅当桥实现了 SOCKS5 UDP ASSOCIATE
proxy-groups:
    - name: PROXY
      type: select
      proxies:
        - 家庭桥接
        - DIRECT
rules:
    - MATCH,PROXY
```

生成方式（`internal/sub`）：

```go
cfg := sub.Config{
    Nodes: []sub.Node{{
        Type: sub.NodeSocks5,
        Name: "家庭桥接",
        Server: "192.168.1.10",
        Port: 1080,
        Username: "bridge",
        Password: bridgePassword, // 随机生成、仅用于局域网 SOCKS5
        UDP: true,
    }},
}
yamlBytes, err := cfg.Render()
```

### 10.4 约束与注意

- **必须同一局域网**：Apple 设备要能路由到桥主机；跨 NAT/公网暴露 SOCKS5 是危险做法，不推荐。
- **桥必须常开**：设备休眠/路由重启会导致 Nextin 侧连接失败（表现为节点超时）。
- **防火墙放行** TCP/1080（或自定义端口），限制来源网段（仅家庭 LAN）。
- **UDP 语义**：`socks5` 的 `udp: true` 只在桥实现 SOCKS5 UDP ASSOCIATE 时有效。若桥只做 TCP：
  HTTP/3、QUIC、部分游戏与 UDP DNS 会失败——按需在规则里把 UDP 流量交给 `DIRECT` 或换支持 UDP 的桥。
- **局域网那一段是明文 SOCKS5**：同网段的攻击者可以嗅探/劫持 Apple 设备↔桥的流量；SOCKS5 的
  user/pass 也是明文传输。桥只应监听内网，且用户名/口令要随机、仅限该用途。
- **StellaVC 的保护范围**：仅桥→服务端。终端到桥的明文段属于剩余风险，写进部署说明。
- 与 Nextin 自带的「局域网代理共享」（#7）方向相反：那个是“别的设备用 Nextin 当代理”，本方案是
  “Nextin 用外部 SOCKS5”，二者概念不要混淆。

### 10.5 故障排查

| 现象 | 可能原因 | 处理 |
| --- | --- | --- |
| Nextin 节点超时 | 桥主机未运行/端口未监听/防火墙拦截 | 在桥主机 `ss -lntp` 看 1080；同网段其他机器 `Test-NetConnection` |
| 能连但所有网站失败 | 桥的 StellaVC 客户端未连上服务端（mTLS/混合组失败） | 看桥日志：证书、SPKI 固定、`policy_result` 是否混合 |
| 认证失败 | Nextin 侧用户名/口令与桥不一致 | 核对 YAML/手动表单字段 |
| HTTP 能用、部分 App 不能用 | UDP 未支持或规则把 UDP 送进 socks5 | 改 `udp: true` 或规则分流 |
| 只有部分设备能连 | 不同 VLAN/访客 Wi-Fi 隔离 | 同网段部署或调整路由/AP 隔离 |

---

## 11. 桥接路径二：服务端可选 Trojan-over-TLS 1.3 兼容平面

### 11.1 架构与设计意图

```
Nextin（Clash Meta）── TLS 1.3（强制组 X25519MLKEM768）+ Trojan 口令 ──▶ StellaVC 服务端
                                                                          └─ 兼容平面（internal/compat）
                                                                             仅口令认证，非 mTLS
```

- Nextin **原生支持 Trojan**（#1、#13），因此这一路径不需要 Nextin 侧做任何“伪装”。
- 服务端兼容平面按标准 **Trojan over TLS 1.3** 实现：TLS 层复用 Go `crypto/tls`，与应用层 QUIC 平面
  并列；口令认证取代 mTLS。
- **关键设计：服务端只提供混合 TLS 组**（`X25519MLKEM768`）。如果客户端 TLS 栈不支持该组，
  **TLS 握手直接失败**——这是设计目标：**可见失败，不静默降级**。
  绝不允许“为了兼容旧客户端”而在兼容平面回退到纯经典组（那样会丢失 PQ 保护，且用户无从察觉）。
- 客户端支持与否取决于 Nextin 所用 Clash Meta/Go 构建版本的默认 TLS 组（Go 1.24+ 默认首选
  `X25519MLKEM768`）。**本次未核验 Nextin 1.4.2 的具体 Go 版本**，因此该路径是“满足条件才可用”，
  不能承诺所有 Nextin 版本都能握手成功。

### 11.2 Nextin 侧 YAML（由 `internal/sub` 渲染）

```yaml
proxies:
    - name: 兼容平面
      type: trojan
      server: vpn.example.com
      port: 443
      password: <兼容平面专用口令>
      sni: vpn.example.com
      udp: true
      # fingerprint: <服务端证书 SHA-256 指纹>   # 可选：证书指纹固定
      # skip-cert-verify: true                   # 不推荐；仅调试
```

生成方式：

```go
cfg := sub.Config{
    Nodes: []sub.Node{{
        Type:     sub.NodeTrojan,
        Name:     "兼容平面",
        Server:   "vpn.example.com",
        Port:     443,
        Password: compatPassword,
        SNI:      "vpn.example.com",
        Fingerprint: serverCertSHA256, // 可选；必须是 64 位十六进制（完整证书 SHA-256）
        UDP:      true,
    }},
}
yamlBytes, err := cfg.Render()
```

`internal/sub` 的校验规则（与代码一致）：

- `trojan`：`password` 必填；`fingerprint` 若填写必须是 64 位十六进制，统一规范化为
  `AA:BB:…` 大写冒号分隔形式；`sni`/`skip-cert-verify`/`udp` 可选。
- `socks5`：`username`/`password` 必须成对；`sni`/`fingerprint`/`skip-cert-verify` 非法（SOCKS5 无 TLS）。
- 节点名自动去重；输出顶层只含 `mixed-port`/`log-level`/`mode`/`proxies`/`proxy-groups`/`rules`，
  **不含任何管理平面凭据**。

### 11.3 启用条件与运维

- 兼容平面默认**关闭**；需要时由管理员在服务端显式开启，并单独配置口令与监听端口（建议独立端口）。
- 口令：高熵、可轮换；泄露=该账号完全被接管（没有设备级证书吊销能力）。
- 服务端证书：可用部署 CA 签发，Nextin 侧可用 `fingerprint` 固定；若用公共域名证书也可，但
  **不要把 StellaVC 的 mTLS 客户端证书/SPKI 固定当成这一平面的身份机制**。
- 若某类 Nextin 客户端握手失败：**不要**放宽服务端 TLS 组策略；文档应引导用户改走路径一
  （局域网桥），或升级客户端。

### 11.4 适用范围

- 适合：Apple TV/无法部署桥、又必须用 Nextin 的场景；临时兼容。
- 不适合：需要 StellaVC 完整身份保证（mTLS、设备吊销、SPKI 固定）的生产场景——请用路径一或原生 StellaVC 客户端。

---

## 12. 订阅接口与渲染实现约定

设计基线（`docs/00-design-brief.md` §2、§5）：

- 订阅接口：`GET /api/v1/sub/{token}`（JSON profile）与 `GET /api/v1/sub/{token}/clash`（mihomo YAML）。
- 令牌：高熵、哈希后存储、可撤销/轮换；响应 `Cache-Control: no-store`；**令牌不写入日志**。
- 两条桥接路径分别生成 YAML（路径一生成 `type: socks5` 节点，路径二生成 `type: trojan` 节点）；
  同一份订阅也可以同时包含两类节点，由用户在选择节点时决定。

`internal/sub/clash.go` 的职责边界：

| 关注点 | 实现 |
| --- | --- |
| 输入 | `sub.Config{Nodes, MixedPort, LogLevel, Mode, Rules}` |
| 节点类型 | `sub.NodeSocks5`（桥接）/ `sub.NodeTrojan`（兼容平面） |
| 输出 | `proxies` + `proxy-groups`（`PROXY` = 全部节点 + `DIRECT`）+ `rules`（默认 `MATCH,PROXY`） |
| 去重 | 重名节点自动改为 `原名 (2)`、`原名 (3)`…，策略组引用去重后的名字 |
| 转义 | 全部字符串经 `gopkg.in/yaml.v3` 编码；中文、`#`、`:`、引号、`[`、`&`、`*`、`|`、`>` 等均可回读 |
| 凭据卫生 | 结构体不含订阅令牌/后台口令/Passkey/TOTP/私钥字段；输出只含节点连接参数 |
| 校验 | 空节点、空节点名、控制字符、缺 server/port/password、非法指纹、非法 log-level/mode/mixed-port 均报错 |

> 注意：`cmd/stellavc-bridge`（路径一）与 `internal/compat`（路径二）按简报 §6 目录约定规划；截至本文写作
> 时仓库中尚未落地这两个目录，**实现状态以代码合入为准**。本文描述的是协议与安全要求，不是“已完成”
> 的声明。

---

## 13. 风险说明（必须随文档一起对外）

1. **Trojan 口令认证弱于 StellaVC 的 mTLS。**
   - Trojan 平面是单因素口令：知道口令即可连接，服务端无法区分设备；
   - 没有 StellaVC 的客户端证书链、SPKI 固定、CA 校验证书与吊销；
   - 口令泄露/被钓鱼后，只能改口令（会影响所有用户），没有单设备吊销；
   - 口令可能被暴力/撞库尝试，需要服务端限速与告警；
   - 因此兼容平面**不能**宣传为“与 StellaVC 同等安全”，只能在验证过混合 TLS 组握手成功后作为兼容手段。
2. **`masquerade`（伪装/回落站点）与 TLS 指纹不是匿名保证。**
   - 伪装只在“被主动探测”时降低识别特征，不改变流量本身可被观察的事实；
   - TLS 指纹（uTLS）只影响 ClientHello 形态，不提供不可观测性；服务端实现特征、证书、SNI、
     包大小/时序、连接存在性、目标地址（服务端可见）仍然暴露；
   - 被动全局观察者可通过 IP、端口、SNI、流量模型做关联；终端被控时任何代理都无法保护；
   - **不要**使用“抗封锁”“隐身”“不可检测”等表述；本项目只承诺：StellaVC 数据面是标准 TLS 1.3 AEAD +
     混合后量子密钥交换，身份是 mTLS，元数据边界见 `docs/02-threat-model.md`。
3. **混合 TLS 组只保护密钥交换，不保护认证与元数据。**
   - `X25519MLKEM768` 让“先记录密文、等量子计算机”的攻击在任一算法仍安全时保持安全；
   - 但长期身份目前仍是 Ed25519（ML-DSA 证书未启用），口令/证书管理、元数据、终端安全不在其保护范围。
4. **路径一的局域网段是明文 SOCKS5。**
   - Apple 设备↔桥之间没有 StellaVC 保护；SOCKS5 认证也是明文；
   - 同网段攻击者可嗅探/篡改/复用代理；必须限制监听接口与来源、使用随机口令；
   - 该风险在部署文档中必须写明，不能因为“家里局域网”而省略。
5. **兼容平面的可用性依赖客户端 TLS 栈。**
   - 若 Nextin 版本不支持 `X25519MLKEM768`，握手失败是**预期行为**；不要为此降级服务端配置。

---

## 14. 未核实项 / 待办

| 项 | 状态 | 说明 |
| --- | --- | --- |
| App Store 商品页正文 | **未直接核验** | 直接抓取被重定向到商店首页；已用 Apple iTunes Lookup JSON 替代核验身份/版本/描述 |
| Apple TV / Apple Silicon Mac 可用性 | **部分未核验** | `nextinnet.org/download/` 提到 Apple TV 与 Apple Silicon Mac；Apple Lookup 未返回 tvOS 条目，需按地区商店页核验 |
| Nextin 1.4.2 所用 Go/mihomo 版本 | 未核验 | 决定兼容平面能否协商 `X25519MLKEM768`：需要真机握手测试 |
| Nextin 对 YAML `type: socks5` 的运行时行为 | 内核层推断 + 官方表单佐证 | wiki 未逐字承诺 YAML `type`；需真机导入验证（用 `internal/sub` 渲染的样例） |
| SOCKS5 UDP ASSOCIATE 与 Nextin 的 `udp: true` 组合 | 未核验 | `stellavc-bridge` 落地后实测 HTTP/3 与 UDP 应用 |
| `nextin://install?module=...` 各模块参数边界 | 已读官方说明 | 详见 #4；不影响本方案的订阅导入 |
| 平台名称口径统一 | 待确认 | 简报 §5 写“iOS/iPadOS/Apple TV”；本文件按 Apple 官方接口把 iOS/iPadOS 列为已核实，Apple TV 标注待核验 |

---

## 15. 参考链接（访问日期均为 2026-12-12）

Nextin 官方/文档：

- 支持的导入格式：<https://wiki.nextinnet.com/guide/subscriptions>
- 快速开始：<https://wiki.nextinnet.com/guide/quick-start>
- 导入错误与解决办法：<https://wiki.nextinnet.com/guide/import-errors>
- Deep Link：<https://wiki.nextinnet.com/guide/deeplink>
- 添加单个节点：<https://wiki.nextinnet.com/guide/nodes>
- 订阅与配置管理：<https://wiki.nextinnet.com/guide/subscription-management>
- 局域网代理共享：<https://wiki.nextinnet.com/guide/lan-proxy-sharing>
- Nextin 文档中心：<https://nextinnet.org/>
- 支持哪些订阅格式：<https://nextinnet.org/guides/supported-formats/>
- 订阅链接导入失败排查：<https://nextinnet.org/troubleshooting/subscription-import-failed/>
- 下载与 App Store 核验：<https://nextinnet.org/download/>

App Store / Apple：

- Nextin 商品页：<https://apps.apple.com/tw/app/nextin/id6754002454>（直接抓取被重定向，见 §2 #12）
- iTunes Lookup（官方 JSON）：<https://itunes.apple.com/lookup?id=6754002454&country=tw>

mihomo（Nextin 内核上游，字段语义）：

- SOCKS 出站：<https://wiki.metacubex.one/config/proxies/socks/>
- Trojan 出站：<https://wiki.metacubex.one/config/proxies/trojan/>
- TLS 配置（`fingerprint` 语义）：<https://wiki.metacubex.one/config/proxies/tls/>

项目内：

- 设计基线：`docs/00-design-brief.md` §5
- 协议规范：`docs/03-protocol-spec.md`
- 威胁模型：`docs/02-threat-model.md`
- YAML 渲染实现：`internal/sub/clash.go`、`internal/sub/clash_test.go`

---

## 16. 实测：与 mihomo（Nextin 内核）互操作通过（2026-12-12）

> 本节是**真实执行结果**，不是设计推断。执行命令与取证日志均可复现。

```powershell
powershell -ExecutionPolicy Bypass -File bench/compat_mihomo.ps1 -SkipDownload
```

| 项目 | 实际值 |
| --- | --- |
| mihomo | `Mihomo Meta v1.19.34 windows amd64 with go1.26.11`（Nextin 内核上游） |
| compat 监听 | `127.0.0.1:43106`，`policy=hybrid-required` |
| mihomo 出站 | `type: trojan`，`sni: localhost`，`skip-cert-verify: true`，`udp: true` |
| 结果 | `RESULT: PASS` |
| HTTP | `status=200`，`body=stellavc-compat-ok` |
| UDP | `udp echo: stellavc-udp-echo-probe`（Trojan UDP ASSOCIATE 往返） |
| 协商组 | `X25519MLKEM768`（服务端统计 `Groups={X25519MLKEM768=4}`，mihomo 触发增量 `hybrid+2 classic+0`） |

结论与边界：

1. **内核层互操作已验证**：mihomo（Go 1.26，默认启用 `X25519MLKEM768`）能与本服务端的 Trojan/TLS 1.3 兼容平面完成混合后量子握手，并正常转发 TCP 与 UDP；服务端在 `hybrid-required` 下没有出现经典组会话。
2. **Nextin App 本体未在真机（iOS/Apple TV）上导入测试**：本次验证的是 Nextin 依赖的同一内核。若 Nextin 1.4.2 内置的 Go 版本低于 1.24（不默认启用混合组），在 `hybrid-required` 下会**握手失败**——这是设计目标（可见失败、不静默降级），应改用「局域网 SOCKS5 桥」路径，或把服务端策略显式调整为 `hybrid-preferred`（会记录降级）。
3. 兼容平面依然只是**兼容模式**：Trojan 单口令认证，无设备级身份与吊销，弱于 StellaVC 协议的 mTLS；不要把它的可用性当成完整安全等价。
4. 复现取证：`test/compat/.run/` 下保留 mihomo 配置、harness 日志、probe 输出。
