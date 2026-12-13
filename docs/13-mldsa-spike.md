# 13 · ML-DSA-65 身份 spike（P2a）

> 时间：2026-12-13
> 目标：验证"用标准库把长期身份换成后量子签名"的可行性、代价与兼容性；**不切换默认算法**。
> 结论先行：技术上已可用（Go 1.27 原生支持），代价是握手从 4.0 KB 增到 20.9 KB（~4.2×），本地握手 +1.1 ms；pin/降级策略无需改动；建议作为可选 `identity: mldsa`，默认仍用 Ed25519。

---

## 1. 现状与动机

- 会话密钥交换已是混合 PQ（`X25519MLKEM768`），"录现在、解未来"已被缓解；
- 但长期身份（CA/服务端/设备证书）仍是 **Ed25519**：未来量子计算机可从公钥恢复私钥，从而伪造同一 SPKI 的证书，**pin 也挡不住**；
- Go 1.27 标准库已提供：`crypto/mldsa`（FIPS 204）、`crypto/x509`（MLDSA44/65/87 证书）、`crypto/tls`（`signatureMLDSA`）。

## 2. 实现（仅标准库）

新增 `internal/svccrypto/mldsa.go` 与 `pki.go` 的最小扩展：

- `KeyAlgorithm`：`ed25519`（默认）/ `ml-dsa-65`；
- `NewSignerWith(alg)`：`mldsa.GenerateKey(mldsa.MLDSA65())`；
- `NewCAWith(cn, ttl, alg)`、`IssueServerWith(...)`、`IssueClientWith(...)`：与现有 Ed25519 路径共用模板与 PEM 编码；
- 原有 `NewCA` / `IssueServer` / `IssueClient` 行为不变（内部委托给 `*With(..., ed25519)`）。

> 没有自研密码学：签名/验签、PKCS#8、X.509、TLS 全部由 Go 标准库完成。

## 3. 实测（Windows 11 / Ryzen 7 9800X3D / Go 1.27.5 / net.Pipe）

### 3.1 证书与密钥体积

| 对象 | Ed25519 | ML-DSA-65 | 倍数 |
| --- | --- | --- | --- |
| CA 证书 DER | 336 B | 5 526 B | 16.4× |
| 服务端证书 DER | 384 B | 5 573 B | 14.5× |
| 设备证书 DER | 365 B | 5 554 B | 15.2× |
| 服务端私钥 PEM | 119 B | 128 B | 1.1×（seed 形式 PKCS#8） |
| 公钥算法 / 签名算法 | Ed25519 / Ed25519 | ML-DSA / ML-DSA-65 | — |

### 3.2 TLS 1.3 mTLS 握手（`hybrid-required`，实测协商 `X25519MLKEM768`）

| 身份 | 握手字节（双向合计） | 握手耗时（中位数，5 次） |
| --- | --- | --- |
| Ed25519 | 4 009 B | 0.52 ms |
| ML-DSA-65 | 20 877 B | 1.65 ms |
| 差值 | **+16 868 B（+4.2×）** | **+1.13 ms** |

握手字节包含双方证书与 CertificateVerify 签名（ML-DSA-65 签名 3 309 B，Ed25519 64 B）。

### 3.3 pin 与策略兼容性

| 检查 | 结果 |
| --- | --- |
| SPKI SHA-256 pin（64 hex） | 正常，PEM 往返后不变 |
| 错误 pin | 握手失败（`pin mismatch`）✅ |
| ML-DSA CA 校验 ML-DSA 设备证书 | 通过，服务端 `check` 回调被调用 ✅ |
| `hybrid-required` 策略 | 仍协商混合组，未因签名算法改变 ✅ |
| 0-RTT / session ticket | 仍禁用（每次握手都做 ML-KEM 封装）✅ |

## 4. 代价分析

- **握手体积**：+16.9 KB。100 ms RTT、10 Mbps 链路上约 +14 ms 序列化；1 Mbps 链路上约 +135 ms。1280 MTU 下约多 14 个包，但仍可能落在初始拥塞窗口内（每方向 ~9 KB < 10×1200 B），不必然多一个 RTT——需真实网络验证。
- **CPU**：本地 +1.1 ms/握手；移动端/ARM 会更慢（未测）。
- **存储**：每张证书 ~5.5 KB，PKI 目录变大但可忽略。
- **兼容性**：客户端必须用 Go ≥ 1.27 构建（`crypto/tls` 支持 MLDSA 签名）；旧客户端会**可见地**握手失败，不会静默降级。Nextin/Trojan 兼容平面不受影响（可继续用 Ed25519）。
- **管理面**：SPKI pin 值会变，切换算法后所有设备必须重新订阅/更新 profile。

## 5. 集成建议（留给 P2b）

1. 配置项 `identity: ed25519 | ml-dsa-65`（服务端 `config.yaml`），`stellavc-server init --identity` 决定 CA 与证书算法；
2. 设备证书算法跟随部署；profile 增加 `identity` 提示（客户端据此选择支持版本）；
3. 迁移：**不能**在同一个监听上混用 Ed25519 客户端与 ML-DSA 服务端证书（旧客户端无法验证 ML-DSA 签名）。可选方案：
   - 新部署/新 CA + 协调窗口内重新订阅（推荐先做）；
   - 双监听/双端口过渡（成本高，暂不建议）；
   - 复合证书（Ed25519+ML-DSA）尚无互操作标准，不做。
4. 与 P2b（短证书/自动续期/吊销分发）一起落地：ML-DSA 证书更大约 5.5 KB，续期频率提高时要评估带宽；
5. 客户端平台先确认：Go 1.27 是硬门槛；下一轮在 Linux/ARM 上补握手耗时与体积复测。

## 6. 结论

- **可行**：标准库即可签发与验证 ML-DSA-65 证书，mTLS、pin、混合 KE、降级策略全部兼容；
- **代价可控但非零**：握手 +4.2×，首次连接时延 +1 ms（本地），移动端需实测；
- **建议**：保持 Ed25519 为默认，提供可选 `identity: mldsa`；等 P2b 的证书生命周期管理与真实网络数据齐备后再讨论默认切换。
