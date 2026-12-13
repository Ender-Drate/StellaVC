## 关联 Issue

Closes #23

## 改动要点

1. **服务端配置**（`internal/server/config.yaml` 可写，默认=调优前行为）：
   `initial_stream_window`（512 KiB）、`max_stream_window`（8 MiB）、`initial_connection_window`（2 MiB）、`max_connection_window`（32 MiB）、`relay_buffer`（32 KiB）。零值回退默认，既有配置文件无需修改。
2. **客户端 profile**：新增同名四个窗口字段（可选），用于高 BDP 链路调优；默认与旧常量一致。
3. **relay 缓冲池**：由包级常量改为 `Server.relayPool`，按配置大小创建。
4. **校验与单测**：初始窗口不得大于上限；窗口 16 KiB..1 GiB；relay 16 KiB..1 MiB；新增 `internal/server/config_flow_test.go` 覆盖默认回退与非法值。
5. **基准**：`TestNetemWindowAB` 增加 `server-only` / `client-only` / `windows-only` / `relay-only` 四组对照；**下载改用独立连接**（此前上传后的状态会污染下载测量，导致假异常）。
6. `docs/09-performance.md` §6 记录 A/B 与结论。

## A/B 数据（仿真，20/100 ms RTT，无丢包，单流，双向独立连接）

| 配置 | RTT | 上传 (MB/s) | 下载 (MB/s) |
| --- | --- | --- | --- |
| baseline | 20 ms | 60.7 | 62.5 |
| tuned（4/32/16/128 MiB + relay 128 KiB） | 20 ms | 66.9 | 64.9 |
| windows-only | 20 ms | 67.1 | 61.6 |
| relay-only | 20 ms | 61.8 | 60.5 |
| baseline | 100 ms | 7.59 | 7.60 |
| tuned | 100 ms | 8.30 | 8.28 |
| windows-only | 100 ms | 8.30 | 7.97 |
| relay-only | 100 ms | 7.97 | 7.96 |

结论：

- **窗口是唯一有效项**：上传 +10%（20 ms）、+9%（100 ms），下载相近；收益来自初始窗口更快爬升。
- **relay 32→128 KiB 无收益**，保持 32 KiB 默认，避免每流内存翻倍。
- 默认值暂不改：~10% 收益仍缺真实网络样本；文档给出高 BDP 的推荐值，部署可显式开启。

## 测试

```
$ go vet ./...                     # 0
$ go test ./... -count=1           # 全绿
$ go test ./internal/server -run TestFlowControl -v   # 新增用例全过
$ NVP_NETEM=1 go test ./test/perf -run TestNetemWindowAB -v
--- PASS: TestNetemWindowAB (39.6s)
```

## 自查

- [x] 默认配置行为不变（零值回退；旧 config.yaml 照常工作）
- [x] 新增字段有校验、有单测；无秘密/无状态改动
- [x] 基准的下载改用独立连接，消除跨方向污染
- [x] 破坏性变更：无（新增可选字段 + 新增 API `Client.Close` 已于 P1a 合并）

## 已知边界 / 未测

- **内核 UDP 收发缓冲**未改：Windows 上 `SetReadBuffer` 不可靠，需 Linux 主机验证后再做。
- **丢包场景**下的窗口调优未做（P1a 显示 5%/方向丢包是主要杀手，需 FEC/拥塞控制层面解决，quic-go 0.66 未暴露 CC 选择）。
- 真实外网列仍缺（`api.builddream.top:8443/udp` 按运营要求未开放）；本 PR 数据全部为仿真，已在文档标注。
