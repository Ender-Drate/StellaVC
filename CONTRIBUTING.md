# 贡献流程（强制）

本仓库的每一次改动都必须走 **Issue → 分支 → PR → 自查 review → squash 合并**。这是硬性要求，不接受"先推上去再说"。

> 唯一例外：仓库的第一个版本（v1.0.0 导入提交）由维护者直接推送。此后任何提交——包括维护者本人的一行文档修正——都必须走下面的流程。

## 0. 开工前先与云端对齐

```bash
git fetch origin --prune
git status --short                 # 必须干净
git log --oneline -1 origin/main   # 记住基线
```

本地不干净或落后于 `origin/main` 时，先备份（`git stash -u` / `git diff > bak.patch`），再 `git reset --hard origin/main`，不要基于过期代码开工。

## 1. 先建 Issue

Issue 只描述**问题或需求**，不写实现方案。正文必须包含四段：

| 段 | 内容 |
| --- | --- |
| 现象 | 用户/维护者看到什么 |
| 复现 | 步骤、命令、关键日志（贴原文） |
| 期望 | 修好后应该是什么样 |
| 验收 | 用什么命令或检查证明完成 |

## 2. 从 main 切分支（一个 issue 一个分支）

分支前缀固定：`fix/` `feat/` `ux/` `security/` `docs/` `tools/`。

```bash
git checkout -b fix/subscription-rotation origin/main
```

## 3. 实现并自检

- `go vet ./...` 与 `go test ./... -count=1` 必须通过；涉及协议/密码学/认证的改动需补充对应测试。
- 只改这个 issue 范围内的文件；顺手发现的其他问题另开 issue。
- 提交信息一句话说明改了什么，正文列要点，末尾写 `(#issue号)`。

```bash
git add -A
git commit -F commit-msg.txt
git push -u origin fix/subscription-rotation
```

## 4. 开 PR

PR 正文必须包含：

- `Closes #<issue号>`
- 改动要点
- 测试命令与实际输出
- 已知边界（没覆盖的部分要明说）
- 破坏性变更（如有）必须显式标注

## 5. 自查 review

```bash
gh pr diff <号> --name-only
gh pr review <号> --comment --body-file self-review.md
```

自查清单：

1. 只动了这个 issue 说的东西；
2. 异常路径有兜底，失败不留半成品；
3. 没有密钥、令牌、`state/`、`dist/`、`_smoke/` 或个人路径进仓库；
4. 自检命令真的跑过，输出贴进 PR；
5. 破坏性变更已标注。

## 6. squash 合并并确认 issue 关闭

```bash
gh pr merge <号> --squash --delete-branch --subject "一句话总结 (#<issue号>)"
git checkout main && git pull --ff-only
gh issue list --state all --limit 5
```

## 红线

- 禁止直接 push 到 `main`（分支保护已开启）。
- 禁止把多个无关改动塞进一个 PR。
- 禁止伪造测试结果；未验证的功能必须在 PR 与 `docs/08-limitations.md` 中如实标注。
- 禁止提交任何私钥、订阅令牌、TOTP/Passkey 秘密、`master.key` 或真实用户数据。

## 安全相关改动

涉及 `internal/wire`、`internal/svccrypto`、`internal/admin`、`internal/server` 的认证/密钥/会话逻辑时，PR 必须额外包含：

- 威胁模型影响说明（是否改变 [docs/02-threat-model.md](docs/02-threat-model.md) 中的假设）；
- 拒绝路径的测试（篡改/重放/降级/未认证/过期）；
- 日志是否泄露秘密的自查结论。
