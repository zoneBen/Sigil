# 状态文件与配额机制

## 1. 目标与边界

状态文件 `sigil.state` 记录某台机器上某张许可证的用量与时间锚点。它由 Agent 落盘，但**内容由 Core 加解密与校验**，Agent 只负责搬运字节。

需要防住的攻击：

| 攻击 | 防护 |
| --- | --- |
| 直接编辑用量数字 | 密文 + HMAC-SM3 校验 |
| 用旧状态覆盖新状态（回滚） | `last_seen` + `global_tick` |
| 删除状态文件重新开始 | 独立锚点文件中的 `reset_count` |
| 修改系统时钟回拨 | `now + skew >= last_seen` |
| 跨天/跨月不归零导致配额永不过期 | Core 自动识别窗口键变化并清零 |

**不防**：删除主状态文件与锚点文件（离线环境无法取证）、调试进程直接修改内存。详见 [security-model.md](security-model.md)。

## 2. 二进制布局

状态文件与锚点文件使用相同结构，仅 magic 不同：

```text
偏移   长度   字段                 说明
0      4      magic                "SGS1"（状态）或 "SGA1"（锚点）
4      1      version              固定为 1
5      1      flags                MVP 固定为 0
6      2      reserved             固定为 0（u16 LE）
8      32     license_id_hash      SM3(license_id UTF-8) 的完整 32 字节
40     12     nonce                SM4-GCM nonce
52     4      ciphertext_len       u32 LE，包含 16 字节 GCM tag
56     C      ciphertext           SM4-GCM 输出：密文 || tag
56+C   32     hmac                 HMAC-SM3(frames[0..56+C], mac_key)
```

- 头部固定 56 字节，尾部固定 32 字节 HMAC，总长度 = `88 + ciphertext_len`。
- **AAD** = 头部 `bytes[0..40]`（magic、版本、flags、reserved、license_id_hash）。nonce 单独传给 GCM，不放入 AAD。
- 读取方必须校验：magic、version、长度、AAD 解密成功、GCM tag 正确、HMAC-SM3 正确、明文中的 `license_id` / `machine_id` 与当前上下文一致。

## 3. 密钥派生

所有密钥由 Core 在 Wasm 内派生。Agent 不持有编译期密钥常量，只提供一个首次运行时生成的**每设备随机密钥** `device_secret`（32 字节）。

```text
master      = HMAC-SM3(key = SALT, msg = label || lp(license_id) || lp(machine_id) || lp(device_secret))
enc_key16   = HMAC-SM3(master, "sigil/v1/state-enc")[0..16]
mac_key32   = HMAC-SM3(master, "sigil/v1/state-mac")
nonce_key32 = HMAC-SM3(master, "sigil/v1/state-nonce")
aenc_key16  = HMAC-SM3(master, "sigil/v1/anchor-enc")[0..16]
amac_key32  = HMAC-SM3(master, "sigil/v1/anchor-mac")
anonce_key32= HMAC-SM3(master, "sigil/v1/anchor-nonce")
```

`device_secret` 的默认路径与锚点同目录：

| 平台 | 路径 |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/Sigil/device.secret`，缺省 `~/.config/Sigil/device.secret` |
| Windows | `%APPDATA%\Sigil\device.secret` |
| macOS | `~/Library/Application Support/Sigil/device.secret` |

- 首次使用时由 Agent 通过系统随机源生成，Unix 下以 `0600` 创建。
- 可用 `--secret <file>` 覆盖；也可在 Core 请求中通过 `device_secret_hex` 传入（32 字节 hex）。
- 该密钥不属于证书，也不出现在 `machine-info` 输出中。仅凭证书与公开硬件信息无法推导状态密钥。
- **它仍然不是硬件保护的**：能以同一用户身份读取属性文件或调试进程的攻击者可以取得它。要抵御这一级别，需要 TPM/OS keystore 或在线校验（见 [roadmap.md](roadmap.md)）。

### 3.1 nonce 的确定性派生

Core 在 Wasm 中没有随机源，因此 nonce 由明文确定性派生：

```text
nonce = HMAC-SM3(nonce_key, "sigil/v1/nonce" || plaintext)[0..12]
```

- 不同明文得到不同 nonce，避免 GCM nonce 重用。
- 相同明文重复加密得到相同密文，不泄露额外信息。
- 解密后会重新计算 nonce 并比对，防止调用方替换头部 nonce。
- `machine_id` 在派生前统一转小写；`license_id` 保持原样并做长度前缀。

- `SALT` 是编译进 Core 的 32 字节常量。它不是秘密，作用是分隔不同产品/版本。
- `lp(x)` 表示 `u32 LE 长度 || 字节`，避免拼接歧义。
- `machine_id` 为 Agent 计算的稳定机器码（见 [hardware-binding.md](hardware-binding.md)），不是弹性档案的匹配结果。
- 状态与锚点使用不同密钥，防止把一个文件的密文直接复制到另一个文件。

> 安全说明：`license_id` 与 `machine_id` 是公开值，安全性依赖 `device_secret`。它能阻止“只有证书和机器信息的人”伪造状态，但**不能抵御能以同一用户身份读取设备密钥或调试进程的攻击者**。本地管理员权限始终在防护范围之外。

## 4. 明文结构

### 4.1 状态

```json
{
  "fmt": 1,
  "license_id": "LIC-2026-0001",
  "machine_id": "9f2c...",
  "created_at": 1765000000,
  "updated_at": 1765000100,
  "last_seen": 1765000100,
  "global_tick": 42,
  "reset_count": 0,
  "windows": {
    "day": "2026-12-07",
    "week": "2026-W49",
    "month": "2026-12"
  },
  "usage": {
    "total": 10,
    "day": 3,
    "week": 5,
    "month": 7,
    "modules": {
      "ai_module": { "total": 4, "day": 2, "week": 2, "month": 4 },
      "data_export": { "total": 2, "day": 1, "week": 1, "month": 1 }
    }
  }
}
```

### 4.2 锚点

```json
{
  "fmt": 1,
  "license_id": "LIC-2026-0001",
  "machine_id": "9f2c...",
  "reset_count": 0,
  "global_tick": 42,
  "last_seen": 1765000100
}
```

锚点只保留防回滚所需的最小字段，不记录用量。默认路径：

| 平台 | 路径 |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/Sigil/<license_id_hash>.anchor`，缺省 `~/.config/Sigil/...` |
| Windows | `%APPDATA%\Sigil\<license_id_hash>.anchor` |
| macOS | `~/Library/Application Support/Sigil/<license_id_hash>.anchor` |

状态文件默认写在证书同目录的 `sigil.state`，可用 `--state` 覆盖。锚点路径可用 `--anchor` 覆盖。

## 5. 防回拨与防重置

### 5.1 时间检查

按以下顺序：

1. `now < license.not_before` → `NOT_YET_VALID`
2. `expires_at` 存在且 `now > expires_at` → `EXPIRED`
3. `now + max_clock_skew_secs < state.last_seen` → `CLOCK_ROLLBACK`
4. `state.global_tick < anchor.global_tick` → `CLOCK_ROLLBACK`（状态被回滚到锚点之前）
5. 通过后：`state.last_seen = max(state.last_seen, now)`，`state.global_tick += 1`

> 允许 `max_clock_skew_secs` 的偏差用于容忍 NTP 校正与虚拟机时钟漂移。把偏差设为 0 会更严格，但可能造成误伤。

### 5.2 重置计数

`reset_count` 统计**重置次数**，不是初始化次数。因此 `max_resets = 0` 仍允许首次激活，但禁止任何重置。

| 场景 | 行为 |
| --- | --- |
| 状态与锚点都不存在 | 首次激活，`reset_count = 0` |
| 状态存在、锚点不存在 | 判定为锚点丢失（可能是删除或未写成功）：`reset_count = state.reset_count + 1`，重建锚点；超过 `max_resets` 则拒绝 |
| 状态不存在、锚点存在 | 判定为重置：`reset_count = anchor.reset_count + 1`，写入新状态；超过 `max_resets` 则拒绝 |
| 两者都存在 | `effective = max(state.reset_count, anchor.reset_count)`；超过 `max_resets` 拒绝；回写两者为 `effective` |
| 状态无法解密 / HMAC 失败 | **不自动重置**，返回 `STATE_INVALID`；需人工恢复，避免攻击者通过破坏文件触发锁定（DoS） |

> 只删除锚点也会消耗一次重置额度，避免“删锚点 + 恢复旧状态”在不计数的情况下回滚用量。若因磁盘/权限问题导致锚点写入失败，应尽快修复；重复失败会逐步耗尽 `max_resets`（失败关闭）。

`reset_count` 不是“删除检测器”，而是“删除后重新初始化”的计数。若攻击者同时删除状态与锚点，离线环境下无法区分“首次安装”和“重置”。

## 6. 配额窗口

### 6.1 窗口键（UTC）

| 窗口 | 键格式 | 示例 |
| --- | --- | --- |
| 日 | `YYYY-MM-DD` | `2026-12-07` |
| ISO 周 | `YYYY-Www` | `2026-W49` |
| 月 | `YYYY-MM` | `2026-12` |

- 使用 UTC，避免时区与夏令时差异。
- ISO 周遵循 ISO 8601：周一为第一天，跨年周归属包含周四的年份。
- 时间换算由 `sigil-format::time` 自行实现（Howard Hinnant 的 civil-from-days 算法），不依赖 `chrono`，保证 Wasm 与 32 位平台一致。

### 6.2 清零规则

读取状态后、判定配额前：

```text
if day_key(now) > state.windows.day:      // 只前进，不回退
    state.usage.day = 0
    for m in state.usage.modules: m.day = 0
    state.windows.day = day_key(now)

if week_key(now) > state.windows.week:
    state.usage.week = 0
    for m in state.usage.modules: m.week = 0
    state.windows.week = week_key(now)

if month_key(now) > state.windows.month:
    state.usage.month = 0
    for m in state.usage.modules: m.month = 0
    state.windows.month = month_key(now)
```

`total` 永不清零。

如果 `now` 落在允许的时钟偏差内但使窗口键**回退**（例如 23:59:50 ↔ 00:00:10），Core **不会**把它当作新窗口，也不会改写已保存的窗口键。否则攻击者可以在午夜边界反复横跳，无限重置日/周/月配额。真正超出偏差的回拨由 `last_seen` 检查拒绝。

## 7. 扣减算法

输入：`module`（可选）、`amount`（正整数）。

```text
1. 验签、时间、模块授权、硬件匹配（与 check 相同）
2. 解密状态与锚点，校验绑定与回滚
3. 按 6.2 清零过期窗口
4. 若 amount == 0 或 > MAX_BATCH → INVALID_REQUEST
5. 对全局规则逐项检查：
     total != null && used.total + amount > limit → QUOTA_EXCEEDED
     daily != null && used.day   + amount > limit → QUOTA_EXCEEDED
     weekly / monthly 同理
6. 若指定 module：
     该模块的规则同样逐项检查
7. 全部通过后：
     usage.total += amount
     usage.day/week/month += amount
     若指定 module：对应模块计数器同样 += amount
     global_tick += 1
     updated_at = now
8. 重新加密状态与锚点，返回密文
```

任一步失败都**不修改**状态。响应中的 `remaining` 按“本次扣减后还能用多少次”计算；未设置的维度返回 `null`。

### 7.1 剩余量的边界

- `remaining = limit - used_after`，不会为负。
- 未设置限制 → `null`（表示不限），与 `0`（用完）严格区分。
- 全局与模块同时存在时，`remaining` 分别给出，调用方应取两者最小值做业务判断。

## 8. 并发与原子性

Agent 在读写状态期间持有**排他文件锁** `sigil.state.lock`（`fs2` crate，跨平台）。流程：

```text
open lock file
lock_exclusive()
recover *.bak if the primary file is missing
read state + anchor
call wasm
if state was missing:   write anchor first, then state
else:                   write state first, then anchor
flush directory (Unix)
unlock
```

- 临时文件名包含进程 ID 与随机后缀，避免冲突。
- 重命名在同一文件系统内是原子的；跨目录写入不保证原子性。
- 首次激活（状态不存在）先写锚点：锚点写失败时不会留下“状态已写、锚点缺失”的局面，也就不消耗重置额度。
- 已有状态时先写状态：锚点写失败时，旧的锚点通常仍然存在，下一次调用可以正常对齐；若锚点确实缺失，则按 5.2 计一次重置（失败关闭）。
- rename 失败时会先把旧文件移动到 `*.bak`，成功安装后删除；下次启动若发现主文件缺失而 `.bak` 存在，会自动恢复，避免崩溃窗口导致状态丢失。
- 如果磁盘/权限问题持续导致锚点写入失败，`reset_count` 会逐步增加并最终锁定。应先修复权限或磁盘，再清理/恢复文件，而不是忽略错误。
- 进程崩溃可能留下 `.tmp` 文件；它们不参与读取，可在维护时安全删除（当前版本不做自动清理）。
- 多进程共享同一 `license_id` 时，锁保证不会同时扣减导致超发；但如果各进程使用不同的状态文件路径，锁无法协调，这是部署配置问题，文档要求同一许可证使用同一状态路径。

## 9. 令牌桶建议

高频调用场景：

```text
启动：
  consume(amount = 100)  → 扣 100 次，状态落盘，内存令牌 = 100
每次业务调用：
  if 内存令牌 == 0: consume(amount = 100) 或拒绝
  内存令牌 -= 1
退出前：
  把未使用的令牌通过 consume 无法归还（设计如此，避免“归还”被滥用）
```

未使用的令牌在进程退出时丢失，这是**可用性损失**，不是安全漏洞。若业务无法接受，应改用“周期领取 + 允许小额超发”的策略，而不是让 Core 支持“负扣减”。

## 10. 错误码

| 码 | 名称 | 触发条件 |
| --- | --- | --- |
| 0 | `OK` | 成功 |
| 1 | `INVALID_FORMAT` | 文件 magic、长度、JSON、字段非法 |
| 2 | `BAD_SIGNATURE` | SM2 验签失败 |
| 3 | `UNTRUSTED_KEY` | `key_id` 不在受信列表 |
| 4 | `EXPIRED` | 超过 `expires_at` |
| 5 | `NOT_YET_VALID` | 早于 `not_before` |
| 6 | `MACHINE_MISMATCH` | 严格模式不等，或弹性模式低于阈值 |
| 7 | `MODULE_NOT_LICENSED` | 请求的模块不在 `modules` 中 |
| 8 | `QUOTA_EXCEEDED` | 任一窗口超限 |
| 9 | `CLOCK_ROLLBACK` | 时间回拨或 tick 回退 |
| 10 | `STATE_INVALID` | 解密、tag、HMAC、字段校验失败 |
| 11 | `STATE_BINDING_MISMATCH` | 状态头部的 license hash 与当前证书不符；machine_id 不符通常因密钥派生不同而表现为 `STATE_INVALID` |
| 12 | `RESET_LIMIT_EXCEEDED` | `reset_count > max_resets` |
| 13 | `CORE_INTERNAL` | 未预期错误（序列化失败等） |
| 14 | `UNSUPPORTED_OP` | 未知 `op` |
| 15 | `INVALID_REQUEST` | 请求 JSON 字段缺失、amount 越界 |
| 16 | `UNSUPPORTED_VERSION` | 证书或状态格式版本不支持 |
