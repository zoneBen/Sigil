# 许可证格式（`.sigil`）

## 1. 设计约束

- **签名覆盖原始 Payload 字节**，不覆盖“重新序列化后的对象”。不同 JSON 实现的字段顺序、数字格式可能不同，重新序列化会导致验签结果不稳定。
- 文件是**自包含**的：Payload 包含全部授权策略，验签只需内置公钥，不依赖网络或数据库。
- 所有整数使用**小端序**（除 SM2 签名的 `r`、`s` 为大端序，遵循国密惯例）。
- 解析必须检查长度上限与偏移边界，任何越界都返回 `INVALID_FORMAT`。

## 2. 二进制布局

```text
偏移   长度   字段                说明
0      6      magic               ASCII "SIGIL1"
6      1      format_version      固定为 1
7      2      flags               u16 LE，MVP 固定为 0，保留
9      4      payload_len         u32 LE，Payload 字节数，上限 1 MiB
13     N      payload             UTF-8 JSON（签名对象）
13+N   64     signature           SM2 签名，r || s，各 32 字节大端
13+N+64 8     key_id              SM3(pubkey) 的前 8 字节
```

总长度 = `13 + payload_len + 64 + 8` = `85 + payload_len`。读取方必须验证文件长度恰好等于该值，多余或不足均拒绝。

### 2.1 key_id 的作用

- 签发端可以轮换多把密钥。Core 编译期固定多个受信公钥，按 `key_id` 选择对应公钥验签。
- `key_id` 不参与签名，但被 `key_id` 选中后仍需用对应公钥验签；攻击者篡改 `key_id` 只会导致找不到公钥或验签失败。
- 计算方式：`key_id = SM3(公钥 SEC1 未压缩编码)[0..8]`。

### 2.2 签名算法参数

| 参数 | 值 |
| --- | --- |
| 曲线 | SM2（GM/T 0003.5） |
| 摘要 | SM3 |
| 用户标识 `distid` | 默认 `1234567812345678`（GM/T 0003 推荐的默认值） |
| 签名编码 | 原始 `r || s`，各 32 字节大端，共 64 字节（非 DER） |
| 签名对象 | 文件中的 `payload` 原始字节 |

> 若客户规范要求自定义 `distid`，必须在签发端与 Core 内同时修改并重新构建，不能由证书携带（否则攻击者可更换 `distid` 绕过固定公钥语义）。MVP 固定使用默认 `distid`。

## 3. Payload Schema

```json
{
  "fmt": 1,
  "license_id": "LIC-2026-0001",
  "product": "sigil-demo",
  "issued_at": 1765000000,
  "not_before": 1765000000,
  "expires_at": 1796536000,
  "modules": ["core", "report", "ai_module"],
  "quotas": {
    "global": {
      "total": 100000,
      "daily": 500,
      "weekly": 3000,
      "monthly": 10000
    },
    "modules": {
      "ai_module": { "daily": 100 },
      "data_export": { "monthly": 500 }
    }
  },
  "machine": {
    "mode": "flexible",
    "threshold_bp": 7000,
    "components": [
      { "kind": "machine_id", "value": "9f2c...", "weight": 100 },
      { "kind": "cpu", "value": "1a7e...", "weight": 100 },
      { "kind": "mac", "value": "55d0...", "weight": 30 },
      { "kind": "disk", "value": "c31b...", "weight": 30 }
    ]
  },
  "limits": {
    "max_resets": 3,
    "max_clock_skew_secs": 300
  },
  "metadata": {
    "customer": "示例客户",
    "note": "仅用于演示"
  }
}
```

### 3.1 字段说明

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `fmt` | u32 | 是 | Payload 结构版本，当前为 1 |
| `license_id` | string | 是 | 全局唯一标识；参与状态密钥派生，不可重复 |
| `product` | string | 是 | 产品标识，用于审计与展示 |
| `issued_at` | i64 | 是 | 签发时间（Unix 秒，UTC） |
| `not_before` | i64 | 是 | 生效时间；早于该时间拒绝 |
| `expires_at` | i64 | 否 | 过期时间；缺省表示永久 |
| `modules` | string[] | 是 | 已授权模块列表；空数组表示不授权任何业务模块 |
| `quotas` | object | 否 | 配额规则；缺省表示全部不限 |
| `machine` | object | 否 | 硬件绑定；缺省为 `mode = "none"` |
| `limits` | object | 否 | 安全参数，缺省见下 |
| `metadata` | object | 否 | 任意 JSON，不参与校验，仅展示 |

### 3.2 配额语义

```json
"quotas": {
  "global": { "total": 100000, "daily": 500, "weekly": 3000, "monthly": 10000 },
  "modules": { "ai_module": { "daily": 100 } }
}
```

| 情况 | 含义 |
| --- | --- |
| 字段缺省 / `null` | 该维度**不限** |
| `0` | 该维度**禁止使用**（任何 `amount >= 1` 都拒绝） |
| 正整数 | 该窗口内允许的最大累计次数 |

判定规则：

1. 全局规则对所有模块生效。
2. 模块规则只作用于该模块，且与全局规则**叠加**（两者都必须满足）。
3. 模块未在 `modules` 中，但出现在 `quotas.modules` 中时，仍以 `modules` 为准：未授权模块直接拒绝。

### 3.3 机器绑定

| `mode` | 需要的字段 | 行为 |
| --- | --- | --- |
| `none` | 无 | 不校验硬件 |
| `strict` | `machine_id` | 与 Agent 采集的机器码逐字节比较（hex 比较） |
| `flexible` | `components` + `threshold_bp` | 按组件权重计算匹配率，见 [hardware-binding.md](hardware-binding.md) |

- `threshold_bp` 使用**万分比**整数（`7000` = 70%），避免浮点序列化差异。
- `components[].weight` 为非负整数；权重为 0 的组件不影响结果，但 `flexible` 模式必须至少有一个正权重组件，且组件列表不能为空。
- `strict` 模式忽略 `components`；`flexible` 模式忽略 `machine_id`（即使存在）。
- `mode` 必须显式声明；缺省为 `none`。不要在省略 `mode` 的情况下期待自动识别 `strict` / `flexible`。

### 3.4 安全参数

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `max_resets` | 3 | 允许的重置次数；首次激活不计入，`0` 表示禁止重置但允许首次激活 |
| `max_clock_skew_secs` | 300 | 允许的时钟回拨容差（秒） |

### 3.5 时间语义

- 所有时间戳为 **Unix 秒（UTC）**。
- `now < not_before` → `NOT_YET_VALID`。
- `expires_at` 存在且 `now > expires_at` → `EXPIRED`。
- 时间由 Agent 提供；离线环境下无法获得可信时间，Core 只能检测回拨，不能检测“长期停在过去”（见 [security-model.md](security-model.md)）。

## 4. 规范化与兼容

- **不做 JSON 规范化**。签发时序列化一次，之后签名与验签都使用这段字节。
- 未知字段：验签通过后反序列化时忽略，便于在不破坏旧 Core 的前提下增加展示类字段。
- 必填字段缺失 → `INVALID_FORMAT`。
- `modules` 与 `quotas.modules` 中的模块名区分大小写，建议使用 `[a-z0-9_]`。
- `license_id` 建议使用 `[A-Za-z0-9._-]`，长度不超过 128；它会进入密钥派生，禁止包含 NUL。

## 5. 公钥固定与轮换

Core 在**编译期**读取受信公钥列表：

```bash
SIGIL_TRUSTED_PUBKEYS="04ab...,04cd..." cargo build -p sigil-core --target wasm32-unknown-unknown --release
```

- 未设置时使用仓库内置的**开发公钥**，仅用于示例与测试，生产构建必须覆盖。
- 公钥在编译期由 `build.rs` 做 XOR 混淆后写入 Wasm 常量，运行时还原；这只提高静态提取门槛，**不是加密**。
- 轮换流程：
  1. 新密钥对生成后，将新公钥加入构建参数（保留旧公钥）。
  2. 发布新 Core 与 Agent。
  3. 待旧证书自然过期后，移除旧公钥。
- 证书中的 `key_id` 决定使用哪把公钥；同一 Core 可同时信任多把。

## 6. 签发端密钥文件

`sigil-issuer keygen` 输出：

| 文件 | 内容 | 权限建议 |
| --- | --- | --- |
| `issuer.key` | 32 字节私钥标量的 hex（64 字符） | `0600`，不得入库 |
| `issuer.pub` | SEC1 未压缩公钥 hex（`04` + 64 字节，共 130 字符） | 可公开 |
| `issuer.keyid` | `SM3(pub)[0..8]` 的 hex（16 字符） | 可公开 |

仓库中的 `examples/keys/` 仅包含**开发密钥**，私钥公开，任何生产证书都不得使用。

## 7. 解析伪代码

```text
if len < 85: reject INVALID_FORMAT
if bytes[0..6] != "SIGIL1": reject
if bytes[6] != 1: reject UNSUPPORTED_VERSION
payload_len = u32_le(bytes[9..13])
if payload_len == 0 or payload_len > 1 MiB: reject
if len != 85 + payload_len: reject
payload = bytes[13 .. 13+payload_len]
signature = bytes[13+payload_len .. 13+payload_len+64]
key_id = bytes[13+payload_len+64 .. 13+payload_len+72]
pubkey = trusted_keys.lookup(key_id)
if pubkey is None: reject UNTRUSTED_KEY
if !sm2_verify(pubkey, payload, signature): reject BAD_SIGNATURE
payload = json_parse(payload)
... 业务校验 ...
```
