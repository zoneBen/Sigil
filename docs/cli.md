# 命令行参考

## 0. 通用约定

- 所有时间参数使用 Unix 秒（UTC）；不传时使用系统当前时间。
- 二进制字段在 JSON 与文件中统一使用 **hex**。
- Agent 默认在与可执行文件同目录查找 `sigil_core.wasm`；可用 `--core` 覆盖。
- Agent 所有命令都支持 `--json`，stdout 输出单个 JSON 对象，便于脚本调用；人类可读信息写到 stderr。
- 退出码：

| 码 | 含义 |
| --- | --- |
| 0 | 成功 / 允许 |
| 2 | 授权拒绝（证书、硬件、配额、时钟、状态等） |
| 3 | 参数错误、文件不存在、JSON 解析失败 |
| 4 | Core 完整性校验失败（哈希不匹配） |
| 5 | 本地 I/O 或状态写入失败 |

## 1. `sigil-issuer`

### 1.1 `keygen`

```bash
sigil-issuer keygen --out-dir keys
```

输出：

```text
keys/issuer.key      # 32 字节私钥标量 hex，权限 0600
keys/issuer.pub      # SEC1 未压缩公钥 hex
keys/issuer.keyid    # SM3(pub)[0..8] hex
```

选项：

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `--out-dir <dir>` | `keys` | 输出目录 |
| `--force` | false | 覆盖已存在的文件 |
| `--distid <str>` | `1234567812345678` | 仅用于打印提示；MVP 固定默认值 |

> `keygen` 只在签发端运行，私钥不会离开该机器。生成后应备份并离线保存。

### 1.2 `issue`

```bash
sigil-issuer issue \
  --key keys/issuer.key \
  --config examples/license.example.json \
  --profile examples/profile.example.json \
  --out demo.sigil
```

| 选项 | 必填 | 说明 |
| --- | --- | --- |
| `--key <file>` | 是 | 私钥 hex 文件 |
| `--config <file>` | 是 | 授权策略 JSON |
| `--profile <file>` | 视 `machine.mode` 而定 | 目标机器的 `machine-info` 输出 |
| `--out <file>` | 是 | 输出的 `.sigil` |
| `--force` | 否 | 覆盖已存在的输出文件 |

行为：

1. 读取并校验 config；
2. 若 `machine.mode = strict/flexible`，必须提供 `--profile`，从中取 `machine_id` / `components`；
3. 序列化 Payload（一次），计算 key_id，SM2 签名；
4. 原子写入输出文件。

`issued_at`、`not_before` 缺省时取当前时间；`expires_at` 缺省表示永久。

### 1.3 `inspect`

```bash
sigil-issuer inspect --license demo.sigil
sigil-issuer inspect --license demo.sigil --pub keys/issuer.pub
```

- 不带 `--pub`：只解析并打印 Payload、签名 hex、key_id、文件大小。
- 带 `--pub`：额外做 SM2 验签，输出 `signature_valid: true/false`。
- 该命令不检查有效期与硬件绑定。

### 1.4 `hash`

```bash
sigil-issuer hash --file target/wasm32-unknown-unknown/release/sigil_core.wasm
```

输出 64 位 hex 的 SM3。用于本地构建 Agent 时设置 `SIGIL_CORE_SM3`。

## 2. `sigil-agent`

### 2.1 `machine-info`

```bash
sigil-agent machine-info --pretty --out profile.json
```

输出硬件档案（见 [hardware-binding.md](hardware-binding.md)）。该文件可直接发给签发端。

| 选项 | 说明 |
| --- | --- |
| `--out <file>` | 写入文件；缺省输出到 stdout |
| `--pretty` | 缩进输出 |

### 2.2 `activate`

```bash
sigil-agent activate --license demo.sigil --state ./sigil.state
```

- 校验证书、时间、硬件；
- 首次运行时生成 `device.secret`（每设备随机密钥，用于状态加密）；
- 若状态不存在则初始化；若存在则校验并推进 tick；
- 原子写入状态与锚点。

> `device.secret` 与状态文件必须一起保留。丢失它会导致已有状态无法解密，需要人工清理状态与锚点后重新激活（会消耗重置额度）。它不进入证书、发布包或 `machine-info` 输出。
>
> 多用户共用同一个状态文件时，应使用专用服务账户，或通过 `--secret` 指向同一份权限受限的密钥文件；否则各用户会在自己的配置目录生成不同密钥，无法解密彼此的状态。

### 2.3 `check`

```bash
sigil-agent check --license demo.sigil --state ./sigil.state
```

执行与 `activate` 相同的校验，不扣减配额。成功时输出剩余额度摘要。

### 2.4 `consume`

```bash
sigil-agent consume --license demo.sigil --state ./sigil.state \
  --module ai_module --amount 1
```

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `--module <name>` | 无 | 只扣全局配额；指定后同时扣模块配额 |
| `--amount <n>` | 1 | 本次申请次数，1..=1,000,000 |

成功时退出码 0；配额不足退出码 2，并在 JSON 中给出 `detail`。

### 2.5 `status`

```bash
sigil-agent status --license demo.sigil --state ./sigil.state
```

展示授权信息、硬件匹配分、各维度已用量与剩余量。

### 2.6 Agent 通用选项

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `--core <file>` | 同目录 `sigil_core.wasm` | Core 模块路径 |
| `--state <file>` | 证书同目录 `sigil.state` | 状态文件路径 |
| `--anchor <file>` | 平台配置目录 | 锚点文件路径 |
| `--secret <file>` | 平台配置目录 `Sigil/device.secret` | 每设备随机密钥；首次运行时自动生成，Unix 下权限 `0600` |
| `--json` | false | stdout 输出机器可读 JSON |
| `--require-pinned-core` | false | 若 Agent 未固定 Core 哈希则直接失败 |

## 3. 端到端示例

以下流程在**源码仓库根目录**执行。开发密钥只在源码仓库中提供，发布包不包含；它仅用于演示：

```bash
# 0) 构建
cargo build -p sigil-issuer -p sigil-agent --release
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/sigil_core.wasm target/release/

# 1) 直接使用仓库内置的开发密钥 examples/keys/dev-issuer.*
#    注意：不要对本仓库的开发 Core 重新 keygen，否则内置公钥将无法验签。
#    生产流程见本节末尾“生产密钥”。

# 2) 在目标机器采集硬件
./target/release/sigil-agent machine-info --pretty --out examples/profile.local.json

# 3) 签发
#    示例配置的 machine.mode 为 none，--profile 会被忽略。
#    要演示硬件绑定，请把配置改为 "mode": "flexible" 或 "strict"。
./target/release/sigil-issuer issue \
  --key examples/keys/dev-issuer.key \
  --config examples/license.example.json \
  --profile examples/profile.local.json \
  --out demo.sigil

# 4) 激活
./target/release/sigil-agent activate --license demo.sigil --state ./sigil.state

# 5) 查询
./target/release/sigil-agent status --license demo.sigil --state ./sigil.state

# 6) 扣减 1 次
./target/release/sigil-agent consume --license demo.sigil --state ./sigil.state \
  --module ai_module --amount 1
```

## 4. 生产密钥

生产环境不要使用 `examples/keys`。正确顺序是：

```bash
# 1) 生成自己的密钥对
sigil-issuer keygen --out-dir /secure/sigil-keys

# 2) 用新公钥重新构建 Core（可同时保留旧公钥做轮换）
SIGIL_TRUSTED_PUBKEYS="$(cat /secure/sigil-keys/issuer.pub)" \
  cargo build -p sigil-core --target wasm32-unknown-unknown --release

# 3) 用新 Core 的 SM3 构建 Agent
CORE_SM3=$(sigil-issuer hash --file target/wasm32-unknown-unknown/release/sigil_core.wasm)
SIGIL_CORE_SM3="$CORE_SM3" cargo build -p sigil-agent --release

# 4) 用新私钥签发
sigil-issuer issue --key /secure/sigil-keys/issuer.key --config license.json --out license.sigil
```

私钥必须离线保存，不得进入版本库或镜像。

## 5. 脚本集成

推荐使用 `--json` 并检查退出码，不要依赖人类可读输出：

```bash
if ! sigil-agent consume --license demo.sigil --state ./sigil.state \
     --module ai_module --json > result.json; then
  code=$?
  if [ "$code" -eq 2 ]; then
    # 授权或配额拒绝，读取 result.json 中的 code/detail
    cat result.json
  else
    echo "agent error: $code" >&2
  fi
  exit "$code"
fi
```

`result.json` 的结构与 [wasm-abi.md](wasm-abi.md) 的响应一致；状态文件、锚点与设备密钥的本地路径只出现在人类可读输出中。脚本需要这些路径时应显式传入 `--state`、`--anchor`、`--secret`。
