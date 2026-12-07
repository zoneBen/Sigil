# 测试策略

## 1. 目标

- 核心密码学与配额逻辑的单元测试覆盖率达到 **80% 以上**。
- 每个拒绝路径至少有一个测试：验签失败、过期、模块未授权、硬件不匹配、配额超限、时钟回拨、状态损坏、重置超限。
- 端到端测试必须加载**真实编译出的 `sigil_core.wasm`**，不能只测原生库。

## 2. 分层

| 层级 | 位置 | 内容 | 运行环境 |
| --- | --- | --- | --- |
| 单元 | `crates/sigil-format` | 时间键（日/ISO 周/月）、二进制解析边界、Payload 校验 | 原生 |
| 单元 | `crates/sigil-crypto` | SM2 签名/验签、SM3 向量、SM4-GCM 加解密与篡改检测、KDF 确定性 | 原生 |
| 单元 | `crates/sigil-core` | 硬件评分、窗口清零、限额判定、回拨检测、重置计数 | 原生（不依赖 Wasm） |
| 集成 | `crates/sigil-issuer` | 签发 → 解析 → 验签往返；策略字段映射 | 原生 |
| 端到端 | `crates/sigil-agent/tests/e2e.rs` | 真实 Wasm 加载、ABI 调用、状态落盘、扣减序列 | 原生宿主 + wasm32 模块 |
| 手工/发布前 | `scripts/` 或 CI | 各平台二进制冒烟：`--version`、`machine-info`、无 Wasm 时的报错 | 各目标平台 |

## 3. 关键用例

### 3.1 证书

- 合法证书 → `verify` 成功，模块列表正确。
- 修改 Payload 任意字节 → `BAD_SIGNATURE`。
- 修改 `key_id` → `UNTRUSTED_KEY`。
- 截断/追加字节 → `INVALID_FORMAT`。
- `expires_at < now` → `EXPIRED`；`not_before > now` → `NOT_YET_VALID`。
- 未知 `fmt` → `UNSUPPORTED_VERSION`。

### 3.2 硬件

- 严格模式：`machine_id` 相同 → 通过；差一个字符 → `MACHINE_MISMATCH`。
- 弹性模式：全部匹配 → 10000 bp；缺少 30 权重组件、总权重 260 → 8846 bp；低于阈值 → 拒绝。
- 空组件列表 / 全零权重 → `INVALID_FORMAT`（签发端拒绝）。
- 当前 profile 多了组件 → 不影响分数。

### 3.3 配额

| 用例 | 预期 |
| --- | --- |
| `daily = 2`，连续扣 3 次 | 前两次成功，第三次 `QUOTA_EXCEEDED`，`detail.window = "day"` |
| 跨日后再次扣减 | 日计数清零；周/月/总量不清零 |
| 跨 ISO 周（含跨年周） | 周计数清零，日/月按各自键处理 |
| 全局 `total = 10`，模块 `daily = 5` | 两个限制独立生效，先到者拒绝 |
| `limit = 0` | 任何 `amount >= 1` 都拒绝 |
| `amount = 0` / 超过 1,000,000 | `INVALID_REQUEST` |
| 失败请求 | 状态不变，不产生部分扣减 |

### 3.4 状态

- 翻转密文任意字节 → `STATE_INVALID`。
- 截断/修改头部 → `STATE_INVALID`。
- 用另一张许可证的状态 → `STATE_BINDING_MISMATCH`（头部 license hash 不匹配）。
- 用另一台机器的状态 → `STATE_INVALID`（HMAC 密钥包含 machine_id，先于绑定检查失败）；若头部 license hash 也不同，则返回 `STATE_BINDING_MISMATCH`。
- 用旧状态覆盖 → `CLOCK_ROLLBACK`（tick 或 last_seen 回退）。
- 删除状态、保留锚点 → `reset_count` 递增；超过 `max_resets` → `RESET_LIMIT_EXCEEDED`。
- 锚点缺失、状态存在 → `reset_count` 递增并重建锚点；超过 `max_resets` → `RESET_LIMIT_EXCEEDED`。

### 3.5 ABI

- `sigil_abi_version() == 1`。
- 模块无 import。
- 请求长度超过 2 MiB → `INVALID_FORMAT`，不 trap。
- 未知 `op` → `UNSUPPORTED_OP`。
- 响应缓冲区在释放后可再次分配（无泄漏/双重释放）。
- 连续 10,000 次调用内存稳定（无增长）。

## 4. 测试命令

```bash
# 全量单元与集成测试
cargo test --workspace --all-targets

# 先构建 wasm，再跑端到端
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
SIGIL_TEST_CORE_WASM=target/wasm32-unknown-unknown/release/sigil_core.wasm \
  cargo test -p sigil-agent --test e2e -- --nocapture

# 覆盖率（本地可选）
cargo install cargo-llvm-cov
cargo llvm-cov --workspace --summary-only
```

未设置 `SIGIL_TEST_CORE_WASM` 时，端到端测试打印 `SKIP` 并以成功退出，避免开发者在未编译 Wasm 时被阻塞；CI 中必须设置该变量，确保测试真正执行。

## 5. 测试数据

- 固定 SM3 测试向量（来自 GM/T 0004 附录）。
- 固定 SM2 测试向量（来自 GM/T 0003 附录，使用默认 `distid`）。
- 固定 SM4-GCM 测试向量（来自 `sm4-gcm` crate 自带用例）。
- 开发密钥：`examples/keys/dev-issuer.key`，仅用于测试；测试不得依赖生产密钥。
- 每设备密钥：单元测试使用固定 32 字节值；端到端测试使用临时目录中的 `device.secret`，不得读写用户真实配置目录。
- 时间：测试通过显式传入 `now`，不读取系统时间，保证可重复。
- 不同 `device_secret` 解密同一状态必须失败（`STATE_INVALID`）。

## 6. CI 门槛

Pull Request 必须通过：

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace --all-targets`
4. Wasm 构建 + 端到端测试
5. `cargo audit`（允许失败但必须报告；高危漏洞需处理）

覆盖率目标为 80%。当前 CI 执行全量测试与端到端测试；覆盖率报告在本地通过 `cargo-llvm-cov` 生成，后续版本再把 80% 作为强制门槛。

## 7. 发布前冒烟

对每个目标平台的产物执行：

```bash
sigil-issuer --version
sigil-agent --version
sigil-agent machine-info
sigil-agent machine-info --json | head -c 200
sigil-agent check --license missing.sigil   # 期望退出码 3，且无 panic
```

32 位与 armv7 产物在 CI 中通过 `cross` 构建后，至少用 `file` 检查架构与静态链接属性；无法在 CI 中实际运行的架构，在 Release Notes 中标注“未做运行验证”的如实说明。
