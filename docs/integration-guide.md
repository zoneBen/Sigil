# 宿主接入指南（Rust / Go / C）

本文说明如何在自己的程序中加载 `sigil_core.wasm` 并完成授权校验、状态管理与配额扣减。示例代码位于：

- [examples/rust-host](../examples/rust-host/)：Rust 应用，复用 `sigil-agent` 库
- [examples/go-host](../examples/go-host/)：Go 应用，使用 wazero 手工调用 ABI

线格式与错误码的权威定义见 [license-format.md](license-format.md)、[state-and-quota.md](state-and-quota.md)、[wasm-abi.md](wasm-abi.md)。

## 1. 选择接入方式

| 场景 | 推荐方式 |
| --- | --- |
| Rust 应用 | 依赖 `sigil-agent` crate，调用 `sigil_agent::run`（硬件采集、锁、原子写、密钥都已实现） |
| Go 应用 | 使用 wazero 直接调用 Wasm ABI；参考 `examples/go-host` |
| C / C++ | 使用 wasm3 / wasm-c-api 等运行时；按 [wasm-abi.md](wasm-abi.md) 与 `include/sigil_host.h` 实现 |
| 需要完全自定义的状态布局 | 直接使用 Core ABI，自行管理 `state_hex` / `anchor_hex`；语义必须与 [state-and-quota.md](state-and-quota.md) 一致 |

所有宿主共同遵守：

1. **Core 无 I/O**：文件、时间、随机源全部由宿主提供。
2. **Core 只信任编译期固定的签发公钥**，不信任请求中的公钥。
3. **失败关闭**：任何解析/校验错误都必须按拒绝处理。
4. **Core 哈希固定**：生产环境必须校验 `sigil_core.wasm` 的 SM3。

## 2. 前置流程

```bash
# 构建 Core（演示）
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/sigil_core.wasm target/release/

# 构建签发端与 Agent
cargo build -p sigil-issuer -p sigil-agent --release

# 签发许可证
./target/release/sigil-issuer issue \
  --key examples/keys/dev-issuer.key \
  --config examples/license.example.json \
  --out demo.sigil --force

# 采集硬件档案（Go 宿主需要；Rust 示例自动采集）
./target/release/sigil-agent machine-info --out profile.json

# 记录 Core SM3
./target/release/sigil-issuer hash --file target/release/sigil_core.wasm
```

生产环境把 `SIGIL_ALLOW_DEV_KEY=1` 换成 `SIGIL_TRUSTED_PUBKEYS="<你的公钥>"`，并使用自己的私钥签发。

## 3. 共享概念

| 对象 | 说明 | 宿主职责 |
| --- | --- | --- |
| `.sigil` 证书 | SM2 签名的 Payload，包含模块、配额、硬件绑定 | 读取字节并 hex 编码传入 |
| `profile.json` | 当前机器硬件档案，来自 `sigil-agent machine-info` | Go/C 宿主必须提供；Rust Agent 自动采集 |
| `sigil.state` | 加密的用量/时间状态 | 读取、写回；使用文件锁 |
| `.anchor` | 重置计数与 tick 锚点 | 与 state 成对读写 |
| `device.secret` | 每设备 32 字节随机密钥 | 首次生成并安全保存；状态解密依赖它 |
| Core SM3 | 防止 Core 被替换 | 构建/运行前固定并校验 |
| `now` | Unix 秒（UTC） | 使用可信系统时钟，不要暴露用户可改的参数 |

**状态密钥**由 `license_id + machine_id + device_secret + 常量盐` 派生。`device.secret` 必须与状态文件一起保留；更换或丢失会导致 `STATE_INVALID`。

## 4. Rust 接入

### 4.1 依赖

```toml
[dependencies]
sigil-agent = { path = "../Sigil/crates/sigil-agent" }
clap = { version = "4", features = ["derive"] }
serde_json = "1"
```

### 4.2 调用

```rust
use sigil_agent::{run, RunOptions};

let outcome = run(&RunOptions {
    op: "status",                    // verify | status | quota
    license: Path::new("demo.sigil"),
    core: Path::new("sigil_core.wasm"),
    state: Some(Path::new("./demo.state")),
    anchor: Some(Path::new("./demo.anchor")),
    secret: Some(Path::new("./demo.secret")),
    now: None,                       // 使用系统时间
    module: None,                    // quota 时填写模块名
    amount: Some(1),                 // quota 时填写次数
    require_pinned_core: true,
})?;

println!("{}", serde_json::to_string_pretty(&outcome.response)?);
std::process::exit(outcome.exit_code());
```

`run` 内部完成：

1. 读取证书与 Core，校验 SM3（若构建时设置了 `SIGIL_CORE_SM3`）；
2. 采集硬件 profile；
3. 对 `state.lock` 加排他锁；
4. 读取/生成 `device.secret`；
5. 读取 state/anchor，调用 Wasm；
6. 成功时原子写回 state/anchor。

### 4.3 构建时固定 Core

```bash
SIGIL_CORE_SM3="<64-hex-sm3>" cargo build --release
```

未设置时 Agent 会在 stderr 提示未固定；`--require-pinned-core` 会把它升级为错误。生产构建必须设置。

### 4.4 自定义宿主

如果业务需要特殊的状态布局或批量令牌逻辑：

- `sigil_agent::WasmHost`：加载 Core、调用 ABI；
- `sigil_agent::Paths` / `store`：路径、锁、原子写；
- 参考 [crates/sigil-agent/src/host.rs](../crates/sigil-agent/src/host.rs) 与 [crates/sigil-agent/src/runner.rs](../crates/sigil-agent/src/runner.rs)。

## 5. Go 接入（wazero）

### 5.1 依赖

```bash
cd examples/go-host
go mod tidy
```

`go.mod` 使用：

- `github.com/tetratelabs/wazero`：纯 Go Wasm 运行时，无 cgo；
- `github.com/emmansun/gmsm/sm3`：Core SM3 固定；
- `github.com/gofrs/flock`：跨平台文件锁。

### 5.2 ABI 调用

```go
rt := wazero.NewRuntime(ctx)
defer rt.Close(ctx)

compiled, err := rt.CompileModule(ctx, wasmBytes)
if err != nil { /* ... */ }
if len(compiled.ImportedFunctions()) != 0 {
    return errors.New("core must not import host functions")
}
mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig())
if err != nil { /* ... */ }

alloc := mod.ExportedFunction("sigil_alloc")
invoke := mod.ExportedFunction("sigil_invoke")
free := mod.ExportedFunction("sigil_free")
memory := mod.Memory()

// 1. 分配并写入请求
results, _ := alloc.Call(ctx, uint64(len(req)))
ptr := uint32(results[0])
memory.Write(ptr, req)

// 2. 调用，返回 (outPtr << 32) | outLen
packed, _ := invoke.Call(ctx, uint64(ptr), uint64(len(req)))
outPtr := uint32(packed[0] >> 32)
outLen := uint32(packed[0])

// 3. 校验边界后读取
if uint64(outPtr)+uint64(outLen) > uint64(memory.Size()) {
    return errors.New("response outside memory")
}
out, ok := memory.Read(outPtr, outLen)
if !ok { return errors.New("read response failed") }
resp := append([]byte(nil), out...)

// 4. 释放两个缓冲区
_, _ = free.Call(ctx, uint64(ptr), uint64(len(req)))
_, _ = free.Call(ctx, uint64(outPtr), uint64(outLen))
```

完整实现见 [examples/go-host/wasm.go](../examples/go-host/wasm.go)。

### 5.3 请求

```json
{
  "op": "status",
  "license_hex": "534947494c31...",
  "profile": { "machine_id": "...", "components": [] },
  "now": 1765000000,
  "state_hex": null,
  "anchor_hex": null,
  "device_secret_hex": "....",
  "module": null,
  "amount": null
}
```

- `op = verify` 不需要 state/anchor/secret；
- `status` / `quota` 必须提供 `device_secret_hex`（32 字节 hex）；
- `quota` 必须提供 `amount`（1..=1,000,000）；
- 二进制字段一律 hex。

### 5.4 状态与设备密钥

Go 示例的 `store.go` 演示：

- `flock` 对 `state.lock` 加排他锁；
- `device.secret` 首次生成，Unix 下 `0600`；
- state/anchor 使用临时文件 + `fsync` + 重命名；
- 响应中的 `state_hex` / `anchor_hex` 成对写回。

> 同一 `state` 必须始终使用同一个 `device.secret`。不同用户使用不同默认路径时，应显式传入 `--state/--anchor/--secret` 指向同一组受保护文件，或使用专用服务账户。

### 5.5 构建与运行

```bash
cd examples/go-host
go build -o ../../target/go-host-example .
../../target/go-host-example \
  --core ../../target/release/sigil_core.wasm \
  --license ../../demo.sigil \
  --profile ../../profile.json \
  --state ../../demo-go.state \
  --anchor ../../demo-go.anchor \
  --secret ../../demo-go.secret \
  --op status \
  --core-sm3 "<64-hex-sm3>"
```

`--core-sm3` 建议始终设置；不设置时示例会打印警告并继续。

## 6. C / C++ 与其他语言

Core 不依赖 WASI、线程或 SIMD，任何 WebAssembly MVP 运行时都可以加载：

- C / C++：wasm3、wasm-c-api；
- Go：wazero（本示例）；
- Rust：wasmi（Agent 使用）；
- 其他：Node.js、Python wasmtime 等。

实现步骤与 Go 示例一致：`sigil_alloc` → 写内存 → `sigil_invoke` → 读内存 → `sigil_free`。C 头文件见 [include/sigil_host.h](../include/sigil_host.h)。

> **32 位宿主不要使用 wasmtime**：官方不支持 32 位平台。本项目 Agent 使用 wasmi，正是为了 armv7 / i686。

## 7. 高频调用与令牌桶

每次 `quota` 都会产生一次 Wasm 调用和一次状态写盘。按次计费的业务建议：

```text
启动/周期开始：
  quota(amount = N)  -> 一次性领取 N 次，状态落盘
业务调用：
  内存令牌 -= 1
令牌耗尽：
  再次 quota(amount = N)
```

未使用的令牌在进程退出时丢失，这是可用性损失，不是授权绕过。不要把“未使用令牌”设计成可归还。

## 8. 并发与线程安全

- Wasm 实例/`api.Function.Call` 不是并发安全的；同一实例请用互斥锁串行调用，或每个 goroutine/线程独立宿主。
- 多个进程共享同一 `state` 时，必须使用同一个锁文件（Agent 使用 `sigil.state.lock`）。
- 不同 state 路径之间无法协调，部署时应确保同一许可证只使用一个 state 路径。
- 先拿锁，再读 state/anchor、调用 Core、写回，最后释放锁；不要在锁外读取后再写入。

## 9. 时间与回拨

- 使用系统 UTC 时间（Unix 秒），不要提供用户可修改的 `--now` 参数（Agent 已移除）。
- Core 会检测 `last_seen` 回拨与 `global_tick` 回退；超出 `max_clock_skew_secs` 返回 `CLOCK_ROLLBACK`。
- 长期冻结时钟无法在离线场景检测，属于已知限制。

## 10. 退出码与错误处理

示例统一使用：

| 退出码 | 含义 |
| --- | --- |
| 0 | 允许 / 成功 |
| 2 | 授权拒绝（Core 返回 `ok=false`） |
| 3 | 参数、文件或 JSON 错误 |
| 4 | Core 完整性 / Wasm 加载 / 响应格式错误 |
| 5 | 本地 I/O、锁或状态写入失败 |

Core 错误码见 [state-and-quota.md](state-and-quota.md) 的错误码表。常见处理：

- `MACHINE_MISMATCH`：展示 `machine_score_bp`，指导客户重新签发；
- `QUOTA_EXCEEDED`：读取 `detail` 中的 `scope/module/window/limit/used`；
- `CLOCK_ROLLBACK`：提示校准时间，不要自动“修复”状态；
- `STATE_INVALID`：停止业务并要求人工恢复，不要自动删除状态。

## 11. 生产检查清单

- [ ] Core 构建时设置了 `SIGIL_TRUSTED_PUBKEYS`；发布包不含开发私钥
- [ ] 宿主固定了 Core 的 SM3；`--require-pinned-core` / `--core-sm3` 必填
- [ ] `device.secret` 与 state 一起备份，权限 `0600`，不写日志
- [ ] state/anchor 使用排他锁和原子写
- [ ] 验证 `sigil_abi_version == 1`，Core 无 import
- [ ] 对 `ok=false` 一律拒绝，不降级放行
- [ ] 高频调用使用令牌桶，不逐次写盘
- [ ] 多进程/多线程共享状态时使用同一锁
- [ ] 不在客户端日志或错误信息中输出设备密钥
