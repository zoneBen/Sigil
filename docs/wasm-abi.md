# Wasm ABI 与宿主集成

> 可运行的 Rust / Go 示例：[examples/rust-host](../examples/rust-host/)、[examples/go-host](../examples/go-host/)；完整接入流程见 [integration-guide.md](integration-guide.md)。

## 1. 模块约束

`sigil_core.wasm` 必须满足：

- 目标为 `wasm32-unknown-unknown`，**没有任何 import**（无 WASI、无宿主函数）。
- 不启动线程、不使用共享内存、不使用 SIMD。
- 不依赖系统时间、文件、网络、随机数；时间由请求传入。
- 只导出以下四个函数与线性内存：

| 导出 | 签名 | 说明 |
| --- | --- | --- |
| `sigil_abi_version` | `() -> i32` | 当前为 `1` |
| `sigil_alloc` | `(i32 len) -> i32` | 分配 `len` 字节，返回指针；失败返回 0 |
| `sigil_free` | `(i32 ptr, i32 len)` | 释放由 `sigil_alloc` 或 `sigil_invoke` 返回的缓冲区 |
| `sigil_invoke` | `(i32 ptr, i32 len) -> i64` | 处理请求，返回 `(out_ptr << 32) | out_len` |

`memory` 为默认导出的线性内存。宿主应检查 `sigil_abi_version() == 1`，版本不匹配时拒绝加载。

> 为什么用 `i64` 打包返回值：WebAssembly MVP 支持 `i64` 返回值，可以一次传回指针与长度，避免额外的 out 参数与二次调用。指针与长度都是 32 位，高 32 位为指针，低 32 位为长度。

## 2. 调用流程

```text
1. request_bytes = UTF-8 JSON（≤ 2 MiB）
2. req_ptr = sigil_alloc(len(request_bytes))
3. memory[req_ptr .. req_ptr+len] = request_bytes
4. packed = sigil_invoke(req_ptr, len)
5. out_ptr = packed >> 32; out_len = packed & 0xFFFF_FFFF
6. 校验 out_ptr + out_len <= memory.size，且 out_len <= 2 MiB
7. response_bytes = memory[out_ptr .. out_ptr+out_len]
8. sigil_free(req_ptr, len)
9. sigil_free(out_ptr, out_len)
10. response = JSON.parse(response_bytes)
```

- `sigil_invoke` 在任何情况下都应返回合法的响应缓冲区（包括错误响应）。返回 0 表示 Core 自身发生不可恢复错误（例如内存分配失败），宿主应视为 `CORE_INTERNAL`。
- 请求与响应都使用 **hex** 编码二进制字段，不使用 base64。
- 宿主必须在使用完内存后立即拷贝出响应，再调用 `free`。

## 3. 请求 Schema

```json
{
  "op": "verify",
  "license_hex": "534947494c31...",
  "profile": {
    "machine_id": "9f2c...",
    "os": "linux",
    "arch": "x86_64",
    "collected_at": 1765000000,
    "components": [
      { "kind": "machine_id", "value": "9f2c..." },
      { "kind": "cpu", "value": "1a7e..." }
    ]
  },
  "now": 1765000000,
  "state_hex": null,
  "anchor_hex": null,
  "device_secret_hex": "0909090909090909090909090909090909090909090909090909090909090909",
  "module": null,
  "amount": null
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `op` | string | 是 | `verify` / `status` / `quota` |
| `license_hex` | string | 是 | `.sigil` 文件字节的 hex |
| `profile` | object | 是 | 当前硬件档案，见 [hardware-binding.md](hardware-binding.md) |
| `now` | i64 | 是 | 当前 Unix 秒（UTC），由宿主提供 |
| `state_hex` | string / null | `status`、`quota` 必填（首次可为 null） | 状态文件字节的 hex |
| `anchor_hex` | string / null | 否 | 锚点文件字节的 hex |
| `device_secret_hex` | string | `status`、`quota` 必填 | 每设备随机密钥的 hex，必须解码为 32 字节；`verify` 忽略 |
| `module` | string / null | `quota` 可为 null（只扣全局） | 业务模块名 |
| `amount` | u32 / null | `quota` 必填 | 本次申请的次数，1..=1,000,000 |

### 3.1 三种操作的语义

| `op` | 验签/时间/硬件 | 解密状态 | 扣减 | 写回 `state_hex` |
| --- | --- | --- | --- | --- |
| `verify` | 是 | 否 | 否 | 否 |
| `status` | 是 | 是（缺失则初始化） | 否 | 是（created / 窗口清零 / tick 前进） |
| `quota` | 是 | 是（缺失则初始化） | 是 | 是 |

`status` / `quota` 的响应同时返回 `state_hex` 与 `anchor_hex`，宿主应在同一次加锁事务中写回两者。

`status` 与 `quota` 都会推进 `last_seen` 与 `global_tick`，因此调用方必须持久化返回的 `state_hex`，否则下一次调用会看到旧 tick。

## 4. 响应 Schema

### 4.1 成功

```json
{
  "ok": true,
  "code": 0,
  "message": "ok",
  "license": {
    "license_id": "LIC-2026-0001",
    "product": "sigil-demo",
    "modules": ["core", "report", "ai_module"],
    "not_before": 1765000000,
    "expires_at": 1796536000,
    "machine_mode": "flexible",
    "machine_score_bp": 10000,
    "quota_rules": {
      "global": { "total": 100000, "daily": 500, "weekly": 3000, "monthly": 10000 },
      "modules": { "ai_module": { "daily": 100 } }
    }
  },
  "state_hex": "53475331...",
  "anchor_hex": "53474131...",
  "state_created": false,
  "usage": {
    "total": 10, "day": 3, "week": 5, "month": 7,
    "modules": { "ai_module": { "total": 4, "day": 2, "week": 2, "month": 4 } }
  },
  "remaining": {
    "global": { "total": 99990, "day": 497, "week": 2995, "month": 9993 },
    "modules": { "ai_module": { "total": null, "day": 98, "week": null, "month": null } }
  },
  "warnings": []
}
```

- `remaining.*` 为 `null` 表示该维度不限；为 `0` 表示已用完。
- `device_secret_hex` 只用于 `status` / `quota` 的状态密钥派生；缺失或长度不为 32 字节时返回 `INVALID_REQUEST`。第三方宿主必须自行生成并安全保存这 32 字节（Unix `0600`），与状态文件一起保留；丢失后状态不可恢复。
- `remaining.modules` 只在请求携带 `module` 时包含该模块，不会返回全部模块的剩余量。
- `state_hex` 与 `anchor_hex` 必须**成对写回**；`status` / `quota` 成功时都会返回两者。
- `verify` 响应不含 `state_hex` / `anchor_hex` / `usage` / `remaining`。
- `warnings` 用于非致命提示，例如 `"machine_binding_none"`、`"state_initialized"`、`"core_hash_unpinned"`。

### 4.2 失败

```json
{
  "ok": false,
  "code": 8,
  "message": "quota exceeded",
  "detail": {
    "scope": "module",
    "module": "ai_module",
    "window": "day",
    "limit": 100,
    "used": 100,
    "requested": 1
  }
}
```

- `code` 见 [state-and-quota.md](state-and-quota.md) 的错误码表。
- 失败时**不返回**新的 `state_hex`，调用方不得修改磁盘上的状态。
- `message` 为稳定的英文短句，便于日志检索；面向用户的文案由宿主决定。

## 5. 错误与恢复

| 情况 | Core 行为 | 宿主建议 |
| --- | --- | --- |
| 证书损坏 | `INVALID_FORMAT` | 提示重新导入证书 |
| 非受信签发者 | `UNTRUSTED_KEY` | 检查是否使用了错误的 Core 构建 |
| 到期 | `EXPIRED` | 展示续期入口 |
| 硬件不匹配 | `MACHINE_MISMATCH` | 展示 `machine_score_bp` 与实际组件，指导重新签发 |
| 时钟回拨 | `CLOCK_ROLLBACK` | 提示校准系统时间；不要自动“修复”状态 |
| 状态损坏 | `STATE_INVALID` | 停止业务，要求人工恢复；不要自动删除状态文件 |
| 配额用尽 | `QUOTA_EXCEEDED` | 按 `detail` 展示具体维度 |

**失败关闭**：任何未知错误都必须按拒绝处理，不能降级为放行。

## 6. 宿主实现示例（伪代码）

### 6.1 Rust（wasmi 2.x）

```rust
let engine = wasmi::Engine::default();
let module = wasmi::Module::new(&engine, &wasm_bytes)?;
assert_eq!(module.imports().count(), 0, "core must not import");

let mut store = wasmi::Store::new(&engine, ());
let linker = wasmi::Linker::<()>::new(&engine);
let instance = linker.instantiate_and_start(&mut store, &module)?;

let abi: i32 = instance
    .get_typed_func::<(), i32>(&store, "sigil_abi_version")?
    .call(&mut store, ())?;
assert_eq!(abi, 1);

let alloc = instance.get_typed_func::<i32, i32>(&store, "sigil_alloc")?;
let invoke = instance.get_typed_func::<(i32, i32), i64>(&store, "sigil_invoke")?;
let free = instance.get_typed_func::<(i32, i32), ()>(&store, "sigil_free")?;
let memory = instance.get_memory(&store, "memory").expect("memory export");

let req = serde_json::to_vec(&request)?;
let ptr = alloc.call(&mut store, req.len() as i32)?;
memory.data_mut(&mut store)[ptr as usize..][..req.len()].copy_from_slice(&req);

let packed = invoke.call(&mut store, (ptr, req.len() as i32))?;
let out_ptr = (packed >> 32) as usize;
let out_len = (packed as u32) as usize;
let resp = memory.data(&store)[out_ptr..out_ptr + out_len].to_vec();

free.call(&mut store, (ptr, req.len() as i32))?;
free.call(&mut store, (out_ptr as i32, out_len as i32))?;

let response: CoreResponse = serde_json::from_slice(&resp)?;
```

### 6.2 Go（wazero）

```go
ctx := context.Background()
rt := wazero.NewRuntime(ctx)
defer rt.Close(ctx)

mod, err := rt.InstantiateWithConfig(ctx, wasmBytes,
    wazero.NewModuleConfig().WithStartFunctions())
// 校验 mod.ExportedFunction("sigil_invoke") 存在，且模块无 import

alloc := mod.ExportedFunction("sigil_alloc")
invoke := mod.ExportedFunction("sigil_invoke")
free := mod.ExportedFunction("sigil_free")
mem := mod.Memory()

results, _ := alloc.Call(ctx, uint64(len(req)))
ptr := uint32(results[0])
mem.Write(ptr, req)

results, _ = invoke.Call(ctx, uint64(ptr), uint64(len(req)))
packed := results[0]
outPtr, outLen := uint32(packed>>32), uint32(packed)
resp, _ := mem.Read(outPtr, outLen)
```

> 选择运行时：`wasmi`（Rust）、`wazero`（Go）、`wasm3`（C）都可以。Core 只使用 MVP 特性，不依赖 WASI。**32 位宿主不要使用 wasmtime**，官方不支持 32 位平台。

### 6.3 C

见仓库根目录的 `include/sigil_host.h`。调用约定与上表一致；注意所有指针都是 wasm 线性内存偏移，不是宿主指针。

## 7. 版本与兼容

- `sigil_abi_version` 只在**破坏性变更**时递增：修改现有导出签名、变更 packed 返回值语义。
- 新增操作通过 `op` 字符串扩展，不新增导出函数；旧 Core 对未知 `op` 返回 `UNSUPPORTED_OP`。
- 请求/响应中未知字段被忽略；新增必填字段必须同时提升证书/状态格式版本。
- 宿主应把 `sigil_invoke` 的 panic/trap 视为 `CORE_INTERNAL` 并拒绝业务调用；Core 内部对可预期错误返回 JSON，而不是 trap。

## 8. 资源限制

| 资源 | 限制 | 执行方 |
| --- | --- | --- |
| 请求大小 | ≤ 2 MiB | Core 校验 |
| 响应大小 | ≤ 2 MiB | Core 限制；宿主再次校验 |
| 证书 Payload | ≤ 1 MiB | Core 校验 |
| `amount` | 1..=1,000,000 | Core 校验 |
| 模块名长度 | ≤ 128 字节 | Core 校验 |
| 线性内存 | 运行时默认上限；Core 按请求大小增长 | 宿主可配置 |

高频调用建议复用同一个 `Store` / `Instance`，避免每次重新编译模块。`sigil_invoke` 是纯函数，不保留跨调用状态；所有状态都通过 `state_hex` 传递。
