# Go 宿主示例

展示 Go 应用如何用 [wazero](https://wazero.io/)（纯 Go、无 cgo）加载 `sigil_core.wasm` 并直接调用 Sigil ABI。

示例覆盖：

- 编译/实例化 Core，检查无 import
- `sigil_abi_version` / `sigil_alloc` / `sigil_invoke` / `sigil_free`
- 用 `sm3` 固定 Core 哈希
- 读写 `state` / `anchor`，并用 `flock` 串行化
- 首次运行生成 32 字节 `device.secret`（0600）
- `verify` / `status` / `quota` 三种请求

源码：

| 文件 | 内容 |
| --- | --- |
| [main.go](main.go) | CLI、请求组装、退出码 |
| [wasm.go](wasm.go) | wazero 宿主与 ABI 调用 |
| [store.go](store.go) | 路径、锁、原子写、设备密钥 |
| [types.go](types.go) | 请求/响应 JSON 结构 |

## 构建与运行

```bash
cd examples/go-host
go build -o ../../target/go-host-example .

# profile.json 必须来自目标机器的 `sigil-agent machine-info`
../../target/go-host-example \
  --core ../../target/release/sigil_core.wasm \
  --license ../../demo.sigil \
  --profile ../../profile.json \
  --state ../../demo-go.state \
  --anchor ../../demo-go.anchor \
  --secret ../../demo-go.secret \
  --op status \
  --core-sm3 "$CORE_SM3"
```

`CORE_SM3` 可通过签发端获取：

```bash
./target/release/sigil-issuer hash --file target/release/sigil_core.wasm
```

## 参数

| 参数 | 说明 |
| --- | --- |
| `--core` | Core wasm 路径 |
| `--license` | `.sigil` 证书 |
| `--profile` | `sigil-agent machine-info` 输出 |
| `--state` / `--anchor` / `--secret` | 本地文件；默认在证书同目录 |
| `--op` | `verify` / `status` / `quota` |
| `--module` | `quota` 模块名 |
| `--amount` | `quota` 次数 |
| `--core-sm3` | 期望的 Core SM3；生产必须设置 |

## 扩展建议

- 高频调用：先用 `quota --amount N` 领取一批令牌，再在内存中扣减。
- 并发：wazero 的 `api.Function.Call` 不是并发安全的；同一进程内请用互斥锁，或每个 goroutine 使用独立宿主。
- 生产环境：把 Core 哈希、设备密钥、状态文件放在受保护目录；不要把设备密钥写入日志。
