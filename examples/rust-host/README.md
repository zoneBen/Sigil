# Rust 宿主示例

展示 Rust 应用如何以库的方式接入 Sigil。示例直接依赖 `sigil-agent`，因此自动获得：

- 硬件档案采集（machine-id / CPU / MAC / 磁盘）
- wasmi 宿主与 Wasm ABI 调用
- 文件锁、临时文件 + 原子重命名
- 每设备 `device.secret` 生成与保护
- Core SM3 固定校验（构建时注入）

源码见 [src/main.rs](src/main.rs)。

## 构建与运行

在仓库根目录：

```bash
# 可选：把发布 Core 的 SM3 固定进示例二进制
SIGIL_CORE_SM3="<64-hex-sm3>" cargo build -p sigil-example-rust-host

./target/debug/sigil-host-example \
  --license demo.sigil \
  --core target/release/sigil_core.wasm \
  --state ./demo-rust.state \
  --anchor ./demo-rust.anchor \
  --secret ./demo-rust.secret \
  --op status \
  --require-pinned-core
```

参数：

| 参数 | 说明 |
| --- | --- |
| `--license` | `.sigil` 证书路径 |
| `--core` | `sigil_core.wasm` 路径，默认当前目录 |
| `--state` / `--anchor` / `--secret` | 本地文件路径；不传则使用 Agent 默认位置 |
| `--op` | `verify` / `status` / `quota` |
| `--module` | `quota` 的模块名 |
| `--amount` | `quota` 的次数，默认 1 |
| `--require-pinned-core` | 未固定 Core SM3 时直接失败 |

> 该示例调用 `sigil_agent::run`。如果应用需要自己的复合业务流程（例如启动时批量领取令牌），可以复用 `sigil_agent::WasmHost` 和 `Paths`，或参考 `crates/sigil-agent/src/host.rs` 手工实现 ABI 调用。
