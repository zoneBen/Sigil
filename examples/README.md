# Sigil 接入示例

本目录包含两个可运行的宿主示例，以及它们共享的前置流程。

| 示例 | 语言/运行时 | 说明 |
| --- | --- | --- |
| [rust-host](rust-host/) | Rust + `sigil-agent` crate | 推荐给 Rust 应用；复用官方 Agent 的硬件采集、状态锁、原子写和 Wasm 宿主 |
| [go-host](go-host/) | Go + wazero | 直接调用 Wasm ABI；自行读取 profile、管理状态/锚点/设备密钥，适合 Go/C 等自有宿主参考 |

详细协议与接入说明见 [docs/integration-guide.md](../docs/integration-guide.md)。

## 前置：准备 Core、许可证和硬件档案

```bash
# 1. 构建 Core（演示用开发公钥；生产使用 SIGIL_TRUSTED_PUBKEYS）
rustup target add wasm32-unknown-unknown
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/sigil_core.wasm target/release/

# 2. 构建签发端与 Agent
cargo build -p sigil-issuer -p sigil-agent --release

# 3. 签发示例许可证
./target/release/sigil-issuer issue \
  --key examples/keys/dev-issuer.key \
  --config examples/license.example.json \
  --out demo.sigil --force

# 4. 采集当前机器档案（Go 示例需要；Rust 示例会自行采集）
./target/release/sigil-agent machine-info --out profile.json

# 5. Core 的 SM3（两个示例都建议固定）
CORE_SM3=$(./target/release/sigil-issuer hash --file target/release/sigil_core.wasm)
echo "$CORE_SM3"
```

## Rust 示例

```bash
SIGIL_CORE_SM3="$CORE_SM3" cargo build -p sigil-example-rust-host

./target/debug/sigil-host-example \
  --license demo.sigil \
  --core target/release/sigil_core.wasm \
  --state ./demo-rust.state \
  --anchor ./demo-rust.anchor \
  --secret ./demo-rust.secret \
  --op status \
  --require-pinned-core
```

Rust 示例使用 `sigil-agent` 库，因此会自行采集硬件；`profile.json` 不需要传入。

## Go 示例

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
  --core-sm3 "$CORE_SM3"
```

Go 示例不采集硬件，必须通过 `--profile` 传入 `sigil-agent machine-info` 的输出。状态、锚点与设备密钥默认放在许可证同目录，可用参数覆盖。

> **不要混用设备密钥**：同一个 `state` 必须始终使用同一个 `device.secret`，否则 Core 会返回 `STATE_INVALID`。生产部署应把状态、锚点和密钥放在受权限保护的位置。
