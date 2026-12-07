# Sigil（印玺）

基于 **Rust + WebAssembly**、面向 **国密（SM2 / SM3 / SM4-GCM）** 的离线软件授权与计费管控引擎。

Sigil 解决三类问题：

- **模块授权**：同一套程序按模块售卖或按需开通。
- **用量计费**：按次、按日、按周、按月限额，支持批量领取。
- **硬件绑定与容错**：严格机器码或带权重的弹性硬件档案，允许更换网卡/硬盘而不失效。

## 三组件

| 组件 | 产物 | 职责 |
| --- | --- | --- |
| **Sigil Core** | `sigil_core.wasm` | 纯计算：SM2 验签、硬件评分、配额判定、状态加解密；无 I/O |
| **Sigil Issuer** | `sigil-issuer` | 管理端签发：生成密钥、签发 `.sigil`、检查证书 |
| **Sigil Agent** | `sigil-agent` | 目标设备：采集硬件、加载 Wasm、管理 `sigil.state` |

Core 的输出可被 Rust、Go、C/C++ 等宿主加载；Agent 是官方参考宿主，基于纯 Rust 解释器 **wasmi**（支持 32 位与 musl 静态链接）。

## 平台

| 平台 | 目标 |
| --- | --- |
| Linux x86_64 / x86 / arm64 / armv7 | musl 静态链接，覆盖 Ubuntu 18.04+、CentOS 7+ |
| Windows x64 / x86 | MSVC，静态 CRT，Windows 10+ |
| macOS Intel / Apple Silicon | 10.13+ / 11.0+（Release 中可选，见下） |
| Wasm 宿主 | `wasm32-unknown-unknown` |

## 快速开始

```bash
# 1. 构建
rustup target add wasm32-unknown-unknown
cargo build -p sigil-issuer -p sigil-agent --release
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
cp target/wasm32-unknown-unknown/release/sigil_core.wasm target/release/

# 2. 签发（开发密钥仅在源码仓库中提供，发布包不包含；仅用于演示）
./target/release/sigil-issuer issue \
  --key examples/keys/dev-issuer.key \
  --config examples/license.example.json \
  --out demo.sigil

# 3. 激活 / 查询 / 扣减
./target/release/sigil-agent activate --license demo.sigil --state ./sigil.state
./target/release/sigil-agent status   --license demo.sigil --state ./sigil.state
./target/release/sigil-agent consume  --license demo.sigil --state ./sigil.state \
  --module ai_module --amount 1
```

Windows 下把 `./target/release/sigil-agent` 换成 `target\release\sigil-agent.exe`，并确保 `sigil_core.wasm` 与 exe 同目录。

## 生产必读

1. **替换开发密钥**：`examples/keys` 中的私钥是 GM/T 测试密钥，公开且不安全。生产构建 Core 时必须固定自己的公钥：

   ```bash
   SIGIL_TRUSTED_PUBKEYS="04..." \
     cargo build -p sigil-core --target wasm32-unknown-unknown --release
   ```

   非 `debug` 构建（release 或自定义 profile）未设置该变量会直接失败；只有 `SIGIL_ALLOW_DEV_KEY=1` 才能显式启用开发密钥（仅限演示）。

2. **固定 Core 哈希**：构建 Agent 时设置 `SIGIL_CORE_SM3`，否则 Agent 会给出未固定警告。

3. **保留设备密钥**：Agent 首次运行会在平台配置目录生成 `device.secret`（Unix `0600`），状态文件依赖它解密。不要删除或跨用户共享；多用户共用状态文件时请使用 `--secret` 指向同一份受保护文件。

4. **理解离线上限**：本地管理员权限、应用运行用户本身、删除全部状态文件、长期冻结时钟等攻击无法在纯离线方案中防御。详见 [docs/security-model.md](docs/security-model.md)。

## 文档

- [docs/overview.md](docs/overview.md) — 定位、原则、与原设计说明的差异
- [docs/architecture.md](docs/architecture.md) — 架构、信任边界、代码结构
- [docs/license-format.md](docs/license-format.md) — `.sigil` 格式与签名规范
- [docs/state-and-quota.md](docs/state-and-quota.md) — 状态文件、配额、防回拨
- [docs/hardware-binding.md](docs/hardware-binding.md) — 机器码与权重匹配
- [docs/wasm-abi.md](docs/wasm-abi.md) — Wasm ABI 与宿主集成
- [docs/integration-guide.md](docs/integration-guide.md) — Rust / Go / C 宿主接入指南
- [docs/security-model.md](docs/security-model.md) — 威胁模型与已知限制
- [docs/cli.md](docs/cli.md) — 命令行参考
- [docs/testing.md](docs/testing.md) — 测试策略
- [docs/build-and-release.md](docs/build-and-release.md) — 构建与发布
- [docs/roadmap.md](docs/roadmap.md) — 演进路线

## 发布

- 推送 tag `v*` 自动构建并创建 GitHub Release。
- 也可在 Actions 页面手动触发 `Release` 工作流。
- 生产发布需配置仓库变量 `SIGIL_TRUSTED_PUBKEYS`，否则 `prepare` 任务会失败（仅手动勾选 `allow_dev_key` 可绕过演示）。

产物包含 Linux（x64/x86/arm64/armv7）、Windows（x64/x86）的 `sigil-agent` / `sigil-issuer`、`sigil_core.wasm`、示例配置、文档与 `SHA256SUMS`。macOS 产物默认不构建（部分账号没有 macOS Actions 分钟），手动触发 Release 时勾选 `build_macos` 可一并构建。

## 接入示例

- [examples/rust-host](examples/rust-host/) — Rust 应用复用 `sigil-agent` 库
- [examples/go-host](examples/go-host/) — Go 应用用 wazero 直接调用 Wasm ABI

两者都可以直接对发布版 `sigil_core.wasm` 运行，详见 [examples/README.md](examples/README.md) 与 [docs/integration-guide.md](docs/integration-guide.md)。

## 开发

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets

SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
SIGIL_TEST_CORE_WASM="$PWD/target/wasm32-unknown-unknown/release/sigil_core.wasm" \
  cargo test -p sigil-agent --test e2e -- --nocapture
```

## License

尚未指定开源协议。发布前需补充 `LICENSE` 文件。
