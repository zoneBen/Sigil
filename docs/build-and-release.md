# 构建与发布

## 1. 目标平台

| 平台 | 最低版本 | Rust target | 产物 |
| --- | --- | --- | --- |
| Linux x86_64 | 内核 3.2+（Ubuntu 18.04 / CentOS 7 均可） | `x86_64-unknown-linux-musl` | `tar.gz` |
| Linux x86 (32 位) | 同上 | `i686-unknown-linux-musl` | `tar.gz` |
| Linux arm64 | 同上 | `aarch64-unknown-linux-musl` | `tar.gz` |
| Linux armv7 | 同上 | `armv7-unknown-linux-musleabihf` | `tar.gz` |
| Windows x64 | Windows 10+ | `x86_64-pc-windows-msvc` | `zip` |
| Windows x86 (32 位) | Windows 10+ | `i686-pc-windows-msvc` | `zip` |
| macOS Intel | 10.13+ | `x86_64-apple-darwin` | `tar.gz`（可选） |
| macOS Apple Silicon | 11.0+ | `aarch64-apple-darwin` | `tar.gz`（可选） |
| 任意宿主 | — | `wasm32-unknown-unknown` | `sigil_core.wasm` |

> macOS 产物在 Release 中**默认不构建**，因为部分 GitHub 账号没有 macOS Actions 分钟，macOS 任务会在启动约 1 秒后被 GitHub 取消。代码与目标仍受支持：可在 Mac 上本地构建，或手动触发 Release 并勾选 `build_macos`（需要可用的 macOS runner 额度）。

### 为什么 Linux 使用 musl

在 Ubuntu 22.04/24.04 的 CI runner 上直接编译 `*-linux-gnu`，产物可能引用 `GLIBC_2.28+` 的符号，导致在 CentOS 7（glibc 2.17）和 Ubuntu 18.04（glibc 2.27）上启动失败。musl 静态链接的二进制不依赖目标系统的 glibc，因此能覆盖这两个最低版本。

### 为什么 Windows 使用静态 CRT

`RUSTFLAGS="-C target-feature=+crt-static"` 把 MSVC 运行库静态链接进 exe，避免目标机缺少 VC++ Redistributable。Windows 10 自带的 UCRT 通常可用，但静态链接更省事。

## 2. 本地构建

### 2.1 工具链

```bash
rustup toolchain install stable
rustup target add wasm32-unknown-unknown
```

若使用本仓库开发环境中的便携工具链，设置：

```bash
export CARGO_HOME=/d/works/rust/.rustcheck/cargo
export RUSTUP_HOME=/d/works/rust/.rustcheck/rustup
export PATH="$CARGO_HOME/bin:$PATH"
```

### 2.2 构建 Core

```bash
# 演示构建：显式允许内置开发公钥
SIGIL_ALLOW_DEV_KEY=1 cargo build -p sigil-core --target wasm32-unknown-unknown --release
```

产物：`target/wasm32-unknown-unknown/release/sigil_core.wasm`。

非 `debug` 构建（`release` 或自定义 profile）在未设置 `SIGIL_TRUSTED_PUBKEYS` 且未显式设置 `SIGIL_ALLOW_DEV_KEY=1` 时会直接失败，避免误发布信任公开测试密钥的 Core。默认 `debug` 构建（如 `cargo test`）仍允许回退到开发密钥。

生产构建必须固定受信公钥：

```bash
SIGIL_TRUSTED_PUBKEYS="04ab...,04cd..." \
  cargo build -p sigil-core --target wasm32-unknown-unknown --release
```

多个公钥用英文逗号分隔，每个为 130 个 hex 字符（`04` + 64 字节）。未设置时使用 `examples/keys/dev-issuer.pub`，**仅供开发**。

### 2.3 构建 Issuer / Agent

```bash
cargo build -p sigil-issuer -p sigil-agent --release
```

Agent 运行时不编译 Wasm，只在启动时读取 `sigil_core.wasm`。开发时把它放到可执行文件同目录：

```bash
cp target/wasm32-unknown-unknown/release/sigil_core.wasm target/release/
```

若要让 Agent 固定 Core 哈希：

```bash
CORE_SM3=$(cargo run -q -p sigil-issuer -- hash \
  --file target/wasm32-unknown-unknown/release/sigil_core.wasm)
SIGIL_CORE_SM3="$CORE_SM3" cargo build -p sigil-agent --release
```

未设置 `SIGIL_CORE_SM3` 时，Agent 会在 stderr 打印 `WARNING: core hash is not pinned`，但仍可运行，便于开发。设置 `--require-pinned-core` 可把警告升级为错误。

### 2.4 交叉编译（本地）

CI 不再使用 `cross`/Docker：它使用 **Rust 自带的自包含 musl + `rust-lld`**，四个 Linux 目标均可直接 `cargo build`。关键设置见 `release.yml` 的 Build 步骤：

```bash
HOST=$(rustc -vV | sed -n 's/^host: //p')
RUST_LLD="$(rustc --print sysroot)/lib/rustlib/${HOST}/bin/rust-lld"
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RUST_LLD" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes" \
  cargo build -p sigil-issuer -p sigil-agent --release --target aarch64-unknown-linux-musl
```

- `x86_64-unknown-linux-musl` 额外加 `-C relocation-model=static`，避免产物是 `static-pie`，兼容 CentOS 7 的旧内核。
- 本机（Windows/macOS）交叉编译 Linux 目标时，亦可用 `cross`（需要 Docker）；CI 不依赖它。

Windows 32/64 位在本机（Windows）构建：

```bash
rustup target add i686-pc-windows-msvc
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build -p sigil-issuer -p sigil-agent --release --target i686-pc-windows-msvc
```

macOS 需在 macOS 上构建，或在 GitHub Actions 的 macOS runner 上构建。Release 工作流中 macOS 是可选任务：tag 触发时跳过，手动触发时勾选 `build_macos` 才运行。

## 3. GitHub Actions

仓库包含两个工作流：

| 工作流 | 文件 | 触发 |
| --- | --- | --- |
| CI | `.github/workflows/ci.yml` | push 到任意分支、PR、手动 |
| Release | `.github/workflows/release.yml` | push tag `v*`、手动 `workflow_dispatch` |

### 3.1 CI

执行：

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo build -p sigil-core --target wasm32-unknown-unknown --release`
4. `cargo test --workspace --all-targets`，并设置 `SIGIL_TEST_CORE_WASM` 跑端到端测试
5. `cargo audit`（报告漏洞，不阻塞）

默认在 Linux 与 Windows 上执行。macOS 测试为可选项：手动触发 CI 并勾选 `test_macos` 才会运行（原因与 Release 的 macOS runner 限制相同）。

### 3.2 Release 触发方式

**方式一：推送 tag**

```bash
git tag v1.0.0
git push origin v1.0.0
```

**方式二：手动触发**

在 GitHub Actions 页面选择 `Release` → `Run workflow`，填写：

| 输入 | 说明 |
| --- | --- |
| `version` | 必填，格式 `v1.2.3`，将作为 tag 与 Release 标题 |
| `prerelease` | 是否标记为预发布 |
| `allow_dev_key` | 允许在没有配置受信公钥时使用开发密钥构建（仅用于内部演示） |
| `build_macos` | 同时构建 macOS 产物（需要可用的 macOS Actions 分钟；默认关闭） |

手动触发时，工作流会以当前分支的最新提交创建 tag 与 Release。

### 3.3 Release 流程

```text
prepare (ubuntu)
  ├─ 构建 sigil_core.wasm（注入 SIGIL_TRUSTED_PUBKEYS）
  ├─ 计算 SM3
  └─ 上传 wasm 产物 + 输出 core_sm3 / tag

build (Linux x64/x86/arm64/armv7 + Windows x64/x86)
  ├─ 下载 wasm
  ├─ 用 SIGIL_CORE_SM3 构建 issuer + agent
  ├─ 打包 tar.gz / zip
  ├─ 生成包内 SHA256SUMS
  └─ 上传

build-macos (可选，仅当 build_macos=true)
  └─ 同样的构建/打包流程；失败或取消不阻塞发布

release
  ├─ 汇总所有已上传的包（有 macOS 时一并包含）
  ├─ 生成全局 SHA256SUMS
  └─ 创建 GitHub Release 并附加文件
```

### 3.4 受信公钥配置

Release 构建读取仓库变量（Settings → Secrets and variables → Actions → Variables）：

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `SIGIL_TRUSTED_PUBKEYS` | 生产必填 | 逗号分隔的 SEC1 公钥 hex |

- 变量为空时，`prepare` 任务默认失败，防止误发使用开发密钥的正式版本。
- 仅当手动触发并勾选 `allow_dev_key` 时才允许继续。
- 公钥不是秘密，使用 Variables 而不是 Secrets，便于审计。

### 3.5 产物命名

```text
sigil-v1.0.0-x86_64-unknown-linux-musl.tar.gz
sigil-v1.0.0-i686-unknown-linux-musl.tar.gz
sigil-v1.0.0-aarch64-unknown-linux-musl.tar.gz
sigil-v1.0.0-armv7-unknown-linux-musleabihf.tar.gz
sigil-v1.0.0-x86_64-pc-windows-msvc.zip
sigil-v1.0.0-i686-pc-windows-msvc.zip
sigil-v1.0.0-x86_64-apple-darwin.tar.gz
sigil-v1.0.0-aarch64-apple-darwin.tar.gz
sigil_core.wasm
SHA256SUMS
```

每个包内包含：

```text
sigil-agent[.exe]
sigil-issuer[.exe]
sigil_core.wasm
README.md
examples/license.example.json
examples/profile.example.json
include/sigil_host.h
docs/
SHA256SUMS
```

> 发布包**不会**包含 `examples/keys` 中的开发私钥，只保留该目录的说明文件。生产密钥必须由客户自行生成并离线保存。

### 3.6 校验发布产物

```bash
sha256sum -c SHA256SUMS
# macOS
shasum -a 256 -c SHA256SUMS
```

Wasm 的 SM3 可通过 Agent 内置校验或 `sigil-issuer hash` 复核。

## 4. 版本策略

- 语义化版本：`MAJOR.MINOR.PATCH`，tag 加 `v` 前缀。
- 证书格式 `fmt` 或状态格式 `version` 发生破坏性变更 → 提升 `MAJOR`。
- 仅新增可选字段、修复实现 → `MINOR` / `PATCH`。
- Release Notes 必须写明：
  - 证书/状态格式是否变化；
  - 是否需要重新签发证书；
  - 是否更换了受信公钥；
  - 各平台产物的验证程度（尤其未在 CI 中实际运行的架构）。

## 5. 未完成项（发布前检查）

- [ ] 仓库根目录添加 `LICENSE`（当前未指定开源协议）
- [ ] 配置 `SIGIL_TRUSTED_PUBKEYS`，替换 `examples/keys` 中的开发密钥
- [ ] 在 Release Notes 中如实标注各架构的冒烟验证情况
- [ ] 若需要二进制签名/SBOM，按 [roadmap.md](roadmap.md) 接入后再发布
