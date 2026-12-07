# 架构设计

## 1. 总体结构

```text
┌────────────────────────────────────────────────────────────────────┐
│                           管理端（可信）                            │
│  sigil-issuer                                                      │
│   ├─ keygen   生成 SM2 密钥对，输出 key / pub / key_id              │
│   ├─ issue    读取策略 JSON → 序列化 Payload → SM2 签名 → .sigil     │
│   ├─ inspect  解析证书并展示 Payload（可选验签）                     │
│   └─ hash     SM3 摘要工具（用于固定 Wasm 哈希）                     │
└───────────────────────────────┬────────────────────────────────────┘
                                │ .sigil 文件（离线分发）
┌───────────────────────────────▼────────────────────────────────────┐
│                        目标设备（不可信）                            │
│  sigil-agent                                                       │
│   ├─ machine-info  采集硬件 → profile.json                          │
│   ├─ activate      校验证书、初始化状态、写 state + anchor           │
│   ├─ check         校验证书与状态，不扣减                            │
│   ├─ consume       扣减配额，原子写回状态                            │
│   └─ status        展示授权与用量                                    │
│                                                                    │
│  wasmi ────加载──▶ sigil_core.wasm（无 I/O，纯函数）                 │
│      │                    │                                         │
│      │  请求 JSON          │  响应 JSON                              │
│      └────────────────────┘                                         │
│                                                                    │
│  sigil.state（SM4-GCM + HMAC-SM3）                                  │
│  <license>.anchor（重置计数锚点）                                    │
└────────────────────────────────────────────────────────────────────┘
```

## 2. 信任边界

| 边界 | 可信侧 | 不可信侧 | 跨越边界的数据 | 防护 |
| --- | --- | --- | --- | --- |
| 签发端 ↔ 证书 | Issuer 私钥 | 任何拿到证书的人 | Payload + SM2 签名 | 签名覆盖 Payload 原始字节；核心只信任编译期固定公钥 |
| Agent ↔ Core | Core 的代码与内置密钥 | 宿主传入的证书、状态、硬件档案、时间 | JSON 请求 | 核心对全部输入做边界检查；失败关闭 |
| Agent ↔ 文件系统 | 无 | state / anchor 文件 | 密文 | SM4-GCM + HMAC-SM3；绑定 License ID、Machine ID 与每设备 `device_secret` |
| 发行链 | 官方构建 | 下载的 Wasm | `sigil_core.wasm` | Agent 固定 SM3；Release 附带 SHA256SUMS |

> 注意：Core 运行在宿主进程内，“Wasm 沙箱”保护的是**宿主不被恶意模块影响**，而不是“模块不被宿主读取”。详见 [security-model.md](security-model.md)。

## 3. 代码结构

```text
Sigil/
├── Cargo.toml                     # workspace
├── crates/
│   ├── sigil-format/              # 线格式与共享类型（无密码学）
│   │   ├── license.rs             # .sigil 二进制读写
│   │   ├── payload.rs             # LicensePayload / QuotaRules / MachineBinding
│   │   ├── state.rs               # 状态明文结构、窗口键
│   │   ├── profile.rs             # 硬件档案结构
│   │   ├── error.rs               # 错误码
│   │   └── time.rs                # UTC 日/ISO 周/月键（无 chrono）
│   ├── sigil-crypto/              # SM2 / SM3 / SM4-GCM 封装
│   │   ├── kdf.rs                 # HMAC-SM3 派生
│   │   ├── seal.rs                # SM4-GCM + HMAC-SM3
│   │   ├── sign.rs                # SM2 签名 / 验签 / 密钥序列化
│   │   └── obfuscate.rs           # 公钥 XOR 混淆
│   ├── sigil-core/                # wasm32-unknown-unknown 目标
│   │   ├── build.rs               # 生成混淆后的受信公钥常量
│   │   ├── abi.rs                 # sigil_alloc / sigil_free / sigil_invoke
│   │   ├── engine.rs              # verify / quota 主流程
│   │   ├── machine.rs             # 权重匹配
│   │   └── quota.rs               # 窗口重置与限额判定
│   ├── sigil-issuer/              # lib + bin
│   │   ├── lib.rs                 # 签发 API（供测试与二次开发）
│   │   └── main.rs                # CLI
│   └── sigil-agent/               # lib + bin
│       ├── lib.rs                 # WasmHost、状态读写、业务流程
│       ├── hardware.rs            # 各平台硬件采集与 SM3 指纹
│       ├── host.rs                # wasmi 宿主与 ABI 调用
│       ├── store.rs               # 文件锁、原子写、路径解析
│       ├── main.rs                # CLI
│       └── tests/e2e.rs           # 加载真实 wasm 的端到端测试
├── include/sigil_host.h           # 宿主集成 C 头文件（描述 Wasm ABI）
├── examples/
│   ├── license.example.json       # 签发策略示例
│   ├── profile.example.json       # 硬件档案示例
│   └── keys/                      # 仅开发用密钥（生产必须替换）
├── docs/
└── .github/workflows/
    ├── ci.yml
    └── release.yml
```

依赖方向严格单向：

```text
sigil-core ──▶ sigil-crypto ──▶ sigil-format
sigil-issuer ─▶ sigil-crypto ──▶ sigil-format
sigil-agent ──▶ sigil-format + sm3（sm3 仅用于硬件指纹；证书与状态密码学全部经由 Wasm）
```

`sigil-agent` **不直接依赖** `sigil-crypto`：状态文件的加解密全部经由 Wasm 完成，避免宿主侧出现第二套状态密码学实现而产生行为差异。硬件指纹只使用 `sm3` 单一哈希，采集依赖 `sysinfo`、`mac_address` 与平台 API。

## 4. 关键数据流

### 4.1 签发

```text
license.json
   │ 反序列化 + 校验（必填字段、时间关系、权重范围）
   ▼
LicensePayload ──serde_json──▶ payload_bytes（UTF-8，签名对象就是这段字节）
   │
   ├── SM2 私钥 + SM3（distid 默认 "1234567812345678"）──▶ signature(64B)
   └── SM3(pubkey)[0..8] ──▶ key_id(8B)
   ▼
.sigil = 头部 + payload_bytes + signature + key_id
```

**不做 JSON 重序列化后再验签**：签名覆盖文件中实际存储的 `payload_bytes`，规避不同 JSON 实现字段顺序、数字格式不一致的问题。

### 4.2 校验 + 配额扣减

```text
Agent                                   Core (Wasm)
  │ 读取 .sigil / state / anchor / secret     │
  │ 采集硬件 profile                          │
  │ ── 请求 JSON（hex 编码的二进制）──────────▶│
  │                                           │ 1. 解析证书，查 key_id
  │                                           │ 2. SM2 验签（固定公钥）
  │                                           │ 3. 时间窗口
  │                                           │ 4. 模块授权
  │                                           │ 5. 硬件权重匹配
  │                                           │ 6. 解密 state/anchor
  │                                           │ 7. 防回拨 / 重置计数
  │                                           │ 8. 窗口清零 + 限额判定
  │                                           │ 9. 递增计数并重新加密
  │ ◀── 响应 JSON（结果 + 新 state 密文）──────│
  │ 原子写 state 与 anchor                     │
  ▼
exit code 0 / 2，stdout 输出结构化结果
```

Agent 在首次运行时生成 `device.secret`（每设备随机 32 字节），并随请求传给 Core；状态密钥由 `license_id + machine_id + device_secret` 共同派生，避免仅凭证书与公开机器信息伪造状态。详见 [state-and-quota.md](state-and-quota.md)。
```

### 4.3 高频调用（令牌桶）

按次计费若每次都调用 Wasm 并写盘，磁盘 I/O 会成为瓶颈。推荐宿主实现内存令牌桶：

1. 启动时调用 `consume(amount = N)` 一次性领取 N 次配额，Wasm 返回扣减后的状态密文并落盘。
2. 高频调用只在宿主内存中递减令牌，不访问 Wasm。
3. 令牌耗尽或进程退出前，再次批量领取。

Wasm 只保证“总量不超过证书限额”；宿主内存中的令牌在进程崩溃时会丢失，这属于**用户损失**而非授权绕过，是安全与性能之间可接受的取舍。

## 5. 技术选型

| 领域 | 选择 | 理由 |
| --- | --- | --- |
| 核心语言 | Rust 2021 | 无 GC、内存安全、可编译到 `wasm32-unknown-unknown` |
| Wasm 运行时 | wasmi 2.0（Agent） | 纯 Rust 解释器，支持 32 位（armv7 / i686）与 musl 静态链接；wasmtime 官方不支持 32 位平台 |
| SM2 | `sm2` 0.14（RustCrypto） | 纯 Rust，支持 SM2DSA + SM3；可关闭 `getrandom` 以适配 Wasm |
| SM3 | `sm3` 0.5（RustCrypto） | 标准实现 |
| SM4-GCM | `sm4-gcm` 0.1 | 纯 Rust，基于 `sm4` + `ghash`，提供 AAD 接口 |
| HMAC | `hmac` 0.13 + `sm3` | 标准 HMAC 构造 |
| 序列化 | `serde` + `serde_json` | 跨语言可读；签名覆盖原始字节，不依赖规范化 |
| CLI | `clap` 4 | 成熟的子命令与帮助生成 |
| 硬件采集 | `sysinfo` + `mac_address` + 平台 API | 跨平台；Windows 注册表、Linux machine-id、macOS IOPlatformUUID |
| JSON 二进制编码 | hex | 避免 base64 变体差异，便于人工排查 |

### 为什么不使用 GmSSL / OpenSSL FFI

- Wasm 目标无法链接本地 C 库，FFI 方案会破坏“一份核心跨平台运行”的核心卖点。
- 纯 Rust 依赖可以用 `cargo audit`、`cargo deny` 做供应链审计，交叉编译也只需 Rust 工具链。
- 若客户要求使用经认证的密码模块，可在 Agent 侧增加 PKCS#11 适配，但这属于后续演进（见 [roadmap.md](roadmap.md)），不改变 Core 的纯计算模型。

## 6. 部署形态

| 形态 | Core | Agent | 适用 |
| --- | --- | --- | --- |
| 标准 CLI | `sigil_core.wasm` 与 `sigil-agent` 同目录 | 官方二进制 | 服务器、桌面软件 |
| 嵌入式宿主 | 业务程序自行加载 Wasm | 不部署 Agent，业务方实现宿主 | Go / C / Rust 产品线 |
| 容器 | 挂载 Wasm 与证书 | 作为 init 或 sidecar 调用 | 私有化部署 |

### 平台兼容性

Agent 与 Issuer 的发布产物需要覆盖以下环境：

| 平台 | 最低版本 | 构建目标 | 链接方式 |
| --- | --- | --- | --- |
| Ubuntu | 18.04+ | `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl` | musl 静态链接 |
| CentOS | 7+ | 同上 | musl 静态链接，不依赖 glibc 2.17 以上符号 |
| 通用 Linux / 信创 | — | `i686-unknown-linux-musl`、`armv7-unknown-linux-musleabihf` | musl 静态链接 |
| Windows | 10+ | `x86_64-pc-windows-msvc`、`i686-pc-windows-msvc` | 静态 CRT（`+crt-static`） |
| macOS | 10.13+（Intel）/ 11.0+（Apple Silicon） | `x86_64-apple-darwin`、`aarch64-apple-darwin` | 系统 libSystem |

选择 musl 而非 glibc 的原因：在较新的 CI runner 上编译出的 glibc 二进制可能引用 `GLIBC_2.28+` 符号，在 CentOS 7（glibc 2.17）和 Ubuntu 18.04（glibc 2.27）上无法启动。musl 静态二进制没有运行时 libc 依赖。

`armv7` 与 `i686` 都是 32 位目标，这是选择 wasmi 而不是 wasmtime 的决定性原因。

Agent 默认在与可执行文件同目录查找 `sigil_core.wasm`，也可用 `--core <path>` 指定。Release 包中两者始终一起分发。

## 7. 版本与兼容

- 证书格式 `fmt`、状态格式 `version` 独立演进。
- Core 的 ABI 以 `sigil_invoke` 为主入口，新增操作通过请求中的 `op` 字段扩展，不新增导出函数。
- 未知 `op` 返回 `UNSUPPORTED_OP`；未知字段在反序列化时忽略（`serde` 默认），保证向前兼容。
- 破坏性格式变更必须提升版本号，并保证旧 Core 明确拒绝新格式，而不是误读。
