# 演进路线

## 1. MVP（本仓库当前版本）

### 已完成设计

- [x] 证书格式 `fmt=1`（SM2/SM3 签名、模块、配额、硬件绑定）
- [x] 状态格式 `version=1`（SM4-GCM + HMAC-SM3、窗口、回拨、重置计数）
- [x] 每设备随机密钥 `device.secret` 参与状态 KDF（仅凭证书与机器信息无法伪造状态）
- [x] 硬件严格/弹性两种模式与权重算法
- [x] Wasm ABI v1（`sigil_alloc` / `sigil_free` / `sigil_invoke`）
- [x] Issuer CLI：keygen / issue / inspect / hash
- [x] Agent CLI：machine-info / activate / check / consume / status
- [x] 平台矩阵：Linux（x64/x86/arm64/armv7, musl）、Windows（x64/x86）、macOS（x64/arm64）、Wasm
- [x] CI 与 Release 工作流

### MVP 明确不做

- 在线激活、浮动授权、并发席位
- 可视化签发界面
- 证书吊销列表（CRL）与 OCSP
- TPM / PKCS#11 / 密码机
- Go / C 官方 SDK（仅提供 ABI 文档与 C 头文件）
- 自动更新

## 2. 近期（v1.1 - v1.2）

### 2.1 强化发行链

- [ ] 对 `sigil_core.wasm` 做发布签名，Agent 用独立公钥验证签名，而不是只比对 SM3
- [ ] 使用 Sigstore/cosign 或 minisign 签署 Release 产物
- [ ] 生成 SBOM（`cargo-cyclonedx`）并附加到 Release
- [ ] `cargo deny` 检查许可证与重复依赖

### 2.2 可用性

- [ ] `sigil-agent` 提供 `--daemon` 或本地 HTTP 服务模式，供多进程共享状态
- [ ] 令牌桶辅助命令：`reserve` / `release` 的受控实现（当前明确不支持“归还”）
- [ ] 状态文件自动恢复流程：隔离损坏文件、保留审计副本，而不是静默删除
- [ ] 更友好的 `machine-info`：展示原始组件与降级原因（不泄露完整序列号）

### 2.3 兼容性

- [ ] 在 CI 中对 musl 静态产物做 `ldd`/`file` 校验，并增加真实 CentOS 7 / Ubuntu 18.04 容器冒烟
- [ ] armv7 实机或 QEMU 冒烟
- [ ] Windows 10 32 位实机冒烟
- [ ] macOS runner 额度/可用性确认；目前 macOS 为 Release 的可选任务（`build_macos=true`）
- [ ] 明确 glibc 动态链接版本的可行性（若客户坚持不用 musl）

## 3. 中期（v2.0）

### 3.1 密码模块集成

- [ ] PKCS#11 签发：私钥不出 HSM，`sigil-issuer` 只发送摘要
- [ ] TPM 2.0 绑定：状态密钥封存在 TPM，`machine_id` 与 PCR 绑定
- [ ] 国密密码机 / 密码卡适配（SDF 接口）
- [ ] 可插拔 `CryptoBackend` trait，保持纯 Rust 默认实现

### 3.2 在线能力（可选模块）

- [ ] 激活服务器：首次激活上报机器档案，返回签名证书
- [ ] 心跳与吊销：短期票据 + 离线宽限期
- [ ] 浮动授权与并发席位
- [ ] 用量上报与计费对账

在线能力必须保持**离线可降级**：客户断网时仍能在宽限期内使用已签发的证书。

### 3.3 宿主 SDK

- [ ] Go SDK（基于 wazero），提供与 Agent 相同的状态管理语义
- [ ] C SDK（基于 wasm3 或 wasm-c-api）
- [ ] 语言无关的 ABI 一致性测试套件（同一组请求/响应向量）

## 4. 长期

- 基于 WASI 的更强沙箱（如果客户需要把第三方逻辑放进 Core）
- 多租户与许可证聚合
- 与 CMDB / 资产管理系统对接
- 审计日志与不可抵赖的用量凭证（SM2 签名收据）

## 5. 设计债务与待决策

| 项 | 现状 | 需要决策 |
| --- | --- | --- |
| 开源协议 | 未指定 | 选择 Apache-2.0 / MIT / 商业许可 |
| `distid` | 固定默认值 | 是否允许按产品线构建不同 distid |
| 状态锚点位置 | 平台配置目录 | Linux 服务器是否改为 `/var/lib/sigil`（需 root） |
| 公钥混淆 | XOR | 是否值得保留；它不提供实质安全 |
| 时钟可信度 | 完全信任宿主 | 是否接受“长期冻结时钟”的风险，或引入单调时钟/TPM |
| 32 位支持 | musl 静态 | armv7 实机验证与性能基线 |
| 包体大小 | wasmi + 依赖 | 是否需要 `strip` / `opt-level="z"` / 裁剪 wasmi 特性 |
