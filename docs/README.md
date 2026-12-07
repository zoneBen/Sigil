# Sigil 文档中心

Sigil（印玺）是一套基于 **Rust + WebAssembly**、以 **国密算法（SM2 / SM3 / SM4）** 为基础的软件授权与计费管控引擎。本目录是该项目的设计与实现文档，代码实现以这些文档为准。

## 阅读顺序

| 顺序 | 文档 | 内容 |
| --- | --- | --- |
| 1 | [overview.md](overview.md) | 项目定位、设计原则、能力边界 |
| 2 | [architecture.md](architecture.md) | 三组件架构、信任边界、技术选型、目录结构 |
| 3 | [license-format.md](license-format.md) | `.sigil` 证书的二进制布局、Payload Schema、签名规范 |
| 4 | [state-and-quota.md](state-and-quota.md) | `sigil.state` 格式、密钥派生、配额与防回拨机制 |
| 5 | [hardware-binding.md](hardware-binding.md) | 机器码、弹性硬件档案、权重匹配算法 |
| 6 | [wasm-abi.md](wasm-abi.md) | Wasm 导出函数、请求/响应协议、宿主集成方式 |
| 7 | [integration-guide.md](integration-guide.md) | Rust / Go / C 宿主的完整接入流程与代码示例 |
| 8 | [security-model.md](security-model.md) | 威胁模型、防护矩阵、已知限制与非目标 |
| 9 | [cli.md](cli.md) | `sigil-issuer` 与 `sigil-agent` 命令参考 |
| 10 | [testing.md](testing.md) | 测试策略、覆盖率要求、端到端验证 |
| 11 | [build-and-release.md](build-and-release.md) | 本地构建、GitHub Actions 产物与发布流程 |
| 12 | [roadmap.md](roadmap.md) | MVP 范围与后续演进 |

## 快速索引

- 想了解“为什么这样设计” → [overview.md](overview.md)、[security-model.md](security-model.md)
- 想签发第一张许可证 → [cli.md](cli.md) 的“端到端示例”
- 想在自己的 Go / C 程序中集成 → [wasm-abi.md](wasm-abi.md)、[integration-guide.md](integration-guide.md)、[examples/](../examples/)
- 想改代码 → [architecture.md](architecture.md) 的“代码结构”
- 想知道哪些防护在离线场景下做不到 → [security-model.md](security-model.md) 的“已知限制”

## 版本

- 文档对应格式版本：证书 `fmt=1`，状态文件 `version=1`
- 任何影响线格式的改动都必须提升格式版本，并在 [license-format.md](license-format.md) 与 [state-and-quota.md](state-and-quota.md) 中记录变更。
