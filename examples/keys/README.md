# 开发密钥（不安全，禁止用于生产）

本目录中的密钥对来自 **GM/T 0003 公开测试向量**，私钥在互联网上公开可查。

- 用途：仓库自带的示例、单元测试、端到端测试。
- 对应公钥已内置在默认构建的 `sigil_core.wasm` 中。
- 任何使用该密钥签发的证书都**不具备安全意义**。

## 不要这样做

- 不要用这对密钥给真实客户签发证书。
- 不要把它复制到生产环境的密钥目录。
- 不要在没有设置 `SIGIL_TRUSTED_PUBKEYS` 的情况下发布正式版本。

## 生产做法

```bash
sigil-issuer keygen --out-dir /secure/sigil-keys
SIGIL_TRUSTED_PUBKEYS="$(cat /secure/sigil-keys/issuer.pub)" \
  cargo build -p sigil-core --target wasm32-unknown-unknown --release
```

详见 [../../docs/cli.md](../../docs/cli.md) 与 [../../docs/build-and-release.md](../../docs/build-and-release.md)。
