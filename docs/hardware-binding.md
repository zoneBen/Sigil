# 硬件绑定与容错

## 1. 两种模式

| 模式 | 绑定对象 | 优点 | 缺点 |
| --- | --- | --- | --- |
| 严格 `strict` | 唯一机器码 `machine_id` | 防复制能力最强 | 更换主板、重装系统、虚拟机迁移都会失效 |
| 弹性 `flexible` | 带权重的组件集合 | 更换网卡/硬盘仍可用 | 匹配率是概率性判断，不是密码学保证 |
| 不绑定 `none` | 无 | 部署最简单 | 证书可被任意复制 |

Agent 采集硬件后生成 `profile.json`，其中**同时**包含 `machine_id` 与组件列表。签发端根据业务选择模式，把需要绑定的字段写入证书。

## 2. 采集来源

| 组件 `kind` | 数据来源 | 稳定性 | 默认权重 |
| --- | --- | --- | --- |
| `machine_id` | Windows：注册表 `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`；Linux：`/etc/machine-id`（回退 `/var/lib/dbus/machine-id`）；macOS：`ioreg` 读取 `IOPlatformUUID` | 高（重装系统会变） | 100 |
| `cpu` | `sysinfo`：CPU 品牌字符串 + 物理核心数 + 目标架构 | 高（不换 CPU 不变） | 100 |
| `mac` | `sysinfo` 网卡列表：取排序后的第一个非回环、非全零 MAC | 中（可更换/虚拟化） | 30 |
| `disk` | `sysinfo` 磁盘列表：第一个非可移动磁盘的名称 + 总容量 | 中（可更换；平台不统一提供序列号） | 30 |

补充规则：

- 所有原始值在离开 Agent 前先做 **SM3**，证书中只出现哈希，不出现明文硬件信息。
- 采集失败（例如容器内读不到 machine-id、磁盘无序列号）时**省略该组件**，不填充假值。
- MAC 哈希熵较低（厂商前缀可枚举），不要把它当作秘密；它只用于匹配，不用于派生密钥。
- 不调用 `dmidecode`、不读取需要 root/管理员权限的 SMBIOS，避免部署时需要提权。

## 3. 哈希与机器码派生

### 3.1 组件值

```text
value = hex( SM3( "sigil-comp-v1" || 0x00 || kind || 0x00 || raw_normalized ) )
```

- `kind` 为 ASCII，`raw_normalized` 为 UTF-8。
- 字符串统一做 `trim` 并转小写；CPU 品牌中的多余空格折叠为单空格；MAC 使用 `aa:bb:cc:dd:ee:ff` 小写格式。
- 组件值固定为 64 个 hex 字符（32 字节）。

### 3.2 机器码

```text
machine_id = hex( SM3(
    "sigil-machine-v1" || 0x00 ||
    os || 0x00 ||
    machine_guid_raw || 0x00 ||
    arch || 0x00 ||
    decimal(physical_cpu_cores)
) )
```

- `os` 取值：`windows` / `linux` / `macos` / `other`。
- `arch` 取值：`x86_64` / `x86` / `aarch64` / `armv7` / `other`。
- 机器码不包含 MAC 与磁盘，避免更换外设导致严格模式误伤。
- 若无法读取系统机器 ID（精简容器、裁剪系统），使用 `fallback|os|arch|cpu|cores` 作为确定性回退值；该值在 CPU 变化时会改变。
- Linux 容器中 `/etc/machine-id` 可能由宿主机挂载；容器场景建议使用弹性模式。

## 4. 匹配算法

输入：

- 证书中的 `components: [{kind, value, weight}]`
- Agent 当前 `profile.components: [{kind, value}]`

计算：

```text
total_weight   = Σ license.components[i].weight
matched_weight = Σ license.components[i].weight
                 for each i where (kind_i, value_i) 出现在当前 profile 中

score_bp = total_weight == 0 ? 10000 : floor(matched_weight * 10000 / total_weight)

通过条件：score_bp >= threshold_bp
```

细节：

- 同一 `kind` 可以有多个条目（例如两块网卡），每条独立计分。
- 当前 profile 中多余的组件不参与计算，不会提高分数。
- `weight = 0` 的条目不影响总分。
- `total_weight = 0` 视为配置错误，直接拒绝（`MACHINE_MISMATCH`）；`flexible` 证书必须至少包含一个正权重组件。
- 严格模式不使用该算法，直接比较 `machine_id`。

### 4.1 权重建议

| 场景 | 建议组件 | 阈值 |
| --- | --- | --- |
| 高安全、硬件稳定 | `machine_id`(100) + `cpu`(100) | 10000（100%） |
| 通用服务器 | 上述 + `mac`(30) + `disk`(30) | 7000（70%） |
| 允许换硬件 | 上述，阈值降低 | 5000（50%） |
| 容器 / 虚拟机 | `cpu`(100) + `mac`(30) | 6000，并接受迁移风险 |

> 权重是**业务策略**，不是安全强度。提高阈值的收益是降低误放行，代价是提高售后成本；不要把弹性模式宣传为“无法复制”。

## 5. Agent 输出格式

`sigil-agent machine-info` 输出：

```json
{
  "machine_id": "9f2c...（64 hex）",
  "os": "linux",
  "arch": "x86_64",
  "collected_at": 1765000000,
  "components": [
    { "kind": "machine_id", "value": "9f2c..." },
    { "kind": "cpu", "value": "1a7e..." },
    { "kind": "mac", "value": "55d0..." },
    { "kind": "disk", "value": "c31b..." }
  ],
  "raw_hint": {
    "cpu_brand": "Intel(R) Xeon(R) ...",
    "physical_cores": 8,
    "machine_guid_present": true,
    "mac_present": true,
    "disk_present": true
  }
}
```

- `raw_hint` 仅用于售后沟通，不参与匹配，签发端不会写入证书。
- `components` 的顺序不固定；匹配基于 `(kind, value)` 集合。
- `collected_at` 不参与校验。

签发端使用 `sigil-issuer issue --profile profile.json` 把 profile 中的组件写入证书，并按配置调整权重与阈值。

## 6. 信创与 32 位环境

| 架构 | 常见平台 | 说明 |
| --- | --- | --- |
| `x86_64` | 海光、Intel、AMD | 标准 sysinfo 采集 |
| `aarch64` | 飞腾、鲲鹏、Apple Silicon | sysinfo 在 Linux 上读取 `/proc` 与 `/sys`，无需特权 |
| `armv7` | 嵌入式 ARM 网关、工控机 | 使用 `armv7-unknown-linux-musleabihf` 静态二进制；磁盘序列号可能不可用，建议不绑定 `disk` |
| `i686` | 老旧 x86 设备、32 位 CentOS 7 | 使用 musl 静态二进制；注意 32 位地址空间下的内存上限 |

- 所有采集均为用户态读取，不依赖 `systemd`、`dbus` 或桌面环境。
- Windows 注册表读取使用 `winreg`，仅需当前用户对 `HKLM\SOFTWARE\Microsoft\Cryptography` 的读取权限（默认所有用户可读）。
- macOS 的 `ioreg` 是系统自带命令；若被裁剪，回退为 `os|arch|cpu|cores` 组合（`raw_hint.machine_guid_present = false`）。

## 7. 已知限制

- 虚拟机克隆会保留 `machine_id` 与 CPU 信息，弹性模式可能误放行；需要更强绑定时应增加 TPM/云实例元数据（见 [roadmap.md](roadmap.md)）。
- 更换主板通常同时改变 `machine_id` 与部分 CPU 信息，弹性模式可能低于阈值；这属于预期行为，应通过重新签发解决。
- 容器编排（Kubernetes）下 Pod 重建会改变 `machine_id`（若未挂载宿主机 machine-id）；建议容器场景使用弹性模式或绑定镜像/节点标签。
- 硬件序列号在部分国产化平台上返回空值；Agent 会省略该组件，而不是使用随机值。
