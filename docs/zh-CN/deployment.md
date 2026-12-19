# 在实验环境部署 Radix

[English](../deployment.md) · [快速上手](getting-started.md) · [协议行为](../m0.md)

[示例配置](../../radix.example.toml)默认拒绝认证。仅在隔离实验环境使用，准备权限受限的专用目录。禁止将私钥、本地配置、数据库和日志提交到 Git。

## 可选的证书认证

建议先跑[自动化实验](getting-started.md#验证-eap-tls)。在私有配置副本中加入下表，可对所有认证监听地址启用 EAP-TLS。修改后重启。相对路径以配置文件所在目录为准。

```toml
[eap_tls]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "preferred"
fragment_size = 900
timeout_secs = 30
```

提供单个 PEM 格式客户端 CA、服务器证书链和匹配的未加密 PEM 私钥。服务器和客户端叶证书须分别显式包含 `serverAuth` 和 `clientAuth` 用途。客户端须校验服务器名称和 CA。仅支持该 CA 直接签发的客户端证书。撤权检查使用本地数据库，暂不支持 OCSP 装订、CRL 分发、会话恢复或自动登记。

后三项展示默认值。[密钥交换模式](../post-quantum.md#key-exchange-policy)可选 `preferred`、`required` 和 `disabled`。分片数据上限为 256–1200 字节，整次交换有效期为 1–300 秒。查看启动事件中的 `ready.eap_tls`。配置无效时服务不会就绪。

授权前需登记证书指纹和设备策略。测试数据格式见[合成登记示例](../../tests/m1_lab.py)。移除 `[eap_tls]` 并重启可停止新授权，已在线的设备不会因此断开。

## 监听地址

启用 UDP 时，`auth_bind` 和 `acct_bind` 各至少需要一个明确的本机单播地址和端口。每种传输协议内的地址与端口组合不可重复。IPv6 套接字只收 IPv6。

| 模式 | `auth_bind` | `acct_bind` | 实验 NAS 的 `endpoints` |
| --- | --- | --- | --- |
| IPv4 | `["127.0.0.1:1812"]` | `["127.0.0.1:1813"]` | `["127.0.0.1"]` |
| IPv6 | `["[::1]:1812"]` | `["[::1]:1813"]` | `["::1"]` |
| 双栈 | `["127.0.0.1:1812", "[::1]:1812"]` | `["127.0.0.1:1813", "[::1]:1813"]` | `["127.0.0.1", "::1"]` |

带端口的 IPv6 地址要加方括号。Radix 不支持通配监听、端口 0、IPv4 映射 IPv6 和需要接口作用域的 IPv6 链路本地地址。监听项填服务器本机地址，NAS 端点填发送方源 IP。

## 登记 NAS

每台网络接入服务器对应一段 `[[nas]]`，前四个字段必填。

| 字段 | 含义 |
| --- | --- |
| `id` | 稳定且唯一的代号，允许 1–64 个 ASCII 字母、数字、点、下划线或连字符。追踪中会显示。 |
| `enabled` | 设为 `false` 可停用该设备。 |
| `endpoints` | 不带端口的唯一 UDP 源 IP 列表。仅使用 RadSec 的 NAS 填 `[]`。等价的 IPv6 写法算重复，停用的登记也参与检查。 |
| `secret_env` | 保存该 NAS 密钥的环境变量名。每台设备使用独立随机密钥，去除首尾空白后至少 16 字节。只有启用的设备需要设置变量值。 |
| `radsec_fingerprint` | 使用 RadSec 时必填。NAS 叶证书 DER 编码的 SHA-256 摘要，须为 64 个十六进制字符，且不可重复。 |

编辑文件后重启。程序依次绑定全部端点、迁移 SQLite、通过事务提交 NAS 配置，再输出 `ready`。TOML 是 UDP 来源的唯一配置依据。省略的设备会被停用，历史记录保留。报文自报的 NAS 地址不能证明发送方身份。

## 可选的 RadSec 传输

RadSec 通过双向 TLS 认证 NAS。终端认证需单独启用 `[eap_tls]`。在配置中加入下表，按可用地址族调整 TCP 监听地址。

```toml
[radsec]
bind = ["127.0.0.1:2083", "[::1]:2083"]
ca_file = "nas-ca.pem"
cert_file = "radsec-server.pem"
key_file = "radsec-server.key"
post_quantum = "preferred"
```

PEM 格式和证书用途要求同上。将 NAS 配置为校验 RadSec 服务器名称和 CA。两层 TLS 的密钥交换模式可分别设置。

为每台使用 RadSec 的 NAS 在对应的 `[[nas]]` 表内添加 `radsec_fingerprint = "<digest>"`。将 `<digest>` 替换为下方命令输出的 64 个十六进制字符。

```sh
openssl x509 -in nas.pem -noout -sha256 -fingerprint | cut -d= -f2 | tr -d ':'
```

至少启用一台已绑定证书指纹的 NAS。RadSec 传输使用固定的 RADIUS 值 `radsec`，本地计算会话摘要仍需通过 `secret_env` 提供稳定且保密的密钥。仅使用 RadSec 时，将顶层设置改为 `auth_bind = []` 和 `acct_bind = []`，并为每台 NAS 设置 `endpoints = []`。如需同时使用 UDP，请保留 UDP 监听和相应 NAS 的源 IP。服务不会自动回退到 UDP。可在 `ready` 事件的 `radsec` 字段中核对 TCP 监听地址。

## VLAN 与计费

EAP-TLS 的 `Access-Accept` 携带策略指定的 VLAN（1–4094）和不透明的 `Class`。请让 NAS 在每次计费请求中原样回传该标识。匹配的 Start 会将授权与 NAS 和 `Acct-Session-Id` 绑定。Interim-Update 可追加地址和前缀，匹配的 Stop 会结束会话。即使没有匹配的授权，计费观测提交后也可收到 `Accounting-Response`。详见 [M2 验证说明](../m2.md)。VLAN 实际执行效果和终端连通性尚未经过实机验证。

## 升级与恢复

`database` 使用相对路径时，以配置文件所在目录为准。升级前停止写入并制作 SQLite 一致性备份，在配置里登记所有仍需使用的旧 NAS。迁移 002 会把单地址转换为端点。旧地址非法或有歧义时，整个迁移事务回滚，修正后可重试。即使关闭 TLS，迁移 003 和 004 也会新增 EAP-TLS 授权、传输记录和计费绑定。

回退程序时须恢复兼容的数据库快照，并在恢复服务前核对和补齐备份后的全部撤权。禁止用旧程序直接写入新库。

| 现象 | 处理 |
| --- | --- |
| 没有 `ready` | 核对 TOML 字段、已启用 NAS 的密钥、重复地址或指纹以及 TLS 文件。若出现 `bind_failed`，检查本地地址和端口占用后重启。 |
| `drop` 原因为 `unknown_source` 或 `disabled` | 对照实际来源与生效的登记信息，修改后重启。 |
| `drop` 原因为 `storage` | 检查目录权限、剩余空间和 SQLite 写冲突。修复后重试，未提交的计费观测不会收到确认。 |
| 收到签名 `Access-Reject` | 示例配置下符合预期。已启用 EAP-TLS 时，请查看 `auth_traces` 中最新的脱敏决策。 |
