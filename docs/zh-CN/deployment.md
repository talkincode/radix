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

提供包含 1–8 个密钥各异的客户端直接签发 CA 的 PEM 文件、服务器证书链和匹配的未加密 PEM 私钥。服务器和客户端叶证书须分别显式包含 `serverAuth` 和 `clientAuth` 用途。客户端须校验服务器名称和 CA。仅支持这些 CA 直接签发的客户端证书。撤权检查使用本地数据库，暂不支持 OCSP 装订、CRL 分发或会话恢复。

后三项展示默认值。[密钥交换模式](../post-quantum.md#key-exchange-policy)可选 `preferred`、`required` 和 `disabled`。分片数据上限为 256–1200 字节，整次交换有效期为 1–300 秒。查看启动事件中的 `ready.eap_tls`。配置无效时服务不会就绪。

授权前需登记证书指纹和设备策略。测试数据格式见[合成登记示例](../../tests/m1_lab.py)。移除 `[enrollment]` 和 `[eap_tls]` 并重启可停止新授权，已在线的设备不会因此断开。

## 审批 TLS 变更

新数据库默认关闭审批。先在隔离主机上用默认设置将数据库初始化或升级至 v12，并[创建管理员](../m3.md#provision-a-lab-operator)。妥善保留上次可用的 TLS 文件。在待审 TOML 的第一个表之前加入顶层配置 `require_tls_approval = true`，保持数据库路径不变，提供与服务启动时相同的 NAS 环境变量。

已启用的查看者或管理员可以在受信任主机上核对拟启用的模式和证书指纹。两个命令都会校验配置并加载 TLS 密钥，均不启动监听。请保护文件及命令运行环境，禁止不受信任的调用者直接接触密钥或数据库。

```sh
target/debug/radix-server tls-review --config ./radix.toml < data/operator.token
```

核对[策略内容](../post-quantum.md#local-approval)，通过独立渠道确认信任变更。将 `VERSION` 设为返回的 `approved_version`（初始为 `0`），将 `DIGEST` 设为已核对的 `candidate_sha256`。使用管理员令牌批准。

```sh
target/debug/radix-server tls-approve --config ./radix.toml --expected-version "$VERSION" --sha256 "$DIGEST" < data/operator.token
```

首次批准后，该数据库强制校验审批记录。移除开关会导致启动失败。批准命令在同一事务中写入审批和审计记录，返回 `restart_required=true`。停止旧进程，使用已审核文件重新启动，在 `ready` 事件中核对 `tls_approval_version`。旧连接在服务停止之前仍使用原策略。重新连接并检查协商组。

报错或输出丢失时，先重新执行 `tls-review`，核对 `approved_sha256` 及版本再决定是否重试。回滚时保留当前数据库，恢复旧配置文件，使用当前版本批准复核后的摘要，再重启服务。每次变更 TLS 策略都需要审批，包括停用服务。恢复后复查已有撤权记录。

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

RouterOS 7.25.3 未通过 [RadSec 实测](../field-evidence/a08-a12-ipv6-radsec-routeros-2026-12-22.md)。其 ClientHello 未提供 TLS 1.3 协商和 TLS 1.2 扩展主密钥（EMS）。请保留 EMS 强制要求。该有线场景的 [IPv6 RADIUS/UDP 实测](../field-evidence/a08-ipv6-udp-routeros-2026-12-22.md) 使用了 `require-message-auth=yes-for-request-resp` 和 `require_accounting_selectors = true`。

RadSec 通过双向 TLS 认证 NAS。终端认证需单独启用 `[eap_tls]`。在配置中加入下表，按可用地址族调整 TCP 监听地址。

```toml
[radsec]
bind = ["127.0.0.1:2083", "[::1]:2083"]
ca_file = "nas-ca.pem"
cert_file = "radsec-server.pem"
key_file = "radsec-server.key"
post_quantum = "preferred"
```

RadSec 仅接受单个 PEM 格式的 NAS CA，叶证书用途要求同上。将 NAS 配置为校验 RadSec 服务器名称和 CA。两层 TLS 的密钥交换模式可分别设置。

为每台使用 RadSec 的 NAS 在对应的 `[[nas]]` 表内添加 `radsec_fingerprint = "<digest>"`。将 `<digest>` 替换为下方命令输出的 64 个十六进制字符。

```sh
openssl x509 -in nas.pem -noout -sha256 -fingerprint | cut -d= -f2 | tr -d ':'
```

至少启用一台已绑定证书指纹的 NAS。RadSec 传输使用固定的 RADIUS 值 `radsec`，本地计算会话摘要仍需通过 `secret_env` 提供稳定且保密的密钥。仅使用 RadSec 时，将顶层设置改为 `auth_bind = []` 和 `acct_bind = []`，并为每台 NAS 设置 `endpoints = []`。如需同时使用 UDP，请保留 UDP 监听和相应 NAS 的源 IP。服务不会自动回退到 UDP。可在 `ready` 事件的 `radsec` 字段中核对 TCP 监听地址。

## VLAN 与计费

EAP-TLS 的 `Access-Accept` 携带策略指定的 VLAN（1–4094）和不透明的 `Class`。请让 NAS 在每次计费请求中原样回传该标识。匹配的 Start 会将授权与 NAS 和 `Acct-Session-Id` 绑定。Interim-Update 可追加地址和前缀，匹配的 Stop 会结束会话。即使没有匹配的授权，计费观测提交后也可收到 `Accounting-Response`。详见 [M2 验证说明](../m2.md)。VLAN 实际执行效果和终端连通性尚未经过实机验证。

## 登记和续期设备证书

先启用 `[eap_tls]`，[创建实验操作员](../m3.md#provision-a-lab-operator)，并[预置设备及其策略](../enrollment.md#provision-a-test-device)。加入下列可选配置后重启。使用 EAP 已信任的专用临时 P-256 签发 CA 及其匹配的未加密 PEM 私钥。禁止使用生产根密钥。只在隔离的引导网络上绑定需要的地址族。检查 `ready.enrollment`。省略本配置段即可关闭 HTTPS 登记和续期服务。

```toml
[enrollment]
bind = ["127.0.0.1:18443", "[::1]:18443"]
cert_file = "https.pem"
key_file = "https.key"
issuer_file = "ca.pem"
issuer_key_file = "ca.key"
post_quantum = "preferred"
```

在终端的私有目录生成新请求，私钥始终留在终端。每次生成密钥都使用新文件名。执行下列示例前关闭 shell 命令跟踪，遇到错误立即停止。

```sh
umask 077
mkdir -p data
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
  -keyout data/device.key -subj /CN=lab -outform DER -out data/device.csr
openssl dgst -sha256 data/device.csr
```

管理员主机只接收 CSR，通过可信渠道与设备所有人核对摘要。将 `lab-a` 换成准确的设备 ID。邀请有效期为 1–3600 秒。按示例重定向输入和输出，仅将邀请文件通过私密渠道交给终端。

```sh
umask 077
digest="$(openssl dgst -sha256 -r data/device.csr | cut -d' ' -f1)"
target/debug/radix-server invite-device --database radix.db --device lab-a \
  --csr-sha256 "$digest" --ttl-secs 600 < data/operator.token > data/invite.token
```

在终端使用实际服务名和可信的 HTTPS CA。示例中 `radix.test` 解析到实验监听地址，并与服务器证书匹配。`ca.pem` 是设备签发 CA 的证书。操作员令牌和邀请令牌均不得出现在命令参数和日志中。

```sh
umask 077
printf 'Authorization: Bearer %s\n' "$(cat data/invite.token)" | \
  curl --fail --silent --show-error --http1.1 --cacert https-ca.pem \
    --header @- --header 'Content-Type: application/pkcs10' \
    --data-binary @data/device.csr --output data/device.der \
    https://radix.test:18443/v1/enroll
openssl x509 -inform DER -in data/device.der -out data/device.pem
openssl verify -purpose sslclient -CAfile ca.pem data/device.pem
```

续期时保留当前凭据。重复前面的密钥生成和邀请步骤，改用 `next.key`、`next.csr` 和 `renew.token`。通过双向 TLS 出示当前证书并证明持有对应私钥。

```sh
umask 077
printf 'Authorization: Bearer %s\n' "$(cat data/renew.token)" | \
  curl --fail --silent --show-error --http1.1 --cacert https-ca.pem \
    --cert data/device.pem --key data/device.key \
    --header @- --header 'Content-Type: application/pkcs10' \
    --data-binary @data/next.csr --output data/next.der \
    https://radix.test:18443/v1/renew
```

按前面的步骤转换 `next.der` 并用新 CA 验证。确认新凭据通过 EAP-TLS 后再移除旧 CA。若响应丢失，可在邀请到期前使用相同的邀请、原始 CSR、当前凭据和签发 CA 重试，取回同一张证书。已过期或已撤销的凭据无法续期。详见[故障恢复与 CA 轮换](../enrollment.md#recovery-and-trust-changes)。

若 DNS 恢复后签发仍返回 HTTP 503，重试前核对邀请、签发机构与审计历史。隔离测试会中断回执写入并确认邀请仍可用。验证替换证书前保留当前凭据。

[隔离轮换实验](../ipv6.md#isolated-system-resolver)只更换设备签发 CA 和 EAP 信任配置。保留原数据库、管理端和 RadSec 的信任配置。恢复旧 EAP 信任包后，用两张已撤销的证书分别执行完整认证，确认都被拒绝。另行核对 B 的 VLAN 和计费绑定，并独立观测终端连通性。

## 撤销单台设备的访问权限

先启动一次服务，初始化或升级 `radix.db`。Radix 没有默认管理员。请[创建实验操作员](../m3.md#provision-a-lab-operator)，授予 `admin` 角色，并通过操作系统限制数据库和令牌文件的访问权限。能直接写入数据库的人也能修改操作员角色。

把 `lab-a` 替换为已登记测试设备的准确 ID。执行前请核对 ID，该设备绑定的所有证书都会永久失效。撤权原因可选 `lost`、`compromised` 或 `retired`。通过标准输入重定向传入由 64 个十六进制字符组成的令牌。

```sh
target/debug/radix-server revoke-device --database radix.db --device lab-a --reason lost < data/operator.token
```

事务提交后，Radix 禁用该设备并拒绝其后续认证。JSON 字段 `revoked_certificates` 表示本次新撤销的证书数。若重试时状态未变，`changed` 为 `false`。命令只将执行任务入队，尚未发送 Disconnect 请求，在线会话是否断开仍为 `unknown`。

如需在兼容的 NAS 上尝试立即移除会话，请配置 [UDP 控制端点](../m3.md#send-one-udp-disconnect)，由受信任的本地控制程序运行 `radix-server disconnect-session --config radix.toml`。使用 [RadSec 控制套接字](../m3.md#send-one-radsec-disconnect)时，配置 `[radsec_disconnect]`，并以守护进程的操作系统用户运行 `radix-server disconnect-session --config radix.toml --transport radsec`。套接字的父目录须已存在，归守护进程用户所有，权限为 `0700`。目标会话的 Accounting Start 须已在当前经过证书指纹校验的 RadSec 连接上提交。重启后，新连接上的 Interim-Update 无法恢复原控制路径。收到 `unavailable` 时应停止操作，独立核对当前会话归属。

如果 RadSec 守护进程在请求期间停止，将待定结果记为 `unknown`。停机期间新命令可能返回 `unavailable`。清理遗留套接字前，确认原进程已退出，私有目录中的路径仍指向该进程的套接字。遇到其他文件或替换后的套接字时保留原状。重启后丢弃旧观测。若 NAS 显示 B 已复用会话号，即使计费仍显示 A，也应停止操作。参见[崩溃恢复演练](../m3.md#interrupted-radsec-command)。

如果 [Start 或 Stop 缺少 Class](../m3.md#accounting-without-class-before-dispatch)，应对照最新清单核实 NAS 和会话摘要。仅凭尚未关闭的绑定无法确认可以发送断开请求。[恢复时](../m5.md#restore-after-a-report-without-class)，即使追踪计数器和撤权队列一致，也要逐条比对计费事件。

如果同一 NAS 在采集观测后、发送控制请求前报告 `Accounting-On` 或 `Accounting-Off`，应丢弃原观测。不要切换到另一条控制路径重试旧请求。重新核对 NAS 会话清单和授权记录，分别记录计费状态与终端流量。参见[合成对端演练](../m3.md#nas-accounting-changes-before-dispatch)。

若[两台 NAS](../m3.md#accounting-events-on-two-nas-devices) 上报相同的 NAS-Identifier，请同时核对已登记的来源、会话标识原始字节和授权记录。独立核验另一台 NAS。Disconnect-ACK 不会关闭计费记录。请核对匹配的 Stop，并分别测量两个地址族的终端流量。

DNS 故障期间，分别检查既有 RadSec 连接和新连接所需的名称解析。[隔离实验](../m3.md#reverse-radsec-during-dns-loss)保留原有的证书指纹绑定连接。DNS 恢复后，即使两台设备上报同一地址，也要分别核对授权和计费状态。仅凭 ACK 无法确认会话关闭或终端失去访问权限。

若在[会话归属变更后收到 RadSec 应答](../m3.md#radsec-replies-after-a-change-of-owner)，将应答记在原请求下。继续操作前，对照 NAS 清单核实新的 Start 和授权记录。独立观测终端流量前，访问状态保留为未知。

[RadSec 超时](../m3.md#radsec-timeout-while-dns-is-silent)后，将结果记录为 `unknown`。分别核查原连接与 NAS 会话清单。重启后丢弃旧观测。新连接上带签名的 Interim 无法恢复对原会话的控制。即使旧计费记录尚未关闭，只要 NAS 报告的授权发生变化，就应停止操作。

若[会话复用后 DNS 再次中断](../m3.md#offline-history-after-session-reuse)，请在恢复后对照本地 MCP 只读查询与 HTTPS 历史中的跟踪编号和关闭状态。MCP 省略 NAS 别名。处理迟到的 Stop 前，请逐条对照 NAS 会话清单核实归属。

[DNS 中断期间使用 UDP 控制](../m3.md#udp-disconnect-across-a-single-stack-link)时，核对配置的源地址与已登记的 NAS 端点是否属于同一地址族。超时后执行结果仍为 `unknown`。丢弃旧观测并重新获取会话清单。若授权已变更，停止操作。即使收到匹配的 ACK，也要分别验证计费记录与终端流量。

在[单栈演练](../m6.md#pending-searches-during-session-reuse)中，将离线查看者查到的追踪 ID 和关闭标记与恢复后的第一次 HTTPS 查询比对。只有 HTTPS 包含 NAS 别名。B 重新认证通过后，在新授权的计费 Start 到达前，原有会话和地址历史应保持不变。

两个命令都要求管理员令牌和最新的独立 NAS 观测。经校验的 `ack` 或 `nak` 表示协议应答。超时结果为 `unknown`，发起另一次请求前须重新观测。请独立核查目标会话及两台终端的实际流量。

在 [UDP 重启实验](../m3.md#late-udp-replies-after-restart)中，迟到的 ACK 或 NAK 不能用于判定新命令的结果。重试前，请将当前授权记录与独立查询的 NAS 会话清单核对。若 B 已接管该会话号，即使审计记录仍显示 A 的会话未关闭，也应停止。

若 B 在[等待 UDP 应答期间](../m3.md#udp-session-reuse-before-the-reply)接管了会话号，匹配的 ACK 只对应先前针对 A 的请求。后续操作前重新核实当前归属。恢复备份前，逐条核对 NAS、会话令牌和授权的对应关系。两个会话令牌互换后，SQLite 完整性检查仍可能通过，授权总数也不会变化。

[报文排队期间](../m3.md#udp-session-reuse-before-nas-processing)，会话可能已经换了设备。合成 NAS 会逐项检查匹配字段。UDP 请求中没有 Radix 授权标识。如果 NAS 可能复用报文中的全部标识，或匹配规则不明确，应停止操作并独立核实归属。

遇到 [RadSec 会话号复用](../m3.md#radsec-session-reuse-before-timeout)时，记录每次 Start 所在的 TLS 连接。命令返回 `unknown` 后重新查询 NAS 会话清单。若授权记录已变更，应停止操作。即使证书相同，另一条连接也不能接管待处理请求。丢弃迟到的 ACK 和 NAK。重启后仅靠新的 Interim 无法恢复控制连接。分别记录 `unavailable` 和 NAS 明确拒绝。分别核实计费状态与终端流量。

NAS 将会话转给 B 后，[已核验的备份](../m3.md#radsec-restore-before-the-next-start)仍可能显示 A。重试前，重新读取 NAS 清单，逐一比对授权和会话标识。若不一致就停止。用两个地址的历史记录核对迟到的 Start，并单独检查 B 的其他绑定。

使用[已验证的有线 RB4011 配置](../routeros.md#verified-wired-disconnect)时，设置 `require_accounting_selectors = true`，并在控制程序的两个输入帧中提供一致的端口、终端标识和用户名观测。

仅在一次性环境中运行[撤权测试](getting-started.md#验证本地撤权)。测试程序只读数据库，重新核对管理员权限、设备、NAS、授权记录和会话摘要。超时或归属不明确时需重新查询。若 NAS 返回的授权记录已变，即使本地计费仍指向 A，也要停止操作。不得用迟到的 ACK 确认新的操作。重启后丢弃旧观测结果。即使端口等条件仍匹配，新到达的计费 Start 也可能使观测结果失效。[Disconnect 测试](../m3.md#synthetic-disconnect-evidence)在回环临时端口使用合成 UDP 对端和复用的 RadSec 连接，没有可配置的目标地址。应答不会清空待处理队列，也不能证明终端断网。

在[虚拟 VLAN 实验](getting-started.md#验证虚拟-vlan)中，重启后分别核对 NAS 会话表、计费和资源端回执。`ack_only` 阶段的会话仍归 A。在 `revoked` 阶段，合成会话表已移除 A，网桥端口仍转发流量。即使脚本移除端口，收到 Stop 前 CLI 与 MCP 历史仍应显示 A 已撤权、计费未关闭。全程核对 B 的双栈流量。实机 NAS 状态和终端流量需另行记录。

验证[双向 UDP](../ipv6.md#bidirectional-udp)时，分别核对资源端和终端日志。移除网桥端口后，A 的两个 IPv6 地址和 IPv4 地址均应收不到报文，B 双向仍能正常收发。UDP 18081 仅用于一次性网络命名空间。

若 [Stop 写入失败](../ipv6.md#traffic-after-a-failed-accounting-stop)，请分别记录尚未关闭的计费记录和实际转发结果。重试控制请求前，重新核对 NAS 会话清单和对应授权。若会话已不存在，应阻止再次发出 Disconnect。请在资源端分别核对原 IPv6 地址和轮换地址的连接，并确认 B 的 IPv4、IPv6 访问均正常。

在[网桥恢复演练](../m5.md#restore-with-live-virtual-traffic)中，先对照独立检查点核验备份，再启动单独的副本。撤权记录齐全的备份仍可能缺少 B 接管会话号的 Start。另行核对 NAS 当前会话表。如果 B 的第二条会话在停机期间结束，只核销该条计费绑定，并在资源端确认 B 原来的连接仍能传输。

RouterOS 有线试点可[离线核对记录](getting-started.md#核对-routeros-有线试点记录)。请分开记录授权决定、Disconnect 应答、NAS 观测结果以及各地址族的流量结果。实机验收前须[人工复核证据](../routeros.md#offline-record-checks)。核对撤权目标是否属于 A、B 的原会话是否仍在，并确认撤权前每条既有连接都有流量送达。对照私下保存的原始记录，核实四条认证决策记录各不相同。重新认证检查要求两台设备都执行完整的 EAP-TLS 认证，A 得到 `reject_revoked`，B 得到新的 `accept`。其他拒绝原因记为 `reject_other`。超时不能证明拒绝。合成记录不能证明实机准入。

[单栈测试](getting-started.md#验证单栈无回退)分别验证回环 DNS 和隔离虚拟链路上的系统解析器。解析器配置仅在测试命名空间内生效。实验中保留唯一的 DNS 服务器和 `attempts:1 timeout:2`。应答丢失后必须阻止写入，不得再次查询。恢复后客户端用原邀请、原策略版本或待提交的控制台确认值重试。实验仅在建连前解析失败时复用确认值。若无法确定请求是否送达，先检查审计记录和设备状态。

若较小的 DNS 应答正常、截断后却无法解析，检查实验客户端到 DNS 对端的 TCP 53 和 UDP 53。遇到 `TC` 标志后，客户端会在原地址族上通过 TCP 重复同一查询。TCP 应答无记录或地址族错误时，邀请、策略和撤权状态都应保持不变。解析恢复后，在新建的 TLS 连接上再次核验服务端名称。在隔离实验中，查看 `DNS SERVFAIL resolver results`。UDP 查询应返回 `EAI_AGAIN`，TCP 重试可能返回 `EAI_NONAME` 或 `EAI_AGAIN`。两种情况都应中止操作，且不切换地址族。重试待确认的操作前，核对审计记录和撤权队列。

请区分解析失败与写入失败。在[控制台恢复测试](../ipv6.md#console-recovery-after-dns-failure)中，注入撤权通知写入故障后，服务返回 HTTP 503，本次确认已失效。核查审计和撤权状态后重新审核。重放旧确认会返回 HTTP 409。

修改记录前先核对 DNS 响应码和 TCP 帧长度。在隔离测试中，`NXDOMAIN` 表示名称不存在。遇到 `REFUSED`（RCODE 5）时，检查解析器是否允许客户端通过 UDP 和 TCP 查询。空的 `NOERROR` 应答表示没有匹配的数据。TCP 连接在收齐声明长度前关闭属于传输故障。仅凭解析器错误可能无法区分这些情况。恢复 DNS 后，确认原来的 A 或 AAAA 查询成功，并在发送 Stop 前核对已有的 RadSec 计费绑定。

DNS 恢复后，先核对当前策略版本和审计历史，再决定是否重试 VLAN 变更或回滚。在隔离测试中，审计失败返回 HTTP 503，两者均保持不变。只有核实这一结果后才按原版本重试。收到 HTTP 409 时重新读取策略。

在 [RadSec 隔离测试](../ipv6.md#isolated-system-resolver)中，仅在实验环境内使用 TCP 18208。分别核验服务器名称和 NAS 证书指纹，检查审计结果中传输层和 EAP 的 TLS 协商组。如果重连前 DNS 解析失败，先核实仍打开的绑定，再对准确的计费会话重试 Stop。上报地址和计费绑定关闭均无法证明终端连通状态。

在隔离解析实验中，先在**操作审计（Audit）**中选择 **UTC**，再筛选设备停用事件发生的那一分钟。前后相邻分钟均不应出现该事件。DNS 恢复后，分别查询复用的地址、所在前缀以及 A 的第二个地址。只有前两项应包含 B。计费记录关闭或重新认证的结果均无法单独证明终端断网。

若 Radix 在 DNS 故障期间重启，重新登录后先核对审计记录和设备当前状态，再发起新的复核。仅凭 DNS 超时无法判断先前的请求是否已提交。[隔离重启测试](../ipv6.md#restart-during-a-dns-outage)中，旧会话应收到 HTTP 403，重新登录后复用旧确认应收到 HTTP 409。另行核对 B 的授权记录和 VLAN 20。

## 审计查询与策略管理

已启用的 `viewer` 或 `admin` 角色[实验操作员](../m3.md#provision-a-lab-operator)可以在本地查询当前数据库，无需启用管理 HTTPS 服务。查询条件为 IPv4 或 IPv6 地址，或主机位全为零的 CIDR 前缀。返回条数上限可设为 1–100。

```sh
target/debug/radix-server audit-search --database radix.db --address 2001:db8:10::/64 --limit 20 [--nas branch-a] [--offset 100] < data/operator.token
```

命令按从新到旧的顺序返回匹配的授权记录，格式为 JSON 数组。空数组表示没有匹配的观测记录。地址复用时可能匹配多台设备，不能仅凭查询结果判定设备身份或实际连通性。崩溃恢复后，即使对端已移除会话，记录也可能同时显示 `revoked=true` 和 `closed=false`。重试前应重新核对 NAS 的当前会话归属。即使未收到 Stop，新授权的 Start 也可能关闭旧计费绑定。

如需远程管理，在隔离的管理网络中添加独立的 TCP 监听地址并重启。使用单个操作员专用 CA，与设备和 NAS 的 CA 分开。每次 `/v1` 请求均需提供该 CA 直接签发的 `clientAuth` 证书和本地操作员令牌。检查 `ready.management`。省略本配置段即可关闭管理 HTTPS 服务。

```toml
[management]
bind = ["[::1]:19443"]
ca_file = "operator-ca.pem"
cert_file = "management.pem"
key_file = "management.key"
post_quantum = "preferred"
```

以下 IPv6 回环示例假设服务器持有匹配 `radix.test` 的 `serverAuth` 证书，客户端通过 `https-ca.pem` 验证该证书。妥善保管操作员私钥和令牌，执行命令前关闭 shell 命令跟踪。

```sh
printf 'Authorization: Bearer %s\n' "$(cat data/operator.token)" | \
  curl --fail --silent --show-error --http1.1 --noproxy '*' \
    --resolve 'radix.test:19443:[::1]' --cacert https-ca.pem \
    --cert data/operator.pem --key data/operator.key \
    --header @- --header 'Content-Type: application/json' \
    --data '{"address":"2001:db8:10::/64","limit":20}' \
    https://radix.test:19443/v1/audit/search
```

按设备 ID 查询时，保留上述请求的 TLS、令牌和请求头设置。将路径改为 `/v1/policy/get`，请求体改为 `{"device":"lab-a"}`。启用的 `viewer` 或 `admin` 均可读取当前配置，例如 `{"vlan":10,"policy_version":1}`。查询无需历史授权记录。设备不可用或记录矛盾时返回 409。

只有已启用的 `admin` 才能通过 HTTPS [修改或回滚 VLAN 策略](../m4.md)。写入前核对设备 ID 和当前策略版本。遇到版本冲突，先确认当前策略再重试。回滚会用新的版本号恢复历史 VLAN，保留已有撤权记录。新策略在下次完整认证时生效，NAS 上的现有会话可能仍然在线。

在多分支部署中，可在 `/v1/audit/search` 请求体中加入可选的 `"nas_id"` 字段，将重叠网段按单个 NAS 精确过滤，并可传入可选的 `"offset"` 整数（0 至 1000000，默认 0）跳过较新的匹配记录以翻阅更早的历史（同样支持 CLI `--offset N` 和 MCP `audit_search` 的 `offset` 参数）。浏览器控制台和只读 MCP 适配器也支持同样的精确 NAS 过滤。在控制台的诊断页面，**查询接入记录**地址表单新增可选的**交换机或接入点（可选）**字段（`nas`）。留空时与以往一样查询所有 NAS；填入一个已注册 NAS 的精确 ID，则只列出该 NAS 上匹配的准入记录，结果摘要会标明该 NAS，上一页和下一页也会保留此过滤条件。NAS ID 格式错误时（去除首尾空白后为空视为不过滤；其余情况下必须是 1 至 64 个 ASCII 字母、数字、`_`、`-` 或 `.`）返回 HTTP 400 并给出提示，不返回结果。该查询仍然只读，并且仍需诊断权限、有效的 CSRF 令牌和控制台来源。已启用的 `viewer` 或 `admin` 可通过 `/v1/policy/nas/get` 查询按 NAS 覆盖的 VLAN 策略，已启用的 `admin` 可通过 `/v1/policy/nas/set` 和 `/v1/policy/nas/clear` 创建、更新或清除覆盖策略。已启用的 `admin` 还可通过 `/v1/policy/nas/rollback`（参数为 `nas_id`、`device`、`expected_version`、`restore_version`）恢复同一 NAS 覆盖策略中较早记录的版本所用的 VLAN。覆盖策略生效期间，`expected_version` 必须是当前版本，`restore_version` 必须是更早的版本。清除之后，传入 `expected_version` 0 即可从任意已记录的版本重新创建覆盖策略。恢复的 VLAN 总是以新的版本号保存，因此在被恢复版本或其后任何版本下签发的授权都不会重新生效。响应返回恢复后的 `vlan` 和新的 `policy_version`。恢复当前版本或更晚的版本返回 400；`expected_version` 过期、版本未记录，或该版本只在其他 NAS 下记录过，返回 409。每次回滚都会写入一条 `nas_policy_rolled_back` 审计记录，审计写入失败时整个变更回滚。

已启用的 `viewer` 或 `admin` 还可以通过只读路由 `/v1/policy/nas/list` 列出已注册的 NAS 及某个设备在各 NAS 上生效的覆盖策略，并同时查看最近的覆盖策略版本记录。请求体为 `{"device":"lab-a"}`，可选字段 `"nas"` 是区分大小写的 NAS ID 字面子串，可选字段 `"limit"` 取值 1 到 100（默认 100），同时限制 NAS 列表和历史记录的条数。可选字段 `"history_offset"` 取值 0 到 1000000（默认 0），表示跳过这么多条较新的匹配版本，从而读取更早的历史页。响应字段与本地 `nas-policy-list` 的输出相同，但不包含设备 ID，因为管理接口的响应从不回显设备 ID：`nas_filter`、`nas`（每项包含 `nas_id`、`nas_enabled` 和 `override`）、`truncated`、`history_offset`、`history_truncated`（本页之后还有更早的匹配版本时为 `true`），以及 `history`（最新在前，每项包含 `nas_id`、`policy_version`、`vlan`，以及取值为 `active`、`superseded` 或 `cleared` 的 `state`）。缺少设备、`nas` 为空或格式错误、`limit` 超出 1–100、`history_offset` 为负数、小数、字符串或超出范围、传入 `nas_id` 或任何未知字段时返回 400；未知或已禁用的令牌返回 403。该路由从不写入数据；NAS 超过 100 台时，可以用更精确的 `nas` 过滤条件找到每一台 NAS。

本地命令行和浏览器管理台也可以管理这些覆盖策略。命令行从重定向的标准输入读取操作员令牌：

```sh
radix-server nas-policy-list --database radix.db --device lab-a < viewer.token
radix-server nas-policy-list --database radix.db --device lab-a --nas branch < viewer.token
radix-server nas-policy-get --database radix.db --nas branch-a --device lab-a < viewer.token
radix-server nas-policy-set --database radix.db --nas branch-a --device lab-a --expected-version 0 --vlan 120 < admin.token
radix-server nas-policy-clear --database radix.db --nas branch-a --device lab-a --expected-version 1 < admin.token
radix-server nas-policy-rollback --database radix.db --nas branch-a --device lab-a --expected-version 2 --restore-version 1 < admin.token
```

创建覆盖策略时传入 `--expected-version 0`。清除后再次创建时，版本号会从已记录的最高版本继续递增。在浏览器管理台中打开某个设备的 **VLAN 策略（Policies）** 页面，**按 NAS 覆盖 VLAN** 面板会列出每个已注册的 NAS，以及它的覆盖策略或回退使用的设备策略。拥有“修改策略”权限的操作员可以先审核、再应用新的覆盖策略、更新或清除操作。**按 NAS 覆盖策略历史**会为这些操作员增加**操作**列，除当前生效的版本外，每个版本都提供**审核恢复**。恢复同样经过审核和一次性确认，以页面显示的覆盖策略版本为准，并将恢复的 VLAN 记录为新版本。清除之后，恢复操作会重新创建覆盖策略。每次变更都会核对页面显示的版本，并写入审计日志。

`nas-policy-list` 还会返回 `history`，即该设备最多 100 条不可变 `nas_policy_history` 版本，按从新到旧排列。默认返回最近的 100 条。可选的 `--history-offset N`（0 到 1000000）会跳过最新的 `N` 条匹配版本，因此可以查到比最近 100 条更早的版本，例如为 `nas-policy-rollback` 找到 `restore_version`。响应以 `history_offset` 回显该偏移量；当返回页之后还有更早的匹配版本时，`history_truncated` 为 `true`。偏移量超出末尾时返回空的 `history`。每条版本标记为 `active`（当前生效）、`superseded`（已被后续版本取代）或 `cleared`（该版本生效期间覆盖策略被清除）。可选的 `--nas SUBSTRING` 只保留 ID 中包含该字面子串（区分大小写）的 NAS，对 NAS 列表和历史同时生效。不加筛选时，NAS 列表最多列出前 100 个已注册的 NAS 设备，并将 `truncated` 置为 `true`；可用筛选查看其他 NAS。`nas_filter` 回显所用筛选，未筛选时为 `null`。

管理台面板提供相同的 **按 ID 筛选 NAS** 筛选框，最多列出 100 个符合条件的 NAS 设备，并在表格下方以英文或简体中文显示 **按 NAS 覆盖策略历史**，每页 100 条版本。存在更早的版本时，**较早的版本** 打开下一页更早的记录，**较新的版本** 返回较新的页。两个链接都会保留设备和 NAS 筛选条件；从较早的历史页发起的审核，在提交后会回到该页。筛选只进行读取；从筛选后的视图发起的审核，在提交后会回到相同的筛选条件。

只读 MCP 适配器新增 `nas_policy_inspect` 工具，必填参数为 `device` 和 `limit`（1 至 100），可选参数为 `nas` 子串和 `history_offset`（0 到 1000000）。它返回与 `nas-policy-list` 相同的 `nas`、`truncated`、`nas_filter`、`history_offset`、`history_truncated` 和 `history` 字段，但不会回显设备 ID。每次调用都以只读方式打开数据库，与 `audit_search` 一样，只接受私有令牌文件中已启用的 viewer 令牌，拒绝未知或重复的参数名，并且不能修改策略。

## 启用浏览器管理台

为操作员账号配置独立的 HTTPS 监听器，服务端证书须覆盖操作员在浏览器中打开的主机名。示例使用 IPv6 回环地址。IPv4 使用 `127.0.0.1:19444`，双栈配置可同时列出两个监听地址。使用独立管理网络时，改为该网络的实际主机名与地址。

```toml
[console]
bind = ["[::1]:19444"]
origins = ["https://radix.test:19444"]
cert_file = "console.pem"
key_file = "console.key"
rp_id = "radix.test"
```

启用 Passkey 时，只配置一个确切的 HTTPS 源，并将 `rp_id` 设为该源的 DNS 主机名。省略 `rp_id` 时使用密码登录。源的主机名用小写，IPv6 字面地址加方括号，默认端口省略 `:443`，无需填写路径或末尾斜线。`/v1` 仍使用 `[management]` 监听器，并校验客户端证书与令牌。

如果已有 v8 或 v9 数据库要求 TLS 审批，先沿用当前获批配置升级数据库，再通过现有 TLS 审批流程审核新的独立管理台配置。

启动一次服务以打开并升级数据库。通过 `ready.console` 确认独立监听地址，然后在可信主机上创建第一位管理员。密码长度为 15 至 128 个字符，须通过受保护的文件或其他可信的标准输入来源提供，使用单行。避免把密码放入命令参数或 shell 历史。

```sh
target/debug/radix-server operator-bootstrap --database radix.db --username admin < data/operator-password
```

打开 `https://radix.test:19444/console/`，输入用户名与密码。点击右上角的账户名进入 **操作员设置（Operator settings）**，确认当前密码后登记 Passkey。以后可用用户名与 Passkey 登录。管理员可在左侧 **账户管理（Operators）** 菜单（仅管理员可见）中创建独立的操作员，选择 `viewer`、`operator` 或 `admin` 级别，逐项授权、停用账户和重置密码。新建账号和管理员重置密码后的首次登录需修改密码。重置会撤销该账号已有的 Passkey 与会话。在右上角 **操作员设置（Operator settings）** 中可修改自己的密码和移除认证器。界面支持英文、简体中文及浅色、深色与跟随系统外观。

管理台默认按本机时间显示记录和筛选时间。在**操作审计（Audit）**或接入诊断的自定义时间筛选中选择 **UTC**，记录和筛选框会同步切换。浏览器允许会话存储时，当前标签页会保留该选择。停用 JavaScript 时请使用 UTC。查询链接中的时间始终使用 UTC。

记录列表支持分页。在**操作审计（Audit）**页可以选择每页条数，并按开始和结束时间筛选。筛选范围包含开始和结束的整分钟。翻页会返回日志列表开头，并保留筛选条件和结果快照。重新应用筛选可回到第一页并查看新增日志。详情页的返回入口会恢复原页码。

在可信主机上恢复管理员时，沿用上述密码输入方式。恢复命令替换已有操作员管理员的密码，撤销其原有 Passkey 与会话。

```sh
target/debug/radix-server operator-recover --database radix.db --username admin < data/operator-password
```

### 通过管理 HTTPS 使用令牌管理台

如果沿用操作员证书与令牌，保留 `[management]`，并仅为 `[console]` 配置访问源。以下示例与上文的管理监听器匹配。

```toml
[console]
origins = ["https://radix.test:19443"]
```

重启后检查 `ready.management`。确保浏览器能将 `radix.test` 解析到管理监听地址，并信任服务端 CA。在浏览器或系统证书存储中安装操作员客户端证书及其私钥，再打开 `https://radix.test:19443/console/`。缺少受信任的客户端证书时，登录页可能无法加载。在 **Sign in** 页面输入现有的本地操作员令牌。

如果始终看不到登录表单，先核对服务端信任、完整来源地址和操作员证书，再重试令牌。[Chrome 实验](getting-started.md#验证浏览器管理台)在私有挂载命名空间内按测试来源地址、签发者和证书主体限制自动选证。不要把实验凭据或策略导入实际部署的浏览器。

已启用的 `viewer` 可以查看记录并使用 **Diagnostics** 查询。已启用的 `admin` 还可以在 **Policies** 审核并确认 VLAN 修改和回滚，在 **Credentials** 创建绑定 CSR 的邀请，并在 **Enforcement** 执行本地设备撤权。证书签发和续期由登记监听器处理。管理台会在审核和确认续期邀请时检查是否有有效的旧证书。若未撤销的在用设备原有证书已全部过期，管理员可在 **Credentials** 页面显式启用过期恢复重签（或在主机使用 `invite-device --allow-expired`），通过 `/v1/enroll` 一次性重新申领证书。写入报错或响应丢失后，先在 **Audit** 核对记录，再发起新的审核。审核确认有效期为五分钟，只可使用一次。请在创建成功的页面复制邀请令牌，通过私密渠道交给对应的设备持有人。

登录页在前台打开满 5 分钟后会原地刷新表单，保留已填写的内容。返回该标签页或点击登录时，浏览器也会检查表单是否已过期或因服务重启而失效。如果已在其他标签页登录，页面会直接进入管理台首页。禁用 JavaScript 时，提交过期表单会打开新的登录页，请重新填写。Passkey 验证超时后，请重新发起验证。管理台不会自动重复提交登录凭据。

刷新登录表单不会延长已登录的会话。会话空闲 15 分钟、总时长达到四小时或服务重启后，需要重新登录。删除 `[console]` 并重启可关闭浏览器访问。保留 `[management]` 时 `/v1` 管理 API 继续可用。请保留本地操作员恢复通道。撤权后分别核查真实 NAS 状态及各地址族的终端流量。Disconnect、TLS 审批和备份恢复沿用主机操作流程。详见[管理台工作流与范围](../m4.md#browser-console)。

## 升级与恢复

`database` 使用相对路径时，以配置文件所在目录为准。升级前停止写入并制作 SQLite 一致性备份，在配置里登记所有仍需使用的旧 NAS。迁移 002 会把单地址转换为端点。旧地址非法或有歧义时，整个迁移事务回滚，修正后可重试。即使关闭 TLS，迁移 003 和 004 也会新增 EAP-TLS 授权、传输记录和计费绑定。迁移 005 新增本地操作员，迁移 006 新增邀请摘要与包含公开证书的签发回执。迁移 007 将各设备的当前策略记为回滚起点。迁移 008 新增 TLS 审批及对应的审计引用。迁移 009 新增操作员账号和 Passkey 记录。迁移 010 新增浏览器操作员级别和按项授权，并保留现有操作员的有效权限。启用审批的服务可在核对 TLS 审批摘要后升级已有 v8 或 v9 数据库。首次初始化数据库时保持审批关闭。同步升级所有读写程序，本地操作员命令要求数据库已升级。请备份并限制这些记录的访问权限。

保留受保护的本地管理员凭据。两个 HTTPS 接口均不可用时，可在主机本地执行撤权。按[恢复演练](../m5.md#independent-local-operator)先恢复管理服务，核对撤权和策略版本后再恢复登记服务。备份的新旧需要独立记录核实。

[双链路演练](../m5.md#separate-management-link)在登记链路中断时保留独立管理通道。请仅使用合成凭据。实验中的命名空间共享临时文件，无法证明跨主机的凭据隔离。

回退程序时须恢复兼容的数据库快照，并在恢复服务前核对和补齐备份后的全部撤权与策略变更。禁止用旧程序直接写入新库。

| 现象 | 处理 |
| --- | --- |
| 没有 `ready` | 核对 TOML 字段、已启用 NAS 的密钥、重复地址或指纹以及 TLS 文件。若出现 `bind_failed`，检查本地地址和端口占用后重启。 |
| `drop` 原因为 `unknown_source` 或 `disabled` | 对照实际来源与生效的登记信息，修改后重启。 |
| `drop` 原因为 `storage` | 检查目录权限、剩余空间和 SQLite 写冲突。修复后重试，未提交的计费观测不会收到确认。 |
| 收到签名 `Access-Reject` | 示例配置下符合预期。已启用 EAP-TLS 时，请查看 `auth_traces` 中最新的脱敏决策。 |

## 隔离容器测试

仅在可访问本机 Docker Engine 的一次性 Linux 测试机上运行。安装 Rust 工具链、C 构建工具、`musl-tools` 和 Python 3。在 x86_64 或 ARM64 主机上原生构建。

```sh
TARGET="$(uname -m)-unknown-linux-musl"
rustup target add "$TARGET"
env "CC_$(printf %s "$TARGET" | tr - _)=musl-gcc" cargo build --release --locked --target "$TARGET" --bin radix-server
python3 tests/measure.py "target/$TARGET/release/radix-server"
python3 tests/container.py "target/$TARGET/release/radix-server"
```

第一次测试使用 GCC、OpenSSL 开发库和 pkg-config，在容器外测量服务启动时间、从邀请到首次签名授权应答的时间，以及 17 次顺序认证期间的进程内存。接着让 8 个独立会话同时等待最终 ACK，记录等待中和完成后的常驻内存与系统报告的进程内存峰值。需要释放 UDP 18120–18121 和 TCP 18443 端口。

每行 `M5 server measurements` 中，按顺序查看 `idle_kib`、`after_kib`、`pending_ack_kib` 和 `completed_kib`。每次采样必须满足 `0 < VmRSS <= VmHWM`。`max_observed_hwm_kib` 是四次采样中最大的 `VmHWM`。`hwm_decreases` 列出近似读数低于上一次的阶段。保留原始值供比较，不能据此推断服务容量。

容器测试仅打包静态程序，隔离容器网络，以非 root 用户启动，检查错误配置、目录权限和重启后的记录。若容器没有 `::1`，IPv6 和双栈监听会标为缺口。镜像和临时数据在测试后删除。RouterOS 容器及无线网络仍需单独验证。

恢复时用 SQLite 备份接口创建一致性快照，先恢复到空目录。在独立可信的记录中核对之后的吊销、操作员权限和策略变更。重新开放管理台或登记服务前，依据独立保管的可信记录核对操作员账号版本、权限、Passkey 注册记录、待使用的邀请和签发回执。即使 SQLite 完整性检查通过且审计记录一致，也可能多出权限或缺少邀请。[操作员恢复测试](../../tests/operator_console.py)在内存中保留参考数据来验证这两种情况。数据库和参考数据均须保密。

在[隔离启动演练](../m5.md#boot-a-verified-copy-without-dns)中，核对配置中的数据库路径，确认仅恢复副本收到新认证记录。对照 NAS 清单核验未关闭的绑定。独立观测终端流量前，当前在线状态仍为未确认。

对于 v11 及以上版本数据库，按设备 ID 比对[设备资料](../m5.md#device-profiles-after-restore)，包括名称、类型和修订号。不同设备可以同名同类型，确认撤权前需核对页面上的设备 ID。

对照同一结构版本的可信参考，核对表、索引、视图和触发器的定义，尤其是 `queue_revocation` 及唯一索引 `accounting_active`。仅凭版本号和最新审计记录无法确认这些定义。若复制中断，或目标位置已有数据库、`-wal`、`-shm` 或 `-journal` 文件，保留整组文件用于排查，换用新的私有空目录重试。在副本及其内容通过验证前保持准入关闭。[演练中的检查](../m5.md#schema-and-copy-failures)由测试脚本执行。

重新开放准入前，用与目标备份对应的独立记录核对 `sqlite_sequence` 中的 `auth_traces` 条目，检查行数、SQLite 存储类型和值。现存记录的最大编号可能小于已分配的最大编号。若计数器不符，保持副本离线，改用已核验的快照恢复。不要将计数器重置为 `MAX(id)`。参见[恢复演练](../m5.md#authtrace-ids-after-restore)。

启动前，逐项对照可信记录，核对 NAS 启用状态及保存的端点。启动时重建 UDP 来源可能掩盖备份差异。尝试控制会话前，重新独立查询 NAS，核对 NAS 标识、完整会话号和授权记录。归属不明确时保持准入关闭。[恢复实验](../m5.md#restore-after-session-reuse)使用内存中的独立参照记录，服务本身没有这份记录。

对照独立记录核验 [Accounting-On 与 Accounting-Off 历史](../m5.md#restore-after-nas-accounting-events)，包括登记的 NAS 和传输地址族。即使撤权队列、开放的授权记录和最后分配的追踪编号都相同，两份备份仍可能阻止不同的控制请求。若事件不符，保持副本离线。丢弃恢复前的观测。即便收到迟到应答，超时结果仍记为 `unknown`。

即使吊销记录齐全，旧备份也可能接受已停用的只读令牌。启动 MCP 前，使用单独保管的最新记录核对读取账号的凭据摘要。演练脚本在创建目标数据库前拒绝过期副本。服务本身无法判断备份是否最新。无法确认时保持准入关闭。详见 [M5](../m5.md)。

### 原生留存清理与校验清单备份

请将 `backup`、`checkpoint` 与 `--restore-to` 的输出放入私有空目录（`umask 077`），避免预先存在同名目标文件或 SQLite 伴随文件（`-wal`、`-shm`、`-journal`）。通过重定向标准输入传入处于启用状态的本地管理员令牌；只读 `viewer` 令牌将被拒绝且不会修改任何状态。

```sh
umask 077
# 演练并执行受控留存裁剪：仅清理过期且无关联的旧记录，完整保留有效绑定、吊销、outbox 与审计链。
target/debug/radix-server prune-retention --database data/radix.db \
  --trace-max-age-secs 2592000 --address-max-age-secs 2592000 --invitation-max-age-secs 86400 --dry-run < data/admin.token
target/debug/radix-server prune-retention --database data/radix.db \
  --trace-max-age-secs 2592000 --address-max-age-secs 2592000 --invitation-max-age-secs 86400 < data/admin.token

# 生成在线 WAL 热备与配套校验清单，或单独导出最新独立新鲜度清单。
target/debug/radix-server backup --database data/radix.db --output backup/radix-snapshot.db < data/admin.token
target/debug/radix-server checkpoint --database data/radix.db --output backup/latest.checkpoint.json < data/admin.token

# 在恢复到空目标路径前，先对照外部独立保存的最新校验清单核验快照新鲜度与完整性。
target/debug/radix-server restore-check --backup backup/radix-snapshot.db \
  --checkpoint backup/latest.checkpoint.json --restore-to recovered/radix.db < data/admin.token

# 独立记录撤权后的执行观测证据，不将协议回复等同于真实断网。
target/debug/radix-server record-observation --database data/radix.db \
  --device lab-a --cert cert-id --kind disconnect_reply --outcome ack \
  --transport udp --source lab-nas-v4 < data/admin.token
target/debug/radix-server record-observation --database data/radix.db \
  --device lab-a --cert cert-id --kind endpoint_ipv4_probe --outcome blocked \
  --source probe-v4 < data/admin.token
```

## 可选的只读 MCP 接口

默认关闭。在可信 Unix 主机上[单独创建 viewer 令牌](../m6.md#provision-a-dedicated-viewer)，使用权限为 `0400` 或 `0600` 的普通文件，禁止使用符号链接。让可信启动器从实验工作目录运行以下命令，仅向客户端提供标准输入输出。

```sh
target/debug/radix-server mcp-stdio --database radix.db --token-file data/viewer.token
```

提供 `audit_search` 和 `nas_policy_inspect` 两个工具，每次查询都校验 `viewer` 权限，拒绝管理员令牌。客户端可能保存查询地址和结果。不要向客户端开放数据库、凭据文件或主机命令行。若原令牌摘要仍有效，仅替换令牌文件不会撤销现有进程的权限。恢复数据库后，先核对只读账号的当前授权，再接入客户端。提交新摘要后，确认旧进程已失去访问权限，再用匹配的文件重启 MCP 子进程。修改策略须由管理员在独立的 HTTPS 接口确认和执行。停止子进程不会停止准入服务。读库失败时只返回通用错误，恢复后重新查询。MCP 不能读取或修改设备级当前策略；`nas_policy_inspect` 只报告已配置的按 NAS 覆盖策略。

在实验环境停用只读账号时，同时检查原有 MCP 子进程中尚未发送完毕的 `audit_search` 和新发起的 HTTPS 查询。预期 MCP 返回通用拒绝，HTTPS 返回 HTTP 403。重新启用账号后，对照两个接口的跟踪 ID、`closed` 和 `revoked` 字段。共享地址可能查到多条授权记录，须根据会话绑定核对归属。查询结果不能证明终端已断网。

[DNS 中断期间轮换凭据](../m6.md#viewer-rotation-during-dns-loss)时，在运行中的读取进程和恢复副本上检查旧令牌。DNS 恢复后，确认旧令牌收到 HTTP 403，并核对新只读凭据查到的前缀历史。服务重启后再次核验。
