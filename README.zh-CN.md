# Radix

[English](README.md) · [快速上手](docs/zh-CN/getting-started.md) · [实验部署](docs/zh-CN/deployment.md)

Radix 是用 Rust 开发的自托管网络准入系统。项目目标是让设备凭证书接入有线或无线网络，按策略进入指定 VLAN，管理员可以单独撤销一台设备的访问权限。首个实机目标是 MikroTik RouterOS v7 有线接入。

> **仅供隔离实验。** 默认配置拒绝认证。显式启用 EAP-TLS 并登记测试证书后，Radix 可签发 `Access-Accept`。RouterOS 实际 VLAN 分配与终端连通性尚未验证。请保留现有生产认证服务。

## 现在能验证什么

- 在 IPv4、IPv6 或双栈上运行 RADIUS/UDP，也可单独或同时启用 RadSec。每台网络接入服务器（NAS）可登记多个 UDP 源地址或绑定客户端证书。
- 校验报文完整性，重传时复用响应，在 SQLite 里查看脱敏决策记录。
- 用两台外层匿名身份相同的客户端[验证证书认证](docs/zh-CN/getting-started.md#验证-eap-tls)，覆盖 TLS 1.2、TLS 1.3 和可选的混合密钥交换。
- 按策略返回 VLAN，并在 `Class` 中携带不透明的授权标识。NAS 原样回传该标识时，可通过计费报文 Start、Interim-Update 和 Stop 跟踪会话。
- 使用管理员批准的签名请求，通过 HTTPS [登记和续期设备证书](docs/zh-CN/deployment.md#登记和续期设备证书)。[单栈实验](docs/zh-CN/getting-started.md#验证单栈无回退)验证更换 CA 后的续期、重启后的重试，以及恢复旧 CA 信任后撤权是否仍然有效。
- [在本地审核与批准 TLS 变更](docs/zh-CN/deployment.md#审批-tls-变更)。启用审批后，重启时会核对各服务的模式、信任根、服务端证书链、签发机构和 NAS 证书绑定。
- [在本地撤销单台设备的访问权限](docs/zh-CN/deployment.md#撤销单台设备的访问权限)。Radix 会拒绝该设备凭证书再次认证，重启后依然生效。NAS 上的现有会话可能仍然在线。
- 使用回环 UDP 和 RadSec 合成对端[校验 Disconnect 应答](docs/m3.md#synthetic-disconnect-evidence)，覆盖会话号复用后的重复请求和对端移除会话后的进程崩溃。对照恢复后的审计记录与对端会话清单。在两种隔离单栈环境中用合成 NAS 验证 [UDP 会话复用](docs/m3.md#operator-restart-and-session-reuse)和 [RadSec 重启恢复](docs/m3.md#radsec-restart-and-session-reuse)。在两个 Linux 网络命名空间之间[验证系统 DNS 解析无回退](docs/ipv6.md#isolated-system-resolver)，确认解析故障会阻止控制台撤权。恢复后验证 A 的两张证书均被拒绝，通过审计接口追踪 B 复用会话号和地址后的归属。用 DNS 重连合成 RadSec 对端，确认结束其计费会话时 B 的 UDP 会话仍保持打开。
- [模拟 RadSec 守护进程崩溃](docs/m3.md#interrupted-radsec-command)。反向 Disconnect 等待应答时进程退出，控制程序应报告结果未知。计费记录更新前，重新核对 NAS 会话，确认不会向 B 重发断开请求。
- [验证缺少 Class 的计费事件](docs/m3.md#accounting-without-class-before-dispatch)，确认哪条会话不再允许发送断开请求，并在恢复后复查。
- [验证 NAS 计费服务重启](docs/m3.md#nas-accounting-changes-before-dispatch)，确认 Accounting-On 和 Accounting-Off 都能阻止尚未发出的 UDP 与 RadSec 断开请求。
- [验证两台 NAS 的会话隔离](docs/m3.md#accounting-events-on-two-nas-devices)。即使会话标识和地址相同，计费启停也应只阻止上报方的待发请求。
- [验证 RadSec 超时前的会话号复用](docs/m3.md#radsec-session-reuse-before-timeout)。将迟到的 ACK 或 NAK 交给另一条待处理请求，重启服务后核对 B 的两条计费会话均保持打开。从已核验的副本恢复，第二个会话号也转给 B 后核对其三条绑定。
- [验证重启后迟到的 UDP 应答](docs/m3.md#late-udp-replies-after-restart)。在 B 复用 A 的会话号前后，对照合成 NAS 的会话清单与管理员、只读用户的审计结果。[检查应答到达前的会话号复用](docs/m3.md#udp-session-reuse-before-the-reply)，并拒绝交换了 B 两条会话绑定的备份。
- 当 B 在合成 NAS 读取请求前接管 A 的会话号时，[验证排队中的 UDP 请求](docs/m3.md#udp-session-reuse-before-nas-processing)。
- 在两种单栈隔离环境中[验证 DNS 故障期间的反向 RadSec 控制](docs/m3.md#reverse-radsec-during-dns-loss)。分别核对 A 的控制应答和计费关闭，确认 B 能通过同一连接继续上报。
- [核验会话号复用后的 RadSec 应答](docs/m3.md#radsec-replies-after-a-change-of-owner)，对照 DNS 中断和重启前后 B 的三条会话绑定。
- [在 RadSec 超时后重启](docs/m3.md#radsec-timeout-while-dns-is-silent)，核对离线历史，确认 DNS 恢复后 A 的迟到事件不会影响 B 的两条会话绑定。
- B 复用 A 的会话号后再次中断 DNS，[对照离线和恢复后的诊断记录](docs/m3.md#offline-history-after-session-reuse)。
- [验证跨单栈链路的 UDP Disconnect](docs/m3.md#udp-disconnect-across-a-single-stack-link)。中断 DNS 并重启 Radix，确认迟到的 NAK 和过期观测不会影响 B。将中断期间发起的 MCP 查询结果与 DNS 恢复后的 HTTPS 记录比对。
- UDP 应答被截断后，[验证 DNS 改用 TCP](docs/ipv6.md#isolated-system-resolver)，确认登记、撤权和 RadSec 重连均在原地址族内恢复。在 UDP 和 TCP 上模拟 `NXDOMAIN`、`SERVFAIL` 和 `REFUSED`，再让 TCP 应答缺少最后一个字节。解析恢复后，分别模拟签发回执、VLAN 审计和第二条撤权通知写入失败。检查事务回滚，重试撤权前重新审核。
- [在 DNS 中断期间重启](docs/ipv6.md#restart-during-a-dns-outage)，确认待提交的撤权操作随旧控制台会话失效。恢复后比对本地 MCP 和 HTTPS 中设备 B 的会话记录。在 MCP 查询尚未发完时[轮换只读凭据](docs/m6.md#viewer-rotation-during-dns-loss)。
- 在一次性 Linux 网桥上[验证虚拟 VLAN](docs/zh-CN/getting-started.md#验证虚拟-vlan)。分别在 IPv6 UDP 迟到应答、匹配的 NAK、A 会话仍在时的 ACK、移除会话和移除端口后核对双栈流量。用原地址和轮换后的地址[验证双向 UDP](docs/ipv6.md#bidirectional-udp)。
- [在虚拟网络持续传输时恢复备份](docs/m5.md#restore-with-live-virtual-traffic)。拒绝过期备份，只关闭复用会话号的计费绑定，核实 B 原有的 IPv4 和 IPv6 连接仍可用。
- [演练计费 Stop 写入失败](docs/ipv6.md#traffic-after-a-failed-accounting-stop)。服务再次重启时，分别检查 A 在原 IPv6 地址和轮换地址上的长连接，以及 B 的双栈流量。
- [离线核对 RouterOS 有线试点记录](docs/routeros.md#offline-record-checks)，检查 VLAN、撤权目标、保留会话、重新认证的 EAP-TLS 决策和撤权前后的双栈流量记录有无遗漏或矛盾。实机准入仍需人工复核。
- 在保留独立管理链路时[断开登记链路](docs/m5.md#separate-management-link)。验证重启后能回滚策略，恢复登记后仍拒绝重放已撤权设备的邀请。
- 在本地或通过双向 TLS [按 IP 地址或前缀查询脱敏授权记录](docs/zh-CN/deployment.md#审计查询与策略管理)。通过管理 HTTPS 接口按设备 ID 核对当前 VLAN 和版本。管理员可以修改或回滚设备的 VLAN 策略，新策略在下次完整认证时生效。
- [启用浏览器管理台](docs/zh-CN/deployment.md#启用浏览器管理台)，使用密码或 Passkey 登录，为每位操作员分配权限，分页查看设备、会话和审计记录。获得相应授权的操作员可以审核 VLAN 修改、创建邀请和提交本地设备撤权。
- 在隔离的纯 IPv4 和纯 IPv6 链路上用临时配置文件[测试 Chrome 客户端证书选择](docs/zh-CN/getting-started.md#验证浏览器管理台)。
- 使用合成凭据[演练数据库升级与恢复](docs/m5.md)，模拟 HTTPS 故障期间由本地操作员恢复服务，并在隔离的 Linux 测试机上验证非 root 容器。核对恢复后的操作员权限与原授权一致，并确认待使用的邀请仍在。
- [核对恢复后的 NAS 和会话归属](docs/m5.md#restore-after-session-reuse)。即使撤权记录一致，也要拒绝会话绑定过期的备份，并对照恢复后的 CLI 和只读 MCP 查询结果。
- [恢复前核对 NAS 计费启停事件](docs/m5.md#restore-after-nas-accounting-events)。若备份遗漏事件或将事件归到另一台 NAS，应拒绝恢复。
- [恢复后核验同名设备](docs/m5.md#device-profiles-after-restore)，核对两个设备 ID，拒绝资料缺失或变更的备份。
- [在 DNS 中断期间从已核验的副本启动](docs/m5.md#boot-a-verified-copy-without-dns)，对照新认证结果、两台设备的当前状态和历史记录。
- [模拟 SQLite 恢复中断](docs/m5.md#schema-and-copy-failures)。拒绝结构定义不符的备份和留有旧日志的恢复目录，重试时保留已有数据库。
- 恢复备份前[核对 AuthTrace 计数器](docs/m5.md#authtrace-ids-after-restore)，验证新会话不会复用已退役的追踪编号。
- 在 17 次顺序认证和 8 次重叠认证期间[测量 Linux 服务进程内存](docs/m5.md#native-authentication-measurements)，查看原始读数及内存峰值读数回落的阶段。
- 通过独立进程[连接只读 MCP 客户端](docs/m6.md)。查询当前策略和修改策略均通过独立的管理接口执行。读取进程不可用时仍能认证。轮换只读令牌后，先核对备份中的只读凭据是否最新，再恢复并重启读取进程，确认旧令牌已失效。
- 在停用只读账号或新设备复用会话 ID 时，[验证尚未发送完毕的查询](docs/m6.md#pending-searches-during-session-reuse)。

准备好 Git、rustup 和 Rust 编译环境后，可先运行自检。若你正在阅读测试分支的说明，请在 `cd radix` 后切换到对应分支，再执行构建。

```sh
git clone https://github.com/talkincode/radix.git
cd radix
cargo run --locked --bin radix-server -- --self-check
```

[快速上手](docs/zh-CN/getting-started.md)介绍如何启动回环监听并用 FreeRADIUS 验证。[实验部署](docs/zh-CN/deployment.md)介绍来源登记、数据库升级和故障恢复。

## 深入了解

技术规范以英文版为准。

- [M0 行为与验收](docs/m0.md) · [路线图与验收矩阵](docs/roadmap.md#acceptance-matrix)
- [系统架构](docs/architecture.md) · [IPv6 与双栈](docs/ipv6.md) · [RouterOS 试点](docs/routeros.md)
- [M1 验证与限制](docs/m1.md) · [后量子迁移计划](docs/post-quantum.md)
- [M2 验证：RadSec、VLAN 分配与计费](docs/m2.md)
- [M3 证书登记、续期与 CA 轮换](docs/enrollment.md)
- [M3 本地撤权、权限检查与故障恢复](docs/m3.md)
- [M4 审计查询与 VLAN 策略管理](docs/m4.md)
- [M5 部署与恢复](docs/m5.md)
- [M6 可选运维接口](docs/m6.md)
- [参与贡献](CONTRIBUTING.md) · [安全报告](SECURITY.md)

提交前请安装 Python 3 和 Gitleaks，在每个新克隆的仓库根目录执行一次 `python3 scripts/check_public.py install`，并按[本地脱敏检查说明](CONTRIBUTING.md#local-publication-checks)复核待提交的内容。

## 协议规范与 RouterOS 手册

以下资料涵盖已实现和规划中的功能。实现进度和实机验证结果请查阅[验收矩阵](docs/roadmap.md#acceptance-matrix)。

| 主题 | 官方资料 |
| --- | --- |
| RADIUS | [认证 (RFC 2865)](https://www.rfc-editor.org/info/rfc2865/) · [计费 (RFC 2866)](https://www.rfc-editor.org/info/rfc2866/) · [断开会话与 CoA (RFC 5176)](https://www.rfc-editor.org/info/rfc5176/) |
| 802.1X | [RADIUS 承载 EAP (RFC 3579)](https://www.rfc-editor.org/info/rfc3579/) · [VLAN 分配 (RFC 3580)](https://www.rfc-editor.org/info/rfc3580/) · [EAP-TLS 1.3 (RFC 9190)](https://www.rfc-editor.org/info/rfc9190/) |
| IPv6 | [RADIUS 与 IPv6 (RFC 3162)](https://www.rfc-editor.org/info/rfc3162/) · [IPv6 接入属性 (RFC 6911)](https://www.rfc-editor.org/info/rfc6911/) |
| TLS | [RadSec (RFC 6614)](https://www.rfc-editor.org/info/rfc6614/) · [混合密钥交换 (RFC 10024)](https://www.rfc-editor.org/info/rfc10024/) |
| MikroTik RouterOS | [RADIUS 与 RadSec](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) · [有线 802.1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/) · [WiFi 安全设置](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/) |

## 许可证

开源许可可选 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)。
