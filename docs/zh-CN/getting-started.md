# 在回环地址运行 Radix

[English](../getting-started.md) · [中文首页](../../README.zh-CN.md)

在隔离的 Linux 测试机上准备 Git、rustup、编译内置 SQLite 所需的 C 工具链和 OpenSSL 命令行工具。以下命令均在仓库根目录运行。首次构建需要下载依赖。

示例配置仅启用拒绝认证的 UDP 服务。下方的可选 EAP-TLS 实验会单独生成配置、密钥和数据库。

## 检查构建

```sh
cargo run --locked --bin radix-server -- --version
cargo run --locked --bin radix-server -- --self-check
```

第一条命令显示程序与核心版本。第二条应输出 `offline self-check passed`。自检使用合成数据，不监听端口。

## 启动服务

使用尚无 `radix.toml` 和 `radix.db` 的新工作区。[示例配置](../../radix.example.toml)需要 IPv4、IPv6 回环可用，UDP 1812 和 1813 端口空闲。单栈环境请先按[部署说明](deployment.md)修改监听和来源地址。

```sh
umask 077
cp -n radix.example.toml radix.toml
export RADIX_LAB_SECRET="$(openssl rand -hex 32)"
cargo run --locked --bin radix-server -- --config ./radix.toml
```

标准错误流应出现 `ready` 事件，列出认证和计费监听地址。数据库会出现在配置文件所在目录。按 Ctrl+C，确认出现 `stopped` 后再做下一步。

## 验证真实收发

安装 Python 3 和 FreeRADIUS 客户端工具，Ubuntu 上的包名为 `freeradius-utils`。这组测试要求两种回环地址都可用，两个端口都空闲。

```sh
cargo build --locked --bin radix-server
python3 tests/m0.py target/debug/radix-server --radclient
```

测试会自行启动和关闭服务，使用临时密钥和独立数据库。两种地址族均应收到 `Access-Reject` 和 `Accounting-Response`，三种监听模式应分别输出 `M0 process checks passed`。M0 返回签名拒绝即符合预期。

启动失败时参阅[实验部署与恢复](deployment.md)。详细用例见 [M0 验收](../m0.md)。

## 验证 EAP-TLS

在 Ubuntu 24.04 上安装下列实验依赖，确保回环地址的 UDP 18120–18121 和 18130–18131 端口空闲。测试脚本会自动创建和清理临时证书。

```sh
sudo apt-get install eapoltest openssl libssl-dev pkg-config gcc
cargo build --locked --bin radix-server
python3 tests/m1.py target/debug/radix-server
python3 tests/eapol.py target/debug/radix-server
```

设备 A 应通过认证，设备 B 应被拒绝。如果链接的 OpenSSL 不支持 `X25519MLKEM768`，第一项测试会报告缺口。在支持该组的环境中，可加 `--require-hybrid` 强制验证。无套接字测试和证据范围见 [M1 验证说明](../m1.md)。

## 验证 VLAN 分配、计费和 RadSec

使用上面的 Linux 实验依赖，确保 IPv4 和 IPv6 回环均可用，UDP 18120–18121 和 TCP 18208 端口空闲。每个脚本单独创建设备登记记录。

```sh
cargo build --locked --bin radix-server
python3 tests/m2.py target/debug/radix-server
python3 tests/radsec.py target/debug/radix-server
```

UDP 实验检查 VLAN 10 和 20、地址轮换、迟到的计费报文和写入失败后的恢复。RadSec 实验中，A 是已绑定证书的 NAS，B 是已登记的终端。A 尝试以终端身份认证时必须被拒绝。实验还会检查服务器身份校验，以及同一 TLS 连接上的计费收发。

验证 RadSec 混合密钥交换时，使用链接 OpenSSL 3.5 或更高版本的 Python，并在最后一条命令加上 `--require-hybrid`。旧版本默认报告验证缺口。证据范围见 [M2 验证说明](../m2.md)。RouterOS 实际执行效果和终端流量仍需实机验证。

## 验证本地撤权

沿用上述 Linux 依赖和双栈回环环境。测试使用 UDP 18120–18121 和 TCP 18208、18644 端口，在独立数据库里创建临时操作员和设备。

```sh
cargo build --locked --bin radix-server --example revocation_driver
python3 tests/m3.py target/debug/radix-server
python3 tests/enforcement.py target/debug/radix-server
python3 tests/udp_disconnect.py target/debug/radix-server
python3 tests/radsec_disconnect.py target/debug/radix-server
```

检查输出是否包含 `Duplicate Disconnect and delayed ACK preserved B after session reuse`。合成 NAS 在 B 的计费 Start 到达前把旧会话号分配给 B。测试再次投递 A 的原请求，并检查迟到的 ACK 无法让另一次操作成功。

测试还会在对端移除 A 后终止驱动和服务进程。预期输出包含 `Post-removal crash preserved B and separated revocation from closure`。重启后，即使 B 的计费 Start 尚未到达，重新查询对端也必须阻止重试。

检查输出是否包含 `IPv4 fresh traces denied both A credentials and matched B's VLAN 20 grant.` 和对应的 IPv6 记录。测试分别使用 A 的原凭据和续期凭据重新认证，每次认证后都核对各会话的归属。

第二项测试在回环临时端口上使用 UDP 和 RadSec 合成对端，检查设备 B 的会话在重启、迟到事件、会话号复用和应答丢失后是否保持不变。预期输出包含 `Synthetic Disconnect: paired loopback UDP`、`Synthetic Disconnect: reused RadSec over loopback TCP` 和 `Hardware removal and endpoint traffic remain unknown.`

第三项测试在 IPv4 和 IPv6 回环上运行[操作员 UDP 命令](../m3.md#send-one-udp-disconnect)，测试有效 ACK、NAK、超时以及发送前的拒绝。请留出 UDP 18146–18147 端口。预期输出为 `IPv4 restart and reassignment preserved B without a second Disconnect`，IPv6 也应有对应输出。[单栈测试](#验证单栈无回退)在无回退路由时重复验证。

第三项测试中的[双 NAS 场景](../m3.md#accounting-events-on-two-nas-devices)需要同时启用 IPv4 和 IPv6 回环，并留出 UDP 18146–18147 端口。预期输出为 `Accounting status 7 blocked only lab. Both B bindings survived restart.` 和 `Accounting status 8 blocked only other. Both B bindings survived restart.`。单栈测试跳过此场景。

检查是否出现 `IPv4 late UDP ACK and NAK left fresh attempts unknown and B's history intact` 和对应的 IPv6 输出。合成对端将两条应答保留到重启后再发送。对比迟到的计费更新前后共享地址的授权历史。

同一次运行还应输出 `IPv4 B took both UDP slots before timeout and ACK. Restore preserved all three bindings.` 和对应的 IPv6 记录。在[等待应答时复用会话号的测试](../m3.md#udp-session-reuse-before-the-reply)中，B 保留原会话并接管另外两个会话号。恢复后，CLI 和 MCP 只读用户按每个共享地址查询时应各看到五条授权，其中 A 的两条已关闭。

预期输出 `IPv4 Synthetic NAS rejected both queued UDP requests. One NAK lost, one verified.` 及对应的 IPv6 记录。在[请求排队测试](../m3.md#udp-session-reuse-before-nas-processing)中，B 在合成对端读取请求前接管相应的会话号。核实两次重试均未再次发包，备份恢复后 B 的三条绑定都保留。

第四项测试在 IPv4 和 IPv6 回环上运行[操作员 RadSec 命令](../m3.md#send-one-radsec-disconnect)。请留出 TCP 18644 端口。测试覆盖反向 Disconnect 的 ACK、NAK、应答丢失、角色授权和计费。每个回环地址后都应显示 `RadSec restart refused stream inheritance and preserved both B bindings`。隔离测试会在另一地址族不可达时重复检查。

第四项测试还需留出 UDP 18120–18121 端口。[NAS 计费启停测试](../m3.md#nas-accounting-changes-before-dispatch)在每个地址族分别输出 `Accounting-On over udp blocked both pending Disconnects. B retained both grants.` 和 `Accounting-Off over radsec blocked both pending Disconnects. B retained both grants.`，行首为 `IPv4` 或 `IPv6`。核对两条控制路径均未发出新的断开请求，并在重启后核对 B 的两条会话绑定。

检查[缺少 Class 的计费事件](../m3.md#accounting-without-class-before-dispatch)时，两种地址族均应输出 `Start without Class over udp blocked both pending Disconnects. B retained both grants.` 和 `Stop without Class over radsec blocked both pending Disconnects. B retained both grants.`。B 的事件不影响针对 A 的两次请求。收到 A 的事件后，两条路径均应停止发送，恢复后也应如此。

第四项测试还会在合成 NAS 移除 A 后、发回 ACK 或 Stop 前强制终止测试启动的 Radix 子进程。脚本检查遗留套接字，用原数据库重启，在收到 B 迟到的 Start 前核对 B 已接手的会话。预期输出 `RadSec daemon crash left the result unknown. Fresh inventory protected B.`。测试使用私有临时目录，无需手动清理套接字。

在两种回环地址上均应看到 `RadSec timeout and late ACK preserved both B sessions on the surviving stream and after restart` 和 `RadSec timeout and late NAK preserved both B sessions on the surviving stream and after restart`。[三连接测试](../m3.md#radsec-session-reuse-before-timeout)使用同一台合成 NAS。B 在超时前接管 A 的会话号，迟到的 ACK 或 NAK 都不能用于判定另一条请求的结果。重启后分别核对失效授权、旧观测和 B 的两条会话绑定。

每种迟到应答场景都应输出 `RadSec restore protected all three B bindings across delayed Start and late A events`。在[恢复的副本](../m3.md#radsec-restore-before-the-next-start)中，核对 Start 前有四条记录，之后有五条。最终 A 的两条授权都应关闭且已撤销。

测试覆盖权限检查、写入失败回滚、安全重试和已有 RadSec 连接上的重新认证。强制重启后，设备 A 的两张证书都应被拒绝，同一账户下的设备 B 仍应通过认证。实际操作命令和限制见[撤销单台设备的访问权限](deployment.md#撤销单台设备的访问权限)。

## 验证证书登记和轮换

沿用上述实验依赖，确保 TCP 18443、UDP 18120–18121 和 RadSec 使用的 TCP 18208 端口空闲。测试自动创建临时签发密钥、邀请和设备密钥。请勿使用生产凭据。

```sh
cargo build --locked --bin radix-server
python3 tests/enrollment.py target/debug/radix-server
python3 tests/m3.py target/debug/radix-server
```

三种网络配置均应输出 `Enrollment, renewal, rollback, retry and revocation passed`，随后应看到 `Equal serials, issuer retirement, trust rollback and final ACK revocation passed`。如果 Python 链接的 OpenSSL 版本为 3.5 或更高，可在登记测试命令末尾加上 `--require-hybrid`。详见[部署说明](deployment.md#登记和续期设备证书)与[验证范围](../enrollment.md#evidence-and-gaps)。

## 验证审计查询与策略回滚

确保 IPv4 和 IPv6 回环均可用，UDP 18120–18121 和 TCP 18208、19443 端口空闲。测试会创建临时操作员、证书和数据库。

```sh
cargo build --locked --bin radix-server
python3 tests/diagnostics.py target/debug/radix-server
python3 tests/management.py target/debug/radix-server
```

第一项测试检查地址复用，并区分 NAS 传输与终端地址。第二项先在没有授权记录时按设备查询当前策略，再检查 HTTPS 客户端认证、操作员权限、版本冲突和回滚后的 VLAN。预期看到 `Current policy lookup without grants and after rollback passed`。如果 Python 链接的 OpenSSL 版本为 3.5 或更高，可在管理测试命令末尾加上 `--require-hybrid`。详见[实验部署](deployment.md#审计查询与策略管理)与 [M4 验证说明](../m4.md)。

## 验证浏览器管理台

沿用 EAP-TLS 实验依赖，启用两种地址族的回环，确保 UDP 18120–18121、TCP 18443 和 19443 端口空闲。测试使用临时凭据和数据库，验证管理台及相关的登记与认证流程。

```sh
cargo build --locked --bin radix-server
python3 tests/console.py target/debug/radix-server
```

IPv4、IPv6 和双栈监听配置各应输出 `Console pages, roles, workflows and recovery passed`。如需用自己的实验凭据在浏览器中打开管理台，参见[启用浏览器管理台](deployment.md#启用浏览器管理台)。

用一次性 Linux 环境测试浏览器原生选证。准备 Google Chrome、`libnss3-tools`、OpenSSL、`iproute2` 和用于建立命名空间的 `sudo`。确认 Chrome 沙箱可用，以非 root 用户运行。

```sh
bash tests/isolated-resolver.sh target/debug/radix-server --browser
```

预期输出 `IPv6 Chrome mTLS passed. Missing certificate denied. Fresh profile recovered.`。IPv4 轮次的行首为 `IPv4`。Chrome 使用临时配置和静态主机名映射直连登录页。独立 HTTPS 客户端检查停用账号、只读用户和管理员的令牌权限，不提交撤权。另行运行[系统 DNS 测试](#验证单栈无回退)。

要验证独立管理台监听器上的操作员访问、按项授权和记录分页，请在现有令牌管理台测试完成后运行操作员管理台测试。

```sh
python3 tests/operator_console.py target/debug/radix-server
```

每种网络配置均应输出 `Restore rejected extra audit access and a missing invitation. Operator roles preserved.`。测试先检查两个内容不一致的副本，再从正确的备份恢复并启动服务。分别验证仅有诊断权限的只读用户和管理员的访问范围，以及已停用的操作员无法登录。

要在浏览器中试用操作员，请按[启用浏览器管理台](deployment.md#启用浏览器管理台)配置独立监听器，从可信主机创建第一位管理员。在 **账户管理** 中创建独立操作员并分配权限，点击右上角的账户名，在 **操作员设置** 中使用受信任的认证器登记 Passkey。

先看 **接入概览** 的 **待处理设备**。设备页顶部会显示当前原因、处理建议和有效证书数。已退役的设备保持停用即可。证书全部过期时，请管理员核验设备身份并重新签发证书。历史认证通过或会话未结束，都无法确认设备当前在线。时间默认跟随浏览器，可在操作审计或自定义接入查询中切换为 UTC。未启用 JavaScript 时使用 UTC。

员工未拿到 IP 时，可在 **接入概览** 选择交换机和时间，展开接入记录查看原因。浏览器启用 JavaScript 时，自定义时间只填开始时间即可查询该分钟。点选已确认的设备，可同时核对配置 VLAN、实际下发的 VLAN 和会话上报的地址。

## 验证 TLS 审批

沿用证书登记实验依赖，启用两种地址族的回环，使用链接到 OpenSSL 3.5 或更高版本的 Python。确保 UDP 18120–18121、TCP 18208、18443 和 19443 端口空闲。测试使用临时数据库与凭据。

```sh
cargo build --locked --bin radix-server
python3 tests/tls_approval.py target/debug/radix-server --require-hybrid
```

三种网络配置均应输出 `TLS roles, audit rollback, retry and RadSec restart policy passed`、`Stale TLS approval backup rejected by harness and managed restart passed` 和 `Approved issuer replacement, retirement, rollback and persistent revocation passed`。详见[审批 TLS 变更](deployment.md#审批-tls-变更)。批准后需要重启才能生效。

## 演练升级和恢复

沿用 EAP-TLS 实验依赖，确保两种地址族的回环可用，UDP 18120–18121、TCP 18443 和 19443 端口空闲。脚本仅使用临时目录和合成凭据。

```sh
cargo build --locked --bin radix-server
python3 tests/recovery.py target/debug/radix-server
python3 tests/independent_recovery.py target/debug/radix-server
```

在三种网络配置中检查 `Restart denied both A credentials and authorized B on VLAN 20`。第二项在两个 HTTPS 接口均不可用时使用本地管理员撤权。预期看到 `Offline revocation, stale restore refusal and authenticated policy rollback passed`。脚本通过独立记录识别过期备份。服务端决策和实机连通性需分别验证。详见 [M5](../m5.md)。

第一项还应输出 `Disabled NAS and missing IPv4 or IPv6 sources rejected before restore`。留出 UDP 18146–18147 端口，运行 `python3 tests/udp_disconnect.py target/debug/radix-server` [验证会话恢复](../m5.md#restore-after-session-reuse)。两种回环地址均应输出 `stale ownership refused, restored CLI and MCP retained all three B grants`。测试使用合成对端，自行启动只读 MCP 客户端。

同一 UDP 测试还会在两个地址族的回环均启用时运行[双 NAS 恢复演练](../m5.md#restore-after-nas-accounting-events)。预期输出为 `Status 7 restore rejected two backups. Late NAK ignored. Stop retry closed only A on other.` 和 `Status 8 restore rejected two backups. Late NAK ignored. Stop retry closed only A on lab.`。核对 B 的两条绑定，并对照 CLI 和 MCP 的四条追踪记录。只有 CLI 显示 NAS 别名。

[同一恢复演练](../m5.md#schema-and-copy-failures)需要在支持硬链接的临时文件系统上运行。预期输出 `Schema drift rejected. Interrupted restore retried without replacing the verified database.`。脚本在复制一页后中断，确认目标目录没有新增文件，并分别测试三类 SQLite 残留文件。清除模拟的残留文件后重试，再验证已有数据库不会被覆盖。

第一项演练还应输出 `Restore rejected five trace counter changes. B retained the reused session after restart.`。[AuthTrace 测试](../m5.md#authtrace-ids-after-restore)在追踪记录中保留一个编号空缺。恢复后 B 通过 IPv4 接管 A 的会话号。即使收到通过 IPv6 迟到的计费报告，管理员和只读用户查询共享地址时都应先看到 B，查询 A 轮换后的地址时应只看到 A。

运行 [Linux 原生测量](deployment.md#隔离容器测试)时，认证前应看到 `Memory regression checks passed. Decreases retained and invalid samples rejected.`。随后检查每种网络配置各有一行 `M5 server measurements`，其中 `accepts` 为 17，`overlap_accepts` 为 8。

## 验证只读 MCP 与故障恢复

在 Unix 实验主机上沿用管理接口测试依赖，保持 TCP 19443、UDP 18120–18121 及两种回环地址可用。

```sh
cargo build --locked --bin radix-server
python3 tests/operations.py target/debug/radix-server
```

检查 `Read-only MCP, role changes, independent policy approval and outage recovery passed`。每种网络配置还应输出 `Recovered MCP viewer rotation, rollback and restart passed` 和 `Pre-rotation backup refused. Restored MCP reader accepted only the new viewer token.`。脚本中断自己的 MCP 子进程，另用独立副本模拟读库中断。恢复后应能读到最新撤权状态。中断期间继续验证本地认证与独立管理操作。

每种网络配置都应输出 `Pending MCP searches rechecked viewer access and returned B after session reuse.`。测试在停用只读账号之后才发送查询末尾的换行符，预期收到通用拒绝。恢复权限后，第二次查询跨越计费写入失败和重试。[两个查询接口](../m6.md#pending-searches-during-session-reuse)都应先返回 B，A 的历史记录仍显示会话已关闭、授权已撤销。

## 验证单栈无回退

仅在一次性 Linux 测试机上，以有 sudo 权限的普通用户运行。需要 iproute2、util-linux、procps、GCC、OpenSSL 3.5 或更高版本及其开发库、pkg-config，以及链接 OpenSSL 3.5 或更高版本的 `/usr/bin/python3`。系统解析器测试要求使用 glibc，`/var/run` 指向 `/run`，内核支持 veth，并允许创建网络、挂载和 PID 命名空间。三个脚本均在降低权限后运行 Radix 与客户端。

```sh
cargo build --locked --bin radix-server --example revocation_driver
bash tests/isolated-loopback.sh target/debug/radix-server
bash tests/isolated-resolver.sh target/debug/radix-server
bash tests/isolated-recovery.sh target/debug/radix-server
```

第一个脚本在另一地址族不可达时验证[回环通信](../ipv6.md#isolated-loopback)。第二个脚本通过私有虚拟链路验证[系统解析器](../ipv6.md#isolated-system-resolver)。DNS 对端在登记、续期、重启后重试续期、VLAN 变更、回滚、控制台撤权、审计日志筛选、地址查询和 RadSec 重连时各丢弃一次应答，反向 RadSec 控制、归属变更后收到应答、控制超时后重启、迟到计费事件、UDP 控制、签发机构退役和从备份启动这七个场景各有两次额外的查询超时。每种单栈环境共 23 次 DNS 超时，约需 46 秒。脚本在每组故障后恢复 DNS。两种单栈环境均应输出 `Missing records, wrong-family answers and DNS timeouts blocked writes. Recovery passed.`。HTTPS 客户端验证只读用户可查诊断、写入被拒，再重试管理员待提交的确认值。预期输出 `Console revocation committed once. B stayed active. Live enforcement unknown.`。这只验证存储状态。

第二个脚本还会在部分 UDP 应答中设置 DNS 截断标志。分别核对每个地址族的 UDP 和 TCP 查询次数。每次截断后，解析器必须向同一对端通过 TCP 再查询一次相同类型的记录。预期输出 `Truncated DNS recovered over TCP. Empty and wrong-family TCP answers blocked operations.`。解析成功后，只读用户修改 VLAN 仍应收到 HTTP 403。在 `DNS SERVFAIL resolver results` 中分别汇总 UDP 和 TCP 的错误计数，每种传输应各有 9 次失败。两条隔离链路均应输出 `UDP and TCP DNS SERVFAIL blocked operations. Same-family retry passed.`。恢复后待确认的撤权应只提交一次，再次提交返回 HTTP 409。

每种单栈环境的 `DNS NXDOMAIN resolver results` 中，UDP 和 TCP 应各有 9 次 `EAI_NONAME`。在 `DNS short TCP frame resolver results` 中，TCP 重试应累计失败 9 次。对端在发送地址的最后一个字节前关闭连接。预期输出 `NXDOMAIN and incomplete TCP replies blocked all nine operations. Same-family recovery passed.`。

检查 `DNS REFUSED resolver results`，每种单栈环境的两种传输方式应各有 9 次失败。预期输出 `DNS REFUSED blocked all nine operations on UDP and TCP. Same-family recovery passed.`。确认解析恢复后，之前的撤权确认只提交一次。

检查是否出现 `IPv6 Second outbox insert rolled back after DNS recovery. Fresh review committed once.` 及对应的 IPv4 输出。TCP 返回错误地址族时无法提交。DNS 恢复后，实验会中止第二条撤权通知的写入。预期先收到 HTTP 503，重放时收到 409。重新审核后才能提交。核对 A 的两份凭据和 B 的启用状态。

确认输出 `IPv6 VLAN change and rollback each committed once after DNS and audit recovery.` 和对应的 IPv4 记录。两条链路上只读用户都不能回滚策略。两次写操作均应在审计失败时返回 HTTP 503，重试成功一次，重放返回 HTTP 409。

第二个脚本生成两个同名但密钥不同的设备 CA。它用第二个 CA 给 A 续期，重启服务后重复原请求，模拟响应丢失后的重试。撤权后，脚本移除再恢复对第一个 CA 的信任。预期输出 `Issuer rotation preserved ownership. Retry returned the same certificate. Trust rollback kept A revoked.`。B 仍应通过认证并获得 VLAN 20，原 UDP 计费会话保持不变。

在每条隔离链路上检查 `IPv6 Enrollment and renewal each recovered one receipt after DNS failure.` 或对应的 IPv4 输出。两次回执写入首次均失败并返回 HTTP 503。确认每次重试成功只新增一条回执，重放返回的证书字节完全一致。

为 OpenSSL 测试客户端准备可执行程序的私有临时目录。第二个脚本还会在隔离链路上通过 UDP 执行 EAP-TLS 认证和计费，按撤权发生的 UTC 分钟筛选审计记录，在会话号复用后按主机地址和前缀核对 A、B 的历史。预期输出 `Both A credentials denied. B retained the reused session. Audit history matched after DNS recovery.`。浏览器选证和终端连通性需要单独观察。

[重启测试](../ipv6.md#restart-during-a-dns-outage)在移除首个签发方的信任时保持 DNS 无应答。两种单栈均应输出 `DNS outage spanned restart. Stale review denied. MCP and HTTPS agreed on B's session.` 测试会丢弃合成设备 B 的新撤权确认，不提交。

同一实验在每次建立 RadSec 连接时解析 `radix.test`。合成 NAS 先尝试错误的服务器名称和未固定的证书，再使用已固定的凭据。重连期间 DNS 失败，B 的两个计费绑定都应保持打开。预期输出 `RadSec reconnect recovered after DNS failure. Stop closed only B's RadSec binding.`。审计结果中另一地址族的地址来自合成计费数据。

[反向请求测试](../m3.md#reverse-radsec-during-dns-loss)保留原 RadSec 连接。脚本确认新连接无法解析服务端名称，只读用户无权发送请求。管理员首次收到 NAK，重新核对会话后再次请求并收到 ACK。预期输出 `RadSec Disconnect used the original stream during DNS loss. B kept its binding.`。DNS 恢复后核对审计结果，确认只有匹配的 Stop 才会关闭 A 的第一条会话。

在[双连接测试](../m3.md#radsec-replies-after-a-change-of-owner)中，预期输出 `IPv6 RadSec ACK and NAK after reuse preserved B through DNS loss and restart.` 及对应的 IPv4 结果。对照 MCP 和 HTTPS 返回的四条记录。两条已撤权的授权记录都应在各自应答到达前关闭。

针对 A 的第二条会话，[超时测试](../m3.md#radsec-timeout-while-dns-is-silent)在 DNS 持续无应答时重启服务。每种单栈环境都应输出 `RadSec timed out during DNS loss. B kept its session and took over A's ID after restart.`。将三条离线记录与重连后的 HTTPS 查询结果逐条核对。B 复用会话号后，B 的两条会话应仍然开放，A 的两条会话均已关闭且授权已撤销。测试最后关闭 B 的两条合成 RadSec 会话。

[会话复用后的离线历史检查](../m3.md#offline-history-after-session-reuse)在每种单栈环境均应输出 `Offline MCP and recovered HTTPS matched four traces. Each Stop closed only its own B grant.`。第一条匹配的 Stop 应保留 B 原有的会话和 A 独立的 UDP 会话。

第二个脚本还验证[跨虚拟链路的 UDP 控制](../m3.md#udp-disconnect-across-a-single-stack-link)。合成 NAS 在客户端网络命名空间内绑定 UDP 3799，无需开放宿主机端口。预期输出 `IPv6 UDP Disconnect crossed the veth during DNS loss. Late NAK ignored. B retained the reused session.`，以及以 `IPv4` 开头的相同内容。确认恢复后第一次 HTTPS 查询中，B 的开放授权排在 A 已关闭的授权之前。

每条链路还应输出 `IPv6 pending MCP search matched HTTPS after UDP session reuse and fresh EAP.` 或对应的 `IPv4` 记录。读取端在服务重启前发起前缀查询，等迟到的计费事件和重新认证都处理完才发送结束符。确认 B 尚未上报 Start 的新授权未替换现有会话。

预期输出 `IPv6 Same-name devices stayed distinct. Restore rejected four profile changes.` 及对应的 IPv4 记录。在[两个确认页面](../m5.md#device-profiles-after-restore)按设备 ID 核对同名设备。仅 A 应被撤权。重启后确认 B 仍获得 VLAN 20。

在[从备份启动的演练](../m5.md#boot-a-verified-copy-without-dns)中，预期输出 `IPv6 Verified copy booted without DNS. A stayed disabled and B kept its binding.` 及对应的 IPv4 记录。核对 `recovered.db` 中的新认证结果，并确认原数据库仍与检查点一致。

检查 `IPv6 Pending MCP read denied after rotation. Retired viewer stayed blocked over HTTPS.` 及对应的 IPv4 记录。[轮换测试](../m6.md#viewer-rotation-during-dns-loss)应拒绝尚未发完的查询和旧备份，并比对新只读凭据在运行库和恢复副本上查到的结果。

第三个脚本断开登记链路并重启 Radix。操作员通过[独立管理链路](../m5.md#separate-management-link)恢复 B 的 VLAN。IPv4 和 IPv6 两轮均应输出 `Restart preserved revocation. Invitation replay denied after link recovery.`。

## 验证虚拟 VLAN

沿用上文的一次性 Linux 环境，内核需支持网桥 VLAN 过滤，并提供 iproute2 的 `bridge` 命令。脚本创建隔离网桥和四个终端网络命名空间，降低权限后再启动 Radix、模拟 NAS 和所有探针。

```sh
cargo build --locked --bin radix-server
bash tests/isolated-vlans.sh target/debug/radix-server
```

A 在 IPv6 地址轮换期间保留原 TCP 连接。预期输出 `IPv6 rotation preserved one grant through a failed update and a late report.`。合成 NAS 在 IPv6 回环上暂扣已签名的 UDP NAK。CLI 超时后，脚本仅终止自己启动的服务。预期输出 `Both devices passed traffic while Radix was offline. Stale observation rejected.`。

重启后，迟到的 NAK 应让新请求的结果保持未知。检查两台终端在 `nak` 和 `ack_only` 阶段的流量。预期输出 `IPv6 UDP ACK verified. A still owns the session and both devices pass traffic.`。脚本随后从合成会话表移除 A。预期输出 `Synthetic NAS removed A. Accounting still open. Retry suppressed.`。在 `revoked` 阶段两台终端仍应能访问各自的资源。

由脚本将 A 移出 VLAN 10。核对两种地址族的 `removed`、`stop_failed` 和 `late` 结果。A 的新 IPv6 探针先使用轮换后的地址，再使用已弃用的原地址。只有 B 的 UDP 报文仍能送达授权资源，已有和新建 TCP 连接也仅 B 能正常传输数据。预期输出 `Late accounting preserved both B bindings and dual-stack isolation.`。预期输出为 `Virtual dual-stack isolation and removal passed. Hardware results remain unknown.`。各阶段需核对的证据见[流量验证说明](../ipv6.md#isolated-virtual-vlans)。

[Stop 写入失败演练](../ipv6.md#traffic-after-a-failed-accounting-stop)中，`ack_only` 阶段应收到 A 的 5 条、B 的 4 条 TCP 回执。A 保留 1 条 IPv4 长连接和 2 条分别绑定原地址与轮换地址的 IPv6 长连接。在 `removed`、`stop_failed` 和 `late` 阶段，资源端均不应收到 A 的 TCP 或 UDP 探针，B 则应有 4 条 TCP 回执和 2 条 UDP 送达记录。`stop_failed` 阶段服务处于离线状态。重启后预期输出 `Stop rollback survived restart. Retry closed only A without another Disconnect.`。

[恢复演练](../m5.md#restore-with-live-virtual-traffic)保留同一座网桥和原有连接。服务在 `restore_pending` 阶段离线，在 `restored` 阶段从核验过的副本运行。每个阶段的资源端都应收到 A 的 0 条 TCP、0 条 UDP，以及 B 的 4 条 TCP、2 条 UDP。检查输出 `Verified restore closed only B's reused slot. Original flows survived on both stacks.`

将[双向 UDP 计数](../ipv6.md#bidirectional-udp)与新建套接字的探测结果分开核对。预期输出 `ack_only fixed-port UDP receipts A=3 B=2 R10=3 R20=2` 和 `restored fixed-port UDP receipts A=0 B=2 R10=0 R20=2`。两个资源端都使用 UDP 18081 独立发包。

## 核对 RouterOS 有线试点记录

校验工具只依赖 Python 3.11 或更高版本的标准库，离线运行，不连接设备，也不修改设备配置。在仓库根目录用 POSIX shell 创建私有模板。若文件已存在，子 shell 会拒绝覆盖。

```sh
mkdir -p data
(umask 077 && set -C && python3 tools/routeros_pilot.py --template > data/pilot.json)
```

按[单次试验记录说明](../routeros.md#offline-record-checks)填写模板，用仅在本次试验中有效的匿名数字代号表示端口、授权和会话。未观测的字段保留 `null`。不要写入私有标识、凭据或抓包内容，也不要将真实记录提交到仓库。

对两台设备分别验证 IPv4 和 IPv6，用 `held_before` 和 `held` 记录同一连接在撤权前后能否传输数据，用 `fresh` 记录新连接的结果。在执行控制前核对目标，在控制后、重新认证前核对保留的会话。将实测的 `port`、`grant`、`session` 分别填入 `revocation.target` 和 `revocation.survivor`，预期依次对应 A 和 B。旧记录缺少这些证据时，A06 和 A11 保持 `unknown`。切勿按预期结果补填。

完成流量测试后，让两台设备分别重新执行完整的 EAP-TLS 认证。为初次和本次认证的四条决策记录分配互不重复的数字代号（1–65535），填入各自的 `initial_trace` 和 `reauth_trace`。分别记录是否完整认证（`full_eap`）、服务端决策（`reauth_decision`）和终端认证结果（`reauthenticated`）。预期 A 为 `reject_revoked`，B 为 `accept`。出现 `timeout` 或证据缺失时，A06 和 A11 保持 `unknown`。切勿抄录原始追踪 ID。

```sh
python3 tools/routeros_pilot.py < data/pilot.json
```

退出码 `0` 表示记录一致。发现矛盾时返回 `1`，即使其他字段缺失也一样。输入无效时返回 `2`。空白模板或没有矛盾但证据不全的记录返回 `3`，缺少证据的结果标为 `unknown`。合成证据不能证明实机准入。实机结果须经人工复核。
