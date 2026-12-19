# RouterOS 试点手册

**状态：待实机验收。** 当前程序仅离线自检。以下内容用于规划测试，禁止据此直接切换生产管理口或业务网。

## 试验条件

- 记录型号、RouterOS 版本、交换芯片或 Wi-Fi 驱动、拓扑、上联、管理网络、VLAN 和 DHCP 范围。先备份配置并验证独立管理通道与本地管理员。
- 外置 Linux 运行测试服务。选择两个隔离的有线接入口。先确认上联 tagged VLAN、管理端口和恢复路径，再在测试桥确认 VLAN filtering。首轮限制 service=dot1x 和 auth-types=dot1x，禁用 MAC 兜底，不混入路由器管理员登录。
- 单独验证 RadSec 客户端证书、服务端名称和双向信任，按证书映射 NAS。RouterOS 的共享值固定为 radsec。UDP 断线请求端口以实际 NAS 配置为准。按服务、版本分别记录 RadSec 复用和断线结果。
- 无线单列测试。检查 EAP 计费开关、无线 VLAN 属性与快速漫游缓存，只有服务端收到新认证时才计作完整重认证。

## 记录表

每次试验记录构建提交、测试时间、脱敏后的设备代号、NAS 状态与终端探测结果。空白与未观测均保留为未知。

| 步骤 | 核验标准 | 当前证据 |
| --- | --- | --- |
| 领证 | 无业务网权限仍能完成登记。过期邀请被拒 | 待验 |
| 两端接入 | 相同外层匿名身份，不同证书。A 进入 VLAN 10，B 进入 VLAN 20。查桥端口、地址、授权资源和跨网隔离 | 待验 |
| A 撤权 | 记录提交与发布版本。对照断线回执、NAS 会话及业务探测，B 始终可用 | 待验 |
| 重启重认证 | A 被拒，B 可用。断电恢复单独演练 | 待验 |
| 回退 | 通过独立管理通道恢复原配置，已撤销凭据保持阻断 | 待验 |

错分 VLAN、误踢或重新放行已吊销凭据时立即隔离受影响端口。确认旧系统已同步撤权后再恢复业务。参考 [Dot1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/)、[RADIUS](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) 和 [WiFi](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/)。
