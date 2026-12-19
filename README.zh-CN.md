# Radix

[English](README.md) · [快速上手](docs/zh-CN/getting-started.md) · [实验部署](docs/zh-CN/deployment.md)

Radix 是用 Rust 开发的自托管网络准入系统。项目目标是让设备凭证书接入有线或无线网络，按策略进入指定 VLAN，管理员可以单独撤销一台设备的访问权限。首个实机目标是 MikroTik RouterOS v7 有线接入。

> **M0 仅供隔离实验。** 当前支持的认证报文通过校验后，服务统一返回带签名的 `Access-Reject`。EAP-TLS、发证、实际放行及硬件验收尚未完成。请保留现有生产认证服务。

## 现在能验证什么

- 在 IPv4、IPv6 或双栈上运行 RADIUS/UDP，为同一网络接入服务器（NAS）登记多个来源地址。
- 校验报文完整性，重传时复用响应，在 SQLite 里查看脱敏决策记录。
- 计费观测落库后返回 `Accounting-Response`。此阶段不会据此建立在线会话。

准备好 Git、rustup 和 Rust 编译环境后，可先运行自检。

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
- [后量子迁移计划](docs/post-quantum.md)涵盖混合密钥交换和证书签发机构轮换。M0 尚不支持 TLS。
- [参与贡献](CONTRIBUTING.md) · [安全报告](SECURITY.md)

开源许可可选 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)。
