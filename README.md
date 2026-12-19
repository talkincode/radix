# Radix

**Self-hosted 802.1X network access for enterprise networks.** Built in Rust, with MikroTik RouterOS as the first interoperability target.

Radix 让员工用设备证书接入企业网络，让管理员看清哪台设备依据哪条策略进入哪个 VLAN，并能按设备撤权。目标是单二进制、本地存储、无需外部身份服务在线。

**当前为 M0 开发原型。** 可离线检查 RADIUS 报文格式、双设备授权规则和内嵌数据库迁移。尚不监听网络端口，尚未实现报文鉴权、EAP-TLS 握手或证书签发。请勿用于生产认证。

**首版网络目标**是原生支持纯 IPv4、纯 IPv6 和双栈部署。开源核心须覆盖认证、计费、领证、管理与撤权。IPv6 及双栈实机验收尚未完成。

## 本地运行

安装 rustup 后，项目会自动选择 [Rust 工具链](rust-toolchain.toml)。SQLite 回归测试需要 Python 3 和 SQLite 3.37+。

```sh
cargo run --locked --bin radix-server -- --version
cargo run --locked --bin radix-server -- --self-check
cargo test --workspace --locked
python3 crates/radix-store/tests/schema.py -v
```

自检使用合成数据。完整数据库约束由独立的临时库测试执行。首个试点要求两台终端以相同匿名外层身份接入，按设备证书分配不同 VLAN，单独吊销 A 后不影响 B。

## 文档

- [路线图与验收矩阵](docs/roadmap.md) · M0–M6、A01–A11 及当前缺口
- [IPv6 与双栈设计](docs/ipv6.md) · 首版范围、地址模型与验收条件
- [系统设计](docs/architecture.md) · 授权边界、持久化、协议状态和交付
- [实机试点](docs/routeros.md) · 试验条件、观测证据和回退
- [开发约定](AGENTS.md) · 贡献与验收要求

## 质量与验收

每个一级功能必须有正常路径 E2E。高风险功能须覆盖失败路径，权限功能须验证有权和无权角色，状态变更须验证失败恢复。新增功能同步提交 E2E 并更新[验收矩阵](docs/roadmap.md#验收矩阵业务能力覆盖矩阵)。

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
```

## License

Available under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
