# Radix

**Self-hosted 802.1X network access for enterprise networks.** Built in Rust, with MikroTik RouterOS as the first interoperability target.

Radix 让员工用设备证书接入企业网络，让管理员看清哪台设备依据哪条策略进入哪个 VLAN，并能按设备撤权。目标是单二进制、本地存储、无需外部身份服务在线。

**当前为 M0 协议原型。** 支持 IPv4 和 IPv6 上的 RADIUS/UDP、NAS 来源校验、重传去重及 SQLite 追踪。通过完整性校验的受支持格式认证请求一律返回 Access-Reject，计费记录成功后才应答。尚未实现 EAP-TLS、证书签发和生产准入。

**首版网络目标**是原生支持纯 IPv4、纯 IPv6 和双栈部署。开源核心须覆盖认证、计费、领证、管理与撤权。IPv6 及双栈实机验收尚未完成。

## 本地运行

安装 rustup 后，项目会自动选择 [Rust 工具链](rust-toolchain.toml)。SQLite 回归测试需要 Python 3 和 SQLite 3.37+。

```sh
cargo run --locked --bin radix-server -- --version
cargo run --locked --bin radix-server -- --self-check
cargo test --workspace --locked
python3 crates/radix-store/tests/schema.py -v
```

在隔离测试环境中启动双栈服务。示例只监听回环地址。首次运行复制配置，避免覆盖已有文件。

```sh
cp -n radix.example.toml radix.toml
export RADIX_LAB_SECRET="$(openssl rand -hex 32)"
cargo run --locked --bin radix-server -- --config ./radix.toml
```

参阅 [M0 运行与验收](docs/m0.md) 了解 NAS 登记、日志、迁移、失败恢复和客户端验证。自检使用合成数据。完整数据库约束由独立的临时库测试执行。首个试点要求两台终端以相同匿名外层身份接入，按设备证书分配不同 VLAN，单独吊销 A 后不影响 B。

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
