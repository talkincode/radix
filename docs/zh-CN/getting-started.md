# 在回环地址运行 Radix

[English](../getting-started.md) · [中文首页](../../README.zh-CN.md)

在隔离的 Linux 测试机上准备 Git、rustup、编译内置 SQLite 所需的 C 工具链和 OpenSSL 命令行工具。以下命令均在仓库根目录运行。首次构建需要下载依赖。

本实验验证 RADIUS/UDP。OpenSSL 命令用于生成实验密钥。M0 尚不支持 [TLS 混合密钥交换](../post-quantum.md)。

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
