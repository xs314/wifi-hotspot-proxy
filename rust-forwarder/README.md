# Hotspot Proxy 后台与桌面界面

[下载和构建步骤](../README.md) · [桌面操作](DESKTOP.md) · [运行条件](SHARING.md) · [自动化测试](checks/README.md)

| 组件 | 用途 |
| --- | --- |
| `Build-Release.ps1`、`Build-Desktop.ps1` | 构建静态链接 CRT 的 Windows x64 后台，打包单文件启动器 |
| `Start-Desktop.ps1` | WinForms 界面、托盘、后台进程管理 |
| `Set-MobileHotspot.ps1`、`HotspotNetwork.ps1` | Windows 移动热点控制、网卡与网段检查 |
| `Start-Gateway.ps1`、`Stop-Gateway.ps1` | 管理员确认、会话和临时防火墙规则 |
| `src/server.rs`、`src/runtime.rs` | 回环代理、进程存活检查和状态快照 |
| `src/gateway.rs` | 热点连接映射、DNS 和 TCP/UDP 转发 |

使用 `hotspot-forwarder.exe --help` 了解命令行入口。`config show` 读取配置，`serve` 启动本机代理。需要手机接管时建议通过桌面页操作，由启动脚本核对网卡和权限并负责清理。`bench` 和全量捕获属于实验功能。

[代理模式](PROXY-MODES.md) · [DNS over HTTPS](DOH.md) · [历史性能基准](PERFORMANCE.md)
