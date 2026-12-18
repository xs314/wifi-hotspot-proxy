# 可重复检查

从仓库根目录执行：

```powershell
cargo test --manifest-path rust-forwarder\Cargo.toml --all-targets --locked
cargo clippy --manifest-path rust-forwarder\Cargo.toml --all-targets --locked -- -D warnings
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-Syntax.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-Devices.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-WifiChange.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-Traffic.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-RuntimeFiles.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-GatewayState.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-HotspotNetwork.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-LegacyRollback.ps1
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-LegacyRollback.ps1
```

桌面回归需要 Windows 桌面会话与已构建的 Release。测试使用独立的临时配置和回环端口，可与日常使用的桌面程序同时运行。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File rust-forwarder\checks\Test-Desktop.ps1 -CorePath .\build\portable-release\x86_64-pc-windows-msvc\release\hotspot-forwarder.exe
```

桌面测试使用模拟热点，在包含中文、空格和方括号的临时用户目录启动和停止回环代理。测试不切换真实网卡，不读取实际用户设置。报告写在 logs。手机接管、通话、多设备和睡眠恢复需实机验证。TLS 测试的临时证书只加到单个测试 HTTP 客户端。

首次构建先运行 `transparent/Setup-WinDivert.ps1`。分享版本运行 `rust-forwarder/Build-Desktop.ps1`，默认调用 `Build-Release.ps1` 进行 CRT 静态链接和开发者路径映射。单独指定 `-CorePath` 会跳过自动构建。运行依赖与隐私说明见 SHARING.md。

可选真实上游检查：`Test-ProxyRouting.ps1 -CorePath <已构建的EXE> -Upstream 127.0.0.1:7890` 会在临时配置中建立本机 HTTP/SOCKS5 代理桥，对已运行的上游发出 HTTPS 请求；不修改实际应用设置、系统代理或手机接管。依赖现有上游节点和目标站点可用，失败结果应与上游连通性一起分析。
