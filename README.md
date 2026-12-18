# Hotspot Proxy · v0.0.4

在 Windows 上管理移动热点，为本机提供 HTTP / SOCKS5 代理，也可以按需接管手机通过热点发出的部分连接。支持 DIRECT、上游 SOCKS5 和 HTTP CONNECT，可配置 DNS 或 DoH。

**[下载 Windows x64 单文件 EXE](https://github.com/xs314/wifi-hotspot-proxy/releases/download/v0.0.4/HotspotProxy.exe)** · [版本说明与 SHA-256](https://github.com/xs314/wifi-hotspot-proxy/releases/tag/v0.0.4) · [换机检查](rust-forwarder/SHARING.md)

## 快速开始

1. 使用 Windows 10/11 x64，确认系统自带的 Windows PowerShell 5.1 和 .NET Framework 4.x 可用。使用热点功能还需要网卡和驱动支持 Windows 移动热点。桌面 EXE 尚未做发布者签名。
2. 双击 `HotspotProxy.exe`。默认只启动监听 `127.0.0.1:17890` 的本机代理，使用电脑自身网络出站。端口被其他程序占用时，在代理设置里换一个空闲端口。无需另装 Rust、Python 或代理客户端。
3. 打开移动热点，用手机连接。需要使用上游代理时，先在代理设置里选择协议，填写端点并保存。
4. 要让手机使用映射转发，在“手机接管 / DNS”中启动兼容模式，用同一个 Windows 账户确认管理员权限。该步骤需要随包的 WinDivert 驱动（若被火绒“漏洞驱动拦截”等安全软件拦截，请在安全软件中添加 `WinDivert64.sys` 的 SHA1 例外：`4C9B9C74529399ABACC2284DE1DEAD5F2332EE9B`；仅用本机代理或手机手动填写代理端口不会加载该驱动）。检查界面中的接管状态，再用手机验证网页、通话和重连。
5. 结束时从托盘选择“退出并停止服务”。如果应用仍缓存先前的映射地址，可以重连热点再试。

**兼容模式只接管匹配的流量。** 未映射的普通 IPv4 连接仍由 Windows 网络共享转发，手机自带的加密 DNS 也可能绕过映射。HTTP 上游只支持 TCP。若要求所有流量都通过代理，请勿依赖此模式。公网 IPv4 全量捕获曾引起通话和应用异常，属于实验功能。

## 兼容性与隐私

- 手机接管优先识别活动的 Wi-Fi Direct 网卡。部分驱动只显示厂商名称，此时会核对 Windows 网络共享（ICS）的网关地址和无线接口的转发状态。必须能唯一确认私有 IPv4 `/24` 网段，网段冲突时会停止启动。频段、认证选项取决于 Windows 版本和无线驱动。
- 默认 DNS 为 `223.5.5.5:53` 和 `119.29.29.29:53`。请按所在网络选择可以访问且信任的解析服务。IPv6 出站需要电脑或上游有 IPv6 连通性。
- 单文件版会解压到 `%LOCALAPPDATA%\HotspotProxy`。设置、设备备注、域名映射和诊断日志保留在本机。分享问题报告前请移除 MAC、IP、域名和用户路径，不要公开热点二维码。
- 本版已在 Windows 11 x64 完成本机和模拟测试。跨系统版本、不同网卡、实际手机接管和多设备长时间运行仍需验证。详见[测试范围](rust-forwarder/checks/VALIDATION.md)。

## 从源码构建

在 Windows x64 上准备支持 Rust 2024 的稳定版 Rust MSVC 工具链、Visual Studio C++ 构建工具和 Windows SDK。从仓库根目录运行以下命令。第一步会下载并校验 WinDivert，构建过程不启动接管。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\transparent\Setup-WinDivert.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\rust-forwarder\Build-Desktop.ps1
Get-FileHash .\dist\HotspotProxy.exe -Algorithm SHA256
```

输出位于 `dist\HotspotProxy.exe`。依赖版本由 `Cargo.lock` 固定，打包时附带 WinDivert 许可和[第三方组件说明](rust-forwarder/THIRD-PARTY-NOTICES.txt)。

## 项目导航

- [桌面使用说明](rust-forwarder/DESKTOP.md) · [代理模式](rust-forwarder/PROXY-MODES.md) · [DoH](rust-forwarder/DOH.md) · [版本记录](rust-forwarder/CHANGELOG.md)
- [Rust 后台与界面源码](rust-forwarder/) · [测试命令](rust-forwarder/checks/)
- 根目录的 `Start-HotspotProxy.ps1`、`Test-HotspotProxy.ps1`、`Stop-HotspotProxy.ps1` 是独立的旧版手动代理方案，依赖已有代理。使用桌面版时无需运行这些脚本。
- [Python 原型](transparent/) 和 [WFP 研究代码](wfp-redirect/) 保留用于开发参考。桌面版使用 Rust 后台。
