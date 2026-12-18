# 基础控制入口

> 桌面0.2更新：新增 [DESKTOP.md](DESKTOP.md) 的窗口、托盘和真实本机代理。默认模式现在是direct、IPv6优先，配置改存用户目录；none仍表示停用本地代理/沿用ICS。下文旧的默认None与源码目录配置位置为历史阶段说明。手机透明接管仍未开启。

这些命令操作应用设置和 Windows 移动热点，不设置 Windows 全局系统代理，不自动启动日常全量转发。

## 一键状态检查

```powershell
.\rust-forwarder\HotspotProxy.ps1 -Action Health
.\rust-forwarder\Test-Health.ps1 -Probe
```

Health读取热点/客户端数量、能力、物理网卡、IPv4/IPv6默认路由、应用设置、测试进程/监听/收据/规则和驱动文件哈希，并在logs保存JSON报告。默认不发外网探针，不启停热点或转发，也不修改代理、路由或防火墙。没有管理GUI，控制入口仍是脚本/命令行。

可选-Probe增加内置DIRECT的IPv6 TCP建连与当前配置出站的TCP/协议握手。None下默认使用国内IPv4对照223.5.5.5:443；SOCKS/HTTP使用1.1.1.1:443，可通过-ProbeTarget指定其他IP:端口。连接成功不代表TLS、网页、手机或通话验收；IPv6探针失败也可能是本机上游没有IPv6能力。-Json输出完整状态，-ReportPath指定报告位置。

2026-11-13曾观察到直连1.1.1.1:443超时，Windows原生TcpClient同样超时；国内IPv4对照与IPv6目标成功。记录保留在logs/health-route-comparison-20261113.json，不将某个目的站失败当作整个工具或所有IPv4网络故障。

## 热点查询与控制

```powershell
.\rust-forwarder\HotspotProxy.ps1 -Action Status
.\rust-forwarder\HotspotProxy.ps1 -Action Capabilities
.\rust-forwarder\HotspotProxy.ps1 -Action Devices
.\rust-forwarder\HotspotProxy.ps1 -Action HotspotOn
.\rust-forwarder\HotspotProxy.ps1 -Action HotspotOff
```

状态、能力、设备列表采用原生 WinRT 管理器，PowerShell 7会转到Windows PowerShell 5.1。设备IP与MAC关联还依赖邻居缓存；当前没有客户端时返回空列表，不伪造设备。独立开关不检查7890、不修改FlClash，也不新建portproxy。

热点配置（建议先预演，移除 WhatIf 才应用）：

```powershell
.\rust-forwarder\Set-MobileHotspot.ps1 -Action Configure -Ssid 'MyHotspot' -Band 5GHz -Authentication Wpa2 -WhatIf
```

同一入口支持 `-Passphrase`；密码要求兼容的8–63位ASCII，本脚本输出不显示密码值。PowerShell 7转接使用标准输入传输UTF-8设置，密码不进入子进程命令行；EncodedCommand只包含固定转接代码。直接在命令行输入密码仍可能进入终端历史，请通过交互输入变量传参，不把真实密码写进日志或公共文档。

可选频段和认证方式取决于系统和网卡。6GHz、WPA3、过渡模式请求在应用前拒绝；没有双频同时发射或开放认证选项。名称按UTF-8计算1–32字节。运行转发测试时，先StopTest再修改热点，避免中途失去接口。

## 上游代理设置与测试

```powershell
.\rust-forwarder\HotspotProxy.ps1 -Action Settings
.\rust-forwarder\HotspotProxy.ps1 -Action SetProxy -Mode socks5 -Endpoint 127.0.0.1:7890
.\rust-forwarder\HotspotProxy.ps1 -Action ProbeProxy
.\rust-forwarder\HotspotProxy.ps1 -Action SetProxy -Mode http -Endpoint 127.0.0.1:7890
.\rust-forwarder\HotspotProxy.ps1 -Action SetProxy -Mode none
.\rust-forwarder\HotspotProxy.ps1 -Action SetProxy -BlockQuic $true
```

应用配置在 `logs/rust-settings.json`，更新采用临时文件与替换；非法配置不会覆盖旧文件。默认None、QUIC阻断关闭。当前端点参数为IPv4/IPv6字面量与端口，尚无上游用户/密码配置。

ProbeProxy仅验证TCP连接和HTTP CONNECT或SOCKS5握手，不代表应用数据或手机路径验收。当前设置没有激活捕获，输出 `capture_activated=false`。QUIC字段也是偏好保存，日常执行尚未接入；不能因字段为true就认为流量已经被阻断。

后续日常数据面语义：None保留ICS直连，HTTP提供TCP代理，SOCKS5在节点支持时提供TCP/UDP；不能在代理失败时静默改走直连。采用mihomo时，IP/geosite/GeoIP规则由mihomo维护，避免两套分流。

## 内置 DIRECT TCP 候选

Rust新增 `direct` 模块，接受域名或IPv4/IPv6目标，通过Windows系统解析并直接建连，不启动SOCKS/HTTP监听、不使用FlClash或远端节点。地址候选在两个IP族之间交替、错开尝试；总等待8秒，最多16个连接候选，系统DNS查询并发最多16个。操作系统DNS可能在调用方超时后继续工作，其并发名额保留到OS调用返回，以限制资源增长。

```powershell
.\rust-forwarder\target\release\hotspot-forwarder.exe direct-probe --host ipv6.icanhazip.com --port 443
```

本机已成功通过该命令直接建立IPv6 TCP连接；输出 `application_data_tested=false`、`hotspot_capture=false`。另外IPv4回环客户端到IPv6回环服务的1MiB完整传输与半关闭测试通过。这些结果不等于手机或微信验收。

内置DIRECT目前是TCP出站模块，不是完整代理服务器，也不是NAT66。它尚未接入普通热点捕获、fake-IP→域名恢复和UDP直连。保存配置的None仍表示沿用ICS；不要把底层直连模块存在误认为None已具备跨协议热点功能。后续需明确区分“保留ICS路径”和“由本程序接管后直连”两种选项。

## 网卡与出口

`gateway=192.168.137.1`是手机连接的热点网关地址，不是互联网出口网卡。当前热点控制管理器沿用当前Windows热点或默认Internet连接配置；没有提供手动指定共享源网卡/热点无线网卡的入口。测速脚本可以由网关地址发现当前热点ifIndex，实际多网卡切换与恢复尚未验收。

内置DIRECT没有设置绑定出口，使用Windows针对目的地址的路由和源地址选择。采用SOCKS/HTTP时，本程序连接配置的代理地址，最终出站由上游代理及其路由设置决定。不能把修改代理端口等同切换上网网卡。

## 停止实验

```powershell
.\rust-forwarder\HotspotProxy.ps1 -Action StopTest
```

这里只停止本项目的Rust隔离测试，按会话收据清理自有资源；不会停止别人的VPN/代理或强行卸载共享驱动。当前日常全量Rust入口尚未提供。

## 可选 UDP/STUN 实验入口

`Start-RustBenchmark.ps1` 新增 `-UdpStun`，默认关闭。开启后除原TCP测速目标外，仅额外捕获指定客户端到 `198.19.255.254:18081` 的IPv4 UDP，送入回环SOCKS5 mock并回注Binding响应。响应中的 `203.0.113.123:40000` 是测试标记，不是公网映射，不提供TURN或真实通话能力。

此选项已通过编译、包边界与DLL过滤匹配检查，尚未实际启动新UDP捕获，也没有手机或浏览器端验收。现有测速网页只测试TCP，不会自动发起STUN请求；不能将普通TCP测速成功算成UDP验证。日常应用流量仍不在该选项范围内。
