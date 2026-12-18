# 定位、能力与工程边界

> 下文保留早期工程设计和技术调研。当前桌面功能以 [使用说明](DESKTOP.md) 为准。

## 分工

- Windows：Wi-Fi Direct 移动热点、无线关联、ICS、IPv4 地址分配和原有路由。
- 官方签名 WinDivert：捕获/注入指定网络包；不是我们新写的网卡驱动。
- Rust：后续中间数据面、映射、TCP relay、UDP 会话、背压、观测和停止清理。
- mihomo 或用户选定的上游代理：实际出站；采用 mihomo 时由它维护域名、GeoIP、geosite、规则集和代理节点。
- PowerShell 控制层：能力查询、热点设置、启停、试验会话和配置保存。

可以逐步成为类似轻量软路由的管理工具，但不承诺 OpenWrt 的完整 DHCP/DNS、防火墙、IPv6 路由、VLAN、AP 无线管理或门户能力。当前无需 Linux、TUN 或手机代理配置的 TCP 路径已经验证；全量稳定性仍未验收。

## 现有相关开源项目

| 项目 | 相关性与边界 |
|---|---|
| WinDivert | 已有人询问 Windows 热点和 LAN 包重定向；作者说明 NETWORK_FORWARD 捕获转发包，NETWORK 向本机注入。它提供机制，不提供完整热点产品。 |
| wiresock/ndisapi、ProxiFyre | NDIS 层包处理、TCP/UDP SOCKS 转接、会话维护；ProxiFyre主要处理本机应用。库/样例可参考，驱动授权独立，不能把源码开源等同全部组件可任意分发。 |
| InterceptSuite/ProxyBridge | 开源代理客户端，支持 TCP/UDP、规则与观测；本机进程代理与多手机网关映射不同，不能直接照搬端口/PID假设。 |
| WireSock VPN Gateway | 官方介绍 Windows 客户端网关/透明 TCP/UDP 代理，证明同类需求存在；没有据此认定整个服务都是开源。 |
| openNDS | 成熟的开放源码认证门户，涉及 CPD/CPI、授权、会话和配额；运行环境和 Windows ICS 不同，只能借鉴架构，不能直接作为本机插件。 |

参考链接：

- https://github.com/basil00/WinDivert/issues/39
- https://github.com/basil00/WinDivert/issues/182
- https://github.com/wiresock/ndisapi
- https://github.com/wiresock/proxifyre
- https://github.com/InterceptSuite/ProxyBridge
- https://wiresock.net/documentation/wiresock-vpn-gateway/package-overview.html
- https://github.com/openNDS/openNDS

## 实现限制

1. **转发层与 ICS/NAT：** WinDivert 官方指出 forward 层与 Windows NAT 混用存在限制，包可能在不同处理阶段被观察、乱序或循环。单目标通过不能证明各应用、重启、不同接口和驱动组合都稳定。当前路线仍需针对 ICS 的验证；必要时评估 NDISAPI 在热点接口侧处理，但不先引入另一套驱动。
2. **代理协议不是通用IP隧道：** 普通 HTTP CONNECT只承载TCP；UDP需 SOCKS5能力和节点支持。IPv6域名通过fake-IP访问不等于手机原生IPv6；ICMP、分片和P2P也不能由网页成功推出可用。
3. **无线并发：** Windows Wi-Fi模型有Station/GO并发，但实际STA上游和AP下游分享射频/信道资源。换频、睡眠、上游重连、热点虚拟接口编号变化需要重新发现，不能写死ifIndex。当前仅验证一台机器。
4. **容量与回收：** 活动流、等待迟到包的隔离状态、短DNS事务、长UDP端点不能混用名额。必须同时限制包数和字节，暴露丢弃/排队/错误指标；此前微信异常已经证明这一点。
5. **泄漏与卡死：** Rust不会自动消除引用循环、遗留任务、无界队列或阻塞。当前用RAII、Weak、CancellationToken和TaskTracker，但仍需长时间内存/句柄趋势和故障注入；不宣称绝不泄漏/卡死。
6. **多驱动共存：** VPN、其他WFP软件、防火墙和杀毒策略会改变过滤/注入结果；官方文档也列出重注入循环、调试器socket死锁与包乱序。不能用关闭整个防火墙/内存完整性作为通用解决方式。
7. **MAC和权限边界：** 手机可能使用私有MAC；邻居表会过期，DHCP会换IP。拉黑按网关丢包无法控制客户端间同网段通信，也不等同硬件拒绝关联；还要覆盖IPv6旁路。
8. **定向转发和HTTPS：** 可以改连接目的地，通常不能把HTTPS透明替换成任意登录页并保持证书通过。门户应利用正常连通性探测和授权流程，不能默认安装手机根证书。
9. **代理后的设备身份：** mihomo普通SOCKS/HTTP入口通过连接的RemoteAddr获取来源。所有手机都经本机relay连接同一入口时，mihomo默认看见本机来源，不能直接用SRC-IP区分手机。设备阻断、配额、限速必须在转接前按原始端点处理；按设备选择不同代理策略时，需要显式划分入口/配置等身份传递机制并验证，不能假设原始手机IP会自动穿过CONNECT协议。

依据：

- https://reqrypt.org/windivert-doc.html （Known Issues、Performance）
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-objects
- https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringaccesspointconfiguration
- https://doc.rust-lang.org/book/ch15-06-reference-cycles.html
- https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/inbound/socket.go

## 设备管理的实现边界

设备列表以WinRT当前关联列表为准；邻居缓存只补充地址，不能把缓存中的旧IP视为仍在线。后续应用可维护设备别名、私有MAC和最近观察时间，但私有MAC改变后需要重新识别。

“拉黑”首版应定义为阻断该客户端经过电脑网关的访问，包含已建立TCP和现有UDP端点的清理；不承诺断开无线关联或隔离手机间直接通信。真正踢出、客户端隔离、开放热点受到Windows AP管理接口和驱动限制。

限速适合按设备、方向建立token bucket和有界队列，并在设备间公平调度。不能在共用收包线程sleep来限速，否则一台设备会拖慢其他设备。必须记录丢包、排队延迟和超额状态，避免吞吐看似下降而通话抖动不受控。这些调度功能尚未实现。

GeoIP/geosite交给已有mihomo；QUIC阻断适合作为可选UDP/443策略，不能把所有UDP都阻断，也不能保证所有应用都会回退TCP。网页认证需要未授权/已授权状态、连通性探测与HTTP入口，不能仅靠DNS改写或HTTPS目的地址替换实现。

## 日常测试建议

当前全量接管停用时，日常只运行Health并记录普通热点基线；此时微信可用不能算代理路径通过。每天的手机基本检查可以控制在5–10分钟：重连热点拿到地址，微信文字/图片，抖音连续刷一段时间，记录是否慢、何时开始、是否仅某个应用。

有明确范围的接管测试启动后，再重复同一套操作并核对国内/海外目标的实际出站、IPv6域名目标、DNS和QUIC；不要仅凭显示的设置模式判断流量已走代理。每次修改数据面运行对应Rust测试和UDP回环实验；它们不替代手机验收。

大改后或每周做一次20–30分钟通话/视频与另一设备下载的并发测试，配合进程内存/句柄/任务趋势；再做断开重连、上游切换、睡眠唤醒和停止清理。后台服务和多网卡功能尚未完成时，这些是未来验收项目，不建议现在启动未验收全量模式进行日常压力测试。
