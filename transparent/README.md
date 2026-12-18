# Windows 热点 IPv4 TCP/UDP 透明代理

> **当前全量模式不稳定，已停用。** 用户报告微信和通话反复中断；短时网页测试不能作为日常可用性保证。容量、DNS 隔离和 UDP 映射/事件循环已修正，但尚未通过新的通话长稳验收。不要直接把下方 Full 启动方式当成已稳定的日常方案。详见 [INCIDENTS.md](INCIDENTS.md)。
>
> 本地隔离测速已实现并完成首轮，见 [PERFORMANCE.md](PERFORMANCE.md)；IPv6 访问与原生 IPv6 区别见 [IPV6.md](IPV6.md)。

使用独立 Python relay 和 WinDivert 2.2.2 官方签名驱动，无需 WDK、TUN 或修改 mihomo。现已提供 **整个热点子网 → 公网/fake-IP → 全部 TCP/UDP 端口 + 网关 DNS** 的 Full 模式；原限定目标模式保留用于诊断。

本机实测：手机关闭手动代理后，国内网站、Google、YouTube 均能正常使用；日志证实 TCP、SOCKS5 UDP 和 mihomo DNS 双向传输。Full 模式仍不处理原生 IPv6、ICMP 或 IP 分片，不等于所有 IP 协议的 VPN。进度见 [PROGRESS.md](PROGRESS.md)，开源参考见 [REFERENCES.md](REFERENCES.md)。原 `wfp-redirect/` 驱动是历史研究代码，不用于运行本程序。

## 开启整个热点子网接管

前提：热点已开启，mihomo mixed-port 为 7890，DNS TCP/UDP 1053 可用。当前本机已核查通过。手机保持通常的 DHCP 和“无手动代理”设置即可。

在项目根目录的管理员 PowerShell 中运行：

```powershell
.\transparent\Start-FullHotspotProxy.ps1
```

默认接管整个热点子网；手机更换 DHCP 地址或另一台设备加入时无需修改客户端 IP 参数。持续运行到 Ctrl+C 或停止脚本。只针对一台手机时加 `-ClientIp 192.168.137.47`；限时测试可加 `-Seconds 300`。

停止（普通 PowerShell 即可，在本机已验证）：

```powershell
.\transparent\Stop-FullHotspotProxy.ps1
```

停止脚本通过本次会话唯一的 stop 文件让程序关闭句柄、relay、UDP 会话和临时入站规则；不强杀其他代理进程。日志与会话信息位于 `logs/`。如果宿主被强制杀死，须检查 `full-session.json` 和 `HotspotTransparent-*.json`，不能仅删除收据就认为规则已清理。

Full 启动前会验证现有 mihomo DNS 的 UDP/TCP 响应和一次真实 SOCKS5 UDP 查询，失败则不开始捕获。域名 DNS 交给本机 mihomo 1053，保留它的 fake-IP/域名规则映射；TCP 经 CONNECT，普通 UDP/QUIC 经 SOCKS5 UDP ASSOCIATE，无须阻断 QUIC。

| 范围 | 行为 |
|---|---|
| 热点客户端 → 公网及 198.18.0.0/15 fake-IP，TCP 所有端口 | 独立 relay → mihomo CONNECT |
| 同上，UDP 所有端口 | 独立 UDP 会话 → mihomo SOCKS5 UDP |
| 客户端 → 热点网关或公网地址，TCP/UDP 53 | 转给 mihomo DNS 1053，保留原 DNS 地址/端口返回 |
| 内网、链路本地、组播、广播和特殊地址 | 保持原有路径；fake-IP 除外 |
| 本机应用流量 | 不接管 |
| ICMP、其他 IP 协议、原生 IPv6 | 不提供代理，保持系统原路径 |
| 选中公网/fake-IP TCP/UDP 的 IP 分片 | 拒绝并计数，尚不重组 |

启动时已存在的 TCP 连接需要重建：对没有映射的旧连接返回 RST 促使应用重连。停止时，已代理连接也需要重建，客户端缓存的 fake-IP 可能需要重新解析。当前版本不是严格防泄漏或长时间稳定性已验收的产品。

## 准备与自动测试

在项目根目录运行，需 64 位 Python 3.10 或更新版本，无第三方 Python 包：

```powershell
.\transparent\Setup-WinDivert.ps1
python -m unittest discover -s transparent\tests -v
python -m transparent --check --client 192.168.137.47 --target 1.1.1.1
python -m transparent --probe
```

Setup 只下载并解压官方固定版本，核对固定 SHA256、关键文件 hash 和 Windows 驱动签名，保留上游 LICENSE；不加载驱动，已就绪时不覆盖运行中的文件。Check 核查网关、DLL、过滤表达式、mihomo CONNECT，不需要管理员。Probe 经过实际 Python relay + mihomo 做 TLS/HTTP 传输，但不代表手机路径已通过。

## 限定模式：先观察

在**管理员 PowerShell**里运行（ClientIp 换成手机当前地址）：

```powershell
.\transparent\Start-TransparentProxy.ps1 -Mode Observe -ClientIp 192.168.137.47 -Seconds 60
```

让手机连热点、关闭原来的 Wi-Fi 手动代理，然后访问公网站点。Observe 使用 sniff + receive-only，不阻断或改写包。第一次打开 WinDivert 句柄会按官方机制安装/启动 WinDivert 驱动服务。

## 限定模式：指定目标接管

```powershell
.\transparent\Start-TransparentProxy.ps1 -Mode Redirect -ClientIp 192.168.137.47 -TargetIp 1.1.1.1 -TargetPort 443 -Seconds 60 -AllowRelayInbound -BlockQuic
```

在手机浏览器访问 `https://1.1.1.1/cdn-cgi/trace`，对比 `ip=` 是否与经本机 mihomo 请求同一端点的出口一致。根路径可能跳转到 `one.one.one.one`，跳转后的目标 IP 不一定在本次限定接管范围内。日志应显示真实原目标、CONNECT 和上下行字节。端口 17890 为独立 relay 监听，7890 为已有 mihomo 代理；两者不能相同。

`-BlockQuic` 仅在接管期间阻断指定手机到指定目标的 UDP 443，防止浏览器走 QUIC 绕过 TCP 实验。它不提供 UDP 代理能力，也不保证所有应用都会回落 TCP。不加该开关时 UDP 流量维持原路径。

`--target` / `--port` 可重复指定。默认只观察 80/443，接管模式必须显式给目标 IP。每次运行最多一小时，默认一分钟。网关地址自动定位 ifIndex；手机必须在网关子网内，目标限公网单播 IPv4。

不改变 ICS、路由、系统代理、热点开关或启动配置。Ctrl+C 或到时结束关闭本进程句柄和 relay；之后新连接回到原有 ICS 路径，已接管连接需要重连。不要把此实验用于需要严格防泄漏或不中断保证的流量。分片、ICMP 错误翻译等仍不支持；筛选之外的协议/地址继续原有路径。

`-AllowRelayInbound` 在实验期间创建临时防火墙规则，仅放行该 Python 程序、热点接口/网关地址、指定手机 IP 和 relay TCP 端口。脚本在 finally 删除规则。若宿主被强制终止，`logs/HotspotTransparent-*.json` 保留确切规则名和范围，用 `Remove-NetFirewallRule -Name <收据里的 RuleName>` 清理。直接运行 Python 不会创建防火墙规则；如有 SYN 却没有 relay accept，应检查该范围的入站限制。

## 验收与诊断

- 没有 OBSERVE 日志：确认手机 IP、目标端口、手机已关闭手动代理，以及 ICS 是否经过该 WFP 路径。
- forward 增长但没有 CONNECT：检查本机注入、接口、Python 防火墙入站规则。
- CONNECT 成功但请求失败：检查 return 计数、目标/端口还原、上游协议及应用响应。
- 出错或资源耗尽时停止实验，保留日志。映射端口在单次运行中不重复使用，避免迟到包进入另一条连接。

使用 `-LogFile <路径>` 保存日志。成功标准为手机零代理配置下的完整请求响应和实际字节传输；CONNECT 200、观察到 SYN、自动测试通过均不是手机端到端成功证据。
