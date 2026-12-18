# IPv6 能力核查

Windows 热点客户端可以用 IPv4 连接到映射地址，桌面后台根据域名选择电脑的 IPv6 出站。前提是接管已启动、DNS 映射生效且电脑的 IPv6 网络可用。手机本身不会因此获得原生公网 IPv6 或默认 IPv6 路由。直接访问 IPv6 字面量的应用需要另行验证。详见[代理模式](../rust-forwarder/PROXY-MODES.md)。

## 给手机原生 IPv6 的可研究路径

1. **路由/委派前缀 + RA/SLAAC：** 上游明确提供可用于热点的独立 /64（或更大 PD），电脑在热点发布 RA、配置转发和回程路由。上游本机有一个 /64 地址不等于已经获准获得额外 PD。
2. **NDP 代理 + RA/路由维护：** 将同一上游 SLAAC /64 跨两个链路延伸，需要代理 NS/NA、DAD 及正确学习客户端 /128 路由；不能只复制前缀/开启 RA。Wi-Fi Direct、上游策略和 Windows 适配仍需实机验证。
3. **ULA + IPv6 透明转接到代理：** 可给手机本地 IPv6 地址，并实现完整 IPv6 TCP/UDP 捕获/回包与 DNS/RA；是代理侧 IPv6能力，不是上游原生前缀共享，也不能替代 ICMP 等全部网络层功能。
4. **ULA + 自建 NAT66：** 无需远端代理节点，但要实现热点侧IPv6地址/RA、连接状态、地址与校验和翻译、回程路由、ICMPv6/MTU及防火墙策略。NAT66处理IPv6→IPv6；手机只发送IPv4时，需要另行处理IPv4→IPv6翻译或本机应用层转接，不能用NAT66替代。本项目尚未实现，WinDivert能处理IPv6包也不等于自带可用NAT66网关。

如果“无代理”只表示不用远端节点，保留本机mihomo/relay并使用DIRECT出站，理论上可以利用电脑的IPv6上游转接IPv6-only目标。这与当前定义的None/ICS直连模式不同，尚未对该组合做日常热点验收。

当前更应先解决已知稳定性问题，再另做可回滚的 IPv6 实验。

## 参考

- Microsoft 历史 Hosted Network/ICS 文档区分 standalone 与 full ICS，不能把旧 SoftAP 路径简单等同当前 WinRT 移动热点：https://learn.microsoft.com/en-us/windows/win32/nativewifi/using-hosted-network-and-internet-connection-sharing
- ND Proxy 机制：https://www.rfc-editor.org/info/rfc4389/
- Windows DHCPv6-PD + RA 的开源研究对象：https://github.com/Sanmilie/DHCPV6Client-PD （只读 README，未安装/运行；项目自述不等于本机已验证）
- NDP/路由维护参考：https://github.com/Menci/magpie （Linux 实现，只作算法参考，不是 Windows 即装即用方案）
- mihomo DNS/fake-IP：https://wiki.metacubex.one/en/config/dns/
