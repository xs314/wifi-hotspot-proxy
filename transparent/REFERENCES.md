# 开源实现参考与取舍

核查日期：2026-11-12。只读取参考源码，不执行这些项目的程序，也不直接移植第三方源码。参考检出在忽略的 `vendor/reference/` 中。

## WinDivert 官方 streamdump

- 源码：https://github.com/basil00/WinDivert/blob/master/examples/streamdump/streamdump.c
- 热点/转发注入说明：https://github.com/basil00/WinDivert/issues/39
- 参考点：把连接交给本机 TCP 栈；双向地址/端口还原；修改后重算校验和；正常处理半关闭。
- 本项目不同点：来源是热点转发包，使用转发捕获与本机注入的两个层；完整原始四元组映射和独立别名端口处理多手机冲突。
- WinDivert 依赖许可证：官方发行包中的 LGPLv3/GPLv2 双许可证保留在 vendor 包中。

## ProxyBridge

- https://github.com/InterceptSuite/ProxyBridge
- 核查提交：`cb897b017a88a142ec803c3af138b0ad75c2ae12`
- 已读：`Windows/src/pb_socks5.c`、`pb_relay.c`、`pb_conntrack.c`、`pb_sockmap.c` 以及 DNS 缓存相关代码。
- 参考点：严格解析 SOCKS5 可变长度地址；UDP ASSOCIATE 的 TCP 控制连接生命周期；0.0.0.0 绑定地址回退；过期状态清理；避免对失效 socket readiness 继续读写。
- 本项目取舍：不用本机进程或数值源端口识别热点手机。最初每个 UDP 四元组独立 association 的方案已修正为手机地址+源端口，跨目的地复用，保持 STUN/媒体需要的端点映射；控制连接失败不静默回退直连。
- 上游许可证：MIT。没有复制上游源码。

## ProxiFyre / netlib

- https://github.com/wiresock/proxifyre
- 核查提交：`5e3bc845d73a47a0931b1233c745580cb916f4ba`
- 已读：`netlib/src/proxy/socks5_udp_proxy_socket.h`、`socks5_local_udp_proxy_server.h`、`netlib/src/ndisapi/socks5_udp_local_redirect.h`，以及 IPv6 分片边界说明。
- 参考点：association 建立放在会话工作线程，有界待发队列、空闲回收、控制 socket 存活检查、长度检查和不支持分片的明确边界。
- 本项目取舍：Python + WinDivert 原型不采用 NDIS/IOCP 结构；未实现的分片不会被当作完整传输头解析。全范围转发层按 IP 协议号捕获，选中范围内的分片拒绝处理并计数。
- 上游许可证：AGPLv3；本项目仅参考设计，不复制/链接此项目源码。

## 协议与 mihomo

- SOCKS5 / UDP ASSOCIATE：https://www.rfc-editor.org/rfc/rfc1928
- mixed-port：https://wiki.metacubex.one/en/config/inbound/port/
- DNS / fake-IP：https://wiki.metacubex.one/en/config/dns/
- 本机核查：mihomo mixed-port TCP/UDP 7890、DNS TCP/UDP 1053 均可用。DNS 返回 198.18.x.x；CONNECT 到该 fake-IP 再用对应域名做 TLS 校验成功。SOCKS5 UDP 对 1.1.1.1:53 查询获得真实响应。

## 通话与后续架构补充

- UDP 端点无关映射：https://www.rfc-editor.org/info/rfc4787/
- mihomo 源码核查提交：`0455d0d28c4526937380505153e65a843d8612e8`（Meta）。已读 `listener/socks/udp.go`、`listener/socks/utils.go`、`tunnel/tunnel.go`、`tunnel/connection.go`；回包保留真实源端口，DestinationNAT 还原 fake-IP。本机 UDP fake-IP 响应也验证了这一点。
- Go 在 Windows 可以通过 DLL 调用 WinDivert，不一定需要 cgo。官方 DLL 调用实现：https://go.dev/src/syscall/dll_windows.go 。Go 绑定研究对象：https://github.com/imgk/divert-go （尚未引入）。
- 可研究的纯 Go IPv4/IPv6 L3 栈：https://github.com/MetaCubeX/mipstack （已读 README，任意 L3 包输入输出不等于必须安装 TUN；尚未集成或验证其稳定性）。
- 这些参考不能替代通话验收。当前全量模式不稳定，已停用。
