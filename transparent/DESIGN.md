# 最小透明 TCP 数据通路

> 当前增加 Full 模式：整个热点子网的 IPv4 公网/fake-IP TCP、UDP 和网关 DNS。下面的限定目标 TCP 通路仍是基础实现；Full 扩展见本节。

## Full 扩展

- NETWORK_FORWARD 分别按 IPv4 协议号 6/17 捕获整个热点子网来源的公网/fake-IP 包，覆盖所有端口。排除热点网关本机源地址、内网与特殊目标。
- NETWORK 入站单独捕获来源为热点客户端、目标为网关的 TCP/UDP 53；它们不会经过 IPFORWARD。
- TCP 使用原始四元组→别名端口映射，Windows 自己完成握手/重传；返回包还原原目标。TCP 53 的字节流直接接入 mihomo DNS 1053，其余接入 7890 CONNECT。
- UDP 按手机 IP+源端口维护 association，跨目标复用源端点，保留回包真实源地址/端口，避免破坏 STUN/媒体的端点映射。捕获线程只放入有界队列，握手和网络等待在工作线程完成；socket 唤醒/非阻塞收发避免固定接收超时限制发送速率。控制 TCP 断开即关闭 association，不静默改走直连。
- UDP 53 交给已有 mihomo DNS 1053，由独立 8 个工作者/512 队列处理短事务，不占普通 UDP 端点名额。返回时保留手机请求的 DNS 地址/端口与事务 ID。大于 1232 字节的 DNS 响应返回 TC，请客户端经 TCP 53 重试。
- DNS 保留 mihomo fake-IP 映射；198.18.0.0/15 明确纳入 TCP/UDP 接管，不能按“非公网”跳过。
- 全子网模式的回包按客户端真实地址和别名端口区分；UDP association 以手机地址+源端口区分设备，不能只用数值源端口。
- TCP 关闭映射保留 240 秒后回收别名，隔离状态不占活动连接配额；最多每 0.5 秒清理一次，不逐包扫描。旧连接无映射时发送 RST 促使应用重连，不自行实现 TCP 栈。
- Full 可持续运行；stop 文件和会话收据支持普通用户请求优雅退出，启动脚本随后清理本次临时防火墙规则。

边界：本机流量、内网/特殊地址保留；原生 IPv6/ICMP 不代理；选中范围 IP 分片拒绝，尚无重组。UDP 会话上限 128，每会话队列 32；TCP 映射上限 2048，完全空闲超时约 30 分钟。没有完成 24 小时稳定性与高吞吐验收。

## 边界

IPv4 TCP；仅处理显式指定的手机 IP、目标 IPv4 和目标端口。默认脚本为观察，`--redirect` 才阻断和改写。需要管理员权限；不更改 ICS、路由、系统代理、热点开关或 Windows 启动设置。启动脚本可用 `-AllowRelayInbound` 创建并在 finally 清理严格限定范围的临时入站规则。

## 双向通路

1. NETWORK_FORWARD 捕获手机到指定目标的全部 TCP 包。
2. 初始 SYN 建立原始四元组映射，分配不重复的映射源端口。
3. 把目的地址/端口改成热点网关:独立 relay 端口，把源端口改成映射端口。
4. 重算 IPv4/TCP 校验和，以 NETWORK 入站包注入本机，保留热点入接口。
5. Windows TCP 栈握手；relay 根据 accept 的客户端 IP/映射端口找到完整原目标。
6. relay 向 127.0.0.1:7890 发起严格 HTTP CONNECT；只接受完整合法的 2xx 响应头。
7. relay 双向传输原始字节；不解密 TLS，不安装证书。
8. NETWORK 捕获 relay 返回手机的 TCP 包；还原原目标源地址/端口以及手机原始目的端口，再向热点发出。

**所有后续包均改写；仅改 SYN 无法完成连接。** relay 端口与 7890 分离。

## 映射与退出

- 正向键：手机 IP、原始源端口、目标 IP、目标端口。
- 反向键：手机 IP、映射源端口；两台手机及一个源端口连接多个目标均隔离。
- SYN 重传复用映射，连接建立后不同序列号的新 SYN 不能复用旧映射。
- FIN/RST 后仍保留短暂映射以处理最后 ACK/重传；过期的映射端口在进程生命周期内不重用，避免迟到包进入新流。
- 满额拒绝新的被选中连接并记录；不能把已被选中且失配的包放到直连路径。
- 正常退出停止接收新连接，关闭 relay 及 WinDivert 句柄；后续新建连接恢复原有 ICS 路径。现有连接需要客户端重建。
- 这是实验原型；进程被终止、驱动异常、包队列过载时无法保证既有连接不断，也不承诺严格防泄漏。

## 验收

自动测试覆盖端口冲突、SYN 重传、回包还原、校验和、短包/分片、CONNECT 拒绝和分段响应、握手后紧随数据、半关闭与并发。

实机验收必须有：手机无代理设置，日志显示原目标和实际上下行字节，完整应用请求/响应成功。CONNECT 200 不是端到端验收。

实机浏览器测试可用 `--block-quic` 临时丢弃仅该手机到所选目标的 UDP 443，避免 HTTP/3 绕过 TCP。对应 DROP 句柄随实验退出关闭，其余 UDP 不处理。

2026-11-12 已完成首个限定目标验证：手机关闭手动代理访问 `https://1.1.1.1/cdn-cgi/trace`，在阻断该目标 QUIC 时报告的出口 IP 与本机 mihomo 一致。它只证明指定目标的 IPv4 TCP 路径，不代表 DNS、IPv6 或任意应用已接管。

## 依据

- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/packet-injection-functions
- https://github.com/basil00/WinDivert/issues/39
- https://reqrypt.org/windivert-doc.html
- https://wiki.metacubex.one/en/config/inbound/port/
