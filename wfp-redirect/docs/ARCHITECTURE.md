# 架构说明（ARCHITECTURE）

> **历史方案，不能作为当前实现说明。** 2026-11-12 后续核查确认微软支持转发包改写后跨层注入本机 TCP/IP 栈；无需先自写 TCP 栈。当前采用 WinDivert 双句柄 + 独立 Python relay，设计见 [transparent/DESIGN.md](../../transparent/DESIGN.md)。下面“必须伪造握手”“不写 action 即保证放行”“入站 loopback 已证明热点可用”等断言不作为已验证结论。

> 回答三个问题：WFP 是什么、能不能接管热点、整体拓扑长什么样。
> 每一条技术断言都附出处，便于复核与追责。

---

## 1. WFP 是什么

**Windows Filtering Platform**，Vista 起内置的包过滤框架，Windows 防火墙本身就跑在它上面。

工作方式：在 TCP/IP 栈的若干位置（**layer**）设置检查点，驱动可在这些检查点注册**回调（callout）**。回调拿到当前包或当前连接，返回「放行 / 阻断」，或在特定 layer 上「改写目的地」。

### 1.1 与本项目相关的 layer

| Layer | 出现时机 | 有进程上下文 | 可改目的地 | 能否看到热点流量 |
|---|---|---|---|---|
| `FWPM_LAYER_INBOUND_IPPACKET_V4` | 网卡收包，最先 | 否 | 否 | 是（但改写会破坏栈） |
| **`FWPM_LAYER_IPFORWARD_V4`** | **两接口间转发** | **否（`system`）** | **否（只能 permit/block）** | **是 ← 本方案** |
| `FWPM_LAYER_ALE_CONNECT_REDIRECT_V4` | 本机进程发起连接前 | 是 | **是** | 否（转发流量不经过这里） |
| `FWPM_LAYER_ALE_AUTH_CONNECT_V4` | 本机连接授权 | 是 | 否 | 否 |
| `FWPM_LAYER_STREAM_V4` | 已建立的流 | 是 | 否 | 否 |

**关键分界线**：`ALE_CONNECT_REDIRECT` 能改目的地，但只对本机进程生效；`IPFORWARD` 能看到热点流量，但没有改写能力。

> 出处：Microsoft Learn, *Using Bind or Connect Redirection*
> 「The connect/bind redirection feature of the Windows Filtering Platform (WFP) enables application layer enforcement (ALE) callout drivers to inspect and, if desired, redirect connections.」
> https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection
>
> 出处：Microsoft Learn, *WFP Layer Requirements and Restrictions*（转发层触发条件）
> 「An IP packet will be delivered to the forwarding layer if IP forwarding is enabled for a packet that originates from, or is destined for, an address that is assigned to the computer and the packet is sent or received on a different interface than the interface on which the local address is assigned.」
> https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wfp-layer-requirements-and-restrictions

---

## 2. 能不能接管热点

**分三档回答，不含糊：**

| 能力 | 结论 | 依据 |
|---|---|---|
| ① 看到热点客户端每条连接、拿到原目标 IP:端口 | ✅ **可以** | 转发层 callout 拿到完整 NBL，可解析 IP/TCP 头 |
| ② 区分「热点来源」与其它流量 | ✅ **可以** | 按源地址落在 `SourceScope` 内判定 |
| ③ 让数据面真正流入用户态代理 | ⚠️ **需伪造 TCP 握手** | 转发层不能 redirect，只能 block + 自行代答 |

### 2.1 为什么 ③ 需要伪造握手

客户端的 SYN 到达网卡 → 内核决定转发 → 转发层 callout 看到它。

此时要做的是：让客户端的 TCP 连接「以为」连上了目标，实际上由我们的中间层接管。这需要驱动：

1. 在转发层 `FWP_ACTION_BLOCK` 掉原始 SYN（不让它真的出去）
2. 自己构造一个 `SYN-ACK`，以原目标地址为源、发给客户端
3. 客户端回 `ACK`，连接在客户端侧「建立」
4. 中间层接住后续数据，走 HTTP CONNECT 交给 mihomo

这一步等价于在 Windows 上实现一个用户态 TCP 栈，**是本项目最大的工程量**。

### 2.2 为什么不用 ALE 重定向（更省事的那条）

因为它看不到热点流量。热点客户端由 ICS 转发，**没有发起进程**，WFP 无法把它关联到 ALE 层。

> 旁证：WireSock 官方文档在说明热点共享时指出，热点设备的流量在 Windows 中归属 `system` 进程
> 「the traffic of hotspot devices is not tunneled by default: for WireSock it belongs to the Windows `system` process」
> https://wiresock.net/documentation/guide/share-vpn-connection-via-wifi-hotspot.html

### 2.3 关于「重定向到 127.0.0.1」

曾在 S.O. / OSR 上被普遍认为不可行，但已被实践推翻：

> Ashish Kohli, OSR, 2019
> 「inbound redirection: → You receive on physical and send to loopback in usermode. → kernel wfp will see it as inbound to loopback
> outbound redirection: → You cannot redirect to loopback. You have to send it to physical.」
> https://community.osr.com/t/wfp-loopback-recv-reinjection-failing/48303
>
> da-kami, WinDivert issue #82, 2024
> 「It is possible to re-direct packets to a proxy listening on loopback... modifying the packet ip-address and port and re-injection is sufficient」
> https://github.com/basil00/WinDivert/issues/82

结论：**入站方向可行**。热点客户端发来的包对我们而言正是「入站」，所以这条路成立。

---

## 3. 整体拓扑

```
┌────────────────┐
│  手机 (零配置)  │ 192.168.137.47
│  不知道有代理   │
└───────┬────────┘
        │ 原始包  dst = 任意公网:443
        ▼
┌────────────────────────────────┐
│ 热点 AP  ifIndex 22             │ 192.168.137.1/24
│ (Wi-Fi Direct GO, WFD)         │ IPv4 Forwarding = Enabled
└───────┬────────────────────────┘
        │ 内核转发（入接口 22 ≠ 出接口 12）
        ▼
┌────────────────────────────────┐      ┌──────────────────────────┐
│ WFP 转发层                      │─────▶│ wfpproxy.sys             │
│ FWPM_LAYER_IPFORWARD_V4        │      │  Phase 1: 观察 + 提取元数据│
│ FWPM_LAYER_IPFORWARD_V6        │      │  Phase 3: block + 代答    │
└───────┬────────────────────────┘      └───────────┬──────────────┘
        │ 包照常转发（Phase 1 不改包）                  │ IOCTL_PROXY_WAIT_FLOW
        ▼                                            ▼
┌────────────────────────────────┐      ┌──────────────────────────┐
│ 上游 WLAN  192.0.2.25/23     │      │ relay.exe（用户态中间层） │
│ 默认路由 → 192.0.2.1        │      │  · 取流，拿到原目标        │
└───────┬────────────────────────┘      │  · 转 HTTP CONNECT        │
        │                               └───────────┬──────────────┘
        ▼                                           │ CONNECT host:port
   ┌─────────┐                                      ▼
   │ 互联网   │                          ┌──────────────────────────┐
   └─────────┘                          │ mihomo 127.0.0.1:7890     │
                                        │  · 规则分流                │
                                        │  · 墙外 → 节点             │
                                        │  · 墙内 → 直连             │
                                        └───────────┬──────────────┘
                                                    ▼
                                            ┌──────────────┐
                                            │ 节点出口 v4/v6│
                                            └──────────────┘
```

### 3.1 本机流量为何不受影响

驱动只处理**源地址落在热点网段内**的转发流量：

- 本机应用的连接 → 走 ALE 层，不经过转发层 → 驱动完全看不到
- 本机出站包 → 源地址是 `192.0.2.25`，不在 `192.168.137.0/24` 内 → 跳过

### 3.2 fail-open 设计

Phase 1 中驱动**不设置 `ClassifyOut->actionType`**，即默认放行。这意味着：

- 驱动装了但中间层没跑 → 网络照常，只是没人取流
- 驱动出错 → 包仍然转发，不会断网
- 统计里能看到 `classified` 增长但没有 `redirected`，便于定位

只有 Phase 3 显式打开接管后，才会 block 原始 SYN。

---

## 4. 数据流（Phase 3 目标形态）

```
客户端 SYN ──▶ 转发层 ──▶ 驱动: 记录原目标, BLOCK 原始 SYN
                              │
                              ├─▶ 构造 SYN-ACK ──▶ 客户端（连接"建立"）
                              │
                              └─▶ 队列投递 ──▶ relay.exe
                                                    │
                                          向 7890 CONNECT 目标
                                                    │
                                        mihomo ──▶ 真实服务器
                                                    │
        客户端数据 ◀── 驱动双向搬运 ◀────────── relay.exe
```

Phase 3 之前，这条链路只有左半边是通的（观察），右半边（接管）尚未实现。

---

## 5. 与 mihomo 的集成点

mihomo 不认识 WFP，也不需要认识。中间层把「原目标」翻译成一条标准 HTTP CONNECT：

```
CONNECT www.example.com:443 HTTP/1.1
Host: www.example.com:443
```

mihomo 收到后按自己的规则分流，返回 `200 Connection established`，随后透传 TLS。

**不需要改 mihomo 源码**（满足需求 N3）。

### 5.1 已知限制

| 限制 | 影响 | 缓解 |
|---|---|---|
| HTTP CONNECT 只能承载 TCP | UDP / QUIC 无法走这条路 | Phase 4 用 SOCKS5 UDP ASSOCIATE 补 |
| 原目标是 IP 而非域名时，mihomo 只能按 IP 分流 | 部分规则失效 | 可接受，DNS 通常先于连接发生 |
| 需 TCP 握手代答 | 有状态，需处理超时/重传 | 复用成熟实现或简化状态机 |

---

## 6. 参考文献汇总

| 主题 | 来源 |
|---|---|
| WFP 连接重定向 | https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection |
| WFP 转发层触发条件 | https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wfp-layer-requirements-and-restrictions |
| 重定向到 loopback 可行性（入站） | https://community.osr.com/t/wfp-loopback-recv-reinjection-failing/48303 |
| 重定向到 loopback 可行性（2024 实践） | https://github.com/basil00/WinDivert/issues/82 |
| 热点流量归属 system 进程 | https://wiresock.net/documentation/guide/share-vpn-connection-via-wifi-hotspot.html |
| Windows 透明代理基于 WFP | https://ramaproxy.org/book/proxies/operate/transparent/windows.html |
| ICS 与 IPv6（独立模式仅 DHCPv4） | https://learn.microsoft.com/en-us/windows/win32/nativewifi/using-hosted-network-and-internet-connection-sharing |
| ICS 产生 Rogue RA | https://www.hpc.mil/solution-areas/networking/ipv6-knowledge-base/ipv6-knowledge-base-security/microsoft-windows-internet-connection-sharing-ics |
| mihomo allow-lan / bind-address | https://wiki.metacubex.one/en/config/general/ |
| portproxy 由 iphlpsvc 实现 | https://adepts.of0x.cc/Netsh-portproxy-code/ |
