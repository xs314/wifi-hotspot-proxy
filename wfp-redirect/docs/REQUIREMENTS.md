# 需求记录（REQUIREMENTS）

> 本文档是本项目唯一的权威需求来源。
> 所有设计决策、取舍、放弃的方案都记录在这里，避免后续反复讨论已否决的方向。
>
> 记录时间：2026-11-12
> 记录依据：与使用者（YG）的对话，逐条可追溯到原始诉求。

> **2026-11-12 实现状态修正：** C1–C5 保持。D6 对 WinDivert 的否决由后续直接相关的官方作者案例推翻，当前先实现 WinDivert + 用户态 relay 原型。F3 的“不影响本机”及 F4 的透明 IPv6-only 访问仍需实测，不能由设计或手动代理的验证代替。后文旧的勾选状态和自写 TCP 栈决策保留作历史记录，当前进度以 [transparent/PROGRESS.md](../../transparent/PROGRESS.md) 为准。

---

## 0. 一句话目标

**让任何手机连上这台 Windows 笔记本的热点后，不需要在手机上做任何配置，全部流量自动经由本机代理（FlClash / mihomo，127.0.0.1:7890）转发，且本机自身上网不受影响。**

---

## 1. 硬性约束（使用者明确要求的）

| 编号 | 约束 | 原话依据 |
|---|---|---|
| C1 | **必须在这台 Windows 上实现，不装 Linux** | 「不想装，我想windows实现，不行吗」 |
| C2 | **手机侧完全零配置** | 选择「完全零配置（要透明代理）」 |
| C3 | 不更换硬件，不买额外设备 | 同上，始终围绕本机 |
| C4 | 不能破坏本机现有联网能力 | 使用者日常使用该机器 |
| C5 | 不引入 TUN 作为必经路径 | 「ICS必须tun？不能直接代理吗」 |

## 2. 功能需求

| 编号 | 需求 | 优先级 | 状态 |
|---|---|---|---|
| F1 | 开启 Wi-Fi 热点，供手机连接 | P0 | ✅ 已可用（Windows 移动热点，WFD AP） |
| F2 | 热点客户端零配置走代理 7890 | P0 | 🚧 驱动骨架已就绪，数据面待实现 |
| F3 | 本机自身上网不受影响 | P0 | ✅ 设计已保证（fail-open，不劫持本机） |
| F4 | 能访问墙外站点（v4 与 v6 目标） | P0 | ✅ 靠 mihomo 节点出口，已验证 |
| F5 | 能识别并绕过内网/私有地址 | P1 | ✅ 驱动里 SkipPrivate 已实现 |
| F6 | 可热开关（随时启停拦截） | P1 | ✅ IOCTL_PROXY_SET_ENABLED |
| F7 | 可观测（能看到每条被接管的连接） | P1 | ✅ relay.exe 打印 + 驱动统计 |
| F8 | 一键启停与回滚 | P1 | ✅ Start/Stop/Test 三脚本已交付 |
| F9 | IPv6：热点客户端拿到真实全局 IPv6 | P2 | ⛔ Windows 不支持，已否决（见 D4） |

## 3. 明确的非目标（使用者确认不需要）

| 编号 | 非目标 |
|---|---|
| N1 | 不要求热点客户端获得真实 2001: 前缀（改走代理出口即可） |
| N2 | 不要求修改热点默认网段 192.168.137.0/24 |
| N3 | 不改造 FlClash / mihomo 源码（中间层独立实现） |
| N4 | 不做 UDP 全量接管（Phase 1 只做 TCP） |

---

## 4. 已调研并否决的方案（附否决理由）

这些方案都真实存在且有人做过，但**不适合本项目**，记录在此以免重复讨论。

### D1. 手机装代理 App 指向 192.168.137.1:7890

- **做法**：手机装 Clash Meta / NekoBox，配 `type: http` 上游
- **优点**：5 分钟能用，立刻见效
- **否决理由**：违反 C2（手机侧零配置）
- **保留价值**：这是本项目的**兜底方案**，驱动出问题时可临时降级使用

### D2. ICS 上游切换为 TUN 网卡

- **做法**：把 ICS 的 PUBLIC 接口从物理网卡换成 mihomo 的 TUN 网卡
- **出处**：clash-verge-rev issue #7739 有端到端验证
- **否决理由**：违反 C4 与 C5。实测代价是**必须关闭物理网卡 IPv4 forwarding，否则本机断网；关闭后热点客户端也失去网络**，两者互斥

### D3. Windows 原生透明代理（iptables REDIRECT 等价物）

- **否决理由**：Windows 不存在该机制。`auto-redirect` 在 mihomo / sing-box 文档中均标注 **Linux only**

### D4. 给热点客户端分配真实 IPv6（RA / DHCPv6 / NDP 代理）

- **调研结论**（附出处）：
  - 微软文档称 ICS 全模式做 IPv4+IPv6 NAT/DHCP，但**同一文档指出独立模式（SoftAP 路径）仅运行 DHCPv4 服务**。热点走的正是独立模式
  - 实测热点网卡 `ifIndex 22` 只有 `fe80::` 链路本地地址，`Forwarding` / `Advertising` 均为 Disabled
  - Windows 无 NAT66、无 DHCPv6-PD 客户端
  - 在 WFD GO 适配器上启用 RA、或桥接 WFD 适配器：**均无任何成功报告，UNVERIFIED**
- **否决理由**：技术上不可达。**替代路径已满足 F4**——让流量走代理节点出口，即可访问 IPv6 站点
- **出处**：见 `docs/ARCHITECTURE.md` 的参考文献

### D5. NAT64

- **做法**：`64:ff9b::/96` 地址合成 + DNS64
- **否决理由**：需求方向相反。NAT64 解决「IPv6-only 客户端访问 IPv4 服务」，而本项目客户端本身有 IPv4；且 Windows 无内核级 NAT 引擎，无法实现

### D6. WinDivert 用户态重定向

- **优点**：不用写驱动
- **否决理由**：原作者 basil00 在 issue #82 中说明，重定向到 loopback 需自行维护地址映射、还原 checksum 与接口号，2017 年无人成功；2024 年才有第三方声称可行。相比 WFP 原生提供 `localRedirectContext`，可靠性更低
- **保留价值**：若 WFP 路线受阻，可作为备选

### D7. Proxifier / Netch / Win2Socks 等现成工具

- **否决理由**：均基于进程 hook（LSP）或本机 TUN，**无法捕获转发型流量**。Proxifier 官方文档自述「uses Winsock Layered Service Provider… to capture」，只对进程树内流量有效

---

## 5. 采纳方案的决策依据

**选择 WFP 转发层 + 用户态取流**，理由：

1. 满足 C1（纯 Windows）
2. 满足 C5（不经过 TUN）
3. 满足 C4（fail-open 设计，驱动默认只观察不动包，中间层不运行时网络照常通）
4. 有官方 API 支撑（`FWPM_LAYER_IPFORWARD` + `FwpsCalloutRegister1`）
5. 原目标地址有规范载体，不需投机

**已知代价**（必须接受）：
- 需自写内核驱动
- 需测试签名（本机 Secure Boot 已关闭，可行）
- 数据面接管需伪造 TCP 握手，是 Phase 3 的主要工作量
- 驱动不认 mihomo 的协议，需中间层桥接

---

## 6. 术语表

| 术语 | 含义 |
|---|---|
| WFP | Windows Filtering Platform，Windows 包过滤框架 |
| WFD | Wi-Fi Direct，Windows 移动热点的实现基础 |
| ICS | Internet Connection Sharing，Windows 网络共享 |
| AP | Access Point，热点接入点 |
| mihomo | FlClash 内置的代理内核（原 Clash Meta） |
| 转发层 | `FWPM_LAYER_IPFORWARD`，包在两个接口间转发时经过的检查点 |
| ALE | Application Layer Enforcement，带进程上下文的 WFP 层 |
