# 路线图（ROADMAP）

> **当前执行路线已调整。** 优先验证 WinDivert NETWORK_FORWARD 捕获 + NETWORK 注入本机、Windows TCP 栈握手、独立 relay 转 CONNECT。进度与验收见 [transparent/PROGRESS.md](../../transparent/PROGRESS.md)。以下是旧自写驱动路线的历史记录，3700 行与“降至 1/5”的工作量估算未验证；不据此安排实现。

> 把「零配置透明代理」拆成可独立验证的阶段。
> 每个阶段都能单独运行、单独验证，不依赖后续阶段。

---

## 总览

| 阶段 | 目标 | 状态 | 可独立验证 |
|---|---|---|---|
| **P0** | 热点 + 手动代理（客户端填 192.168.137.1:7890） | ✅ 已完成并实测 | 是 |
| **P1** | 驱动能看见热点流量，正确还原原目标 | 🚧 代码已写，待编译验证 | 是 |
| **P2** | 中间层能对原目标发起 CONNECT | 🚧 代码已写，待编译验证 | 是 |
| **P3** | 数据面接管（block + 伪造 SYN-ACK + 双向转发） | ⬜ 未开始 | 是 |
| **P4** | UDP / QUIC 支持 | ⬜ 未开始 | 是 |
| **P5** | 自启动、托盘 UI、异常恢复 | ⬜ 未开始 | 是 |

---

## P0 — 已完成的基线

**产物**：`wifi-hotspot-proxy/` 下三个脚本

| 脚本 | 作用 |
|---|---|
| `Start-HotspotProxy.ps1` | 开热点、校验 7890、按需加防火墙规则 |
| `Stop-HotspotProxy.ps1` | 精确回滚 |
| `Test-HotspotProxy.ps1` | 只读自检 |

**实测结论**（2026-11-12）：

- 热点 `Example-Hotspot` 正常，客户端 `192.168.137.47` 已连上
- 防火墙规则 `HotspotProxy-TCP-7890`（Profile=Any）加完后，**真实客户端成功建立到 7890 的连接**
  - 证据：`Get-NetTCPConnection -LocalPort 7890` 出现 `192.168.137.47 → 192.168.137.1:7890`，属主 FlClashCore
- 手机在 Android Wi-Fi 代理设置里填 `192.168.137.1:7890` 即可用

**P0 的局限**：手机侧必须手动填代理 → 不满足需求 C2（零配置）。

---

## P1 — 驱动能看见热点流量

### 目标

证明 `wfpproxy.sys` 能在转发层看到热点客户端的每一条新建 TCP 连接，并正确提取：

- 客户端地址与端口
- 原始目标地址与端口
- 入接口 ifIndex

### 验收标准

1. 加载驱动后 `relay.exe --auto --verbose` 常驻
2. 手机连热点，打开任意 App 访问一个公网站点
3. `relay.exe` 打印出形如：
   ```
   [FLOW] id=1  192.168.137.47:45xxx -> 140.82.114.4:443  if=22  pid=0 [forwarded]
           probe via 7890: CONNECT ok
   ```
4. `--stats` 中 `classified` 与 `redirected` 同步增长
5. 手机网络**完全不受影响**（因为驱动只观察不动包）

### 前提

- 补装 WDK（当前缺 `km` 目录，见 README）
- 开启测试签名（Secure Boot 已关闭，可行）
- 编译 `wfpproxy.sys` 与 `relay.exe`

### 风险

| 风险 | 概率 | 应对 |
|---|---|---|
| 转发层拿不到完整 TCP 头（分片） | 中 | 先只看首片；必要时开 `groupforwardedfragments` |
| `FWPS_METADATA_FIELD_IP_ADDRESS` 取不到 ifIndex | 中 | 降级为按源地址判定，已实现 |
| 驱动蓝屏 | 中 | VM 内先测；开启 WinDbg 内核调试 |
| 测试签名被拦 | 低 | Secure Boot 已关，`bcdedit /set testsigning on` 即可 |

---

## P2 — 中间层能连通原目标

### 目标

对 P1 拿到的每个原目标，通过 7890 发起一次真实的 HTTP CONNECT，验证：

- 原目标地址提取无误
- mihomo 能正常处理这条 CONNECT
- 拿回 `200 Connection established`

### 验收标准

`relay.exe --verbose` 每条流都打印 `CONNECT ok`。

### 说明

这一步**已经把 P1 的成果打通到代理**，只是还差「把客户端的数据搬进来」。
如果 P2 通过，说明**元数据链路完全正确**，P3 才有意义。

---

## P3 — 数据面接管（核心工程量）

### 目标

客户端的数据真正经过代理转发，手机零配置。

### 需要实现

1. **在转发层 BLOCK 原始 SYN**
   - 设置 `ClassifyOut->actionType = FWP_ACTION_BLOCK`
   - 同时设置 `FWPS_RIGHT_ACTION_WRITE` 让后续 callout 不能推翻

2. **伪造 SYN-ACK**
   - 构造 IP+TCP 头，`src = 原目标`，`dst = 客户端`，flags = SYN|ACK
   - `FwpsAllocateCloneNetBufferList0` + `FwpsInjectNetworkSendAsync`
   - 需要正确计算 IP 校验和与 TCP 校验和
   - `FwpsQueryPacketInjectionState0` 防止自己的包被再次拦截

3. **跟踪连接状态**
   - 客户端 ACK 到达后，标记「已建立」
   - 维护 `客户端四元组 → 流状态` 表
   - 处理 RST / FIN / 超时

4. **双向数据搬运**
   - 客户端发来的数据包（转发层可见）→ 取出 payload → 交给 relay.exe
   - relay.exe 收到远端响应 → 交回驱动 → 构造数据包发给客户端
   - 这是最复杂的部分：等价于实现一个简化的用户态 TCP 栈

5. **流量控制与重传**
   - 至少实现滑动窗口的最小可用版本
   - 否则大文件传输会卡死

### 工作量估算

| 子任务 | 代码量 | 难度 |
|---|---|---|
| BLOCK + SYN-ACK 伪造 | ~600 行 | 高 |
| 连接状态机 | ~800 行 | 高 |
| 双向数据搬��� + 序号管理 | ~1500 行 | 很高 |
| 校验和与注入 | ~300 行 | 中 |
| 超时/重传/异常 | ~500 行 | 高 |
| **合计** | **~3700 行** | 需内核调试经验 |

### 关键决策点

在动手写 P3 之前，建议先评估一个**替代方案**：

> **用 WFP 只做「BLOCK + 重定向到本机端口」，握手由用户态完成**

即：驱动把客户端的 SYN 改写成「发往 127.0.0.1:7890」再注入入站路径，
让 Windows 自己的 TCP 栈完成握手，relay.exe 正常 accept。
这样**不需要自己实现 TCP 栈**，工作量降到 1/5。

限制：必须能可靠保存并还原原目标（可用 `PROXY_FLOW_DESC` 队列 + 五元组匹配）。

**这条路线尚未验证可行性，但优先级应高于自写 TCP 栈。** 详见 `docs/P3-DESIGN.md`（待写）。

---

## P4 — UDP / QUIC

HTTP CONNECT 无法承载 UDP。要用 SOCKS5 UDP ASSOCIATE：

- mihomo 的 `mixed-port: 7890` 同时支持 SOCKS5，可直接用
- 驱动侧需处理 UDP 流状态
- QUIC 会因此降级为 TCP（浏览器会自动回落）

---

## P5 — 工程化

| 项 | 说明 |
|---|---|
| 服务化 | 用 Windows 服务而非控制台进程 |
| 自启动 | 开机拉起 |
| 托盘 UI | 显示连接数、开关状态 |
| 崩溃恢复 | 驱动 fail-open，服务重启后自动重连 |
| 卸载 | 完整移除驱动、过滤器、符号链接 |

---

## 立即可做的事（不需要写驱动）

如果暂时不想碰 P3，有几件低成本的事可以先做：

1. **把 P0 做成更好用的形态**：手机端装一个 App 指向 `192.168.137.1:7890`，
   虽然不满足 C2，但能立刻用
2. **细化 `relay.exe` 的 P1/P2 部分并先编译验证**（只需 VS，不需 WDK）
3. **在 VM 里先把 WDK 环境搭好**，避免污染本机

---

## 里程碑判定

| 里程碑 | 判定条件 |
|---|---|
| M1「看得见」 | `relay.exe` 能打印出手机产生的真实连接 |
| M2「连得通」 | 每条流 CONNECT 都返回 200 |
| M3「用得上」 | 手机不配任何代理，能正常上网 |
| M4「稳得住」 | 连续 24h 无蓝屏、无断网、无内存泄漏 |
