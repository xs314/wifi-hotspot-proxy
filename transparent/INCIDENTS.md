# 全量模式稳定性记录

## 2026-11-13 Rust 手机 IPv6 与全量对照

限定DNS映射/fake-IP接管经Rust DIRECT后，用户确认IPv6-only、ip.sb、微信/抖音/通话正常。扩大至公网IPv4全量捕获后，用户报告微信再次异常、视频号不可用。停止该轮、清理会话并回到限定模式，用户确认微信恢复。**全量捕获仍然失败**，没有因改用Rust就宣布解决。

默认改为兼容策略：DNS映射连接内置直连，未映射IPv4继续ICS。手机IPv6域名访问成功不代表原生IPv6或全流量代理。首轮与失败轮报告保存在logs/phone-gateway-first.json和logs/phone-gateway-full-failed.json。全量中观察到大量TCP重置，但未证明唯一根因；驱动错误0也不能排除WFP/ICS路径或应用协议问题。

**当前全量接管已停止，不能作为已验收的日常网关。**

## 微信与容量问题

- 用户先确认浏览器、Google、YouTube 可用，随后报告微信无法使用。
- 停止接管并重连热点后，用户确认微信恢复。
- 原全量日志显示：关闭中的 TCP 映射误占用 2048 活动名额；短事务 DNS 按源端口创建长寿命 UDP 会话，占满 128 名额。
- 已修正：TCP 活动集合与 240 秒隔离状态分开计量；DNS 独立有界工作池。新增 2200 条关闭流和 192 次 DNS 突发回归。
- 用户确认容量修复后微信恢复，但通话仍中断。

## UDP 通话问题

- 原先按每个目标地址/端口创建 SOCKS5 UDP association，可能破坏同一个手机 UDP 端口的打洞映射；还错误地过滤来自不同端口的合法 UDP 回包。
- 已改为按手机 IP+源端口复用 association，并保留 SOCKS 回包的实际源地址/端口。本机验证 mihomo 会还原 fake-IP；源码 `tunnel/connection.go` 有对应 DestinationNAT 还原。
- 用户曾短时报告通话正常，随后又报告微信整体异常、反复中断。**以后续负面反馈为准，通话验收失败。**
- 最近一次全量日志：TCP 活动仅约 10–14、没有名额耗尽，但出现 39 次拒绝和 40 次 UDP dropped；记录包含待发队列溢出。说明容量修复不足以证明通话稳定。
- 本地又定位到发送循环每发最多 16 包后可能阻塞等接收 100ms，存在单向媒体限速/队列堆积问题。已改成 socket 唤醒和非阻塞收发，新增有发送无回包的媒体回归测试。
- 该改动尚未再次用用户的日常热点跑微信通话，不宣称已解决问题。

## 当前状态与验证纪律

- 已停止全量接管，监听、临时防火墙规则、会话收据已清理。
- 随后只对 198.19.255.254:18080 开启过隔离测速；微信和普通流量沿用原热点。测速完成后也已停止并清理。
- 下一轮先做独立 UDP 长时间/压力测试、确认规则与远端代理能力，再安排有边界的手机验证。短时浏览器成功、单元测试成功、一次通话正常均不能代替稳定性验收。
- 不自动重新启用日常全量接管。

## 隔离测速退出问题

- 隔离 Benchmark 模式最初没有轮询 stop 文件，正常 Stop 等待超过 25 秒。
- 已核实精确会话、父子进程和命令行，只结束该测速 Python 工作者，使原启动脚本完成 Node/防火墙清理；会话、两个监听、规则与收据均为空。
- 已修正限定/Benchmark 模式的 stop-file 检查与持续运行 deadline，新增启动/停止回归。当前 52 项测试通过。

## 2026-11-13：微信与 Clash 社区记录复核

本轮只研究公开记录并补充Rust离线DIRECT TCP候选，没有改动FlClash模式、DNS、TUN或手机流量。

| 来源 | 原始现象与证据强度 | 对本项目的意义 |
| --- | --- | --- |
| [Clash Verge Rev #1762](https://github.com/clash-verge-rev/clash-verge-rev/issues/1762) | Windows TUN/gVisor下微信图片、文件慢，作者已加进程DIRECT；讨论出现IPv6不可达日志、DNS/fake-IP线索、macOS进程排除反馈。没有统一已确认修复；关闭issue不等于全部症状修复。 | DIRECT仅决定出站，不能排除入站/解析/协议栈影响。当前项目不使用TUN，不能照搬stack或进程排除配置。 |
| [FlClash #1730](https://github.com/chen08209/FlClash/issues/1730) | Android fake-IP与DIRECT下，小程序十多分钟后无网络；用户建议应用绕过。维护者因缺少复测/信息而关闭，不是已确认修复。 | 应区分原生路径旁路和代理内DIRECT；热点网关没有手机微信进程信息，不能用本机PROCESS-NAME识别。 |
| [OpenClash #936](https://github.com/vernesong/OpenClash/issues/936) | 2020年语音/视频通话无法连接；维护者建议检查UDP支持并尝试TUN，报告者称Redir-Host/TUN恢复。历史案例，不能证明当前版本仍有同一bug。 | 通话应独立验证UDP、NAT映射与DNS路径；网页/TCP成功不足以证明可用。 |
| [Clash Verge Rev #7511](https://github.com/clash-verge-rev/clash-verge-rev/issues/7511) | 2026年Windows mixed TUN/QUIC间歇断流；用户A/B称system或关闭浏览器QUIC后改善，维护者要求向内核反馈。 | 是对照测试线索，不是本项目WinDivert路径或抖音故障的根因证据。不能把浏览器策略当作手机抖音修复。 |

官方DNS文档区分[fake-IP过滤](https://wiki.metacubex.one/config/dns/#fake-ip-filter)和[DIRECT解析服务器](https://wiki.metacubex.one/config/dns/#direct-nameserver)。域名选DIRECT仍可能经过fake-IP、DNS和入站数据面；返回真实IP也不会自动绕过代理。域名规则还可能漏掉应用直接使用的IP。

### 下一轮隔离顺序

1. 记录普通ICS的微信文字/图片/通话与抖音基线，排除原热点/上游本来就慢。
2. 准备本程序接管后直接出站的TCP/UDP路径；先使用可回滚的真实IP/DNS策略。当前只有DIRECT TCP候选，不启动未完成的UDP日常路径。
3. 在相同客户端、DNS结果和测试负载下比较内置直连与mihomo DIRECT；随后单独增加fake-IP、IPv6目标、远端代理等变量，避免同时改变配置而失去判断依据。
4. 同步记录每客户端/流的DNS时间、建连时间、UDP映射/重连、排队时长、丢包、TCP重传/重置、CPU与资源回收趋势。若内置直连仍异常，继续查WFP/ICS/NAT和本程序；若只在mihomo路径异常，再查对应上游协议/配置。
5. 延长通话并同时制造另一设备的下载负载，核查公平调度与排队抖动。需要真实手机时再安排测试；不用回环测试代替应用验收。
