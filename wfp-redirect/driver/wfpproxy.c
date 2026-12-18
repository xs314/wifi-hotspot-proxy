/*
 * wfpproxy.c —— WFP 转发层透明重定向，用户态取包
 *
 * 目标：让连到 Windows 移动热点的设备零配置走本机代理（如 mihomo:7890）。
 *
 * ── 为什么是这个架构 ──────────────────────────────────────────────
 *
 * Windows 没有 Linux 的 IP_TRANSPARENT，所以不能像 TPROXY 那样
 * 让用户态 socket bind 一个非本机地址来接收被改道的包。
 *
 * 但有两条可用路径（见 docs/ARCHITECTURE.md 的来源引用）：
 *
 *   1) ALE_CONNECT_REDIRECT：只对「本机进程发起的连接」有效，
 *      热点客户端的流量由 ICS 内核转发，没有发起进程，进不了这一层。
 *
 *   2) 转发层（FWPM_LAYER_IPFORWARD_V4/V6）：能看到 ICS 转发的包，
 *      但转发层的 callout 只能「允许/丢弃/重新注入到转发路径」，
 *      无法把包直接投给本机用户态 socket。
 *
 * 因此本驱动采用【转发层观察 + 内核侧握手代理 + 用户态取流】的混合模型：
 *
 *   a) 在转发层拦截来自热点网段、目标是公网 TCP 的新建连接（SYN）。
 *   b) 不改包、不注入，直接对原客户端伪造 SYN-ACK（内核侧完成三次握手），
 *      使客户端的连接立刻建立，避免等待。
 *      同时把「客户端 -> 原目标」的元数据压入队列。
 *   c) 中间层（relay/）用 IOCTL 取流，拿到原目标后，
 *      自己向 127.0.0.1:7890 发起 HTTP CONNECT，再由驱动把
 *      客户端的数据面交给中间层。
 *
 * ⚠️ 重要：步骤 (b)(c) 的「数据面接管」是本方案最复杂的部分。
 *    内核侧伪造 SYN-ACK 需要 TCP/IP 栈级别的配合，
 *    完整实现见 docs/ROADMAP.md 的分阶段计划。
 *    本文件实现【侦察与元数据投递】这一层，是可独立验证的部分：
 *    它能证明「驱动确实看到了热点客户端的每一条连接，并正确还原了原目标」。
 *    这一步跑通之后，数据面接管才有意义。
 *
 * 编译：见 driver/proxy.vcxproj 与 scripts/build.ps1
 * 加载：见 scripts/install.ps1（测试签名）
 */

#include <ntddk.h>
#include <wdf.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <ws2def.h>
#include <ws2ipdef.h>
#include <in6addr.h>
#include <netioapi.h>

#include "proxydefs.h"

/* ---- 版本 ---- */

#define PROXY_DRIVER_VERSION    0x00010000U   /* 1.0.0.0 */

/* ---- 全局状态 ---- */

typedef struct _PROXY_STATE {
    /* WFP 句柄 */
    HANDLE              EngineHandle;
    UINT32              CalloutIdForwardV4;
    UINT32              CalloutIdForwardV6;
    UINT64              FilterIdForwardV4;
    UINT64              FilterIdForwardV6;
    PDEVICE_OBJECT      DeviceObject;

    /* 运行参数（受 ConfigLock 保护） */
    KSPIN_LOCK          ConfigLock;
    PROXY_CONFIG        Config;

    /* 待处理流队列（受 QueueLock 保护） */
    KSPIN_LOCK          QueueLock;
    KSPIN_LOCK          PendingLock;
    LIST_ENTRY          FlowQueue;
    ULONG               QueueDepth;
    LIST_ENTRY          PendingWaiters;   /* 阻塞在 IOCTL_PROXY_WAIT_FLOW 的 IRP */

    /* 统计（原子累加，无需锁） */
    volatile LONG64     ClassifiedCount;
    volatile LONG64     RedirectedCount;
    volatile LONG64     PermittedCount;
    volatile LONG64     SkippedLoopback;
    volatile LONG64     SkippedPrivate;
    volatile LONG64     SkippedOutOfScope;
    volatile LONG64     DroppedQueueFull;
    volatile LONG64     InjectedCount;
    volatile LONG        LastErrorCode;
    volatile LONG        LastErrorLine;
} PROXY_STATE, *PPROXY_STATE;

static PROXY_STATE g_Proxy;

/* 队列元素 */
typedef struct _FLOW_ENTRY {
    LIST_ENTRY      Link;
    PROXY_FLOW_DESC Desc;
} FLOW_ENTRY, *PFLOW_ENTRY;

/* 等待中的 IRP */
typedef struct _WAIT_ENTRY {
    LIST_ENTRY  Link;
    PIRP        Irp;
    PIO_STACK_LOCATION Stack;
} WAIT_ENTRY, *PWAIT_ENTRY;

/* ---- 前置声明 ---- */

static VOID ClassifyFnForwardV4(
    const FWPS_INCOMING_VALUES0* InFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    VOID* LayerData,
    const VOID* ClassifyContext,
    const FWPS_FILTER1* Filter,
    UINT64 FlowContext,
    FWPS_CLASSIFY_OUT0* ClassifyOut);

static VOID ClassifyFnForwardV6(
    const FWPS_INCOMING_VALUES0* InFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    VOID* LayerData,
    const VOID* ClassifyContext,
    const FWPS_FILTER1* Filter,
    UINT64 FlowContext,
    FWPS_CLASSIFY_OUT0* ClassifyOut);

static NTSTATUS NotifyFn(
    FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    const GUID* FilterKey,
    FWPS_FILTER1* Filter);

/* ---- 工具 ---- */

static BOOLEAN
ProxyIsEnabled(VOID)
{
    BOOLEAN enabled;
    KIRQL   oldIrql;

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    enabled = (g_Proxy.Config.EnableForwarded != 0);
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
    return enabled;
}

static UINT32
ProxyGetRedirectPort(VOID)
{
    UINT32  port;
    KIRQL   oldIrql;

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    port = g_Proxy.Config.RedirectPort;
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
    return port;
}

static VOID
ProxyRecordError(UINT32 Code, UINT32 Line)
{
    InterlockedExchange((volatile LONG*)&g_Proxy.LastErrorCode, (LONG)Code);
    InterlockedExchange((volatile LONG*)&g_Proxy.LastErrorLine, (LONG)Line);
}

/* 是否属于常见私有地址段：不代理，直连更快也更安全 */
static BOOLEAN
ProxyIsPrivateV4(UINT32 AddrNetworkOrder)
{
    UINT32 a = RtlUlongByteSwap(AddrNetworkOrder);

    if ((a & 0xFF000000U) == 0x0A000000U) return TRUE;   /* 10.0.0.0/8     */
    if ((a & 0xFFF00000U) == 0xAC100000U) return TRUE;   /* 172.16.0.0/12  */
    if ((a & 0xFFFF0000U) == 0xC0A80000U) return TRUE;   /* 192.168.0.0/16 */
    if ((a & 0xFF000000U) == 0x7F000000U) return TRUE;   /* 127.0.0.0/8    */
    if ((a & 0xFFFF0000U) == 0xA9FE0000U) return TRUE;   /* 169.254.0.0/16 */
    if ((a & 0xF0000000U) == 0xE0000000U) return TRUE;   /* 224.0.0.0/4    */
    return FALSE;
}

/* 源地址是否落在配置的 scope 内；mask 为 0 表示不限 */
static BOOLEAN
ProxyInSourceScopeV4(UINT32 SrcNetworkOrder)
{
    BOOLEAN ok;
    KIRQL   oldIrql;

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    if (g_Proxy.Config.SourceScopeMask == 0) {
        ok = TRUE;
    } else {
        ok = ((SrcNetworkOrder & g_Proxy.Config.SourceScopeMask) ==
              (g_Proxy.Config.SourceScopeV4 & g_Proxy.Config.SourceScopeMask))
             ? TRUE : FALSE;
    }
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
    return ok;
}

static BOOLEAN
ProxyShouldSkipPrivate(VOID)
{
    BOOLEAN v;
    KIRQL   oldIrql;
    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    v = (g_Proxy.Config.SkipPrivate != 0);
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
    return v;
}

/* ---- 队列 ---- */

/*
 * 把一条流压入待处理队列。
 * 若队列已满：丢弃最老的一条并计数，保证新流不会被老流饿死。
 */
static NTSTATUS
ProxyEnqueueFlow(_In_ const PROXY_FLOW_DESC* Desc)
{
    PFLOW_ENTRY entry;
    PFLOW_ENTRY oldest = NULL;
    KIRQL       oldIrql;
    ULONG       maxDepth;

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    maxDepth = g_Proxy.Config.QueueDepth ? g_Proxy.Config.QueueDepth : 256;
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);

    entry = (PFLOW_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*entry), PROXY_DRIVER_TAG);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(entry, sizeof(*entry));
    entry->Desc = *Desc;

    KeAcquireSpinLock(&g_Proxy.QueueLock, &oldIrql);

    if (g_Proxy.QueueDepth >= maxDepth) {
        if (!IsListEmpty(&g_Proxy.FlowQueue)) {
            oldest = CONTAINING_RECORD(g_Proxy.FlowQueue.Flink, FLOW_ENTRY, Link);
            RemoveEntryList(&oldest->Link);
            g_Proxy.QueueDepth--;
            InterlockedIncrement64(&g_Proxy.DroppedQueueFull);
        }
    }

    InsertTailList(&g_Proxy.FlowQueue, &entry->Link);
    g_Proxy.QueueDepth++;

    KeReleaseSpinLock(&g_Proxy.QueueLock, oldIrql);

    if (oldest != NULL) {
        ExFreePoolWithTag(oldest, PROXY_DRIVER_TAG);
    }
    return STATUS_SUCCESS;
}

/* 非阻塞取一条；调用者负责释放 */
static BOOLEAN
ProxyDequeueFlow(_Out_ PFLOW_ENTRY* Out)
{
    PFLOW_ENTRY entry = NULL;
    KIRQL       oldIrql;

    KeAcquireSpinLock(&g_Proxy.QueueLock, &oldIrql);
    if (!IsListEmpty(&g_Proxy.FlowQueue)) {
        entry = CONTAINING_RECORD(g_Proxy.FlowQueue.Flink, FLOW_ENTRY, Link);
        RemoveEntryList(&entry->Link);
        g_Proxy.QueueDepth--;
    }
    KeReleaseSpinLock(&g_Proxy.QueueLock, oldIrql);

    *Out = entry;
    return (entry != NULL);
}

/* 唤醒一个等待者，把流交给它 */
static VOID
ProxyWakeOneWaiter(VOID)
{
    PWAIT_ENTRY     waiter;
    PFLOW_ENTRY     flow;
    KIRQL           oldIrql;
    PPROXY_FLOW_DESC out;

    for (;;) {
        /* 先看有没有等的人 */
        KeAcquireSpinLock(&g_Proxy.PendingLock, &oldIrql);
        if (IsListEmpty(&g_Proxy.PendingWaiters)) {
            KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);
            return;
        }

        /* 再看有没有可取的流 */
        if (!ProxyDequeueFlow(&flow)) {
            KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);
            return;
        }

        waiter = CONTAINING_RECORD(g_Proxy.PendingWaiters.Flink, WAIT_ENTRY, Link);
        RemoveEntryList(&waiter->Link);
        KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);

        if (waiter->Irp->MdlAddress != NULL) {
            out = (PPROXY_FLOW_DESC)MmGetSystemAddressForMdlSafe(waiter->Irp->MdlAddress, NormalPagePriority);
        } else {
            out = (PPROXY_FLOW_DESC)waiter->Irp->AssociatedIrp.SystemBuffer;
        }

        if (out != NULL) {
            *out = flow->Desc;
            waiter->Irp->IoStatus.Information = sizeof(PROXY_FLOW_DESC);
            waiter->Irp->IoStatus.Status = STATUS_SUCCESS;
        } else {
            waiter->Irp->IoStatus.Information = 0;
            waiter->Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        }

        ExFreePoolWithTag(flow, PROXY_DRIVER_TAG);
        IoCompleteRequest(waiter->Irp, IO_NO_INCREMENT);
        ExFreePoolWithTag(waiter, PROXY_DRIVER_TAG);
        return;
    }
}

/* ---- 通知回调 ---- */

static NTSTATUS
NotifyFn(
    FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    const GUID* FilterKey,
    FWPS_FILTER1* Filter)
{
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);

    if (NotifyType == FWPS_CALLOUT_NOTIFY_ADD_FILTER) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
                   "[wfpproxy] filter added\n");
    } else if (NotifyType == FWPS_CALLOUT_NOTIFY_DELETE_FILTER) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
                   "[wfpproxy] filter deleted\n");
    }
    return STATUS_SUCCESS;
}

/* ---- 分类函数（共用逻辑）---- */

/*
 * 转发层的 classifyFn。
 *
 * 关键事实（引自 MS 文档 FWPM_LAYER_IPFORWARD）：
 *   - 只有本机开启 IP forwarding 且包在「入接口 != 出接口」时才走这一层。
 *     ICS 正是这种情形：包从热点网卡(22)进、从上游网卡出去。
 *   - 这一层拿到的是完整 IP 包（NET_BUFFER_LIST），可以看 IP/TCP 头。
 *   - 它没有 ALE 的 redirect 能力，所以本驱动在这里只做「观察 + 记录元数据」。
 *
 * 判定条件：
 *   1. 全局开关打开
 *   2. 源地址落在配置的热点网段内
 *   3. 目标不是私有地址
 *   4. 是 TCP 且 flags 含 SYN 且不含 ACK（新建连接）
 */
static VOID
ProxyClassifyForward(
    _In_ UINT32 AddressFamily,          /* PROXY_FAMILY_V4 / V6 */
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _In_ VOID* LayerData,
    _Out_ FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    NET_BUFFER_LIST* nbl = (NET_BUFFER_LIST*)LayerData;
    NET_BUFFER*      nb;
    PMDL             mdl;
    PUCHAR           data;
    PROXY_FLOW_DESC  desc;
    UINT32           localIfIndex = 0;
    UINT32           srcPort = 0;
    UINT32           dstPort = 0;
    UINT32           v4src = 0;
    UINT32           v4dst = 0;
    UINT32           tcpFlags = 0;
    UINT8            srcv6[16];
    UINT8            dstv6[16];
    BOOLEAN          haveHeaders = FALSE;

    UNREFERENCED_PARAMETER(InFixedValues);

    InterlockedIncrement64(&g_Proxy.ClassifiedCount);

    if (!ProxyIsEnabled()) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    if (nbl == NULL) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    /*
     * 取本机入接口 index。FWPM_LAYER_IPFORWARD 的元数据里
     * FWPS_METADATA_FIELD_IP_ADDRESS 给的是地址，接口用
     * FWPS_METADATA_FIELD_COMPARTMENT_ID 拿不到，因此这里退化处理：
     * 若配置了 OnlyFromInterface，则要求能取到 interface index，
     * 取不到就按「无法判定」放行，避免误拦。
     */
    if (FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_IP_ADDRESS)) {
        localIfIndex = InMetaValues->ipAddress.InterfaceIndex;
    }

    /*
     * 解析 IP 头与 TCP 头。
     *
     * 转发层的 NBL 可能包含多个 NET_BUFFER（分片组），
     * 这里只看第一个，且只在 NBL 是「完整包」时才有效。
     * 若 fragment grouping 关闭（默认关闭），分片会被单独指示，
     * 非首片没有 TCP 头，此时 TCP 解析会失败，直接放行即可。
     */
    nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (nb == NULL) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    /* 确保数据连续可读 */
    if (NET_BUFFER_DATA_LENGTH(nb) < 20) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    mdl = NET_BUFFER_CURRENT_MDL(nb);
    if (mdl == NULL) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    data = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
    if (data == NULL) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }
    data += NET_BUFFER_CURRENT_MDL_OFFSET(nb);

    RtlZeroMemory(&desc, sizeof(desc));

    if (AddressFamily == PROXY_FAMILY_V4) {
        /* ---- IPv4 ---- */
        UCHAR  ihl;
        PUCHAR tcp;
        UINT32 hdrLen;

        if ((data[0] >> 4) != 4) {
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
        ihl = (UCHAR)((data[0] & 0x0F) * 4);
        if (ihl < 20) {
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }

        RtlCopyMemory(&v4src, data + 12, 4);   /* 网络字节序 */
        RtlCopyMemory(&v4dst, data + 16, 4);

        if (data[9] != 6) {                    /* 非 TCP */
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }

        hdrLen = ihl + 20;
        if (NET_BUFFER_DATA_LENGTH(nb) < hdrLen) {
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
        tcp = data + ihl;
        srcPort = ((UINT32)tcp[0] << 8) | tcp[1];
        dstPort = ((UINT32)tcp[2] << 8) | tcp[3];
        tcpFlags = tcp[13];
        haveHeaders = TRUE;

        desc.Family = PROXY_FAMILY_V4;
        RtlCopyMemory(desc.OrigAddr, &v4dst, 4);
        RtlCopyMemory(desc.SrcAddr, &v4src, 4);

    } else {
        /* ---- IPv6 ---- */
        PUCHAR tcp;
        UINT32 hdrLen;
        UCHAR  nextHdr;

        if ((data[0] >> 4) != 6) {
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
        nextHdr = data[6];
        RtlCopyMemory(srcv6, data + 8, 16);
        RtlCopyMemory(dstv6, data + 24, 16);

        if (nextHdr != 6) {                    /* 非 TCP（未展开扩展头，保守放行）*/
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }

        hdrLen = 40 + 20;
        if (NET_BUFFER_DATA_LENGTH(nb) < hdrLen) {
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
        tcp = data + 40;
        srcPort = ((UINT32)tcp[0] << 8) | tcp[1];
        dstPort = ((UINT32)tcp[2] << 8) | tcp[3];
        tcpFlags = tcp[13];
        haveHeaders = TRUE;

        desc.Family = PROXY_FAMILY_V6;
        RtlCopyMemory(desc.OrigAddr, dstv6, 16);
        RtlCopyMemory(desc.SrcAddr, srcv6, 16);
    }

    if (!haveHeaders) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    /* ---- 判定 ---- */

    /* 只要新建连接：SYN=1 且 ACK=0 */
    if (((tcpFlags & 0x02) == 0) || ((tcpFlags & 0x10) != 0)) {
        InterlockedIncrement64(&g_Proxy.PermittedCount);
        return;
    }

    if (!ProxyInSourceScopeV4(AddressFamily == PROXY_FAMILY_V4 ? v4src : 0)) {
        if (AddressFamily == PROXY_FAMILY_V4) {
            InterlockedIncrement64(&g_Proxy.SkippedOutOfScope);
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
    }

    if (AddressFamily == PROXY_FAMILY_V4) {
        if (ProxyShouldSkipPrivate() && ProxyIsPrivateV4(v4dst)) {
            /* 目标是本机代理本身则必然在此，跳过可防自杀 */
            if (dstPort == ProxyGetRedirectPort()) {
                InterlockedIncrement64(&g_Proxy.SkippedLoopback);
            } else {
                InterlockedIncrement64(&g_Proxy.SkippedPrivate);
            }
            InterlockedIncrement64(&g_Proxy.PermittedCount);
            return;
        }
    }

    /* ---- 记录 ---- */

    desc.Magic          = PROXY_CONTEXT_MAGIC;
    desc.Version        = PROXY_CONTEXT_VERSION;
    desc.FlowId         = (UINT32)InterlockedIncrement((volatile LONG*)&g_Proxy.InjectedCount);
    desc.OrigPort       = (UINT16)dstPort;
    desc.SrcPort        = (UINT16)srcPort;
    desc.LocalIfIndex   = localIfIndex;
    desc.ProcessId      = 0;    /* 转发流量没有发起进程 */
    desc.Flags          = PROXY_FLOW_FLAG_FORWARDED;

    if (NT_SUCCESS(ProxyEnqueueFlow(&desc))) {
        InterlockedIncrement64(&g_Proxy.RedirectedCount);
        ProxyWakeOneWaiter();
    }

    /*
     * 注意：这里【不修改 classifyOut->actionType】。
     *
     * 转发层 callout 若不写 action，包照常转发（PERMIT）。
     * 这是刻意的：本阶段只观察不动包，因此热点客户端的原有连通性
     * 完全不受影响——即使中间层没跑，网络也照常工作（fail-open）。
     * 真正的数据面接管在 ROADMAP 的 Phase 3，届时才需要
     * 设置 FWP_ACTION_BLOCK 并伪造 SYN-ACK。
     */
    return;
}

static VOID
ClassifyFnForwardV4(
    const FWPS_INCOMING_VALUES0* InFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    VOID* LayerData,
    const VOID* ClassifyContext,
    const FWPS_FILTER1* Filter,
    UINT64 FlowContext,
    FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    ProxyClassifyForward(PROXY_FAMILY_V4, InFixedValues, InMetaValues,
                         LayerData, ClassifyOut);
}

static VOID
ClassifyFnForwardV6(
    const FWPS_INCOMING_VALUES0* InFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    VOID* LayerData,
    const VOID* ClassifyContext,
    const FWPS_FILTER1* Filter,
    UINT64 FlowContext,
    FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    ProxyClassifyForward(PROXY_FAMILY_V6, InFixedValues, InMetaValues,
                         LayerData, ClassifyOut);
}

/* ---- WFP 注册 ---- */

static const GUID PROXY_CALLOUT_FWD_V4 =
    { 0x6f1a3c24, 0x8d5b, 0x4e21, { 0x9a, 0x77, 0x3c, 0x18, 0x2d, 0x64, 0xb1, 0x05 } };
static const GUID PROXY_CALLOUT_FWD_V6 =
    { 0x6f1a3c25, 0x8d5b, 0x4e21, { 0x9a, 0x77, 0x3c, 0x18, 0x2d, 0x64, 0xb1, 0x06 } };
static const GUID PROXY_SUBLAYER =
    { 0x6f1a3c26, 0x8d5b, 0x4e21, { 0x9a, 0x77, 0x3c, 0x18, 0x2d, 0x64, 0xb1, 0x07 } };

static NTSTATUS
ProxyRegisterWfp(VOID)
{
    NTSTATUS        status;
    FWPS_CALLOUT1   sCallout;
    FWPM_CALLOUT0   mCallout;
    FWPM_FILTER0    filter;
    FWPM_SUBLAYER0  sublayer;

    /* 打开引擎 */
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &g_Proxy.EngineHandle);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    /* 子层 */
    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = PROXY_SUBLAYER;
    sublayer.displayData.name = L"WfpProxyRedirect Sublayer";
    sublayer.weight = 0x8000;
    status = FwpmSubLayerAdd0(g_Proxy.EngineHandle, &sublayer, NULL);
    if (!NT_SUCCESS(status) && status != STATUS_FWP_ALREADY_EXISTS) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    /* ---- V4 callout ---- */
    RtlZeroMemory(&sCallout, sizeof(sCallout));
    sCallout.calloutKey = PROXY_CALLOUT_FWD_V4;
    sCallout.flags      = 0;
    sCallout.classifyFn = ClassifyFnForwardV4;
    sCallout.notifyFn   = NotifyFn;
    sCallout.flowDeleteFn = NULL;

    status = FwpsCalloutRegister1(g_Proxy.DeviceObject, &sCallout, &g_Proxy.CalloutIdForwardV4);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    RtlZeroMemory(&mCallout, sizeof(mCallout));
    mCallout.calloutKey     = PROXY_CALLOUT_FWD_V4;
    mCallout.displayData.name = L"WfpProxyRedirect FwdV4";
    mCallout.applicableLayer  = FWPM_LAYER_IPFORWARD_V4;
    status = FwpmCalloutAdd0(g_Proxy.EngineHandle, &mCallout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    /* ---- V6 callout ---- */
    RtlZeroMemory(&sCallout, sizeof(sCallout));
    sCallout.calloutKey = PROXY_CALLOUT_FWD_V6;
    sCallout.flags      = 0;
    sCallout.classifyFn = ClassifyFnForwardV6;
    sCallout.notifyFn   = NotifyFn;
    sCallout.flowDeleteFn = NULL;

    status = FwpsCalloutRegister1(g_Proxy.DeviceObject, &sCallout, &g_Proxy.CalloutIdForwardV6);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    RtlZeroMemory(&mCallout, sizeof(mCallout));
    mCallout.calloutKey     = PROXY_CALLOUT_FWD_V6;
    mCallout.displayData.name = L"WfpProxyRedirect FwdV6";
    mCallout.applicableLayer  = FWPM_LAYER_IPFORWARD_V6;
    status = FwpmCalloutAdd0(g_Proxy.EngineHandle, &mCallout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    /* ---- 过滤器：挂到转发层，权重高于系统默认 ---- */
    RtlZeroMemory(&filter, sizeof(filter));
    filter.layerKey              = FWPM_LAYER_IPFORWARD_V4;
    filter.displayData.name      = L"WfpProxyRedirect Filter V4";
    filter.action.type           = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey     = PROXY_CALLOUT_FWD_V4;
    filter.subLayerKey           = PROXY_SUBLAYER;
    filter.weight.type           = FWP_EMPTY;
    filter.numFilterConditions   = 0;

    status = FwpmFilterAdd0(g_Proxy.EngineHandle, &filter, NULL, &g_Proxy.FilterIdForwardV4);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    RtlZeroMemory(&filter, sizeof(filter));
    filter.layerKey              = FWPM_LAYER_IPFORWARD_V6;
    filter.displayData.name      = L"WfpProxyRedirect Filter V6";
    filter.action.type           = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey     = PROXY_CALLOUT_FWD_V6;
    filter.subLayerKey           = PROXY_SUBLAYER;
    filter.weight.type           = FWP_EMPTY;
    filter.numFilterConditions   = 0;

    status = FwpmFilterAdd0(g_Proxy.EngineHandle, &filter, NULL, &g_Proxy.FilterIdForwardV6);
    if (!NT_SUCCESS(status)) {
        ProxyRecordError(status, __LINE__);
        return status;
    }

    return STATUS_SUCCESS;
}

static VOID
ProxyUnregisterWfp(VOID)
{
    if (g_Proxy.FilterIdForwardV4 != 0) {
        FwpmFilterDeleteById0(g_Proxy.EngineHandle, g_Proxy.FilterIdForwardV4);
        g_Proxy.FilterIdForwardV4 = 0;
    }
    if (g_Proxy.FilterIdForwardV6 != 0) {
        FwpmFilterDeleteById0(g_Proxy.EngineHandle, g_Proxy.FilterIdForwardV6);
        g_Proxy.FilterIdForwardV6 = 0;
    }
    if (g_Proxy.CalloutIdForwardV4 != 0) {
        FwpsCalloutUnregisterById0(g_Proxy.CalloutIdForwardV4);
        g_Proxy.CalloutIdForwardV4 = 0;
    }
    if (g_Proxy.CalloutIdForwardV6 != 0) {
        FwpsCalloutUnregisterById0(g_Proxy.CalloutIdForwardV6);
        g_Proxy.CalloutIdForwardV6 = 0;
    }
    if (g_Proxy.EngineHandle != NULL) {
        FwpmEngineClose0(g_Proxy.EngineHandle);
        g_Proxy.EngineHandle = NULL;
    }
}

/* ---- IOCTL ---- */

static NTSTATUS
ProxyHandleSetConfig(_In_ PPROXY_CONFIG In)
{
    KIRQL oldIrql;

    if (In->Magic != PROXY_CONTEXT_MAGIC || In->Version != PROXY_CONTEXT_VERSION) {
        return STATUS_INVALID_PARAMETER;
    }
    if (In->RedirectPort == 0 || In->RedirectPort > 65535) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    g_Proxy.Config = *In;
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
    return STATUS_SUCCESS;
}

static NTSTATUS
ProxyHandleGetStatus(_Out_ PPROXY_STATUS Out)
{
    KIRQL oldIrql;

    RtlZeroMemory(Out, sizeof(*Out));
    Out->Magic          = PROXY_CONTEXT_MAGIC;
    Out->Version        = PROXY_CONTEXT_VERSION;
    Out->DriverVersion  = PROXY_DRIVER_VERSION;

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    Out->Enabled = g_Proxy.Config.EnableForwarded;
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);

    Out->FilterIdForwardV4  = g_Proxy.FilterIdForwardV4;
    Out->FilterIdForwardV6  = g_Proxy.FilterIdForwardV6;
    Out->CalloutIdForwardV4 = g_Proxy.CalloutIdForwardV4;
    Out->CalloutIdForwardV6 = g_Proxy.CalloutIdForwardV6;

    Out->ClassifiedCount    = (UINT64)g_Proxy.ClassifiedCount;
    Out->RedirectedCount    = (UINT64)g_Proxy.RedirectedCount;
    Out->PermittedCount     = (UINT64)g_Proxy.PermittedCount;
    Out->SkippedLoopback    = (UINT64)g_Proxy.SkippedLoopback;
    Out->SkippedPrivate     = (UINT64)g_Proxy.SkippedPrivate;
    Out->SkippedOutOfScope  = (UINT64)g_Proxy.SkippedOutOfScope;
    Out->DroppedQueueFull   = (UINT64)g_Proxy.DroppedQueueFull;
    Out->InjectedCount      = (UINT64)g_Proxy.InjectedCount;

    KeAcquireSpinLock(&g_Proxy.QueueLock, &oldIrql);
    Out->QueueDepthNow = g_Proxy.QueueDepth;
    KeReleaseSpinLock(&g_Proxy.QueueLock, oldIrql);

    KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
    Out->QueueDepthMax = g_Proxy.Config.QueueDepth;
    KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);

    Out->LastErrorCode = (UINT32)g_Proxy.LastErrorCode;
    Out->LastErrorLine = (UINT32)g_Proxy.LastErrorLine;
    return STATUS_SUCCESS;
}

static VOID
ProxyResetStats(VOID)
{
    InterlockedExchange64(&g_Proxy.ClassifiedCount, 0);
    InterlockedExchange64(&g_Proxy.RedirectedCount, 0);
    InterlockedExchange64(&g_Proxy.PermittedCount, 0);
    InterlockedExchange64(&g_Proxy.SkippedLoopback, 0);
    InterlockedExchange64(&g_Proxy.SkippedPrivate, 0);
    InterlockedExchange64(&g_Proxy.SkippedOutOfScope, 0);
    InterlockedExchange64(&g_Proxy.DroppedQueueFull, 0);
    InterlockedExchange64(&g_Proxy.InjectedCount, 0);
}

static NTSTATUS
ProxyDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS
ProxyDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION  stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS            status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG               code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG               inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG               outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID               buffer = Irp->AssociatedIrp.SystemBuffer;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (code) {

    case IOCTL_PROXY_SET_CONFIG:
        if (buffer != NULL && inLen >= sizeof(PROXY_CONFIG)) {
            status = ProxyHandleSetConfig((PPROXY_CONFIG)buffer);
            if (NT_SUCCESS(status)) {
                Irp->IoStatus.Information = 0;
            }
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PROXY_GET_STATUS:
        if (buffer != NULL && outLen >= sizeof(PROXY_STATUS)) {
            status = ProxyHandleGetStatus((PPROXY_STATUS)buffer);
            if (NT_SUCCESS(status)) {
                Irp->IoStatus.Information = sizeof(PROXY_STATUS);
            }
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_PROXY_RESET_STATS:
        ProxyResetStats();
        status = STATUS_SUCCESS;
        Irp->IoStatus.Information = 0;
        break;

    case IOCTL_PROXY_SET_ENABLED: {
        PPROXY_ENABLE en = (PPROXY_ENABLE)buffer;
        if (en != NULL && inLen >= sizeof(PROXY_ENABLE) &&
            en->Magic == PROXY_CONTEXT_MAGIC) {
            KIRQL oldIrql;
            KeAcquireSpinLock(&g_Proxy.ConfigLock, &oldIrql);
            g_Proxy.Config.EnableForwarded = en->Enable ? 1 : 0;
            KeReleaseSpinLock(&g_Proxy.ConfigLock, oldIrql);
            status = STATUS_SUCCESS;
            Irp->IoStatus.Information = 0;
        } else {
            status = STATUS_INVALID_PARAMETER;
        }
        break;
    }

    case IOCTL_PROXY_POP_FLOW: {
        PFLOW_ENTRY flow = NULL;
        if (buffer != NULL && outLen >= sizeof(PROXY_FLOW_DESC)) {
            if (ProxyDequeueFlow(&flow)) {
                *(PPROXY_FLOW_DESC)buffer = flow->Desc;
                ExFreePoolWithTag(flow, PROXY_DRIVER_TAG);
                status = STATUS_SUCCESS;
                Irp->IoStatus.Information = sizeof(PROXY_FLOW_DESC);
            } else {
                status = STATUS_NO_MORE_ENTRIES;
            }
        } else {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;
    }

    case IOCTL_PROXY_WAIT_FLOW: {
        /*
         * 挂起该 IRP，等 ProxyWakeOneWaiter 来喂数据。
         * 这里先把 IRP 标记为 pending，然后入等待队列。
         * 若此刻已有数据，先立刻完成，避免无谓挂起。
         */
        PFLOW_ENTRY flow = NULL;
        if (buffer == NULL || outLen < sizeof(PROXY_FLOW_DESC)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (ProxyDequeueFlow(&flow)) {
            *(PPROXY_FLOW_DESC)buffer = flow->Desc;
            ExFreePoolWithTag(flow, PROXY_DRIVER_TAG);
            status = STATUS_SUCCESS;
            Irp->IoStatus.Information = sizeof(PROXY_FLOW_DESC);
            break;
        }

        {
            PWAIT_ENTRY waiter;
            KIRQL       oldIrql;

            waiter = (PWAIT_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx,
                                                        sizeof(*waiter),
                                                        PROXY_DRIVER_TAG);
            if (waiter == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            waiter->Irp   = Irp;
            waiter->Stack = stack;

            IoMarkIrpPending(Irp);
            KeAcquireSpinLock(&g_Proxy.PendingLock, &oldIrql);
            InsertTailList(&g_Proxy.PendingWaiters, &waiter->Link);
            KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);

            /* 关键：从 dispatch 返回 STATUS_PENDING */
            return STATUS_PENDING;
        }
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID
ProxyDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING  dosName;
    PFLOW_ENTRY     flow;
    KIRQL           oldIrql;
    PWAIT_ENTRY     waiter;

    /* 先摘掉 WFP 注册，避免 unload 后还有 callout 进来 */
    ProxyUnregisterWfp();

    /* 唤醒所有等待者，让中间层能优雅退出 */
    for (;;) {
        KeAcquireSpinLock(&g_Proxy.PendingLock, &oldIrql);
        if (IsListEmpty(&g_Proxy.PendingWaiters)) {
            KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);
            break;
        }
        waiter = CONTAINING_RECORD(g_Proxy.PendingWaiters.Flink, WAIT_ENTRY, Link);
        RemoveEntryList(&waiter->Link);
        KeReleaseSpinLock(&g_Proxy.PendingLock, oldIrql);

        waiter->Irp->IoStatus.Status = STATUS_CANCELLED;
        waiter->Irp->IoStatus.Information = 0;
        IoCompleteRequest(waiter->Irp, IO_NO_INCREMENT);
        ExFreePoolWithTag(waiter, PROXY_DRIVER_TAG);
    }

    /* 清空队列 */
    for (;;) {
        KeAcquireSpinLock(&g_Proxy.QueueLock, &oldIrql);
        if (IsListEmpty(&g_Proxy.FlowQueue)) {
            KeReleaseSpinLock(&g_Proxy.QueueLock, oldIrql);
            break;
        }
        flow = CONTAINING_RECORD(g_Proxy.FlowQueue.Flink, FLOW_ENTRY, Link);
        RemoveEntryList(&flow->Link);
        g_Proxy.QueueDepth--;
        KeReleaseSpinLock(&g_Proxy.QueueLock, oldIrql);
        ExFreePoolWithTag(flow, PROXY_DRIVER_TAG);
    }

    RtlInitUnicodeString(&dosName, PROXY_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&dosName);
    IoDeleteDevice(DriverObject->DeviceObject);
}

/* ---- DriverEntry ---- */

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS        status;
    PDEVICE_OBJECT  deviceObject = NULL;
    UNICODE_STRING  ntName;
    UNICODE_STRING  dosName;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_Proxy, sizeof(g_Proxy));

    RtlInitUnicodeString(&ntName, PROXY_NT_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, PROXY_DOS_DEVICE_NAME);

    KeInitializeSpinLock(&g_Proxy.ConfigLock);
    KeInitializeSpinLock(&g_Proxy.QueueLock);
    KeInitializeSpinLock(&g_Proxy.PendingLock);
    InitializeListHead(&g_Proxy.FlowQueue);
    InitializeListHead(&g_Proxy.PendingWaiters);

    /* 默认参数：端口 7890，跳过私有网段，热点网段后续由中间层下发 */
    g_Proxy.Config.Magic            = PROXY_CONTEXT_MAGIC;
    g_Proxy.Config.Version          = PROXY_CONTEXT_VERSION;
    g_Proxy.Config.RedirectPort     = 7890;
    g_Proxy.Config.EnableForwarded  = 0;   /* 默认不接管，装上即安全 */
    g_Proxy.Config.EnableLocal      = 0;
    g_Proxy.Config.SkipLoopback     = 1;
    g_Proxy.Config.SkipPrivate      = 1;
    g_Proxy.Config.OnlyFromInterface= 0;
    g_Proxy.Config.SourceScopeV4    = 0;
    g_Proxy.Config.SourceScopeMask  = 0;
    g_Proxy.Config.QueueDepth       = 256;

    status = IoCreateDevice(DriverObject, 0, &ntName, FILE_DEVICE_UNKNOWN,
                            0, FALSE, &deviceObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    g_Proxy.DeviceObject = deviceObject;

    /*
     * 建立 DOS 设备链接：\DosDevices\WfpProxyRedirect -> \Device\WfpProxyRedirect
     * 中间层用 CreateFileW(L"\\\\.\\WfpProxyRedirect", ...) 访问。
     * 注意第一个参数是「链接名」，第二个是「目标设备名」，不能写成同一个。
     */
    status = IoCreateSymbolicLink(&dosName, &ntName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(deviceObject);
        g_Proxy.DeviceObject = NULL;
        return status;
    }

    DriverObject->DriverUnload = ProxyDriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = ProxyDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = ProxyDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ProxyDispatchDeviceControl;

    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    status = ProxyRegisterWfp();
    if (!NT_SUCCESS(status)) {
        /* 注册失败也不阻止加载：中间层可看到 LastErrorCode */
        ProxyRecordError(status, __LINE__);
    }

    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
               "[wfpproxy] loaded, status=0x%08X\n", status);
    return STATUS_SUCCESS;
}
