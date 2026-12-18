/*
 * proxydefs.h
 *
 * 驱动 <-> 中间层 的共享契约。
 *
 * 这个头文件必须能被两边同时包含：
 *   - 驱动侧：WDK 内核环境（wdm.h + fwpsk.h）
 *   - 中间层：用户态（winsock2.h / ws2def.h）
 *
 * 因此这里只使用最基础的整数类型，不依赖任何 C 运行库，
 * 也不得包含 wdm.h / windows.h —— 由包含者提前提供。
 *
 * 关键设计：g_RedirectContext 会被驱动写进
 * FWPS_CONNECT_REQUEST0::localRedirectContext（ALE 路径）
 * 或由驱动自行在每次重定向时填充（转发层路径），
 * 然后中间层通过 IOCTL 队列取回。
 *
 * 本实现走【转发层 + 用户态取包】路线，见 docs/ARCHITECTURE.md。
 * 转发层没有 localRedirectContext 这种内建载体，
 * 因此原始目标由驱动通过 IOCTL 队列显式投递给中间层。
 *
 * 所有结构固定宽度、显式对齐、无指针，保证内核/用户态逐字节一致。
 */

#ifndef _PROXYDEFS_H_
#define _PROXYDEFS_H_

/* ---- 版本与标识 ---- */

#define PROXY_DRIVER_TAG        'gRoP'
#define PROXY_CONTEXT_MAGIC     0x50525843U  /* 'PRXC' */
#define PROXY_CONTEXT_VERSION   1U

#define PROXY_NT_DEVICE_NAME    L"\\Device\\WfpProxyRedirect"
#define PROXY_DOS_DEVICE_NAME   L"\\DosDevices\\WfpProxyRedirect"

/*
 * IOCTL 定义。手工推导 CTL_CODE 以免用户态必须包含 ctl_code.h。
 *   CTL_CODE(DeviceType, Function, Method, Access)
 *   DeviceType = FILE_DEVICE_UNKNOWN (0x22)
 *   Method     = METHOD_BUFFERED   (0)
 *   Access     = FILE_ANY_ACCESS   (0)
 */
#define PROXY_DEVICE_TYPE       0x00000022U
#define PROXY_CTL_BASE          0x800U

#define PROXY_CTL_CODE(fn) \
    ((PROXY_DEVICE_TYPE << 16) | ((fn) << 2) | 0 | 0)

/* 设置/更新运行参数；入参 PROXY_CONFIG；返回 PROXY_STATUS */
#define IOCTL_PROXY_SET_CONFIG      PROXY_CTL_CODE(PROXY_CTL_BASE + 0)
/* 查询当前参数与统计；返回 PROXY_STATUS */
#define IOCTL_PROXY_GET_STATUS      PROXY_CTL_CODE(PROXY_CTL_BASE + 1)
/* 清空统计计数；返回 PROXY_STATUS */
#define IOCTL_PROXY_RESET_STATS     PROXY_CTL_CODE(PROXY_CTL_BASE + 2)
/* 热开关拦截；入参 PROXY_ENABLE */
#define IOCTL_PROXY_SET_ENABLED     PROXY_CTL_CODE(PROXY_CTL_BASE + 3)

/*
 * 以下两个 IOCTL 用于【取包】模型：
 * 驱动拦截到一条需要代理的新连接（SYN）后，把原目标元数据压入队列，
 * 同时在内核侧直接替客户端与 127.0.0.1:7890 完成握手（见架构文档），
 * 中间层轮询/等待队列拿到原目标，即可按 HTTP CONNECT 转发。
 *
 * IOCTL_PROXY_WAIT_FLOW：阻塞等待一条待处理流；入参 PROXY_WAIT_ARG，
 *                        出参 PROXY_FLOW_DESC。无流时返回 STATUS_PENDING，
 *                        由驱动在 Completing 后返回 STATUS_SUCCESS。
 * IOCTL_PROXY_POP_FLOW ：非阻塞取一条；无流时返回 STATUS_NO_MORE_ENTRIES。
 */
#define IOCTL_PROXY_WAIT_FLOW       PROXY_CTL_CODE(PROXY_CTL_BASE + 4)
#define IOCTL_PROXY_POP_FLOW        PROXY_CTL_CODE(PROXY_CTL_BASE + 5)

/* ---- 原始目标 ---- */

#define PROXY_FAMILY_V4    2
#define PROXY_FAMILY_V6    23

/*
 * 强制 1 字节对齐。
 *
 * 这不是可选项：本头文件同时被内核驱动和用户态中间层包含，
 * 两边的默认对齐规则（尤其是 UINT64 在 32/64 位下的 padding）
 * 一旦不同，同一个 IOCTL 缓冲区在两边的字段偏移就会错位，
 * 表现为「驱动说原目标端口是 443，中间层读到 0」这类难查的 bug。
 *
 * 显式 pack(1) 后，布局只由字段顺序决定，与编译器无关。
 * 末尾的静态断言会再次兜底验证。
 */
#pragma pack(push, 1)



/*
 * PROXY_FLOW_DESC：驱动交给中间层的一条待代理流。
 *
 * 设计要点：驱动只描述「谁要去哪」，不搬运 payload。
 * 真正拿数据的方式是中间层自己 accept 那条被改道到
 * 127.0.0.1:7890 的连接——因为包已经在入站路径上，
 * 用户态 accept 后即可正常收发。
 */
typedef struct _PROXY_FLOW_DESC {
    UINT32  Magic;
    UINT32  Version;
    UINT32  Family;         /* PROXY_FAMILY_V4 / PROXY_FAMILY_V6 */
    UINT32  FlowId;         /* 驱动内部分配的唯一流 ID */

    UINT16  OrigPort;       /* 原始目标端口，主机字节序 */
    UINT16  Reserved0;
    UINT8   OrigAddr[16];   /* 原始目标地址；V4 用前 4 字节 */

    UINT16  SrcPort;        /* 客户端源端口，主机字节序 */
    UINT16  Reserved1;
    UINT8   SrcAddr[16];    /* 客户端地址 */

    UINT32  LocalIfIndex;   /* 收到包的本机接口（如热点 ifIndex 22） */
    UINT32  ProcessId;      /* 发起进程；转发流量通常为 0 = system */

    UINT32  Flags;          /* PROXY_FLOW_FLAG_* */
    UINT32  Reserved2;
} PROXY_FLOW_DESC, *PPROXY_FLOW_DESC;

#define PROXY_FLOW_FLAG_FORWARDED   0x00000001U  /* 来自转发层（LAN 客户端）*/
#define PROXY_FLOW_FLAG_LOOPBACK    0x00000002U  /* 来自 ALE 层本机应用 */

typedef struct _PROXY_WAIT_ARG {
    UINT32  Magic;
    UINT32  Version;
    UINT32  TimeoutMs;      /* 0 = 无限等待 */
    UINT32  Reserved;
} PROXY_WAIT_ARG, *PPROXY_WAIT_ARG;

/* ---- 配置 ---- */

typedef struct _PROXY_CONFIG {
    UINT32  Magic;
    UINT32  Version;
    UINT32  RedirectPort;       /* 代理监听端口，主机字节序，通常 7890 */
    UINT32  EnableForwarded;    /* 1 = 接管热点客户端（转发层）*/

    UINT32  EnableLocal;        /* 1 = 接管本机应用（ALE 层）*/
    UINT32  SkipLoopback;       /* 1 = 不处理目标为回环的连接 */
    UINT32  SkipPrivate;        /* 1 = 不处理目标是私有地址 */
    UINT32  OnlyFromInterface;  /* 非 0 = 只处理该 ifIndex 入站的包 */

    UINT32  SourceScopeV4;      /* 网络字节序，如 192.168.137.0 */
    UINT32  SourceScopeMask;    /* 网络字节序，如 255.255.255.0；0=不限 */
    UINT32  QueueDepth;         /* 待处理流队列上限，默认 256 */
    UINT32  Reserved0;
} PROXY_CONFIG, *PPROXY_CONFIG;

typedef struct _PROXY_ENABLE {
    UINT32  Magic;
    UINT32  Version;
    UINT32  Enable;             /* 0 / 1 */
    UINT32  Reserved;
} PROXY_ENABLE, *PPROXY_ENABLE;

/* ---- 状态与统计 ---- */

typedef struct _PROXY_STATUS {
    UINT32  Magic;
    UINT32  Version;
    UINT32  Enabled;
    UINT32  DriverVersion;

    UINT32  FilterIdForwardV4;
    UINT32  FilterIdForwardV6;
    UINT32  CalloutIdForwardV4;
    UINT32  CalloutIdForwardV6;

    UINT64  ClassifiedCount;
    UINT64  RedirectedCount;
    UINT64  PermittedCount;
    UINT64  SkippedLoopback;
    UINT64  SkippedPrivate;
    UINT64  SkippedOutOfScope;
    UINT64  DroppedQueueFull;
    UINT64  InjectedCount;

    UINT32  QueueDepthNow;
    UINT32  QueueDepthMax;

    UINT32  LastErrorCode;
    UINT32  LastErrorLine;
    UINT32  Reserved0;
    UINT32  Reserved1;
} PROXY_STATUS, *PPROXY_STATUS;

#pragma pack(pop)

/* ---- 静态断言（C11 / C++ 通用）---- */

#if defined(__cplusplus)
#  define PROXY_STATIC_ASSERT(c, m) static_assert(c, m)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define PROXY_STATIC_ASSERT(c, m) _Static_assert(c, m)
#else
#  define PROXY_STATIC_ASSERT(c, m)
#endif

/*
 * 期望值按 pack(1) 逐字节累加：
 *   FLOW_DESC : 4*4 + 2+2 + 16 + 2+2 + 16 + 4*4 = 72
 *   WAIT_ARG  : 4*4                             = 16
 *   CONFIG    : 4*12                            = 48
 *   ENABLE    : 4*4                             = 16
 *   STATUS    : 4*8 + 8*8 + 4*6                 = 120
 * 任一不符说明有人改了字段却没同步这里，直接编译失败比跑起来读到脏数据好。
 */
PROXY_STATIC_ASSERT(sizeof(PROXY_FLOW_DESC) == 72,  "PROXY_FLOW_DESC must be 72 bytes");
PROXY_STATIC_ASSERT(sizeof(PROXY_WAIT_ARG) == 16,   "PROXY_WAIT_ARG must be 16 bytes");
PROXY_STATIC_ASSERT(sizeof(PROXY_CONFIG) == 48,     "PROXY_CONFIG must be 48 bytes");
PROXY_STATIC_ASSERT(sizeof(PROXY_ENABLE) == 16,     "PROXY_ENABLE must be 16 bytes");
PROXY_STATIC_ASSERT(sizeof(PROXY_STATUS) == 120,    "PROXY_STATUS must be 120 bytes");

#endif /* _PROXYDEFS_H_ */
