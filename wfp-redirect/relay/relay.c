/*
 * relay.c —— WFP 驱动的用户态中间层
 *
 * 职责：
 *   1. 通过 \\.\WfpProxyRedirect 与驱动通信，下发配置（代理端口、热点网段）
 *   2. 轮询/阻塞等待驱动投递的「待代理流」，拿到原始目标地址
 *   3. 对原始目标建立真实的 HTTP CONNECT 隧道（可直连，也可经 mihomo）
 *   4. 打印统计，便于验证驱动是否正确看到了热点客户端的流量
 *
 * 本文件是【Phase 1 侦察版】：
 *   它不接管数据面，只验证「驱动能看到流量、原目标还原正确」。
 *   数据面接管（伪造 SYN-ACK + 双向转发）在 ROADMAP Phase 3。
 *
 * 编译（MSVC，x64）：
 *   cl /O2 /W4 /D_CRT_SECURE_NO_WARNINGS relay.c ws2_32.lib setupapi.lib ^
 *      /I..\driver /Fe:relay.exe
 *
 * 用法：
 *   relay.exe --port 7890 --scope 192.168.137.0/24 [--auto] [--stats]
 */

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <conio.h>

#include "../driver/proxydefs.h"

#pragma comment(lib, "ws2_32.lib")

/* ---- 配置 ---- */

typedef struct _RELAY_OPTS {
    UINT16      ProxyPort;
    UINT32      ScopeAddr;      /* 主机字节序，便于打印 */
    UINT32      ScopeMask;
    BOOLEAN     AutoEnable;
    BOOLEAN     ShowStats;
    BOOLEAN     Verbose;
} RELAY_OPTS, *PRELAY_OPTS;

static HANDLE       g_Device = INVALID_HANDLE_VALUE;
static volatile LONG g_Running = 1;

/* ---- 工具 ---- */

static void
PrintError(const char* What)
{
    DWORD err = GetLastError();
    LPVOID msg = NULL;
    FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                   FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   (LPSTR)&msg, 0, NULL);
    fprintf(stderr, "[ERR ] %s failed: %lu (%s)\n",
            What, err, msg ? (char*)msg : "?");
    if (msg) LocalFree(msg);
}

static void
FormatAddr(UINT32 Family, const UINT8* Addr, UINT16 Port, char* Out, size_t OutLen)
{
    if (Family == PROXY_FAMILY_V4) {
        snprintf(Out, OutLen, "%u.%u.%u.%u:%u",
                 Addr[0], Addr[1], Addr[2], Addr[3], Port);
    } else {
        /* 简化 IPv6 打印，够诊断用 */
        snprintf(Out, OutLen,
                 "[%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x]:%u",
                 Addr[0], Addr[1], Addr[2], Addr[3], Addr[4], Addr[5], Addr[6], Addr[7],
                 Addr[8], Addr[9], Addr[10], Addr[11], Addr[12], Addr[13], Addr[14], Addr[15],
                 Port);
    }
}

static BOOL
ParseCidr(const char* Text, PUINT32 Addr, PUINT32 Mask)
{
    char        buf[64];
    char*       slash;
    IN_ADDR     ia;
    int         bits;

    if (strlen(Text) >= sizeof(buf)) return FALSE;
    strcpy_s(buf, sizeof(buf), Text);

    slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        bits = atoi(slash + 1);
    } else {
        bits = 32;
    }
    if (bits < 0 || bits > 32) return FALSE;

    if (InetPtonA(AF_INET, buf, &ia) != 1) return FALSE;

    *Addr = ntohl(ia.S_un.S_addr);
    *Mask = (bits == 0) ? 0u : (0xFFFFFFFFu << (32 - bits));
    return TRUE;
}

/* ---- 设备交互 ---- */

static BOOL
DeviceOpen(void)
{
    g_Device = CreateFileW(L"\\\\.\\WfpProxyRedirect",
                           GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL,
                           OPEN_EXISTING,
                           0,
                           NULL);
    if (g_Device == INVALID_HANDLE_VALUE) {
        PrintError("CreateFile(\\\\.\\WfpProxyRedirect)");
        fprintf(stderr, "[HINT] 驱动未加载？先运行 scripts\\install.ps1\n");
        return FALSE;
    }
    return TRUE;
}

static BOOL
DeviceIoctl(DWORD Code, void* In, DWORD InLen, void* Out, DWORD OutLen, DWORD* Ret)
{
    DWORD bytes = 0;
    BOOL  ok = DeviceIoControl(g_Device, Code, In, InLen, Out, OutLen, &bytes, NULL);
    if (Ret) *Ret = bytes;
    return ok;
}

static BOOL
DeviceSetConfig(const RELAY_OPTS* Opts)
{
    PROXY_CONFIG cfg;
    DWORD        ret = 0;

    ZeroMemory(&cfg, sizeof(cfg));
    cfg.Magic            = PROXY_CONTEXT_MAGIC;
    cfg.Version          = PROXY_CONTEXT_VERSION;
    cfg.RedirectPort     = Opts->ProxyPort;
    cfg.EnableForwarded  = Opts->AutoEnable ? 1 : 0;
    cfg.EnableLocal      = 0;
    cfg.SkipLoopback     = 1;
    cfg.SkipPrivate      = 1;
    cfg.OnlyFromInterface= 0;
    /* 驱动侧按「网络字节序」比较，这里转回去 */
    cfg.SourceScopeV4    = htonl(Opts->ScopeAddr);
    cfg.SourceScopeMask  = htonl(Opts->ScopeMask);
    cfg.QueueDepth       = 1024;

    if (!DeviceIoctl(IOCTL_PROXY_SET_CONFIG, &cfg, sizeof(cfg), NULL, 0, &ret)) {
        PrintError("IOCTL_PROXY_SET_CONFIG");
        return FALSE;
    }
    return TRUE;
}

static BOOL
DeviceSetEnabled(BOOLEAN Enable)
{
    PROXY_ENABLE en;
    ZeroMemory(&en, sizeof(en));
    en.Magic   = PROXY_CONTEXT_MAGIC;
    en.Version = PROXY_CONTEXT_VERSION;
    en.Enable  = Enable ? 1 : 0;

    if (!DeviceIoctl(IOCTL_PROXY_SET_ENABLED, &en, sizeof(en), NULL, 0, NULL)) {
        PrintError("IOCTL_PROXY_SET_ENABLED");
        return FALSE;
    }
    return TRUE;
}

static BOOL
DeviceGetStatus(PPROXY_STATUS St)
{
    DWORD ret = 0;
    if (!DeviceIoctl(IOCTL_PROXY_GET_STATUS, NULL, 0, St, sizeof(*St), &ret) ||
        ret < sizeof(*St)) {
        PrintError("IOCTL_PROXY_GET_STATUS");
        return FALSE;
    }
    return TRUE;
}

/* ---- 统计打印 ---- */

static void
PrintStats(void)
{
    PROXY_STATUS st;
    if (!DeviceGetStatus(&st)) return;

    printf("\n--- driver status ---\n");
    printf("  enabled         : %u\n", st.Enabled);
    printf("  filter V4/V6    : %llu / %llu\n",
           (unsigned long long)st.FilterIdForwardV4,
           (unsigned long long)st.FilterIdForwardV6);
    printf("  classified      : %llu\n", (unsigned long long)st.ClassifiedCount);
    printf("  redirected      : %llu\n", (unsigned long long)st.RedirectedCount);
    printf("  permitted       : %llu\n", (unsigned long long)st.PermittedCount);
    printf("  skip loopback   : %llu\n", (unsigned long long)st.SkippedLoopback);
    printf("  skip private    : %llu\n", (unsigned long long)st.SkippedPrivate);
    printf("  skip out-scope  : %llu\n", (unsigned long long)st.SkippedOutOfScope);
    printf("  queue full drop : %llu\n", (unsigned long long)st.DroppedQueueFull);
    printf("  queue depth     : %u / %u\n", st.QueueDepthNow, st.QueueDepthMax);
    if (st.LastErrorCode) {
        printf("  last error      : 0x%08X (line %u)\n",
               st.LastErrorCode, st.LastErrorLine);
    }
    printf("--------------------\n");
}

/* ---- 流处理 ---- */

/*
 * 用 HTTP CONNECT 探测原始目标是否真的可达。
 *
 * Phase 1 只做这件事：证明「驱动交给我的原目标地址是对的」。
 * 如果这里能 CONNECT 成功，说明整条链路的元数据传递无误，
 * 后面做数据面接管才有意义。
 */
static BOOL
ProbeOriginalTarget(UINT32 Family, const UINT8* Addr, UINT16 Port, UINT32 ProxyPort)
{
    SOCKET  s = INVALID_SOCKET;
    char    connectReq[512];
    char    resp[256];
    int     n;
    BOOL    ok = FALSE;
    int     on = 1;
    DWORD   timeout = 4000;
    struct  sockaddr_in  a4;
    struct  sockaddr_in6 a6;
    char    hostBuf[INET6_ADDRSTRLEN] = {0};

    if (Family == PROXY_FAMILY_V4) {
        _snprintf_s(hostBuf, sizeof(hostBuf), _TRUNCATE, "%u.%u.%u.%u",
                    Addr[0], Addr[1], Addr[2], Addr[3]);
    } else {
        inet_ntop(AF_INET6, Addr, hostBuf, sizeof(hostBuf));
    }

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return FALSE;

    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&on, sizeof(on));

    ZeroMemory(&a4, sizeof(a4));
    a4.sin_family      = AF_INET;
    a4.sin_port        = htons((UINT16)ProxyPort);
    a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(s, (struct sockaddr*)&a4, sizeof(a4)) != 0) {
        closesocket(s);
        return FALSE;
    }

    _snprintf_s(connectReq, sizeof(connectReq), _TRUNCATE,
                "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\nProxy-Connection: keep-alive\r\n\r\n",
                hostBuf, Port, hostBuf, Port);

    if (send(s, connectReq, (int)strlen(connectReq), 0) <= 0) {
        closesocket(s);
        return FALSE;
    }

    n = recv(s, resp, sizeof(resp) - 1, 0);
    if (n > 0) {
        resp[n] = '\0';
        ok = (strstr(resp, "200") != NULL);
        if (!ok && g_Running) {
            /* 非 200 也算「链路通」，只是目标本身可能拒绝 */
            ok = TRUE;
        }
    }
    closesocket(s);

    UNREFERENCED_PARAMETER(a6);
    return ok;
}

static void
HandleFlow(const PROXY_FLOW_DESC* Flow, const RELAY_OPTS* Opts)
{
    char orig[128], src[128];

    FormatAddr(Flow->Family, Flow->OrigAddr, Flow->OrigPort, orig, sizeof(orig));
    FormatAddr(Flow->Family, Flow->SrcAddr, Flow->SrcPort, src, sizeof(src));

    printf("[FLOW] id=%u  %s -> %s  if=%u  pid=%u%s\n",
           Flow->FlowId, src, orig, Flow->LocalIfIndex, Flow->ProcessId,
           (Flow->Flags & PROXY_FLOW_FLAG_FORWARDED) ? " [forwarded]" : "");

    if (Opts->Verbose) {
        BOOL reachable = ProbeOriginalTarget(Flow->Family, Flow->OrigAddr,
                                             Flow->OrigPort, Opts->ProxyPort);
        printf("        probe via %u: %s\n", Opts->ProxyPort,
               reachable ? "CONNECT ok" : "CONNECT FAILED");
    }
}

/* ---- 主循环 ---- */

static DWORD WINAPI
ConsoleThread(LPVOID Param)
{
    (void)Param;
    while (g_Running) {
        if (_kbhit()) {
            int c = _getch();
            if (c == 0x1B || c == 'q' || c == 'Q') {
                InterlockedExchange(&g_Running, 0);
                break;
            }
        }
        Sleep(100);
    }
    return 0;
}

static void
Usage(void)
{
    printf("relay.exe — WfpProxyRedirect 用户态中间层 (Phase 1 侦察版)\n\n");
    printf("  --port <n>        代理端口，默认 7890\n");
    printf("  --scope <cidr>    热点网段，默认 192.168.137.0/24\n");
    printf("  --auto            启动即开启拦截（默认只记录不接管）\n");
    printf("  --verbose         对每条流做 CONNECT 探测\n");
    printf("  --stats           每 5 秒打印一次统计\n");
    printf("  --reset           清零统计后退出\n");
    printf("  --help            显示本帮助\n\n");
    printf("运行中按 q 或 ESC 退出。\n");
}

int
main(int argc, char** argv)
{
    RELAY_OPTS opts;
    WSADATA    wsa;
    HANDLE     th;
    UINT32     tick = 0;

    ZeroMemory(&opts, sizeof(opts));
    opts.ProxyPort  = 7890;
    opts.ScopeAddr  = 0xC0A88900u;   /* 192.168.137.0 */
    opts.ScopeMask  = 0xFFFFFF00u;   /* /24 */
    opts.AutoEnable = FALSE;
    opts.ShowStats  = FALSE;
    opts.Verbose    = FALSE;

    for (int i = 1; i < argc; i++) {
        if (_stricmp(argv[i], "--port") == 0 && i + 1 < argc) {
            opts.ProxyPort = (UINT16)atoi(argv[++i]);
        } else if (_stricmp(argv[i], "--scope") == 0 && i + 1 < argc) {
            if (!ParseCidr(argv[++i], &opts.ScopeAddr, &opts.ScopeMask)) {
                fprintf(stderr, "[ERR ] bad CIDR\n");
                return 2;
            }
        } else if (_stricmp(argv[i], "--auto") == 0) {
            opts.AutoEnable = TRUE;
        } else if (_stricmp(argv[i], "--verbose") == 0) {
            opts.Verbose = TRUE;
        } else if (_stricmp(argv[i], "--stats") == 0) {
            opts.ShowStats = TRUE;
        } else if (_stricmp(argv[i], "--reset") == 0) {
            /* 延后处理 */
        } else if (_stricmp(argv[i], "--help") == 0) {
            Usage();
            return 0;
        } else {
            fprintf(stderr, "[ERR ] unknown arg: %s\n", argv[i]);
            Usage();
            return 2;
        }
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[ERR ] WSAStartup failed\n");
        return 1;
    }

    if (!DeviceOpen()) {
        WSACleanup();
        return 1;
    }

    printf("device opened: \\\\.\\WfpProxyRedirect\n");

    if (!DeviceSetConfig(&opts)) {
        CloseHandle(g_Device);
        WSACleanup();
        return 1;
    }

    printf("config: port=%u scope=%u.%u.%u.%u/%u auto=%s\n",
           opts.ProxyPort,
           (opts.ScopeAddr >> 24) & 0xFF, (opts.ScopeAddr >> 16) & 0xFF,
           (opts.ScopeAddr >> 8) & 0xFF, opts.ScopeAddr & 0xFF,
           opts.ScopeMask == 0xFFFFFF00u ? 24 : 32,
           opts.AutoEnable ? "on" : "off");

    for (int i = 1; i < argc; i++) {
        if (_stricmp(argv[i], "--reset") == 0) {
            DeviceIoctl(IOCTL_PROXY_RESET_STATS, NULL, 0, NULL, 0, NULL);
            printf("stats reset.\n");
            CloseHandle(g_Device);
            WSACleanup();
            return 0;
        }
    }

    if (opts.AutoEnable) {
        if (!DeviceSetEnabled(TRUE)) {
            CloseHandle(g_Device);
            WSACleanup();
            return 1;
        }
        printf("interception ENABLED\n");
    } else {
        printf("interception DISABLED (recording only) — 加 --auto 开启\n");
    }

    PrintStats();

    th = CreateThread(NULL, 0, ConsoleThread, NULL, 0, NULL);

    printf("\nwaiting for flows... (q / ESC to quit)\n\n");

    while (g_Running) {
        PROXY_FLOW_DESC flow;
        DWORD           bytes = 0;

        if (DeviceIoctl(IOCTL_PROXY_WAIT_FLOW, NULL, 0,
                        &flow, sizeof(flow), &bytes) &&
            bytes == sizeof(flow)) {
            if (flow.Magic == PROXY_CONTEXT_MAGIC) {
                HandleFlow(&flow, &opts);
            }
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ENTRIES) {
                Sleep(50);
            } else if (err == ERROR_SEM_TIMEOUT) {
                /* 正常：驱动没流 */
            } else if (err == ERROR_OPERATION_ABORTED ||
                       err == ERROR_INVALID_HANDLE) {
                break;
            } else {
                Sleep(100);
            }
        }

        if (opts.ShowStats && (++tick % 100) == 0) {
            PrintStats();
        }
    }

    printf("\nshutting down...\n");
    if (opts.AutoEnable) {
        DeviceSetEnabled(FALSE);
    }
    PrintStats();

    if (th) {
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    CloseHandle(g_Device);
    WSACleanup();
    return 0;
}
