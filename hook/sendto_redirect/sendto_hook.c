// sendto_hook.c -- Minimal 32-bit IAT hook for HackerPI Route C hybrid mode.
// Intercepts ONLY ws2_32!sendto and ws2_32!WSASendTo inside legacy 32-bit games
// (War3.exe, hl.exe) so limited broadcasts (255.255.255.255) on whitelisted
// game discovery ports rewrite to directed broadcast 10.66.255.255, bypassing
// FlClash TUN metric 0 without touching recvfrom, OVERLAPPED I/O, or GetAdaptersInfo.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>

typedef int (WSAAPI *PFN_sendto)(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen);
typedef int (WSAAPI *PFN_WSASendTo)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags, const struct sockaddr *lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

static PFN_sendto g_orig_sendto = NULL;
static PFN_WSASendTo g_orig_WSASendTo = NULL;
static uint32_t g_directed_bcast_net = 0xFFFF420A; // 10.66.255.255 in network byte order (little endian host)

static int is_whitelisted_port(uint16_t host_port) {
    if (host_port == 6112) return 1;                      // War3 1.24e
    if (host_port >= 27015 && host_port <= 27020) return 1; // CS 1.6 p47
    if (host_port == 34987) return 1;                     // RoN T&P DP8
    return 0;
}

static void maybe_rewrite_dst(const struct sockaddr *to, int tolen, struct sockaddr_in *out, const struct sockaddr **effective) {
    *effective = to;
    if (!to || tolen < (int)sizeof(struct sockaddr_in) || to->sa_family != AF_INET) {
        return;
    }
    const struct sockaddr_in *sin = (const struct sockaddr_in *)to;
    if (sin->sin_addr.s_addr == INADDR_BROADCAST) {
        uint16_t port = ntohs(sin->sin_port);
        if (is_whitelisted_port(port)) {
            *out = *sin;
            out->sin_addr.s_addr = g_directed_bcast_net;
            *effective = (const struct sockaddr *)out;
        }
    }
}

static int WSAAPI hooked_sendto(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen) {
    struct sockaddr_in rewritten;
    const struct sockaddr *eff = to;
    maybe_rewrite_dst(to, tolen, &rewritten, &eff);
    return g_orig_sendto(s, buf, len, flags, eff, tolen);
}

static int WSAAPI hooked_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags, const struct sockaddr *lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    struct sockaddr_in rewritten;
    const struct sockaddr *eff = lpTo;
    maybe_rewrite_dst(lpTo, iTolen, &rewritten, &eff);
    return g_orig_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, eff, iTolen, lpOverlapped, lpCompletionRoutine);
}

static void patch_iat_module(HMODULE mod) {
    if (!mod) return;
    uint8_t *base = (uint8_t *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    IMAGE_DATA_DIRECTORY impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!impDir.VirtualAddress) return;

    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + impDir.VirtualAddress);
    for (; imp->Name; imp++) {
        const char *dllName = (const char *)(base + imp->Name);
        if (_stricmp(dllName, "ws2_32.dll") != 0 && _stricmp(dllName, "wsock32.dll") != 0) continue;

        IMAGE_THUNK_DATA *oft = imp->OriginalFirstThunk ? (IMAGE_THUNK_DATA *)(base + imp->OriginalFirstThunk) : (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
        IMAGE_THUNK_DATA *ft = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; oft++, ft++) {
            void *target = NULL;
            void *replacement = NULL;
            if (!IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) {
                IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + oft->u1.AddressOfData);
                if (strcmp((const char *)ibn->Name, "sendto") == 0) {
                    target = (void *)g_orig_sendto;
                    replacement = (void *)hooked_sendto;
                } else if (strcmp((const char *)ibn->Name, "WSASendTo") == 0) {
                    target = (void *)g_orig_WSASendTo;
                    replacement = (void *)hooked_WSASendTo;
                }
            } else {
                WORD ord = IMAGE_ORDINAL(oft->u1.Ordinal);
                if (_stricmp(dllName, "wsock32.dll") == 0 && ord == 20) {
                    target = (void *)g_orig_sendto;
                    replacement = (void *)hooked_sendto;
                }
            }
            if (replacement && ft->u1.Function != (ULONG_PTR)replacement) {
                DWORD oldProt = 0;
                if (VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &oldProt)) {
                    ft->u1.Function = (ULONG_PTR)replacement;
                    VirtualProtect(&ft->u1.Function, sizeof(ULONG_PTR), oldProt, &oldProt);
                }
            }
            (void)target;
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
        char envBuf[32];
        if (GetEnvironmentVariableA("V6LAN_BCAST_IP", envBuf, sizeof(envBuf)) > 0) {
            unsigned long addr = inet_addr(envBuf);
            if (addr != INADDR_NONE) g_directed_bcast_net = (uint32_t)addr;
        }
        HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
        if (!ws2) ws2 = LoadLibraryA("ws2_32.dll");
        if (ws2) {
            g_orig_sendto = (PFN_sendto)GetProcAddress(ws2, "sendto");
            g_orig_WSASendTo = (PFN_WSASendTo)GetProcAddress(ws2, "WSASendTo");
        }
        if (g_orig_sendto && g_orig_WSASendTo) {
            patch_iat_module(GetModuleHandleA(NULL));
            patch_iat_module(GetModuleHandleA("Game.dll"));
            patch_iat_module(GetModuleHandleA("ServerBrowser.dll"));
            patch_iat_module(GetModuleHandleA("hw.dll"));
            patch_iat_module(GetModuleHandleA("dpnet.dll"));
            patch_iat_module(GetModuleHandleA("dpnl.dll"));
        }
    }
    return TRUE;
}
