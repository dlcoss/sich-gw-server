#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "sich_nat_relay.h"

#include <stdio.h>
#include <string.h>

typedef int (WSAAPI *fn_bind_t)(SOCKET s, const struct sockaddr* name, int namelen);
typedef int (WSAAPI *fn_closesocket_t)(SOCKET s);
typedef int (WSAAPI *fn_sendto_t)(SOCKET s, const char* buf, int len, int flags,
                                  const struct sockaddr* to, int tolen);

static CRITICAL_SECTION g_nat_cs;
static LONG g_nat_cs_init = 0;
static int g_hooks_installed = 0;

static fn_bind_t        g_orig_bind = NULL;
static fn_closesocket_t g_orig_closesocket = NULL;
static fn_sendto_t      g_orig_sendto = NULL;

static void** g_iat_slot_bind = NULL;
static void** g_iat_slot_closesocket = NULL;
static void** g_iat_slot_sendto = NULL;

static SOCKET   g_game_udp_sock = INVALID_SOCKET;
static int      g_relay_active = 0;
static int      g_relay_is_host = 0;
static uint32_t g_relay_ip_net = 0; /* network byte order */
static uint16_t g_relay_dst_port = SICH_RELAY_MAIN_PORT;
static char     g_nick[33];
static char     g_relay_token[65];
static uint64_t g_last_keepalive_ms = 0;

static void ensure_nat_cs(void) {
    if (InterlockedCompareExchange(&g_nat_cs_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_nat_cs);
        InterlockedExchange(&g_nat_cs_init, 2);
    }
    while (InterlockedCompareExchange(&g_nat_cs_init, 2, 2) != 2) {
        Sleep(0);
    }
}

size_t sich_nat_build_hello(uint8_t* out, size_t cap, int is_host, const char* nick, const char* token) {
    size_t tok_len = (token && token[0]) ? strlen(token) : 0;
    if (tok_len > 64U) tok_len = 64U;
    size_t total = 47U + tok_len;
    if (!out || cap < total) return 0;

    memset(out, 0xFF, 12U);
    out[12] = 0x21U;
    out[13] = 0x00U;
    out[14] = (uint8_t)(is_host ? 1U : 0U);
    memset(out + 15U, 0, 32U);
    if (nick && nick[0]) {
        size_t nlen = strlen(nick);
        if (nlen > 31U) nlen = 31U;
        memcpy(out + 15U, nick, nlen);
    }
    if (tok_len > 0) {
        memcpy(out + 47U, token, tok_len);
    }
    return total;
}

size_t sich_nat_build_punch(uint8_t* out, size_t cap, const char* nick, const char* token) {
    size_t tok_len = (token && token[0]) ? strlen(token) : 0;
    if (tok_len > 64U) tok_len = 64U;
    size_t total = 46U + tok_len;
    if (!out || cap < total) return 0;

    memset(out, 0xFF, 12U);
    out[12] = 0x20U;
    out[13] = 0x00U;
    memset(out + 14U, 0, 32U);
    if (nick && nick[0]) {
        size_t nlen = strlen(nick);
        if (nlen > 31U) nlen = 31U;
        memcpy(out + 14U, nick, nlen);
    }
    if (tok_len > 0) {
        memcpy(out + 46U, token, tok_len);
    }
    return total;
}

int sich_nat_should_redirect_ipv4(uint32_t dst_ip_net, uint16_t dst_port_net, uint32_t* out_relay_ip_net) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    int active = g_relay_active;
    uint32_t rip = g_relay_ip_net;
    LeaveCriticalSection(&g_nat_cs);

    if (!active || rip == 0) return 0;
    if (dst_port_net == htons(SICH_RELAY_MAIN_PORT) && dst_ip_net != rip) {
        if (out_relay_ip_net) *out_relay_ip_net = rip;
        return 1;
    }
    return 0;
}

static void emit_keepalive_locked(int is_host) {
    if (g_game_udp_sock == INVALID_SOCKET || g_relay_ip_net == 0 || !g_nick[0]) {
        return;
    }
    fn_sendto_t send_fn = g_orig_sendto ? g_orig_sendto : sendto;
    uint8_t pkt[128];

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = g_relay_ip_net;
    dst.sin_port = htons(g_relay_dst_port);

    size_t hlen = sich_nat_build_hello(pkt, sizeof(pkt), is_host, g_nick, g_relay_token);
    if (hlen > 0) {
        send_fn(g_game_udp_sock, (const char*)pkt, (int)hlen, 0,
                (const struct sockaddr*)&dst, (int)sizeof(dst));
    }

    if (is_host) {
        size_t plen = sich_nat_build_punch(pkt, sizeof(pkt), g_nick, g_relay_token);
        if (plen > 0) {
            for (uint16_t i = 0; i < SICH_RELAY_SLOT_PORT_NUM; i++) {
                dst.sin_port = htons((uint16_t)(SICH_RELAY_SLOT_PORT_BASE + i));
                send_fn(g_game_udp_sock, (const char*)pkt, (int)plen, 0,
                        (const struct sockaddr*)&dst, (int)sizeof(dst));
            }
        }
    }
}

static int WSAAPI hook_bind(SOCKET s, const struct sockaddr* name, int namelen) {
    int rc = g_orig_bind(s, name, namelen);
    if (rc == 0 && name && namelen >= (int)sizeof(struct sockaddr_in) && name->sa_family == AF_INET) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)name;
        if (sin->sin_port == htons(SICH_RELAY_MAIN_PORT)) {
            ensure_nat_cs();
            EnterCriticalSection(&g_nat_cs);
            g_game_udp_sock = s;
            if (g_relay_active && g_relay_is_host) {
                emit_keepalive_locked(1);
            }
            LeaveCriticalSection(&g_nat_cs);
        }
    }
    return rc;
}

static int WSAAPI hook_closesocket(SOCKET s) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    if (s != INVALID_SOCKET && s == g_game_udp_sock) {
        if (g_relay_active && g_relay_is_host) {
            emit_keepalive_locked(0);
        }
        g_game_udp_sock = INVALID_SOCKET;
    }
    LeaveCriticalSection(&g_nat_cs);
    return g_orig_closesocket(s);
}

static int WSAAPI hook_sendto(SOCKET s, const char* buf, int len, int flags,
                              const struct sockaddr* to, int tolen) {
    if (to && tolen >= (int)sizeof(struct sockaddr_in) && to->sa_family == AF_INET) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)to;
        uint32_t relay_net = 0;
        /* Only redirect gameplay GSCp packets (or host traffic on :34000) when in an active relay session */
        if (s == g_game_udp_sock &&
            sich_nat_should_redirect_ipv4(sin->sin_addr.s_addr, sin->sin_port, &relay_net)) {
            struct sockaddr_in redir = *sin;
            redir.sin_addr.s_addr = relay_net;
            redir.sin_port = htons(g_relay_dst_port);
            return g_orig_sendto(s, buf, len, flags, (const struct sockaddr*)&redir, (int)sizeof(redir));
        }
    }
    return g_orig_sendto(s, buf, len, flags, to, tolen);
}

void sich_nat_set_relay_dst_port(uint16_t port) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    g_relay_dst_port = (port != 0) ? port : SICH_RELAY_MAIN_PORT;
    LeaveCriticalSection(&g_nat_cs);
}

static int patch_iat_slot(void** slot, void* new_fn) {
    if (!slot || !new_fn) return -1;
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        return -1;
    }
    *slot = new_fn;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    return 0;
}

int sich_nat_install_hooks(int disabled) {
    ensure_nat_cs();
    if (disabled) return 0;

    EnterCriticalSection(&g_nat_cs);
    if (g_hooks_installed) {
        LeaveCriticalSection(&g_nat_cs);
        return 0;
    }

    HMODULE hExe = GetModuleHandleA(NULL);
    HMODULE hWs2 = GetModuleHandleA("ws2_32.dll");
    if (!hExe || !hWs2) {
        LeaveCriticalSection(&g_nat_cs);
        return -1;
    }

    g_orig_bind = (fn_bind_t)(void*)GetProcAddress(hWs2, "bind");
    g_orig_closesocket = (fn_closesocket_t)(void*)GetProcAddress(hWs2, "closesocket");
    g_orig_sendto = (fn_sendto_t)(void*)GetProcAddress(hWs2, "sendto");
    if (!g_orig_bind || !g_orig_closesocket || !g_orig_sendto) {
        LeaveCriticalSection(&g_nat_cs);
        return -1;
    }

    uint8_t* base = (uint8_t*)hExe;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LeaveCriticalSection(&g_nat_cs);
        return -1;
    }
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        LeaveCriticalSection(&g_nat_cs);
        return -1;
    }

    IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) {
        LeaveCriticalSection(&g_nat_cs);
        return 0;
    }

    IMAGE_IMPORT_DESCRIPTOR* imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + imp_dir.VirtualAddress);
    for (; imp->Name != 0; imp++) {
        const char* mod_name = (const char*)(base + imp->Name);
        if (_stricmp(mod_name, "WS2_32.dll") != 0) {
            continue;
        }
        IMAGE_THUNK_DATA* thunk = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        for (; thunk->u1.Function != 0; thunk++) {
            void** slot = (void**)&thunk->u1.Function;
            if (*slot == (void*)g_orig_bind && !g_iat_slot_bind) {
                if (patch_iat_slot(slot, (void*)hook_bind) == 0) g_iat_slot_bind = slot;
            } else if (*slot == (void*)g_orig_closesocket && !g_iat_slot_closesocket) {
                if (patch_iat_slot(slot, (void*)hook_closesocket) == 0) g_iat_slot_closesocket = slot;
            } else if (*slot == (void*)g_orig_sendto && !g_iat_slot_sendto) {
                if (patch_iat_slot(slot, (void*)hook_sendto) == 0) g_iat_slot_sendto = slot;
            }
        }
    }

    g_hooks_installed = 1;
    LeaveCriticalSection(&g_nat_cs);
    return 0;
}

void sich_nat_uninstall_hooks(void) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    if (g_hooks_installed) {
        if (g_iat_slot_bind && g_orig_bind) patch_iat_slot(g_iat_slot_bind, (void*)g_orig_bind);
        if (g_iat_slot_closesocket && g_orig_closesocket) patch_iat_slot(g_iat_slot_closesocket, (void*)g_orig_closesocket);
        if (g_iat_slot_sendto && g_orig_sendto) patch_iat_slot(g_iat_slot_sendto, (void*)g_orig_sendto);
        g_iat_slot_bind = NULL;
        g_iat_slot_closesocket = NULL;
        g_iat_slot_sendto = NULL;
        g_hooks_installed = 0;
    }
    g_game_udp_sock = INVALID_SOCKET;
    g_relay_active = 0;
    g_relay_is_host = 0;
    g_relay_ip_net = 0;
    LeaveCriticalSection(&g_nat_cs);
}

void sich_nat_set_nick(const char* nick, size_t len) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    if (!nick || len == 0) {
        g_nick[0] = '\0';
    } else {
        if (len > 31U) len = 31U;
        memcpy(g_nick, nick, len);
        g_nick[len] = '\0';
    }
    LeaveCriticalSection(&g_nat_cs);
}

void sich_nat_activate_relay(const char* relay_ip, const char* relay_token, int is_host) {
    if (!relay_ip || !relay_ip[0]) return;
    struct in_addr ina;
    if (inet_pton(AF_INET, relay_ip, &ina) != 1) return;

    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    g_relay_ip_net = ina.s_addr;
    g_relay_is_host = is_host ? 1 : 0;
    g_relay_active = 1;
    if (relay_token && relay_token[0]) {
        snprintf(g_relay_token, sizeof(g_relay_token), "%s", relay_token);
    } else {
        g_relay_token[0] = '\0';
    }
    g_last_keepalive_ms = 0;
    if (g_relay_is_host) {
        emit_keepalive_locked(1);
    }
    LeaveCriticalSection(&g_nat_cs);
}

void sich_nat_deactivate_relay(void) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    if (g_relay_active && g_relay_is_host) {
        emit_keepalive_locked(0);
    }
    g_relay_active = 0;
    g_relay_is_host = 0;
    g_relay_ip_net = 0;
    g_relay_token[0] = '\0';
    LeaveCriticalSection(&g_nat_cs);
}

void sich_nat_tick(uint64_t now_ms) {
    ensure_nat_cs();
    EnterCriticalSection(&g_nat_cs);
    if (g_relay_active && g_relay_is_host && g_game_udp_sock != INVALID_SOCKET) {
        if (g_last_keepalive_ms == 0 || now_ms - g_last_keepalive_ms >= SICH_RELAY_HELLO_INTERVAL_MS) {
            emit_keepalive_locked(1);
            g_last_keepalive_ms = now_ms;
        }
    }
    LeaveCriticalSection(&g_nat_cs);
}
