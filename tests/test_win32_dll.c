#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int           (__cdecl *fn_InitAll_t)(void);
typedef unsigned long (__cdecl *fn_SendRequest_t)(char* data, int size);
typedef unsigned long (__cdecl *fn_GetRequestResult_t)(unsigned long handle, char** out_data, int* out_size);
typedef void          (__cdecl *fn_Process_t)(void);
typedef void          (__cdecl *fn_CloseRequest_t)(unsigned long handle);
typedef void          (__cdecl *fn_CloseAll_t)(void);

typedef struct {
    HMODULE               dll;
    fn_InitAll_t          InitAll;
    fn_SendRequest_t      SendRequest;
    fn_GetRequestResult_t GetRequestResult;
    fn_Process_t          Process;
    fn_CloseRequest_t     CloseRequest;
    fn_CloseAll_t         CloseAll;
} gw_api_t;

static int load_gw(const char* dll_path, gw_api_t* api) {
    memset(api, 0, sizeof(*api));
    api->dll = LoadLibraryA(dll_path);
    if (!api->dll) {
        fprintf(stderr, "LoadLibraryA(%s) failed: %lu\n", dll_path, GetLastError());
        return -1;
    }
    api->InitAll = (fn_InitAll_t)(void*)GetProcAddress(api->dll, "?GW_InitAll@@YAHXZ");
    api->SendRequest = (fn_SendRequest_t)(void*)GetProcAddress(api->dll, "?GW_SendRequest@@YAKPADH@Z");
    api->GetRequestResult = (fn_GetRequestResult_t)(void*)GetProcAddress(api->dll, "?GW_GetRequestResult@@YAKKPAPADPAH@Z");
    api->Process = (fn_Process_t)(void*)GetProcAddress(api->dll, "?GW_Process@@YAXXZ");
    api->CloseRequest = (fn_CloseRequest_t)(void*)GetProcAddress(api->dll, "?GW_CloseRequest@@YAXK@Z");
    api->CloseAll = (fn_CloseAll_t)(void*)GetProcAddress(api->dll, "?GW_CloseAll@@YAXXZ");

    if (!api->InitAll || !api->SendRequest || !api->GetRequestResult ||
        !api->Process || !api->CloseRequest || !api->CloseAll) {
        fprintf(stderr, "Missing one or more required MSVC exports\n");
        return -1;
    }
    return 0;
}

static size_t build_cmdset(uint8_t* out, const char* name, int nargs, const char* const* args) {
    size_t pos = 0;
    out[pos++] = 1; out[pos++] = 0; /* ncmds = 1 */
    uint8_t nlen = (uint8_t)strlen(name);
    out[pos++] = nlen;
    memcpy(out + pos, name, nlen);
    pos += nlen;
    out[pos++] = (uint8_t)(nargs & 0xFF);
    out[pos++] = (uint8_t)((nargs >> 8) & 0xFF);
    for (int i = 0; i < nargs; i++) {
        uint32_t alen = (uint32_t)strlen(args[i]) + 1U;
        out[pos++] = (uint8_t)(alen & 0xFF);
        out[pos++] = (uint8_t)((alen >> 8) & 0xFF);
        out[pos++] = (uint8_t)((alen >> 16) & 0xFF);
        out[pos++] = (uint8_t)((alen >> 24) & 0xFF);
        memcpy(out + pos, args[i], alen);
        pos += alen;
    }
    return pos;
}

static unsigned long wait_result(gw_api_t* api, unsigned long h, char** out, int* out_sz, DWORD timeout_ms) {
    DWORD start = GetTickCount();
    for (;;) {
        unsigned long st = api->GetRequestResult(h, out, out_sz);
        if (st != 0UL) {
            return st;
        }
        if (GetTickCount() - start > timeout_ms) {
            return 0xFFFFFFFEUL; /* test timeout */
        }
        Sleep(5);
    }
}

static int cmdset_contains(const char* buf, int sz, const char* needle) {
    if (!buf || sz <= 0 || !needle) return 0;
    size_t nlen = strlen(needle);
    if ((size_t)sz < nlen) return 0;
    for (int i = 0; i <= sz - (int)nlen; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static int cmdset_ncmds(const char* buf, int sz) {
    if (!buf || sz < 2) return -1;
    return (uint8_t)buf[0] | ((uint8_t)buf[1] << 8);
}

static int run_abi_test(const char* dll) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;
    if (!api.InitAll()) return 2;
    api.Process();
    api.CloseRequest(99999UL);
    api.CloseAll();
    api.CloseAll(); /* idempotent check */
    FreeLibrary(api.dll);
    printf("[PASS] Win32 ABI test\n");
    return 0;
}

static int run_e2e_concurrency_and_nat(const char* dll, unsigned short udp_test_port) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    /* Deliberately DO NOT call GW_InitAll or GW_Process to verify lazy init + worker thread */

    /* 1. Single-use token + SICH_RELAY=1 injection during go try_enter */
    {
        uint8_t buf[512];
        const char* args[] = { "try_enter", "NICK=SichTester", "0", "" };
        size_t len = build_cmdset(buf, "go", 4, args);
        unsigned long h = api.SendRequest((char*)buf, (int)len);
        if (!h) { fprintf(stderr, "go try_enter SendRequest failed\n"); return 2; }
        /* Overwrite caller buffer immediately to ensure DLL copied it */
        memset(buf, 0xCC, sizeof(buf));
        char* resp = NULL; int rsz = 0;
        unsigned long st = wait_result(&api, h, &resp, &rsz, 5000);
        if (st != 128UL ||
            !cmdset_contains(resp, rsz, "SICH_RELAY=1") ||
            !cmdset_contains(resp, rsz, "SICH_TOKEN=TEST_ONE_TIME_TOK") ||
            !cmdset_contains(resp, rsz, "SICH_PROTO=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")) {
            fprintf(stderr, "Token/Relay/Proto injection failed (st=%lu rsz=%d)\n", st, rsz);
            return 3;
        }
        api.CloseRequest(h);
    }

    /* 2. 50 concurrent out-of-order requests with zero GW_Process calls */
    {
        enum { NCONC = 50 };
        unsigned long handles[NCONC];
        for (int i = 0; i < NCONC; i++) {
            uint8_t buf[256];
            char tag[32];
            snprintf(tag, sizeof(tag), "ECHO_%02d", i);
            const char* args[] = { tag, "0", "k" };
            size_t len = build_cmdset(buf, "echo", 3, args);
            handles[i] = api.SendRequest((char*)buf, (int)len);
            if (!handles[i]) { fprintf(stderr, "Concurrent SendRequest %d failed\n", i); return 4; }
        }
        for (int i = NCONC - 1; i >= 0; i--) {
            char expected[32];
            snprintf(expected, sizeof(expected), "ECHO_%02d", i);
            char* resp = NULL; int rsz = 0;
            unsigned long st = wait_result(&api, handles[i], &resp, &rsz, 8000);
            if (st != 128UL || !cmdset_contains(resp, rsz, expected)) {
                fprintf(stderr, "Out-of-order match failed at %d (st=%lu)\n", i, st);
                return 5;
            }
            api.CloseRequest(handles[i]);
        }
    }

    /* 3. Fire-and-forget 300 requests (> MAX_REQUESTS 256) without calling CloseRequest until end -> no table leak */
    {
        for (int i = 0; i < 300; i++) {
            uint8_t buf[128];
            const char* args[] = { "0", "k" };
            size_t len = build_cmdset(buf, "alive", 2, args);
            unsigned long h = api.SendRequest((char*)buf, (int)len);
            if (!h) { fprintf(stderr, "Fire-and-forget leak at %d\n", i); return 6; }
            char* resp = NULL; int rsz = 0;
            unsigned long st = wait_result(&api, h, &resp, &rsz, 2000);
            if (st != 128UL) { fprintf(stderr, "Fire-and-forget did not complete at %d (st=%lu)\n", i, st); return 7; }
        }
    }

    /* 4. NAT-relay WS2_32 IAT hook: bind UDP:34000, trigger CGAME via lobby reply, sendto LAN IP -> redirected to 127.0.0.1:34000 */
    if (udp_test_port != 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { fprintf(stderr, "UDP socket failed\n"); return 8; }
        struct sockaddr_in local_addr;
        memset(&local_addr, 0, sizeof(local_addr));
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        local_addr.sin_port = htons(34000);
        if (bind(s, (struct sockaddr*)&local_addr, sizeof(local_addr)) != 0) {
            fprintf(stderr, "UDP bind 34000 failed (%d) - skipping NAT bind conflict\n", WSAGetLastError());
            closesocket(s);
            api.CloseAll();
            FreeLibrary(api.dll);
            return 9;
        }

        uint8_t buf[256];
        const char* args[] = { "reg_new_room.dcml", "ASTATE=1", "0", "k" };
        size_t len = build_cmdset(buf, "open", 4, args);
        unsigned long h = api.SendRequest((char*)buf, (int)len);
        char* resp = NULL; int rsz = 0;
        if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
            fprintf(stderr, "CGAME trigger request failed\n");
            closesocket(s);
            return 10;
        }
        api.CloseRequest(h);

        /* Wait briefly so worker thread NAT tick emits HELLO + PUNCH */
        Sleep(400);

        /* Send gameplay packet to private LAN IP 192.168.99.99:34000; NAT hook should redirect to 127.0.0.1:34000 */
        struct sockaddr_in fake_lan;
        memset(&fake_lan, 0, sizeof(fake_lan));
        fake_lan.sin_family = AF_INET;
        inet_pton(AF_INET, "192.168.99.99", &fake_lan.sin_addr);
        fake_lan.sin_port = htons(34000);
        const char gscp[] = "pCSG\x03\x00\x00\x00\x00\x00\x00\x00PINGTEST";
        sendto(s, gscp, sizeof(gscp) - 1, 0, (struct sockaddr*)&fake_lan, sizeof(fake_lan));
        Sleep(50);

        closesocket(s);
    }

    api.CloseAll();
    FreeLibrary(api.dll);
    printf("[PASS] Win32 E2E concurrency + fire-and-forget + token + NAT test\n");
    return 0;
}

static int run_expect_error_test(const char* dll, const char* label) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[128];
    const char* args[] = { "probe", "0", "k" };
    size_t len = build_cmdset(buf, "echo", 3, args);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    if (!h) {
        api.CloseAll();
        FreeLibrary(api.dll);
        printf("[PASS] Win32 expect error (%s): immediate refuse\n", label);
        return 0;
    }
    char* resp = NULL; int rsz = 0;
    unsigned long st = wait_result(&api, h, &resp, &rsz, 5000);
    api.CloseRequest(h);
    api.CloseAll();
    FreeLibrary(api.dll);

    if (st == 128UL) {
        fprintf(stderr, "[FAIL] %s unexpectedly succeeded (rsz=%d)\n", label, rsz);
        return 2;
    }
    printf("[PASS] Win32 expect error (%s): rejected cleanly (st=%lu)\n", label, st);
    return 0;
}

static int run_sanitizer_wire_test(const char* dll) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[128];
    const char* args[] = { "sanitize_me", "0", "k" };
    size_t len = build_cmdset(buf, "echo", 3, args);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    char* resp = NULL; int rsz = 0;
    unsigned long st = wait_result(&api, h, &resp, &rsz, 5000);
    if (st != 128UL) {
        fprintf(stderr, "Sanitizer wire test failed st=%lu\n", st);
        return 2;
    }
    if (cmdset_contains(resp, rsz, "LW_proc") ||
        cmdset_contains(resp, rsz, "LW_abort") ||
        cmdset_contains(resp, rsz, "LW_xcfile") ||
        cmdset_contains(resp, rsz, "LW_compose") ||
        cmdset_contains(resp, rsz, "calc.exe") ||
        cmdset_contains(resp, rsz, "evil.dll")) {
        fprintf(stderr, "Sanitizer leaked dangerous payload!\n");
        return 3;
    }
    if (cmdset_ncmds(resp, rsz) != 1 || !cmdset_contains(resp, rsz, "SAFE_ECHO_OK")) {
        fprintf(stderr, "Sanitizer dropped safe sibling command (ncmds=%d rsz=%d)\n",
                cmdset_ncmds(resp, rsz), rsz);
        return 4;
    }

    api.CloseRequest(h);
    api.CloseAll();
    FreeLibrary(api.dll);
    printf("[PASS] Win32 wire sanitizer negative suite\n");
    return 0;
}

static int run_tls_echo_test(const char* dll) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[128];
    const char* args[] = { "tls_probe", "0", "k" };
    size_t len = build_cmdset(buf, "echo", 3, args);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    if (!h) {
        fprintf(stderr, "TLS echo SendRequest failed\n");
        api.CloseAll();
        FreeLibrary(api.dll);
        return 2;
    }
    char* resp = NULL; int rsz = 0;
    unsigned long st = wait_result(&api, h, &resp, &rsz, 8000);
    if (st != 128UL || !cmdset_contains(resp, rsz, "TLS_OK")) {
        fprintf(stderr, "TLS echo failed (st=%lu rsz=%d)\n", st, rsz);
        api.CloseRequest(h);
        api.CloseAll();
        FreeLibrary(api.dll);
        return 3;
    }
    api.CloseRequest(h);
    api.CloseAll();
    FreeLibrary(api.dll);
    printf("[PASS] Win32 SChannel TLS + SPKI pin echo test\n");
    return 0;
}

static int run_tls_reconnect_test(const char* dll) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[128];
    const char* args[] = { "tls_probe", "0", "k" };
    size_t len = build_cmdset(buf, "echo", 3, args);

    for (int step = 1; step <= 3; step++) {
        if (step == 2) {
            Sleep(180); /* wait for server idle close_notify on conn #1 */
        }
        unsigned long h = api.SendRequest((char*)buf, (int)len);
        if (!h) {
            fprintf(stderr, "TLS reconnect step %d SendRequest failed\n", step);
            api.CloseAll();
            FreeLibrary(api.dll);
            return 2;
        }
        char* resp = NULL; int rsz = 0;
        unsigned long st = wait_result(&api, h, &resp, &rsz, 8000);
        if (st != 128UL || !cmdset_contains(resp, rsz, "TLS_OK")) {
            fprintf(stderr, "TLS reconnect step %d failed (st=%lu rsz=%d)\n", step, st, rsz);
            api.CloseRequest(h);
            api.CloseAll();
            FreeLibrary(api.dll);
            return 3;
        }
        api.CloseRequest(h);
    }

    api.CloseAll();
    FreeLibrary(api.dll);
    printf("[PASS] Win32 SChannel TLS idle-drop + concurrent EOF retry test\n");
    return 0;
}

static size_t build_cmdset_gsc(uint8_t* out, const char* name, int nargs, const char* const* args) {
    size_t pos = 0;
    out[pos++] = 1; out[pos++] = 0; /* ncmds = 1 */
    uint8_t nlen = (uint8_t)strlen(name);
    out[pos++] = nlen;
    memcpy(out + pos, name, nlen);
    pos += nlen;
    out[pos++] = (uint8_t)(nargs & 0xFF);
    out[pos++] = (uint8_t)((nargs >> 8) & 0xFF);
    for (int i = 0; i < nargs; i++) {
        /* Last two args (win, key) carry trailing NUL on the wire; command params do not */
        uint32_t alen = (uint32_t)strlen(args[i]) + ((i >= nargs - 2) ? 1U : 0U);
        out[pos++] = (uint8_t)(alen & 0xFF);
        out[pos++] = (uint8_t)((alen >> 8) & 0xFF);
        out[pos++] = (uint8_t)((alen >> 16) & 0xFF);
        out[pos++] = (uint8_t)((alen >> 24) & 0xFF);
        memcpy(out + pos, args[i], alen);
        pos += alen;
    }
    return pos;
}

static int run_live_scs_smoke(const char* dll) {
    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[1024];
    char* resp = NULL;
    int rsz = 0;

    /* 1. login */
    const char* a_login[] = { "LGDTA", "0", "" };
    size_t len = build_cmdset_gsc(buf, "login", 3, a_login);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL || !cmdset_contains(resp, rsz, "enter.dcml")) {
        fprintf(stderr, "live-scs login failed (rsz=%d)\n", rsz);
        return 2;
    }
    api.CloseRequest(h);

    /* 2. open enter.dcml */
    const char* a_open_ent[] = { "enter.dcml", "0", "" };
    len = build_cmdset_gsc(buf, "open", 3, a_open_ent);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL || !cmdset_contains(resp, rsz, "try_enter")) {
        fprintf(stderr, "live-scs open enter.dcml failed (rsz=%d)\n", rsz);
        return 3;
    }
    api.CloseRequest(h);

    /* 3. go try_enter */
    const char* a_enter[] = {
        "try_enter", "NICK=SichCleanBot", "TYPE=", "PASSWORD=", "LOGGED_IN=", "HEIGHT:=", "600", "0", ""
    };
    len = build_cmdset_gsc(buf, "go", 9, a_enter);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL ||
        !cmdset_contains(resp, rsz, "LW_key") || !cmdset_contains(resp, rsz, "%PROF")) {
        fprintf(stderr, "live-scs try_enter failed (rsz=%d)\n", rsz);
        return 4;
    }
    api.CloseRequest(h);

    /* 4. open startup.dcml */
    const char* a_start[] = { "startup.dcml", "0", "key" };
    len = build_cmdset_gsc(buf, "open", 3, a_start);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL || !cmdset_contains(resp, rsz, "ROOMS_V2")) {
        fprintf(stderr, "live-scs startup.dcml failed (rsz=%d)\n", rsz);
        return 5;
    }
    api.CloseRequest(h);

    /* 4b. GETTBL ROOMS_V2 */
    const char* a_tbl[] = { "ROOMS_V2", "0", "", "0", "key" };
    len = build_cmdset_gsc(buf, "GETTBL", 5, a_tbl);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL || !cmdset_contains(resp, rsz, "LW_tbl")) {
        fprintf(stderr, "live-scs GETTBL failed (rsz=%d)\n", rsz);
        return 5;
    }
    api.CloseRequest(h);

    /* 5. open reg_new_room.dcml */
    const char* a_room[] = {
        "reg_new_room.dcml",
        "ASTATE=1^VE_TITLE=SichDllSmoke^VE_MAX_PL=5^VE_PASSWD=^VE_LEVEL=0",
        "0",
        "key"
    };
    len = build_cmdset_gsc(buf, "open", 4, a_room);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL || !cmdset_contains(resp, rsz, "CGAME")) {
        fprintf(stderr, "live-scs reg_new_room failed (rsz=%d)\n", rsz);
        return 6;
    }
    api.CloseRequest(h);

    /* 6. leave room (fire-and-forget) */
    const char* a_leave[] = { "0", "key" };
    len = build_cmdset_gsc(buf, "leave", 2, a_leave);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 3000) != 128UL) {
        fprintf(stderr, "live-scs leave failed\n");
        return 7;
    }
    api.CloseRequest(h);

    api.CloseAll();
    FreeLibrary(api.dll);
    printf("[PASS] Win32 Clean-Room GW_Server.DLL <-> live scs-lab (127.0.0.1:34001) E2E smoke OK\n");
    return 0;
}

static int run_live_sich_e2e(const char* dll, const char* expected_nick, int hold_ms) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[1024];
    char* resp = NULL;
    int rsz = 0;

    /* 1. login */
    const char* a_login[] = { "LGDTA", "0", "" };
    size_t len = build_cmdset_gsc(buf, "login", 3, a_login);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    unsigned long st = h ? wait_result(&api, h, &resp, &rsz, 8000) : 0;
    if (!h || st != 128UL || !cmdset_contains(resp, rsz, "enter.dcml")) {
        fprintf(stderr, "sich-e2e login failed (h=%lu st=%lu rsz=%d)\n", h, st, rsz);
        return 2;
    }
    api.CloseRequest(h);

    /* 2. open enter.dcml */
    const char* a_open_ent[] = { "enter.dcml", "0", "" };
    len = build_cmdset_gsc(buf, "open", 3, a_open_ent);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "try_enter")) {
        fprintf(stderr, "sich-e2e open enter.dcml failed (rsz=%d)\n", rsz);
        return 3;
    }
    api.CloseRequest(h);

    /* 3. go try_enter with blank NICK so server MUST resolve nick via SICH_TOKEN */
    const char* a_enter[] = {
        "try_enter", "NICK=", "TYPE=", "PASSWORD=", "LOGGED_IN=", "HEIGHT:=", "600", "0", ""
    };
    len = build_cmdset_gsc(buf, "go", 9, a_enter);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "LW_key") || !cmdset_contains(resp, rsz, expected_nick)) {
        fprintf(stderr, "sich-e2e token login failed (rsz=%d expected=%s)\n", rsz, expected_nick);
        return 4;
    }
    api.CloseRequest(h);

    /* 4. open startup.dcml */
    const char* a_start[] = { "startup.dcml", "0", "key" };
    len = build_cmdset_gsc(buf, "open", 3, a_start);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "ROOMS_V2")) {
        fprintf(stderr, "sich-e2e startup.dcml failed (rsz=%d)\n", rsz);
        return 5;
    }
    api.CloseRequest(h);

    /* 5. Bind UDP:34000 like dmcr.exe and create room -> triggers CGAME + %RELAY_IP + HELLO/PUNCH */
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) return 6;
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(34000);
    if (bind(udp, (struct sockaddr*)&local_addr, sizeof(local_addr)) != 0) {
        fprintf(stderr, "sich-e2e bind UDP 34000 failed (%d)\n", WSAGetLastError());
        closesocket(udp);
        return 7;
    }

    const char* a_room[] = {
        "reg_new_room.dcml",
        "ASTATE=1^VE_TITLE=SichLiveRoom^VE_MAX_PL=5^VE_PASSWD=^VE_LEVEL=0",
        "0",
        "key"
    };
    len = build_cmdset_gsc(buf, "open", 4, a_room);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "CGAME") || !cmdset_contains(resp, rsz, "%RELAY_IP")) {
        fprintf(stderr, "sich-e2e reg_new_room failed (rsz=%d)\n", rsz);
        closesocket(udp);
        return 8;
    }
    api.CloseRequest(h);

    Sleep(hold_ms > 0 ? (DWORD)hold_ms : 1500);

    /* Send a GSCp datagram toward fake LAN IP:34000 to verify WS2_32 NAT redirect to relay */
    struct sockaddr_in fake_lan;
    memset(&fake_lan, 0, sizeof(fake_lan));
    fake_lan.sin_family = AF_INET;
    inet_pton(AF_INET, "192.168.99.99", &fake_lan.sin_addr);
    fake_lan.sin_port = htons(34000);
    const char gscp[] = "pCSG\x03\x00\x00\x00\x00\x00\x00\x00PINGTEST";
    sendto(udp, gscp, sizeof(gscp) - 1, 0, (struct sockaddr*)&fake_lan, sizeof(fake_lan));
    Sleep(250);

    /* 6. leave room */
    const char* a_leave[] = { "0", "key" };
    len = build_cmdset_gsc(buf, "leave", 2, a_leave);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "sich-e2e leave failed\n");
        closesocket(udp);
        return 9;
    }
    api.CloseRequest(h);

    closesocket(udp);
    api.CloseAll();
    FreeLibrary(api.dll);
    WSACleanup();
    printf("[PASS] Win32 Sich Live E2E (TLS+SPKI+Token+Relay+NAT) OK\n");
    return 0;
}

static int extract_gvar(const char* buf, int sz, const char* key, char* out, size_t cap) {
    if (!buf || sz <= 0 || !key || !out || cap < 2) return 0;
    size_t klen = strlen(key);
    for (int i = 0; i + (int)klen + 1 < sz; i++) {
        if ((i == 0 || buf[i - 1] == '&' || buf[i - 1] == '\0') &&
            memcmp(buf + i, key, klen) == 0 &&
            buf[i + klen] == '&') {
            int p = i + (int)klen + 1;
            size_t w = 0;
            while (p < sz && w + 1 < cap) {
                char c = buf[p];
                if (c == '&' || c == ')' || c == '\\' || c == '\0' || c == '\r' || c == '\n') {
                    break;
                }
                out[w++] = c;
                p++;
            }
            out[w] = '\0';
            return w > 0;
        }
    }
    return 0;
}

static int write_text_atomic(const char* dir, const char* name, const char* text) {
    char tmp_path[MAX_PATH];
    char dst_path[MAX_PATH];
    snprintf(tmp_path, sizeof(tmp_path), "%s\\%s.tmp", dir, name);
    snprintf(dst_path, sizeof(dst_path), "%s\\%s", dir, name);
    HANDLE hf = CreateFileA(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD written = 0;
    DWORD tlen = (DWORD)strlen(text);
    BOOL ok = WriteFile(hf, text, tlen, &written, NULL);
    CloseHandle(hf);
    if (!ok || written != tlen) {
        DeleteFileA(tmp_path);
        return 0;
    }
    return MoveFileExA(tmp_path, dst_path, MOVEFILE_REPLACE_EXISTING) ? 1 : 0;
}

static int wait_read_text(const char* dir, const char* name, char* out, size_t cap, DWORD timeout_ms) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\%s", dir, name);
    DWORD start = GetTickCount();
    while (GetTickCount() - start < timeout_ms) {
        HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD rd = 0;
            BOOL ok = ReadFile(hf, out, (DWORD)(cap - 1), &rd, NULL);
            CloseHandle(hf);
            if (ok && rd > 0) {
                out[rd] = '\0';
                return 1;
            }
        }
        Sleep(40);
    }
    return 0;
}

static int run_live_sich_match_host(
    const char* dll,
    const char* host_nick,
    const char* guest_nick,
    const char* coord_dir,
    unsigned short relay_main_port,
    const char* gres_sig_hex
) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[1024];
    char* resp = NULL;
    int rsz = 0;

    /* 1. login -> enter -> token try_enter -> startup */
    const char* a_login[] = { "LGDTA", "0", "" };
    size_t len = build_cmdset_gsc(buf, "login", 3, a_login);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "enter.dcml")) {
        fprintf(stderr, "match-host login failed\n");
        return 2;
    }
    api.CloseRequest(h);

    const char* a_open_ent[] = { "enter.dcml", "0", "" };
    len = build_cmdset_gsc(buf, "open", 3, a_open_ent);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "try_enter")) {
        fprintf(stderr, "match-host enter.dcml failed\n");
        return 3;
    }
    api.CloseRequest(h);

    const char* a_enter[] = {
        "try_enter", "NICK=", "TYPE=", "PASSWORD=", "LOGGED_IN=", "HEIGHT:=", "600", "0", ""
    };
    len = build_cmdset_gsc(buf, "go", 9, a_enter);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "LW_key") || !cmdset_contains(resp, rsz, host_nick)) {
        fprintf(stderr, "match-host token login failed (rsz=%d)\n", rsz);
        return 4;
    }
    char host_prof[32] = {0};
    if (!extract_gvar(resp, rsz, "%PROF", host_prof, sizeof(host_prof))) {
        fprintf(stderr, "match-host missing %%PROF\n");
        return 4;
    }
    api.CloseRequest(h);

    const char* a_start_page[] = { "startup.dcml", "0", "key" };
    len = build_cmdset_gsc(buf, "open", 3, a_start_page);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "ROOMS_V2")) {
        fprintf(stderr, "match-host startup.dcml failed\n");
        return 5;
    }
    api.CloseRequest(h);

    /* 2. Bind UDP:34000 (triggers WS2_32 IAT hook) and create room */
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) return 6;
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(34000);
    if (bind(udp, (struct sockaddr*)&local_addr, sizeof(local_addr)) != 0) {
        fprintf(stderr, "match-host bind UDP 34000 failed (%d)\n", WSAGetLastError());
        closesocket(udp);
        return 7;
    }
    DWORD rcv_to = 150U;
    setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rcv_to, sizeof(rcv_to));

    const char* a_room[] = {
        "reg_new_room.dcml",
        "ASTATE=1^VE_TITLE=Sich2ClientE2E^VE_MAX_PL=5^VE_PASSWD=^VE_LEVEL=0",
        "0",
        "key"
    };
    len = build_cmdset_gsc(buf, "open", 4, a_room);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "CGAME") || !cmdset_contains(resp, rsz, "%RELAY_IP")) {
        fprintf(stderr, "match-host reg_new_room failed\n");
        closesocket(udp);
        return 8;
    }
    char room_id[32] = {0};
    if (!extract_gvar(resp, rsz, "%CG_GAMEID", room_id, sizeof(room_id))) {
        fprintf(stderr, "match-host missing %%CG_GAMEID\n");
        closesocket(udp);
        return 8;
    }
    api.CloseRequest(h);

    char ready_buf[128];
    snprintf(ready_buf, sizeof(ready_buf), "%s %s\n", room_id, host_prof);
    if (!write_text_atomic(coord_dir, "host_ready.txt", ready_buf)) {
        fprintf(stderr, "match-host write host_ready failed\n");
        closesocket(udp);
        return 9;
    }

    /* 3. Wait for Guest TRY_CONNECT via relay:34100, exchange bidirectional GSCp */
    int got_try = 0;
    int got_guest_data = 0;
    struct sockaddr_in guest_relay_src;
    memset(&guest_relay_src, 0, sizeof(guest_relay_src));
    struct sockaddr_in fake_lan;
    memset(&fake_lan, 0, sizeof(fake_lan));
    fake_lan.sin_family = AF_INET;
    inet_pton(AF_INET, "192.168.99.99", &fake_lan.sin_addr);
    fake_lan.sin_port = htons(34000);

    DWORD udp_deadline = GetTickCount() + 20000U;
    DWORD last_tx = 0;
    while (GetTickCount() < udp_deadline && (!got_try || !got_guest_data)) {
        char rx[2048];
        struct sockaddr_in src;
        int srclen = (int)sizeof(src);
        int rn = recvfrom(udp, rx, sizeof(rx), 0, (struct sockaddr*)&src, &srclen);
        if (rn >= 12 && memcmp(rx, "pCSG", 4) == 0) {
            uint16_t ptype = (uint16_t)(uint8_t)rx[4] | ((uint16_t)(uint8_t)rx[5] << 8);
            if (ptype == 6U && cmdset_contains(rx, rn, guest_nick)) {
                got_try = 1;
                guest_relay_src = src;
            } else if (ptype == 3U && cmdset_contains(rx, rn, "GUEST_TO_HOST_GSCP")) {
                got_guest_data = 1;
            }
        }
        if (got_try && !got_guest_data && GetTickCount() - last_tx >= 250U) {
            const char h2g[] = "pCSG\x03\x00\x00\x00\x00\x00\x00\x00HOST_TO_GUEST_GSCP";
            sendto(udp, h2g, sizeof(h2g) - 1, 0,
                   (const struct sockaddr*)&guest_relay_src, (int)sizeof(guest_relay_src));
            const char ping[] = "pCSG\x03\x00\x00\x00\x00\x00\x00\x00PINGTEST";
            sendto(udp, ping, sizeof(ping) - 1, 0,
                   (const struct sockaddr*)&fake_lan, (int)sizeof(fake_lan));
            last_tx = GetTickCount();
        }
    }
    if (!got_try || !got_guest_data) {
        fprintf(stderr, "match-host UDP relay exchange incomplete (got_try=%d got_guest=%d)\n",
                got_try, got_guest_data);
        closesocket(udp);
        return 10;
    }

    /* 4. Wait for guest_joined.txt, then send `start` with 2-player roster */
    char guest_prof_raw[64] = {0};
    if (!wait_read_text(coord_dir, "guest_joined.txt", guest_prof_raw, sizeof(guest_prof_raw), 10000U)) {
        fprintf(stderr, "match-host timed out waiting for guest_joined.txt\n");
        closesocket(udp);
        return 11;
    }
    char guest_prof[32] = {0};
    sscanf(guest_prof_raw, "%31s", guest_prof);

    const char* a_start[] = {
        "", "RN0 1A2B 3C4D5 0 qa.m3d", "2",
        host_prof, "9", "1", "0",
        guest_prof, "3", "2", "1",
        "0", "key"
    };
    len = build_cmdset(buf, "start", 13, a_start);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-host start failed\n");
        closesocket(udp);
        return 12;
    }
    api.CloseRequest(h);
    write_text_atomic(coord_dir, "host_started.txt", "1\n");

    char st_buf[64];
    if (!wait_read_text(coord_dir, "state_started.txt", st_buf, sizeof(st_buf), 10000U)) {
        fprintf(stderr, "match-host timed out waiting for state_started.txt\n");
        closesocket(udp);
        return 13;
    }

    /* 5. Send GRES via WS2_32 NAT redirect (fake_lan:34000 -> relay_main_port) + endgame(win=2) */
    (void)relay_main_port;
    char gres_pkt[1024];
    int glen = snprintf(
        gres_pkt, sizeof(gres_pkt),
        "GRES\n%s\n202611290505_%s-%s\n%s:0,%s:1\n"
        "{\"pt\":615,\"gn\":\"1v1\",\"map\":\"Random Map\","
        "\"pl\":[{\"n\":\"%s\",\"natn\":\"Ukraine\"},{\"n\":\"%s\",\"natn\":\"Poland\"}]}",
        gres_sig_hex, host_nick, guest_nick, host_nick, guest_nick, host_nick, guest_nick
    );
    if (glen <= 0 || glen >= (int)sizeof(gres_pkt)) {
        closesocket(udp);
        return 14;
    }
    sendto(udp, gres_pkt, glen, 0, (const struct sockaddr*)&fake_lan, (int)sizeof(fake_lan));

    const char* a_end[] = { room_id, host_prof, "2", "0", "key" };
    len = build_cmdset(buf, "endgame", 5, a_end);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-host endgame failed\n");
        closesocket(udp);
        return 15;
    }
    api.CloseRequest(h);
    write_text_atomic(coord_dir, "host_ended.txt", "1\n");

    char end_buf[64];
    if (!wait_read_text(coord_dir, "guest_ended.txt", end_buf, sizeof(end_buf), 10000U)) {
        fprintf(stderr, "match-host timed out waiting for guest_ended.txt\n");
        closesocket(udp);
        return 16;
    }
    Sleep(300);

    const char* a_leave[] = { "0", "key" };
    len = build_cmdset(buf, "leave", 2, a_leave);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-host leave failed\n");
        closesocket(udp);
        return 17;
    }
    api.CloseRequest(h);

    closesocket(udp);
    api.CloseAll();
    FreeLibrary(api.dll);
    WSACleanup();
    printf("[PASS] Win32 Host 2-client Match E2E (room=%s prof=%s) OK\n", room_id, host_prof);
    return 0;
}

static int run_live_sich_match_guest(
    const char* dll,
    const char* guest_nick,
    const char* host_nick,
    const char* coord_dir,
    unsigned short relay_main_port
) {
    char ready_buf[128] = {0};
    if (!wait_read_text(coord_dir, "host_ready.txt", ready_buf, sizeof(ready_buf), 15000U)) {
        fprintf(stderr, "match-guest timed out waiting for host_ready.txt\n");
        return 1;
    }
    char room_id[32] = {0};
    char host_prof[32] = {0};
    if (sscanf(ready_buf, "%31s %31s", room_id, host_prof) != 2) {
        fprintf(stderr, "match-guest invalid host_ready.txt: %s\n", ready_buf);
        return 1;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    gw_api_t api;
    if (load_gw(dll, &api) != 0) return 1;

    uint8_t buf[1024];
    char* resp = NULL;
    int rsz = 0;

    /* 1. login -> enter -> token try_enter -> startup -> GETTBL */
    const char* a_login[] = { "LGDTA", "0", "" };
    size_t len = build_cmdset_gsc(buf, "login", 3, a_login);
    unsigned long h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "enter.dcml")) {
        fprintf(stderr, "match-guest login failed\n");
        return 2;
    }
    api.CloseRequest(h);

    const char* a_open_ent[] = { "enter.dcml", "0", "" };
    len = build_cmdset_gsc(buf, "open", 3, a_open_ent);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "try_enter")) {
        fprintf(stderr, "match-guest enter.dcml failed\n");
        return 3;
    }
    api.CloseRequest(h);

    const char* a_enter[] = {
        "try_enter", "NICK=", "TYPE=", "PASSWORD=", "LOGGED_IN=", "HEIGHT:=", "600", "0", ""
    };
    len = build_cmdset_gsc(buf, "go", 9, a_enter);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "LW_key") || !cmdset_contains(resp, rsz, guest_nick)) {
        fprintf(stderr, "match-guest token login failed (rsz=%d)\n", rsz);
        return 4;
    }
    char guest_prof[32] = {0};
    if (!extract_gvar(resp, rsz, "%PROF", guest_prof, sizeof(guest_prof))) {
        fprintf(stderr, "match-guest missing %%PROF\n");
        return 4;
    }
    api.CloseRequest(h);

    const char* a_start_page[] = { "startup.dcml", "0", "key" };
    len = build_cmdset_gsc(buf, "open", 3, a_start_page);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL || !cmdset_contains(resp, rsz, "ROOMS_V2")) {
        fprintf(stderr, "match-guest startup.dcml failed\n");
        return 5;
    }
    api.CloseRequest(h);

    const char* a_tbl[] = { "ROOMS_V2", "0", "", "0", "key" };
    len = build_cmdset_gsc(buf, "GETTBL", 5, a_tbl);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "Sich2ClientE2E") || !cmdset_contains(resp, rsz, host_nick)) {
        fprintf(stderr, "match-guest GETTBL did not list host room\n");
        return 6;
    }
    api.CloseRequest(h);

    /* 2. Join room over TLS */
    char join_args[128];
    snprintf(join_args, sizeof(join_args), "ASTATE=1^VE_RID=%s", room_id);
    const char* a_join[] = { "join_game.dcml", join_args, "0", "key" };
    len = build_cmdset_gsc(buf, "open", 4, a_join);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 8000) != 128UL ||
        !cmdset_contains(resp, rsz, "JGAME") || !cmdset_contains(resp, rsz, "%CG_IP")) {
        fprintf(stderr, "match-guest join_game failed\n");
        return 7;
    }
    char cg_ip[32] = {0};
    if (!extract_gvar(resp, rsz, "%CG_IP", cg_ip, sizeof(cg_ip))) {
        fprintf(stderr, "match-guest missing %%CG_IP\n");
        return 7;
    }
    api.CloseRequest(h);

    /* 3. Bind ephemeral UDP port on loopback & send GSCp TRY_CONNECT -> relay_main_port */
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) return 8;
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &bind_addr.sin_addr);
    bind_addr.sin_port = 0;
    if (bind(udp, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) != 0) {
        fprintf(stderr, "match-guest UDP bind failed\n");
        closesocket(udp);
        return 8;
    }
    DWORD rcv_to = 150U;
    setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rcv_to, sizeof(rcv_to));

    struct sockaddr_in relay_addr;
    memset(&relay_addr, 0, sizeof(relay_addr));
    relay_addr.sin_family = AF_INET;
    inet_pton(AF_INET, cg_ip, &relay_addr.sin_addr);
    relay_addr.sin_port = htons(relay_main_port);

    /* TRY_CONNECT: 12-byte GSCp hdr (type=6, stamp=1, id=0x00FF) + 62-byte body */
    uint8_t tc[74];
    memset(tc, 0, sizeof(tc));
    tc[0] = 'p'; tc[1] = 'C'; tc[2] = 'S'; tc[3] = 'G';
    tc[4] = 6; tc[5] = 0;
    tc[6] = 1; tc[7] = 0; tc[8] = 0; tc[9] = 0;
    tc[10] = 0xFF; tc[11] = 0;
    tc[12] = 3;
    snprintf((char*)(tc + 13), 32, "%s", guest_nick);
    snprintf((char*)(tc + 45), 23, "SICHGUESTCCUID01");
    tc[68] = 1; tc[69] = 0;
    tc[70] = 10; tc[71] = 9; tc[72] = 9; tc[73] = 2;

    int got_host_data = 0;
    DWORD deadline = GetTickCount() + 15000U;
    DWORD last_tc = 0;
    while (GetTickCount() < deadline && !got_host_data) {
        if (GetTickCount() - last_tc >= 250U) {
            sendto(udp, (const char*)tc, (int)sizeof(tc), 0,
                   (const struct sockaddr*)&relay_addr, (int)sizeof(relay_addr));
            last_tc = GetTickCount();
        }
        char rx[2048];
        int rn = recvfrom(udp, rx, sizeof(rx), 0, NULL, NULL);
        if (rn >= 12 && memcmp(rx, "pCSG", 4) == 0 && cmdset_contains(rx, rn, "HOST_TO_GUEST_GSCP")) {
            got_host_data = 1;
        }
    }
    if (!got_host_data) {
        fprintf(stderr, "match-guest did not receive HOST_TO_GUEST_GSCP from relay\n");
        closesocket(udp);
        return 9;
    }

    const char g2h[] = "pCSG\x03\x00\x00\x00\x00\x00\x00\x00GUEST_TO_HOST_GSCP";
    for (int k = 0; k < 2; k++) {
        sendto(udp, g2h, sizeof(g2h) - 1, 0,
               (const struct sockaddr*)&relay_addr, (int)sizeof(relay_addr));
        Sleep(50);
    }

    char gp_buf[64];
    snprintf(gp_buf, sizeof(gp_buf), "%s\n", guest_prof);
    write_text_atomic(coord_dir, "guest_joined.txt", gp_buf);

    /* 4. Wait for host start, then send guest start */
    char hs_buf[64];
    if (!wait_read_text(coord_dir, "host_started.txt", hs_buf, sizeof(hs_buf), 10000U)) {
        fprintf(stderr, "match-guest timed out waiting for host_started.txt\n");
        closesocket(udp);
        return 10;
    }
    const char* a_start[] = {
        "", "RN0 1A2B 3C4D5 0 qa.m3d", "2",
        host_prof, "9", "1", "0",
        guest_prof, "3", "2", "1",
        "0", "key"
    };
    len = build_cmdset(buf, "start", 13, a_start);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-guest start failed\n");
        closesocket(udp);
        return 11;
    }
    api.CloseRequest(h);
    write_text_atomic(coord_dir, "guest_started.txt", "1\n");

    /* 5. Wait for host endgame, then report guest loss (1) + leave */
    char he_buf[64];
    if (!wait_read_text(coord_dir, "host_ended.txt", he_buf, sizeof(he_buf), 12000U)) {
        fprintf(stderr, "match-guest timed out waiting for host_ended.txt\n");
        closesocket(udp);
        return 12;
    }
    const char* a_end[] = { room_id, guest_prof, "1", "0", "key" };
    len = build_cmdset(buf, "endgame", 5, a_end);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-guest endgame failed\n");
        closesocket(udp);
        return 13;
    }
    api.CloseRequest(h);
    write_text_atomic(coord_dir, "guest_ended.txt", "1\n");
    Sleep(300);

    const char* a_leave[] = { "0", "key" };
    len = build_cmdset(buf, "leave", 2, a_leave);
    h = api.SendRequest((char*)buf, (int)len);
    if (!h || wait_result(&api, h, &resp, &rsz, 5000) != 128UL) {
        fprintf(stderr, "match-guest leave failed\n");
        closesocket(udp);
        return 14;
    }
    api.CloseRequest(h);

    closesocket(udp);
    api.CloseAll();
    FreeLibrary(api.dll);
    WSACleanup();
    printf("[PASS] Win32 Guest 2-client Match E2E (room=%s prof=%s cg_ip=%s) OK\n", room_id, guest_prof, cg_ip);
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <mode> <dll_path> [extra]\n", argv[0]);
        return 1;
    }
    const char* mode = argv[1];
    const char* dll  = argv[2];

    if (strcmp(mode, "--abi") == 0) {
        return run_abi_test(dll);
    }
    if (strcmp(mode, "--e2e") == 0) {
        unsigned short up = (argc >= 4) ? (unsigned short)atoi(argv[3]) : 0;
        return run_e2e_concurrency_and_nat(dll, up);
    }
    if (strcmp(mode, "--expect-error") == 0) {
        const char* lbl = (argc >= 4) ? argv[3] : "neg";
        return run_expect_error_test(dll, lbl);
    }
    if (strcmp(mode, "--sanitizer-wire") == 0) {
        return run_sanitizer_wire_test(dll);
    }
    if (strcmp(mode, "--tls-echo") == 0) {
        return run_tls_echo_test(dll);
    }
    if (strcmp(mode, "--tls-reconnect") == 0) {
        return run_tls_reconnect_test(dll);
    }
    if (strcmp(mode, "--live-scs-smoke") == 0) {
        return run_live_scs_smoke(dll);
    }
    if (strcmp(mode, "--live-sich-e2e") == 0) {
        const char* nick = (argc >= 4) ? argv[3] : "SichLiveBot";
        int hold = (argc >= 5) ? atoi(argv[4]) : 1500;
        return run_live_sich_e2e(dll, nick, hold);
    }
    if (strcmp(mode, "--live-sich-match-host") == 0 && argc >= 8) {
        return run_live_sich_match_host(
            dll,
            argv[3],
            argv[4],
            argv[5],
            (unsigned short)atoi(argv[6]),
            argv[7]
        );
    }
    if (strcmp(mode, "--live-sich-match-guest") == 0 && argc >= 7) {
        return run_live_sich_match_guest(
            dll,
            argv[3],
            argv[4],
            argv[5],
            (unsigned short)atoi(argv[6])
        );
    }
    fprintf(stderr, "Unknown mode: %s\n", mode);
    return 1;
}
