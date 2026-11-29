#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "gw_server_abi.h"
#include "sich_cmdset.h"
#include "sich_config.h"
#include "sich_ed25519.h"
#include "sich_nat_relay.h"
#include "sich_pubkey.h"
#include "sich_sanitizer.h"
#include "sich_tls.h"
#include "sich_zlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_REQUESTS 256U
#define FIRE_FORGET_TTL_MS 30000ULL

typedef enum {
    REQ_EMPTY = 0,
    REQ_QUEUED = 1,
    REQ_SENT = 2,
    REQ_DONE = 3,
    REQ_ERROR = 4
} req_state_t;

typedef struct {
    int           in_use;
    DWORD         handle;
    uint16_t      wire_num;
    req_state_t   state;
    int           fire_and_forget;
    int           sent_on_reused;
    int           retried;
    uint64_t      done_tick_ms;

    uint8_t*      req_frame;
    size_t        req_frame_len;

    uint8_t*      resp_buf;
    size_t        resp_len;
} req_slot_t;

static CRITICAL_SECTION g_cs;
static LONG g_cs_state = 0;

static int              g_initialized = 0;
static int              g_wsa_started = 0;
static int              g_stopping = 0;
static HANDLE           g_worker_thread = NULL;
static HANDLE           g_wake_event = NULL;
static WSAEVENT         g_sock_event = WSA_INVALID_EVENT;

static DWORD            g_next_handle = 1;
static uint16_t         g_next_wire_num = 1;
static req_slot_t       g_reqs[MAX_REQUESTS];

static sich_config_t    g_cfg;
static sich_allowlist_t g_allowlist;
static int              g_allowlist_loaded = 0;
static int              g_allowlist_corrupt = 0;

/* Cached relay state parsed from inbound LW_gvar / LW_show */
static char g_cur_relay_ip[16];
static char g_cur_relay_token[65];

static void ensure_global_cs(void) {
    if (InterlockedCompareExchange(&g_cs_state, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        InterlockedExchange(&g_cs_state, 2);
    }
    while (InterlockedCompareExchange(&g_cs_state, 2, 2) != 2) {
        Sleep(0);
    }
}

static uint64_t now_utc_unix(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    const uint64_t EPOCH_DIFF_100NS = 116444736000000000ULL;
    if (uli.QuadPart < EPOCH_DIFF_100NS) return 0;
    return (uli.QuadPart - EPOCH_DIFF_100NS) / 10000000ULL;
}

static uint64_t monotonic_ms(void) {
    return (uint64_t)GetTickCount64();
}

static void write_u16_le(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint16_t read_u16_le(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int read_entire_file(const char* path, uint8_t** out_buf, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return 1; /* absent */
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 262144L) {
        fclose(f);
        return -1;
    }
    uint8_t* buf = (uint8_t*)malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_len = n;
    return 0;
}

static void free_slot_locked(req_slot_t* slot) {
    free(slot->req_frame);
    free(slot->resp_buf);
    memset(slot, 0, sizeof(*slot));
}

static uint16_t alloc_wire_num_locked(void) {
    for (uint32_t tries = 0; tries < 65535U; tries++) {
        uint16_t cand = g_next_wire_num++;
        if (g_next_wire_num == 0) g_next_wire_num = 1;
        if (cand == 0) continue;

        int clash = 0;
        for (size_t i = 0; i < MAX_REQUESTS; i++) {
            if (g_reqs[i].in_use && g_reqs[i].wire_num == cand) {
                clash = 1;
                break;
            }
        }
        if (!clash) return cand;
    }
    return 1;
}

static void reap_fire_and_forget_locked(uint64_t now_ms, int force_oldest) {
    size_t oldest_idx = MAX_REQUESTS;
    uint64_t oldest_ts = UINT64_MAX;
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        req_slot_t* s = &g_reqs[i];
        if (!s->in_use || !s->fire_and_forget || s->state != REQ_DONE) continue;
        if (now_ms >= s->done_tick_ms && now_ms - s->done_tick_ms >= FIRE_FORGET_TTL_MS) {
            free_slot_locked(s);
        } else if (s->done_tick_ms < oldest_ts) {
            oldest_ts = s->done_tick_ms;
            oldest_idx = i;
        }
    }
    if (force_oldest && oldest_idx < MAX_REQUESTS) {
        free_slot_locked(&g_reqs[oldest_idx]);
    }
}

/* ============================================================================
 * Inbound GVAR / Relay Metadata Observer (on Sanitized CommandSet only)
 * ============================================================================ */

static void apply_gvar_kv(const char* k, size_t klen, const char* v, size_t vlen) {
    char key[32];
    char val[128];
    if (klen == 0 || klen >= sizeof(key)) return;
    memcpy(key, k, klen);
    key[klen] = '\0';

    if (vlen >= sizeof(val)) vlen = sizeof(val) - 1U;
    memcpy(val, v, vlen);
    val[vlen] = '\0';
    if (vlen >= 3U && val[vlen - 3U] == '\\' && val[vlen - 2U] == '0' && val[vlen - 1U] == '0') {
        vlen -= 3U;
        val[vlen] = '\0';
    }
    if (vlen > 0 && val[vlen - 1U] == '\0') vlen--;

    if (strcmp(key, "%NICK") == 0 && vlen > 0) {
        sich_nat_set_nick(val, vlen);
    } else if (strcmp(key, "%RELAY_IP") == 0) {
        if (sich_is_relay_ip_authorized(&g_allowlist, g_allowlist_loaded, val) &&
            vlen < sizeof(g_cur_relay_ip)) {
            memcpy(g_cur_relay_ip, val, vlen);
            g_cur_relay_ip[vlen] = '\0';
        } else {
            g_cur_relay_ip[0] = '\0';
        }
    } else if (strcmp(key, "%RELAY_TOKEN") == 0) {
        size_t tlen = (vlen < sizeof(g_cur_relay_token)) ? vlen : (sizeof(g_cur_relay_token) - 1U);
        memcpy(g_cur_relay_token, val, tlen);
        g_cur_relay_token[tlen] = '\0';
    } else if (strcmp(key, "%COMMAND") == 0) {
        if (strcmp(val, "CGAME") == 0 && g_cur_relay_ip[0]) {
            sich_nat_activate_relay(g_cur_relay_ip, g_cur_relay_token, 1);
        } else if (strcmp(val, "JGAME") == 0 && g_cur_relay_ip[0]) {
            sich_nat_activate_relay(g_cur_relay_ip, g_cur_relay_token, 0);
        }
    }
}

static void inspect_gvar_tokens(const char* text, size_t len) {
    /* Scans #exec(LW_gvar&%KEY&VAL&...) inside sanitized LW_show bodies */
    size_t i = 0;
    while (i + 13U < len) {
        if (text[i] == '#' && _strnicmp(text + i, "#exec(LW_gvar&", 14U) == 0) {
            size_t p = i + 14U;
            size_t end = p;
            while (end < len && text[end] != ')') end++;
            const char* toks[32];
            size_t tlen[32];
            size_t ntok = 0;
            size_t s = p;
            for (size_t k = p; k <= end; k++) {
                if (k == end || text[k] == '&') {
                    if (ntok < 32U) {
                        toks[ntok] = text + s;
                        tlen[ntok] = k - s;
                        ntok++;
                    }
                    s = k + 1U;
                }
            }
            for (size_t k = 0; k + 1U < ntok; k += 2U) {
                apply_gvar_kv(toks[k], tlen[k], toks[k + 1U], tlen[k + 1U]);
            }
            i = end;
        } else {
            i++;
        }
    }
}

static void observe_sanitized_inbound(const sich_cmdset_t* cs) {
    if (!cs) return;
    for (uint16_t i = 0; i < cs->ncmds; i++) {
        const sich_cmd_t* cmd = &cs->cmds[i];
        if (strcmp(cmd->name, "LW_gvar") == 0) {
            for (uint16_t j = 0; j + 1U < cmd->nargs; j += 2U) {
                size_t kl = cmd->args[j].len;
                size_t vl = cmd->args[j + 1U].len;
                const char* kp = (const char*)cmd->args[j].data;
                const char* vp = (const char*)cmd->args[j + 1U].data;
                if (kl > 0 && kp[kl - 1U] == '\0') kl--;
                if (vl > 0 && vp[vl - 1U] == '\0') vl--;
                apply_gvar_kv(kp, kl, vp, vl);
            }
        } else if (strcmp(cmd->name, "LW_show") == 0 && cmd->nargs >= 1U) {
            inspect_gvar_tokens((const char*)cmd->args[0].data, cmd->args[0].len);
        }
    }
}

/* ============================================================================
 * Background I/O Worker Thread
 * ============================================================================ */

typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
} rx_stream_t;

static void rx_reset(rx_stream_t* rx) {
    rx->len = 0;
}

static int rx_append(rx_stream_t* rx, const uint8_t* buf, size_t n) {
    if (n == 0) return 0;
    if (rx->len + n > SICH_FRAME_MAX_WIRE + 4096U) {
        return -1;
    }
    if (rx->len + n > rx->cap) {
        size_t ncap = rx->cap ? rx->cap * 2U : 16384U;
        while (ncap < rx->len + n) ncap *= 2U;
        if (ncap > SICH_FRAME_MAX_WIRE + 4096U) {
            ncap = SICH_FRAME_MAX_WIRE + 4096U;
        }
        uint8_t* p = (uint8_t*)realloc(rx->data, ncap);
        if (!p) return -1;
        rx->data = p;
        rx->cap = ncap;
    }
    memcpy(rx->data + rx->len, buf, n);
    rx->len += n;
    return 0;
}

static void fail_all_inflight_locked(void) {
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        req_slot_t* s = &g_reqs[i];
        if (!s->in_use) continue;
        if (s->state == REQ_QUEUED || s->state == REQ_SENT) {
            s->state = REQ_ERROR;
            free(s->req_frame);
            s->req_frame = NULL;
            s->req_frame_len = 0;
        }
    }
}

/*
 * Handles transport EOF/drop while keeping queued (unsent) requests intact and
 * allowing one transparent reconnect+retry for a request sent on a reused socket
 * whose server end closed the idle TLS stream concurrently.
 */
static int recover_on_drop_locked(void) {
    int any_queued = 0;
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        req_slot_t* s = &g_reqs[i];
        if (!s->in_use) continue;
        if (s->state == REQ_QUEUED) {
            any_queued = 1;
        } else if (s->state == REQ_SENT) {
            if (s->sent_on_reused && !s->retried && s->req_frame && s->req_frame_len > 0) {
                s->state = REQ_QUEUED;
                s->retried = 1;
                s->sent_on_reused = 0;
                any_queued = 1;
            } else {
                s->state = REQ_ERROR;
                free(s->req_frame);
                s->req_frame = NULL;
                s->req_frame_len = 0;
            }
        }
    }
    return any_queued;
}

static void complete_request_with_payload(uint16_t wire_num, uint8_t* payload, size_t payload_len) {
    EnterCriticalSection(&g_cs);
    int matched = 0;
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        req_slot_t* s = &g_reqs[i];
        if (s->in_use && s->wire_num == wire_num &&
            (s->state == REQ_SENT || s->state == REQ_QUEUED)) {
            free(s->req_frame);
            s->req_frame = NULL;
            s->req_frame_len = 0;
            s->resp_buf = payload;
            s->resp_len = payload_len;
            s->state = REQ_DONE;
            matched = 1;
            break;
        }
    }
    LeaveCriticalSection(&g_cs);
    if (!matched) {
        free(payload);
    }
}

static int process_rx_frames(rx_stream_t* rx) {
    while (rx->len >= 12U) {
        uint16_t wire_num = read_u16_le(rx->data);
        uint32_t fsize = read_u32_le(rx->data + 4U);
        uint32_t raw_len = read_u32_le(rx->data + 8U);

        /* Defensive pre-decompression limits (spec 4.1) */
        if (fsize < 12U || fsize > SICH_FRAME_MAX_WIRE || raw_len > SICH_FRAME_MAX_RAW) {
            return -1;
        }
        if (rx->len < fsize) {
            break; /* wait for rest of frame */
        }

        uint8_t* safe_buf = NULL;
        size_t   safe_len = 0;

        if (fsize == 12U) {
            if (raw_len != 0) return -1;
            safe_buf = (uint8_t*)malloc(2U);
            if (!safe_buf) return -1;
            safe_buf[0] = 0;
            safe_buf[1] = 0;
            safe_len = 2U;
        } else {
            uint8_t* raw_buf = NULL;
            size_t actual_len = 0;
            int zrc = sich_zlib_inflate_capped(rx->data + 12U,
                                               (size_t)(fsize - 12U),
                                               (size_t)raw_len,
                                               SICH_FRAME_MAX_RAW,
                                               &raw_buf,
                                               &actual_len);
            if (zrc != SICH_ZLIB_OK) {
                return -1;
            }

            sich_cmdset_t raw_cs;
            if (sich_cmdset_parse(raw_buf, actual_len, &raw_cs) != 0) {
                free(raw_buf);
                return -1;
            }
            free(raw_buf);

            sich_cmdset_t clean_cs;
            sich_sanitize_stats_t sstats;
            if (sich_sanitize_inbound_cmdset(&raw_cs, &clean_cs, &sstats) != 0) {
                sich_cmdset_free(&raw_cs);
                return -1;
            }
            sich_cmdset_free(&raw_cs);

            observe_sanitized_inbound(&clean_cs);

            if (sich_cmdset_serialize(&clean_cs, &safe_buf, &safe_len) != 0) {
                sich_cmdset_free(&clean_cs);
                return -1;
            }
            sich_cmdset_free(&clean_cs);
        }

        complete_request_with_payload(wire_num, safe_buf, safe_len);

        if (rx->len > fsize) {
            memmove(rx->data, rx->data + fsize, rx->len - fsize);
        }
        rx->len -= fsize;
    }
    return 0;
}

static int ensure_connected(sich_transport_t* tr) {
    if (sich_transport_is_connected(tr)) {
        return 0;
    }
    if (g_allowlist_corrupt) {
        return -1;
    }

    sich_allowed_server_t srv;
    if (!sich_is_target_authorized(&g_cfg, &g_allowlist, g_allowlist_loaded,
                                   g_cfg.server_addr, g_cfg.server_port, &srv)) {
        return -1;
    }

    sich_tls_connect_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.host = g_cfg.server_addr;
    opts.port = g_cfg.server_port;
    opts.use_tls = SICH_ALLOW_LOCAL_LAB ? (g_cfg.use_tls && srv.tls_required) : 1;
    opts.allow_self_signed_lab = SICH_ALLOW_LOCAL_LAB ? srv.allow_self_signed_lab : 0;
    opts.pin_count = srv.pin_count;
    memcpy(opts.spki_pins, srv.spki_pins, sizeof(opts.spki_pins));
    opts.connect_timeout_ms = 8000U;

    if (sich_transport_connect(tr, &opts) != SICH_TLS_OK) {
        return -1;
    }
    SOCKET s = (SOCKET)sich_transport_socket(tr);
    if (s != INVALID_SOCKET && g_sock_event != WSA_INVALID_EVENT) {
        WSAEventSelect(s, g_sock_event, FD_READ | FD_CLOSE);
    }
    return 0;
}

/* Drains non-blocking inbound TLS/TCP data. Returns 0 ok, 1 drop (retry possible), -1 protocol error. */
static int drain_transport_rx(sich_transport_t* tr, rx_stream_t* rx, int* out_need_retry) {
    if (out_need_retry) *out_need_retry = 0;
    if (!sich_transport_is_connected(tr)) {
        return 0;
    }
    for (;;) {
        uint8_t tmp[8192];
        int r = sich_transport_recv_some(tr, tmp, sizeof(tmp), 0);
        if (r == SICH_TLS_EAGAIN) {
            return 0;
        }
        if (r <= 0) {
            sich_transport_close(tr);
            rx_reset(rx);
            EnterCriticalSection(&g_cs);
            int retry = recover_on_drop_locked();
            LeaveCriticalSection(&g_cs);
            if (out_need_retry) *out_need_retry = retry;
            return 1;
        }
        if (rx_append(rx, tmp, (size_t)r) != 0 || process_rx_frames(rx) != 0) {
            sich_transport_close(tr);
            rx_reset(rx);
            EnterCriticalSection(&g_cs);
            fail_all_inflight_locked();
            LeaveCriticalSection(&g_cs);
            return -1;
        }
    }
}

static DWORD WINAPI worker_thread_proc(LPVOID param) {
    (void)param;
    sich_transport_t* tr = sich_transport_create();
    rx_stream_t rx;
    memset(&rx, 0, sizeof(rx));
    int conn_tx_count = 0;

    for (;;) {
        int need_retry = 0;

        /* Poll/drain server FIN / close_notify BEFORE sending queued work on a reused socket. */
        (void)drain_transport_rx(tr, &rx, &need_retry);
        if (!sich_transport_is_connected(tr)) {
            conn_tx_count = 0;
        }

        EnterCriticalSection(&g_cs);
        int stopping = g_stopping;
        int has_queued = 0;
        for (size_t i = 0; i < MAX_REQUESTS; i++) {
            if (g_reqs[i].in_use && g_reqs[i].state == REQ_QUEUED) {
                has_queued = 1;
                break;
            }
        }
        reap_fire_and_forget_locked(monotonic_ms(), 0);
        LeaveCriticalSection(&g_cs);

        if (stopping) {
            break;
        }

        if (has_queued) {
            int was_connected = sich_transport_is_connected(tr);
            if (ensure_connected(tr) != 0) {
                EnterCriticalSection(&g_cs);
                fail_all_inflight_locked();
                LeaveCriticalSection(&g_cs);
                rx_reset(&rx);
                conn_tx_count = 0;
            } else {
                if (!was_connected) {
                    conn_tx_count = 0;
                }
                for (;;) {
                    uint8_t* frame = NULL;
                    size_t flen = 0;
                    size_t slot_idx = MAX_REQUESTS;

                    EnterCriticalSection(&g_cs);
                    for (size_t i = 0; i < MAX_REQUESTS; i++) {
                        if (g_reqs[i].in_use && g_reqs[i].state == REQ_QUEUED) {
                            frame = g_reqs[i].req_frame;
                            flen = g_reqs[i].req_frame_len;
                            slot_idx = i;
                            break;
                        }
                    }
                    LeaveCriticalSection(&g_cs);

                    if (slot_idx == MAX_REQUESTS) {
                        break;
                    }

                    int reused = (conn_tx_count > 0);
                    int send_ok = (sich_transport_send_all(tr, frame, flen) == SICH_TLS_OK);
                    int retry_now = 0;
                    EnterCriticalSection(&g_cs);
                    req_slot_t* s = &g_reqs[slot_idx];
                    if (s->in_use && s->req_frame == frame) {
                        if (send_ok) {
                            conn_tx_count++;
                            s->sent_on_reused = reused;
                            if (s->fire_and_forget) {
                                free(s->req_frame);
                                s->req_frame = NULL;
                                s->req_frame_len = 0;
                                uint8_t* empty_cs = (uint8_t*)calloc(1, 2U);
                                if (empty_cs) {
                                    s->resp_buf = empty_cs;
                                    s->resp_len = 2U;
                                    s->state = REQ_DONE;
                                    s->done_tick_ms = monotonic_ms();
                                } else {
                                    s->state = REQ_ERROR;
                                }
                            } else {
                                s->state = REQ_SENT;
                            }
                        } else if (reused && !s->retried) {
                            s->retried = 1;
                            s->sent_on_reused = 0;
                            s->state = REQ_QUEUED;
                            retry_now = 1;
                        } else {
                            free(s->req_frame);
                            s->req_frame = NULL;
                            s->req_frame_len = 0;
                            s->state = REQ_ERROR;
                        }
                    }
                    LeaveCriticalSection(&g_cs);

                    if (!send_ok) {
                        sich_transport_close(tr);
                        rx_reset(&rx);
                        conn_tx_count = 0;
                        EnterCriticalSection(&g_cs);
                        if (recover_on_drop_locked()) {
                            retry_now = 1;
                        }
                        LeaveCriticalSection(&g_cs);
                        if (retry_now) {
                            need_retry = 1;
                        }
                        break;
                    }
                }
            }
        }

        int rx_retry = 0;
        if (drain_transport_rx(tr, &rx, &rx_retry) != 0) {
            if (!sich_transport_is_connected(tr)) {
                conn_tx_count = 0;
            }
        }
        if (rx_retry) {
            need_retry = 1;
        }

        sich_nat_tick(monotonic_ms());

        if (need_retry) {
            continue;
        }

        HANDLE events[2];
        DWORD nevents = 1;
        events[0] = g_wake_event;
        if (sich_transport_is_connected(tr) && g_sock_event != WSA_INVALID_EVENT) {
            events[1] = g_sock_event;
            nevents = 2;
        }
        DWORD wait_rc = WSAWaitForMultipleEvents(nevents, events, FALSE, 250U, FALSE);
        if (wait_rc == WSA_WAIT_EVENT_0 + 1U && g_sock_event != WSA_INVALID_EVENT) {
            WSAResetEvent(g_sock_event);
        }
    }

    sich_transport_destroy(tr);
    free(rx.data);
    return 0;
}

/* ============================================================================
 * Public 6-Export Clean-Room ABI
 * ============================================================================ */

int GW_CDECL GW_InitAll(void) {
    ensure_global_cs();
    EnterCriticalSection(&g_cs);
    if (g_initialized) {
        LeaveCriticalSection(&g_cs);
        return 1;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        LeaveCriticalSection(&g_cs);
        return 0;
    }
    g_wsa_started = 1;

    sich_config_init_defaults(&g_cfg);
    if (sich_config_load_ini_file("Internet\\ggwdc.ini", &g_cfg) != 0) {
        WSACleanup();
        g_wsa_started = 0;
        LeaveCriticalSection(&g_cs);
        return 0;
    }

    g_allowlist_loaded = 0;
    g_allowlist_corrupt = 0;
    uint8_t* jbytes = NULL;
    size_t jlen = 0;
    int jrc = read_entire_file(g_cfg.allowlist_path, &jbytes, &jlen);
    if (jrc < 0) {
        g_allowlist_corrupt = 1;
    } else if (jrc == 0) {
        uint8_t* sbytes = NULL;
        size_t slen = 0;
        int src = read_entire_file(g_cfg.allowlist_sig_path, &sbytes, &slen);
        if (src != 0 ||
            sich_allowlist_load_verified(jbytes, jlen, sbytes, slen,
                                         SICH_EMBEDDED_ED25519_PUBKEY,
                                         SICH_MIN_ALLOWLIST_SEQ,
                                         now_utc_unix(),
                                         &g_allowlist) != 0) {
            g_allowlist_corrupt = 1;
        } else {
            g_allowlist_loaded = 1;
        }
        free(sbytes);
        free(jbytes);
    }

    g_cur_relay_ip[0] = '\0';
    g_cur_relay_token[0] = '\0';
    memset(g_reqs, 0, sizeof(g_reqs));
    g_stopping = 0;

    g_wake_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_sock_event = WSACreateEvent();
    if (!g_wake_event || g_sock_event == WSA_INVALID_EVENT) {
        if (g_wake_event) { CloseHandle(g_wake_event); g_wake_event = NULL; }
        if (g_sock_event != WSA_INVALID_EVENT) { WSACloseEvent(g_sock_event); g_sock_event = WSA_INVALID_EVENT; }
        WSACleanup();
        g_wsa_started = 0;
        LeaveCriticalSection(&g_cs);
        return 0;
    }

    sich_nat_set_relay_dst_port(SICH_ALLOW_LOCAL_LAB ? g_cfg.lab_relay_main_port : SICH_RELAY_MAIN_PORT);
    sich_nat_install_hooks(g_cfg.disable_nat_hook);

    g_worker_thread = CreateThread(NULL, 0, worker_thread_proc, NULL, 0, NULL);
    if (!g_worker_thread) {
        sich_nat_uninstall_hooks();
        CloseHandle(g_wake_event); g_wake_event = NULL;
        WSACloseEvent(g_sock_event); g_sock_event = WSA_INVALID_EVENT;
        WSACleanup();
        g_wsa_started = 0;
        LeaveCriticalSection(&g_cs);
        return 0;
    }

    g_initialized = 1;
    LeaveCriticalSection(&g_cs);
    return 1;
}

unsigned long GW_CDECL GW_SendRequest(char* data, int size) {
    if (!data || size < 2 || size > (int)SICH_FRAME_MAX_RAW) {
        return 0UL;
    }
    if (!GW_InitAll()) {
        return 0UL;
    }

    /* Copy caller buffer immediately and prepare frame outside global lock */
    sich_cmdset_t cs;
    if (sich_cmdset_parse((const uint8_t*)data, (size_t)size, &cs) != 0 || cs.ncmds == 0) {
        sich_cmdset_free(&cs);
        return 0UL;
    }

    int fire_forget = sich_cmd_is_fire_and_forget(cs.cmds[0].name);
    if (strcmp(cs.cmds[0].name, "leave") == 0) {
        sich_nat_deactivate_relay();
    }

    /* Inject SICH_RELAY=1 & optional single-use auth token on login (go try_enter) */
    if (strcmp(cs.cmds[0].name, "go") == 0 && cs.cmds[0].nargs >= 1U) {
        const char* method = (const char*)cs.cmds[0].args[0].data;
        if (strncmp(method, "try_enter", 9U) == 0) {
            for (uint16_t a = 1U; a < cs.cmds[0].nargs; a++) {
                const char* arg = (const char*)cs.cmds[0].args[a].data;
                if (strncmp(arg, "NICK=", 5U) == 0) {
                    size_t nl = cs.cmds[0].args[a].len;
                    if (nl > 5U) {
                        size_t val_len = nl - 5U;
                        if (arg[nl - 1U] == '\0') val_len--;
                        sich_nat_set_nick(arg + 5U, val_len);
                    }
                }
            }

            size_t ins_idx = (cs.cmds[0].nargs >= 2U) ? (size_t)(cs.cmds[0].nargs - 2U) : (size_t)cs.cmds[0].nargs;
            const char relay_cap[] = "SICH_RELAY=1";
            sich_cmd_insert_arg(&cs.cmds[0], ins_idx, (const uint8_t*)relay_cap, (uint32_t)(sizeof(relay_cap) - 1U));

            char proto[80];
            int plen = sich_read_protocol_hash(g_cfg.proto_path, proto, sizeof(proto));
            if (plen == 71) {
                char pkv[96];
                int pkvlen = snprintf(pkv, sizeof(pkv), "SICH_PROTO=%s", proto);
                if (pkvlen > 0 && pkvlen < (int)sizeof(pkv)) {
                    sich_cmd_insert_arg(&cs.cmds[0], ins_idx, (const uint8_t*)pkv, (uint32_t)pkvlen);
                }
            }

            char tok[260];
            int tlen = sich_consume_one_time_token(g_cfg.token_path, tok, sizeof(tok));
            if (tlen > 0) {
                char kv[280];
                int kvlen = snprintf(kv, sizeof(kv), "SICH_TOKEN=%s", tok);
                SecureZeroMemory(tok, sizeof(tok));
                if (kvlen > 0 && kvlen < (int)sizeof(kv)) {
                    sich_cmd_insert_arg(&cs.cmds[0], ins_idx, (const uint8_t*)kv, (uint32_t)kvlen);
                    SecureZeroMemory(kv, sizeof(kv));
                }
            }
        }
    }

    uint8_t* raw_blob = NULL;
    size_t raw_len = 0;
    if (sich_cmdset_serialize(&cs, &raw_blob, &raw_len) != 0) {
        sich_cmdset_free(&cs);
        return 0UL;
    }
    sich_cmdset_free(&cs);

    uint8_t* zbuf = NULL;
    size_t zlen = 0;
    if (sich_zlib_deflate(raw_blob, raw_len, &zbuf, &zlen) != SICH_ZLIB_OK) {
        free(raw_blob);
        return 0UL;
    }
    free(raw_blob);

    if (12U + zlen > SICH_FRAME_MAX_WIRE) {
        free(zbuf);
        return 0UL;
    }

    uint8_t* frame = (uint8_t*)malloc(12U + zlen);
    if (!frame) {
        free(zbuf);
        return 0UL;
    }
    memcpy(frame + 12U, zbuf, zlen);
    free(zbuf);

    ensure_global_cs();
    EnterCriticalSection(&g_cs);

    if (!g_initialized || g_stopping) {
        LeaveCriticalSection(&g_cs);
        free(frame);
        return 0UL;
    }

    size_t idx = MAX_REQUESTS;
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        if (!g_reqs[i].in_use) {
            idx = i;
            break;
        }
    }
    if (idx == MAX_REQUESTS) {
        reap_fire_and_forget_locked(monotonic_ms(), 1);
        for (size_t i = 0; i < MAX_REQUESTS; i++) {
            if (!g_reqs[i].in_use) {
                idx = i;
                break;
            }
        }
    }
    if (idx == MAX_REQUESTS) {
        LeaveCriticalSection(&g_cs);
        free(frame);
        return 0UL;
    }

    DWORD h = g_next_handle++;
    if (g_next_handle == 0) g_next_handle = 1;
    uint16_t wnum = alloc_wire_num_locked();

    write_u16_le(frame + 0U, wnum);
    frame[2] = g_cfg.lang;
    frame[3] = g_cfg.vers;
    write_u32_le(frame + 4U, (uint32_t)(12U + zlen));
    write_u32_le(frame + 8U, (uint32_t)raw_len);

    g_reqs[idx].in_use = 1;
    g_reqs[idx].handle = h;
    g_reqs[idx].wire_num = wnum;
    g_reqs[idx].state = REQ_QUEUED;
    g_reqs[idx].fire_and_forget = fire_forget;
    g_reqs[idx].done_tick_ms = 0;
    g_reqs[idx].req_frame = frame;
    g_reqs[idx].req_frame_len = 12U + zlen;
    g_reqs[idx].resp_buf = NULL;
    g_reqs[idx].resp_len = 0;

    HANDLE wake = g_wake_event;
    LeaveCriticalSection(&g_cs);

    if (wake) {
        SetEvent(wake);
    }
    return (unsigned long)h;
}

unsigned long GW_CDECL GW_GetRequestResult(unsigned long handle, char** out_data, int* out_size) {
    if (out_data) *out_data = NULL;
    if (out_size) *out_size = 0;
    if (handle == 0) return GW_REQ_ERROR;

    ensure_global_cs();
    EnterCriticalSection(&g_cs);
    if (!g_initialized) {
        LeaveCriticalSection(&g_cs);
        return GW_REQ_ERROR;
    }

    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        req_slot_t* s = &g_reqs[i];
        if (s->in_use && s->handle == (DWORD)handle) {
            if (s->state == REQ_DONE) {
                if (out_data) *out_data = (char*)s->resp_buf;
                if (out_size) *out_size = (int)s->resp_len;
                LeaveCriticalSection(&g_cs);
                return GW_REQ_DONE;
            }
            if (s->state == REQ_ERROR) {
                LeaveCriticalSection(&g_cs);
                return GW_REQ_ERROR;
            }
            LeaveCriticalSection(&g_cs);
            return GW_REQ_PENDING;
        }
    }

    LeaveCriticalSection(&g_cs);
    return GW_REQ_ERROR;
}

void GW_CDECL GW_Process(void) {
    /* Intentional lightweight tick: all network I/O executes on background worker thread */
}

void GW_CDECL GW_CloseRequest(unsigned long handle) {
    if (handle == 0) return;
    ensure_global_cs();
    EnterCriticalSection(&g_cs);
    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        if (g_reqs[i].in_use && g_reqs[i].handle == (DWORD)handle) {
            free_slot_locked(&g_reqs[i]);
            break;
        }
    }
    LeaveCriticalSection(&g_cs);
}

void GW_CDECL GW_CloseAll(void) {
    ensure_global_cs();
    EnterCriticalSection(&g_cs);
    if (!g_initialized) {
        LeaveCriticalSection(&g_cs);
        return;
    }
    g_stopping = 1;
    HANDLE th = g_worker_thread;
    HANDLE wake = g_wake_event;
    LeaveCriticalSection(&g_cs);

    if (wake) {
        SetEvent(wake);
    }
    if (th) {
        WaitForSingleObject(th, 5000U);
        CloseHandle(th);
    }

    EnterCriticalSection(&g_cs);
    g_worker_thread = NULL;
    sich_nat_uninstall_hooks();

    for (size_t i = 0; i < MAX_REQUESTS; i++) {
        if (g_reqs[i].in_use) {
            free_slot_locked(&g_reqs[i]);
        }
    }
    if (g_wake_event) {
        CloseHandle(g_wake_event);
        g_wake_event = NULL;
    }
    if (g_sock_event != WSA_INVALID_EVENT) {
        WSACloseEvent(g_sock_event);
        g_sock_event = WSA_INVALID_EVENT;
    }
    if (g_wsa_started) {
        WSACleanup();
        g_wsa_started = 0;
    }
    g_initialized = 0;
    g_stopping = 0;
    g_cur_relay_ip[0] = '\0';
    g_cur_relay_token[0] = '\0';
    LeaveCriticalSection(&g_cs);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        ensure_global_cs();
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        /* Only join worker thread when unloaded via FreeLibrary (lpvReserved == NULL) */
        if (lpvReserved == NULL) {
            GW_CloseAll();
        } else if (InterlockedCompareExchange(&g_cs_state, 2, 2) == 2) {
            g_stopping = 1;
            if (g_wake_event) SetEvent(g_wake_event);
        }
    }
    return TRUE;
}
