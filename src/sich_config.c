#include "sich_config.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

static int ascii_strcasecmp(const char* a, const char* b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int is_strict_ipv4(const char* s) {
    if (!s || !*s) return 0;
    int octets = 0;
    const char* p = s;
    while (*p) {
        if (*p < '0' || *p > '9') return 0;
        const char* start = p;
        uint32_t val = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (uint32_t)(*p - '0');
            if (val > 255U) return 0;
            p++;
        }
        size_t dlen = (size_t)(p - start);
        if (dlen > 1U && start[0] == '0') return 0; /* reject octal-ambiguous leading zero */
        octets++;
        if (octets > 4) return 0;
        if (*p == '.') {
            p++;
            if (!*p) return 0;
        } else if (*p != '\0') {
            return 0;
        }
    }
    return octets == 4;
}

static int is_local_lab_host(const char* host) {
    if (!host) return 0;
    if (strcmp(host, "127.0.0.1") == 0) return 1;
    if (ascii_strcasecmp(host, "localhost") == 0) return 1;
    if (strncmp(host, "192.168.64.", 11U) == 0 && is_strict_ipv4(host)) return 1;
    return 0;
}

void sich_config_init_defaults(sich_config_t* cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->server_addr, sizeof(cfg->server_addr), "%s", "lobby.sich.gg");
    cfg->server_port = 34001U;
    cfg->lang = 0U;
    cfg->vers = 2U;
    cfg->use_tls = 1;
    cfg->disable_nat_hook = 0;
    cfg->lab_relay_main_port = 34000U;
    snprintf(cfg->allowlist_path, sizeof(cfg->allowlist_path), "%s", "Internet\\sich_servers.json");
    snprintf(cfg->allowlist_sig_path, sizeof(cfg->allowlist_sig_path), "%s", "Internet\\sich_servers.json.sig");
    snprintf(cfg->token_path, sizeof(cfg->token_path), "%s", "Internet\\cash\\sich_token.dat");
    snprintf(cfg->proto_path, sizeof(cfg->proto_path), "%s", "Internet\\cash\\sich_proto.dat");
}

int sich_config_load_ini_mem(const char* text, size_t len, sich_config_t* cfg) {
    if (!text || !cfg) return -1;
    size_t pos = 0;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && text[pos] != '\n' && text[pos] != '\r') {
            pos++;
        }
        size_t line_end = pos;
        while (pos < len && (text[pos] == '\n' || text[pos] == '\r')) {
            pos++;
        }

        while (line_start < line_end &&
               (text[line_start] == ' ' || text[line_start] == '\t')) {
            line_start++;
        }
        while (line_end > line_start &&
               (text[line_end - 1U] == ' ' || text[line_end - 1U] == '\t')) {
            line_end--;
        }
        if (line_start >= line_end || text[line_start] == '#' || text[line_start] == ';') {
            continue;
        }

        size_t kstart = line_start;
        size_t kend = kstart;
        while (kend < line_end && text[kend] != ' ' && text[kend] != '\t' && text[kend] != '=') {
            kend++;
        }
        size_t vstart = kend;
        while (vstart < line_end && (text[vstart] == ' ' || text[vstart] == '\t' || text[vstart] == '=')) {
            vstart++;
        }
        if (kend == kstart || vstart >= line_end) {
            continue;
        }

        char key[64];
        char val[260];
        size_t klen = kend - kstart;
        size_t vlen = line_end - vstart;
        if (klen >= sizeof(key) || vlen >= sizeof(val)) {
            return -1;
        }
        memcpy(key, text + kstart, klen);
        key[klen] = '\0';
        memcpy(val, text + vstart, vlen);
        val[vlen] = '\0';

        if (ascii_strcasecmp(key, "ggwdserver_addr") == 0) {
            if (vlen == 0 || vlen > SICH_MAX_HOST_LEN) return -1;
            for (size_t i = 0; i < vlen; i++) {
                unsigned char c = (unsigned char)val[i];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '.' || c == '-')) {
                    return -1;
                }
            }
            memcpy(cfg->server_addr, val, vlen);
            cfg->server_addr[vlen] = '\0';
        } else if (ascii_strcasecmp(key, "ggwdserver_port") == 0) {
            char* endp = NULL;
            long p = strtol(val, &endp, 10);
            if (!endp || *endp != '\0' || p < 1 || p > 65535) return -1;
            cfg->server_port = (uint16_t)p;
        } else if (ascii_strcasecmp(key, "ggwdserver_lang") == 0) {
            char* endp = NULL;
            long l = strtol(val, &endp, 10);
            if (!endp || *endp != '\0' || l < 0 || l > 255) return -1;
            cfg->lang = (uint8_t)l;
        } else if (ascii_strcasecmp(key, "ggwdserver_vers") == 0) {
            char* endp = NULL;
            long v = strtol(val, &endp, 10);
            if (!endp || *endp != '\0' || v < 0 || v > 255) return -1;
            cfg->vers = (uint8_t)v;
        } else if (ascii_strcasecmp(key, "ggwdserver_tls") == 0) {
            cfg->use_tls = (strcmp(val, "0") == 0 || ascii_strcasecmp(val, "false") == 0) ? 0 : 1;
        } else if (ascii_strcasecmp(key, "sich_no_nat_hook") == 0) {
            cfg->disable_nat_hook = (strcmp(val, "1") == 0 || ascii_strcasecmp(val, "true") == 0) ? 1 : 0;
        } else if (ascii_strcasecmp(key, "sich_lab_relay_main_port") == 0) {
            char* endp = NULL;
            long p = strtol(val, &endp, 10);
            if (SICH_ALLOW_LOCAL_LAB && endp && *endp == '\0' && p >= 1 && p <= 65535) {
                cfg->lab_relay_main_port = (uint16_t)p;
            }
        } else if (ascii_strcasecmp(key, "sich_allowlist") == 0) {
            snprintf(cfg->allowlist_path, sizeof(cfg->allowlist_path), "%s", val);
        } else if (ascii_strcasecmp(key, "sich_allowlist_sig") == 0) {
            snprintf(cfg->allowlist_sig_path, sizeof(cfg->allowlist_sig_path), "%s", val);
        }
    }
    if (!SICH_ALLOW_LOCAL_LAB) {
        cfg->use_tls = 1; /* Plaintext disabled unconditionally in production builds */
    }
    return 0;
}

int sich_config_load_ini_file(const char* path, sich_config_t* cfg) {
    if (!path || !cfg) return -1;
    FILE* f = fopen(path, "rb");
    if (!f) {
        return 0; /* Missing ini keeps safe defaults */
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > 65536L) {
        fclose(f);
        return -1;
    }
    char* buf = (char*)malloc((size_t)sz + 1U);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    int rc = sich_config_load_ini_mem(buf, n, cfg);
    free(buf);
    return rc;
}

/* ============================================================================
 * Base64 & UTC Timestamp Helpers
 * ============================================================================ */

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char* in, size_t in_len, uint8_t* out, size_t out_cap, size_t* out_len) {
    while (in_len > 0 && (in[in_len - 1U] == '\r' || in[in_len - 1U] == '\n' ||
                          in[in_len - 1U] == ' ' || in[in_len - 1U] == '\t')) {
        in_len--;
    }
    if (in_len == 0 || (in_len % 4U) != 0) return -1;
    size_t pos = 0;
    for (size_t i = 0; i < in_len; i += 4U) {
        int a = b64_val((unsigned char)in[i]);
        int b = b64_val((unsigned char)in[i + 1U]);
        int c = (in[i + 2U] == '=') ? -2 : b64_val((unsigned char)in[i + 2U]);
        int d = (in[i + 3U] == '=') ? -2 : b64_val((unsigned char)in[i + 3U]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        if (c == -2 && d != -2) return -1;
        if ((c == -2 || d == -2) && i + 4U < in_len) return -1;

        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)(c >= 0 ? c : 0) << 6) | (uint32_t)(d >= 0 ? d : 0);
        if (pos >= out_cap) return -1;
        out[pos++] = (uint8_t)((v >> 16) & 0xFFU);
        if (c >= 0) {
            if (pos >= out_cap) return -1;
            out[pos++] = (uint8_t)((v >> 8) & 0xFFU);
        }
        if (d >= 0) {
            if (pos >= out_cap) return -1;
            out[pos++] = (uint8_t)(v & 0xFFU);
        }
    }
    *out_len = pos;
    return 0;
}

int sich_parse_spki_pin(const char* str, uint8_t out_hash[SICH_SPKI_HASH_LEN]) {
    if (!str || !out_hash) return -1;
    const char* p = str;
    if (strncmp(p, "sha256/", 7U) == 0) {
        p += 7U;
    }
    uint8_t tmp[40];
    size_t n = 0;
    if (b64_decode(p, strlen(p), tmp, sizeof(tmp), &n) != 0 || n != SICH_SPKI_HASH_LEN) {
        return -1;
    }
    memcpy(out_hash, tmp, SICH_SPKI_HASH_LEN);
    return 0;
}

static int parse_2d(const char* s, int* out) {
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9') return -1;
    *out = (s[0] - '0') * 10 + (s[1] - '0');
    return 0;
}

static int is_leap_year(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

int sich_check_utc_not_expired(const char* iso_utc, uint64_t now_utc_unix) {
    if (!iso_utc || strlen(iso_utc) != 20U) return 0;
    if (iso_utc[4] != '-' || iso_utc[7] != '-' || iso_utc[10] != 'T' ||
        iso_utc[13] != ':' || iso_utc[16] != ':' || iso_utc[19] != 'Z') {
        return 0;
    }
    int yh = 0, yl = 0, mon = 0, day = 0, hr = 0, min = 0, sec = 0;
    if (parse_2d(iso_utc, &yh) != 0 || parse_2d(iso_utc + 2, &yl) != 0 ||
        parse_2d(iso_utc + 5, &mon) != 0 || parse_2d(iso_utc + 8, &day) != 0 ||
        parse_2d(iso_utc + 11, &hr) != 0 || parse_2d(iso_utc + 14, &min) != 0 ||
        parse_2d(iso_utc + 17, &sec) != 0) {
        return 0;
    }
    int year = yh * 100 + yl;
    if (year < 1970 || mon < 1 || mon > 12 || hr > 23 || min > 59 || sec > 59) return 0;
    static const int mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int dim = mdays[mon - 1] + (mon == 2 && is_leap_year(year) ? 1 : 0);
    if (day < 1 || day > dim) return 0;

    int64_t days = 0;
    for (int y = 1970; y < year; y++) {
        days += is_leap_year(y) ? 366 : 365;
    }
    for (int m = 1; m < mon; m++) {
        days += mdays[m - 1] + (m == 2 && is_leap_year(year) ? 1 : 0);
    }
    days += (day - 1);

    uint64_t exp_unix = (uint64_t)days * 86400ULL +
                        (uint64_t)hr * 3600ULL +
                        (uint64_t)min * 60ULL +
                        (uint64_t)sec;
    return exp_unix > now_utc_unix;
}

/* ============================================================================
 * Minimal Strict JSON Parser for Signed Allowlist
 * ============================================================================ */

typedef struct {
    const char* s;
    size_t      len;
    size_t      pos;
} jcur_t;

static void j_ws(jcur_t* c) {
    while (c->pos < c->len) {
        char ch = c->s[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c->pos++;
        else break;
    }
}

static int j_expect(jcur_t* c, char ch) {
    j_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != ch) return -1;
    c->pos++;
    return 0;
}

static int j_string(jcur_t* c, char* out, size_t cap) {
    j_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '"') return -1;
    c->pos++;
    size_t w = 0;
    while (c->pos < c->len) {
        char ch = c->s[c->pos++];
        if (ch == '"') {
            if (w >= cap) return -1;
            out[w] = '\0';
            return 0;
        }
        if (ch == '\\') {
            if (c->pos >= c->len) return -1;
            char esc = c->s[c->pos++];
            switch (esc) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'b': ch = '\b'; break;
                case 'f': ch = '\f'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                default: return -1;
            }
        } else if ((unsigned char)ch < 0x20U) {
            return -1;
        }
        if (w + 1U >= cap) return -1;
        out[w++] = ch;
    }
    return -1;
}

static int j_uint64(jcur_t* c, uint64_t* out) {
    j_ws(c);
    if (c->pos >= c->len || c->s[c->pos] < '0' || c->s[c->pos] > '9') return -1;
    uint64_t v = 0;
    while (c->pos < c->len && c->s[c->pos] >= '0' && c->s[c->pos] <= '9') {
        uint64_t d = (uint64_t)(c->s[c->pos] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return -1;
        v = v * 10ULL + d;
        c->pos++;
    }
    *out = v;
    return 0;
}

static int j_bool(jcur_t* c, int* out) {
    j_ws(c);
    if (c->len - c->pos >= 4U && strncmp(c->s + c->pos, "true", 4U) == 0) {
        c->pos += 4U;
        *out = 1;
        return 0;
    }
    if (c->len - c->pos >= 5U && strncmp(c->s + c->pos, "false", 5U) == 0) {
        c->pos += 5U;
        *out = 0;
        return 0;
    }
    return -1;
}

static int j_skip_value(jcur_t* c, int depth);

static int j_skip_array(jcur_t* c, int depth) {
    if (j_expect(c, '[') != 0) return -1;
    j_ws(c);
    if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; return 0; }
    for (;;) {
        if (j_skip_value(c, depth + 1) != 0) return -1;
        j_ws(c);
        if (c->pos >= c->len) return -1;
        if (c->s[c->pos] == ']') { c->pos++; return 0; }
        if (c->s[c->pos] != ',') return -1;
        c->pos++;
    }
}

static int j_skip_object(jcur_t* c, int depth) {
    if (j_expect(c, '{') != 0) return -1;
    j_ws(c);
    if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; return 0; }
    char dummy[256];
    for (;;) {
        if (j_string(c, dummy, sizeof(dummy)) != 0) return -1;
        if (j_expect(c, ':') != 0) return -1;
        if (j_skip_value(c, depth + 1) != 0) return -1;
        j_ws(c);
        if (c->pos >= c->len) return -1;
        if (c->s[c->pos] == '}') { c->pos++; return 0; }
        if (c->s[c->pos] != ',') return -1;
        c->pos++;
    }
}

static int j_skip_value(jcur_t* c, int depth) {
    if (depth > 16) return -1;
    j_ws(c);
    if (c->pos >= c->len) return -1;
    char ch = c->s[c->pos];
    if (ch == '"') {
        char tmp[1024];
        return j_string(c, tmp, sizeof(tmp));
    }
    if (ch == '{') return j_skip_object(c, depth);
    if (ch == '[') return j_skip_array(c, depth);
    if (ch == 't' || ch == 'f') { int b = 0; return j_bool(c, &b); }
    if (ch == 'n' && c->len - c->pos >= 4U && strncmp(c->s + c->pos, "null", 4U) == 0) {
        c->pos += 4U;
        return 0;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        if (ch == '-') c->pos++;
        while (c->pos < c->len && ((c->s[c->pos] >= '0' && c->s[c->pos] <= '9') ||
               c->s[c->pos] == '.' || c->s[c->pos] == 'e' || c->s[c->pos] == 'E' ||
               c->s[c->pos] == '+' || c->s[c->pos] == '-')) {
            c->pos++;
        }
        return 0;
    }
    return -1;
}

static int parse_server_obj(jcur_t* c, sich_allowed_server_t* srv) {
    memset(srv, 0, sizeof(*srv));
    srv->tls_required = 1;
    if (j_expect(c, '{') != 0) return -1;
    j_ws(c);
    if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; return -1; }

    char key[64];
    for (;;) {
        if (j_string(c, key, sizeof(key)) != 0 || j_expect(c, ':') != 0) return -1;
        if (strcmp(key, "host") == 0) {
            if (j_string(c, srv->host, sizeof(srv->host)) != 0) return -1;
        } else if (strcmp(key, "port") == 0) {
            uint64_t p = 0;
            if (j_uint64(c, &p) != 0 || p < 1 || p > 65535) return -1;
            srv->port = (uint16_t)p;
        } else if (strcmp(key, "tls") == 0) {
            if (j_bool(c, &srv->tls_required) != 0) return -1;
        } else if (strcmp(key, "allow_self_signed_lab") == 0) {
            if (j_bool(c, &srv->allow_self_signed_lab) != 0) return -1;
        } else if (strcmp(key, "spki_pins") == 0) {
            if (j_expect(c, '[') != 0) return -1;
            j_ws(c);
            if (c->pos < c->len && c->s[c->pos] == ']') {
                c->pos++;
            } else {
                for (;;) {
                    char pin_str[96];
                    if (j_string(c, pin_str, sizeof(pin_str)) != 0) return -1;
                    if (srv->pin_count >= SICH_MAX_PINS) return -1;
                    if (sich_parse_spki_pin(pin_str, srv->spki_pins[srv->pin_count]) != 0) return -1;
                    srv->pin_count++;
                    j_ws(c);
                    if (c->pos >= c->len) return -1;
                    if (c->s[c->pos] == ']') { c->pos++; break; }
                    if (c->s[c->pos] != ',') return -1;
                    c->pos++;
                }
            }
        } else if (strcmp(key, "relay_ips") == 0) {
            if (j_expect(c, '[') != 0) return -1;
            j_ws(c);
            if (c->pos < c->len && c->s[c->pos] == ']') {
                c->pos++;
            } else {
                for (;;) {
                    char ip_str[16];
                    if (j_string(c, ip_str, sizeof(ip_str)) != 0) return -1;
                    if (!is_strict_ipv4(ip_str) || srv->relay_ip_count >= SICH_MAX_RELAYS) return -1;
                    snprintf(srv->relay_ips[srv->relay_ip_count], 16U, "%s", ip_str);
                    srv->relay_ip_count++;
                    j_ws(c);
                    if (c->pos >= c->len) return -1;
                    if (c->s[c->pos] == ']') { c->pos++; break; }
                    if (c->s[c->pos] != ',') return -1;
                    c->pos++;
                }
            }
        } else {
            if (j_skip_value(c, 1) != 0) return -1;
        }
        j_ws(c);
        if (c->pos >= c->len) return -1;
        if (c->s[c->pos] == '}') { c->pos++; break; }
        if (c->s[c->pos] != ',') return -1;
        c->pos++;
    }
    return (srv->host[0] != '\0' && srv->port > 0) ? 0 : -1;
}

static int decode_sig_blob(const uint8_t* sig_bytes, size_t sig_len, uint8_t out_sig[SICH_ED25519_SIG_LEN]) {
    if (!sig_bytes || sig_len == 0) return -1;
    if (sig_len == SICH_ED25519_SIG_LEN) {
        memcpy(out_sig, sig_bytes, SICH_ED25519_SIG_LEN);
        return 0;
    }
    /* Support base64-encoded signature files (with optional trailing newline/whitespace) */
    uint8_t tmp[96];
    size_t dec_len = 0;
    if (b64_decode((const char*)sig_bytes, sig_len, tmp, sizeof(tmp), &dec_len) == 0 &&
        dec_len == SICH_ED25519_SIG_LEN) {
        memcpy(out_sig, tmp, SICH_ED25519_SIG_LEN);
        return 0;
    }
    return -1;
}

int sich_allowlist_load_verified(const uint8_t* json_bytes,
                                 size_t json_len,
                                 const uint8_t* sig_bytes,
                                 size_t sig_len,
                                 const uint8_t pubkey[SICH_ED25519_PUBKEY_LEN],
                                 uint64_t min_seq,
                                 uint64_t now_utc_unix,
                                 sich_allowlist_t* out_list) {
    if (!json_bytes || json_len == 0 || json_len > 262144U || !sig_bytes || !pubkey || !out_list) {
        return -1;
    }
    uint8_t raw_sig[SICH_ED25519_SIG_LEN];
    if (decode_sig_blob(sig_bytes, sig_len, raw_sig) != 0) {
        return -1;
    }
    if (!sich_ed25519_verify(raw_sig, json_bytes, json_len, pubkey)) {
        return -1;
    }

    memset(out_list, 0, sizeof(*out_list));
    jcur_t cur = { (const char*)json_bytes, json_len, 0 };
    if (j_expect(&cur, '{') != 0) return -1;
    j_ws(&cur);
    if (cur.pos >= cur.len || cur.s[cur.pos] == '}') return -1;

    int has_schema = 0, has_seq = 0, has_exp = 0, has_srvs = 0;
    char key[64];
    for (;;) {
        if (j_string(&cur, key, sizeof(key)) != 0 || j_expect(&cur, ':') != 0) return -1;
        if (strcmp(key, "schema") == 0) {
            uint64_t sc = 0;
            if (j_uint64(&cur, &sc) != 0 || sc != 1ULL) return -1;
            out_list->schema = (uint32_t)sc;
            has_schema = 1;
        } else if (strcmp(key, "seq") == 0) {
            if (j_uint64(&cur, &out_list->seq) != 0) return -1;
            has_seq = 1;
        } else if (strcmp(key, "expires_at") == 0) {
            if (j_string(&cur, out_list->expires_at, sizeof(out_list->expires_at)) != 0) return -1;
            has_exp = 1;
        } else if (strcmp(key, "servers") == 0) {
            if (j_expect(&cur, '[') != 0) return -1;
            j_ws(&cur);
            if (cur.pos < cur.len && cur.s[cur.pos] == ']') {
                cur.pos++;
            } else {
                for (;;) {
                    if (out_list->server_count >= SICH_MAX_SERVERS) return -1;
                    if (parse_server_obj(&cur, &out_list->servers[out_list->server_count]) != 0) {
                        return -1;
                    }
                    out_list->server_count++;
                    j_ws(&cur);
                    if (cur.pos >= cur.len) return -1;
                    if (cur.s[cur.pos] == ']') { cur.pos++; break; }
                    if (cur.s[cur.pos] != ',') return -1;
                    cur.pos++;
                }
            }
            has_srvs = 1;
        } else {
            if (j_skip_value(&cur, 1) != 0) return -1;
        }
        j_ws(&cur);
        if (cur.pos >= cur.len) return -1;
        if (cur.s[cur.pos] == '}') { cur.pos++; break; }
        if (cur.s[cur.pos] != ',') return -1;
        cur.pos++;
    }
    j_ws(&cur);
    if (cur.pos != cur.len) return -1;
    if (!has_schema || !has_seq || !has_exp || !has_srvs) return -1;
    if (out_list->seq < min_seq) return -1;
    if (!sich_check_utc_not_expired(out_list->expires_at, now_utc_unix)) return -1;
    return 0;
}

int sich_is_target_authorized(const sich_config_t* cfg,
                              const sich_allowlist_t* allowlist,
                              int allowlist_loaded,
                              const char* host,
                              uint16_t port,
                              sich_allowed_server_t* out_server) {
    if (!cfg || !host || !*host || port == 0) return 0;

    if (allowlist_loaded && allowlist) {
        for (uint32_t i = 0; i < allowlist->server_count; i++) {
            const sich_allowed_server_t* srv = &allowlist->servers[i];
            if (ascii_strcasecmp(srv->host, host) == 0 && srv->port == port) {
                if (!SICH_ALLOW_LOCAL_LAB) {
                    if (!srv->tls_required || srv->pin_count < 2U || srv->allow_self_signed_lab) {
                        return 0;
                    }
                }
                if (out_server) *out_server = *srv;
                return 1;
            }
        }
    }

    if (SICH_ALLOW_LOCAL_LAB && is_local_lab_host(host)) {
        if (out_server) {
            memset(out_server, 0, sizeof(*out_server));
            snprintf(out_server->host, sizeof(out_server->host), "%s", host);
            out_server->port = port;
            out_server->tls_required = cfg->use_tls;
            out_server->allow_self_signed_lab = 1;
        }
        return 1;
    }

    return 0;
}

int sich_is_relay_ip_authorized(const sich_allowlist_t* allowlist,
                                int allowlist_loaded,
                                const char* ip_str) {
    if (!is_strict_ipv4(ip_str)) return 0;
    if (allowlist_loaded && allowlist) {
        for (uint32_t i = 0; i < allowlist->server_count; i++) {
            const sich_allowed_server_t* srv = &allowlist->servers[i];
            for (uint32_t k = 0; k < srv->relay_ip_count; k++) {
                if (strcmp(srv->relay_ips[k], ip_str) == 0) {
                    return 1;
                }
            }
        }
    }
    if (SICH_ALLOW_LOCAL_LAB && is_local_lab_host(ip_str)) {
        return 1;
    }
    return 0;
}

int sich_consume_one_time_token(const char* path, char* out_tok, size_t out_cap) {
    if (!path || !out_tok || out_cap < 4U) return -1;
    FILE* f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    char raw[260];
    size_t n = fread(raw, 1, sizeof(raw) - 1U, f);
    fclose(f);
    /* Delete immediately upon reading so token never lingers on disk */
#ifdef _WIN32
    DeleteFileA(path);
#else
    remove(path);
#endif
    while (n > 0 && (raw[n - 1U] == '\n' || raw[n - 1U] == '\r' || raw[n - 1U] == ' ' || raw[n - 1U] == '\t')) {
        n--;
    }
    raw[n] = '\0';
    if (n == 0 || n >= out_cap) {
        memset(raw, 0, sizeof(raw));
        return n == 0 ? 0 : -1;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)raw[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':';
        if (!ok) {
            memset(raw, 0, sizeof(raw));
            return -1;
        }
    }
    memcpy(out_tok, raw, n + 1U);
    memset(raw, 0, sizeof(raw));
    return (int)n;
}

int sich_read_protocol_hash(const char* path, char* out_hash, size_t out_cap) {
    if (!path || !out_hash || out_cap < 72U) return -1;
    FILE* f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    char raw[128];
    size_t n = fread(raw, 1, sizeof(raw) - 1U, f);
    fclose(f);
    while (n > 0 && (raw[n - 1U] == '\n' || raw[n - 1U] == '\r' || raw[n - 1U] == ' ' || raw[n - 1U] == '\t')) {
        n--;
    }
    raw[n] = '\0';
    if (n == 0) {
        return 0;
    }
    if (n != 71U || strncmp(raw, "sha256:", 7U) != 0) {
        return -1;
    }
    for (size_t i = 7U; i < 71U; i++) {
        unsigned char c = (unsigned char)raw[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return -1;
        }
    }
    memcpy(out_hash, raw, 72U);
    return 71;
}
