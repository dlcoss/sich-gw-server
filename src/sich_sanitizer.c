#include "sich_sanitizer.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int ascii_strncasecmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static int is_hex_digit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return 0;
}

static void record_reason(sich_sanitize_stats_t* stats, const char* msg) {
    if (!stats || !msg) return;
    snprintf(stats->last_reason, sizeof(stats->last_reason), "%s", msg);
}

/*
 * Decodes \XX hex escapes used in GSC Command/CML strings so obfuscated
 * directives like LW_\70roc or #\65xec cannot evade inspection.
 */
static size_t decode_hex_escapes(const char* in, size_t len, char* out, size_t out_cap) {
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1U < out_cap; i++) {
        if (in[i] == '\\' && i + 2U < len && is_hex_digit(in[i + 1U]) && is_hex_digit(in[i + 2U])) {
            uint8_t b = (uint8_t)((hex_val(in[i + 1U]) << 4) | hex_val(in[i + 2U]));
            out[j++] = (char)(b ? b : ' ');
            i += 2U;
        } else {
            out[j++] = in[i];
        }
    }
    out[j] = '\0';
    return j;
}

static int is_cmd_hard_denied(const char* name) {
    static const char* const deny[] = {
        "LW_proc", "LW_abort", "LW_xcfile", "LW_compose",
        "LW_bonus", "LW_message", "LW_mpt"
    };
    for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
        if (ascii_strcasecmp(name, deny[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_cmd_allowlisted(const char* name) {
    static const char* const allow[] = {
        "LW_show", "LW_gvar", "LW_key", "LW_tbl", "LW_dtbl",
        "LW_echo", "LW_cfile", "LW_time", "LW_file"
    };
    for (size_t i = 0; i < sizeof(allow) / sizeof(allow[0]); i++) {
        if (strcmp(name, allow[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * Safe UI-widget state directives emitted by legacy lobby templates inside #exec(...)
 * of LW_show (cannot access files, spawn processes, or execute pointers).
 */
static int is_exec_ui_cmd_allowlisted(const char* name) {
    if (is_cmd_allowlisted(name)) return 1;
    static const char* const ui_allow[] = {
        "LW_lockbox", "LW_enb", "LW_visbox", "LW_lockall", "LW_unlockall"
    };
    for (size_t i = 0; i < sizeof(ui_allow) / sizeof(ui_allow[0]); i++) {
        if (strcmp(name, ui_allow[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static size_t effective_cstr_len(const uint8_t* data, uint32_t len, int* has_inner_nul) {
    *has_inner_nul = 0;
    if (len == 0 || !data) return 0;
    size_t eff = (data[len - 1U] == '\0') ? (size_t)(len - 1U) : (size_t)len;
    for (size_t i = 0; i < eff; i++) {
        if (data[i] == '\0') {
            *has_inner_nul = 1;
            return i;
        }
    }
    return eff;
}

static int is_ascii_digits(const char* s, size_t len) {
    if (len == 0 || len > 16U) return 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

int sich_is_safe_cache_filename(const char* name, size_t len) {
    if (!name || len == 0 || len > 64U) return 0;
    if (name[0] == '.') return 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        int ok = (c >= 'A' && c <= 'Z') ||
                 (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') ||
                 c == '_' || c == '.' || c == '-';
        if (!ok) {
            return 0; /* blocks '/', '\\', ':', NUL, control chars, whitespace */
        }
        if (i + 1U < len && name[i] == '.' && name[i + 1U] == '.') {
            return 0; /* blocks ".." traversal anywhere */
        }
    }

    const char* dot = NULL;
    for (size_t i = len; i > 0; i--) {
        if (name[i - 1U] == '.') {
            dot = &name[i - 1U];
            break;
        }
    }
    if (!dot) return 0;

    size_t ext_len = len - (size_t)(dot - name);
    if (ext_len == 4U && ascii_strncasecmp(dot, ".cml", 4U) == 0) return 1;
    if (ext_len == 5U && ascii_strncasecmp(dot, ".dcml", 5U) == 0) return 1;
    if (ext_len == 4U && ascii_strncasecmp(dot, ".txt", 4U) == 0) return 1;
    if (ext_len == 4U && ascii_strncasecmp(dot, ".dat", 4U) == 0) return 1;
    return 0;
}

static int is_allowed_https_host(const char* host, size_t len) {
    if (!host || len == 0 || len > 128U) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)host[i];
        int ok = (c >= 'A' && c <= 'Z') ||
                 (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') ||
                 c == '-' || c == '.';
        if (!ok) return 0;
    }
    if (host[0] == '.' || host[len - 1U] == '.') return 0;

    if (len == 7U && ascii_strncasecmp(host, "sich.gg", 7U) == 0) return 1;
    if (len > 8U && ascii_strncasecmp(host + (len - 8U), ".sich.gg", 8U) == 0) {
        if (host[len - 9U] != '.' && host[len - 9U] != '-') return 1;
    }
    if (len == 13U && ascii_strncasecmp(host, "cossacks.wiki", 13U) == 0) return 1;
    if (len == 20U && ascii_strncasecmp(host, "store.steampowered.com", 20U) == 0) return 1;
    if (len == 11U && ascii_strncasecmp(host, "www.gog.com", 11U) == 0) return 1;
    return 0;
}

int sich_is_allowed_open_target(const char* target, size_t len) {
    if (!target || len < 15U || len > 1024U) return 0;
    /* Must start strictly with "open:https://" */
    if (ascii_strncasecmp(target, "open:https://", 13U) != 0) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)target[i];
        if (c < 0x21U || c >= 0x7FU || c == '\\' || c == '"' || c == '\'' || c == '`') {
            return 0;
        }
    }
    const char* authority = target + 13U;
    size_t rem = len - 13U;
    size_t auth_len = 0;
    while (auth_len < rem && authority[auth_len] != '/' &&
           authority[auth_len] != '?' && authority[auth_len] != '#') {
        if (authority[auth_len] == '@') {
            return 0; /* block userinfo phishing e.g. https://sich.gg@evil.com */
        }
        auth_len++;
    }
    if (auth_len == 0) return 0;

    size_t host_len = auth_len;
    for (size_t i = 0; i < auth_len; i++) {
        if (authority[i] == ':') {
            host_len = i;
            /* validate numeric port after ':' */
            size_t port_len = auth_len - i - 1U;
            if (port_len == 0 || port_len > 5U) return 0;
            uint32_t port = 0;
            for (size_t k = i + 1U; k < auth_len; k++) {
                if (authority[k] < '0' || authority[k] > '9') return 0;
                port = port * 10U + (uint32_t)(authority[k] - '0');
            }
            if (port == 0 || port > 65535U) return 0;
            break;
        }
    }
    return is_allowed_https_host(authority, host_len);
}

static int validate_lw_time_args(const char* const* args, const size_t* lens, size_t nargs, sich_sanitize_stats_t* stats) {
    if (nargs < 2U) return 0;
    if (!is_ascii_digits(args[0], lens[0])) {
        if (stats) stats->time_url_blocked++;
        record_reason(stats, "LW_time non-numeric timeout");
        return 0;
    }
    int saw_open = 0;
    for (size_t i = 1U; i < nargs; i++) {
        if (i + 1U == nargs && is_ascii_digits(args[i], lens[i])) {
            continue; /* trailing win id */
        }
        if (sich_is_allowed_open_target(args[i], lens[i])) {
            saw_open = 1;
            continue;
        }
        if (stats) stats->time_url_blocked++;
        record_reason(stats, "LW_time target not in HTTPS allowlist");
        return 0;
    }
    if (!saw_open) {
        if (stats) stats->time_url_blocked++;
        record_reason(stats, "LW_time missing valid open:https target");
        return 0;
    }
    return 1;
}

static int is_safe_exec_lw_file_target(const char* path, size_t len) {
    if (!path || len == 0) return 0;
    /* Legacy CML templates often end literal strings with "\00" */
    if (len >= 3U && path[len - 3U] == '\\' && path[len - 2U] == '0' && path[len - 1U] == '0') {
        len -= 3U;
    }
    while (len > 0 && (path[len - 1U] == ' ' || path[len - 1U] == '\0')) {
        len--;
    }
    if (len > 14U && ascii_strncasecmp(path, "Internet/Cash/", 14U) == 0) {
        return sich_is_safe_cache_filename(path + 14U, len - 14U);
    }
    if (len > 14U && ascii_strncasecmp(path, "Internet\\Cash\\", 14U) == 0) {
        return sich_is_safe_cache_filename(path + 14U, len - 14U);
    }
    return sich_is_safe_cache_filename(path, len);
}

static int validate_single_text_command(const char* cmd_text, size_t cmd_len, sich_sanitize_stats_t* stats) {
    /* Strip optional leading ':' and whitespace */
    while (cmd_len > 0 && (*cmd_text == ' ' || *cmd_text == '\t' || *cmd_text == '\r' || *cmd_text == '\n')) {
        cmd_text++;
        cmd_len--;
    }
    if (cmd_len == 0) return 0;
    if (cmd_text[0] == ':') {
        cmd_text++;
        cmd_len--;
    }
    /* Safe server navigation directive inside template #exec (e.g. GW|open&resize&height=...) */
    if (cmd_len >= 8U && ascii_strncasecmp(cmd_text, "GW|open&", 8U) == 0) {
        for (size_t k = 0; k + 1U < cmd_len; k++) {
            if (cmd_text[k] == '.' && cmd_text[k + 1U] == '.') return 0;
        }
        return 1;
    }
    if (cmd_len >= 6U && ascii_strncasecmp(cmd_text, "GW|go&", 6U) == 0) {
        for (size_t k = 0; k + 1U < cmd_len; k++) {
            if (cmd_text[k] == '.' && cmd_text[k + 1U] == '.') return 0;
        }
        return 1;
    }
    /* Split by '&' into name + args (max 64 args inside #exec) */
    const char* toks[64];
    size_t tok_lens[64];
    size_t ntok = 0;

    size_t start = 0;
    for (size_t i = 0; i <= cmd_len; i++) {
        if (i == cmd_len || cmd_text[i] == '&') {
            if (ntok >= 64U) return 0;
            toks[ntok] = cmd_text + start;
            tok_lens[ntok] = i - start;
            ntok++;
            start = i + 1U;
        }
    }
    if (ntok == 0 || tok_lens[0] == 0 || tok_lens[0] > SICH_CMD_MAX_NAME_LEN) {
        return 0;
    }
    char name[SICH_CMD_MAX_NAME_LEN + 1U];
    memcpy(name, toks[0], tok_lens[0]);
    name[tok_lens[0]] = '\0';

    if (is_cmd_hard_denied(name)) {
        if (stats) stats->exec_directives_blocked++;
        record_reason(stats, "Hard-denied LW_* command inside directive");
        return 0;
    }
    if (!is_exec_ui_cmd_allowlisted(name)) {
        if (stats) stats->exec_directives_blocked++;
        record_reason(stats, "Non-allowlisted command inside directive");
        return 0;
    }

    if (strcmp(name, "LW_time") == 0) {
        if (ntok < 2U) return 0;
        return validate_lw_time_args(toks + 1U, tok_lens + 1U, ntok - 1U, stats);
    }
    if (strcmp(name, "LW_cfile") == 0) {
        if (ntok < 2U || !sich_is_safe_cache_filename(toks[1], tok_lens[1])) {
            if (stats) stats->traversal_blocked++;
            record_reason(stats, "Unsafe filename in #exec LW_cfile");
            return 0;
        }
    }
    if (strcmp(name, "LW_file") == 0) {
        if (ntok < 2U || !is_safe_exec_lw_file_target(toks[1], tok_lens[1])) {
            if (stats) stats->traversal_blocked++;
            record_reason(stats, "Unsafe filename in #exec LW_file");
            return 0;
        }
    }
    if (strcmp(name, "LW_gvar") == 0) {
        for (size_t i = 1U; i + 1U < ntok; i += 2U) {
            if (tok_lens[i] == 9U && strcmp(toks[i], "%RELAY_IP") == 0) {
                /* Basic sanity check on IP literal (no path/control chars) */
                if (tok_lens[i + 1U] < 7U || tok_lens[i + 1U] > 15U) return 0;
            }
        }
    }
    /* Block explicit path traversal '..' in any directive argument */
    for (size_t i = 1U; i < ntok; i++) {
        for (size_t k = 0; k + 1U < tok_lens[i]; k++) {
            if (toks[i][k] == '.' && toks[i][k + 1U] == '.' &&
                (k + 2U == tok_lens[i] || toks[i][k + 2U] == '/' || toks[i][k + 2U] == '\\')) {
                if (stats) stats->traversal_blocked++;
                record_reason(stats, "Path traversal '..' in #exec");
                return 0;
            }
        }
    }
    return 1;
}

static int validate_exec_payload(const char* body, size_t body_len, int depth, sich_sanitize_stats_t* stats) {
    if (depth > 4) {
        record_reason(stats, "Nested #exec depth limit exceeded");
        return 0;
    }
    /* Decode hex escapes in a copy to block obfuscation */
    char* decoded = (char*)malloc(body_len + 1U);
    if (!decoded) return 0;
    size_t dlen = decode_hex_escapes(body, body_len, decoded, body_len + 1U);

    /* Reject nested #exec inside #exec (check both raw and decoded) */
    for (size_t i = 0; i + 5U <= body_len; i++) {
        if (body[i] == '#' && ascii_strncasecmp(body + i, "#exec", 5U) == 0) {
            free(decoded);
            if (stats) stats->exec_directives_blocked++;
            record_reason(stats, "Nested #exec inside #exec blocked");
            return 0;
        }
    }
    for (size_t i = 0; i + 5U <= dlen; i++) {
        if (decoded[i] == '#' && ascii_strncasecmp(decoded + i, "#exec", 5U) == 0) {
            free(decoded);
            if (stats) stats->exec_directives_blocked++;
            record_reason(stats, "Nested #exec inside #exec blocked");
            return 0;
        }
    }

    /* Split decoded body by '|' and validate every chained command inside #exec(...) */
    int ok = 1;
    size_t start = 0;
    while (start < dlen && (decoded[start] == ' ' || decoded[start] == '\t' || decoded[start] == '\r' || decoded[start] == '\n')) {
        start++;
    }
    if (start < dlen && decoded[start] == ':') {
        start++;
    }
    /* Optional leading device prefix "GW|" once for the directive chain */
    int gw_dev = 0;
    if (dlen - start >= 3U && ascii_strncasecmp(decoded + start, "GW|", 3U) == 0) {
        gw_dev = 1;
        start += 3U;
    }

    for (size_t i = start; i <= dlen; i++) {
        if (i == dlen || decoded[i] == '|') {
            if (i > start) {
                const char* seg = decoded + start;
                size_t slen = i - start;
                /* When inside GW| device chain, allow safe server navigation open& / go& */
                if (gw_dev && ((slen >= 5U && ascii_strncasecmp(seg, "open&", 5U) == 0) ||
                               (slen >= 3U && ascii_strncasecmp(seg, "go&", 3U) == 0))) {
                    for (size_t k = 0; k + 1U < slen; k++) {
                        if (seg[k] == '.' && seg[k + 1U] == '.') {
                            ok = 0;
                            break;
                        }
                    }
                    if (!ok) break;
                } else if (!validate_single_text_command(seg, slen, stats)) {
                    ok = 0;
                    break;
                }
            }
            start = i + 1U;
        }
    }

    free(decoded);
    return ok;
}

static int contains_case_insensitive(const char* hay, size_t hlen, const char* needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (ascii_strncasecmp(hay + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * Strips C-style // line comments from an LW_show CML buffer into a clean copy
 * so commented-out legacy lines like "//#exec(LW_cfile&Cookie\5C...)" cannot
 * trigger false blocks or parser ambiguity.
 */
static size_t strip_cml_line_comments(const char* in, size_t len, char* out, size_t cap) {
    size_t w = 0;
    size_t i = 0;
    int at_line_start = 1;
    while (i < len && w + 1U < cap) {
        if (at_line_start && i + 1U < len && in[i] == '/' && in[i + 1U] == '/') {
            while (i < len && in[i] != '\n') {
                i++;
            }
            if (i < len && in[i] == '\n') {
                out[w++] = '\n';
                i++;
            }
            at_line_start = 1;
            continue;
        }
        char ch = in[i++];
        out[w++] = ch;
        at_line_start = (ch == '\n' || ch == '\r');
    }
    out[w] = '\0';
    return w;
}

static int scan_cml_body(const char* body, size_t body_len, sich_sanitize_stats_t* stats) {
    char* decoded = (char*)malloc(body_len + 1U);
    if (!decoded) return 0;
    size_t dlen = decode_hex_escapes(body, body_len, decoded, body_len + 1U);

    /* Defense-in-depth: never let hard-denied primitives appear anywhere in CML */
    static const char* const hard_tokens[] = {
        "LW_proc", "LW_abort", "LW_xcfile", "LW_compose", "LW_bonus", "LW_message", "LW_mpt"
    };
    for (size_t k = 0; k < sizeof(hard_tokens) / sizeof(hard_tokens[0]); k++) {
        if (contains_case_insensitive(body, body_len, hard_tokens[k]) ||
            contains_case_insensitive(decoded, dlen, hard_tokens[k])) {
            free(decoded);
            if (stats) stats->exec_directives_blocked++;
            record_reason(stats, "Hard-denied LW_* primitive in LW_show CML");
            return 0;
        }
    }

    /* Scan both raw and decoded buffers for #exec(...) directives */
    const char* bufs[2] = { body, decoded };
    size_t lens[2] = { body_len, dlen };

    for (int pass = 0; pass < 2; pass++) {
        const char* s = bufs[pass];
        size_t slen = lens[pass];
        for (size_t i = 0; i < slen; i++) {
            if (s[i] == '#' && i + 5U <= slen && ascii_strncasecmp(s + i, "#exec", 5U) == 0) {
                size_t p = i + 5U;
                while (p < slen && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) {
                    p++;
                }
                if (p >= slen || s[p] != '(') {
                    free(decoded);
                    if (stats) stats->exec_directives_blocked++;
                    record_reason(stats, "Malformed #exec directive without '('");
                    return 0;
                }
                p++;
                size_t content_start = p;
                int paren_depth = 1;
                while (p < slen && paren_depth > 0) {
                    if (s[p] == '(') paren_depth++;
                    else if (s[p] == ')') paren_depth--;
                    if (paren_depth > 0) p++;
                }
                if (paren_depth != 0) {
                    free(decoded);
                    if (stats) stats->exec_directives_blocked++;
                    record_reason(stats, "Unterminated #exec(...) directive");
                    return 0;
                }
                size_t content_len = p - content_start;
                /* On pass 1 (decoded), a trailing \29 inside e.g. #exec(GW|open&resize...\29\n<RESIZE>)
                 * decodes to ')' and closes early if the literal ')' sits later; only reject if neither
                 * raw nor decoded validates cleanly when nested inside a resize template. */
                if (!validate_exec_payload(s + content_start, content_len, 0, stats)) {
                    free(decoded);
                    return 0;
                }
                i = p;
            }
            /* Also validate inline clickable { ... } actions for open: or traversal */
            if (s[i] == '{') {
                size_t p = i + 1U;
                while (p < slen && s[p] != '}') p++;
                if (p < slen) {
                    size_t inner_len = p - (i + 1U);
                    if (contains_case_insensitive(s + i + 1U, inner_len, "LW_time")) {
                        if (!validate_exec_payload(s + i + 1U, inner_len, 0, stats)) {
                            free(decoded);
                            return 0;
                        }
                    }
                    if (contains_case_insensitive(s + i + 1U, inner_len, "open:")) {
                        /* Only allow open:https://... to allowlisted hosts inside { ... } too */
                        const char* inner = s + i + 1U;
                        for (size_t k = 0; k + 5U <= inner_len; k++) {
                            if (ascii_strncasecmp(inner + k, "open:", 5U) == 0) {
                                size_t uend = k + 5U;
                                while (uend < inner_len && inner[uend] != '&' && inner[uend] != '|' &&
                                       inner[uend] != ')' && inner[uend] != ' ') {
                                    uend++;
                                }
                                if (!sich_is_allowed_open_target(inner + k, uend - k)) {
                                    free(decoded);
                                    if (stats) stats->time_url_blocked++;
                                    record_reason(stats, "Blocked open: URL inside CML action");
                                    return 0;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    free(decoded);
    return 1;
}

static int sanitize_tbl_cell(const uint8_t* in, uint32_t in_len, uint8_t** out, uint32_t* out_len) {
    uint8_t* buf = (uint8_t*)malloc((size_t)in_len + 1U);
    if (!buf) return -1;

    uint32_t w = 0;
    int has_nul = (in_len > 0 && in[in_len - 1U] == '\0') ? 1 : 0;
    uint32_t limit = has_nul ? (in_len - 1U) : in_len;

    for (uint32_t i = 0; i < limit; i++) {
        uint8_t b = in[i];
        if (b == 0x7FU) {
            /* Keep valid color/icon marker \x7F followed by 4 hex digits */
            if (i + 4U < limit &&
                is_hex_digit((char)in[i + 1U]) &&
                is_hex_digit((char)in[i + 2U]) &&
                is_hex_digit((char)in[i + 3U]) &&
                is_hex_digit((char)in[i + 4U])) {
                buf[w++] = b;
                buf[w++] = in[i + 1U];
                buf[w++] = in[i + 2U];
                buf[w++] = in[i + 3U];
                buf[w++] = in[i + 4U];
                i += 4U;
            }
            continue;
        }
        if (b < 0x20U) {
            continue; /* strip control bytes < 0x20 */
        }
        buf[w++] = b;
    }
    if (has_nul) {
        buf[w++] = '\0';
    }
    buf[w] = '\0';
    *out = buf;
    *out_len = w;
    return 0;
}

static int clone_cmd_clean(const sich_cmd_t* src, sich_cmd_t* dst) {
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->name, src->name, src->name_len + 1U);
    dst->name_len = src->name_len;
    dst->nargs = src->nargs;
    if (src->nargs > 0) {
        dst->args = (sich_cmd_arg_t*)calloc(src->nargs, sizeof(sich_cmd_arg_t));
        if (!dst->args) return -1;
        for (uint16_t j = 0; j < src->nargs; j++) {
            uint32_t l = src->args[j].len;
            dst->args[j].data = (uint8_t*)malloc((size_t)l + 1U);
            if (!dst->args[j].data) return -1;
            if (l > 0) memcpy(dst->args[j].data, src->args[j].data, l);
            dst->args[j].data[l] = '\0';
            dst->args[j].len = l;
        }
    }
    return 0;
}

static int validate_and_copy_command(const sich_cmd_t* cmd, sich_cmd_t* out_cmd, sich_sanitize_stats_t* stats) {
    if (is_cmd_hard_denied(cmd->name)) {
        if (stats) stats->commands_dropped++;
        record_reason(stats, "Hard-denied inbound LW_* command dropped");
        return 0;
    }
    if (!is_cmd_allowlisted(cmd->name)) {
        if (stats) stats->commands_dropped++;
        record_reason(stats, "Unknown/non-allowlisted inbound command dropped");
        return 0;
    }

    for (uint16_t j = 0; j < cmd->nargs; j++) {
        if (cmd->args[j].len > SICH_CMD_MAX_ARG_LEN) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "Argument exceeds 64 KiB cap");
            return 0;
        }
    }

    if (strcmp(cmd->name, "LW_time") == 0) {
        if (cmd->nargs < 2U || cmd->nargs > 16U) {
            if (stats) stats->commands_dropped++;
            return 0;
        }
        const char* args_p[16];
        size_t args_l[16];
        for (uint16_t j = 0; j < cmd->nargs; j++) {
            int inner_nul = 0;
            size_t elen = effective_cstr_len(cmd->args[j].data, cmd->args[j].len, &inner_nul);
            if (inner_nul) {
                if (stats) stats->commands_dropped++;
                return 0;
            }
            args_p[j] = (const char*)cmd->args[j].data;
            args_l[j] = elen;
        }
        if (!validate_lw_time_args(args_p, args_l, cmd->nargs, stats)) {
            if (stats) stats->commands_dropped++;
            return 0;
        }
        return (clone_cmd_clean(cmd, out_cmd) == 0) ? 1 : -1;
    }

    if (strcmp(cmd->name, "LW_file") == 0 || strcmp(cmd->name, "LW_cfile") == 0) {
        if (cmd->nargs < 1U) {
            if (stats) stats->commands_dropped++;
            return 0;
        }
        int inner_nul = 0;
        size_t flen = effective_cstr_len(cmd->args[0].data, cmd->args[0].len, &inner_nul);
        if (inner_nul || !sich_is_safe_cache_filename((const char*)cmd->args[0].data, flen)) {
            if (stats) {
                stats->commands_dropped++;
                stats->traversal_blocked++;
            }
            record_reason(stats, "Blocked unsafe filename in LW_file/LW_cfile");
            return 0;
        }
        return (clone_cmd_clean(cmd, out_cmd) == 0) ? 1 : -1;
    }

    if (strcmp(cmd->name, "LW_tbl") == 0) {
        /* Format: [table_name, Nne, cell_0, ..., cell_(Nne*Ncol-1), win] (win optional in tests) */
        if (cmd->nargs < 2U) {
            if (stats) stats->commands_dropped++;
            return 0;
        }
        int inner_nul = 0;
        size_t nlen = effective_cstr_len(cmd->args[1].data, cmd->args[1].len, &inner_nul);
        if (inner_nul || !is_ascii_digits((const char*)cmd->args[1].data, nlen)) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "Invalid LW_tbl row count");
            return 0;
        }
        uint32_t nne = 0;
        for (size_t i = 0; i < nlen; i++) {
            nne = nne * 10U + (uint32_t)(cmd->args[1].data[i] - '0');
            if (nne > 512U) break;
        }
        if (nne > 512U) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "LW_tbl row count > 512");
            return 0;
        }

        size_t rem_with_win = (cmd->nargs >= 3U) ? (size_t)(cmd->nargs - 3U) : 0U;
        size_t rem_no_win = (size_t)(cmd->nargs - 2U);
        int last_is_win = 0;
        if (cmd->nargs >= 3U) {
            int wnul = 0;
            size_t wlen = effective_cstr_len(cmd->args[cmd->nargs - 1U].data,
                                             cmd->args[cmd->nargs - 1U].len, &wnul);
            if (!wnul && is_ascii_digits((const char*)cmd->args[cmd->nargs - 1U].data, wlen)) {
                last_is_win = 1;
            }
        }
        int valid_cells = 0;
        if (nne == 0) {
            if (rem_no_win == 0 || (last_is_win && rem_with_win == 0)) {
                valid_cells = 1;
            }
        } else {
            if (last_is_win && rem_with_win >= nne && (rem_with_win % nne) == 0) {
                valid_cells = 1;
            } else if (!last_is_win && rem_no_win >= nne && (rem_no_win % nne) == 0) {
                valid_cells = 1;
            }
        }
        if (!valid_cells) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "LW_tbl cell count mismatch");
            return 0;
        }

        if (clone_cmd_clean(cmd, out_cmd) != 0) return -1;
        for (uint16_t j = 0; j < out_cmd->nargs; j++) {
            uint8_t* cleaned = NULL;
            uint32_t cleaned_len = 0;
            if (sanitize_tbl_cell(out_cmd->args[j].data, out_cmd->args[j].len, &cleaned, &cleaned_len) != 0) {
                return -1;
            }
            if (cleaned_len != out_cmd->args[j].len ||
                (cleaned_len > 0 && memcmp(cleaned, out_cmd->args[j].data, cleaned_len) != 0)) {
                if (stats) stats->tbl_sanitized++;
            }
            free(out_cmd->args[j].data);
            out_cmd->args[j].data = cleaned;
            out_cmd->args[j].len = cleaned_len;
        }
        return 1;
    }

    if (strcmp(cmd->name, "LW_dtbl") == 0) {
        if (cmd->nargs < 2U) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "Invalid LW_dtbl arg count");
            return 0;
        }
        uint32_t hlen = cmd->args[1].len;
        int empty_dtbl = (hlen == 1U && cmd->args[1].data[0] == '\0');
        if ((!empty_dtbl && (hlen % 4U) != 0) || hlen > 2048U) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "Invalid LW_dtbl hash array");
            return 0;
        }
        return (clone_cmd_clean(cmd, out_cmd) == 0) ? 1 : -1;
    }

    if (strcmp(cmd->name, "LW_show") == 0) {
        if (cmd->nargs < 1U) {
            if (stats) stats->commands_dropped++;
            return 0;
        }
        int inner_nul = 0;
        size_t blen = effective_cstr_len(cmd->args[0].data, cmd->args[0].len, &inner_nul);
        if (inner_nul) {
            if (stats) stats->commands_dropped++;
            record_reason(stats, "Embedded NUL inside LW_show body");
            return 0;
        }
        int has_nul = (cmd->args[0].len > 0 && cmd->args[0].data[cmd->args[0].len - 1U] == '\0') ? 1 : 0;
        char* stripped = (char*)malloc(blen + 2U);
        if (!stripped) return -1;
        size_t slen = strip_cml_line_comments((const char*)cmd->args[0].data, blen, stripped, blen + 2U);
        if (!scan_cml_body(stripped, slen, stats)) {
            free(stripped);
            if (stats) stats->commands_dropped++;
            return 0;
        }
        if (clone_cmd_clean(cmd, out_cmd) != 0) {
            free(stripped);
            return -1;
        }
        free(out_cmd->args[0].data);
        out_cmd->args[0].data = (uint8_t*)malloc(slen + (has_nul ? 1U : 0U) + 1U);
        if (!out_cmd->args[0].data) {
            free(stripped);
            return -1;
        }
        memcpy(out_cmd->args[0].data, stripped, slen);
        if (has_nul) {
            out_cmd->args[0].data[slen] = '\0';
            out_cmd->args[0].data[slen + 1U] = '\0';
            out_cmd->args[0].len = (uint32_t)(slen + 1U);
        } else {
            out_cmd->args[0].data[slen] = '\0';
            out_cmd->args[0].len = (uint32_t)slen;
        }
        free(stripped);
        return 1;
    }

    /* LW_gvar, LW_key, LW_echo */
    return (clone_cmd_clean(cmd, out_cmd) == 0) ? 1 : -1;
}

int sich_sanitize_inbound_cmdset(const sich_cmdset_t* src,
                                 sich_cmdset_t* dst,
                                 sich_sanitize_stats_t* stats) {
    if (!src || !dst) return -1;
    sich_cmdset_init(dst);
    if (stats) memset(stats, 0, sizeof(*stats));
    if (src->ncmds == 0) return 0;

    dst->cmds = (sich_cmd_t*)calloc(src->ncmds, sizeof(sich_cmd_t));
    if (!dst->cmds) return -1;

    uint16_t out_n = 0;
    for (uint16_t i = 0; i < src->ncmds; i++) {
        sich_cmd_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        int keep = validate_and_copy_command(&src->cmds[i], &tmp, stats);
        if (keep < 0) {
            sich_cmdset_free(dst);
            return -1;
        }
        if (keep == 1) {
            dst->cmds[out_n++] = tmp;
            dst->ncmds = out_n;
        } else {
            /* Dropped safely; free any partial tmp */
            if (tmp.args) {
                for (uint16_t j = 0; j < tmp.nargs; j++) free(tmp.args[j].data);
                free(tmp.args);
            }
        }
    }
    return 0;
}
