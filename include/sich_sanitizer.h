#ifndef SICH_SANITIZER_H
#define SICH_SANITIZER_H

#include "sich_cmdset.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t commands_dropped;
    uint32_t exec_directives_blocked;
    uint32_t traversal_blocked;
    uint32_t time_url_blocked;
    uint32_t tbl_sanitized;
    char     last_reason[128];
} sich_sanitize_stats_t;

/*
 * Inspects, sanitizes, and rebuilds an inbound CommandSet strictly before
 * returning it to the host process (IntExplorer.dll).
 *
 * Enforces GW_SERVER_CLEAN_SPEC.md section 5:
 *  - Command allowlist: LW_show, LW_gvar, LW_key, LW_tbl, LW_dtbl, LW_echo,
 *                       LW_cfile, LW_time, LW_file
 *  - Hard deny list: LW_proc, LW_abort, LW_xcfile, LW_compose, LW_bonus,
 *                    LW_message, LW_mpt
 *  - LW_time: only numeric timers or open:https://<allowlisted-host>
 *  - LW_file / LW_cfile: ^[A-Za-z0-9_.-]{1,64}$ + allowed ext {.cml,.dcml,.txt,.dat}
 *  - LW_tbl: 0 <= Nne <= 512, exact cell count, control chars stripped (keeping \x7FXXXX)
 *  - LW_show: recursive/fixed-point #exec(...) inspection against the exact same rules
 *
 * Returns 0 on success (dst receives sanitized CommandSet; may have 0 commands if all dropped),
 * or -1 on fatal memory/structural error.
 */
int sich_sanitize_inbound_cmdset(const sich_cmdset_t* src,
                                 sich_cmdset_t* dst,
                                 sich_sanitize_stats_t* stats);

/*
 * Validates an LW_time open:... target URL against the strict HTTPS allowlist.
 * Returns 1 if safe, 0 if blocked.
 */
int sich_is_allowed_open_target(const char* target, size_t len);

/*
 * Validates a filename for LW_file / LW_cfile. Returns 1 if safe, 0 if blocked.
 */
int sich_is_safe_cache_filename(const char* name, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* SICH_SANITIZER_H */
