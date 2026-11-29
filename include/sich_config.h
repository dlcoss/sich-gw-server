#ifndef SICH_CONFIG_H
#define SICH_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include "sich_ed25519.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SICH_ALLOW_LOCAL_LAB
#define SICH_ALLOW_LOCAL_LAB 0
#endif

#ifndef SICH_MIN_ALLOWLIST_SEQ
#define SICH_MIN_ALLOWLIST_SEQ 1ULL
#endif

#define SICH_MAX_HOST_LEN   128U
#define SICH_MAX_PINS       8U
#define SICH_MAX_RELAYS     16U
#define SICH_MAX_SERVERS    16U
#define SICH_SPKI_HASH_LEN  32U

typedef struct {
    char     host[SICH_MAX_HOST_LEN + 1];
    uint16_t port;
    int      tls_required;
    int      allow_self_signed_lab;
    uint32_t pin_count;
    uint8_t  spki_pins[SICH_MAX_PINS][SICH_SPKI_HASH_LEN];
    uint32_t relay_ip_count;
    char     relay_ips[SICH_MAX_RELAYS][16];
} sich_allowed_server_t;

typedef struct {
    uint32_t              schema;
    uint64_t              seq;
    char                  expires_at[32];
    uint32_t              server_count;
    sich_allowed_server_t servers[SICH_MAX_SERVERS];
} sich_allowlist_t;

typedef struct {
    char     server_addr[SICH_MAX_HOST_LEN + 1];
    uint16_t server_port;
    uint8_t  lang;
    uint8_t  vers;
    int      use_tls;
    int      disable_nat_hook;
    uint16_t lab_relay_main_port;
    char     allowlist_path[260];
    char     allowlist_sig_path[260];
    char     token_path[260];
    char     proto_path[260];
} sich_config_t;

void sich_config_init_defaults(sich_config_t* cfg);

/*
 * Loads ggwdc.ini key-value settings (space or '=' separated, '#' comments ignored).
 * Returns 0 on success (including missing file -> keeps defaults), -1 on parse/validation failure.
 */
int sich_config_load_ini_file(const char* path, sich_config_t* cfg);
int sich_config_load_ini_mem(const char* text, size_t len, sich_config_t* cfg);

/*
 * Parses UTC timestamp YYYY-MM-DDTHH:MM:SSZ into epoch seconds since 1970-01-01.
 * Compares against now_utc_unix. Returns 1 if not expired (expires_utc > now_utc_unix), 0 if expired or invalid.
 */
int sich_check_utc_not_expired(const char* iso_utc, uint64_t now_utc_unix);

/*
 * Parses sich_servers.json bytes after verifying its Ed25519 signature against pubkey.
 * Checks schema == 1, seq >= min_seq, and expires_at > now_utc_unix.
 * Returns 0 on valid verified allowlist, -1 on signature/schema/expiry failure.
 */
int sich_allowlist_load_verified(const uint8_t* json_bytes,
                                 size_t json_len,
                                 const uint8_t* sig_bytes,
                                 size_t sig_len,
                                 const uint8_t pubkey[SICH_ED25519_PUBKEY_LEN],
                                 uint64_t min_seq,
                                 uint64_t now_utc_unix,
                                 sich_allowlist_t* out_list);

/*
 * Checks whether target (host, port) is authorized under allowlist + build policy.
 * If authorized and out_server != NULL, populates *out_server (for TLS pins).
 * Returns 1 if allowed, 0 if refused.
 */
int sich_is_target_authorized(const sich_config_t* cfg,
                              const sich_allowlist_t* allowlist,
                              int allowlist_loaded,
                              const char* host,
                              uint16_t port,
                              sich_allowed_server_t* out_server);

/*
 * Checks whether a relay IPv4 dotted literal is valid and authorized by allowlist (or lab policy).
 * Rejects leading zeros in octets (e.g. "010.0.0.1") to match strict inet_addr safety.
 * Returns 1 if allowed, 0 if refused.
 */
int sich_is_relay_ip_authorized(const sich_allowlist_t* allowlist,
                                int allowlist_loaded,
                                const char* ip_str);

/*
 * Decodes "sha256/<base64>" or raw 44-char base64 SPKI pin into 32-byte digest.
 * Returns 0 on success, -1 on invalid format.
 */
int sich_parse_spki_pin(const char* str, uint8_t out_hash[SICH_SPKI_HASH_LEN]);

/*
 * Reads and deletes one-time auth token file (Internet\cash\sich_token.dat).
 * Returns token length (> 0) on success, 0 if file absent/empty, -1 on invalid token.
 */
int sich_consume_one_time_token(const char* path, char* out_tok, size_t out_cap);

/*
 * Reads persistent overlay protocol hash file (Internet\cash\sich_proto.dat).
 * Strictly validates "sha256:" + 64 lowercase hex chars (71 bytes). Does NOT delete the file.
 * Returns 71 on success, 0 if absent/empty, -1 on invalid format.
 */
int sich_read_protocol_hash(const char* path, char* out_hash, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* SICH_CONFIG_H */
