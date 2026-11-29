#ifndef SICH_TLS_H
#define SICH_TLS_H

#include <stddef.h>
#include <stdint.h>
#include "sich_config.h"

#ifdef _WIN32
#include <winsock2.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define SICH_TLS_OK                 0
#define SICH_TLS_ERR_CONNECT       -1
#define SICH_TLS_ERR_HANDSHAKE     -2
#define SICH_TLS_ERR_CERT_CHAIN    -3
#define SICH_TLS_ERR_PIN_MISMATCH  -4
#define SICH_TLS_ERR_IO            -5
#define SICH_TLS_ERR_CLOSED        -6
#define SICH_TLS_ERR_POLICY        -7

typedef struct sich_transport sich_transport_t;

typedef struct {
    const char*           host;
    uint16_t              port;
    int                   use_tls;
    int                   allow_self_signed_lab;
    uint32_t              pin_count;
    uint8_t               spki_pins[SICH_MAX_PINS][SICH_SPKI_HASH_LEN];
    uint32_t              connect_timeout_ms;
} sich_tls_connect_opts_t;

sich_transport_t* sich_transport_create(void);
void sich_transport_destroy(sich_transport_t* tr);

/*
 * Connects TCP socket and (when use_tls != 0) performs SChannel TLS 1.2/1.3 handshake,
 * SSL certificate chain validation, and SPKI SHA-256 pin verification.
 * Returns SICH_TLS_OK (0) or negative error code.
 */
int sich_transport_connect(sich_transport_t* tr, const sich_tls_connect_opts_t* opts);
void sich_transport_close(sich_transport_t* tr);
int sich_transport_is_connected(const sich_transport_t* tr);

/*
 * Sends all len bytes over the connected TCP/TLS channel.
 */
int sich_transport_send_all(sich_transport_t* tr, const uint8_t* data, size_t len);

/*
 * Reads up to cap bytes (returns bytes read > 0, 0 on clean EOF, or negative SICH_TLS_ERR_*).
 * Non-fatal would-block returns -100 (SICH_TLS_EAGAIN) when timeout_ms elapses with no data.
 */
#define SICH_TLS_EAGAIN -100
int sich_transport_recv_some(sich_transport_t* tr, uint8_t* out, size_t cap, uint32_t timeout_ms);

/*
 * Returns the local socket handle (Windows SOCKET cast to uintptr_t) for event selection,
 * or 0 / ~0 if disconnected. Also checks whether decrypted buffered plaintext is already waiting.
 */
uintptr_t sich_transport_socket(const sich_transport_t* tr);
int sich_transport_has_buffered_data(const sich_transport_t* tr);

/*
 * Resolves the connected TCP peer IPv4 dotted address (if IPv4) or local/remote info.
 */
int sich_transport_peer_ipv4(const sich_transport_t* tr, char out_ip[16]);

/*
 * Helper exposed for unit testing SPKI SHA-256 computation via BCrypt + Crypt32.
 */
int sich_compute_spki_sha256(const uint8_t* der_cert, size_t der_cert_len, uint8_t out_hash[32]);

#ifdef __cplusplus
}
#endif

#endif /* SICH_TLS_H */
