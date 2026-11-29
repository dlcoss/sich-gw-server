#ifndef SICH_NAT_RELAY_H
#define SICH_NAT_RELAY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SICH_RELAY_MAIN_PORT      34000U
#define SICH_RELAY_SLOT_PORT_BASE 34100U
#define SICH_RELAY_SLOT_PORT_NUM  6U
#define SICH_RELAY_HELLO_INTERVAL_MS 3000U

/*
 * Installs minimal, transparent IAT socket mediation on the host module's WS2_32.dll
 * imports (bind, closesocket, sendto) so the retail game's UDP:34000 socket can send
 * relay keep-alives (HELLO/PUNCH) and route host-bound peer traffic behind CGNAT.
 * Safe and idempotent; disabled if disabled != 0.
 */
int  sich_nat_install_hooks(int disabled);
void sich_nat_uninstall_hooks(void);
void sich_nat_set_relay_dst_port(uint16_t port);

/*
 * Updates player nickname (copied into cp1251/ASCII 32-byte field for HELLO/PUNCH).
 */
void sich_nat_set_nick(const char* nick, size_t len);

/*
 * Activates or updates relay state when lobby returns %RELAY_IP / %RELAY_TOKEN / %COMMAND.
 * is_host: 1 for CGAME, 0 for JGAME.
 */
void sich_nat_activate_relay(const char* relay_ip, const char* relay_token, int is_host);

/*
 * Deactivates active relay session (on room leave / disconnect / close).
 * Sends a single best-effort HELLO(is_host=0) if hosting, then clears relay routing.
 */
void sich_nat_deactivate_relay(void);

/*
 * Called periodically (~every 500ms-1s) from GW_Server background I/O thread;
 * emits HELLO (0x21) to relay:34000 and PUNCH (0x20) to relay:34100..34105 every 3 s
 * from the game's bound UDP:34000 socket while hosting a relay room.
 */
void sich_nat_tick(uint64_t now_ms);

/*
 * Pure wire packet builders exposed for unit & negative tests.
 * HELLO: 12x0xFF + u16(0x0021) + u8(is_host) + nick[32] (+ optional token)
 * PUNCH: 12x0xFF + u16(0x0020) + nick[32] (+ optional token)
 */
size_t sich_nat_build_hello(uint8_t* out, size_t cap, int is_host, const char* nick, const char* token);
size_t sich_nat_build_punch(uint8_t* out, size_t cap, const char* nick, const char* token);

/*
 * Returns 1 if an active relay session is configured and the destination port is 34000
 * to a non-relay IPv4 address (meaning host peer[0] behind NAT should route via relay:34000).
 */
int sich_nat_should_redirect_ipv4(uint32_t dst_ip_net, uint16_t dst_port_net, uint32_t* out_relay_ip_net);

#ifdef __cplusplus
}
#endif

#endif /* SICH_NAT_RELAY_H */
