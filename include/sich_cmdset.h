#ifndef SICH_CMDSET_H
#define SICH_CMDSET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SICH_CMD_MAX_CMDS     64U
#define SICH_CMD_MAX_NAME_LEN 15U
#define SICH_CMD_MAX_ARGS     4096U
#define SICH_CMD_MAX_ARG_LEN  65536U
#define SICH_FRAME_MAX_WIRE   262144U
#define SICH_FRAME_MAX_RAW    524288U

typedef struct {
    uint8_t* data;
    uint32_t len;
} sich_cmd_arg_t;

typedef struct {
    char           name[SICH_CMD_MAX_NAME_LEN + 1];
    uint8_t        name_len;
    uint16_t       nargs;
    sich_cmd_arg_t* args;
} sich_cmd_t;

typedef struct {
    uint16_t    ncmds;
    sich_cmd_t* cmds;
} sich_cmdset_t;

void sich_cmdset_init(sich_cmdset_t* cs);
void sich_cmdset_free(sich_cmdset_t* cs);

/*
 * Parses a raw CommandSet blob using overflow-safe bounds checks.
 * Enforces max_cmds/max_args/max_arg_len limits. Returns 0 on success, -1 on error.
 */
int sich_cmdset_parse(const uint8_t* buf, size_t len, sich_cmdset_t* out_cs);

/*
 * Serializes a CommandSet into a heap-allocated buffer (caller frees via free()).
 * Returns 0 on success, -1 on error.
 */
int sich_cmdset_serialize(const sich_cmdset_t* cs, uint8_t** out_buf, size_t* out_len);

/*
 * Appends a single argument copy to command at index cmd_idx (or inserts before tail_keep args).
 * Used for clean injection of SICH_RELAY=1 / SICH_TOKEN=... before trailing (win, key).
 */
int sich_cmd_insert_arg(sich_cmd_t* cmd, size_t insert_idx, const uint8_t* data, uint32_t len);

/*
 * Returns 1 if the command name matches a known fire-and-forget lobby command.
 */
int sich_cmd_is_fire_and_forget(const char* name);

#ifdef __cplusplus
}
#endif

#endif /* SICH_CMDSET_H */
