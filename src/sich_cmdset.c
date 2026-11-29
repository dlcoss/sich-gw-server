#include "sich_cmdset.h"
#include <stdlib.h>
#include <string.h>

static uint16_t read_u16_le(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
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

void sich_cmdset_init(sich_cmdset_t* cs) {
    if (cs) {
        cs->ncmds = 0;
        cs->cmds = NULL;
    }
}

void sich_cmdset_free(sich_cmdset_t* cs) {
    if (!cs) return;
    if (cs->cmds) {
        for (uint16_t i = 0; i < cs->ncmds; i++) {
            sich_cmd_t* c = &cs->cmds[i];
            if (c->args) {
                for (uint16_t j = 0; j < c->nargs; j++) {
                    free(c->args[j].data);
                }
                free(c->args);
            }
        }
        free(cs->cmds);
    }
    cs->ncmds = 0;
    cs->cmds = NULL;
}

int sich_cmdset_parse(const uint8_t* buf, size_t len, sich_cmdset_t* out_cs) {
    if (!buf || !out_cs || len < 2U) {
        return -1;
    }
    sich_cmdset_init(out_cs);

    size_t pos = 0;
    uint16_t ncmds = read_u16_le(buf);
    pos += 2U;

    if (ncmds > SICH_CMD_MAX_CMDS) {
        return -1;
    }
    if (ncmds == 0) {
        if (pos != len) return -1;
        return 0;
    }

    out_cs->cmds = (sich_cmd_t*)calloc(ncmds, sizeof(sich_cmd_t));
    if (!out_cs->cmds) {
        return -1;
    }

    for (uint16_t i = 0; i < ncmds; i++) {
        if (pos >= len) {
            sich_cmdset_free(out_cs);
            return -1;
        }
        uint8_t nlen = buf[pos++];
        if (nlen == 0 || nlen > SICH_CMD_MAX_NAME_LEN) {
            sich_cmdset_free(out_cs);
            return -1;
        }
        if (len - pos < (size_t)nlen + 2U) {
            sich_cmdset_free(out_cs);
            return -1;
        }
        sich_cmd_t* cmd = &out_cs->cmds[i];
        out_cs->ncmds = (uint16_t)(i + 1U);

        memcpy(cmd->name, buf + pos, nlen);
        cmd->name[nlen] = '\0';
        cmd->name_len = nlen;
        pos += nlen;

        uint16_t nargs = read_u16_le(buf + pos);
        pos += 2U;
        if (nargs > SICH_CMD_MAX_ARGS) {
            sich_cmdset_free(out_cs);
            return -1;
        }
        if (nargs > 0) {
            cmd->args = (sich_cmd_arg_t*)calloc(nargs, sizeof(sich_cmd_arg_t));
            if (!cmd->args) {
                sich_cmdset_free(out_cs);
                return -1;
            }
        }
        for (uint16_t j = 0; j < nargs; j++) {
            if (len - pos < 4U) {
                sich_cmdset_free(out_cs);
                return -1;
            }
            uint32_t alen = read_u32_le(buf + pos);
            pos += 4U;
            if (alen > SICH_CMD_MAX_ARG_LEN || (size_t)alen > len - pos) {
                sich_cmdset_free(out_cs);
                return -1;
            }
            cmd->args[j].data = (uint8_t*)malloc((size_t)alen + 1U);
            if (!cmd->args[j].data) {
                sich_cmdset_free(out_cs);
                return -1;
            }
            if (alen > 0) {
                memcpy(cmd->args[j].data, buf + pos, alen);
            }
            cmd->args[j].data[alen] = '\0';
            cmd->args[j].len = alen;
            cmd->nargs = (uint16_t)(j + 1U);
            pos += alen;
        }
    }

    if (pos != len) {
        sich_cmdset_free(out_cs);
        return -1;
    }
    return 0;
}

int sich_cmdset_serialize(const sich_cmdset_t* cs, uint8_t** out_buf, size_t* out_len) {
    if (!cs || !out_buf || !out_len) {
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0;

    size_t total = 2U;
    for (uint16_t i = 0; i < cs->ncmds; i++) {
        const sich_cmd_t* cmd = &cs->cmds[i];
        if (cmd->name_len == 0 || cmd->name_len > SICH_CMD_MAX_NAME_LEN) {
            return -1;
        }
        if (total > SIZE_MAX - (1U + (size_t)cmd->name_len + 2U)) {
            return -1;
        }
        total += 1U + (size_t)cmd->name_len + 2U;
        for (uint16_t j = 0; j < cmd->nargs; j++) {
            size_t add = 4U + (size_t)cmd->args[j].len;
            if (add < 4U || total > SIZE_MAX - add) {
                return -1;
            }
            total += add;
        }
    }

    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) {
        return -1;
    }

    size_t pos = 0;
    write_u16_le(buf + pos, cs->ncmds);
    pos += 2U;

    for (uint16_t i = 0; i < cs->ncmds; i++) {
        const sich_cmd_t* cmd = &cs->cmds[i];
        buf[pos++] = cmd->name_len;
        memcpy(buf + pos, cmd->name, cmd->name_len);
        pos += cmd->name_len;
        write_u16_le(buf + pos, cmd->nargs);
        pos += 2U;
        for (uint16_t j = 0; j < cmd->nargs; j++) {
            uint32_t alen = cmd->args[j].len;
            write_u32_le(buf + pos, alen);
            pos += 4U;
            if (alen > 0) {
                memcpy(buf + pos, cmd->args[j].data, alen);
                pos += alen;
            }
        }
    }

    *out_buf = buf;
    *out_len = pos;
    return 0;
}

int sich_cmd_insert_arg(sich_cmd_t* cmd, size_t insert_idx, const uint8_t* data, uint32_t len) {
    if (!cmd || cmd->nargs >= SICH_CMD_MAX_ARGS || insert_idx > cmd->nargs) {
        return -1;
    }
    uint8_t* copy = (uint8_t*)malloc((size_t)len + 1U);
    if (!copy) {
        return -1;
    }
    if (len > 0 && data) {
        memcpy(copy, data, len);
    }
    copy[len] = '\0';

    sich_cmd_arg_t* narr = (sich_cmd_arg_t*)realloc(cmd->args, ((size_t)cmd->nargs + 1U) * sizeof(sich_cmd_arg_t));
    if (!narr) {
        free(copy);
        return -1;
    }
    cmd->args = narr;
    if (insert_idx < cmd->nargs) {
        memmove(&cmd->args[insert_idx + 1U],
                &cmd->args[insert_idx],
                (cmd->nargs - insert_idx) * sizeof(sich_cmd_arg_t));
    }
    cmd->args[insert_idx].data = copy;
    cmd->args[insert_idx].len = len;
    cmd->nargs++;
    return 0;
}

int sich_cmd_is_fire_and_forget(const char* name) {
    static const char* const no_resp[] = {
        "alive", "stats", "leave", "start", "endgame",
        "upfile", "unsync", "norate", "RLYQ", "proxy"
    };
    if (!name) return 0;
    for (size_t i = 0; i < sizeof(no_resp) / sizeof(no_resp[0]); i++) {
        if (strcmp(name, no_resp[i]) == 0) {
            return 1;
        }
    }
    return 0;
}
