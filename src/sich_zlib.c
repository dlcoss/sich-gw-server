#include "sich_zlib.h"
#include <stdlib.h>
#include <string.h>

uint32_t sich_adler32(const uint8_t* data, size_t len) {
    const uint32_t MOD_ADLER = 65521U;
    uint32_t a = 1U;
    uint32_t b = 0U;
    size_t i = 0;

    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 5552U) {
            chunk = 5552U;
        }
        for (size_t k = 0; k < chunk; k++) {
            a += data[i + k];
            b += a;
        }
        a %= MOD_ADLER;
        b %= MOD_ADLER;
        i += chunk;
    }
    return (b << 16) | a;
}

/* ============================================================================
 * RFC 1951 Canonical Huffman & Bitstream Reader (LSB-first)
 * ============================================================================ */

#define MAX_BITS 15
#define MAX_LCODES 288
#define MAX_DCODES 32
#define MAX_CODES  (MAX_LCODES + MAX_DCODES)

typedef struct {
    const uint8_t* buf;
    size_t         len;
    size_t         pos;
    uint32_t       bitbuf;
    int            bitcnt;
} bit_reader_t;

static void br_init(bit_reader_t* br, const uint8_t* buf, size_t len) {
    br->buf = buf;
    br->len = len;
    br->pos = 0;
    br->bitbuf = 0;
    br->bitcnt = 0;
}

static int br_ensure(bit_reader_t* br, int n) {
    while (br->bitcnt < n) {
        if (br->pos >= br->len) {
            return -1;
        }
        br->bitbuf |= ((uint32_t)br->buf[br->pos++]) << br->bitcnt;
        br->bitcnt += 8;
    }
    return 0;
}

static int br_read_bits(bit_reader_t* br, int n, uint32_t* out) {
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (br_ensure(br, n) != 0) {
        return -1;
    }
    *out = br->bitbuf & ((1U << n) - 1U);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return 0;
}

static void br_align_byte(bit_reader_t* br) {
    int discard = br->bitcnt & 7;
    br->bitbuf >>= discard;
    br->bitcnt -= discard;
    /* Rewind any full unread bytes sitting in bitbuf back to byte stream */
    size_t unread_bytes = (size_t)(br->bitcnt >> 3);
    if (unread_bytes <= br->pos) {
        br->pos -= unread_bytes;
    }
    br->bitbuf = 0;
    br->bitcnt = 0;
}

static int br_read_bytes(bit_reader_t* br, uint8_t* dst, size_t n) {
    br_align_byte(br);
    if (br->pos > br->len || n > br->len - br->pos) {
        return -1;
    }
    memcpy(dst, br->buf + br->pos, n);
    br->pos += n;
    return 0;
}

typedef struct {
    int16_t count[MAX_BITS + 1];
    int16_t symbol[MAX_LCODES];
} huff_tree_t;

static int huff_build(huff_tree_t* t, const uint8_t* lengths, int num_syms) {
    int16_t offs[MAX_BITS + 1];
    int left = 1;

    memset(t->count, 0, sizeof(t->count));
    for (int i = 0; i < num_syms; i++) {
        if (lengths[i] > MAX_BITS) {
            return -1;
        }
        t->count[lengths[i]]++;
    }
    if (t->count[0] == num_syms) {
        return 0; /* empty tree (e.g. unused distance tree) */
    }
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= t->count[len];
        if (left < 0) {
            return -1; /* oversubscribed */
        }
    }
    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++) {
        offs[len + 1] = (int16_t)(offs[len] + t->count[len]);
    }
    for (int sym = 0; sym < num_syms; sym++) {
        uint8_t l = lengths[sym];
        if (l != 0) {
            t->symbol[offs[l]++] = (int16_t)sym;
        }
    }
    return 0;
}

static int huff_decode(bit_reader_t* br, const huff_tree_t* t, int* out_sym) {
    int code = 0;
    int first = 0;
    int index = 0;

    for (int len = 1; len <= MAX_BITS; len++) {
        uint32_t bit = 0;
        if (br_read_bits(br, 1, &bit) != 0) {
            return -1;
        }
        code |= (int)bit;
        int count = t->count[len];
        if (code - count < first) {
            *out_sym = t->symbol[index + (code - first)];
            return 0;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static void build_fixed_trees(huff_tree_t* lit_tree, huff_tree_t* dist_tree) {
    uint8_t lit_len[288];
    uint8_t dist_len[32];

    for (int i = 0; i <= 143; i++) lit_len[i] = 8;
    for (int i = 144; i <= 255; i++) lit_len[i] = 9;
    for (int i = 256; i <= 279; i++) lit_len[i] = 7;
    for (int i = 280; i <= 287; i++) lit_len[i] = 8;
    huff_build(lit_tree, lit_len, 288);

    for (int i = 0; i < 32; i++) dist_len[i] = 5;
    huff_build(dist_tree, dist_len, 32);
}

static int parse_dynamic_trees(bit_reader_t* br, huff_tree_t* lit_tree, huff_tree_t* dist_tree) {
    static const uint8_t cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t v = 0;
    if (br_read_bits(br, 5, &v) != 0) return -1;
    int nlen = (int)v + 257;
    if (br_read_bits(br, 5, &v) != 0) return -1;
    int ndist = (int)v + 1;
    if (br_read_bits(br, 4, &v) != 0) return -1;
    int ncode = (int)v + 4;

    if (nlen > 286 || ndist > 30) {
        return -1;
    }

    uint8_t cl_lengths[19];
    memset(cl_lengths, 0, sizeof(cl_lengths));
    for (int i = 0; i < ncode; i++) {
        if (br_read_bits(br, 3, &v) != 0) return -1;
        cl_lengths[cl_order[i]] = (uint8_t)v;
    }

    huff_tree_t cl_tree;
    if (huff_build(&cl_tree, cl_lengths, 19) != 0) {
        return -1;
    }

    uint8_t lengths[MAX_CODES];
    memset(lengths, 0, sizeof(lengths));
    int total = nlen + ndist;
    int idx = 0;
    while (idx < total) {
        int sym = 0;
        if (huff_decode(br, &cl_tree, &sym) != 0) {
            return -1;
        }
        if (sym < 16) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            uint8_t rep_val = 0;
            int rep_cnt = 0;
            if (sym == 16) {
                if (idx == 0) return -1;
                if (br_read_bits(br, 2, &v) != 0) return -1;
                rep_val = lengths[idx - 1];
                rep_cnt = 3 + (int)v;
            } else if (sym == 17) {
                if (br_read_bits(br, 3, &v) != 0) return -1;
                rep_cnt = 3 + (int)v;
            } else { /* sym == 18 */
                if (br_read_bits(br, 7, &v) != 0) return -1;
                rep_cnt = 11 + (int)v;
            }
            if (idx + rep_cnt > total) {
                return -1;
            }
            while (rep_cnt-- > 0) {
                lengths[idx++] = rep_val;
            }
        }
    }

    if (lengths[256] == 0) {
        return -1; /* End-of-block symbol must exist */
    }
    if (huff_build(lit_tree, lengths, nlen) != 0) {
        return -1;
    }
    if (huff_build(dist_tree, lengths + nlen, ndist) != 0) {
        return -1;
    }
    return 0;
}

typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
    size_t   hard_max;
} out_buf_t;

static int out_ensure(out_buf_t* ob, size_t add) {
    if (add > ob->hard_max || ob->len > ob->hard_max - add) {
        return SICH_ZLIB_ERR_LIMIT;
    }
    size_t need = ob->len + add;
    if (need <= ob->cap) {
        return SICH_ZLIB_OK;
    }
    size_t new_cap = ob->cap ? ob->cap : 4096U;
    while (new_cap < need) {
        if (new_cap >= ob->hard_max) {
            new_cap = ob->hard_max;
            break;
        }
        new_cap = (new_cap > ob->hard_max / 2U) ? ob->hard_max : (new_cap * 2U);
    }
    uint8_t* p = (uint8_t*)realloc(ob->data, new_cap);
    if (!p) {
        return SICH_ZLIB_ERR_NOMEM;
    }
    ob->data = p;
    ob->cap = new_cap;
    return SICH_ZLIB_OK;
}

static int decode_huff_block(bit_reader_t* br,
                             const huff_tree_t* lit_tree,
                             const huff_tree_t* dist_tree,
                             out_buf_t* ob) {
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13,
        15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
        67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
        1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
        4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25,
        33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
        4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    for (;;) {
        int sym = 0;
        if (huff_decode(br, lit_tree, &sym) != 0) {
            return SICH_ZLIB_ERR_FORMAT;
        }
        if (sym < 256) {
            int rc = out_ensure(ob, 1);
            if (rc != SICH_ZLIB_OK) return rc;
            ob->data[ob->len++] = (uint8_t)sym;
        } else if (sym == 256) {
            return SICH_ZLIB_OK;
        } else {
            int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            uint32_t extra = 0;
            if (br_read_bits(br, len_extra[lidx], &extra) != 0) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            size_t match_len = (size_t)len_base[lidx] + (size_t)extra;

            int dsym = 0;
            if (huff_decode(br, dist_tree, &dsym) != 0) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            if (dsym < 0 || dsym >= 30) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            if (br_read_bits(br, dist_extra[dsym], &extra) != 0) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            size_t dist = (size_t)dist_base[dsym] + (size_t)extra;
            if (dist == 0 || dist > ob->len) {
                return SICH_ZLIB_ERR_FORMAT;
            }
            int rc = out_ensure(ob, match_len);
            if (rc != SICH_ZLIB_OK) return rc;

            /* Byte-by-byte copy handles overlapping matches (dist < match_len) accurately */
            for (size_t k = 0; k < match_len; k++) {
                ob->data[ob->len] = ob->data[ob->len - dist];
                ob->len++;
            }
        }
    }
}

int sich_zlib_inflate_capped(const uint8_t* in_buf,
                             size_t in_len,
                             size_t expected_len,
                             size_t max_out_cap,
                             uint8_t** out_buf,
                             size_t* out_len) {
    if (!in_buf || !out_buf || !out_len || max_out_cap == 0) {
        return SICH_ZLIB_ERR_FORMAT;
    }
    *out_buf = NULL;
    *out_len = 0;

    if (expected_len > max_out_cap) {
        return SICH_ZLIB_ERR_LIMIT;
    }
    if (in_len < 6U) {
        return SICH_ZLIB_ERR_FORMAT;
    }

    uint8_t cmf = in_buf[0];
    uint8_t flg = in_buf[1];
    if ((cmf & 0x0FU) != 8U || (cmf >> 4) > 7U) {
        return SICH_ZLIB_ERR_FORMAT;
    }
    if (((uint16_t)cmf * 256U + (uint16_t)flg) % 31U != 0U) {
        return SICH_ZLIB_ERR_FORMAT;
    }
    if ((flg & 0x20U) != 0U) {
        return SICH_ZLIB_ERR_FORMAT; /* preset dict forbidden */
    }

    bit_reader_t br;
    br_init(&br, in_buf + 2U, in_len - 2U);

    size_t hard_max = (expected_len > 0) ? expected_len : max_out_cap;
    size_t init_cap = (expected_len > 0 && expected_len <= 65536U) ? expected_len : 4096U;
    if (init_cap > hard_max) {
        init_cap = hard_max;
    }
    if (init_cap == 0) {
        init_cap = 1;
    }

    out_buf_t ob;
    ob.data = (uint8_t*)malloc(init_cap);
    if (!ob.data) {
        return SICH_ZLIB_ERR_NOMEM;
    }
    ob.len = 0;
    ob.cap = init_cap;
    ob.hard_max = hard_max;

    int rc = SICH_ZLIB_OK;
    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (br_read_bits(&br, 1, &bfinal) != 0 || br_read_bits(&br, 2, &btype) != 0) {
            rc = SICH_ZLIB_ERR_FORMAT;
            break;
        }
        if (btype == 0U) {
            uint8_t hdr[4];
            if (br_read_bytes(&br, hdr, 4) != 0) {
                rc = SICH_ZLIB_ERR_FORMAT;
                break;
            }
            uint16_t blk_len = (uint16_t)hdr[0] | ((uint16_t)hdr[1] << 8);
            uint16_t blk_nlen = (uint16_t)hdr[2] | ((uint16_t)hdr[3] << 8);
            if ((uint16_t)(blk_len ^ 0xFFFFU) != blk_nlen) {
                rc = SICH_ZLIB_ERR_FORMAT;
                break;
            }
            rc = out_ensure(&ob, blk_len);
            if (rc != SICH_ZLIB_OK) {
                break;
            }
            if (br_read_bytes(&br, ob.data + ob.len, blk_len) != 0) {
                rc = SICH_ZLIB_ERR_FORMAT;
                break;
            }
            ob.len += blk_len;
        } else if (btype == 1U || btype == 2U) {
            huff_tree_t lit_tree;
            huff_tree_t dist_tree;
            if (btype == 1U) {
                build_fixed_trees(&lit_tree, &dist_tree);
            } else {
                if (parse_dynamic_trees(&br, &lit_tree, &dist_tree) != 0) {
                    rc = SICH_ZLIB_ERR_FORMAT;
                    break;
                }
            }
            rc = decode_huff_block(&br, &lit_tree, &dist_tree, &ob);
            if (rc != SICH_ZLIB_OK) {
                break;
            }
        } else {
            rc = SICH_ZLIB_ERR_FORMAT;
            break;
        }
    } while (!bfinal);

    if (rc == SICH_ZLIB_OK) {
        uint8_t trailer[4];
        if (br_read_bytes(&br, trailer, 4) != 0) {
            rc = SICH_ZLIB_ERR_FORMAT;
        } else if (br.pos != br.len) {
            /* Reject trailing garbage after Adler-32 trailer */
            rc = SICH_ZLIB_ERR_FORMAT;
        } else {
            uint32_t expected_adler = ((uint32_t)trailer[0] << 24) |
                                      ((uint32_t)trailer[1] << 16) |
                                      ((uint32_t)trailer[2] << 8) |
                                      ((uint32_t)trailer[3]);
            uint32_t actual_adler = sich_adler32(ob.data, ob.len);
            if (expected_adler != actual_adler) {
                rc = SICH_ZLIB_ERR_ADLER;
            }
        }
    }

    if (rc == SICH_ZLIB_OK && expected_len > 0 && ob.len != expected_len) {
        rc = SICH_ZLIB_ERR_FORMAT;
    }

    if (rc != SICH_ZLIB_OK) {
        free(ob.data);
        return rc;
    }

    *out_buf = ob.data;
    *out_len = ob.len;
    return SICH_ZLIB_OK;
}

/* ============================================================================
 * RFC 1950 + RFC 1951 Compressor (LZ77 hash-chain + Fixed Huffman)
 * ============================================================================ */

typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
    uint32_t bitbuf;
    int      bitcnt;
    int      oom;
} bit_writer_t;

static void bw_init(bit_writer_t* bw, size_t init_cap) {
    bw->data = (uint8_t*)malloc(init_cap > 32 ? init_cap : 32);
    bw->len = 0;
    bw->cap = bw->data ? (init_cap > 32 ? init_cap : 32) : 0;
    bw->bitbuf = 0;
    bw->bitcnt = 0;
    bw->oom = bw->data ? 0 : 1;
}

static void bw_put_byte(bit_writer_t* bw, uint8_t b) {
    if (bw->oom) return;
    if (bw->len >= bw->cap) {
        size_t ncap = bw->cap * 2U;
        uint8_t* p = (uint8_t*)realloc(bw->data, ncap);
        if (!p) {
            bw->oom = 1;
            return;
        }
        bw->data = p;
        bw->cap = ncap;
    }
    bw->data[bw->len++] = b;
}

static void bw_write_bits(bit_writer_t* bw, uint32_t val, int n) {
    if (n <= 0 || bw->oom) return;
    bw->bitbuf |= (val << bw->bitcnt);
    bw->bitcnt += n;
    while (bw->bitcnt >= 8) {
        bw_put_byte(bw, (uint8_t)(bw->bitbuf & 0xFFU));
        bw->bitbuf >>= 8;
        bw->bitcnt -= 8;
    }
}

static void bw_write_huff(bit_writer_t* bw, uint32_t code_msb, int bits) {
    uint32_t rev = 0;
    for (int i = 0; i < bits; i++) {
        rev = (rev << 1) | ((code_msb >> i) & 1U);
    }
    bw_write_bits(bw, rev, bits);
}

static void bw_emit_lit(bit_writer_t* bw, int sym) {
    if (sym <= 143) {
        bw_write_huff(bw, (uint32_t)(0x30 + sym), 8);
    } else if (sym <= 255) {
        bw_write_huff(bw, (uint32_t)(0x190 + (sym - 144)), 9);
    } else if (sym <= 279) {
        bw_write_huff(bw, (uint32_t)(sym - 256), 7);
    } else {
        bw_write_huff(bw, (uint32_t)(0xC0 + (sym - 280)), 8);
    }
}

static void bw_emit_match(bit_writer_t* bw, size_t mlen, size_t dist) {
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13,
        15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
        67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
        1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
        4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25,
        33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
        4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    int lidx = 28;
    for (int i = 0; i < 28; i++) {
        if (mlen < len_base[i + 1]) {
            lidx = i;
            break;
        }
    }
    bw_emit_lit(bw, 257 + lidx);
    if (len_extra[lidx] > 0) {
        bw_write_bits(bw, (uint32_t)(mlen - len_base[lidx]), len_extra[lidx]);
    }

    int didx = 29;
    for (int i = 0; i < 29; i++) {
        if (dist < dist_base[i + 1]) {
            didx = i;
            break;
        }
    }
    bw_write_huff(bw, (uint32_t)didx, 5);
    if (dist_extra[didx] > 0) {
        bw_write_bits(bw, (uint32_t)(dist - dist_base[didx]), dist_extra[didx]);
    }
}

static void bw_flush(bit_writer_t* bw) {
    if (bw->bitcnt > 0) {
        bw_put_byte(bw, (uint8_t)(bw->bitbuf & 0xFFU));
        bw->bitbuf = 0;
        bw->bitcnt = 0;
    }
}

int sich_zlib_deflate(const uint8_t* in_buf,
                      size_t in_len,
                      uint8_t** out_buf,
                      size_t* out_len) {
    if (!out_buf || !out_len || (!in_buf && in_len > 0)) {
        return SICH_ZLIB_ERR_FORMAT;
    }
    *out_buf = NULL;
    *out_len = 0;

    bit_writer_t bw;
    bw_init(&bw, in_len + 64U);
    if (bw.oom) {
        return SICH_ZLIB_ERR_NOMEM;
    }

    /* Standard RFC 1950 header: CMF=0x78 (32K deflate), FLG=0x9C (0x789C % 31 == 0) */
    bw_put_byte(&bw, 0x78U);
    bw_put_byte(&bw, 0x9CU);

    /* Single BFINAL=1, BTYPE=01 (Fixed Huffman) block */
    bw_write_bits(&bw, 1U, 1); /* BFINAL = 1 */
    bw_write_bits(&bw, 1U, 2); /* BTYPE = 01 */

    if (in_len > 0) {
        enum { HASH_SIZE = 4096 };
        int32_t* head = (int32_t*)malloc(HASH_SIZE * sizeof(int32_t));
        if (!head) {
            free(bw.data);
            return SICH_ZLIB_ERR_NOMEM;
        }
        for (int i = 0; i < HASH_SIZE; i++) {
            head[i] = -1;
        }

        size_t pos = 0;
        while (pos < in_len && !bw.oom) {
            size_t best_len = 0;
            size_t best_dist = 0;
            if (pos + 3U <= in_len) {
                uint32_t h = (((uint32_t)in_buf[pos] << 8) ^
                              ((uint32_t)in_buf[pos + 1] << 4) ^
                              (uint32_t)in_buf[pos + 2]) & (HASH_SIZE - 1U);
                int32_t cand = head[h];
                head[h] = (int32_t)pos;
                if (cand >= 0) {
                    size_t dist = pos - (size_t)cand;
                    if (dist >= 1U && dist <= 32768U) {
                        size_t max_l = in_len - pos;
                        if (max_l > 258U) max_l = 258U;
                        size_t ml = 0;
                        while (ml < max_l && in_buf[(size_t)cand + ml] == in_buf[pos + ml]) {
                            ml++;
                        }
                        if (ml >= 3U) {
                            best_len = ml;
                            best_dist = dist;
                        }
                    }
                }
            }
            if (best_len >= 3U) {
                bw_emit_match(&bw, best_len, best_dist);
                for (size_t k = 1; k < best_len; k++) {
                    if (pos + k + 3U <= in_len) {
                        uint32_t h = (((uint32_t)in_buf[pos + k] << 8) ^
                                      ((uint32_t)in_buf[pos + k + 1] << 4) ^
                                      (uint32_t)in_buf[pos + k + 2]) & (HASH_SIZE - 1U);
                        head[h] = (int32_t)(pos + k);
                    }
                }
                pos += best_len;
            } else {
                bw_emit_lit(&bw, in_buf[pos]);
                pos++;
            }
        }
        free(head);
    }

    bw_emit_lit(&bw, 256); /* End of block */
    bw_flush(&bw);

    uint32_t adler = sich_adler32(in_buf, in_len);
    bw_put_byte(&bw, (uint8_t)((adler >> 24) & 0xFFU));
    bw_put_byte(&bw, (uint8_t)((adler >> 16) & 0xFFU));
    bw_put_byte(&bw, (uint8_t)((adler >> 8) & 0xFFU));
    bw_put_byte(&bw, (uint8_t)(adler & 0xFFU));

    if (bw.oom) {
        free(bw.data);
        return SICH_ZLIB_ERR_NOMEM;
    }

    *out_buf = bw.data;
    *out_len = bw.len;
    return SICH_ZLIB_OK;
}
