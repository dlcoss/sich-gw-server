#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sich_zlib.h"
#include "sich_cmdset.h"
#include "sich_sanitizer.h"
#include "sich_ed25519.h"
#include "sich_config.h"

static void hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        sscanf(hex + i * 2U, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_zlib(void) {
    assert(sich_adler32((const uint8_t*)"", 0) == 1U);
    assert(sich_adler32((const uint8_t*)"Wikipedia", 9) == 0x11E60398U);

    const char* samples[] = {
        "",
        "A",
        "GW|LW_echo&hello_sich&12345",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    };
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
        const uint8_t* in = (const uint8_t*)samples[i];
        size_t in_len = strlen(samples[i]);
        uint8_t* z = NULL;
        size_t zlen = 0;
        assert(sich_zlib_deflate(in, in_len, &z, &zlen) == SICH_ZLIB_OK);

        uint8_t* out = NULL;
        size_t out_len = 0;
        assert(sich_zlib_inflate_capped(z, zlen, in_len, SICH_FRAME_MAX_RAW, &out, &out_len) == SICH_ZLIB_OK);
        assert(out_len == in_len);
        if (in_len > 0) {
            assert(memcmp(out, in, in_len) == 0);
        }
        free(out);
        free(z);
    }

    /* Stored uncompressed DEFLATE block (BTYPE=00) + wrong Adler + ceiling checks */
    {
        size_t big_len = 100000U;
        uint8_t* big = (uint8_t*)malloc(big_len);
        assert(big != NULL);
        for (size_t i = 0; i < big_len; i++) big[i] = (uint8_t)((i * 7U) & 0xFFU);

        uint8_t* z = NULL;
        size_t zlen = 0;
        assert(sich_zlib_deflate(big, big_len, &z, &zlen) == SICH_ZLIB_OK);

        /* Reject when output exceeds cap */
        uint8_t* out = NULL;
        size_t out_len = 0;
        assert(sich_zlib_inflate_capped(z, zlen, 0, 50000U, &out, &out_len) == SICH_ZLIB_ERR_LIMIT);
        assert(out == NULL);

        /* Reject wrong expected_len > cap */
        assert(sich_zlib_inflate_capped(z, zlen, SICH_FRAME_MAX_RAW + 1U, SICH_FRAME_MAX_RAW, &out, &out_len) == SICH_ZLIB_ERR_LIMIT);

        /* Reject bad Adler-32 */
        z[zlen - 1U] ^= 0x01U;
        assert(sich_zlib_inflate_capped(z, zlen, big_len, SICH_FRAME_MAX_RAW, &out, &out_len) == SICH_ZLIB_ERR_ADLER);

        free(z);
        free(big);
    }

    printf("[PASS] test_zlib\n");
}

static void test_cmdset(void) {
    sich_cmdset_t cs;
    sich_cmdset_init(&cs);
    cs.ncmds = 1;
    cs.cmds = (sich_cmd_t*)calloc(1, sizeof(sich_cmd_t));
    snprintf(cs.cmds[0].name, sizeof(cs.cmds[0].name), "go");
    cs.cmds[0].name_len = 2;
    assert(sich_cmd_insert_arg(&cs.cmds[0], 0, (const uint8_t*)"try_enter", 10) == 0);
    assert(sich_cmd_insert_arg(&cs.cmds[0], 1, (const uint8_t*)"0\0", 2) == 0);
    assert(sich_cmd_insert_arg(&cs.cmds[0], 2, (const uint8_t*)"\0", 1) == 0);
    assert(sich_cmd_insert_arg(&cs.cmds[0], 1, (const uint8_t*)"SICH_RELAY=1", 13) == 0);

    uint8_t* bin = NULL;
    size_t blen = 0;
    assert(sich_cmdset_serialize(&cs, &bin, &blen) == 0);
    sich_cmdset_free(&cs);

    sich_cmdset_t parsed;
    assert(sich_cmdset_parse(bin, blen, &parsed) == 0);
    assert(parsed.ncmds == 1);
    assert(strcmp(parsed.cmds[0].name, "go") == 0);
    assert(parsed.cmds[0].nargs == 4);
    assert(strcmp((const char*)parsed.cmds[0].args[1].data, "SICH_RELAY=1") == 0);
    sich_cmdset_free(&parsed);

    /* Truncated & overflow checks */
    assert(sich_cmdset_parse(bin, blen - 1U, &parsed) != 0);
    assert(sich_cmdset_parse((const uint8_t*)"\x01\x00\x02go\x01\x00\xff\xff\xff\x7f", 11, &parsed) != 0);
    free(bin);

    assert(sich_cmd_is_fire_and_forget("stats") == 1);
    assert(sich_cmd_is_fire_and_forget("alive") == 1);
    assert(sich_cmd_is_fire_and_forget("leave") == 1);
    assert(sich_cmd_is_fire_and_forget("open") == 0);

    printf("[PASS] test_cmdset\n");
}

static sich_cmd_t make_cmd(const char* name, int nargs, const char* const* args) {
    sich_cmd_t c;
    memset(&c, 0, sizeof(c));
    c.name_len = (uint8_t)strlen(name);
    memcpy(c.name, name, c.name_len + 1U);
    c.nargs = (uint16_t)nargs;
    c.args = (sich_cmd_arg_t*)calloc((size_t)nargs, sizeof(sich_cmd_arg_t));
    for (int i = 0; i < nargs; i++) {
        uint32_t l = (uint32_t)strlen(args[i]) + 1U;
        c.args[i].data = (uint8_t*)malloc(l);
        memcpy(c.args[i].data, args[i], l);
        c.args[i].len = l;
    }
    return c;
}

static void test_sanitizer(void) {
    sich_cmdset_t src;
    sich_cmdset_init(&src);
    src.ncmds = 15;
    src.cmds = (sich_cmd_t*)calloc(src.ncmds, sizeof(sich_cmd_t));

    const char* a_proc[]   = { "123456", "0" };
    const char* a_abort[]  = { "0" };
    const char* a_xcfile[] = { "..\\..\\evil.dll", "payload" };
    const char* a_comp[]   = { "a", "b" };
    const char* a_bonus[]  = { "AAAA" };
    const char* a_time_bad[] = { "0", "open:calc.exe", "0" };
    const char* a_time_phish[] = { "0", "open:https://sich.gg@evil.com/x", "0" };
    const char* a_time_ok[]  = { "0", "open:https://sich.gg/tournaments", "0" };
    const char* a_cfile_bad[] = { "..\\..\\evil.dll", "MZ", "0" };
    const char* a_cfile_ok[]  = { "rooms_v2.dcml", "#panel", "0" };
    const char* a_show_rce[]  = { "hello #exec(LW_proc&1234)", "0" };
    const char* a_show_hex[]  = { "hello #\\65xec(LW_\\70roc&1234)", "0" };
    const char* a_show_nest[] = { "hello #ex#exec(LW_gvar&%A&1)ec(LW_proc&1)", "0" };
    const char* a_show_ok[]   = { "#exec(LW_key&key)\n#exec(LW_gvar&%PROF&1&%NICK&Hero)\n#txt{Sich}", "0" };
    const char* a_tbl_ctrl[]  = { "ROOMS_V2", "1", "10", ("\x01\x02\x7F" "0018Room"), "Host", "0" };

    src.cmds[0]  = make_cmd("LW_proc", 2, a_proc);
    src.cmds[1]  = make_cmd("LW_abort", 1, a_abort);
    src.cmds[2]  = make_cmd("LW_xcfile", 2, a_xcfile);
    src.cmds[3]  = make_cmd("LW_compose", 2, a_comp);
    src.cmds[4]  = make_cmd("LW_bonus", 1, a_bonus);
    src.cmds[5]  = make_cmd("LW_time", 3, a_time_bad);
    src.cmds[6]  = make_cmd("LW_time", 3, a_time_phish);
    src.cmds[7]  = make_cmd("LW_time", 3, a_time_ok);
    src.cmds[8]  = make_cmd("LW_cfile", 3, a_cfile_bad);
    src.cmds[9]  = make_cmd("LW_cfile", 3, a_cfile_ok);
    src.cmds[10] = make_cmd("LW_show", 2, a_show_rce);
    src.cmds[11] = make_cmd("LW_show", 2, a_show_hex);
    src.cmds[12] = make_cmd("LW_show", 2, a_show_nest);
    src.cmds[13] = make_cmd("LW_show", 2, a_show_ok);
    src.cmds[14] = make_cmd("LW_tbl", 6, a_tbl_ctrl);

    sich_cmdset_t dst;
    sich_sanitize_stats_t stats;
    assert(sich_sanitize_inbound_cmdset(&src, &dst, &stats) == 0);
    sich_cmdset_free(&src);

    /* Only commands 7, 9, 13, 14 should survive */
    assert(dst.ncmds == 4);
    assert(strcmp(dst.cmds[0].name, "LW_time") == 0);
    assert(strcmp(dst.cmds[1].name, "LW_cfile") == 0);
    assert(strcmp(dst.cmds[2].name, "LW_show") == 0);
    assert(strcmp(dst.cmds[3].name, "LW_tbl") == 0);

    /* Control chars <0x20 stripped in LW_tbl, but \x7F0018 kept */
    assert(strcmp((const char*)dst.cmds[3].args[3].data, "\x7F" "0018Room") == 0);
    assert(stats.commands_dropped == 11U);

    sich_cmdset_free(&dst);
    printf("[PASS] test_sanitizer\n");
}

static void test_ed25519_rfc8032(void) {
    /* RFC 8032 §7.1 Test Vector 1: empty message */
    uint8_t pk1[32], sig1[64];
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk1, 32);
    hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig1, 64);
    assert(sich_ed25519_verify(sig1, (const uint8_t*)"", 0, pk1) == 1);

    /* Mutate message & signature -> must fail */
    assert(sich_ed25519_verify(sig1, (const uint8_t*)"a", 1, pk1) == 0);
    sig1[0] ^= 1U;
    assert(sich_ed25519_verify(sig1, (const uint8_t*)"", 0, pk1) == 0);

    /* RFC 8032 §7.1 Test Vector 2: 1-byte message 0x72 */
    uint8_t pk2[32], sig2[64];
    const uint8_t msg2[1] = { 0x72U };
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pk2, 32);
    hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                 "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", sig2, 64);
    assert(sich_ed25519_verify(sig2, msg2, 1, pk2) == 1);

    /* RFC 8032 §7.1 Test Vector 3: 2-byte message 0xaf82 */
    uint8_t pk3[32], sig3[64];
    const uint8_t msg3[2] = { 0xafU, 0x82U };
    hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", pk3, 32);
    hex_to_bytes("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                 "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a", sig3, 64);
    assert(sich_ed25519_verify(sig3, msg3, 2, pk3) == 1);

    printf("[PASS] test_ed25519_rfc8032\n");
}

static void test_config_and_allowlist(void) {
    sich_config_t cfg;
    sich_config_init_defaults(&cfg);
    const char* ini =
        "# comment\n"
        "ggwdserver_addr lobby.sich.gg\n"
        "ggwdserver_port 34443\n"
        "ggwdserver_lang 1\n"
        "ggwdserver_vers 2\n";
    assert(sich_config_load_ini_mem(ini, strlen(ini), &cfg) == 0);
    assert(strcmp(cfg.server_addr, "lobby.sich.gg") == 0);
    assert(cfg.server_port == 34443U);
    assert(cfg.lang == 1U);
    assert(cfg.vers == 2U);

    uint8_t pin[32];
    assert(sich_parse_spki_pin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", pin) == 0);
    assert(sich_parse_spki_pin("sha256/bad", pin) != 0);

    /* Expiry timestamps */
    assert(sich_check_utc_not_expired("2027-01-01T00:00:00Z", 1796000000ULL) == 1);
    assert(sich_check_utc_not_expired("2025-01-01T00:00:00Z", 1796000000ULL) == 0);

    /* Persistent protocol_hash reader (strict sha256:<64hex>, non-destructive) */
    {
        const char* valid_p = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const char* pfile = "test_sich_proto_tmp.dat";
        char out[80];
        remove(pfile);
        assert(sich_read_protocol_hash(pfile, out, sizeof(out)) == 0);
        FILE* f = fopen(pfile, "wb");
        assert(f != NULL);
        fprintf(f, "%s\r\n", valid_p);
        fclose(f);
        assert(sich_read_protocol_hash(pfile, out, sizeof(out)) == 71);
        assert(strcmp(out, valid_p) == 0);
        /* Must remain on disk (persistent, unlike one-time token) */
        assert(sich_read_protocol_hash(pfile, out, sizeof(out)) == 71);
        /* Reject malformed / uppercase / short hashes */
        f = fopen(pfile, "wb");
        assert(f != NULL);
        fprintf(f, "sha256:UPPERCASE_NOT_ALLOWED\n");
        fclose(f);
        assert(sich_read_protocol_hash(pfile, out, sizeof(out)) == -1);
        remove(pfile);
    }

    printf("[PASS] test_config_and_allowlist\n");
}

int main(void) {
    test_zlib();
    test_cmdset();
    test_sanitizer();
    test_ed25519_rfc8032();
    test_config_and_allowlist();
    printf("ALL CORE TESTS PASSED\n");
    return 0;
}
