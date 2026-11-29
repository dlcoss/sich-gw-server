#ifndef SICH_ZLIB_H
#define SICH_ZLIB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SICH_ZLIB_OK           0
#define SICH_ZLIB_ERR_FORMAT  -1
#define SICH_ZLIB_ERR_LIMIT   -2
#define SICH_ZLIB_ERR_ADLER   -3
#define SICH_ZLIB_ERR_NOMEM   -4

/*
 * Computes RFC 1950 Adler-32 checksum.
 */
uint32_t sich_adler32(const uint8_t* data, size_t len);

/*
 * Inflates an RFC 1950 zlib stream with a strict hard output ceiling.
 * Rejects streams attempting to produce more than max_out_cap bytes (anti-zlib-bomb)
 * or corrupted/truncated streams. Allocates exact required output (never > max_out_cap).
 * Caller frees *out_buf via free().
 */
int sich_zlib_inflate_capped(const uint8_t* in_buf,
                             size_t in_len,
                             size_t expected_len,
                             size_t max_out_cap,
                             uint8_t** out_buf,
                             size_t* out_len);

/*
 * Compresses input into an RFC 1950 zlib stream using DEFLATE (LZ77 + Fixed Huffman
 * or Stored blocks when incompressible). Caller frees *out_buf via free().
 */
int sich_zlib_deflate(const uint8_t* in_buf,
                      size_t in_len,
                      uint8_t** out_buf,
                      size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif /* SICH_ZLIB_H */
