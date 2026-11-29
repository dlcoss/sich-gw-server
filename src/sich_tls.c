#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include "sich_tls.h"
#include "sich_ed25519.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SCH_USE_STRONG_CRYPTO
#define SCH_USE_STRONG_CRYPTO 0x00400000
#endif

#define SICH_TLS_BUF_CAP 65536U

struct sich_transport {
    SOCKET      sock;
    int         connected;
    int         use_tls;
    int         has_cred;
    int         has_ctxt;
    CredHandle  hCred;
    CtxtHandle  hCtxt;
    SecPkgContext_StreamSizes sizes;

    /* Buffered ciphertext not yet decrypted */
    uint8_t     enc_buf[SICH_TLS_BUF_CAP];
    size_t      enc_len;

    /* Buffered decrypted plaintext ready for sich_transport_recv_some */
    uint8_t     dec_buf[SICH_TLS_BUF_CAP];
    size_t      dec_off;
    size_t      dec_len;

    char        peer_ip[16];
};

static int sha256_bytes(const uint8_t* data, size_t len, uint8_t out_hash[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (st < 0) return -1;

    DWORD obj_len = 0, cb_data = 0;
    st = BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_data, 0);
    if (st < 0 || obj_len == 0 || obj_len > 4096U) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return -1;
    }

    uint8_t* hash_obj = (uint8_t*)malloc(obj_len);
    if (!hash_obj) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return -1;
    }

    st = BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0);
    if (st >= 0) {
        st = BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
    }
    if (st >= 0) {
        st = BCryptFinishHash(hHash, out_hash, 32U, 0);
    }
    if (hHash) BCryptDestroyHash(hHash);
    free(hash_obj);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return (st >= 0) ? 0 : -1;
}

static int cert_spki_sha256(PCCERT_CONTEXT pCert, uint8_t out_hash[32]) {
    if (!pCert || !pCert->pCertInfo) return -1;
    DWORD spki_len = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING,
                             X509_PUBLIC_KEY_INFO,
                             &pCert->pCertInfo->SubjectPublicKeyInfo,
                             0,
                             NULL,
                             NULL,
                             &spki_len) || spki_len == 0 || spki_len > 16384U) {
        return -1;
    }
    uint8_t* spki_der = (uint8_t*)malloc(spki_len);
    if (!spki_der) return -1;
    int rc = -1;
    if (CryptEncodeObjectEx(X509_ASN_ENCODING,
                            X509_PUBLIC_KEY_INFO,
                            &pCert->pCertInfo->SubjectPublicKeyInfo,
                            0,
                            NULL,
                            spki_der,
                            &spki_len)) {
        rc = sha256_bytes(spki_der, spki_len, out_hash);
    }
    free(spki_der);
    return rc;
}

int sich_compute_spki_sha256(const uint8_t* der_cert, size_t der_cert_len, uint8_t out_hash[32]) {
    if (!der_cert || der_cert_len == 0 || !out_hash) return -1;
    PCCERT_CONTEXT ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der_cert, (DWORD)der_cert_len);
    if (!ctx) return -1;
    int rc = cert_spki_sha256(ctx, out_hash);
    CertFreeCertificateContext(ctx);
    return rc;
}

sich_transport_t* sich_transport_create(void) {
    sich_transport_t* tr = (sich_transport_t*)calloc(1, sizeof(sich_transport_t));
    if (tr) {
        tr->sock = INVALID_SOCKET;
    }
    return tr;
}

void sich_transport_close(sich_transport_t* tr) {
    if (!tr) return;
    if (tr->has_ctxt) {
        DeleteSecurityContext(&tr->hCtxt);
        tr->has_ctxt = 0;
    }
    if (tr->has_cred) {
        FreeCredentialsHandle(&tr->hCred);
        tr->has_cred = 0;
    }
    if (tr->sock != INVALID_SOCKET) {
        closesocket(tr->sock);
        tr->sock = INVALID_SOCKET;
    }
    tr->connected = 0;
    tr->enc_len = 0;
    tr->dec_off = 0;
    tr->dec_len = 0;
    tr->peer_ip[0] = '\0';
}

void sich_transport_destroy(sich_transport_t* tr) {
    if (!tr) return;
    sich_transport_close(tr);
    free(tr);
}

int sich_transport_is_connected(const sich_transport_t* tr) {
    return tr && tr->connected && tr->sock != INVALID_SOCKET;
}

uintptr_t sich_transport_socket(const sich_transport_t* tr) {
    if (!tr || tr->sock == INVALID_SOCKET) return (uintptr_t)INVALID_SOCKET;
    return (uintptr_t)tr->sock;
}

int sich_transport_has_buffered_data(const sich_transport_t* tr) {
    return tr && (tr->dec_off < tr->dec_len || tr->enc_len > 0);
}

int sich_transport_peer_ipv4(const sich_transport_t* tr, char out_ip[16]) {
    if (!tr || !tr->peer_ip[0]) return -1;
    snprintf(out_ip, 16, "%s", tr->peer_ip);
    return 0;
}

static int raw_send_all(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = (int)((len - sent > 65536U) ? 65536U : (len - sent));
        int n = send(s, (const char*)(data + sent), chunk, 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -1;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINTR) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(s, &wfds);
            struct timeval tv = { 5, 0 };
            if (select(0, NULL, &wfds, NULL, &tv) <= 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static int raw_recv_wait(SOCKET s, uint8_t* buf, size_t cap, uint32_t timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
    int r = select(0, &rfds, NULL, NULL, &tv);
    if (r == 0) return SICH_TLS_EAGAIN;
    if (r < 0) return SICH_TLS_ERR_IO;

    int n = recv(s, (char*)buf, (int)cap, 0);
    if (n == 0) return 0;
    if (n < 0) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return SICH_TLS_EAGAIN;
        return SICH_TLS_ERR_IO;
    }
    return n;
}

static int verify_server_cert_and_pins(sich_transport_t* tr, const sich_tls_connect_opts_t* opts) {
    PCCERT_CONTEXT pRemoteCert = NULL;
    SECURITY_STATUS st = QueryContextAttributesA(&tr->hCtxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &pRemoteCert);
    if (st != SEC_E_OK || !pRemoteCert) {
        return SICH_TLS_ERR_CERT_CHAIN;
    }

    CERT_CHAIN_PARA chain_para;
    memset(&chain_para, 0, sizeof(chain_para));
    chain_para.cbSize = sizeof(chain_para);

    PCCERT_CHAIN_CONTEXT pChain = NULL;
    if (!CertGetCertificateChain(NULL, pRemoteCert, NULL, pRemoteCert->hCertStore,
                                 &chain_para, 0, NULL, &pChain) || !pChain || pChain->cChain == 0) {
        CertFreeCertificateContext(pRemoteCert);
        return SICH_TLS_ERR_CERT_CHAIN;
    }

    int rc = SICH_TLS_OK;
    if (!opts->allow_self_signed_lab) {
        WCHAR wHost[SICH_MAX_HOST_LEN + 1U];
        int wlen = MultiByteToWideChar(CP_UTF8, 0, opts->host, -1, wHost, (int)(sizeof(wHost) / sizeof(wHost[0])));
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_para;
        memset(&ssl_para, 0, sizeof(ssl_para));
        ssl_para.cbSize = sizeof(ssl_para);
        ssl_para.dwAuthType = AUTHTYPE_SERVER;
        ssl_para.pwszServerName = (wlen > 0) ? wHost : NULL;

        CERT_CHAIN_POLICY_PARA pol_para;
        memset(&pol_para, 0, sizeof(pol_para));
        pol_para.cbSize = sizeof(pol_para);
        pol_para.pvExtraPolicyPara = &ssl_para;

        CERT_CHAIN_POLICY_STATUS pol_status;
        memset(&pol_status, 0, sizeof(pol_status));
        pol_status.cbSize = sizeof(pol_status);

        if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, pChain, &pol_para, &pol_status) ||
            pol_status.dwError != 0) {
            rc = SICH_TLS_ERR_CERT_CHAIN;
        }
    }

    if (rc == SICH_TLS_OK && opts->pin_count > 0) {
        int matched = 0;
        PCERT_SIMPLE_CHAIN simple = pChain->rgpChain[0];
        for (DWORD i = 0; i < simple->cElement && !matched; i++) {
            uint8_t spki_hash[32];
            if (cert_spki_sha256(simple->rgpElement[i]->pCertContext, spki_hash) == 0) {
                for (uint32_t p = 0; p < opts->pin_count; p++) {
                    if (sich_ct_memeq(spki_hash, opts->spki_pins[p], 32U)) {
                        matched = 1;
                        break;
                    }
                }
            }
        }
        if (!matched) {
            rc = SICH_TLS_ERR_PIN_MISMATCH;
        }
    } else if (rc == SICH_TLS_OK && !SICH_ALLOW_LOCAL_LAB) {
        /* Production builds always require at least one configured SPKI pin match */
        rc = SICH_TLS_ERR_PIN_MISMATCH;
    }

    CertFreeCertificateChain(pChain);
    CertFreeCertificateContext(pRemoteCert);
    return rc;
}

static int perform_schannel_handshake(sich_transport_t* tr, const sich_tls_connect_opts_t* opts) {
    SCHANNEL_CRED cred;
    memset(&cred, 0, sizeof(cred));
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO;

    TimeStamp expiry;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR*)UNISP_NAME_A,
                                                   SECPKG_CRED_OUTBOUND, NULL, &cred,
                                                   NULL, NULL, &tr->hCred, &expiry);
    if (st != SEC_E_OK) {
        /* Fallback to TLS 1.2 only when running on OS/Wine without TLS 1.3 flag support */
        cred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        st = AcquireCredentialsHandleA(NULL, (SEC_CHAR*)UNISP_NAME_A,
                                       SECPKG_CRED_OUTBOUND, NULL, &cred,
                                       NULL, NULL, &tr->hCred, &expiry);
        if (st != SEC_E_OK) {
            return SICH_TLS_ERR_HANDSHAKE;
        }
    }
    tr->has_cred = 1;

    DWORD req_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                      ISC_REQ_CONFIDENTIALITY | ISC_RET_EXTENDED_ERROR |
                      ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
                      ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD out_flags = 0;

    SecBuffer out_bufs[1];
    out_bufs[0].pvBuffer = NULL;
    out_bufs[0].BufferType = SECBUFFER_TOKEN;
    out_bufs[0].cbBuffer = 0;

    SecBufferDesc out_desc;
    out_desc.ulVersion = SECBUFFER_VERSION;
    out_desc.cBuffers = 1;
    out_desc.pBuffers = out_bufs;

    st = InitializeSecurityContextA(&tr->hCred, NULL, (SEC_CHAR*)opts->host,
                                    req_flags, 0, SECURITY_NATIVE_DREP,
                                    NULL, 0, &tr->hCtxt, &out_desc, &out_flags, &expiry);
    if (st != SEC_I_CONTINUE_NEEDED) {
        if (out_bufs[0].pvBuffer) FreeContextBuffer(out_bufs[0].pvBuffer);
        return SICH_TLS_ERR_HANDSHAKE;
    }
    tr->has_ctxt = 1;

    if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
        int s_rc = raw_send_all(tr->sock, (const uint8_t*)out_bufs[0].pvBuffer, out_bufs[0].cbBuffer);
        FreeContextBuffer(out_bufs[0].pvBuffer);
        if (s_rc != 0) return SICH_TLS_ERR_IO;
    }

    uint32_t timeout_ms = opts->connect_timeout_ms ? opts->connect_timeout_ms : 10000U;
    tr->enc_len = 0;

    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (tr->enc_len == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (tr->enc_len >= sizeof(tr->enc_buf)) {
                return SICH_TLS_ERR_HANDSHAKE;
            }
            int r = raw_recv_wait(tr->sock,
                                  tr->enc_buf + tr->enc_len,
                                  sizeof(tr->enc_buf) - tr->enc_len,
                                  timeout_ms);
            if (r <= 0) {
                return SICH_TLS_ERR_HANDSHAKE;
            }
            tr->enc_len += (size_t)r;
        }

        SecBuffer in_bufs[2];
        in_bufs[0].pvBuffer = tr->enc_buf;
        in_bufs[0].cbBuffer = (unsigned long)tr->enc_len;
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[1].pvBuffer = NULL;
        in_bufs[1].cbBuffer = 0;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc in_desc;
        in_desc.ulVersion = SECBUFFER_VERSION;
        in_desc.cBuffers = 2;
        in_desc.pBuffers = in_bufs;

        out_bufs[0].pvBuffer = NULL;
        out_bufs[0].BufferType = SECBUFFER_TOKEN;
        out_bufs[0].cbBuffer = 0;

        st = InitializeSecurityContextA(&tr->hCred, &tr->hCtxt, (SEC_CHAR*)opts->host,
                                        req_flags, 0, SECURITY_NATIVE_DREP,
                                        &in_desc, 0, NULL, &out_desc, &out_flags, &expiry);

        if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED ||
            (FAILED(st) && (out_flags & ISC_RET_EXTENDED_ERROR))) {
            if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
                if (raw_send_all(tr->sock, (const uint8_t*)out_bufs[0].pvBuffer, out_bufs[0].cbBuffer) != 0) {
                    FreeContextBuffer(out_bufs[0].pvBuffer);
                    return SICH_TLS_ERR_IO;
                }
                FreeContextBuffer(out_bufs[0].pvBuffer);
            }
        }

        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            continue;
        }

        if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
            return SICH_TLS_ERR_HANDSHAKE;
        }

        if (in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0) {
            size_t extra = in_bufs[1].cbBuffer;
            if (extra <= tr->enc_len) {
                memmove(tr->enc_buf, tr->enc_buf + (tr->enc_len - extra), extra);
                tr->enc_len = extra;
            } else {
                tr->enc_len = 0;
            }
        } else {
            tr->enc_len = 0;
        }
    }

    int vrc = verify_server_cert_and_pins(tr, opts);
    if (vrc != SICH_TLS_OK) {
        return vrc;
    }

    st = QueryContextAttributesA(&tr->hCtxt, SECPKG_ATTR_STREAM_SIZES, &tr->sizes);
    if (st != SEC_E_OK) {
        return SICH_TLS_ERR_HANDSHAKE;
    }
    return SICH_TLS_OK;
}

int sich_transport_connect(sich_transport_t* tr, const sich_tls_connect_opts_t* opts) {
    if (!tr || !opts || !opts->host || opts->port == 0) return SICH_TLS_ERR_POLICY;
    sich_transport_close(tr);

    if (!opts->use_tls && !SICH_ALLOW_LOCAL_LAB) {
        return SICH_TLS_ERR_POLICY;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)opts->port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo* res = NULL;
    if (getaddrinfo(opts->host, port_str, &hints, &res) != 0 || !res) {
        return SICH_TLS_ERR_CONNECT;
    }

    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo* ai = res; ai != NULL; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;

        /* Use non-blocking connect with select timeout so worker never freezes */
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int c = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        if (c == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                closesocket(s);
                s = INVALID_SOCKET;
                continue;
            }
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(s, &wfds);
            FD_SET(s, &efds);
            uint32_t to_ms = opts->connect_timeout_ms ? opts->connect_timeout_ms : 8000U;
            struct timeval tv = { (long)(to_ms / 1000U), (long)((to_ms % 1000U) * 1000U) };
            int sr = select(0, NULL, &wfds, &efds, &tv);
            int so_err = 0;
            int so_len = (int)sizeof(so_err);
            if (sr <= 0 || FD_ISSET(s, &efds) ||
                getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&so_err, &so_len) != 0 || so_err != 0) {
                closesocket(s);
                s = INVALID_SOCKET;
                continue;
            }
        }
        nb = 0;
        ioctlsocket(s, FIONBIO, &nb);

        BOOL nodelay = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay));

        if (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in* sin = (const struct sockaddr_in*)ai->ai_addr;
            uint32_t ip = ntohl(sin->sin_addr.s_addr);
            snprintf(tr->peer_ip, sizeof(tr->peer_ip), "%u.%u.%u.%u",
                     (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU, (ip >> 8) & 0xFFU, ip & 0xFFU);
        }
        break;
    }
    freeaddrinfo(res);

    if (s == INVALID_SOCKET) {
        return SICH_TLS_ERR_CONNECT;
    }

    tr->sock = s;
    tr->use_tls = opts->use_tls ? 1 : 0;

    if (tr->use_tls) {
        int hrc = perform_schannel_handshake(tr, opts);
        if (hrc != SICH_TLS_OK) {
            sich_transport_close(tr);
            return hrc;
        }
    }

    tr->connected = 1;
    return SICH_TLS_OK;
}

int sich_transport_send_all(sich_transport_t* tr, const uint8_t* data, size_t len) {
    if (!tr || !tr->connected || tr->sock == INVALID_SOCKET) return SICH_TLS_ERR_IO;
    if (len == 0) return SICH_TLS_OK;
    if (!tr->use_tls) {
        return (raw_send_all(tr->sock, data, len) == 0) ? SICH_TLS_OK : SICH_TLS_ERR_IO;
    }

    size_t max_msg = tr->sizes.cbMaximumMessage ? tr->sizes.cbMaximumMessage : 16384U;
    size_t total_buf = tr->sizes.cbHeader + max_msg + tr->sizes.cbTrailer;
    uint8_t* pkt = (uint8_t*)malloc(total_buf);
    if (!pkt) return SICH_TLS_ERR_IO;

    size_t off = 0;
    int rc = SICH_TLS_OK;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > max_msg) chunk = max_msg;

        memcpy(pkt + tr->sizes.cbHeader, data + off, chunk);

        SecBuffer bufs[4];
        bufs[0].pvBuffer = pkt;
        bufs[0].cbBuffer = tr->sizes.cbHeader;
        bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
        bufs[1].pvBuffer = pkt + tr->sizes.cbHeader;
        bufs[1].cbBuffer = (unsigned long)chunk;
        bufs[1].BufferType = SECBUFFER_DATA;
        bufs[2].pvBuffer = pkt + tr->sizes.cbHeader + chunk;
        bufs[2].cbBuffer = tr->sizes.cbTrailer;
        bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
        bufs[3].pvBuffer = NULL;
        bufs[3].cbBuffer = 0;
        bufs[3].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc desc;
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers = 4;
        desc.pBuffers = bufs;

        SECURITY_STATUS st = EncryptMessage(&tr->hCtxt, 0, &desc, 0);
        if (st != SEC_E_OK) {
            rc = SICH_TLS_ERR_IO;
            break;
        }
        size_t out_len = (size_t)bufs[0].cbBuffer + (size_t)bufs[1].cbBuffer + (size_t)bufs[2].cbBuffer;
        if (raw_send_all(tr->sock, pkt, out_len) != 0) {
            rc = SICH_TLS_ERR_IO;
            break;
        }
        off += chunk;
    }
    free(pkt);
    return rc;
}

int sich_transport_recv_some(sich_transport_t* tr, uint8_t* out, size_t cap, uint32_t timeout_ms) {
    if (!tr || !tr->connected || tr->sock == INVALID_SOCKET || !out || cap == 0) {
        return SICH_TLS_ERR_IO;
    }

    if (!tr->use_tls) {
        return raw_recv_wait(tr->sock, out, cap, timeout_ms);
    }

    for (;;) {
        if (tr->dec_off < tr->dec_len) {
            size_t avail = tr->dec_len - tr->dec_off;
            size_t take = (avail < cap) ? avail : cap;
            memcpy(out, tr->dec_buf + tr->dec_off, take);
            tr->dec_off += take;
            if (tr->dec_off == tr->dec_len) {
                tr->dec_off = 0;
                tr->dec_len = 0;
            }
            return (int)take;
        }

        if (tr->enc_len > 0) {
            SecBuffer bufs[4];
            bufs[0].pvBuffer = tr->enc_buf;
            bufs[0].cbBuffer = (unsigned long)tr->enc_len;
            bufs[0].BufferType = SECBUFFER_DATA;
            for (int i = 1; i < 4; i++) {
                bufs[i].pvBuffer = NULL;
                bufs[i].cbBuffer = 0;
                bufs[i].BufferType = SECBUFFER_EMPTY;
            }
            SecBufferDesc desc;
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers = 4;
            desc.pBuffers = bufs;

            SECURITY_STATUS st = DecryptMessage(&tr->hCtxt, &desc, 0, NULL);
            if (st == SEC_E_OK) {
                SecBuffer* data_buf = NULL;
                SecBuffer* extra_buf = NULL;
                for (int i = 0; i < 4; i++) {
                    if (bufs[i].BufferType == SECBUFFER_DATA) data_buf = &bufs[i];
                    else if (bufs[i].BufferType == SECBUFFER_EXTRA) extra_buf = &bufs[i];
                }
                if (data_buf && data_buf->cbBuffer > 0) {
                    if (data_buf->cbBuffer > sizeof(tr->dec_buf)) {
                        return SICH_TLS_ERR_IO;
                    }
                    memcpy(tr->dec_buf, data_buf->pvBuffer, data_buf->cbBuffer);
                    tr->dec_off = 0;
                    tr->dec_len = data_buf->cbBuffer;
                }
                if (extra_buf && extra_buf->cbBuffer > 0 && extra_buf->cbBuffer <= tr->enc_len) {
                    memmove(tr->enc_buf, extra_buf->pvBuffer, extra_buf->cbBuffer);
                    tr->enc_len = extra_buf->cbBuffer;
                } else {
                    tr->enc_len = 0;
                }
                if (tr->dec_len > 0) {
                    continue;
                }
            } else if (st == SEC_I_CONTEXT_EXPIRED) {
                return 0; /* TLS close_notify */
            } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
                return SICH_TLS_ERR_IO;
            }
        }

        if (tr->enc_len >= sizeof(tr->enc_buf)) {
            return SICH_TLS_ERR_IO;
        }
        int r = raw_recv_wait(tr->sock,
                              tr->enc_buf + tr->enc_len,
                              sizeof(tr->enc_buf) - tr->enc_len,
                              timeout_ms);
        if (r == SICH_TLS_EAGAIN) {
            return SICH_TLS_EAGAIN;
        }
        if (r <= 0) {
            return r;
        }
        tr->enc_len += (size_t)r;
    }
}
