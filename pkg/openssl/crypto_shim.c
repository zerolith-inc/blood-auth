/*
 * C11 OpenSSL 3.2+ (`libcrypto`) shim for `blood-auth` (`pkg/openssl`).
 *
 * - Exports strictly the 13 `blood_auth_ossl_*` symbols declared in `package.blood`.
 * - Each context owns an isolated `OSSL_LIB_CTX` (`default` provider only) and immutable
 *   pre-fetched `HMAC`, `PBKDF2`, `ARGON2ID`, `AES-128-GCM`, and `AES-256-GCM` handles.
 * - Zero global mutable state; drains per-thread error/state via `OPENSSL_thread_stop_ex` on exit.
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>

#if !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x30200000L
#error "auth.openssl requires OpenSSL 3.2 or newer (for native ARGON2ID)"
#endif

#define BA_OK 0
#define BA_ERR_BACKEND (-1)
#define BA_ERR_AUTH_FAILED (-2)

static const uint8_t EMPTY = 0;

typedef struct blood_auth_ossl_ctx {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *default_prov;
    EVP_MAC *hmac;
    EVP_KDF *pbkdf2;
    EVP_KDF *argon2id;
    EVP_CIPHER *aes_128_gcm;
    EVP_CIPHER *aes_256_gcm;
} blood_auth_ossl_ctx;

static int valid_buf(const uint8_t *p, size_t n) { return n == 0 || p != NULL; }
static const uint8_t *nonnull_ptr(const uint8_t *p, size_t n) { return n == 0 ? &EMPTY : p; }

static void cleanse_opt(uint8_t *ptr, size_t len) {
    if (ptr != NULL && len > 0) OPENSSL_cleanse(ptr, len);
}

static void finish_thread(OSSL_LIB_CTX *libctx) {
    ERR_clear_error();
    if (libctx != NULL) OPENSSL_thread_stop_ex(libctx);
}

static void destroy_ctx(blood_auth_ossl_ctx *ctx) {
    if (ctx == NULL) return;
    EVP_CIPHER_free(ctx->aes_256_gcm);
    EVP_CIPHER_free(ctx->aes_128_gcm);
    EVP_KDF_free(ctx->argon2id);
    EVP_KDF_free(ctx->pbkdf2);
    EVP_MAC_free(ctx->hmac);
    if (ctx->default_prov != NULL) (void)OSSL_PROVIDER_unload(ctx->default_prov);
    ERR_clear_error();
    if (ctx->libctx != NULL) {
        OPENSSL_thread_stop_ex(ctx->libctx);
        OSSL_LIB_CTX_free(ctx->libctx);
    }
    free(ctx);
}

blood_auth_ossl_ctx *blood_auth_ossl_ctx_new(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) {
        ERR_clear_error();
        return NULL;
    }
    ERR_clear_error();
    blood_auth_ossl_ctx *ctx = (blood_auth_ossl_ctx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) return NULL;
    ctx->libctx = OSSL_LIB_CTX_new();
    if (ctx->libctx == NULL) goto fail;
    ctx->default_prov = OSSL_PROVIDER_load(ctx->libctx, "default");
    if (ctx->default_prov == NULL) goto fail;
    ctx->hmac = EVP_MAC_fetch(ctx->libctx, "HMAC", NULL);
    ctx->pbkdf2 = EVP_KDF_fetch(ctx->libctx, "PBKDF2", NULL);
    ctx->argon2id = EVP_KDF_fetch(ctx->libctx, "ARGON2ID", NULL);
    ctx->aes_128_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-128-GCM", NULL);
    ctx->aes_256_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-256-GCM", NULL);
    if (!ctx->hmac || !ctx->pbkdf2 || !ctx->argon2id || !ctx->aes_128_gcm || !ctx->aes_256_gcm) goto fail;
    finish_thread(ctx->libctx);
    return ctx;
fail:
    destroy_ctx(ctx);
    return NULL;
}

void blood_auth_ossl_ctx_free(blood_auth_ossl_ctx *ctx) {
    if (ctx == NULL) return;
    ERR_clear_error();
    destroy_ctx(ctx);
}

int32_t blood_auth_ossl_hmac(
    const blood_auth_ossl_ctx *ctx, uint32_t alg,
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) { cleanse_opt(out, out_len); return BA_ERR_BACKEND; }
    ERR_clear_error();
    char d256[] = "SHA256", d384[] = "SHA384", d512[] = "SHA512";
    char *digest = (alg == 1u) ? d256 : (alg == 2u) ? d384 : (alg == 3u) ? d512 : NULL;
    size_t expect_len = (alg == 1u) ? 32u : (alg == 2u) ? 48u : (alg == 3u) ? 64u : 0u;
    if (!digest || !out || out_len != expect_len || !valid_buf(key, key_len) || !valid_buf(data, data_len) || key_len > (size_t)INT_MAX) {
        finish_thread(ctx->libctx);
        return BA_ERR_BACKEND;
    }
    int32_t rc = BA_ERR_BACKEND;
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(ctx->hmac);
    if (!mctx) goto done;
    OSSL_PARAM params[2] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end() };
    size_t written = 0;
    if (EVP_MAC_init(mctx, nonnull_ptr(key, key_len), key_len, params) == 1 &&
        EVP_MAC_update(mctx, nonnull_ptr(data, data_len), data_len) == 1 &&
        EVP_MAC_final(mctx, out, &written, out_len) == 1 && written == expect_len) {
        rc = BA_OK;
    }
done:
    if (rc != BA_OK) cleanse_opt(out, out_len);
    EVP_MAC_CTX_free(mctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_pbkdf2_sha256(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    if (iterations == 0 || out_len == 0 || !out || !valid_buf(pass, pass_len) || !valid_buf(salt, salt_len) ||
        pass_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX || out_len > (size_t)INT_MAX) {
        finish_thread(ctx->libctx);
        return BA_ERR_BACKEND;
    }
    int32_t rc = BA_ERR_BACKEND;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(ctx->pbkdf2);
    if (!kctx) goto done;
    char digest[] = "SHA256";
    unsigned int iter = (unsigned int)iterations;
    int pkcs5 = 1;
    OSSL_PARAM params[6] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)(uintptr_t)nonnull_ptr(pass, pass_len), pass_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(uintptr_t)nonnull_ptr(salt, salt_len), salt_len),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(kctx, out, out_len, params) == 1) rc = BA_OK;
done:
    if (rc != BA_OK) cleanse_opt(out, out_len);
    EVP_KDF_CTX_free(kctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_argon2id(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t mem_kib, uint32_t iterations, uint32_t parallelism,
    uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    if (!out || out_len < 4 || salt_len < 8 || iterations == 0 || parallelism == 0 ||
        mem_kib < 8u * parallelism || !valid_buf(pass, pass_len) || !valid_buf(salt, salt_len)) {
        finish_thread(ctx->libctx);
        return BA_ERR_BACKEND;
    }
    int32_t rc = BA_ERR_BACKEND;
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(ctx->argon2id);
    if (!kctx) goto done;
    uint32_t lanes = parallelism, threads = 1u, mem = mem_kib, iter = iterations;
    OSSL_PARAM params[7] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)(uintptr_t)nonnull_ptr(pass, pass_len), pass_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(uintptr_t)nonnull_ptr(salt, salt_len), salt_len),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(kctx, out, out_len, params) == 1) rc = BA_OK;
done:
    if (rc != BA_OK) cleanse_opt(out, out_len);
    EVP_KDF_CTX_free(kctx);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_ed25519_public_key(
    const blood_auth_ossl_ctx *ctx, const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    int32_t rc = BA_ERR_BACKEND;
    EVP_PKEY *pkey = (seed && seed_len == 32u && out && out_len == 32u)
        ? EVP_PKEY_new_raw_private_key_ex(ctx->libctx, "ED25519", NULL, seed, 32u) : NULL;
    size_t pub_len = 32u;
    if (pkey && EVP_PKEY_get_raw_public_key(pkey, out, &pub_len) == 1 && pub_len == 32u) rc = BA_OK;
    if (rc != BA_OK) cleanse_opt(out, out_len);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_ed25519_sign(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t msg_len, uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    int32_t rc = BA_ERR_BACKEND;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    if (!seed || seed_len != 32u || !valid_buf(msg, msg_len) || !out || out_len != 64u) goto done;
    pkey = EVP_PKEY_new_raw_private_key_ex(ctx->libctx, "ED25519", NULL, seed, 32u);
    mctx = pkey ? EVP_MD_CTX_new() : NULL;
    size_t sig_len = 64u;
    if (mctx && EVP_DigestSignInit_ex(mctx, NULL, NULL, ctx->libctx, NULL, pkey, NULL) == 1 &&
        EVP_DigestSign(mctx, out, &sig_len, nonnull_ptr(msg, msg_len), msg_len) == 1 && sig_len == 64u) {
        rc = BA_OK;
    }
done:
    if (rc != BA_OK) cleanse_opt(out, out_len);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_ed25519_verify(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len
) {
    if (!ctx || !ctx->libctx) return 0;
    ERR_clear_error();
    int32_t ok = 0;
    EVP_PKEY *pkey = (pub && pub_len == 32u && valid_buf(msg, msg_len) && sig && sig_len == 64u)
        ? EVP_PKEY_new_raw_public_key_ex(ctx->libctx, "ED25519", NULL, pub, 32u) : NULL;
    EVP_MD_CTX *mctx = pkey ? EVP_MD_CTX_new() : NULL;
    if (mctx && EVP_DigestVerifyInit_ex(mctx, NULL, NULL, ctx->libctx, NULL, pkey, NULL) == 1 &&
        EVP_DigestVerify(mctx, sig, 64u, nonnull_ptr(msg, msg_len), msg_len) == 1) {
        ok = 1;
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    finish_thread(ctx->libctx);
    return ok;
}

static int gcm_crypt(
    const EVP_CIPHER *cipher, int enc, const uint8_t *key, const uint8_t *nonce,
    const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len,
    uint8_t *out, uint8_t *tag_io
) {
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (!cctx) return 0;
    int ok = 0, step = 0, flen = 0;
    uint8_t fbuf[16] = {0};
    if ((enc ? EVP_EncryptInit_ex2(cctx, cipher, NULL, NULL, NULL) : EVP_DecryptInit_ex2(cctx, cipher, NULL, NULL, NULL)) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) goto done;
    if ((enc ? EVP_EncryptInit_ex2(cctx, NULL, key, nonce, NULL) : EVP_DecryptInit_ex2(cctx, NULL, key, nonce, NULL)) != 1) goto done;
    if (aad_len > 0 && (enc ? EVP_EncryptUpdate(cctx, NULL, &step, aad, (int)aad_len) : EVP_DecryptUpdate(cctx, NULL, &step, aad, (int)aad_len)) != 1) goto done;
    if (in_len > 0 && (enc ? EVP_EncryptUpdate(cctx, out, &step, in, (int)in_len) : EVP_DecryptUpdate(cctx, out, &step, in, (int)in_len)) != 1) goto done;
    if (!enc && EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, 16, tag_io) != 1) goto done;
    if ((enc ? EVP_EncryptFinal_ex(cctx, fbuf, &flen) : EVP_DecryptFinal_ex(cctx, fbuf, &flen)) <= 0 || flen != 0) goto done;
    if (enc && EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16, tag_io) != 1) goto done;
    ok = 1;
done:
    OPENSSL_cleanse(fbuf, sizeof(fbuf));
    EVP_CIPHER_CTX_free(cctx);
    return ok;
}

int32_t blood_auth_ossl_aes_gcm_seal(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len, const uint8_t *plain, size_t plain_len,
    uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    const EVP_CIPHER *c = (key_len == 16u) ? ctx->aes_128_gcm : (key_len == 32u) ? ctx->aes_256_gcm : NULL;
    int32_t rc = BA_ERR_BACKEND;
    if (c && key && nonce && nonce_len == 12u && valid_buf(aad, aad_len) && valid_buf(plain, plain_len) &&
        out && aad_len <= (size_t)INT_MAX && plain_len <= (size_t)INT_MAX && out_len == plain_len + 16u) {
        if (gcm_crypt(c, 1, key, nonce, nonnull_ptr(aad, aad_len), aad_len, nonnull_ptr(plain, plain_len), plain_len, out, out + plain_len)) {
            rc = BA_OK;
        }
    }
    if (rc != BA_OK) cleanse_opt(out, out_len);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_aes_gcm_open(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *key, size_t key_len, const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
    const uint8_t *tag, size_t tag_len, uint8_t *out_pt, size_t out_pt_len
) {
    if (!ctx || !ctx->libctx) return BA_ERR_BACKEND;
    ERR_clear_error();
    const EVP_CIPHER *c = (key_len == 16u) ? ctx->aes_128_gcm : (key_len == 32u) ? ctx->aes_256_gcm : NULL;
    int32_t rc = BA_ERR_BACKEND;
    if (c && key && nonce && nonce_len == 12u && valid_buf(aad, aad_len) && valid_buf(ct, ct_len) &&
        tag && tag_len == 16u && valid_buf(out_pt, out_pt_len) && out_pt_len == ct_len &&
        aad_len <= (size_t)INT_MAX && ct_len <= (size_t)INT_MAX) {
        uint8_t tcopy[16];
        memcpy(tcopy, tag, 16u);
        rc = gcm_crypt(c, 0, key, nonce, nonnull_ptr(aad, aad_len), aad_len, nonnull_ptr(ct, ct_len), ct_len, (uint8_t *)(uintptr_t)nonnull_ptr(out_pt, out_pt_len), tcopy)
            ? BA_OK : BA_ERR_AUTH_FAILED;
        OPENSSL_cleanse(tcopy, sizeof(tcopy));
    }
    if (rc != BA_OK) cleanse_opt(out_pt, out_pt_len);
    finish_thread(ctx->libctx);
    return rc;
}

int32_t blood_auth_ossl_es256_verify(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len
) {
    if (!ctx || !ctx->libctx || !pub || !valid_buf(msg, msg_len) || !sig || sig_len < 8u || sig_len > 128u) return 0;
    uint8_t sec1[65];
    if (pub_len == 65u && pub[0] == 0x04u) {
        memcpy(sec1, pub, 65u);
    } else if (pub_len == 64u) {
        sec1[0] = 0x04u;
        memcpy(sec1 + 1, pub, 64u);
    } else {
        return 0;
    }
    ERR_clear_error();
    int32_t ok = 0;
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char *der_alloc = NULL;
    if (!bld || !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, sec1, 65u)) goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    pctx = EVP_PKEY_CTX_new_from_name(ctx->libctx, "EC", NULL);
    if (!params || !pctx || EVP_PKEY_fromdata_init(pctx) != 1 || EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) goto done;
    mctx = EVP_MD_CTX_new();
    if (!mctx) goto done;
    if (sig[0] == 0x30u && EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256", ctx->libctx, NULL, pkey, NULL) == 1 &&
        EVP_DigestVerify(mctx, sig, sig_len, nonnull_ptr(msg, msg_len), msg_len) == 1) {
        ok = 1;
        goto done;
    }
    if (sig_len == 64u) {
        ERR_clear_error();
        ECDSA_SIG *esig = ECDSA_SIG_new();
        BIGNUM *r = BN_bin2bn(sig, 32, NULL);
        BIGNUM *s = BN_bin2bn(sig + 32, 32, NULL);
        if (!esig || !r || !s || ECDSA_SIG_set0(esig, r, s) != 1) {
            BN_free(r); BN_free(s); ECDSA_SIG_free(esig); goto done;
        }
        int enc = i2d_ECDSA_SIG(esig, &der_alloc);
        ECDSA_SIG_free(esig);
        if (enc > 0 && EVP_MD_CTX_reset(mctx) == 1 &&
            EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256", ctx->libctx, NULL, pkey, NULL) == 1 &&
            EVP_DigestVerify(mctx, der_alloc, (size_t)enc, nonnull_ptr(msg, msg_len), msg_len) == 1) {
            ok = 1;
        }
    }
done:
    OPENSSL_free(der_alloc);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    finish_thread(ctx->libctx);
    return ok;
}

static int32_t verify_rsa_sha256(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *n_be, size_t n_len, const uint8_t *e_be, size_t e_len,
    const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len, int is_pss
) {
    if (!ctx || !ctx->libctx || !n_be || n_len < 64u || n_len > 1024u || !e_be || e_len == 0u || e_len > 64u ||
        (e_be[e_len - 1] & 1u) == 0u || !valid_buf(msg, msg_len) || !sig || sig_len == 0u || sig_len > 1024u) {
        return 0;
    }
    ERR_clear_error();
    int32_t ok = 0;
    BIGNUM *n = BN_bin2bn(n_be, (int)n_len, NULL);
    BIGNUM *e = BN_bin2bn(e_be, (int)e_len, NULL);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *vctx = NULL;
    if (!n || !e || !bld || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e)) goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    kctx = EVP_PKEY_CTX_new_from_name(ctx->libctx, "RSA", NULL);
    if (!params || !kctx || EVP_PKEY_fromdata_init(kctx) != 1 || EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) goto done;
    mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestVerifyInit_ex(mctx, &vctx, "SHA256", ctx->libctx, NULL, pkey, NULL) != 1) goto done;
    if (is_pss) {
        if (EVP_PKEY_CTX_set_rsa_padding(vctx, RSA_PKCS1_PSS_PADDING) != 1 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(vctx, RSA_PSS_SALTLEN_DIGEST) != 1) goto done;
    } else {
        if (EVP_PKEY_CTX_set_rsa_padding(vctx, RSA_PKCS1_PADDING) != 1) goto done;
    }
    if (EVP_DigestVerify(mctx, sig, sig_len, nonnull_ptr(msg, msg_len), msg_len) == 1) ok = 1;
done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(e);
    BN_free(n);
    finish_thread(ctx->libctx);
    return ok;
}

int32_t blood_auth_ossl_rs256_verify(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len,
    const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len
) {
    return verify_rsa_sha256(ctx, n, n_len, e, e_len, msg, msg_len, sig, sig_len, 0);
}

int32_t blood_auth_ossl_ps256_verify(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *n, size_t n_len, const uint8_t *e, size_t e_len,
    const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len
) {
    return verify_rsa_sha256(ctx, n, n_len, e, e_len, msg, msg_len, sig, sig_len, 1);
}

static int no_pem_passphrase_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)u;
    return 0;
}

int32_t blood_auth_ossl_es256_sign_pkcs8(
    const blood_auth_ossl_ctx *ctx,
    const uint8_t *pem, size_t pem_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len
) {
    if (!ctx || !ctx->libctx) { cleanse_opt(out, out_len); return BA_ERR_BACKEND; }
    ERR_clear_error();
    int32_t rc = BA_ERR_BACKEND;
    BIO *bio = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    ECDSA_SIG *esig = NULL;
    uint8_t der_sig[128] = {0};

    if (!pem || pem_len == 0u || pem_len > (size_t)INT_MAX || !valid_buf(msg, msg_len) || !out || out_len != 64u) {
        goto done;
    }
    bio = BIO_new_mem_buf(pem, (int)pem_len);
    if (!bio) goto done;
    pkey = PEM_read_bio_PrivateKey_ex(bio, NULL, no_pem_passphrase_cb, NULL, ctx->libctx, NULL);
    if (!pkey || EVP_PKEY_is_a(pkey, "EC") != 1) goto done;

    char group_name[64] = {0};
    size_t group_len = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, group_name, sizeof(group_name), &group_len) != 1 ||
        (strcmp(group_name, "prime256v1") != 0 && strcmp(group_name, "secp256r1") != 0 && strcmp(group_name, "P-256") != 0)) {
        goto done;
    }

    mctx = EVP_MD_CTX_new();
    size_t der_len = sizeof(der_sig);
    if (!mctx ||
        EVP_DigestSignInit_ex(mctx, NULL, "SHA256", ctx->libctx, NULL, pkey, NULL) != 1 ||
        EVP_DigestSign(mctx, der_sig, &der_len, nonnull_ptr(msg, msg_len), msg_len) != 1 ||
        der_len == 0u || der_len > sizeof(der_sig)) {
        goto done;
    }

    const unsigned char *p = der_sig;
    esig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
    if (!esig || p != der_sig + der_len) goto done;
    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(esig, &r, &s);
    if (!r || !s || BN_num_bytes(r) > 32 || BN_num_bytes(s) > 32) goto done;
    if (BN_bn2binpad(r, out, 32) == 32 && BN_bn2binpad(s, out + 32, 32) == 32) {
        rc = BA_OK;
    }

done:
    OPENSSL_cleanse(der_sig, sizeof(der_sig));
    if (rc != BA_OK) cleanse_opt(out, out_len);
    ECDSA_SIG_free(esig);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    BIO_free(bio);
    finish_thread(ctx->libctx);
    return rc;
}
