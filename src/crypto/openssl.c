// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include "crypto/crypto.h"
#include "internal.h"
#include "util/mem.h"

/* OPENSSL_VERSION_NUMBER of 3.5.0, the first with ML-KEM and ML-DSA. */
#define OPENSSL_MIN	0x30500000UL

#if OPENSSL_VERSION_NUMBER < OPENSSL_MIN
#error "OpenSSL 3.5 or newer is required"
#endif

/* Key types the default provider must offer. */
static const char *const key_types[] = {
	"ML-KEM-768",
	"X25519",
	"ML-DSA-44",
	"ED25519",
};

/* Process-wide library state, not session state. */
static struct ossl_lib_ctx_st *libctx;
static OSSL_PROVIDER *provider;
static EVP_MD *md_sha256;
static EVP_MD *md_sha512;
static EVP_CIPHER *cipher_gcm;
static EVP_CIPHER *cipher_chacha;
static EVP_MAC *mac_poly1305;
static EVP_MAC *mac_hmac;

struct ossl_lib_ctx_st *crypto_libctx(void)
{
	return libctx;
}

const EVP_MD *crypto_md(enum crypto_hash_alg alg)
{
	switch (alg) {
	case CRYPTO_SHA256:
		return md_sha256;
	case CRYPTO_SHA512:
		return md_sha512;
	}

	return NULL;
}

const EVP_CIPHER *crypto_cipher(enum crypto_aead_alg alg)
{
	switch (alg) {
	case CRYPTO_AES256_GCM:
		return cipher_gcm;
	case CRYPTO_CHACHA20_POLY1305:
		return cipher_chacha;
	}

	return NULL;
}

EVP_MAC *crypto_poly1305(void)
{
	return mac_poly1305;
}

EVP_MAC *crypto_hmac(void)
{
	return mac_hmac;
}

bool crypto_version_ok(unsigned long v)
{
	return v >= OPENSSL_MIN;
}

static bool have_key_types(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(key_types); i++) {
		EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(libctx, key_types[i], NULL);

		if (!km)
			return false;

		EVP_KEYMGMT_free(km);
	}

	return true;
}

static bool have_sha1(void)
{
	EVP_MD *md = EVP_MD_fetch(libctx, "SHA1", NULL);
	bool ok = md;

	EVP_MD_free(md);

	return ok;
}

int crypto_init(void)
{
	if (libctx)
		return 0;

	if (!crypto_version_ok(OpenSSL_version_num()))
		return -ENOTSUP;

	if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL))
		return -EIO;

	libctx = OSSL_LIB_CTX_new();
	if (!libctx)
		return -ENOMEM;

	provider = OSSL_PROVIDER_load(libctx, "default");
	if (!provider)
		goto fail;

	md_sha256 = EVP_MD_fetch(libctx, "SHA2-256", NULL);
	md_sha512 = EVP_MD_fetch(libctx, "SHA2-512", NULL);
	if (!md_sha256 || !md_sha512 || !have_key_types())
		goto fail;

	cipher_gcm = EVP_CIPHER_fetch(libctx, "AES-256-GCM", NULL);
	cipher_chacha = EVP_CIPHER_fetch(libctx, "ChaCha20", NULL);
	mac_poly1305 = EVP_MAC_fetch(libctx, "POLY1305", NULL);
	if (!cipher_gcm || !cipher_chacha || !mac_poly1305)
		goto fail;

	/* SHA-1 is fetched by name when an HMAC is keyed. */
	mac_hmac = EVP_MAC_fetch(libctx, "HMAC", NULL);
	if (!mac_hmac || !have_sha1())
		goto fail;

	if (crypto_selftest_all()) {
		crypto_exit();
		return -EDOM;
	}

	return 0;

fail:
	crypto_exit();

	return -ENOTSUP;
}

void crypto_exit(void)
{
	EVP_MAC_free(mac_hmac);
	mac_hmac = NULL;
	EVP_MAC_free(mac_poly1305);
	mac_poly1305 = NULL;
	EVP_CIPHER_free(cipher_chacha);
	cipher_chacha = NULL;
	EVP_CIPHER_free(cipher_gcm);
	cipher_gcm = NULL;
	EVP_MD_free(md_sha512);
	md_sha512 = NULL;
	EVP_MD_free(md_sha256);
	md_sha256 = NULL;

	if (provider)
		OSSL_PROVIDER_unload(provider);

	provider = NULL;
	OSSL_LIB_CTX_free(libctx);
	libctx = NULL;
}

const char *crypto_version(void)
{
	return OpenSSL_version(OPENSSL_VERSION);
}

int crypto_random(void *p, size_t n)
{
	if (!n)
		return 0;

	if (RAND_bytes_ex(libctx, p, n, 0) != 1) {
		OPENSSL_cleanse(p, n);
		return -EIO;
	}

	return 0;
}

bool crypto_memeq(const void *a, const void *b, size_t n)
{
	return CRYPTO_memcmp(a, b, n) == 0;
}
