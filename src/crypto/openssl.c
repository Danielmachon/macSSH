// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include "crypto/crypto.h"
#include "internal.h"

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or newer is required"
#endif

/* Process-wide library state, not session state. */
static struct ossl_lib_ctx_st *libctx;
static OSSL_PROVIDER *provider;

struct ossl_lib_ctx_st *crypto_libctx(void)
{
	return libctx;
}

bool crypto_version_ok(unsigned long v)
{
	return v >= 0x30500000UL;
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
	if (!provider) {
		crypto_exit();
		return -ENOTSUP;
	}

	return 0;
}

void crypto_exit(void)
{
	if (provider)
		OSSL_PROVIDER_unload(provider);
	provider = NULL;
	OSSL_LIB_CTX_free(libctx);
	libctx = NULL;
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
