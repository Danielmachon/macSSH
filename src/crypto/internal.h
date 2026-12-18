/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CRYPTO_INTERNAL_H
#define MACSSH_CRYPTO_INTERNAL_H

/* Shared by the OpenSSL backend files only. */

#include <stdbool.h>

#include <openssl/types.h>

/* Every fetch and every key operation uses this context. */
struct ossl_lib_ctx_st *crypto_libctx(void);

/* True if the OpenSSL_version_num() value @v is 3.5.0 or newer. */
bool crypto_version_ok(unsigned long v);

#endif
