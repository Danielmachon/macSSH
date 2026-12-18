/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CRYPTO_CRYPTO_H
#define MACSSH_CRYPTO_CRYPTO_H

/*
 * The crypto API. Everything outside src/crypto uses this header and
 * never includes OpenSSL headers.
 *
 * Functions return 0 or a negative errno value: -EINVAL for arguments
 * the caller got wrong, -EBADMSG for peer data that is malformed or
 * fails to verify, -ENOMEM, and -EIO for any other library failure.
 * Output that is not complete when a function fails is wiped.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Check the OpenSSL version at run time and set up a library context
 * of our own with only the default provider; configuration files are
 * not read. Must succeed before any other crypto_ call. Returns
 * -ENOTSUP if OpenSSL is older than 3.5 or lacks an algorithm we use.
 * Every crypto object must be freed before crypto_exit().
 */
int crypto_init(void);
void crypto_exit(void);

/* Fill @p with @n random bytes from the OpenSSL DRBG. */
int crypto_random(void *p, size_t n);

/* Compare in constant time; true if the @n bytes are equal. */
bool crypto_memeq(const void *a, const void *b, size_t n);

#endif
