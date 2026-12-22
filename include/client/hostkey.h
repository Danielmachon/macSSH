/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_HOSTKEY_H
#define MACSSH_CLIENT_HOSTKEY_H

/*
 * A host key as people and files see it. The blob is string
 * "ssh-mldsa44-ed25519" and string pub, base64 in known_hosts. The
 * fingerprint is "SHA256:" and the unpadded base64 of the blob's
 * SHA-256 digest, as ssh-keygen -l shows it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/kex.h"
#include "crypto/crypto.h"
#include "util/base64.h"
#include "util/buf.h"

/* A string is a uint32 length and its bytes. */
#define HOSTKEY_BLOB_LEN \
	(BUF_U32_LEN + sizeof(KEX_HOST_KEY_ALG) - 1 + BUF_U32_LEN + \
	 CRYPTO_SIG_PUB_LEN)
/* With the NUL. */
#define HOSTKEY_BASE64_SIZE	BASE64_SIZE(HOSTKEY_BLOB_LEN)
#define HOSTKEY_FP_PREFIX	"SHA256:"
#define HOSTKEY_FP_SIZE		(sizeof(HOSTKEY_FP_PREFIX) - 1 + \
				 BASE64_BARE_SIZE(CRYPTO_SHA256_LEN))

void hostkey_blob(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		  uint8_t blob[HOSTKEY_BLOB_LEN]);
int hostkey_fingerprint(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
			char fp[HOSTKEY_FP_SIZE]);
int hostkey_base64(const uint8_t pub[CRYPTO_SIG_PUB_LEN],
		   char out[HOSTKEY_BASE64_SIZE]);

/* Whether @s is a fingerprint, as hostkey_fingerprint() writes them. */
bool hostkey_is_fingerprint(const char *s);

/*
 * The public key from the @len characters of base64 at @s: -EBADMSG
 * unless they are an ssh-mldsa44-ed25519 blob.
 */
int hostkey_from_base64(const char *s, size_t len,
			uint8_t pub[CRYPTO_SIG_PUB_LEN]);

#endif
