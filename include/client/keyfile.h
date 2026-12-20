/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_KEYFILE_H
#define MACSSH_CLIENT_KEYFILE_H

/*
 * Private key files as OpenSSH writes them (PROTOCOL.key): base64 of
 * "openssh-key-v1", the cipher and KDF that protect the keys, the
 * public keys, and the private part. macSSH reads one unprotected
 * ssh-mldsa44-ed25519 key; a key with a passphrase is for ssh-agent.
 */

#include <stddef.h>
#include <stdint.h>

#include "crypto/crypto.h"

/* OpenSSH reads no larger file either. */
#define KEYFILE_SIZE_MAX	(1024 * 1024)
/* Longer comments are cut. */
#define KEYFILE_COMMENT_MAX	1024

struct keyfile {
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	/* The ML-DSA and Ed25519 seeds, as crypto_sig_key_new() takes. */
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	char comment[KEYFILE_COMMENT_MAX + 1];
};

/*
 * Take the key from the @len bytes of @text: 0, -EKEYREJECTED if it is
 * protected by a passphrase, -ENOKEY if it is of another type, or
 * -EBADMSG if the file is malformed or its public and private parts
 * do not belong together. On error @k holds nothing.
 */
int keyfile_parse(const char *text, size_t len, struct keyfile *k);

/*
 * Read the key file @path. As OpenSSH, one of ours that others may
 * read or write is refused, -EPERM; one larger than KEYFILE_SIZE_MAX
 * is -EFBIG.
 */
int keyfile_read(const char *path, struct keyfile *k);

void keyfile_wipe(struct keyfile *k);

#endif
