/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_AGENT_H
#define MACSSH_CLIENT_AGENT_H

/*
 * The client side of ssh-agent (draft-miller-ssh-agent): the keys it
 * holds, and signatures made with them, over its Unix socket. Only
 * ssh-mldsa44-ed25519 keys are taken; others are passed over. Calls
 * block until the agent answers, as OpenSSH's do: an agent may ask its
 * user to confirm a signature.
 */

#include <stddef.h>
#include <stdint.h>

#include "crypto/crypto.h"

/* OpenSSH's limits on what an agent may answer. */
#define AGENT_REPLY_MAX		(256 * 1024)
#define AGENT_KEYS_MAX		2048
/* Longer comments are cut. */
#define AGENT_COMMENT_MAX	256

struct agent {
	int fd;
};

struct agent_key {
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	char comment[AGENT_COMMENT_MAX + 1];
};

/* Connect to the agent at @path. */
int agent_open(struct agent *a, const char *path);

/*
 * The agent's ML-DSA keys, at most @max of them, into @keys; their
 * number in *@n. -EBADMSG if the answer is malformed, -EPERM if the
 * agent refuses.
 */
int agent_keys(struct agent *a, struct agent_key *keys, size_t max,
	       size_t *n);

/*
 * The agent's signature with the key @pub over the @len bytes of
 * @data, checked to be one of ours in form: -EPERM if the agent
 * refuses, -EBADMSG if its answer is malformed.
 */
int agent_sign(struct agent *a, const uint8_t pub[CRYPTO_SIG_PUB_LEN],
	       const void *data, size_t len, uint8_t sig[CRYPTO_SIG_LEN]);

void agent_close(struct agent *a);

#endif
