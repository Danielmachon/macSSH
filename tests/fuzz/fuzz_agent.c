// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The agent's answers, read from a socket: the first byte says whether
 * they answer a request for keys or one to sign; the rest is what the
 * agent sends. Nothing may crash or leak, and no more keys may be
 * taken than there is room for.
 */

#include <assert.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "client/agent.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define KEYS_MAX	4
/* Less than a socket's buffer, so that writing it all cannot block. */
#define INPUT_MAX	(64 * 1024)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const uint8_t pub[CRYPTO_SIG_PUB_LEN] = { 1 };
	struct agent_key keys[KEYS_MAX];
	uint8_t sig[CRYPTO_SIG_LEN];
	struct agent a;
	int sv[2], err;
	size_t n = 0;

	if (!size || size > INPUT_MAX)
		return 0;

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

	/* The request goes unread into the other end's buffer. */
	assert(write(sv[1], data + 1, size - 1) == (ssize_t)(size - 1));
	assert(shutdown(sv[1], SHUT_WR) == 0);
	a.fd = sv[0];

	if (data[0] & 1) {
		err = agent_sign(&a, pub, "data", strlen("data"), sig);
	} else {
		err = agent_keys(&a, keys, KEYS_MAX, &n);
		assert(err || n <= KEYS_MAX);
	}

	agent_close(&a);
	close(sv[1]);

	return 0;
}
