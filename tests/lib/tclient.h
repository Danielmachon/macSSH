/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TESTS_TCLIENT_H
#define MACSSH_TESTS_TCLIENT_H

/*
 * A client connection for tests, until the session code exists: a
 * transport, the version exchange, the packet layer and the key
 * exchange, run in a simple blocking loop.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/kex.h"
#include "core/packet.h"
#include "core/version.h"
#include "transport/transport.h"

struct tclient {
	struct transport *t;
	struct version v;
	struct packet p;
	struct kex k;
	/* What the host key callback was offered, and its answer. */
	uint8_t host_pub[CRYPTO_SIG_PUB_LEN];
	unsigned int host_key_calls;
	int host_key_ret;
};

/*
 * Run @command behind the command transport, send our identification
 * line and, with @kex, our first KEXINIT.
 */
int tclient_start(struct tclient *c, const char *command, bool kex);
void tclient_stop(struct tclient *c);

/*
 * The next message that is not the key exchange's, waiting at most
 * @timeout_ms. Returns 0, an error from a layer or the transport,
 * -ECONNRESET if the stream ended, or -ETIMEDOUT.
 */
int tclient_next(struct tclient *c, const uint8_t **payload, size_t *len,
		 int timeout_ms);

/*
 * Run until @n key exchanges are done: -EPROTO if another message
 * comes first.
 */
int tclient_keyed(struct tclient *c, unsigned int n, int timeout_ms);

/* Queue a message; it goes out in the next run. */
int tclient_send(struct tclient *c, const void *payload, size_t len);

#endif
