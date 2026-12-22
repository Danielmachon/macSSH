// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A proxy's answers, of the kind the first byte picks, in pieces of the
 * size it says too. A connection that opens must have what follows the
 * answers whole, and one that fails must say why.
 */

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "transport/proxy.h"
#include "util/mem.h"

#define PIECE_BITS	2
#define ANSWERS_MAX	65536

static const struct proxy_opts kinds[] = {
	{ PROXY_SOCKS4, NULL, NULL },
	{ PROXY_SOCKS5, NULL, NULL },
	{ PROXY_SOCKS5, "me", "pw" },
	{ PROXY_HTTP, NULL, NULL },
};

/* What is left to read must be the end of the @size bytes at @data. */
static void check_rest(struct transport *t, const uint8_t *data, size_t size)
{
	uint8_t *rest = malloc(size + 1);
	size_t len = 0;
	ssize_t n;

	assert(rest);

	do {
		n = transport_read(t, rest + len, size + 1 - len);
		len += n > 0 ? n : 0;
	} while (n > 0);

	assert(n == -EAGAIN && len < size);
	assert(!memcmp(rest, data + size - len, len));
	free(rest);
}

static void answers(const struct proxy_opts *o, size_t piece,
		    const uint8_t *data, size_t size)
{
	struct transport_memory_opts mo = { ANSWERS_MAX, piece, 0 };
	struct transport *us, *proxy, *t;
	size_t sent = 0;
	int err;

	assert(!transport_memory_pair(&us, &proxy, &mo));
	assert(!transport_connect(proxy));
	assert(!transport_proxy_new(&t, us, o, "h", 22));
	err = transport_connect(t);
	assert(!err);

	while (sent < size) {
		ssize_t n = transport_write(proxy, data + sent, size - sent);

		assert(n > 0);
		sent += n;
	}

	if (size)
		err = transport_process(t, NULL, 0);

	assert(err != -EAGAIN);
	assert(!err == !transport_why(t)[0]);

	if (!err && transport_state(t) == TRANSPORT_OPEN)
		check_rest(t, data, size);
	else
		assert(transport_state(t) == (err ? TRANSPORT_FAILED :
					      TRANSPORT_CONNECTING));

	transport_close(t);
	transport_close(proxy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size && size <= ANSWERS_MAX)
		answers(&kinds[*data % ARRAY_SIZE(kinds)], *data >> PIECE_BITS,
			data + 1, size - 1);

	return 0;
}
