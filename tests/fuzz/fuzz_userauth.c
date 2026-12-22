// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * User authentication fed a run of server messages, each a length
 * byte and that many bytes, after it has asked for the service. When
 * it asks for a key it gets one, and signing gives a fixed signature.
 * Nothing may crash or leak, and an error must stay.
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "core/userauth.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int sign(void *arg, const uint8_t *pub, const uint8_t *data,
		size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	memset(sig, 0x5a, CRYPTO_SIG_LEN);

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const uint8_t pub[CRYPTO_SIG_PUB_LEN] = { 1 };
	static struct kex k;
	struct userauth ua;
	struct packet p;
	int ret = 0;

	memset(&k, 0, sizeof(k));
	k.ext_sig_alg = true;
	packet_init(&p);
	p.send_kex_done = true;
	p.recv_kex_done = true;
	assert(userauth_setup(&ua, &p, &k, "u", sign, NULL) == 0);
	assert(userauth_start(&ua) == 0);

	while (size) {
		size_t n = data[0] < size - 1 ? data[0] : size - 1;
		uint8_t *msg = malloc(n ? n : 1);

		assert(msg);
		memcpy(msg, data + 1, n);
		ret = n ? userauth_recv(&ua, msg, n) : ret;
		free(msg);
		data += n + 1;
		size -= n + 1;

		if (ret == USERAUTH_NEXT_KEY)
			ret = userauth_try(&ua, pub);

		if (ret < 0) {
			assert(userauth_recv(&ua, (const uint8_t *)"\x34", 1) ==
			       ret);
			break;
		}

		/* Keep the output from filling: drop what was sent. */
		{
			const uint8_t *out;
			size_t len;

			packet_out(&p, &out, &len);
			assert(packet_out_done(&p, len) == 0);
		}
	}

	packet_free(&p);

	return 0;
}
