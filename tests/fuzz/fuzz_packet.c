// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Received bytes through the version exchange and the packet layer.
 * The first byte picks a mode and the second a chunk size to feed in:
 *
 *   0  the version exchange, and what follows it as strict packets
 *   1  plain packets under the strict KEX rules
 *   2  plain packets after the initial key exchange
 *   3  raw bytes under AES-GCM keys
 *   4  raw bytes under ChaCha20-Poly1305 keys
 *   5  payloads sealed by our sender, one bit then flipped
 *
 * Whatever comes out must be well formed, errors must stay, and in
 * mode 5 a flipped bit must stop the stream before a changed payload
 * comes out.
 */

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "crypto/crypto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static struct crypto_aead *fixed_aead(enum crypto_aead_alg alg)
{
	uint8_t key[CRYPTO_AEAD_KEY_MAX] = { 1 };
	uint8_t iv[CRYPTO_AEAD_IV_MAX] = { 2 };
	struct crypto_aead *a;

	assert(crypto_aead_new(&a, alg, key, crypto_aead_key_len(alg), iv,
			       crypto_aead_iv_len(alg)) == 0);

	return a;
}

static void after_kex(struct packet *p)
{
	p->recv_kex_done = true;
	p->send_kex_done = true;
}

/* Take every payload that is in; the error, or -EAGAIN. */
static int drain(struct packet *p)
{
	const uint8_t *pl;
	size_t len;
	int ret;

	while ((ret = packet_next(p, &pl, &len)) == 0)
		assert(len >= 1 && len <= PACKET_LEN_MAX);

	if (ret != -EAGAIN) {
		/* It stays. */
		assert(packet_next(p, &pl, &len) == ret);
		assert(packet_feed(p, (const uint8_t *)"", 0) == ret);
	}

	return ret;
}

/* Feed @data in chunks of @chunk, taking packets as they come. */
static void feed_packets(struct packet *p, const uint8_t *data, size_t size,
			 size_t chunk)
{
	while (size) {
		size_t n = size < chunk ? size : chunk;

		if (n > packet_room(p))
			n = packet_room(p);

		assert(n);

		if (packet_feed(p, data, n))
			return;

		data += n;
		size -= n;

		if (drain(p) != -EAGAIN)
			return;
	}
}

static void fuzz_version(const uint8_t *data, size_t size, size_t chunk)
{
	size_t used = 0, n;
	int ret = -EAGAIN;
	struct version v;
	struct packet p;

	version_init(&v);

	while (used < size && ret == -EAGAIN) {
		n = size - used < chunk ? size - used : chunk;
		ret = version_feed(&v, data + used, n, &n);
		used += n;
	}

	if (ret)
		return;

	assert(strlen(v.peer) <= VERSION_LINE_MAX);
	assert(!strncmp(v.peer, "SSH-", 4));

	packet_init(&p);
	feed_packets(&p, data + used, size - used, chunk);
	packet_free(&p);
}

/* Payloads from @data, each a length byte and that many bytes. */
static void fuzz_sealed(const uint8_t *data, size_t size, size_t chunk)
{
	size_t olen[64], n = 0, got = 0, len, pl_len, flip;
	const uint8_t *out, *pl, *orig[64];
	bool disconnect = false;
	struct packet a, b;
	int ret;

	if (size < 2)
		return;

	flip = (size_t)data[0] << 8 | data[1];
	data += 2;
	size -= 2;

	packet_init(&a);
	packet_init(&b);
	after_kex(&a);
	after_kex(&b);

	/* Nothing is held: it cannot fail. */
	if (packet_set_send_key(&a, fixed_aead(flip & 1 ? CRYPTO_AES256_GCM :
					       CRYPTO_CHACHA20_POLY1305)))
		abort();

	packet_set_recv_key(&b, fixed_aead(flip & 1 ? CRYPTO_AES256_GCM :
					   CRYPTO_CHACHA20_POLY1305));

	while (size && n < 64) {
		len = 1 + data[0] % (size < 255 ? size : 255);
		if (len > size)
			len = size;

		orig[n] = data;
		olen[n] = len;
		assert(packet_send(&a, data, len) == 0);

		/* A sender past every rule: a KEXINIT holds nothing back. */
		a.holding = false;
		n++;

		/* Nothing is taken after it. */
		disconnect = data[0] == SSH_MSG_DISCONNECT;
		if (disconnect)
			break;

		data += len;
		size -= len;
	}

	packet_out(&a, &out, &len);
	flip >>= 1;
	if (flip / 8 < len)
		((uint8_t *)out)[flip / 8] ^= 1 << flip % 8;

	ret = 0;
	for (size_t off = 0; off < len && !ret; off += chunk) {
		size_t m = len - off < chunk ? len - off : chunk;

		ret = packet_feed(&b, out + off, m);
		while (!ret && (ret = packet_next(&b, &pl, &pl_len)) == 0) {
			assert(got < n);
			assert(pl_len == olen[got] &&
			       !memcmp(pl, orig[got], olen[got]));
			got++;
		}

		if (ret == -EAGAIN)
			ret = 0;
	}

	/*
	 * A flip ends the stream, or leaves it waiting for more when a
	 * ChaCha20 length decrypts to something else.
	 */
	if (flip / 8 < len)
		assert(got < n);
	else
		assert(ret == (disconnect ? -ECONNRESET : 0) && got == n);

	packet_free(&a);
	packet_free(&b);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool ready;
	struct packet p;
	size_t chunk;
	uint8_t mode;

	if (!ready) {
		assert(crypto_init() == 0);
		ready = true;
	}

	if (size < 2)
		return 0;

	mode = data[0] % 6;
	chunk = 1 + data[1];
	data += 2;
	size -= 2;

	switch (mode) {
	case 0:
		fuzz_version(data, size, chunk);
		return 0;
	case 5:
		fuzz_sealed(data, size, chunk);
		return 0;
	}

	packet_init(&p);

	if (mode >= 2)
		after_kex(&p);

	if (mode == 3)
		packet_set_recv_key(&p, fixed_aead(CRYPTO_AES256_GCM));

	if (mode == 4)
		packet_set_recv_key(&p, fixed_aead(CRYPTO_CHACHA20_POLY1305));

	feed_packets(&p, data, size, chunk);
	packet_free(&p);

	return 0;
}
