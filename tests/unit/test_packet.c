// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* Also big enough to overfill the receive buffer. */
static uint8_t payload[4 + PACKET_LEN_MAX + CRYPTO_AEAD_TAG_LEN + 1];

/* A payload of @n bytes, a message any phase after the initial KEX allows. */
static void fill(uint8_t *p, size_t n, unsigned int seed)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(i * 131 + seed);

	if (n)
		p[0] = SSH_MSG_CHANNEL_DATA;
}

/* A packet layer past the initial key exchange, for most tests here. */
static void after_kex_init(struct packet *p)
{
	packet_init(p);
	p->recv_kex_done = true;
	p->send_kex_done = true;
}

/*
 * Move what @from has to send into @to, @chunk bytes at a time, until
 * all is moved or @to has no more room.
 */
static void carry(struct packet *from, struct packet *to, size_t chunk)
{
	const uint8_t *data;
	size_t len, n;

	packet_out(from, &data, &len);
	while (len && packet_room(to)) {
		n = len < chunk ? len : chunk;
		if (n > packet_room(to))
			n = packet_room(to);

		CHECK_EQ(packet_feed(to, data, n), 0);
		CHECK_EQ(packet_out_done(from, n), 0);
		packet_out(from, &data, &len);
	}
}

/* Put a raw packet of @len bytes at @raw into a fresh @p. */
static int raw_next(struct packet *p, const uint8_t *raw, size_t len)
{
	const uint8_t *pl;
	size_t pl_len;

	after_kex_init(p);
	CHECK_EQ(packet_feed(p, raw, len), 0);

	return packet_next(p, &pl, &pl_len);
}

/* A packet as sent: aligned, padded at least 4 bytes, random padding. */
TEST(format)
{
	const uint8_t *data;
	uint8_t pad1[16];
	struct packet p;
	size_t len;

	after_kex_init(&p);

	for (size_t n = 1; n <= 64; n++) {
		uint32_t plen;

		fill(payload, n, n);
		CHECK_EQ(packet_send(&p, payload, n), 0);
		packet_out(&p, &data, &len);
		plen = (uint32_t)data[0] << 24 | data[1] << 16 |
		       data[2] << 8 | data[3];
		CHECK_EQ(len, 4 + plen);
		CHECK_EQ(len % 8, 0);
		CHECK(data[4] >= 4 && data[4] < 4 + 8);
		CHECK_EQ(plen, 1 + n + data[4]);
		CHECK_MEM(data + 5, payload, n);
		CHECK_EQ(packet_out_done(&p, len), 0);
		CHECK_EQ(p.send_seq, n);
	}

	/* The same payload twice: the padding differs. */
	CHECK_EQ(packet_send(&p, payload, 3), 0);
	packet_out(&p, &data, &len);
	CHECK_EQ(len, 16);
	memcpy(pad1, data + 8, 8);
	CHECK_EQ(packet_out_done(&p, len), 0);
	CHECK_EQ(packet_send(&p, payload, 3), 0);
	packet_out(&p, &data, &len);
	CHECK(memcmp(pad1, data + 8, 8));

	CHECK_EQ(packet_out_done(&p, len + 1), -EINVAL);
	CHECK_EQ(packet_send(&p, payload, 0), -EINVAL);
	CHECK_EQ(packet_send(&p, payload, PACKET_PAYLOAD_MAX + 1), -EINVAL);
	CHECK_EQ(p.err, 0);
	packet_free(&p);
}

/* Payloads of every kind of size, carried in chunks of every size. */
TEST(round_trip)
{
	static const size_t chunks[] = { 1, 3, 8, 4096, PACKET_OUT_MAX };
	static const size_t sizes[] = {
		1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 255, 256, 1000, 32768,
		PACKET_PAYLOAD_MAX,
	};

	for (size_t c = 0; c < ARRAY_SIZE(chunks); c++) {
		size_t len, sent = 0, got = 0, rounds = 0;
		struct packet a, b;
		const uint8_t *pl;

		after_kex_init(&a);
		after_kex_init(&b);

		/* Bounded, so that a bug fails rather than hangs. */
		while (got < ARRAY_SIZE(sizes) && rounds++ < 1000) {
			/* Several packets in flight at once. */
			while (sent < ARRAY_SIZE(sizes) && sent < got + 3) {
				fill(payload, sizes[sent], sent);
				CHECK_EQ(packet_send(&a, payload, sizes[sent]),
					 0);
				sent++;
			}

			carry(&a, &b, chunks[c]);
			while (packet_next(&b, &pl, &len) == 0) {
				fill(payload, sizes[got], got);
				CHECK_EQ(len, sizes[got]);
				CHECK_MEM(pl, payload, len);
				got++;
				CHECK_EQ(b.recv_seq, got);
			}

			CHECK_EQ(b.err, 0);

			if (b.err)
				break;
		}

		CHECK_EQ(got, ARRAY_SIZE(sizes));
		CHECK_EQ(packet_next(&b, &pl, &len), -EAGAIN);
		CHECK_EQ(a.send_seq, ARRAY_SIZE(sizes));
		packet_free(&a);
		packet_free(&b);
	}
}

static void put_be32(uint8_t *b, uint32_t v)
{
	b[0] = v >> 24;
	b[1] = v >> 16;
	b[2] = v >> 8;
	b[3] = v;
}

TEST(malformed)
{
	static uint8_t raw[4 + PACKET_LEN_MAX];
	const uint8_t *pl;
	struct packet p;
	size_t len;

	/* The smallest packet: one byte of payload, padding to 16. */
	memset(raw, 0, 16);
	put_be32(raw, 12);
	raw[4] = 10;
	CHECK_EQ(raw_next(&p, raw, 16), 0);
	packet_free(&p);

	/* The largest that is a multiple of 8. */
	memset(raw, 0, sizeof(raw));
	put_be32(raw, PACKET_LEN_MAX - 4);
	raw[4] = 4;
	CHECK_EQ(raw_next(&p, raw, PACKET_LEN_MAX), 0);
	packet_free(&p);

	/* Too long: refused from the length alone. */
	put_be32(raw, PACKET_LEN_MAX + 4);
	CHECK_EQ(raw_next(&p, raw, 4), -EMSGSIZE);
	packet_free(&p);
	put_be32(raw, 0xfffffffc);
	CHECK_EQ(raw_next(&p, raw, 4), -EMSGSIZE);
	packet_free(&p);

	/* Not a multiple of 8, or too short for any padding. */
	put_be32(raw, 13);
	CHECK_EQ(raw_next(&p, raw, 4), -EBADMSG);
	packet_free(&p);
	put_be32(raw, 4);
	CHECK_EQ(raw_next(&p, raw, 4), -EBADMSG);
	packet_free(&p);
	put_be32(raw, 0);
	CHECK_EQ(raw_next(&p, raw, 4), -EBADMSG);
	packet_free(&p);

	/* Padding under 4 bytes, or leaving no payload. */
	put_be32(raw, 12);
	raw[4] = 3;
	CHECK_EQ(raw_next(&p, raw, 16), -EBADMSG);
	packet_free(&p);
	raw[4] = 11;
	CHECK_EQ(raw_next(&p, raw, 16), -EBADMSG);
	packet_free(&p);
	raw[4] = 255;
	CHECK_EQ(raw_next(&p, raw, 16), -EBADMSG);
	packet_free(&p);

	/* An error stays, for receiving and sending. */
	raw[4] = 3;
	CHECK_EQ(raw_next(&p, raw, 16), -EBADMSG);
	CHECK_EQ(packet_next(&p, &pl, &len), -EBADMSG);
	CHECK_EQ(packet_feed(&p, raw, 1), -EBADMSG);
	CHECK_EQ(packet_send(&p, payload, 1), -EBADMSG);
	packet_free(&p);
}

/*
 * Bytes stay where they are until as many have been taken as remain,
 * so that a flood of small packets costs linear time.
 */
TEST(no_move)
{
	const uint8_t *pl[3], *data, *base;
	uint8_t raw[48] = { 0 };
	struct packet p;
	size_t len;

	after_kex_init(&p);

	for (size_t i = 0; i < 3; i++) {
		put_be32(raw + 16 * i, 12);
		raw[16 * i + 4] = 10;
		raw[16 * i + 5] = 100 + i;
	}

	CHECK_EQ(packet_feed(&p, raw, sizeof(raw)), 0);

	for (size_t i = 0; i < 3; i++) {
		CHECK_EQ(packet_next(&p, &pl[i], &len), 0);
		CHECK_EQ(pl[i][0], 100 + i);
	}

	/* 16 taken, 32 left: no move. 32 taken, 16 left: moved down. */
	CHECK(pl[1] == pl[0] + 16);
	CHECK(pl[2] == pl[0]);
	CHECK_EQ(packet_next(&p, &pl[0], &len), -EAGAIN);
	CHECK_EQ(p.in.len, 0);
	packet_free(&p);

	after_kex_init(&p);

	for (size_t i = 0; i < 3; i++)
		CHECK_EQ(packet_send(&p, raw + 5, 3), 0);

	packet_out(&p, &base, &len);
	CHECK_EQ(len, 48);
	CHECK_EQ(packet_out_done(&p, 16), 0);
	packet_out(&p, &data, &len);
	CHECK(data == base + 16 && len == 32);
	CHECK_EQ(packet_out_done(&p, 16), 0);
	packet_out(&p, &data, &len);
	CHECK(data == base && len == 16);
	CHECK_EQ(packet_out_done(&p, 17), -EINVAL);
	CHECK_EQ(packet_out_done(&p, 16), 0);
	CHECK_EQ(p.out.len, 0);
	packet_free(&p);
}

TEST(limits)
{
	size_t len, room, n = 0;
	uint8_t raw[16] = { 0 };
	const uint8_t *pl;
	struct packet p;

	/* Received bytes: no more than room for the longest packet. */
	after_kex_init(&p);
	room = packet_room(&p);
	CHECK_EQ(room, 4 + PACKET_LEN_MAX + CRYPTO_AEAD_TAG_LEN);
	CHECK_EQ(packet_feed(&p, payload, room + 1), -ENOBUFS);
	CHECK_EQ(p.err, 0);

	/* A returned packet makes room once the next call drops it. */
	put_be32(raw, 12);
	raw[4] = 10;
	CHECK_EQ(packet_feed(&p, raw, 16), 0);
	CHECK_EQ(packet_room(&p), room - 16);
	CHECK_EQ(packet_next(&p, &pl, &len), 0);
	CHECK_EQ(len, 1);
	CHECK_EQ(packet_room(&p), room);
	CHECK_EQ(packet_next(&p, &pl, &len), -EAGAIN);
	CHECK_EQ(p.in.len, 0);
	packet_free(&p);

	/* Waiting to be sent: refused when full, not an error. */
	after_kex_init(&p);
	while (packet_send(&p, payload, PACKET_PAYLOAD_MAX) == 0)
		n++;

	CHECK_EQ(packet_send(&p, payload, PACKET_PAYLOAD_MAX), -ENOBUFS);
	CHECK(n >= 3);
	CHECK_EQ(p.err, 0);
	packet_out(&p, &pl, &len);
	CHECK_EQ(packet_out_done(&p, len), 0);
	CHECK_EQ(packet_send(&p, payload, PACKET_PAYLOAD_MAX), 0);

	/* Room made by sending a third of what waits is used too. */
	while (packet_send(&p, payload, PACKET_PAYLOAD_MAX) == 0)
		;

	packet_out(&p, &pl, &len);
	CHECK_EQ(packet_out_done(&p, len / 3), 0);
	CHECK_EQ(packet_send(&p, payload, PACKET_PAYLOAD_MAX), 0);
	CHECK_EQ(p.err, 0);
	packet_free(&p);
}

static const enum crypto_aead_alg algs[] = {
	CRYPTO_AES256_GCM,
	CRYPTO_CHACHA20_POLY1305,
};

/* A cipher with fixed keys, the same for every call with @seed. */
static struct crypto_aead *aead(enum crypto_aead_alg alg, unsigned int seed)
{
	uint8_t key[CRYPTO_AEAD_KEY_MAX], iv[CRYPTO_AEAD_IV_MAX];
	struct crypto_aead *a = NULL;

	fill(key, sizeof(key), seed);
	fill(iv, sizeof(iv), seed + 1);
	CHECK_EQ(crypto_aead_new(&a, alg, key, crypto_aead_key_len(alg), iv,
				 crypto_aead_iv_len(alg)), 0);
	CHECK_EQ(crypto_aead_get_alg(a), alg);

	return a;
}

/* @a sends to @b with keys from @seed, or in plain text without @alg. */
static void pair(struct packet *a, struct packet *b, int alg,
		 unsigned int seed)
{
	after_kex_init(a);
	after_kex_init(b);

	if (alg < 0)
		return;

	CHECK_EQ(packet_set_send_key(a, aead(alg, seed)), 0);
	packet_set_recv_key(b, aead(alg, seed));
}

/* Sealed packets: padded to the cipher's blocks, without the length. */
TEST(aead_format)
{
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		size_t block = crypto_aead_block_len(algs[i]);
		const uint8_t *data, *pl;
		struct packet a, b;
		size_t len, pl_len;
		uint32_t plen;

		pair(&a, &b, algs[i], 1);

		for (size_t n = 1; n <= 40; n++) {
			fill(payload, n, n);
			CHECK_EQ(packet_send(&a, payload, n), 0);
			packet_out(&a, &data, &len);
			CHECK_EQ(crypto_aead_length(b.recv_aead, b.recv_seq,
						    data, 4, &plen), 0);
			CHECK_EQ(len, 4 + plen + CRYPTO_AEAD_TAG_LEN);
			CHECK_EQ(plen % block, 0);
			CHECK(plen >= 1 + n + 4 && plen < 1 + n + 4 + block);

			/* The payload is not in clear. */
			CHECK(memcmp(data + 5, payload, n));
			carry(&a, &b, len);
			CHECK_EQ(packet_next(&b, &pl, &pl_len), 0);
			CHECK_EQ(pl_len, n);
			CHECK_MEM(pl, payload, n);
		}

		packet_free(&a);
		packet_free(&b);
	}
}

/*
 * Plain packets, then keys one way and the other: sequence numbers go
 * on, and payloads of every size come through in any chunks.
 */
TEST(aead_round_trip)
{
	static const size_t chunks[] = { 1, 7, 4096, PACKET_OUT_MAX };
	static const size_t sizes[] = { 1, 15, 16, 17, 4096, 65536,
					PACKET_PAYLOAD_MAX };

	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		for (size_t c = 0; c < ARRAY_SIZE(chunks); c++) {
			struct packet a, b;
			const uint8_t *pl;
			size_t len;

			pair(&a, &b, -1, 0);
			CHECK_EQ(packet_send(&a, payload, 5), 0);
			carry(&a, &b, chunks[c]);
			CHECK_EQ(packet_next(&b, &pl, &len), 0);
			CHECK_EQ(packet_set_send_key(&a, aead(algs[i], 7)), 0);
			packet_set_recv_key(&b, aead(algs[i], 7));

			for (size_t n = 0; n < ARRAY_SIZE(sizes); n++) {
				size_t rounds = 0;
				int ret;

				fill(payload, sizes[n], n);
				CHECK_EQ(packet_send(&a, payload, sizes[n]), 0);

				do {
					carry(&a, &b, chunks[c]);
					ret = packet_next(&b, &pl, &len);
				} while (ret == -EAGAIN && rounds++ < 1000);

				CHECK_EQ(ret, 0);
				CHECK_EQ(len, sizes[n]);
				CHECK_MEM(pl, payload, sizes[n]);
				CHECK_EQ(b.recv_seq, n + 2);
			}

			CHECK_EQ(a.send_seq, ARRAY_SIZE(sizes) + 1);

			/* New keys replace the old, as on rekeying. */
			CHECK_EQ(packet_set_send_key(&a, aead(algs[i], 8)), 0);
			packet_set_recv_key(&b, aead(algs[i], 8));
			CHECK_EQ(packet_send(&a, payload, 100), 0);
			carry(&a, &b, PACKET_OUT_MAX);
			CHECK_EQ(packet_next(&b, &pl, &len), 0);
			CHECK_EQ(len, 100);
			packet_free(&a);
			packet_free(&b);
		}
	}
}

/*
 * A packet fed one byte at a time comes out with its last byte, plain
 * or sealed.
 */
TEST(partial)
{
	static const size_t sizes[] = { 1, 4, 100 };

	for (int alg = -1; alg < (int)ARRAY_SIZE(algs); alg++) {
		for (size_t i = 0; i < ARRAY_SIZE(sizes); i++) {
			const uint8_t *data, *pl;
			struct packet a, b;
			size_t len, pl_len;

			pair(&a, &b, alg < 0 ? -1 : (int)algs[alg], 2);
			fill(payload, sizes[i], i);
			CHECK_EQ(packet_send(&a, payload, sizes[i]), 0);
			packet_out(&a, &data, &len);
			for (size_t n = 0; n < len - 1; n++) {
				CHECK_EQ(packet_feed(&b, data + n, 1), 0);
				CHECK_EQ(packet_next(&b, &pl, &pl_len),
					 -EAGAIN);
			}

			CHECK_EQ(packet_feed(&b, data + len - 1, 1), 0);
			CHECK_EQ(packet_next(&b, &pl, &pl_len), 0);
			CHECK_EQ(pl_len, sizes[i]);
			CHECK_MEM(pl, payload, pl_len);
			CHECK_EQ(packet_next(&b, &pl, &pl_len), -EAGAIN);
			packet_free(&a);
			packet_free(&b);
		}
	}
}

/* Feed zeros while the receiver waits: the error it ends with. */
static int next_until_error(struct packet *p)
{
	static const uint8_t zeros[4096];
	const uint8_t *pl;
	size_t len, n;
	int ret;

	while ((ret = packet_next(p, &pl, &len)) == -EAGAIN) {
		n = packet_room(p) < sizeof(zeros) ? packet_room(p) :
						      sizeof(zeros);
		if (!n || packet_feed(p, zeros, n))
			break;
	}

	return ret;
}

/* Every bit of a sealed packet matters: a flip ends the layer. */
TEST(aead_bit_flips)
{
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		const uint8_t *data;
		size_t len, bad = 0;
		struct packet a, b;
		uint8_t pkt[128];

		pair(&a, &b, algs[i], 3);
		fill(payload, 37, 5);
		CHECK_EQ(packet_send(&a, payload, 37), 0);
		packet_out(&a, &data, &len);
		CHECK(len <= sizeof(pkt));
		memcpy(pkt, data, len);
		packet_free(&a);
		packet_free(&b);

		for (size_t bit = 0; bit < len * 8; bit++) {
			int ret;

			pair(&a, &b, algs[i], 3);
			pkt[bit / 8] ^= 1 << bit % 8;
			CHECK_EQ(packet_feed(&b, pkt, len), 0);
			ret = next_until_error(&b);
			pkt[bit / 8] ^= 1 << bit % 8;

			if (ret != -EBADMSG && ret != -EMSGSIZE)
				bad++;

			packet_free(&a);
			packet_free(&b);
		}

		CHECK_EQ(bad, 0);

		/* Unchanged, it is taken. */
		pair(&a, &b, algs[i], 3);
		CHECK_EQ(packet_feed(&b, pkt, len), 0);
		CHECK_EQ(next_until_error(&b), 0);
		CHECK_EQ(b.recv_seq, 1);
		packet_free(&a);
		packet_free(&b);
	}
}

/* Packets out of place: replayed, under another key, or plain. */
TEST(aead_misplaced)
{
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		const uint8_t *data, *pl;
		struct packet a, b;
		size_t len, pl_len;
		uint8_t pkt[64];

		/* The same packet twice: the second is refused. */
		pair(&a, &b, algs[i], 4);
		CHECK_EQ(packet_send(&a, payload, 9), 0);
		packet_out(&a, &data, &len);
		memcpy(pkt, data, len);
		CHECK_EQ(packet_feed(&b, pkt, len), 0);
		CHECK_EQ(packet_feed(&b, pkt, len), 0);
		CHECK_EQ(packet_next(&b, &pl, &pl_len), 0);
		CHECK(next_until_error(&b) < 0);
		CHECK(b.err < 0);
		packet_free(&a);
		packet_free(&b);

		/* Another key. */
		pair(&a, &b, algs[i], 4);
		packet_set_recv_key(&b, aead(algs[i], 5));
		CHECK_EQ(packet_send(&a, payload, 9), 0);
		carry(&a, &b, 4096);
		CHECK(next_until_error(&b) < 0);
		packet_free(&a);
		packet_free(&b);

		/* A plain packet where a sealed one belongs. */
		pair(&a, &b, -1, 0);
		packet_set_recv_key(&b, aead(algs[i], 4));
		CHECK_EQ(packet_send(&a, payload, 9), 0);
		carry(&a, &b, 4096);
		CHECK(next_until_error(&b) < 0);
		packet_free(&a);
		packet_free(&b);
	}
}

/*
 * Seal the first @n bytes of a packet whose header says @plen and @pad,
 * and return what a receiver makes of the first @feed bytes of it.
 */
static int sealed_next(enum crypto_aead_alg alg, uint32_t plen, uint8_t pad,
		       size_t n, size_t feed)
{
	uint8_t raw[4 + 48 + CRYPTO_AEAD_TAG_LEN] = { 0 };
	struct crypto_aead *s = aead(alg, 6);
	const uint8_t *pl;
	struct packet p;
	size_t len;
	int ret;

	CHECK(n + CRYPTO_AEAD_TAG_LEN <= sizeof(raw));
	put_be32(raw, plen);
	raw[4] = pad;
	CHECK_EQ(crypto_aead_seal(s, 0, raw, n, raw, n + CRYPTO_AEAD_TAG_LEN),
		 0);
	crypto_aead_free(s);
	after_kex_init(&p);
	packet_set_recv_key(&p, aead(alg, 6));
	CHECK_EQ(packet_feed(&p, raw, feed), 0);
	ret = packet_next(&p, &pl, &len);
	packet_free(&p);

	return ret;
}

/*
 * Sealed packets with a good tag can still be malformed; the length is
 * checked before the tag can be.
 */
TEST(aead_malformed)
{
	const size_t whole = 4 + 32 + CRYPTO_AEAD_TAG_LEN;

	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		enum crypto_aead_alg alg = algs[i];
		bool gcm;

		gcm = alg == CRYPTO_AES256_GCM;

		CHECK_EQ(sealed_next(alg, 32, 4, 36, whole), 0);
		CHECK_EQ(sealed_next(alg, 32, 30, 36, whole), 0);

		/* Padding too short, or no payload left. */
		CHECK_EQ(sealed_next(alg, 32, 3, 36, whole), -EBADMSG);
		CHECK_EQ(sealed_next(alg, 32, 31, 36, whole), -EBADMSG);
		CHECK_EQ(sealed_next(alg, 32, 255, 36, whole), -EBADMSG);

		/* From the 4 bytes of length alone. */
		CHECK_EQ(sealed_next(alg, PACKET_LEN_MAX + 16, 4, 36, 4),
			 -EMSGSIZE);
		CHECK_EQ(sealed_next(alg, 33, 4, 36, 4), -EBADMSG);
		CHECK_EQ(sealed_next(alg, 0, 4, 36, 4), -EBADMSG);
		CHECK_EQ(sealed_next(alg, 4, 4, 36, 4), -EBADMSG);

		/* A multiple of 8 but not 16: only ChaCha20 waits for it. */
		CHECK_EQ(sealed_next(alg, 40, 4, 36, 4),
			 gcm ? -EBADMSG : -EAGAIN);

		/* Aligned only with the length counted, as before keys. */
		CHECK_EQ(sealed_next(alg, 28, 4, 32, 32 + CRYPTO_AEAD_TAG_LEN),
			 -EBADMSG);
	}
}

/* Send a message of @type with a byte of body. */
static int send_msg(struct packet *p, uint8_t type)
{
	uint8_t msg[2] = { type, 0x55 };

	return packet_send(p, msg, sizeof(msg));
}

/*
 * A peer past every rule sends @n messages of @types to a fresh client
 * packet layer @b: the result of the last packet_next().
 */
static int strict_recv_as(struct packet *b, bool server,
			  const uint8_t *types, size_t n)
{
	const uint8_t *pl;
	struct packet a;
	int ret = 0;
	size_t len;

	after_kex_init(&a);
	packet_init(b);
	b->server = server;

	for (size_t i = 0; i < n && !ret; i++) {
		CHECK_EQ(send_msg(&a, types[i]), 0);

		/* Past every rule: it holds nothing back. */
		a.holding = false;
		carry(&a, b, PACKET_OUT_MAX);
		ret = packet_next(b, &pl, &len);
		if (!ret)
			CHECK_EQ(pl[0], types[i]);
	}

	packet_free(&a);

	return ret;
}

static int strict_recv(struct packet *b, const uint8_t *types, size_t n)
{
	return strict_recv_as(b, false, types, n);
}

#define STRICT(b, ...)							\
	strict_recv(b, (const uint8_t[]){ __VA_ARGS__ },		\
		    sizeof((const uint8_t[]){ __VA_ARGS__ }))

TEST(strict_kex)
{
	static const uint8_t others[] = {
		SSH_MSG_IGNORE, SSH_MSG_UNIMPLEMENTED,
		SSH_MSG_DEBUG, SSH_MSG_SERVICE_ACCEPT, SSH_MSG_EXT_INFO,
		SSH_MSG_KEX_HYBRID_INIT, SSH_MSG_USERAUTH_SUCCESS,
		SSH_MSG_CHANNEL_DATA, 0, 255,
	};
	struct packet b;

	/* The initial key exchange, then anything. */
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
			SSH_MSG_NEWKEYS), 0);
	CHECK(b.recv_kex_done);
	CHECK_EQ(b.recv_seq, 0);
	packet_free(&b);

	for (size_t i = 0; i < ARRAY_SIZE(others); i++) {
		CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
				SSH_MSG_NEWKEYS, others[i]), 0);
		CHECK_EQ(b.recv_seq, 1);
		packet_free(&b);
	}

	/* Before KEXINIT, and before NEWKEYS: nothing else. */
	for (size_t i = 0; i < ARRAY_SIZE(others); i++) {
		CHECK_EQ(STRICT(&b, others[i]), -EPROTO);
		packet_free(&b);
		CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, others[i]), -EPROTO);
		packet_free(&b);
		CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
				others[i]), -EPROTO);
		packet_free(&b);
	}

	CHECK_EQ(STRICT(&b, SSH_MSG_KEX_HYBRID_REPLY), -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT(&b, SSH_MSG_NEWKEYS), -EPROTO);
	packet_free(&b);

	/* NEWKEYS only after the reply, which nothing may follow then. */
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS), -EPROTO);
	CHECK_EQ(b.recv_seq, 1);
	CHECK(!b.recv_kex_done);
	packet_free(&b);

	/* Each once. */
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEXINIT), -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
			SSH_MSG_KEX_HYBRID_REPLY), -EPROTO);
	packet_free(&b);

	/* After the initial exchange, a rekey resets the count again. */
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
			SSH_MSG_NEWKEYS, SSH_MSG_IGNORE, SSH_MSG_KEXINIT,
			SSH_MSG_IGNORE, SSH_MSG_KEX_HYBRID_REPLY,
			SSH_MSG_NEWKEYS), 0);
	CHECK_EQ(b.recv_seq, 0);
	packet_free(&b);
}

#define STRICT_SERVER(b, ...)						\
	strict_recv_as(b, true, (const uint8_t[]){ __VA_ARGS__ },	\
		       sizeof((const uint8_t[]){ __VA_ARGS__ }))

/* A server takes KEX_HYBRID_INIT where a client takes the reply. */
TEST(strict_server)
{
	struct packet a, b;

	CHECK_EQ(STRICT_SERVER(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_INIT,
			       SSH_MSG_NEWKEYS, SSH_MSG_SERVICE_REQUEST), 0);
	CHECK(b.recv_kex_done);
	packet_free(&b);
	CHECK_EQ(STRICT_SERVER(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY),
		 -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT_SERVER(&b, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS),
		 -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT_SERVER(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_INIT,
			       SSH_MSG_KEX_HYBRID_INIT), -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT_SERVER(&b, SSH_MSG_KEX_HYBRID_INIT), -EPROTO);
	packet_free(&b);
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_INIT),
		 -EPROTO);
	packet_free(&b);

	packet_init(&a);
	a.server = true;
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_INIT), -EINVAL);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_REPLY), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_EXT_INFO), 0);
	packet_free(&a);
}

/* A DISCONNECT comes through at any time, and nothing after it. */
TEST(disconnect)
{
	struct packet a, b;
	const uint8_t *pl;
	size_t len;

	CHECK_EQ(STRICT(&b, SSH_MSG_DISCONNECT), 0);
	packet_free(&b);
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_DISCONNECT), 0);
	packet_free(&b);
	CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_KEX_HYBRID_REPLY,
			SSH_MSG_NEWKEYS, SSH_MSG_IGNORE,
			SSH_MSG_DISCONNECT), 0);
	packet_free(&b);

	after_kex_init(&a);
	packet_init(&b);
	CHECK_EQ(send_msg(&a, SSH_MSG_DISCONNECT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(pl[0], SSH_MSG_DISCONNECT);
	CHECK_EQ(len, 2);
	CHECK_EQ(pl[1], 0x55);
	CHECK_EQ(packet_next(&b, &pl, &len), -ECONNRESET);
	CHECK_EQ(packet_feed(&b, (const uint8_t *)"x", 1), -ECONNRESET);
	packet_free(&a);
	packet_free(&b);
}

/* What we may send before our NEWKEYS, and the reset after it. */
TEST(strict_send)
{
	struct packet a;

	packet_init(&a);
	CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), -EINVAL);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_REPLY), -EINVAL);
	CHECK_EQ(send_msg(&a, SSH_MSG_EXT_INFO), -EINVAL);
	CHECK_EQ(a.err, 0);
	CHECK_EQ(a.send_seq, 0);

	/* A failed exchange is ended with a DISCONNECT. */
	CHECK_EQ(send_msg(&a, SSH_MSG_DISCONNECT), 0);
	CHECK_EQ(a.send_seq, 1);
	packet_free(&a);
	packet_init(&a);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_INIT), 0);
	CHECK_EQ(a.send_seq, 2);
	CHECK_EQ(send_msg(&a, SSH_MSG_DISCONNECT), 0);
	CHECK_EQ(a.send_seq, 3);
	packet_free(&a);
	packet_init(&a);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_INIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
	CHECK(a.send_kex_done);
	CHECK_EQ(a.send_seq, 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_EXT_INFO), 0);
	CHECK_EQ(a.send_seq, 1);
	packet_free(&a);
}

/* Bytes of whole packets are counted each way, from 0 at each NEWKEYS. */
/* The number of the message last returned, from 0 after NEWKEYS. */
TEST(recv_seq)
{
	struct packet a, b;
	const uint8_t *pl;
	size_t len;

	after_kex_init(&a);
	after_kex_init(&b);

	for (uint32_t i = 0; i < 3; i++) {
		CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		CHECK_EQ(packet_next(&b, &pl, &len), 0);
		CHECK_EQ(packet_recv_seq(&b), i);
	}

	CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_CHANNEL_DATA), 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(pl[0], SSH_MSG_CHANNEL_DATA);
	CHECK_EQ(packet_recv_seq(&b), 0);
	packet_free(&a);
	packet_free(&b);
}

/*
 * A wrong guess is dropped unseen if it is a method's message, also
 * where strict KEX takes none, and its number is counted.
 */
TEST(drop_guess)
{
	struct packet a, b;
	const uint8_t *pl;
	size_t len;

	after_kex_init(&a);
	packet_init(&b);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_INIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_REPLY), 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(pl[0], SSH_MSG_KEXINIT);
	packet_drop_guess(&b);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(pl[0], SSH_MSG_KEX_HYBRID_REPLY);
	CHECK_EQ(packet_recv_seq(&b), 2);
	CHECK(!b.drop_guess);
	packet_free(&a);
	packet_free(&b);

	/* Anything else is no guess. */
	for (int i = 0; i < 2; i++) {
		after_kex_init(&a);
		after_kex_init(&b);
		CHECK_EQ(send_msg(&a, i ? SSH_MSG_USERAUTH_REQUEST :
				  SSH_MSG_NEWKEYS), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		packet_drop_guess(&b);
		CHECK_EQ(packet_next(&b, &pl, &len), -EPROTO);
		packet_free(&a);
		packet_free(&b);
	}
}

TEST(byte_count)
{
	const uint8_t *pl, *data;
	struct packet a, b;
	size_t len, out;

	after_kex_init(&a);
	after_kex_init(&b);

	for (int i = 0; i < 2; i++) {
		CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
		packet_out(&a, &data, &out);
		carry(&a, &b, PACKET_OUT_MAX);
		CHECK_EQ(packet_next(&b, &pl, &len), 0);
		CHECK_EQ(a.send_bytes, (i + 1) * out);
		CHECK_EQ(b.recv_bytes, (i + 1) * out);
	}

	CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(a.send_bytes, 0);
	CHECK_EQ(b.recv_bytes, 0);
	packet_free(&a);
	packet_free(&b);
}

/* No wrap: 2^32 - 1 is the last number, and only NEWKEYS may use it. */
TEST(no_wrap)
{
	struct packet a, b;
	const uint8_t *pl;
	size_t len;

	after_kex_init(&a);
	after_kex_init(&b);
	a.send_seq = UINT32_MAX - 1;
	b.recv_seq = UINT32_MAX - 1;
	CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
	CHECK_EQ(a.send_seq, UINT32_MAX);
	CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), -EOVERFLOW);
	CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
	CHECK_EQ(a.send_seq, 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(b.recv_seq, UINT32_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), 0);
	CHECK_EQ(pl[0], SSH_MSG_NEWKEYS);
	CHECK_EQ(b.recv_seq, 0);

	/* A received message at the last number is refused. */
	b.recv_seq = UINT32_MAX;
	CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
	carry(&a, &b, PACKET_OUT_MAX);
	CHECK_EQ(packet_next(&b, &pl, &len), -EOVERFLOW);
	packet_free(&a);
	packet_free(&b);
}

/*
 * A server @a has sent the client @b its key exchange in plain text,
 * and both have switched to keys for @alg. With @added, the client's
 * sequence number runs one ahead before NEWKEYS, as if a message had
 * been added that strict KEX let through.
 */
static void sealed_after_kex(struct packet *a, struct packet *b,
			     enum crypto_aead_alg alg, bool added)
{
	const uint8_t *pl;
	size_t len;

	after_kex_init(a);
	packet_init(b);
	CHECK_EQ(send_msg(a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(a, SSH_MSG_KEX_HYBRID_REPLY), 0);
	CHECK_EQ(send_msg(a, SSH_MSG_NEWKEYS), 0);
	carry(a, b, PACKET_OUT_MAX);

	for (int n = 0; n < 3; n++) {
		if (n == 2 && added)
			b->recv_seq++;

		CHECK_EQ(packet_next(b, &pl, &len), 0);
	}

	CHECK_EQ(packet_set_send_key(a, aead(alg, 9)), 0);
	packet_set_recv_key(b, aead(alg, 9));
}

/*
 * Terrapin (CVE-2023-48795): a man in the middle adds a message to the
 * plain phase, so the client's sequence number runs one ahead, then
 * deletes the server's first sealed message, EXT_INFO. Strict KEX
 * refuses the addition. Should one get through anyway, the reset after
 * NEWKEYS still makes the deletion show, with either cipher.
 */
TEST(terrapin)
{
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		const uint8_t *data, *pl;
		struct packet a, b;
		size_t len;
		int ret;

		/* Added before KEXINIT, or during the exchange. */
		CHECK_EQ(STRICT(&b, SSH_MSG_IGNORE, SSH_MSG_KEXINIT), -EPROTO);
		packet_free(&b);
		CHECK_EQ(STRICT(&b, SSH_MSG_KEXINIT, SSH_MSG_IGNORE,
				SSH_MSG_KEX_HYBRID_REPLY), -EPROTO);
		packet_free(&b);

		/* Untouched, both sides reset and the sealed part works. */
		sealed_after_kex(&a, &b, algs[i], false);
		CHECK_EQ(send_msg(&a, SSH_MSG_EXT_INFO), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		CHECK_EQ(packet_next(&b, &pl, &len), 0);
		CHECK_EQ(pl[0], SSH_MSG_EXT_INFO);
		CHECK_EQ(packet_next(&b, &pl, &len), 0);
		CHECK_EQ(b.recv_seq, 2);
		packet_free(&a);
		packet_free(&b);

		/*
		 * Added and deleted: without the reset on both sides, the
		 * client's number would match again, and ChaCha20 would
		 * take the next message.
		 */
		sealed_after_kex(&a, &b, algs[i], true);
		CHECK_EQ(send_msg(&a, SSH_MSG_EXT_INFO), 0);
		packet_out(&a, &data, &len);
		CHECK_EQ(packet_out_done(&a, len), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
		carry(&a, &b, PACKET_OUT_MAX);

		/* ChaCha20 also gets the length wrong, which may show first. */
		ret = next_until_error(&b);
		CHECK(ret == -EBADMSG || ret == -EMSGSIZE);
		packet_free(&a);
		packet_free(&b);
	}
}

/* The type of each message @b has, in order, which must be @n. */
static void expect_types(struct packet *b, const uint8_t *types, size_t n)
{
	const uint8_t *pl;
	size_t len;

	for (size_t i = 0; i < n; i++) {
		CHECK_EQ(packet_next(b, &pl, &len), 0);
		CHECK_EQ(pl[0], types[i]);
	}

	CHECK_EQ(packet_next(b, &pl, &len), -EAGAIN);
}

#define EXPECT_TYPES(b, ...)						\
	expect_types(b, (const uint8_t[]){ __VA_ARGS__ },		\
		     sizeof((const uint8_t[]){ __VA_ARGS__ }))

/*
 * From a KEXINIT renewing keys until the new send key, only messages
 * of the transport and the exchange go (RFC 4253 section 7.1); others
 * wait, and go in their order under the new key.
 */
TEST(rekey_holds)
{
	static const uint8_t one = SSH_MSG_REQUEST_FAILURE;
	uint8_t big[PACKET_HELD_MAX / 4];
	static const uint8_t held[] = {
		SSH_MSG_SERVICE_REQUEST, SSH_MSG_SERVICE_ACCEPT,
		SSH_MSG_USERAUTH_REQUEST, SSH_MSG_GLOBAL_REQUEST,
		SSH_MSG_CHANNEL_DATA,
	};
	const uint8_t *data;
	struct packet a, b;
	size_t len, before;

	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		pair(&a, &b, algs[i], 10);
		CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
		packet_out(&a, &data, &before);

		for (size_t j = 0; j < ARRAY_SIZE(held); j++)
			CHECK_EQ(send_msg(&a, held[j]), 0);

		packet_out(&a, &data, &len);
		CHECK_EQ(len, before);
		CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_KEX_HYBRID_INIT), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);

		/* After NEWKEYS, before the key: held too. */
		CHECK_EQ(send_msg(&a, SSH_MSG_CHANNEL_EOF), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		EXPECT_TYPES(&b, SSH_MSG_KEXINIT, SSH_MSG_IGNORE,
			     SSH_MSG_KEX_HYBRID_INIT, SSH_MSG_NEWKEYS);
		CHECK_EQ(packet_set_send_key(&a, aead(algs[i], 11)), 0);
		packet_set_recv_key(&b, aead(algs[i], 11));
		CHECK_EQ(send_msg(&a, SSH_MSG_CHANNEL_CLOSE), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		EXPECT_TYPES(&b, SSH_MSG_SERVICE_REQUEST,
			     SSH_MSG_SERVICE_ACCEPT, SSH_MSG_USERAUTH_REQUEST,
			     SSH_MSG_GLOBAL_REQUEST, SSH_MSG_CHANNEL_DATA,
			     SSH_MSG_CHANNEL_EOF, SSH_MSG_CHANNEL_CLOSE);

		/* Again: what went is not sent twice; one byte is held too. */
		CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
		CHECK_EQ(packet_send(&a, &one, 1), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
		carry(&a, &b, PACKET_OUT_MAX);
		EXPECT_TYPES(&b, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS);
		CHECK_EQ(packet_set_send_key(&a, aead(algs[i], 12)), 0);
		packet_set_recv_key(&b, aead(algs[i], 12));
		carry(&a, &b, PACKET_OUT_MAX);
		EXPECT_TYPES(&b, SSH_MSG_REQUEST_FAILURE);
		packet_free(&a);
		packet_free(&b);
	}

	/* At most PACKET_HELD_MAX is held; past it, the layer ends. */
	after_kex_init(&a);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	fill(big, sizeof(big), 1);

	for (int i = 0; i < 3; i++)
		CHECK_EQ(packet_send(&a, big, sizeof(big)), 0);

	CHECK_EQ(packet_send(&a, big, sizeof(big)), -ENOSPC);
	CHECK_EQ(send_msg(&a, SSH_MSG_IGNORE), -ENOSPC);
	packet_free(&a);

	/* A full queue of the smallest messages, sealed, fits the bound. */
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		pair(&a, &b, algs[i], 13);
		CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
		CHECK_EQ(send_msg(&a, SSH_MSG_NEWKEYS), 0);
		packet_out(&a, &data, &before);
		while (!a.err && a.held.len + BUF_U32_LEN + 1 <= a.held.max)
			CHECK_EQ(packet_send(&a, &one, 1), 0);

		CHECK_EQ(packet_set_send_key(&a, aead(algs[i], 14)), 0);
		packet_out(&a, &data, &len);
		CHECK(len - before <= PACKET_HELD_SENT_MAX);
		packet_free(&a);
		packet_free(&b);
	}

	/* The first exchange holds nothing: its rules refuse instead. */
	packet_init(&a);
	CHECK_EQ(send_msg(&a, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(send_msg(&a, SSH_MSG_CHANNEL_DATA), -EINVAL);
	CHECK(!a.held.len);
	packet_free(&a);
}

int main(void)
{
	if (crypto_init())
		return EXIT_FAILURE;

	RUN(format);
	RUN(round_trip);
	RUN(partial);
	RUN(malformed);
	RUN(no_move);
	RUN(limits);
	RUN(aead_format);
	RUN(aead_round_trip);
	RUN(aead_bit_flips);
	RUN(aead_misplaced);
	RUN(aead_malformed);
	RUN(strict_kex);
	RUN(strict_send);
	RUN(disconnect);
	RUN(strict_server);
	RUN(recv_seq);
	RUN(drop_guess);
	RUN(byte_count);
	RUN(no_wrap);
	RUN(terrapin);
	RUN(rekey_holds);

	return test_result();
}
