// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "core/packet.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* Also big enough to overfill the receive buffer. */
static uint8_t payload[4 + PACKET_LEN_MAX + CRYPTO_AEAD_TAG_LEN + 1];

static void fill(uint8_t *p, size_t n, unsigned int seed)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(i * 131 + seed);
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

	packet_init(p);
	CHECK_EQ(packet_feed(p, raw, len), 0);

	return packet_next(p, &pl, &pl_len);
}

/* A packet as sent: aligned, padded at least 4 bytes, random padding. */
TEST(format)
{
	struct packet p;
	const uint8_t *data;
	size_t len;
	uint8_t pad1[16];

	packet_init(&p);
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
	static const size_t sizes[] = {
		1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 255, 256, 1000, 32768,
		PACKET_PAYLOAD_MAX,
	};
	static const size_t chunks[] = { 1, 3, 8, 4096, PACKET_OUT_MAX };

	for (size_t c = 0; c < ARRAY_SIZE(chunks); c++) {
		struct packet a, b;
		const uint8_t *pl;
		size_t len, sent = 0, got = 0, rounds = 0;

		packet_init(&a);
		packet_init(&b);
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
	struct packet p;
	const uint8_t *pl[3], *data, *base;
	uint8_t raw[48] = { 0 };
	size_t len;

	packet_init(&p);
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

	packet_init(&p);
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
	struct packet p;
	const uint8_t *pl;
	size_t len, room, n = 0;
	uint8_t raw[16] = { 0 };

	/* Received bytes: no more than room for the longest packet. */
	packet_init(&p);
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
	packet_init(&p);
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
	packet_init(a);
	packet_init(b);
	if (alg < 0)
		return;
	packet_set_send_key(a, aead(alg, seed));
	packet_set_recv_key(b, aead(alg, seed));
}

/* Sealed packets: padded to the cipher's blocks, without the length. */
TEST(aead_format)
{
	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		size_t block = crypto_aead_block_len(algs[i]);
		struct packet a, b;
		const uint8_t *data, *pl;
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
	static const size_t sizes[] = { 1, 15, 16, 17, 4096, 65536,
					PACKET_PAYLOAD_MAX };
	static const size_t chunks[] = { 1, 7, 4096, PACKET_OUT_MAX };

	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		for (size_t c = 0; c < ARRAY_SIZE(chunks); c++) {
			struct packet a, b;
			const uint8_t *pl;
			size_t len;

			pair(&a, &b, -1, 0);
			CHECK_EQ(packet_send(&a, payload, 5), 0);
			carry(&a, &b, chunks[c]);
			CHECK_EQ(packet_next(&b, &pl, &len), 0);
			packet_set_send_key(&a, aead(algs[i], 7));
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
			packet_set_send_key(&a, aead(algs[i], 8));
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
			struct packet a, b;
			const uint8_t *data, *pl;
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
		struct packet a, b;
		const uint8_t *data;
		uint8_t pkt[128];
		size_t len, bad = 0;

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
		struct packet a, b;
		const uint8_t *data, *pl;
		uint8_t pkt[64];
		size_t len, pl_len;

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
	packet_init(&p);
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
		bool gcm = alg == CRYPTO_AES256_GCM;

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

	return test_result();
}
