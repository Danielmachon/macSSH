// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "core/packet.h"
#include "crypto/crypto.h"
#include "util/mem.h"

/* Also big enough to overfill the receive buffer. */
static uint8_t payload[4 + PACKET_LEN_MAX + 1];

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

/* A packet fed one byte at a time comes out with its last byte. */
TEST(partial)
{
	static const size_t sizes[] = { 1, 4, 100 };

	for (size_t i = 0; i < ARRAY_SIZE(sizes); i++) {
		struct packet a, b;
		const uint8_t *data, *pl;
		size_t len, pl_len;

		packet_init(&a);
		packet_init(&b);
		fill(payload, sizes[i], i);
		CHECK_EQ(packet_send(&a, payload, sizes[i]), 0);
		packet_out(&a, &data, &len);
		for (size_t n = 0; n < len - 1; n++) {
			CHECK_EQ(packet_feed(&b, data + n, 1), 0);
			CHECK_EQ(packet_next(&b, &pl, &pl_len), -EAGAIN);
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
	CHECK_EQ(room, 4 + PACKET_LEN_MAX);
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

	return test_result();
}
