// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "util/buf.h"

#define RD(r, lit)	rd_init(r, lit, sizeof(lit) - 1)

TEST(rd_integers)
{
	uint64_t u64;
	uint32_t u32;
	struct rd r;
	uint8_t u8;
	bool b;

	RD(&r, "\x01\x02\x03\x04\x05\x01\x02\x03\x04\x05\x06\x07\x08\x02\x00");
	CHECK_EQ(rd_u8(&r, &u8), 0);
	CHECK_EQ(u8, 1);
	CHECK_EQ(rd_u32(&r, &u32), 0);
	CHECK_EQ(u32, 0x02030405);
	CHECK_EQ(rd_u64(&r, &u64), 0);
	CHECK_EQ(u64, 0x0102030405060708);
	CHECK_EQ(rd_bool(&r, &b), 0);
	CHECK(b);
	CHECK_EQ(rd_bool(&r, &b), 0);
	CHECK(!b);
	CHECK_EQ(rd_end(&r), 0);
	CHECK_EQ(rd_u8(&r, &u8), -EBADMSG);
}

TEST(rd_short_input_is_not_consumed)
{
	uint32_t u32;
	uint64_t u64;
	struct rd r;

	RD(&r, "\x01\x02\x03");
	CHECK_EQ(rd_u32(&r, &u32), -EBADMSG);
	CHECK_EQ(rd_u64(&r, &u64), -EBADMSG);
	CHECK_EQ(rd_left(&r), 3);
	CHECK_EQ(rd_end(&r), -EBADMSG);

	rd_init(&r, NULL, 10);
	CHECK_EQ(rd_left(&r), 0);
	CHECK_EQ(rd_u32(&r, &u32), -EBADMSG);
}

TEST(rd_string)
{
	const uint8_t *p;
	struct rd r;
	size_t n;

	RD(&r, "\x00\x00\x00\x03" "abc" "\x00\x00\x00\x00");
	CHECK_EQ(rd_string(&r, &p, &n), 0);
	CHECK_EQ(n, 3);
	CHECK_MEM(p, "abc", 3);
	CHECK_EQ(rd_string(&r, &p, &n), 0);
	CHECK_EQ(n, 0);
	CHECK_EQ(rd_end(&r), 0);

	/* The length claims more than is there. */
	RD(&r, "\x00\x00\x00\x04" "abc");
	CHECK_EQ(rd_string(&r, &p, &n), -EBADMSG);
	CHECK_EQ(r.off, 0);

	RD(&r, "\xff\xff\xff\xff" "abc");
	CHECK_EQ(rd_string(&r, &p, &n), -EBADMSG);
	CHECK_EQ(r.off, 0);

	RD(&r, "\x00\x00");
	CHECK_EQ(rd_string(&r, &p, &n), -EBADMSG);
	CHECK_EQ(r.off, 0);
}

static int name_list(const char *wire, size_t len)
{
	const uint8_t *p;
	struct rd r;
	size_t n;

	rd_init(&r, wire, len);

	return rd_name_list(&r, &p, &n);
}

#define NAME_LIST(lit)	name_list(lit, sizeof(lit) - 1)

TEST(rd_name_list)
{
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x00"), 0);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x01" "a"), 0);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x09" "a,b@x.org"), 0);

	CHECK_EQ(NAME_LIST("\x00\x00\x00\x01" ","), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x02" "a,"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x02" ",a"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x03" "a,,"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x04" "a,,b"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x03" "a b"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x03" "a\x7f" "b"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x03" "a\x00" "b"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x05" "a@b@c"), -EBADMSG);
	CHECK_EQ(NAME_LIST("\x00\x00\x00\x02" "\xc3\xa9"), -EBADMSG);
}

TEST(name_length_limit)
{
	char wire[4 + SSH_NAME_MAX + 1];

	memset(wire + 4, 'a', SSH_NAME_MAX + 1);
	memcpy(wire, "\x00\x00\x00\x40", 4);
	CHECK_EQ(name_list(wire, 4 + SSH_NAME_MAX), 0);
	memcpy(wire, "\x00\x00\x00\x41", 4);
	CHECK_EQ(name_list(wire, 4 + SSH_NAME_MAX + 1), -EBADMSG);
}

TEST(name_list_walk)
{
	const uint8_t *name, *l;
	const uint8_t *list =
		(const uint8_t *)"mlkem768x25519-sha256,ext-info-c";
	size_t n, left;
	size_t len;

	len = strlen((const char *)list);
	l = list;
	left = len;
	CHECK(name_list_next(&l, &left, &name, &n));
	CHECK_EQ(n, 21);
	CHECK_MEM(name, "mlkem768x25519-sha256", n);
	CHECK(name_list_next(&l, &left, &name, &n));
	CHECK_EQ(n, 10);
	CHECK_MEM(name, "ext-info-c", n);
	CHECK(!name_list_next(&l, &left, &name, &n));

	CHECK(name_list_has(list, len, "ext-info-c"));
	CHECK(name_list_has(list, len, "mlkem768x25519-sha256"));
	CHECK(!name_list_has(list, len, "ext-info"));
	CHECK(!name_list_has(list, len, "mlkem768x25519-sha256,"));
	CHECK(!name_list_has(list, 0, "ext-info-c"));
}

static int mpint(const char *wire, size_t len, const uint8_t **p, size_t *n)
{
	struct rd r;

	rd_init(&r, wire, len);

	return rd_mpint(&r, p, n);
}

#define MPINT(lit, p, n)	mpint(lit, sizeof(lit) - 1, p, n)

/* Examples from RFC 4251 section 5. */
TEST(rd_mpint)
{
	const uint8_t *p;
	size_t n;

	CHECK_EQ(MPINT("\x00\x00\x00\x00", &p, &n), 0);
	CHECK_EQ(n, 0);
	CHECK_EQ(MPINT("\x00\x00\x00\x08\x09\xa3\x78\xf9\xb2\xe3\x32\xa7",
		       &p, &n), 0);
	CHECK_EQ(n, 8);
	CHECK_MEM(p, "\x09\xa3\x78\xf9\xb2\xe3\x32\xa7", 8);
	CHECK_EQ(MPINT("\x00\x00\x00\x02\x00\x80", &p, &n), 0);
	CHECK_EQ(n, 1);
	CHECK_EQ(p[0], 0x80);

	/* Negative values: not used by SSH key exchange, so refused. */
	CHECK_EQ(MPINT("\x00\x00\x00\x02\xed\xcc", &p, &n), -EBADMSG);
	CHECK_EQ(MPINT("\x00\x00\x00\x05\xff\x21\x52\x41\x11", &p, &n),
		 -EBADMSG);

	/* Not the shortest form. */
	CHECK_EQ(MPINT("\x00\x00\x00\x01\x00", &p, &n), -EBADMSG);
	CHECK_EQ(MPINT("\x00\x00\x00\x02\x00\x7f", &p, &n), -EBADMSG);
}

TEST(buf_put)
{
	static const uint8_t want[] =
		"\x01\x01\x00\x00\x00\x02"
		"\x00\x03\x04\x05\x06\x07\x08\x09"
		"\x00\x00\x00\x03" "abc"
		"\x00\x00\x00\x00"
		"\x00\x00\x00\x02\x00\x80"
		"\x00\x00\x00\x00"
		"\x00\x00\x00\x01\x7f"
		"xy";
	struct buf b;

	buf_init(&b, 1024);
	CHECK_EQ(buf_put_u8(&b, 1), 0);
	CHECK_EQ(buf_put_bool(&b, true), 0);
	CHECK_EQ(buf_put_u32(&b, 2), 0);
	CHECK_EQ(buf_put_u64(&b, 0x0003040506070809), 0);
	CHECK_EQ(buf_put_cstring(&b, "abc"), 0);
	CHECK_EQ(buf_put_string(&b, NULL, 0), 0);
	CHECK_EQ(buf_put_mpint(&b, (const uint8_t *)"\x00\x00\x80", 3), 0);
	CHECK_EQ(buf_put_mpint(&b, NULL, 0), 0);
	CHECK_EQ(buf_put_mpint(&b, (const uint8_t *)"\x7f", 1), 0);
	CHECK_EQ(buf_put_bytes(&b, "xy", 2), 0);
	CHECK_EQ(b.len, sizeof(want) - 1);
	CHECK_MEM(b.data, want, sizeof(want) - 1);
	buf_free(&b);
	CHECK(!b.data);
	CHECK_EQ(b.len, 0);
}

TEST(buf_limit)
{
	uint8_t *p, block[300];
	struct buf b;

	memset(block, 0x5a, sizeof(block));
	buf_init(&b, 300);
	CHECK_EQ(buf_put_bytes(&b, block, 200), 0);
	CHECK_EQ(buf_put_string(&b, block, 97), -EMSGSIZE);
	CHECK_EQ(b.len, 200);
	CHECK_EQ(buf_put_string(&b, block, 96), 0);
	CHECK_EQ(b.len, 300);
	CHECK_EQ(buf_put_u8(&b, 0), -EMSGSIZE);
	CHECK_EQ(buf_reserve(&b, SIZE_MAX, &p), -EMSGSIZE);
	CHECK_EQ(buf_put_mpint(&b, block, SIZE_MAX), -EMSGSIZE);
	CHECK_EQ(b.len, 300);
	CHECK_MEM(b.data, block, 200);

	buf_reset(&b);
	CHECK_EQ(b.len, 0);
	CHECK_EQ(buf_put_u32(&b, 7), 0);
	buf_free(&b);

	buf_init(&b, 0);
	CHECK_EQ(buf_put_u8(&b, 0), -EMSGSIZE);
	CHECK_EQ(buf_reserve(&b, 0, &p), 0);
	buf_free(&b);
}

TEST(buf_growth_keeps_data)
{
	struct buf b;
	struct rd r;
	uint32_t v;
	int ok = 1;

	buf_init(&b, 1 << 20);

	for (uint32_t i = 0; i < 100000; i++)
		ok &= buf_put_u32(&b, i) == 0;

	CHECK(ok);

	rd_init(&r, b.data, b.len);

	for (uint32_t i = 0; i < 100000; i++)
		ok &= rd_u32(&r, &v) == 0 && v == i;

	CHECK(ok);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
}

/* Appending the buf's own contents while it grows. */
TEST(buf_put_from_itself)
{
	uint8_t want[600];
	struct buf b;

	for (size_t i = 0; i < 256; i++)
		want[i] = i | 0x80;

	buf_init(&b, 4096);
	CHECK_EQ(buf_put_bytes(&b, want, 256), 0);
	CHECK_EQ(b.cap, 256);
	CHECK_EQ(buf_put_bytes(&b, b.data, b.len), 0);
	CHECK_EQ(b.len, 512);
	CHECK_MEM(b.data + 256, want, 256);
	buf_free(&b);

	buf_init(&b, 4096);
	CHECK_EQ(buf_put_bytes(&b, want, 256), 0);
	CHECK_EQ(buf_put_string(&b, b.data + 1, 255), 0);
	CHECK_EQ(b.len, 256 + 4 + 255);
	CHECK_MEM(b.data + 260, want + 1, 255);
	buf_free(&b);

	buf_init(&b, 4096);
	CHECK_EQ(buf_put_bytes(&b, want, 256), 0);
	CHECK_EQ(buf_put_mpint(&b, b.data, 256), 0);
	CHECK_EQ(b.len, 256 + 4 + 1 + 256);
	CHECK_EQ(b.data[260], 0);
	CHECK_MEM(b.data + 261, want, 256);
	buf_free(&b);

	/* A source running past the length does not exist yet. */
	buf_init(&b, 4096);
	CHECK_EQ(buf_put_bytes(&b, want, 256), 0);
	CHECK_EQ(buf_put_bytes(&b, b.data + 200, 100), -EINVAL);
	CHECK_EQ(buf_put_string(&b, b.data + 200, 57), -EINVAL);
	CHECK_EQ(buf_put_mpint(&b, b.data + 255, 2), -EINVAL);
	CHECK_EQ(buf_put_bytes(&b, b.data + 200, 56), 0);
	CHECK_EQ(b.len, 312);
	CHECK_MEM(b.data + 256, want + 200, 56);

	/* Nothing from the end, as an empty string read there gives. */
	CHECK(b.cap > b.len);
	CHECK_EQ(buf_put_string(&b, b.data + b.len, 0), 0);
	CHECK_EQ(b.len, 316);
	buf_free(&b);
}

TEST(buf_set_u32)
{
	struct buf b;

	buf_init(&b, 64);
	CHECK_EQ(buf_set_u32(&b, 0, 1), -EINVAL);
	CHECK_EQ(buf_put_u32(&b, 0), 0);
	CHECK_EQ(buf_put_u8(&b, 9), 0);
	CHECK_EQ(buf_set_u32(&b, 0, 0x01020304), 0);
	CHECK_MEM(b.data, "\x01\x02\x03\x04\x09", 5);
	CHECK_EQ(buf_set_u32(&b, 1, 0x0a0b0c0d), 0);
	CHECK_MEM(b.data, "\x01\x0a\x0b\x0c\x0d", 5);
	CHECK_EQ(buf_set_u32(&b, 2, 0), -EINVAL);
	CHECK_EQ(buf_set_u32(&b, SIZE_MAX, 0), -EINVAL);
	buf_free(&b);
}

TEST(buf_consume)
{
	struct buf b;

	buf_init(&b, 64);
	CHECK_EQ(buf_consume(&b, 0), 0);
	CHECK_EQ(buf_consume(&b, 1), -EINVAL);
	CHECK_EQ(buf_put_bytes(&b, "abcdef", 6), 0);
	CHECK_EQ(buf_consume(&b, 7), -EINVAL);
	CHECK_EQ(b.len, 6);
	CHECK_EQ(buf_consume(&b, 2), 0);
	CHECK_EQ(b.len, 4);
	CHECK_MEM(b.data, "cdef", 4);

	/* What was moved down is wiped from where it was. */
	CHECK_MEM(b.data + 4, "\0\0", 2);
	CHECK_EQ(buf_put_bytes(&b, "gh", 2), 0);
	CHECK_MEM(b.data, "cdefgh", 6);
	CHECK_EQ(buf_consume(&b, 6), 0);
	CHECK_EQ(b.len, 0);
	CHECK_MEM(b.data, "\0\0\0\0\0\0", 6);
	buf_free(&b);
}

TEST(round_trip)
{
	const uint8_t *p;
	struct buf b;
	uint64_t u64;
	struct rd r;
	size_t n;

	buf_init(&b, 256);
	CHECK_EQ(buf_put_cstring(&b, "ssh-mldsa44-ed25519"), 0);
	CHECK_EQ(buf_put_u64(&b, UINT64_MAX), 0);
	CHECK_EQ(buf_put_mpint(&b, (const uint8_t *)"\xff\xee", 2), 0);

	rd_init(&r, b.data, b.len);
	CHECK_EQ(rd_name_list(&r, &p, &n), 0);
	CHECK_EQ(n, 19);
	CHECK_EQ(rd_u64(&r, &u64), 0);
	CHECK_EQ(u64, UINT64_MAX);
	CHECK_EQ(rd_mpint(&r, &p, &n), 0);
	CHECK_EQ(n, 2);
	CHECK_MEM(p, "\xff\xee", 2);
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
}

int main(void)
{
	RUN(rd_integers);
	RUN(rd_short_input_is_not_consumed);
	RUN(rd_string);
	RUN(rd_name_list);
	RUN(name_length_limit);
	RUN(name_list_walk);
	RUN(rd_mpint);
	RUN(buf_put);
	RUN(buf_limit);
	RUN(buf_growth_keeps_data);
	RUN(buf_put_from_itself);
	RUN(buf_set_u32);
	RUN(buf_consume);
	RUN(round_trip);

	return test_result();
}
