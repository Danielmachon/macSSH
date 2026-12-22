// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Read arbitrary input with struct rd. Each step takes one byte to pick
 * a reader function. Whatever is read back is written with struct buf
 * and read again, and must come back the same.
 */

#include <assert.h>
#include <string.h>

#include "util/buf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void check_string(int (*put)(struct buf *, const void *, size_t),
			 int (*get)(struct rd *, const uint8_t **, size_t *),
			 const uint8_t *p, size_t n)
{
	const uint8_t *q;
	struct buf b;
	struct rd r;
	size_t m;

	buf_init(&b, 1 << 16);
	if (put(&b, p, n) == 0) {
		rd_init(&r, b.data, b.len);
		assert(get(&r, &q, &m) == 0);
		assert(m == n && (!n || !memcmp(p, q, n)));
		assert(rd_end(&r) == 0);
	}

	buf_free(&b);
}

/* Write @v as @width bytes and read it back. */
static void check_int(uint64_t v, int width)
{
	uint64_t u64;
	uint32_t u32;
	struct buf b;
	struct rd r;
	bool t;

	buf_init(&b, 16);

	switch (width) {
	case 1:
		assert(buf_put_bool(&b, v) == 0);
		rd_init(&r, b.data, b.len);
		assert(rd_bool(&r, &t) == 0 && t == !!v);
		break;
	case 4:
		assert(buf_put_u32(&b, v) == 0);
		rd_init(&r, b.data, b.len);
		assert(rd_u32(&r, &u32) == 0 && u32 == v);
		break;
	case 8:
		assert(buf_put_u64(&b, v) == 0);
		rd_init(&r, b.data, b.len);
		assert(rd_u64(&r, &u64) == 0 && u64 == v);
		break;
	}

	assert(rd_end(&r) == 0);
	buf_free(&b);
}

/* RFC 4251 section 6: printable US-ASCII, no comma, at most one '@'. */
static void check_name(const uint8_t *name, size_t len)
{
	size_t at = 0;

	assert(len && len <= SSH_NAME_MAX);

	for (size_t i = 0; i < len; i++) {
		assert(name[i] > ' ' && name[i] < 0x7f && name[i] != ',');
		at += name[i] == '@';
	}

	assert(at <= 1);
}

static int put_mpint(struct buf *b, const void *p, size_t n)
{
	return buf_put_mpint(b, p, n);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const uint8_t *p;
	uint64_t u64;
	uint32_t u32;
	struct rd r;
	uint8_t op;
	size_t n;
	bool v;

	rd_init(&r, data, size);
	while (rd_u8(&r, &op) == 0) {
		size_t before = r.off;
		int ret = 0;

		switch (op % 7) {
		case 0:
			ret = rd_bool(&r, &v);
			if (!ret)
				check_int(v, 1);
			break;
		case 1:
			ret = rd_u32(&r, &u32);
			if (!ret)
				check_int(u32, 4);
			break;
		case 2:
			ret = rd_u64(&r, &u64);
			if (!ret)
				check_int(u64, 8);
			break;
		case 3:
			ret = rd_string(&r, &p, &n);
			if (!ret)
				check_string(buf_put_string, rd_string, p, n);
			break;
		case 4:
			ret = rd_name_list(&r, &p, &n);
			if (!ret) {
				const uint8_t *name;
				size_t len;

				check_string(buf_put_string, rd_name_list, p,
					     n);

				while (name_list_next(&p, &n, &name, &len))
					check_name(name, len);
			}
			break;
		case 5:
			ret = rd_mpint(&r, &p, &n);
			if (!ret) {
				assert(!n || p[0]);
				check_string(put_mpint, rd_mpint, p, n);
			}
			break;
		case 6:
			ret = rd_bytes(&r, op / 7, &p);
			break;
		}

		assert(r.off <= r.len);

		if (ret) {
			assert(r.off == before);
			break;
		}
	}

	return 0;
}
