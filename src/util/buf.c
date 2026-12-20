// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "util/buf.h"
#include "util/mem.h"

/* What a buffer first holds, before it doubles. */
#define BUF_FIRST_CAP	256
/* An mpint's top bit is its sign (RFC 4251 section 5). */
#define MPINT_SIGN	0x80

static uint32_t get_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

void rd_init(struct rd *r, const void *data, size_t len)
{
	r->data = data;
	r->len = data ? len : 0;
	r->off = 0;
}

int rd_bytes(struct rd *r, size_t n, const uint8_t **p)
{
	if (n > rd_left(r))
		return -EBADMSG;

	*p = r->data ? r->data + r->off : NULL;
	r->off += n;

	return 0;
}

int rd_u8(struct rd *r, uint8_t *v)
{
	const uint8_t *p;
	int ret;

	ret = rd_bytes(r, 1, &p);
	if (ret)
		return ret;

	*v = p[0];

	return 0;
}

/* RFC 4251: any non-zero value is true. */
int rd_bool(struct rd *r, bool *v)
{
	uint8_t b;
	int ret;

	ret = rd_u8(r, &b);
	if (ret)
		return ret;

	*v = b != 0;

	return 0;
}

int rd_u32(struct rd *r, uint32_t *v)
{
	const uint8_t *p;
	int ret;

	ret = rd_bytes(r, BUF_U32_LEN, &p);
	if (ret)
		return ret;

	*v = get_be32(p);

	return 0;
}

int rd_u64(struct rd *r, uint64_t *v)
{
	const uint8_t *p;
	int ret;

	ret = rd_bytes(r, BUF_U64_LEN, &p);
	if (ret)
		return ret;

	*v = (uint64_t)get_be32(p) << 32 | get_be32(p + BUF_U32_LEN);

	return 0;
}

int rd_string(struct rd *r, const uint8_t **p, size_t *len)
{
	struct rd t = *r;
	uint32_t n;
	int ret;

	ret = rd_u32(&t, &n);
	if (ret)
		return ret;

	ret = rd_bytes(&t, n, p);
	if (ret)
		return ret;

	*len = n;
	*r = t;

	return 0;
}

/*
 * RFC 4251 section 6: names are printable US-ASCII without comma or
 * whitespace, at most 64 characters, with at most one '@'.
 */
static bool name_valid(const uint8_t *s, size_t len)
{
	size_t at = 0;

	if (len == 0 || len > SSH_NAME_MAX)
		return false;

	for (size_t i = 0; i < len; i++) {
		if (s[i] <= ' ' || s[i] > '~' || s[i] == ',')
			return false;
		if (s[i] == '@')
			at++;
	}

	return at <= 1;
}

int rd_name_list(struct rd *r, const uint8_t **p, size_t *len)
{
	const uint8_t *s, *name;
	size_t n, left, nlen;
	struct rd t = *r;
	int ret;

	ret = rd_string(&t, &s, &n);
	if (ret)
		return ret;

	/* An empty list is valid; an empty name is not. */
	left = n;
	while (left) {
		name = s + (n - left);
		nlen = 0;
		while (nlen < left && name[nlen] != ',')
			nlen++;
		if (!name_valid(name, nlen))
			return -EBADMSG;
		left -= nlen;
		if (left) {
			left--;
			if (!left)
				return -EBADMSG;
		}
	}

	*p = s;
	*len = n;
	*r = t;

	return 0;
}

bool name_list_next(const uint8_t **list, size_t *list_len,
		    const uint8_t **name, size_t *len)
{
	size_t n = 0;

	if (!*list_len)
		return false;

	while (n < *list_len && (*list)[n] != ',')
		n++;

	*name = *list;
	*len = n;

	if (n < *list_len)
		n++;
	*list += n;
	*list_len -= n;

	return true;
}

bool name_list_has(const uint8_t *list, size_t list_len, const char *name)
{
	size_t want = strlen(name), len;
	const uint8_t *s;

	while (name_list_next(&list, &list_len, &s, &len)) {
		if (len == want && !memcmp(s, name, len))
			return true;
	}

	return false;
}

/*
 * Only non-negative values in their shortest form are accepted. The
 * value is returned as unsigned big-endian bytes without the sign byte.
 */
int rd_mpint(struct rd *r, const uint8_t **p, size_t *len)
{
	struct rd t = *r;
	const uint8_t *s;
	size_t n;
	int ret;

	ret = rd_string(&t, &s, &n);
	if (ret)
		return ret;

	if (n) {
		if (s[0] & MPINT_SIGN)
			return -EBADMSG;
		if (s[0] == 0) {
			if (n == 1 || !(s[1] & MPINT_SIGN))
				return -EBADMSG;
			s++;
			n--;
		}
	}

	*p = s;
	*len = n;
	*r = t;

	return 0;
}

int rd_end(const struct rd *r)
{
	return rd_left(r) ? -EBADMSG : 0;
}

void buf_init(struct buf *b, size_t max)
{
	b->data = NULL;
	b->len = 0;
	b->cap = 0;
	b->max = max;
}

void buf_reset(struct buf *b)
{
	mem_wipe(b->data, b->len);
	b->len = 0;
}

void buf_free(struct buf *b)
{
	mem_wipe(b->data, b->cap);
	free(b->data);
	buf_init(b, b->max);
}

/* Grow to hold @need bytes. realloc() is avoided so old copies are wiped. */
static int buf_grow(struct buf *b, size_t need)
{
	size_t cap = b->cap ? b->cap : BUF_FIRST_CAP;
	uint8_t *data;

	if (need <= b->cap)
		return 0;
	if (need > b->max)
		return -EMSGSIZE;

	while (cap < need)
		cap = cap > b->max / 2 ? b->max : cap * 2;
	if (cap > b->max)
		cap = b->max;

	data = malloc(cap);
	if (!data)
		return -ENOMEM;

	if (b->len)
		memcpy(data, b->data, b->len);
	mem_wipe(b->data, b->cap);
	free(b->data);

	b->data = data;
	b->cap = cap;

	return 0;
}

int buf_reserve(struct buf *b, size_t n, uint8_t **p)
{
	int ret;

	if (n > b->max - b->len)
		return -EMSGSIZE;

	ret = buf_grow(b, b->len + n);
	if (ret)
		return ret;

	*p = b->data ? b->data + b->len : NULL;
	b->len += n;

	return 0;
}

/*
 * Source data may lie inside the buf itself, which buf_grow() can move.
 * Sets @off to its offset in b->data, or SIZE_MAX if it lies elsewhere.
 * Data that starts inside but runs past b->len does not exist yet; no
 * data at all is never read, wherever it points.
 */
static int buf_offset_of(const struct buf *b, const void *p, size_t n,
			 size_t *off)
{
	uintptr_t start = (uintptr_t)b->data, at = (uintptr_t)p;

	*off = SIZE_MAX;
	if (!n || !b->data || at < start || at - start >= b->cap)
		return 0;
	if (at - start >= b->len || n > b->len - (at - start))
		return -EINVAL;
	*off = at - start;

	return 0;
}

static const void *buf_rebase(const struct buf *b, const void *p, size_t off)
{
	return off == SIZE_MAX ? p : b->data + off;
}

int buf_put_bytes(struct buf *b, const void *p, size_t n)
{
	uint8_t *dst;
	size_t off;
	int ret;

	ret = buf_offset_of(b, p, n, &off);
	if (ret)
		return ret;
	ret = buf_reserve(b, n, &dst);
	if (ret)
		return ret;
	p = buf_rebase(b, p, off);

	if (n)
		memcpy(dst, p, n);

	return 0;
}

int buf_put_u8(struct buf *b, uint8_t v)
{
	return buf_put_bytes(b, &v, 1);
}

int buf_put_bool(struct buf *b, bool v)
{
	return buf_put_u8(b, v ? 1 : 0);
}

int buf_put_u32(struct buf *b, uint32_t v)
{
	uint8_t p[BUF_U32_LEN];

	put_be32(p, v);

	return buf_put_bytes(b, p, sizeof(p));
}

int buf_put_u64(struct buf *b, uint64_t v)
{
	uint8_t p[BUF_U64_LEN];

	put_be32(p, v >> 32);
	put_be32(p + BUF_U32_LEN, v);

	return buf_put_bytes(b, p, sizeof(p));
}

int buf_put_string(struct buf *b, const void *p, size_t n)
{
	uint8_t *dst;
	size_t off;
	int ret;

	if (n > UINT32_MAX || n > SIZE_MAX - BUF_U32_LEN)
		return -EMSGSIZE;
	ret = buf_offset_of(b, p, n, &off);
	if (ret)
		return ret;

	ret = buf_reserve(b, n + BUF_U32_LEN, &dst);
	if (ret)
		return ret;
	p = buf_rebase(b, p, off);

	put_be32(dst, n);
	if (n)
		memcpy(dst + BUF_U32_LEN, p, n);

	return 0;
}

int buf_put_cstring(struct buf *b, const char *s)
{
	return buf_put_string(b, s, strlen(s));
}

/* @be is an unsigned big-endian value; it is stored in its shortest form. */
int buf_put_mpint(struct buf *b, const uint8_t *be, size_t n)
{
	size_t pad, total, off;
	uint8_t *dst;
	int ret;

	while (n && be[0] == 0) {
		be++;
		n--;
	}

	pad = n && (be[0] & MPINT_SIGN);
	if (n > UINT32_MAX - pad || n > SIZE_MAX - BUF_U32_LEN - pad)
		return -EMSGSIZE;
	total = n + pad;

	ret = buf_offset_of(b, be, n, &off);
	if (ret)
		return ret;
	ret = buf_reserve(b, total + BUF_U32_LEN, &dst);
	if (ret)
		return ret;
	be = buf_rebase(b, be, off);

	put_be32(dst, total);
	if (pad)
		dst[BUF_U32_LEN] = 0;
	if (n)
		memcpy(dst + BUF_U32_LEN + pad, be, n);

	return 0;
}

int buf_set_u32(struct buf *b, size_t off, uint32_t v)
{
	if (b->len < BUF_U32_LEN || off > b->len - BUF_U32_LEN)
		return -EINVAL;

	put_be32(b->data + off, v);

	return 0;
}

int buf_consume(struct buf *b, size_t n)
{
	if (n > b->len)
		return -EINVAL;
	if (!n)
		return 0;

	memmove(b->data, b->data + n, b->len - n);
	mem_wipe(b->data + b->len - n, n);
	b->len -= n;

	return 0;
}
