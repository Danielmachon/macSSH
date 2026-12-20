/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_BUF_H
#define MACSSH_UTIL_BUF_H

/*
 * SSH wire data types, RFC 4251 section 5.
 *
 * struct rd reads from memory it does not own. Every read checks the
 * remaining length and returns -EBADMSG if the data is short or
 * malformed; a failed read leaves the reader unchanged. Strings are
 * returned as pointers into the input, valid while the input is.
 *
 * struct buf is a growing output buffer with a hard size limit. Writes
 * past the limit return -EMSGSIZE and change nothing. The source of a
 * write may lie inside the buf, within its length; a source that runs
 * past the length gives -EINVAL. Memory is wiped before it is freed or
 * reused, so a buf may hold secrets.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 4251 section 6: longest algorithm or method name. */
#define SSH_NAME_MAX	64
/* Bytes of a uint32 and a uint64, as are the length of a string. */
#define BUF_U32_LEN	4
#define BUF_U64_LEN	8

struct rd {
	const uint8_t *data;
	size_t len;
	size_t off;
};

/* The big-endian uint32 at @p. */
static inline uint32_t buf_load_u32(const uint8_t p[BUF_U32_LEN])
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

/* Store @v at @p as a big-endian uint32. */
static inline void buf_store_u32(uint8_t p[BUF_U32_LEN], uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

void rd_init(struct rd *r, const void *data, size_t len);

static inline size_t rd_left(const struct rd *r)
{
	return r->len - r->off;
}

int rd_u8(struct rd *r, uint8_t *v);
int rd_bool(struct rd *r, bool *v);
int rd_u32(struct rd *r, uint32_t *v);
int rd_u64(struct rd *r, uint64_t *v);
int rd_bytes(struct rd *r, size_t n, const uint8_t **p);
int rd_string(struct rd *r, const uint8_t **p, size_t *len);
int rd_name_list(struct rd *r, const uint8_t **p, size_t *len);
int rd_mpint(struct rd *r, const uint8_t **p, size_t *len);
int rd_end(const struct rd *r);

/*
 * Walk a name-list returned by rd_name_list(). Returns true and sets
 * @name and @len to the next name, or false at the end of the list.
 */
bool name_list_next(const uint8_t **list, size_t *list_len,
		    const uint8_t **name, size_t *len);
bool name_list_has(const uint8_t *list, size_t list_len, const char *name);

struct buf {
	uint8_t *data;
	size_t len;
	size_t cap;
	size_t max;
};

void buf_init(struct buf *b, size_t max);
void buf_reset(struct buf *b);
void buf_free(struct buf *b);

int buf_reserve(struct buf *b, size_t n, uint8_t **p);
int buf_put_u8(struct buf *b, uint8_t v);
int buf_put_bool(struct buf *b, bool v);
int buf_put_u32(struct buf *b, uint32_t v);
int buf_put_u64(struct buf *b, uint64_t v);
int buf_put_bytes(struct buf *b, const void *p, size_t n);
int buf_put_string(struct buf *b, const void *p, size_t n);
int buf_put_cstring(struct buf *b, const char *s);
int buf_put_mpint(struct buf *b, const uint8_t *be, size_t n);
int buf_set_u32(struct buf *b, size_t off, uint32_t v);

/* Drop the first @n bytes, moving the rest to the front; -EINVAL past len. */
int buf_consume(struct buf *b, size_t n);

#endif
