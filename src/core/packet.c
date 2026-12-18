// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "core/packet.h"
#include "crypto/crypto.h"

/* Without a cipher, whole packets are a multiple of 8 bytes. */
#define PLAIN_BLOCK	8
#define PADDING_MIN	4

/* Room for the longest packet that may come in. */
#define PACKET_IN_MAX	(4 + PACKET_LEN_MAX)

void packet_init(struct packet *p)
{
	memset(p, 0, sizeof(*p));
	buf_init(&p->in, PACKET_IN_MAX);
	buf_init(&p->out, PACKET_OUT_MAX);
}

void packet_free(struct packet *p)
{
	buf_free(&p->in);
	buf_free(&p->out);
}

static int packet_fail(struct packet *p, int err)
{
	p->err = err;

	return err;
}

/*
 * Take @n more bytes from the front of @b, those before *@off being
 * taken already. They are moved down once at least as many have been
 * taken as remain, or with @all, so each byte moves at most once on
 * average however the bytes come and go.
 */
static int take(struct buf *b, size_t *off, size_t n, bool all)
{
	int err;

	if (n > b->len - *off)
		return -EINVAL;
	*off += n;
	if (!all && *off < b->len - *off)
		return 0;
	err = buf_consume(b, *off);
	if (!err)
		*off = 0;

	return err;
}

/* Drop the packet last returned, now that its payload may go. */
static int drop_used(struct packet *p, bool all)
{
	int err = take(&p->in, &p->in_off, p->in_used, all);

	if (err)
		return packet_fail(p, err);
	p->in_used = 0;

	return 0;
}

size_t packet_room(const struct packet *p)
{
	return p->in.max - p->in.len + p->in_off + p->in_used;
}

int packet_feed(struct packet *p, const uint8_t *data, size_t len)
{
	int err;

	if (p->err)
		return p->err;
	if (len > packet_room(p))
		return -ENOBUFS;
	err = drop_used(p, len > p->in.max - p->in.len);
	if (!err)
		err = buf_put_bytes(&p->in, data, len);

	return err ? packet_fail(p, err) : 0;
}

static uint32_t get_be32(const uint8_t *b)
{
	return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 |
	       (uint32_t)b[2] << 8 | b[3];
}

int packet_next(struct packet *p, const uint8_t **payload, size_t *len)
{
	uint8_t *in;
	size_t in_len;
	uint32_t plen;
	uint8_t pad;
	int err;

	if (p->err)
		return p->err;
	err = drop_used(p, false);
	if (err)
		return err;
	in_len = p->in.len - p->in_off;
	if (in_len < 4)
		return -EAGAIN;
	in = p->in.data + p->in_off;
	plen = get_be32(in);
	if (plen > PACKET_LEN_MAX)
		return packet_fail(p, -EMSGSIZE);
	/* The padding length, some payload and the padding. */
	if (plen < 1 + 1 + PADDING_MIN || (4 + plen) % PLAIN_BLOCK)
		return packet_fail(p, -EBADMSG);
	if (in_len - 4 < plen)
		return -EAGAIN;

	pad = in[4];
	if (pad < PADDING_MIN || pad > plen - 1 - 1)
		return packet_fail(p, -EBADMSG);
	*payload = in + 4 + 1;
	*len = plen - 1 - pad;
	p->in_used = 4 + plen;
	p->recv_seq++;

	return 0;
}

int packet_send(struct packet *p, const uint8_t *payload, size_t len)
{
	size_t pad, total;
	uint8_t *pkt;
	int err;

	if (p->err)
		return p->err;
	if (!len || len > PACKET_PAYLOAD_MAX)
		return -EINVAL;
	pad = PLAIN_BLOCK - (4 + 1 + len) % PLAIN_BLOCK;
	if (pad < PADDING_MIN)
		pad += PLAIN_BLOCK;
	total = 4 + 1 + len + pad;
	if (total > p->out.max - p->out.len + p->out_off)
		return -ENOBUFS;
	if (total > p->out.max - p->out.len) {
		err = take(&p->out, &p->out_off, 0, true);
		if (err)
			return packet_fail(p, err);
	}

	err = buf_reserve(&p->out, total, &pkt);
	if (err)
		return packet_fail(p, err);
	pkt[0] = (total - 4) >> 24;
	pkt[1] = (total - 4) >> 16;
	pkt[2] = (total - 4) >> 8;
	pkt[3] = total - 4;
	pkt[4] = pad;
	memcpy(pkt + 5, payload, len);
	err = crypto_random(pkt + 5 + len, pad);
	if (err) {
		p->out.len -= total;
		return packet_fail(p, err);
	}
	p->send_seq++;

	return 0;
}

void packet_out(const struct packet *p, const uint8_t **data, size_t *len)
{
	/* Nothing may be allocated yet. */
	*len = p->out.len - p->out_off;
	*data = *len ? p->out.data + p->out_off : NULL;
}

int packet_out_done(struct packet *p, size_t n)
{
	return take(&p->out, &p->out_off, n, false);
}
