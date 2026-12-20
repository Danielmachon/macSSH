// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "core/packet.h"
#include "core/ssh.h"
#include "crypto/crypto.h"

/* Without a cipher, whole packets are a multiple of 8 bytes. */
#define PLAIN_BLOCK	8
#define PADDING_MIN	4

/* Room for the longest packet that may come in. */
#define PACKET_IN_MAX	(4 + PACKET_LEN_MAX + CRYPTO_AEAD_TAG_LEN)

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
	crypto_aead_free(p->recv_aead);
	crypto_aead_free(p->send_aead);
	p->recv_aead = NULL;
	p->send_aead = NULL;
}

static size_t block_of(const struct crypto_aead *aead)
{
	return aead ? crypto_aead_block_len(crypto_aead_get_alg(aead)) : 0;
}

void packet_set_send_key(struct packet *p, struct crypto_aead *aead)
{
	crypto_aead_free(p->send_aead);
	p->send_aead = aead;
	p->send_block = block_of(aead);
}

void packet_set_recv_key(struct packet *p, struct crypto_aead *aead)
{
	crypto_aead_free(p->recv_aead);
	p->recv_aead = aead;
	p->recv_block = block_of(aead);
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

/* The packet_length of the packet at the start of the input. */
static int recv_length(struct packet *p, uint32_t *plen)
{
	const uint8_t *in = p->in.data + p->in_off;

	if (!p->recv_aead) {
		*plen = get_be32(in);
		return 0;
	}

	return crypto_aead_length(p->recv_aead, p->recv_seq, in, 4, plen);
}

/* Whether the padding fills whole blocks. */
static bool recv_aligned(const struct packet *p, uint32_t plen)
{
	if (!p->recv_aead)
		return (4 + plen) % PLAIN_BLOCK == 0;

	return plen % p->recv_block == 0;
}

/* The method's message that the peer sends, and the one we send. */
static uint8_t peer_method_msg(const struct packet *p)
{
	return p->server ? SSH_MSG_KEX_HYBRID_INIT : SSH_MSG_KEX_HYBRID_REPLY;
}

static uint8_t own_method_msg(const struct packet *p)
{
	return p->server ? SSH_MSG_KEX_HYBRID_REPLY : SSH_MSG_KEX_HYBRID_INIT;
}

/* The messages of the initial key exchange we may receive. */
static unsigned int kex_recv_bit(const struct packet *p, uint8_t type)
{
	if (type == SSH_MSG_KEXINIT)
		return 1;
	if (type == peer_method_msg(p))
		return 2;
	if (type == SSH_MSG_NEWKEYS)
		return 4;

	return 0;
}

/* Strict KEX rules for a received message of @type. */
static int recv_check(struct packet *p, uint8_t type)
{
	unsigned int bit = kex_recv_bit(p, type);

	/* It ends the connection, so it may come at any time. */
	if (type == SSH_MSG_DISCONNECT)
		return 0;
	if (!p->recv_kex_done) {
		if (!bit || p->kex_seen & bit)
			return -EPROTO;
		if (!p->kex_seen && type != SSH_MSG_KEXINIT)
			return -EPROTO;
		/* NEWKEYS only after the peer's message of the method. */
		if (type == SSH_MSG_NEWKEYS &&
		    !(p->kex_seen & kex_recv_bit(p, peer_method_msg(p))))
			return -EPROTO;
		p->kex_seen |= bit;
	}
	if (type == SSH_MSG_NEWKEYS) {
		p->recv_kex_done = true;
		p->recv_seq = 0;
		return 0;
	}
	if (p->recv_seq == UINT32_MAX)
		return -EOVERFLOW;
	p->recv_seq++;

	return 0;
}

int packet_next(struct packet *p, const uint8_t **payload, size_t *len)
{
	size_t tag = p->recv_aead ? CRYPTO_AEAD_TAG_LEN : 0;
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
	err = recv_length(p, &plen);
	if (err)
		return packet_fail(p, err);
	if (plen > PACKET_LEN_MAX)
		return packet_fail(p, -EMSGSIZE);
	/* The padding length, some payload and the padding. */
	if (plen < 1 + 1 + PADDING_MIN || !recv_aligned(p, plen))
		return packet_fail(p, -EBADMSG);
	if (in_len - 4 < plen + tag)
		return -EAGAIN;

	if (p->recv_aead) {
		err = crypto_aead_open(p->recv_aead, p->recv_seq, in,
				       4 + plen + tag, in, 4 + plen);
		if (err)
			return packet_fail(p, err);
	}
	pad = in[4];
	if (pad < PADDING_MIN || pad > plen - 1 - 1)
		return packet_fail(p, -EBADMSG);
	err = recv_check(p, in[4 + 1]);
	if (err)
		return packet_fail(p, err);
	*payload = in + 4 + 1;
	*len = plen - 1 - pad;
	p->in_used = 4 + plen + tag;
	if (in[4 + 1] == SSH_MSG_NEWKEYS)
		p->recv_bytes = 0;
	else
		p->recv_bytes += p->in_used;
	/* Nothing may follow a DISCONNECT. */
	if (in[4 + 1] == SSH_MSG_DISCONNECT)
		p->err = -ECONNRESET;

	return 0;
}

/* What we may send before our first NEWKEYS. */
/* A DISCONNECT too, as RFC 10042 asks when the exchange fails. */
static bool kex_send_ok(const struct packet *p, uint8_t type)
{
	return type == SSH_MSG_KEXINIT || type == own_method_msg(p) ||
	       type == SSH_MSG_NEWKEYS || type == SSH_MSG_DISCONNECT;
}

int packet_send(struct packet *p, const uint8_t *payload, size_t len)
{
	size_t block = p->send_aead ? p->send_block : PLAIN_BLOCK;
	size_t tag = p->send_aead ? CRYPTO_AEAD_TAG_LEN : 0;
	/* Without a cipher the length counts towards the blocks. */
	size_t counted = p->send_aead ? 1 + len : 4 + 1 + len;
	size_t pad, plen, total;
	uint8_t *pkt;
	int err;

	if (p->err)
		return p->err;
	if (!len || len > PACKET_PAYLOAD_MAX)
		return -EINVAL;
	if (!p->send_kex_done && !kex_send_ok(p, payload[0]))
		return -EINVAL;
	if (p->send_seq == UINT32_MAX && payload[0] != SSH_MSG_NEWKEYS)
		return -EOVERFLOW;
	pad = block - counted % block;
	if (pad < PADDING_MIN)
		pad += block;
	plen = 1 + len + pad;
	total = 4 + plen + tag;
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
	pkt[0] = plen >> 24;
	pkt[1] = plen >> 16;
	pkt[2] = plen >> 8;
	pkt[3] = plen;
	pkt[4] = pad;
	memcpy(pkt + 5, payload, len);
	err = crypto_random(pkt + 5 + len, pad);
	if (!err && p->send_aead)
		err = crypto_aead_seal(p->send_aead, p->send_seq, pkt,
				       4 + plen, pkt, total);
	if (err) {
		p->out.len -= total;
		return packet_fail(p, err);
	}
	if (payload[0] == SSH_MSG_NEWKEYS) {
		p->send_kex_done = true;
		p->send_seq = 0;
		p->send_bytes = 0;
	} else {
		p->send_seq++;
		p->send_bytes += total;
	}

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
