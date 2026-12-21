// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "core/packet.h"
#include "core/ssh.h"
#include "crypto/crypto.h"

/* Without a cipher, whole packets are a multiple of 8 bytes. */
#define PLAIN_BLOCK	8
#define PADDING_MIN	PACKET_PADDING_MIN

/* uint32 packet_length, byte padding_length, payload, padding. */
#define PACKET_LENGTH_LEN	BUF_U32_LEN
#define PACKET_PAD_OFF		PACKET_LENGTH_LEN
#define PACKET_PAYLOAD_OFF	(PACKET_PAD_OFF + 1)

/* The numbers of a key exchange method's own messages (RFC 4250 4.1.2). */
#define METHOD_MSG_FIRST	30
#define METHOD_MSG_LAST		49

/* Room for the longest packet that may come in. */
#define PACKET_IN_MAX \
	(PACKET_LENGTH_LEN + PACKET_LEN_MAX + CRYPTO_AEAD_TAG_LEN)

/* The messages of the first exchange seen so far, in kex_seen. */
enum {
	KEX_SEEN_KEXINIT	= 1 << 0,
	KEX_SEEN_METHOD		= 1 << 1,	/* the method's own message */
	KEX_SEEN_NEWKEYS	= 1 << 2,
};

void packet_init(struct packet *p)
{
	memset(p, 0, sizeof(*p));
	buf_init(&p->in, PACKET_IN_MAX);
	buf_init(&p->out, PACKET_OUT_MAX);
	buf_init(&p->held, PACKET_HELD_MAX);
}

void packet_free(struct packet *p)
{
	buf_free(&p->in);
	buf_free(&p->out);
	buf_free(&p->held);
	crypto_aead_free(p->recv_aead);
	crypto_aead_free(p->send_aead);
	p->recv_aead = NULL;
	p->send_aead = NULL;
}

static size_t block_of(const struct crypto_aead *aead)
{
	return aead ? crypto_aead_block_len(crypto_aead_get_alg(aead)) : 0;
}

static int packet_fail(struct packet *p, int err)
{
	p->err = err;

	return err;
}

void packet_set_trace(struct packet *p, packet_trace_fn *fn, void *arg)
{
	p->trace = fn;
	p->trace_arg = arg;
}

/* The messages held while keys were renewed, in their order. */
static int release(struct packet *p)
{
	const uint8_t *pl;
	struct rd r;
	int err = 0;
	size_t len;

	rd_init(&r, p->held.data, p->held.len);
	while (!err && rd_left(&r)) {
		err = rd_string(&r, &pl, &len);
		if (!err)
			err = packet_send(p, pl, len);
	}

	buf_reset(&p->held);

	return err ? packet_fail(p, err) : 0;
}

int packet_set_send_key(struct packet *p, struct crypto_aead *aead)
{
	crypto_aead_free(p->send_aead);
	p->send_aead = aead;
	p->send_block = block_of(aead);
	p->holding = false;

	return p->held.len ? release(p) : 0;
}

void packet_set_recv_key(struct packet *p, struct crypto_aead *aead)
{
	crypto_aead_free(p->recv_aead);
	p->recv_aead = aead;
	p->recv_block = block_of(aead);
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

/* The packet_length of the packet at the start of the input. */
static int recv_length(struct packet *p, uint32_t *plen)
{
	const uint8_t *in = p->in.data + p->in_off;

	if (!p->recv_aead) {
		*plen = buf_load_u32(in);
		return 0;
	}

	return crypto_aead_length(p->recv_aead, p->recv_seq, in,
				  PACKET_LENGTH_LEN, plen);
}

/* Whether the padding fills whole blocks. */
static bool recv_aligned(const struct packet *p, uint32_t plen)
{
	if (!p->recv_aead)
		return (PACKET_LENGTH_LEN + plen) % PLAIN_BLOCK == 0;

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
		return KEX_SEEN_KEXINIT;

	if (type == peer_method_msg(p))
		return KEX_SEEN_METHOD;

	if (type == SSH_MSG_NEWKEYS)
		return KEX_SEEN_NEWKEYS;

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

void packet_drop_guess(struct packet *p)
{
	p->drop_guess = true;
}

/* The wrong guess of @type, @used bytes in: gone, and the next taken. */
static int skip_guess(struct packet *p, uint8_t type, size_t used,
		      const uint8_t **payload, size_t *len)
{
	p->drop_guess = false;

	if (type < METHOD_MSG_FIRST || type > METHOD_MSG_LAST)
		return packet_fail(p, -EPROTO);

	if (p->recv_seq == UINT32_MAX)
		return packet_fail(p, -EOVERFLOW);

	p->recv_seq++;
	p->recv_bytes += used;
	p->in_used = used;

	return packet_next(p, payload, len);
}

int packet_next(struct packet *p, const uint8_t **payload, size_t *len)
{
	size_t tag = p->recv_aead ? CRYPTO_AEAD_TAG_LEN : 0;
	uint32_t plen, seq;
	size_t in_len;
	uint8_t *in;
	uint8_t pad;
	int err;

	if (p->err)
		return p->err;

	err = drop_used(p, false);
	if (err)
		return err;

	in_len = p->in.len - p->in_off;
	if (in_len < PACKET_LENGTH_LEN)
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

	if (in_len - PACKET_LENGTH_LEN < plen + tag)
		return -EAGAIN;

	if (p->recv_aead) {
		err = crypto_aead_open(p->recv_aead, p->recv_seq, in,
				       PACKET_LENGTH_LEN + plen + tag, in,
				       PACKET_LENGTH_LEN + plen);
		if (err)
			return packet_fail(p, err);
	}

	pad = in[PACKET_PAD_OFF];
	if (pad < PADDING_MIN || pad > plen - 1 - 1)
		return packet_fail(p, -EBADMSG);

	if (p->drop_guess)
		return skip_guess(p, in[PACKET_PAYLOAD_OFF],
				  PACKET_LENGTH_LEN + plen + tag, payload, len);

	/* Its number, before recv_check() counts it or NEWKEYS resets it. */
	seq = p->recv_seq;
	err = recv_check(p, in[PACKET_PAYLOAD_OFF]);
	if (err)
		return packet_fail(p, err);

	*payload = in + PACKET_PAYLOAD_OFF;
	*len = plen - 1 - pad;
	p->in_used = PACKET_LENGTH_LEN + plen + tag;

	if (p->trace)
		p->trace(p->trace_arg, false, seq, *payload, *len);

	if (in[PACKET_PAYLOAD_OFF] == SSH_MSG_NEWKEYS)
		p->recv_bytes = 0;
	else
		p->recv_bytes += p->in_used;

	/* Nothing may follow a DISCONNECT. */
	if (in[PACKET_PAYLOAD_OFF] == SSH_MSG_DISCONNECT)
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

/*
 * What may go while keys are renewed (RFC 4253 section 7.1): the
 * transport's messages but the service ones, and the exchange's.
 */
static bool rekey_send_ok(uint8_t type)
{
	return type < SSH_MSG_USERAUTH_REQUEST &&
	       type != SSH_MSG_SERVICE_REQUEST &&
	       type != SSH_MSG_SERVICE_ACCEPT;
}

/* Counted on as each came in, so one past the message taken last. */
uint32_t packet_recv_seq(const struct packet *p)
{
	return p->recv_seq - 1;
}

/*
 * Keep a message to send once the new send key is set. A full queue
 * cannot drain before then, so it ends the layer.
 */
static int hold(struct packet *p, const uint8_t *payload, size_t len)
{
	if (BUF_U32_LEN + len > p->held.max - p->held.len)
		return packet_fail(p, -ENOSPC);

	return buf_put_string(&p->held, payload, len);
}

int packet_send(struct packet *p, const uint8_t *payload, size_t len)
{
	size_t block = p->send_aead ? p->send_block : PLAIN_BLOCK;
	size_t tag = p->send_aead ? CRYPTO_AEAD_TAG_LEN : 0;
	/* Without a cipher the length counts towards the blocks. */
	size_t counted = p->send_aead ? 1 + len : PACKET_PAYLOAD_OFF + len;
	size_t pad, plen, total;
	uint8_t *pkt;
	int err;

	if (p->err)
		return p->err;

	if (!len || len > PACKET_PAYLOAD_MAX)
		return -EINVAL;

	if (!p->send_kex_done && !kex_send_ok(p, payload[0]))
		return -EINVAL;

	if (p->holding && !rekey_send_ok(payload[0]))
		return hold(p, payload, len);

	if (p->send_seq == UINT32_MAX && payload[0] != SSH_MSG_NEWKEYS)
		return -EOVERFLOW;

	pad = block - counted % block;
	if (pad < PADDING_MIN)
		pad += block;

	plen = 1 + len + pad;
	total = PACKET_LENGTH_LEN + plen + tag;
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

	buf_store_u32(pkt, plen);
	pkt[PACKET_PAD_OFF] = pad;
	memcpy(pkt + PACKET_PAYLOAD_OFF, payload, len);
	err = crypto_random(pkt + PACKET_PAYLOAD_OFF + len, pad);
	if (!err && p->send_aead)
		err = crypto_aead_seal(p->send_aead, p->send_seq, pkt,
				       PACKET_LENGTH_LEN + plen, pkt, total);

	if (err) {
		p->out.len -= total;
		return packet_fail(p, err);
	}

	if (p->trace)
		p->trace(p->trace_arg, true, p->send_seq, payload, len);

	if (payload[0] == SSH_MSG_KEXINIT && p->send_kex_done)
		p->holding = true;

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
