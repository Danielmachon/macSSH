/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_PACKET_H
#define MACSSH_CORE_PACKET_H

/*
 * The binary packet protocol, RFC 4253 section 6:
 *
 *	uint32	packet_length
 *	byte	padding_length
 *	byte[]	payload
 *	byte[]	random padding, at least 4 bytes
 *
 * The packet layer does no I/O. Received bytes are fed in and whole
 * payloads come out; sent payloads become bytes for the caller to hand
 * to the transport. Any error in what was received ends the layer:
 * every later call returns the same error.
 *
 * Once keys are set for a direction, each packet there is sealed with
 * an AEAD cipher and followed by its tag. Padding then makes the
 * packet without its length a multiple of the cipher's block size
 * (RFC 5647 section 7.2, and the same for ChaCha20-Poly1305).
 *
 * Strict KEX (draft-ietf-sshm-strict-kex section 3) is required of
 * every peer, so its rules hold from the first packet: the first
 * received must be KEXINIT, and until the first NEWKEYS each way only
 * the key exchange's own messages pass, each once, and the received
 * NEWKEYS only after the peer's KEX_HYBRID_INIT, or its reply. A
 * DISCONNECT is returned at any time, so that its reason can be shown,
 * and ends the layer. Each NEWKEYS resets the sequence number in its
 * direction to 0, and the count of bytes under the key. A sequence
 * number never wraps: keys must be renewed first.
 *
 * Between a KEXINIT sent to renew keys and our NEWKEYS, only messages
 * of the transport and the exchange may go (RFC 4253 section 7.1):
 * others are held, as OpenSSH holds them, and sent in their order once
 * the new send key is set: so is any sent between NEWKEYS and the key.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto/crypto.h"
#include "util/buf.h"

/* The longest packet_length taken, as OpenSSH's PACKET_MAX_SIZE. */
#define PACKET_LEN_MAX		(256 * 1024)

/* The longest payload we send. */
#define PACKET_PAYLOAD_MAX	(PACKET_LEN_MAX - 1 - 255)

/* What may wait to be sent before packet_send() refuses more. */
#define PACKET_OUT_MAX		(4 * PACKET_LEN_MAX)

/*
 * What a key exchange may hold back: replies the peer's messages call
 * for, not data, which the caller holds itself while kex_busy().
 */
#define PACKET_HELD_MAX		(16 * 1024)

/* The largest block of our ciphers, AES's, and the least padding. */
#define PACKET_BLOCK_MAX	16
#define PACKET_PADDING_MIN	4

/* What a packet adds to its payload at most: length, padding, tag. */
#define PACKET_OVERHEAD_MAX \
	(BUF_U32_LEN + 1 + PACKET_BLOCK_MAX + PACKET_PADDING_MIN - 1 + \
	 CRYPTO_AEAD_TAG_LEN)

/*
 * What the held messages take in the output once sealed, at most, as
 * many one-byte messages: the caller keeps that free during a rekey.
 */
#define PACKET_HELD_SENT_MAX \
	(PACKET_HELD_MAX / (BUF_U32_LEN + 1) * (1 + PACKET_OVERHEAD_MAX))

/*
 * Told of each message as it is sealed to be sent (@sent) or taken in,
 * with its sequence number, for a trace of the connection.
 */
typedef void packet_trace_fn(void *arg, bool sent, uint32_t seq,
			     const uint8_t *payload, size_t len);

struct packet {
	/*
	 * Bytes are taken from the front of each buffer, at an offset,
	 * and moved down only once as many have been taken as remain.
	 */
	struct buf in;		/* received */
	size_t in_off;		/* where those not yet returned start */
	size_t in_used;		/* bytes of the packet last returned */
	struct buf out;		/* to send */
	size_t out_off;		/* where those not yet sent start */
	uint32_t recv_seq, send_seq;
	/* Bytes of whole packets since the last NEWKEYS each way. */
	uint64_t recv_bytes, send_bytes;
	/* Whether the initial key exchange is over, each way. */
	bool recv_kex_done, send_kex_done;
	/* The next packet is the peer's wrong guess, to be dropped. */
	bool drop_guess;
	/* From a KEXINIT renewing keys to the new send key: others wait. */
	bool holding;
	struct buf held;
	/* Which of its messages have come in. */
	unsigned int kex_seen;
	/*
	 * The server's side: KEX_HYBRID_INIT comes in and the reply goes
	 * out. Set before the first packet.
	 */
	bool server;
	/* NULL until keys are set; block is 0 then. */
	struct crypto_aead *recv_aead, *send_aead;
	size_t recv_block, send_block;
	int err;
	/* NULL for no trace. */
	packet_trace_fn *trace;
	void *trace_arg;
};

void packet_init(struct packet *p);
/* Free, with any keys. */
void packet_free(struct packet *p);

/*
 * Seal packets with @aead from the next one sent or received on. The
 * packet layer frees it, and the one it replaces. With the send key,
 * the messages held during the exchange are sent: an error then ends
 * the layer.
 */
int packet_set_send_key(struct packet *p, struct crypto_aead *aead);
void packet_set_recv_key(struct packet *p, struct crypto_aead *aead);

/* Tell @fn, with @arg, of every message from now on; NULL for none. */
void packet_set_trace(struct packet *p, packet_trace_fn *fn, void *arg);

/*
 * Free space for received bytes. packet_feed() takes at most this; once
 * it is 0, packet_next() makes room.
 */
size_t packet_room(const struct packet *p);

/* Add @len received bytes: -ENOBUFS if they do not fit. */
int packet_feed(struct packet *p, const uint8_t *data, size_t len);

/*
 * The next received payload, valid until the next packet_feed() or
 * packet_next(). Returns 0, -EAGAIN if no whole packet is in yet, or
 * an error: -EBADMSG for a malformed packet or a wrong tag, -EMSGSIZE
 * for one too long, -EPROTO for a message strict KEX does not allow,
 * -EOVERFLOW if the sequence number would wrap, and -ECONNRESET after a
 * DISCONNECT was returned. The length is checked
 * as soon as it is in, before the tag can be.
 */
int packet_next(struct packet *p, const uint8_t **payload, size_t *len);

/*
 * Drop the next packet received: the wrong guess of a KEXINIT with
 * first_kex_packet_follows (RFC 4253 section 7). It must be a message
 * of a method, 30 to 49, else -EPROTO ends the layer; strict KEX does
 * not count it as the exchange's message, but its sequence number is.
 */
void packet_drop_guess(struct packet *p);

/*
 * The sequence number of the message packet_next() returned last, as
 * UNIMPLEMENTED names it (RFC 4253 section 11.4); never a NEWKEYS.
 */
uint32_t packet_recv_seq(const struct packet *p);

/*
 * Make a packet of the @len bytes at @payload, to be sent, or hold it
 * while keys are renewed. -ENOBUFS if too much waits to be sent
 * already: hand that to the transport first. -ENOSPC, which ends the
 * layer, if more than PACKET_HELD_MAX would be held.
 * -EINVAL for a message not allowed before our first NEWKEYS (but a
 * DISCONNECT always is), and -EOVERFLOW if the sequence number would
 * wrap.
 */
int packet_send(struct packet *p, const uint8_t *payload, size_t len);

/*
 * The bytes waiting to be sent, and how many of them the transport
 * took: -EINVAL for more than were waiting.
 */
void packet_out(const struct packet *p, const uint8_t **data, size_t *len);
int packet_out_done(struct packet *p, size_t n);

#endif
