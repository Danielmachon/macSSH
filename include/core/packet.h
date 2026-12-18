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
 */

#include <stddef.h>
#include <stdint.h>

#include "util/buf.h"

/* The longest packet_length taken, as OpenSSH's PACKET_MAX_SIZE. */
#define PACKET_LEN_MAX		(256 * 1024)

/* The longest payload we send. */
#define PACKET_PAYLOAD_MAX	(PACKET_LEN_MAX - 1 - 255)

/* What may wait to be sent before packet_send() refuses more. */
#define PACKET_OUT_MAX		(4 * PACKET_LEN_MAX)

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
	int err;
};

void packet_init(struct packet *p);
void packet_free(struct packet *p);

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
 * an error: -EBADMSG for a malformed packet, -EMSGSIZE for one too
 * long. The length is checked as soon as it is in.
 */
int packet_next(struct packet *p, const uint8_t **payload, size_t *len);

/*
 * Make a packet of the @len bytes at @payload, to be sent. -ENOBUFS if
 * too much waits to be sent already: hand that to the transport first.
 */
int packet_send(struct packet *p, const uint8_t *payload, size_t len);

/*
 * The bytes waiting to be sent, and how many of them the transport
 * took: -EINVAL for more than were waiting.
 */
void packet_out(const struct packet *p, const uint8_t **data, size_t *len);
int packet_out_done(struct packet *p, size_t n);

#endif
