/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_CHANNEL_H
#define MACSSH_CORE_CHANNEL_H

/*
 * The channels of one connection (RFC 4254 section 5) on the client's
 * side, over a packet layer that is logged in: opens of any type, the
 * session's requests, data both ways within the windows, EOF and CLOSE.
 * What the server sends comes back as events, each for one channel.
 * Received data points into the packet layer's input, so the caller
 * copies it out before taking the next message, and says with
 * channel_consumed() when it has gone on, to open our window.
 *
 * Our number for a channel is its place in the table, which is used
 * again only once both sides have sent CLOSE for it (section 5.3). Any
 * error, in what the server sends or in sending, ends the table: every
 * later call returns the same error. So the caller sends data only while
 * the packet layer's output has room for it.
 *
 * While keys are renewed, no data may be sent, and our own messages
 * wait in the table, to be sent by channels_flush() once the exchange is
 * over: opens and their answers, window adjusts, EOF and CLOSE. So the
 * packet layer's hold (PACKET_HELD_MAX) is not filled by many channels.
 * Requests, and the answers to the server's requests and opens, still
 * go to that hold, so the caller sends few then; and a channel taken
 * from the server meanwhile takes no request until its answer has gone.
 *
 * The server may open channels only of the kinds the caller allows:
 * others are refused at once, as administratively prohibited if
 * macSSH knows the kind, else as unknown (section 5.1). One of a kind
 * allowed comes as an event, to be accepted or refused, then or later.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/kex.h"
#include "core/packet.h"
#include "util/buf.h"

/* Ours, as OpenSSH's: the window, and the most data in one message. */
#define CHANNEL_WINDOW		(2 * 1024 * 1024)
#define CHANNEL_PACKET		(32 * 1024)
/* Longer texts from the server are cut. */
#define CHANNEL_TEXT_MAX	256
/* Most channels at once, being opened, open or being closed. */
#define CHANNELS_MAX		1024
/* Most kinds of channel the server may be allowed to open. */
#define CHANNELS_KINDS_MAX	8

/* A terminal's size in characters, and in pixels, 0 if not known. */
struct channel_winsize {
	uint32_t cols, rows, width, height;
};

enum channel_event {
	CHANNEL_WAIT,
	CHANNEL_OPENED,		/* ours, confirmed */
	CHANNEL_REFUSED,	/* ours, refused: open_failure and text */
	CHANNEL_OPEN_REQUEST,	/* the server's, of a kind allowed */
	CHANNEL_DATA,		/* data, data_len: for stdout */
	CHANNEL_STDERR,		/* the same, for stderr */
	CHANNEL_EOF,		/* no more data comes */
	CHANNEL_REPLY,		/* to the oldest request: reply_ok */
	CHANNEL_EXIT,		/* exit_status or exit_signal is set */
	CHANNEL_CLOSED,		/* by both sides */
	CHANNEL_PASS,		/* not a channel's: the caller's */
};

enum channel_state {
	CHANNEL_OPENING,
	CHANNEL_ASKED,		/* the server's open, not answered yet */
	CHANNEL_OPEN,
	CHANNEL_DONE,		/* refused, or closed by both sides */
};

struct channels;

struct channel {
	struct channels *tab;
	uint32_t id;			/* ours, its place in the table */
	char kind[SSH_NAME_MAX + 1];	/* its channel type */
	enum channel_state state;
	uint32_t peer_id;
	/* What we may send now, and at most at once. */
	uint32_t send_window, send_max;
	/* What the server may still send, and what has gone on since. */
	uint32_t recv_window, consumed;
	bool eof_sent, eof_rcvd, close_sent;
	/* Freed by the caller before the end: dropped once it comes. */
	bool dropped;
	/* Our messages that wait for a key exchange to end, and an open. */
	unsigned int due;
	struct buf open_msg;
	/* Requests sent that want a reply, and the last reply. */
	unsigned int replies_due;
	bool reply_ok;
	const uint8_t *data;
	size_t data_len;
	/* How the remote command ended. */
	bool exited, core_dumped;
	uint32_t exit_status;
	char exit_signal[SSH_NAME_MAX + 1];
	/* Why the server would not open it. */
	uint32_t open_failure;
	char text[CHANNEL_TEXT_MAX + 1];
	/*
	 * The server's open: what its kind adds to the fields every open
	 * has, during the CHANNEL_OPEN_REQUEST event only.
	 */
	const uint8_t *open_data;
	size_t open_len;
	/* The client's: who takes its events. */
	void *owner;
};

struct channels {
	struct packet *p;
	const struct kex *k;		/* NULL for none */
	struct channel *slot[CHANNELS_MAX];
	size_t n;			/* slots in use */
	size_t n_due;			/* with messages waiting */
	/* The kinds the server may open. */
	char allowed[CHANNELS_KINDS_MAX][SSH_NAME_MAX + 1];
	size_t n_allowed;
	int err;
};

/* The channels over @p, whose key exchanges @k runs, if not NULL. */
void channels_init(struct channels *t, struct packet *p,
		   const struct kex *k);

/* Free every channel, without a word to the server. */
void channels_free(struct channels *t);

/*
 * Take a received message: an event, with @ch set to the channel it
 * concerns, or an error that stays. -EPROTO for a channel that is not
 * in use, or a message out of place in it.
 */
int channels_recv(struct channels *t, const uint8_t *pl, size_t len,
		  struct channel **ch);

/*
 * Send what waited for a key exchange to end, if it has. Until then,
 * and until this is called, channels_due() is true.
 */
int channels_flush(struct channels *t);
bool channels_due(const struct channels *t);

/*
 * Let the server open channels of @kind, or no longer. -ENOSPC if
 * CHANNELS_KINDS_MAX kinds are allowed already.
 */
int channels_allow(struct channels *t, const char *kind, bool allow);

/* The channel in use at *@i or after, and *@i past it; NULL at the end. */
struct channel *channels_next(const struct channels *t, size_t *i);

/*
 * Ask for a channel of type @kind, with the @len bytes at @extra after
 * the fields every open has (section 5.1). -EMFILE if the table is
 * full.
 */
int channel_open(struct channels *t, const char *kind, const void *extra,
		 size_t len, struct channel **ch);
int channel_open_session(struct channels *t, struct channel **ch);

/*
 * The client's end of a direct channel when it is no address, as for
 * -W: what OpenSSH sends (channels.c, port_open_helper), as some servers
 * check the form.
 */
#define CHANNEL_NO_ORIGIN	"127.0.0.1"
#define CHANNEL_NO_ORIGIN_PORT	65535

/*
 * Section 7.2: a TCP connection from the server to @host and @port,
 * for the client's end at @orig and @orig_port.
 */
int channel_open_direct_tcpip(struct channels *t, const char *host,
			      uint32_t port, const char *orig,
			      uint32_t orig_port, struct channel **ch);

/*
 * The same to the Unix socket @path at the server, section 2.4 of
 * OpenSSH's PROTOCOL. It has two reserved fields where the other has the
 * client's end, and OpenSSH's client gives that in them.
 */
int channel_open_direct_unix(struct channels *t, const char *path,
			     const char *orig, uint32_t orig_port,
			     struct channel **ch);

/*
 * Answer the server's open of @ch, in CHANNEL_ASKED: take it, with our
 * window and packet size, or refuse it for @reason (RFC 4250 section
 * 4.3) with @text, which frees @ch.
 */
int channel_accept(struct channel *ch);
int channel_refuse(struct channel *ch, uint32_t reason, const char *text);

/*
 * The caller is done with @ch. Once refused or closed by both sides it
 * is freed at once, and the server's open not yet answered is refused;
 * otherwise it is closed, and freed when the server's CLOSE comes, its
 * events dropped until then.
 */
int channel_free(struct channel *ch);

/*
 * The session's requests, each wanting a reply but window-change:
 * a pty with @term, its size and its terminal @modes (RFC 4254 section
 * 8), a variable, a command, or a shell.
 */
int channel_pty(struct channel *ch, const char *term,
		const struct channel_winsize *ws, const uint8_t *modes,
		size_t modes_len);
int channel_env(struct channel *ch, const char *name, const char *value);
int channel_exec(struct channel *ch, const char *command);
int channel_shell(struct channel *ch);
int channel_window_change(struct channel *ch,
			  const struct channel_winsize *ws);

/* How much data may be sent now: 0 when the window is shut. */
size_t channel_room(const struct channel *ch);

/* Send @len bytes, at most channel_room(). */
int channel_send(struct channel *ch, const void *data, size_t len);

/* @n bytes received have gone on: the server may send more. */
int channel_consumed(struct channel *ch, size_t n);

/* No more data from us; and the end. */
int channel_eof(struct channel *ch);
int channel_close(struct channel *ch);

#endif
