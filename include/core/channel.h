/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_CHANNEL_H
#define MACSSH_CORE_CHANNEL_H

/*
 * One session channel (RFC 4254) on the client's side, over a packet
 * layer that is logged in: open, the session's requests, data both
 * ways within the windows, EOF and CLOSE. What the server sends comes
 * back as events. Received data points into the packet layer's input,
 * so the caller copies it out before taking the next message, and says
 * with channel_consumed() when it has gone on, to open our window.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/packet.h"
#include "util/buf.h"

/* Ours, as OpenSSH's: the window, and the most data in one message. */
#define CHANNEL_WINDOW		(2 * 1024 * 1024)
#define CHANNEL_PACKET		(32 * 1024)
/* Longer texts from the server are cut. */
#define CHANNEL_TEXT_MAX	256

/* A terminal's size in characters, and in pixels, 0 if not known. */
struct channel_winsize {
	uint32_t cols, rows, width, height;
};

enum channel_event {
	CHANNEL_WAIT,
	CHANNEL_OPENED,
	CHANNEL_DATA,		/* data, data_len: for stdout */
	CHANNEL_STDERR,		/* the same, for stderr */
	CHANNEL_EOF,		/* no more data comes */
	CHANNEL_REPLY,		/* to the oldest request: reply_ok */
	CHANNEL_EXIT,		/* exit_status or exit_signal is set */
	CHANNEL_CLOSED,		/* by both sides */
	CHANNEL_PASS,		/* not the channel's: the caller's */
};

enum channel_state {
	CHANNEL_IDLE,
	CHANNEL_OPENING,
	CHANNEL_OPEN,
	CHANNEL_DONE,		/* closed */
};

struct channel {
	struct packet *p;
	enum channel_state state;
	uint32_t peer_id;
	/* What we may send now, and at most at once. */
	uint32_t send_window, send_max;
	/* What the server may still send, and what has gone on since. */
	uint32_t recv_window, consumed;
	bool eof_sent, eof_rcvd, close_sent;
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
	int err;
};

/* Ask for a session channel over @p. */
int channel_open(struct channel *ch, struct packet *p);

/*
 * Take a received message: an event, or an error that stays.
 * -ECONNREFUSED if the server would not open the channel.
 */
int channel_recv(struct channel *ch, const uint8_t *pl, size_t len);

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
