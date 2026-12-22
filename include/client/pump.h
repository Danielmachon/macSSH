/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_PUMP_H
#define MACSSH_CLIENT_PUMP_H

/*
 * A channel bound to local descriptors, as a part of the event loop:
 * what is read from in goes into the channel, the channel's data to out
 * and its stderr data to err.
 *
 * Input is read into the pump's own buffer whenever that has room, also
 * while keys are renewed or the window is shut, and sent from it once
 * the pump is started, while the channel has room and the loop may
 * send. The end of input, or an error reading it, is our EOF, sent once
 * the buffer is empty. Output waits in buffers until it is written: our
 * window bounds them. What is written, or dropped because its reader is
 * gone, is given back to the server's window. A terminal is left alone
 * while a question is out on it: the answer is not the channel's input,
 * nor may its output alter what the person sees they answer.
 *
 * The pump does not own the channel: its owner gives it every event of
 * the channel with pump_event(). After CHANNEL_CLOSED or CHANNEL_REFUSED
 * the pump no longer uses the channel, which the owner may free at once;
 * output that still waits is written all the same. The descriptors are
 * the caller's too, to close after pump_fini().
 */

#include <stdbool.h>

#include "client/loop.h"
#include "core/channel.h"
#include "util/buf.h"

/* What the pump reads ahead of the channel. */
#define PUMP_IN_MAX	CHANNEL_PACKET

struct pump_opts {
	int in, out, err;	/* -1 for none; in and out may be one socket */
	/* What messages call out and err; NULL for the channel's number. */
	const char *out_name, *err_name;
	/* A socket out is shut down once the server's EOF came, all written. */
	bool shut_out;
	/*
	 * The server's EOF ends the input too: what was read by then goes,
	 * and our EOF after it.
	 */
	bool end_together;
	/* CLOSE once both ways have ended and all is written. */
	bool close_at_end;
	/* CLOSE once out can no longer be written. */
	bool close_if_gone;
	/* The loop runs until the channel is over and all is written. */
	bool hold;
};

struct pump {
	struct loop_part part;
	struct loop *l;
	struct channel *ch;	/* NULL once it is closed or refused */
	uint32_t id;		/* its number, for messages */
	struct pump_opts o;
	struct buf in, out, err;
	/* Written out, or dropped, but not yet told to the channel. */
	size_t done;
	bool started;		/* input may go into the channel */
	bool in_ready;		/* poll() said in may be read */
	bool in_eof, eof_sent;
	/* out or err can no longer be written: what comes is dropped. */
	bool out_gone, err_gone;
	bool out_shut;
	bool out_socket, err_socket;
	bool in_tty, out_tty, err_tty;
	bool holding;		/* the loop, for opts.hold */
};

/* Bind @ch to the descriptors @o names, as a part of @l. */
int pump_init(struct pump *p, struct loop *l, struct channel *ch,
	      const struct pump_opts *o);

/* Take the pump out of the loop and free its buffers. */
void pump_fini(struct pump *p);

/* Bytes already read from in, to go before what is read next. */
int pump_put(struct pump *p, const void *data, size_t len);

/* Input may go into the channel from now on. */
void pump_start(struct pump *p);

/* An event of the channel: its data, or its end; others do nothing. */
int pump_event(struct pump *p, int ev);

/* Whether all output has been written, or dropped. */
bool pump_drained(const struct pump *p);

#endif
