/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_LOOP_H
#define MACSSH_CLIENT_LOOP_H

/*
 * The event loop over one connection, once logged in. Each turn, the
 * server's messages go to the owners of their channels and to the
 * handlers of its global requests; then each part of the client does
 * what needs no wait, such as writing out what came and sending what
 * was read; then what waits is sent, and one wait covers the
 * connection and every part's descriptors; their results go back to
 * the parts. The loop runs while anything holds it.
 *
 * Callbacks return 0 or a negative errno, which ends the loop.
 */

#include <poll.h>
#include <stdbool.h>
#include <stddef.h>

#include "client/conn.h"
#include "core/channel.h"
#include "util/buf.h"

/* Most handlers of server opens and of global requests. */
#define LOOP_HANDLERS_MAX	CHANNELS_KINDS_MAX

struct loop;

/* What owns a channel: it gets every event of that channel. */
struct loop_owner_ops {
	int (*event)(struct loop *l, void *arg, struct channel *ch, int ev);
};

struct loop_owner {
	const struct loop_owner_ops *ops;
	void *arg;
};

/* A part of the client with descriptors of its own. */
struct loop_part_ops {
	/* What needs no wait, before the loop sends what waits. */
	int (*work)(struct loop *l, void *arg);
	/*
	 * Fill the part's @n descriptors at @fds, with fd -1 for any not
	 * wanted now, and lower *@timeout_ms if something is due sooner
	 * (-1 for no limit). Every part has worked by now and what they
	 * sent may have gone, so a part that could go on at once sets it
	 * to 0: nothing else may come to wake the loop.
	 */
	void (*pollfds)(struct loop *l, void *arg, struct pollfd *fds,
			size_t n, int *timeout_ms);
	/* The results of the wait for them, or of its timeout. */
	int (*process)(struct loop *l, void *arg, const struct pollfd *fds,
		       size_t n);
};

/* Embedded in the part's own state. */
struct loop_part {
	const struct loop_part_ops *ops;
	void *arg;
	size_t nfds;
	/*
	 * The loop's: whether the part is in, and where its descriptors
	 * are in this turn's wait, if it was in for that.
	 */
	bool added, polled;
	size_t at;
};

/*
 * A server's open of an allowed kind: the channel waits for an answer
 * (channel_accept() or channel_refuse()), now or later. One that is
 * taken gets its owner from loop_own().
 */
typedef int (*loop_open_fn)(struct loop *l, void *arg, struct channel *ch);

/*
 * A server's global request: 1 to answer with REQUEST_SUCCESS, 0 with
 * REQUEST_FAILURE, when it wants a reply. @r is at its own fields.
 */
typedef int (*loop_request_fn)(struct loop *l, void *arg, struct rd *r);

struct loop_open_handler {
	char kind[SSH_NAME_MAX + 1];
	loop_open_fn fn;
	void *arg;
};

struct loop_request_handler {
	char name[SSH_NAME_MAX + 1];
	loop_request_fn fn;
	void *arg;
};

struct loop {
	struct conn *c;
	/* The parts, and the array poll() takes: the connection's first. */
	struct loop_part **parts;
	size_t n_parts, parts_cap;
	/* Which part works first: the one after the last to fill the output. */
	size_t first;
	struct pollfd *fds;
	size_t fds_cap;
	struct loop_open_handler opens[LOOP_HANDLERS_MAX];
	size_t n_opens;
	struct loop_request_handler requests[LOOP_HANDLERS_MAX];
	size_t n_requests;
	unsigned int holds;
	int err;
	/* Turns taken, which a test counts. */
	unsigned long turns;
};

void loop_init(struct loop *l, struct conn *c);

/* Free what the loop holds; the parts and channels are their owners'. */
void loop_free(struct loop *l);

/*
 * Run until nothing holds the loop, a key exchange running then is
 * over, and what the channels held back for it has gone: 0, or the
 * error that ended it.
 */
int loop_run(struct loop *l);

/*
 * One turn of it without the wait, for one who waits for the connection
 * in another way: what has come is taken, and what may go is sent.
 */
int loop_turn(struct loop *l);

/* Hold the loop, or let it go. */
void loop_hold(struct loop *l);
void loop_release(struct loop *l);

/* End the loop with @err at its next turn. */
void loop_fail(struct loop *l, int err);

/*
 * Add a part with @p->nfds descriptors, or take it out, also from
 * within a callback; once out, it may be freed.
 */
int loop_add(struct loop *l, struct loop_part *p);
void loop_remove(struct loop *l, struct loop_part *p);

/* @o gets the events of @ch from now on. */
void loop_own(struct channel *ch, struct loop_owner *o);

/* Let the server open channels of @kind, which go to @fn. */
int loop_on_open(struct loop *l, const char *kind, loop_open_fn fn,
		 void *arg);

/* The server's global requests called @name go to @fn. */
int loop_on_request(struct loop *l, const char *name, loop_request_fn fn,
		    void *arg);

/*
 * Whether data may go into the channels now: no key exchange runs, and
 * little waits in the packet layer's output, which always keeps room
 * for what an exchange sends and holds.
 */
bool loop_may_send(const struct loop *l);

#endif
