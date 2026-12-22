// SPDX-License-Identifier: GPL-3.0-or-later

/* For environ, which SendEnv's patterns are matched against. */
#define _GNU_SOURCE

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include "client/explain.h"
#include "client/hostkeys.h"
#include "client/session.h"
#include "client/tty.h"
#include "client/ttymodes.h"
#include "core/channel.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"

/* Most variables SendEnv sends. */
#define ENV_MAX		64
/* The requests sent when the channel opens: a pty, variables, the command. */
#define REQUESTS_MAX	(1 + ENV_MAX + 1)
/* Exit status 255 aside, the low byte of the remote's is ours. */
#define EXIT_BYTE	0xff
/*
 * Output waiting to go, up to which stdin is read: another message of
 * data, what a key exchange sends, and what it held back, always fit
 * after it.
 */
#define OUT_LOW		CHANNEL_PACKET
_Static_assert(OUT_LOW + 2 * CHANNEL_PACKET + KEX_OUT_ROOM +
	       PACKET_HELD_SENT_MAX <= PACKET_OUT_MAX,
	       "room in the packet layer's output");

/* Our descriptors polled: stdin, stdout, stderr and SIGWINCH's pipe. */
enum {
	SLOT_IN, SLOT_OUT, SLOT_ERR, STD_SLOTS,
	SLOT_WINCH = STD_SLOTS, LOCAL_FDS,
};
/* What the session's requests were, so that each reply can be read. */
enum request { REQ_PTY, REQ_ENV, REQ_COMMAND };

struct run {
	struct conn *c;
	const struct session_opts *o;
	struct channel ch;
	/* The host key update, after login. */
	struct hostkeys hk;
	/* What waits for stdout and stderr: our window holds both. */
	struct buf out, err;
	/* Written out, or dropped, but not yet told to the channel. */
	size_t done;
	bool start_due, started, in_eof, eof_sent;
	/* The terminal's size has changed since the server heard of it. */
	bool resized;
	/* stdin is read only once poll() says so: a terminal blocks. */
	bool in_ready;
	/* stdout or stderr can no longer be written: what comes is dropped. */
	bool out_gone, err_gone;
	/* And some of the output is lost by that. */
	bool out_lost;
	enum request requests[REQUESTS_MAX];
	size_t n_requests, n_replies;
};

static bool busy(const struct run *r)
{
	return kex_busy(&r->c->k);
}

/* Whether stdin may be read: the channel and the transport have room. */
static bool may_read(const struct run *r)
{
	const uint8_t *data;
	size_t len;

	if (r->in_eof || !r->started || busy(r) || !channel_room(&r->ch))
		return false;

	packet_out(&r->c->p, &data, &len);

	return len <= OUT_LOW;
}

/* Send the variable "NAME=VALUE" at @s if one of @pats names it. */
static int put_env(struct run *r, const char *s,
		   const struct config_list *pats)
{
	const char *eq = strchr(s, '=');
	bool want = false;
	int err = 0;
	char *name;

	if (!eq || eq == s)
		return 0;

	name = strndup(s, eq - s);
	if (!name)
		return -ENOMEM;

	for (size_t i = 0; i < pats->n && !want; i++) {
		const char *pat = pats->item[i];

		want = match_pattern(pat, strlen(pat), name, false);
	}

	if (want) {
		err = channel_env(&r->ch, name, eq + 1);
		r->requests[r->n_requests++] = REQ_ENV;
	}

	free(name);

	return err;
}

/* The variables SendEnv's patterns name, as many as fit. */
static int send_env(struct run *r)
{
	const struct config_list *pats = &r->c->cfg->send_env;
	int err = 0;

	for (char **e = environ; !err && *e && r->n_requests < REQUESTS_MAX - 1;
	     e++)
		err = put_env(r, *e, pats);

	return err;
}

/* The size of the terminal @fd, in characters and pixels: 0, or -errno. */
static int term_size(int fd, struct channel_winsize *cs)
{
	struct winsize ws;

	if (ioctl(fd, TIOCGWINSZ, &ws))
		return -errno;

	cs->cols = ws.ws_col;
	cs->rows = ws.ws_row;
	cs->width = ws.ws_xpixel;
	cs->height = ws.ws_ypixel;

	return 0;
}

/* The channel is open: a pty, the variables, the command. */
static int start(struct run *r)
{
	const struct session_opts *o = r->o;
	int err = 0;

	r->start_due = false;

	if (o->tty) {
		const char *term = getenv("TERM");
		uint8_t modes[TTYMODES_MAX];
		struct channel_winsize ws;
		struct termios t;
		size_t n = 0;

		if (term_size(o->in, &ws))
			memset(&ws, 0, sizeof(ws));

		if (!tty_modes(o->in, &t))
			n = ttymodes_encode(&t, modes);
		else
			modes[n++] = 0;

		err = channel_pty(&r->ch, term ? term : "", &ws, modes, n);
		r->requests[r->n_requests++] = REQ_PTY;
	}

	if (!err)
		err = send_env(r);

	if (!err && o->command)
		err = channel_exec(&r->ch, o->command);
	else if (!err)
		err = channel_shell(&r->ch);

	r->requests[r->n_requests++] = REQ_COMMAND;

	return err;
}

static int reply(struct run *r)
{
	enum request req = r->requests[r->n_replies++];
	const char *name = r->c->name;

	if (req == REQ_COMMAND && r->ch.reply_ok) {
		r->started = true;
		return 0;
	}

	if (r->ch.reply_ok)
		return 0;

	if (req == REQ_PTY) {
		log_warn("%s: no pty: the server refused it", name);
	} else if (req == REQ_ENV) {
		log_debug("%s: a variable was refused", name);
	} else {
		log_err("%s refused to run %s", name,
			r->o->command ? "the command" : "a shell");

		/* Unless we have, as when no one reads its output. */
		return r->ch.close_sent ? 0 : channel_close(&r->ch);
	}

	return 0;
}

/* A global request, which wants a failure if a reply; and the rest. */
static int other(struct run *r, const uint8_t *pl, size_t len)
{
	uint8_t type, reply = SSH_MSG_REQUEST_FAILURE;
	const uint8_t *name;
	bool want_reply;
	struct rd rd;
	int err = 0;
	size_t n;

	rd_init(&rd, pl, len);
	if (rd_u8(&rd, &type))
		return -EBADMSG;

	/* The reply to our hostkeys-prove-00; any other is out of order. */
	if (type == SSH_MSG_REQUEST_SUCCESS || type == SSH_MSG_REQUEST_FAILURE)
		return r->c->reply_for == CONN_REPLY_PROVE ?
		       hostkeys_proved(&r->hk, r->c, pl, len) : -EPROTO;

	if (type != SSH_MSG_GLOBAL_REQUEST)
		return -EPROTO;

	if (rd_string(&rd, &name, &n) || rd_bool(&rd, &want_reply))
		return -EBADMSG;

	if (n == strlen(HOSTKEYS_ADVERT) && !memcmp(name, HOSTKEYS_ADVERT, n)) {
		err = hostkeys_offered(&r->hk, r->c, &rd);
		reply = SSH_MSG_REQUEST_SUCCESS;
	}

	if (!err && want_reply)
		err = packet_send(&r->c->p, &reply, 1);

	return err;
}

/* Data for stdout or stderr: kept until written, or dropped. */
static int keep(struct run *r, struct buf *b, bool gone)
{
	if (!gone)
		return buf_put_bytes(b, r->ch.data, r->ch.data_len);

	r->done += r->ch.data_len;

	return 0;
}

static int take(struct run *r, const uint8_t *pl, size_t len)
{
	int ev = channel_recv(&r->ch, pl, len);

	switch (ev) {
	case CHANNEL_OPENED:
		r->start_due = true;
		return 0;
	case CHANNEL_DATA:
		return keep(r, &r->out, r->out_gone);
	case CHANNEL_STDERR:
		return keep(r, &r->err, r->err_gone);
	case CHANNEL_REPLY:
		return reply(r);
	case CHANNEL_PASS:
		return other(r, pl, len);
	case CHANNEL_WAIT:
	case CHANNEL_EOF:
	case CHANNEL_EXIT:
	case CHANNEL_CLOSED:
		return 0;
	}

	return ev;
}

/*
 * Write what waits for @fd; what went is counted for the window. If it
 * cannot be written, as when its reader is gone, it is @gone: what
 * comes for it is dropped from then on, as OpenSSH drops it.
 */
static int flush(struct run *r, int fd, struct buf *b, bool *gone)
{
	const char *name = fd == r->o->out ? "stdout" : "stderr";
	ssize_t n;

	if (!b->len)
		return 0;

	n = write(fd, b->data, b->len);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;

	if (n < 0) {
		/* A reader that went away is no news; a full disk is. */
		if (errno == EPIPE) {
			log_debug("%s: %s", name, strerror(errno));
		} else {
			log_err("%s: %s", name, strerror(errno));
			r->out_lost |= fd == r->o->out;
		}

		*gone = true;
		n = b->len;
	}

	r->done += n;

	return buf_consume(b, n);
}

/*
 * Whether @err, from reading @fd, says that there is no input and never
 * was: nohup leaves a stdin that is open for writing only, and a terminal
 * gives EIO to a program in its background that no shell waits for.
 */
static bool never_read(int fd, int err)
{
	return err == EBADF || (err == EIO && isatty(fd));
}

static int read_in(struct run *r)
{
	size_t room = channel_room(&r->ch);
	uint8_t data[CHANNEL_PACKET];
	ssize_t n;
	int err;

	if (!r->in_ready || !may_read(r))
		return 0;

	r->in_ready = false;
	n = read(r->o->in, data, room < sizeof(data) ? room : sizeof(data));
	err = errno;
	if (n < 0 && (err == EAGAIN || err == EINTR))
		return 0;

	if (n < 0 && !never_read(r->o->in, err))
		return -err;

	if (n > 0)
		return channel_send(&r->ch, data, n);

	r->in_eof = true;

	return 0;
}

/* The size as it is now, however often it has changed. */
static int window_changed(struct run *r)
{
	struct channel_winsize ws;

	r->resized = false;

	if (!r->o->tty || r->ch.state != CHANNEL_OPEN || r->ch.close_sent ||
	    term_size(r->o->in, &ws))
		return 0;

	return channel_window_change(&r->ch, &ws);
}

/* Our side of the session, between messages. */
static int local(struct run *r)
{
	int err = flush(r, r->o->out, &r->out, &r->out_gone);

	if (!err)
		err = flush(r, r->o->err, &r->err, &r->err_gone);

	if (err || busy(r))
		return err;

	if (r->start_due)
		err = start(r);

	/* Its output can go nowhere: the command is ended. */
	if (!err && r->out_gone && r->ch.state == CHANNEL_OPEN &&
	    !r->ch.close_sent)
		err = channel_close(&r->ch);

	if (!err && r->done && r->ch.state == CHANNEL_OPEN) {
		err = channel_consumed(&r->ch, r->done);
		r->done = 0;
	}

	/* Before what was typed after it. */
	if (!err && r->resized && r->started)
		err = window_changed(r);

	if (!err)
		err = read_in(r);

	if (!err && r->in_eof && !r->eof_sent && r->ch.state == CHANNEL_OPEN) {
		r->eof_sent = true;
		err = channel_eof(&r->ch);
	}

	if (!err && kex_rekey_due(&r->c->k))
		err = kex_rekey(&r->c->k);

	return err;
}

static int loop(struct run *r)
{
	const uint8_t *pl;
	int err, timeout;
	size_t len;

	for (;;) {
		struct pollfd fds[LOCAL_FDS] = {
			[SLOT_IN] = { -1, POLLIN, 0 },
			[SLOT_OUT] = { -1, POLLOUT, 0 },
			[SLOT_ERR] = { -1, POLLOUT, 0 },
			[SLOT_WINCH] = { tty_winch_fd(), POLLIN, 0 },
		};

		while (!(err = conn_take(r->c, &pl, &len))) {
			err = take(r, pl, len);
			if (err)
				return err;
		}

		if (err != -EAGAIN)
			return err;

		err = local(r);

		/* What may be read depends on what is still to go out. */
		if (!err)
			err = conn_flush(r->c);

		if (err)
			return err;

		/* A CLOSE held by a key exchange goes before we end. */
		if (r->ch.state == CHANNEL_DONE && !r->out.len &&
		    !r->err.len && !busy(r))
			return 0;

		if (may_read(r))
			fds[SLOT_IN].fd = r->o->in;

		if (r->out.len)
			fds[SLOT_OUT].fd = r->o->out;

		if (r->err.len)
			fds[SLOT_ERR].fd = r->o->err;

		err = conn_alive(r->c, &timeout);
		if (!err)
			err = conn_wait(r->c, fds, ARRAY_SIZE(fds), timeout);

		if (err)
			return err;

		/* An end or an error is for read() to say. */
		if (fds[SLOT_IN].revents)
			r->in_ready = true;

		if (fds[SLOT_WINCH].revents & POLLIN) {
			tty_winch_clear();
			r->resized = true;
		}
	}
}

/* The exit status as OpenSSH gives it, and how it ended said. */
static int status(const struct run *r)
{
	const struct channel *ch = &r->ch;

	if (ch->exited && !ch->exit_signal[0])
		return ch->exit_status & EXIT_BYTE;

	/* Ended for want of a reader, which is ours to know. */
	if (ch->exited && !r->out_gone)
		log_err("%s: the command was ended by signal %s%s%s%s",
			r->c->name, ch->exit_signal,
			ch->core_dumped ? " (core dumped)" : "",
			ch->text[0] ? ": " : "", ch->text);

	return SESSION_EXIT_ERROR;
}

/*
 * The connection is gone: write out what came before that, for as long
 * as whoever reads it takes.
 */
static void drain(struct run *r)
{
	int err = 0;

	while (!err && (r->out.len || r->err.len)) {
		struct pollfd fds[] = {
			{ r->out.len ? r->o->out : -1, POLLOUT, 0 },
			{ r->err.len ? r->o->err : -1, POLLOUT, 0 },
		};

		if (poll(fds, ARRAY_SIZE(fds), -1) < 0 && errno != EINTR)
			return;

		err = flush(r, r->o->out, &r->out, &r->out_gone);
		if (!err)
			err = flush(r, r->o->err, &r->err, &r->err_gone);
	}
}

/*
 * Whether all of the command's output had come when the connection was
 * lost with @err, so that a status the server gave still holds: without
 * the output's end a part of it may be missing, which a status of 0 would
 * hide. If we ended the connection for what the server sent, none holds.
 */
static bool output_whole(const struct run *r, int err)
{
	bool lost = err == -ECONNRESET || err == -ETIMEDOUT || err == -ENOLINK;

	return lost && r->ch.eof_rcvd;
}

int session_run(struct conn *c, const struct session_opts *o)
{
	const int std[TTY_STD_FDS] = { o->in, o->out, o->err };
	struct run r = { .c = c, .o = o };
	int err, ret = SESSION_EXIT_ERROR;

	buf_init(&r.out, CHANNEL_WINDOW);
	buf_init(&r.err, CHANNEL_WINDOW);
	err = tty_start(std);
	if (err) {
		log_err("cannot set up the session: %s", strerror(-err));
		goto out;
	}

	if (o->tty)
		tty_enter_raw(o->in);

	err = channel_open(&r.ch, &c->p);
	if (!err)
		err = loop(&r);

	if (err)
		drain(&r);

	/* The session was over: how the connection ends changes nothing. */
	if (r.ch.state == CHANNEL_DONE && err != -ECONNREFUSED)
		err = 0;

	/* The terminal back first, for what is said now. */
	tty_restore();

	if (err == -ECONNREFUSED)
		log_err("%s would not open a session: %s", c->name, r.ch.text);
	else if (err)
		conn_explain(c, err);

	if (!err || output_whole(&r, err))
		ret = status(&r);

	/* A status of 0 would pass what is left of the output for all of it. */
	if (r.out_lost)
		ret = SESSION_EXIT_ERROR;

out:
	tty_end();
	buf_free(&r.out);
	buf_free(&r.err);

	return ret;
}
