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
#include "client/loop.h"
#include "client/pump.h"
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
/* The session's own descriptor polled: SIGWINCH's. */
#define SESSION_FDS	1

/* What the session's requests were, so that each reply can be read. */
enum request { REQ_PTY, REQ_ENV, REQ_COMMAND };

struct run {
	struct conn *c;
	const struct session_opts *o;
	struct loop l;
	/* The channel's owner, and the part for SIGWINCH and the start. */
	struct loop_owner own;
	struct loop_part part;
	struct channel *ch;
	struct pump pump;
	/* The host key update, after login. */
	struct hostkeys hk;
	bool start_due, started;
	/* Closed by both sides; and the loop let go once all is written. */
	bool closed, released;
	enum request requests[REQUESTS_MAX];
	size_t n_requests, n_replies;
};

/* The variables SendEnv's patterns name. */
static int send_env(struct run *r)
{
	const struct config_list *pats = &r->c->cfg->send_env;
	int err = 0;

	for (char **e = environ; !err && *e && r->n_requests < REQUESTS_MAX - 1;
	     e++) {
		const char *eq = strchr(*e, '=');
		char name[SSH_NAME_MAX + 1];
		bool want = false;
		size_t n;

		n = eq ? (size_t)(eq - *e) : 0;
		if (!n || n > SSH_NAME_MAX)
			continue;

		memcpy(name, *e, n);
		name[n] = '\0';

		for (size_t i = 0; i < pats->n && !want; i++) {
			const char *pat = pats->item[i];

			want = match_pattern(pat, strlen(pat), name, false);
		}

		if (!want)
			continue;

		err = channel_env(r->ch, name, eq + 1);
		r->requests[r->n_requests++] = REQ_ENV;
	}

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

		err = channel_pty(r->ch, term ? term : "", &ws, modes, n);
		r->requests[r->n_requests++] = REQ_PTY;
	}

	if (!err)
		err = send_env(r);

	if (!err && o->command)
		err = channel_exec(r->ch, o->command);
	else if (!err)
		err = channel_shell(r->ch);

	r->requests[r->n_requests++] = REQ_COMMAND;

	return err;
}

static int reply(struct run *r)
{
	enum request req = r->requests[r->n_replies++];
	const char *name = r->c->name;

	if (req == REQ_COMMAND && r->ch->reply_ok) {
		r->started = true;
		pump_start(&r->pump);
		return 0;
	}

	if (r->ch->reply_ok)
		return 0;

	if (req == REQ_PTY) {
		log_warn("%s: no pty: the server refused it", name);
	} else if (req == REQ_ENV) {
		log_debug("%s: a variable was refused", name);
	} else {
		log_err("%s refused to run %s", name,
			r->o->command ? "the command" : "a shell");
		return channel_close(r->ch);
	}

	return 0;
}

/* The server's list of its host keys. */
static int host_keys(struct loop *l, void *arg, struct rd *rd)
{
	struct run *r = arg;
	int err;

	err = hostkeys_offered(&r->hk, r->c, rd);

	return err ? err : 1;
}

/* The session channel's events; its data is the pump's. */
static int event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct run *r = arg;

	switch (ev) {
	case CHANNEL_REFUSED:
		return -ECONNREFUSED;
	case CHANNEL_OPENED:
		r->start_due = true;
		return conn_no_more_sessions(r->c);
	case CHANNEL_REPLY:
		return reply(r);
	case CHANNEL_CLOSED:
		r->closed = true;
		return pump_event(&r->pump, ev);
	default:
		return pump_event(&r->pump, ev);
	}
}

static const struct loop_owner_ops session_owner_ops = { .event = event };

static int window_changed(struct run *r)
{
	struct channel_winsize ws;

	tty_winch_clear();

	if (!r->o->tty || !r->started || r->ch->state != CHANNEL_OPEN ||
	    term_size(r->o->in, &ws))
		return 0;

	return channel_window_change(r->ch, &ws);
}

/* Closed by both sides, and all its output written. */
static bool may_end(const struct run *r)
{
	return r->closed && !r->released && pump_drained(&r->pump);
}

/*
 * The requests once the channel is open, unless the server has closed
 * it meanwhile, as it may during a key exchange; and the loop let go
 * once the channel is closed and all its output written.
 */
static int session_work(struct loop *l, void *arg)
{
	struct run *r = arg;
	struct channel *ch;

	ch = r->ch;
	if (ch->state != CHANNEL_OPEN || ch->close_sent)
		r->start_due = false;

	if (r->start_due && !kex_busy(&r->c->k))
		return start(r);

	if (may_end(r)) {
		r->released = true;
		loop_release(l);
	}

	return 0;
}

static void session_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			    size_t n, int *timeout_ms)
{
	fds[0] = (struct pollfd){ tty_winch_fd(), POLLIN, 0 };

	/* The pump may have written the last after our turn to work. */
	if (may_end(arg))
		*timeout_ms = 0;
}

static int session_process(struct loop *l, void *arg,
			   const struct pollfd *fds, size_t n)
{
	struct run *r = arg;

	return fds[0].revents & POLLIN ? window_changed(r) : 0;
}

static const struct loop_part_ops session_part_ops = {
	.work = session_work,
	.pollfds = session_pollfds,
	.process = session_process,
};

/* The exit status as OpenSSH gives it, and how it ended said. */
static int status(const struct run *r)
{
	const struct channel *ch = r->ch;

	if (ch->exited && !ch->exit_signal[0])
		return ch->exit_status & EXIT_BYTE;

	/* Ended for want of a reader, which is ours to know. */
	if (ch->exited && !r->pump.out_gone)
		log_err("%s: the command was ended by signal %s%s%s%s",
			r->c->name, ch->exit_signal,
			ch->core_dumped ? " (core dumped)" : "",
			ch->text[0] ? ": " : "", ch->text);

	return SESSION_EXIT_ERROR;
}

/* The channel, its pump and the session's part, then the loop. */
static int run_loop(struct run *r)
{
	const struct session_opts *o = r->o;
	const struct pump_opts po = {
		.in = o->in, .out = o->out, .err = o->err,
		.out_name = "stdout", .err_name = "stderr",
		/* Its output can go nowhere: the command is ended. */
		.close_if_gone = true,
	};
	int err;

	err = channel_open_session(&r->c->chans, &r->ch);
	if (err)
		return err;

	r->own = (struct loop_owner){ &session_owner_ops, r };
	loop_own(r->ch, &r->own);
	err = pump_init(&r->pump, &r->l, r->ch, &po);
	if (!err) {
		r->part.ops = &session_part_ops;
		r->part.arg = r;
		r->part.nfds = SESSION_FDS;
		err = loop_add(&r->l, &r->part);
	}

	if (!err)
		err = loop_on_request(&r->l, HOSTKEYS_ADVERT, host_keys, r);

	if (err)
		return err;

	loop_hold(&r->l);

	return loop_run(&r->l);
}

int session_run(struct conn *c, const struct session_opts *o)
{
	const int std[TTY_STD_FDS] = { o->in, o->out, o->err };
	struct run r = { .c = c, .o = o };
	int err, ret = SESSION_EXIT_ERROR;

	loop_init(&r.l, c);
	err = tty_start(std);
	if (err) {
		log_err("cannot set up the session: %s", strerror(-err));
		goto out;
	}

	if (o->tty)
		tty_enter_raw(o->in);

	err = run_loop(&r);

	/* The host key update's state goes with this frame. */
	conn_forget(c, &r.hk);

	/* The terminal back first, for what is said now. */
	tty_restore();

	if (err == -ECONNREFUSED)
		log_err("%s would not open a session: %s", c->name, r.ch->text);
	else if (err)
		conn_explain(c, err);
	else
		ret = status(&r);

out:
	tty_end();
	pump_fini(&r.pump);

	/* The connection may go on, but not with an owner in this frame. */
	if (r.ch)
		channel_free(r.ch);

	loop_remove(&r.l, &r.part);
	loop_free(&r.l);

	return ret;
}
