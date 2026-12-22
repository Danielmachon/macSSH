// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "client/explain.h"
#include "client/hostkeys.h"
#include "client/loop.h"
#include "client/pump.h"
#include "client/session.h"
#include "client/stdiofwd.h"
#include "client/tty.h"
#include "core/channel.h"
#include "util/log.h"

struct run {
	struct conn *c;
	const struct stdiofwd_opts *o;
	struct loop l;
	struct loop_owner own;
	struct channel *ch;
	struct pump pump;
	/* The host key update, after login. */
	struct hostkeys hk;
};

static int event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct run *r = arg;

	switch (ev) {
	case CHANNEL_REFUSED:
		return -ECONNREFUSED;
	case CHANNEL_OPENED:
		pump_start(&r->pump);
		return conn_no_more_sessions(r->c);
	default:
		return pump_event(&r->pump, ev);
	}
}

static const struct loop_owner_ops owner_ops = { .event = event };

/* The channel and its pump, then the loop. */
static int run_loop(struct run *r)
{
	const struct stdiofwd_opts *o = r->o;
	struct channels *t = &r->c->chans;
	const struct pump_opts po = {
		.in = o->in, .out = o->out, .err = -1,
		.out_name = "stdout",
		.end_together = true,
		.close_at_end = true,
		.close_if_gone = true,
		.hold = true,
	};
	int err;

	if (o->to->path[0])
		err = channel_open_direct_unix(t, o->to->path,
					       CHANNEL_NO_ORIGIN,
					       CHANNEL_NO_ORIGIN_PORT, &r->ch);
	else
		err = channel_open_direct_tcpip(t, o->to->host, o->to->port,
						CHANNEL_NO_ORIGIN,
						CHANNEL_NO_ORIGIN_PORT,
						&r->ch);

	if (err)
		return err;

	r->own = (struct loop_owner){ &owner_ops, r };
	loop_own(r->ch, &r->own);
	err = pump_init(&r->pump, &r->l, r->ch, &po);
	if (!err)
		err = hostkeys_watch(&r->hk, &r->l);

	return err ? err : loop_run(&r->l);
}

static void say_refused(const struct run *r)
{
	const struct fwdspec_end *to = r->o->to;

	if (to->path[0])
		log_err("%s would not connect to %s: %s", r->c->name, to->path,
			r->ch->text);
	else
		log_err("%s would not connect to %s port %u: %s", r->c->name,
			to->host, to->port, r->ch->text);
}

int stdiofwd_run(struct conn *c, const struct stdiofwd_opts *o)
{
	const int std[TTY_STD_FDS] = { o->in, o->out, o->err };
	struct run r = { .c = c, .o = o };
	int err, ret = SESSION_EXIT_ERROR;

	loop_init(&r.l, c);
	err = tty_start(std);
	if (err) {
		log_err("cannot set up stdin and stdout: %s", strerror(-err));
		goto out;
	}

	err = run_loop(&r);

	/* The host key update's state goes with this frame. */
	conn_forget(c, &r.hk);
	tty_restore();

	if (err == -ECONNREFUSED)
		say_refused(&r);
	else if (err)
		conn_explain(c, err);
	else if (!r.pump.out_gone)
		ret = EXIT_SUCCESS;

out:
	tty_end();
	pump_fini(&r.pump);

	/* The connection may go on, but not with an owner in this frame. */
	if (r.ch)
		channel_free(r.ch);

	loop_free(&r.l);

	return ret;
}
