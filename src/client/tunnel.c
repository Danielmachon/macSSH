// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client/explain.h"
#include "client/tunnel.h"
#include "util/log.h"

/*
 * What came and is read is moved out only once it is more than what is
 * left, so the buffer may need twice the window.
 */
#define TUNNEL_IN_MAX		(2 * CHANNEL_WINDOW)
/* How much of each name the description has room for. */
#define TUNNEL_NAME_SHOWN	50

struct tunnel {
	struct transport t;
	struct loop *l;			/* the outer connection's */
	struct loop_owner own;
	struct channel *ch;		/* NULL once it is closed */
	char *host;
	uint16_t port;
	/* What came, of which all before @off is read. */
	struct buf in;
	size_t off;
	bool ended;			/* no more comes after that */
	bool want_write;		/* at the last pollfds() */
	int timeout;			/* the outer keepalive's */
};

static struct tunnel *to_tunnel(const struct transport *t)
{
	return (struct tunnel *)t;
}

/*
 * The outer connection failed with @err, which only it can explain: for
 * the one inside, whose own server did nothing wrong, the way is gone.
 */
static int outer_failed(struct tunnel *u, int err)
{
	conn_explain(u->l->c, err);

	return -ENOLINK;
}

static int keep(struct tunnel *u, const struct channel *ch)
{
	return buf_put_bytes(&u->in, ch->data, ch->data_len);
}

static int refused(struct tunnel *u, struct channel *ch)
{
	log_err("%s would not connect to %s port %u: %s", u->l->c->name,
		u->host, u->port, ch->text);
	u->ch = NULL;
	u->ended = true;
	u->t.state = TRANSPORT_FAILED;

	return channel_free(ch);
}

static int event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct tunnel *u = arg;

	switch (ev) {
	case CHANNEL_OPENED:
		u->t.state = TRANSPORT_OPEN;

		/* As OpenSSH's -W, which its ProxyJump runs. */
		return conn_no_more_sessions(l->c);
	case CHANNEL_REFUSED:
		return refused(u, ch);
	case CHANNEL_DATA:
		return keep(u, ch);
	case CHANNEL_STDERR:
		/* A TCP connection has none: dropped. */
		return channel_consumed(ch, ch->data_len);
	case CHANNEL_EOF:
		u->ended = true;
		return 0;
	case CHANNEL_CLOSED:
		u->ch = NULL;
		u->ended = true;
		return channel_free(ch);
	default:
		return 0;
	}
}

static const struct loop_owner_ops owner_ops = { .event = event };

static int tunnel_connect(struct transport *t)
{
	struct tunnel *u = to_tunnel(t);
	int err;

	err = channel_open_direct_tcpip(&u->l->c->chans, u->host, u->port,
					CHANNEL_NO_ORIGIN,
					CHANNEL_NO_ORIGIN_PORT, &u->ch);
	if (err)
		return err;

	u->own = (struct loop_owner){ &owner_ops, u };
	loop_own(u->ch, &u->own);
	t->state = TRANSPORT_CONNECTING;

	return 0;
}

static ssize_t tunnel_read(struct transport *t, void *buf, size_t len)
{
	struct tunnel *u = to_tunnel(t);
	size_t n = u->in.len - u->off;
	int err = 0;

	if (!n)
		return u->ended ? 0 : -EAGAIN;

	if (n > len)
		n = len;

	memcpy(buf, u->in.data + u->off, n);
	u->off += n;

	if (u->off >= u->in.len - u->off) {
		err = buf_consume(&u->in, u->off);
		u->off = 0;
	}

	/* The server may send as much more; that goes with the next turn. */
	if (!err && u->ch)
		err = channel_consumed(u->ch, n);

	return err ? err : (ssize_t)n;
}

/* How much may go into the channel now. */
static size_t room(const struct tunnel *u)
{
	return u->ch && loop_may_send(u->l) ? channel_room(u->ch) : 0;
}

static ssize_t tunnel_write(struct transport *t, const void *buf, size_t len)
{
	struct tunnel *u = to_tunnel(t);
	size_t n = room(u);
	int err;

	if (!u->ch || u->ch->close_sent)
		return -EPIPE;

	if (!n)
		return -EAGAIN;

	if (n > len)
		n = len;

	err = channel_send(u->ch, buf, n);
	if (!err)
		err = conn_flush(u->l->c);

	return err ? outer_failed(u, err) : (ssize_t)n;
}

/* What the outer connection waits for, once its own output has gone. */
static int tunnel_pollfds(struct transport *t, bool want_write,
			  struct pollfd *fds, size_t max)
{
	struct tunnel *u = to_tunnel(t);
	struct conn *c = u->l->c;
	const uint8_t *data;
	size_t len;
	int err, n;

	u->want_write = want_write;
	err = conn_alive(c, &u->timeout);
	if (!err)
		err = conn_flush(c);

	if (err)
		return outer_failed(u, err);

	packet_out(&c->p, &data, &len);

	n = transport_pollfds(c->t, len, fds, max);

	return n < 0 ? outer_failed(u, n) : n;
}

/*
 * Nothing to wait for if there is something to read, or if the caller
 * has something to write that would go: the output may have emptied
 * since it last tried.
 */
static int tunnel_timeout(const struct transport *t)
{
	const struct tunnel *u = to_tunnel(t);
	int outer;

	if (u->t.state == TRANSPORT_OPEN &&
	    (u->in.len > u->off || u->ended || (u->want_write && room(u))))
		return 0;

	outer = transport_timeout(u->l->c->t);
	if (outer < 0 || (u->timeout >= 0 && u->timeout < outer))
		return u->timeout;

	return outer;
}

static int tunnel_process(struct transport *t, const struct pollfd *fds,
			  size_t n)
{
	struct tunnel *u = to_tunnel(t);
	int err;

	err = transport_process(u->l->c->t, fds, n);
	if (!err)
		err = loop_turn(u->l);

	if (err)
		return outer_failed(u, err);

	return t->state == TRANSPORT_FAILED ? -ECONNREFUSED : 0;
}

static void tunnel_close(struct transport *t)
{
	struct tunnel *u = to_tunnel(t);

	/*
	 * Our CLOSE goes if it can go now; what is wrong with the outer
	 * connection is for the one who closes that to find.
	 */
	if (u->ch && !channel_free(u->ch))
		(void)conn_flush(u->l->c);

	buf_free(&u->in);
	free(u->host);
	free(u);
}

static const struct transport_ops tunnel_ops = {
	.connect = tunnel_connect,
	.read = tunnel_read,
	.write = tunnel_write,
	.pollfds = tunnel_pollfds,
	.timeout = tunnel_timeout,
	.process = tunnel_process,
	.close = tunnel_close,
};

int transport_tunnel_new(struct transport **tp, struct loop *l,
			 const char *host, uint16_t port)
{
	struct tunnel *u;

	*tp = NULL;
	u = calloc(1, sizeof(*u));
	if (!u)
		return -ENOMEM;

	u->host = strdup(host);
	if (!u->host) {
		free(u);
		return -ENOMEM;
	}

	u->t.ops = &tunnel_ops;
	u->t.state = TRANSPORT_NEW;
	snprintf(u->t.desc, sizeof(u->t.desc), "%.*s port %u through %.*s",
		 TUNNEL_NAME_SHOWN, host, port, TUNNEL_NAME_SHOWN, l->c->name);
	u->l = l;
	u->port = port;
	u->timeout = -1;
	buf_init(&u->in, TUNNEL_IN_MAX);
	*tp = &u->t;

	return 0;
}
