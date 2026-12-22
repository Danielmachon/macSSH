// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "client/loop.h"
#include "core/ssh.h"

/*
 * Output waiting to go, up to which data is sent into the channels:
 * another message of data, what a key exchange sends, and what it held
 * back, always fit after it.
 */
#define LOOP_OUT_LOW	CHANNEL_PACKET
_Static_assert(LOOP_OUT_LOW + 2 * CHANNEL_PACKET + KEX_OUT_ROOM +
	       PACKET_HELD_SENT_MAX <= PACKET_OUT_MAX,
	       "room in the packet layer's output");
/* The arrays' first room, and how much larger the next is. */
#define LOOP_FIRST_CAP	8
#define LOOP_GROWTH	2

void loop_init(struct loop *l, struct conn *c)
{
	memset(l, 0, sizeof(*l));
	l->c = c;
}

void loop_free(struct loop *l)
{
	for (size_t i = 0; i < l->n_parts; i++) {
		if (l->parts[i])
			l->parts[i]->added = false;
	}

	free(l->parts);
	free(l->fds);
	l->parts = NULL;
	l->fds = NULL;
	l->n_parts = 0;
}

void loop_hold(struct loop *l)
{
	l->holds++;
}

void loop_release(struct loop *l)
{
	if (l->holds)
		l->holds--;
}

void loop_fail(struct loop *l, int err)
{
	if (!l->err)
		l->err = err;
}

/* Room for @n of @size bytes at *@p, which holds *@cap. */
static int grow(void **p, size_t *cap, size_t n, size_t size)
{
	size_t want = *cap ? *cap : LOOP_FIRST_CAP;
	void *q;

	if (n <= *cap)
		return 0;

	while (want < n)
		want *= LOOP_GROWTH;

	q = realloc(*p, want * size);
	if (!q)
		return -ENOMEM;

	*p = q;
	*cap = want;

	return 0;
}

int loop_add(struct loop *l, struct loop_part *p)
{
	int err;

	if (p->added)
		return -EINVAL;

	err = grow((void **)&l->parts, &l->parts_cap, l->n_parts + 1,
		   sizeof(*l->parts));
	if (err)
		return err;

	l->parts[l->n_parts++] = p;
	p->added = true;
	p->polled = false;

	return 0;
}

/* Its place is emptied now, and closed up at the next turn's start. */
void loop_remove(struct loop *l, struct loop_part *p)
{
	for (size_t i = 0; p->added && i < l->n_parts; i++) {
		if (l->parts[i] == p)
			l->parts[i] = NULL;
	}

	p->added = false;
}

static void close_up(struct loop *l)
{
	size_t n = 0;

	for (size_t i = 0; i < l->n_parts; i++) {
		if (l->parts[i])
			l->parts[n++] = l->parts[i];
	}

	l->n_parts = n;
}

void loop_own(struct channel *ch, struct loop_owner *o)
{
	ch->owner = o;
}

/* @name fits a handler's: a name as RFC 4251 section 6 has them. */
static int check_name(const char *name)
{
	size_t n = strlen(name);

	return n && n <= SSH_NAME_MAX ? 0 : -EINVAL;
}

int loop_on_open(struct loop *l, const char *kind, loop_open_fn fn,
		 void *arg)
{
	struct loop_open_handler *h;
	int err = check_name(kind);

	if (err)
		return err;

	if (l->n_opens == LOOP_HANDLERS_MAX)
		return -ENOSPC;

	err = channels_allow(&l->c->chans, kind, true);
	if (err)
		return err;

	h = &l->opens[l->n_opens++];
	strcpy(h->kind, kind);
	h->fn = fn;
	h->arg = arg;

	return 0;
}

int loop_on_request(struct loop *l, const char *name, loop_request_fn fn,
		    void *arg)
{
	struct loop_request_handler *h;
	int err = check_name(name);

	if (err)
		return err;

	if (l->n_requests == LOOP_HANDLERS_MAX)
		return -ENOSPC;

	h = &l->requests[l->n_requests++];
	strcpy(h->name, name);
	h->fn = fn;
	h->arg = arg;

	return 0;
}

bool loop_may_send(const struct loop *l)
{
	const uint8_t *data;
	size_t len;

	if (kex_busy(&l->c->k))
		return false;

	packet_out(&l->c->p, &data, &len);

	return len <= LOOP_OUT_LOW;
}

/*
 * The server's open of an allowed kind, for its handler: a kind is
 * allowed only through one, and were it gone, the open would be refused.
 */
static int server_open(struct loop *l, struct channel *ch)
{
	for (size_t i = 0; i < l->n_opens; i++) {
		if (!strcmp(l->opens[i].kind, ch->kind))
			return l->opens[i].fn(l, l->opens[i].arg, ch);
	}

	return channel_free(ch);
}

/* A global request from the server: answered, if it wants a reply. */
static int global_request(struct loop *l, const uint8_t *pl, size_t len)
{
	const uint8_t *name;
	uint8_t type, reply;
	bool want_reply;
	struct rd r;
	int ok = 0;
	size_t n;

	rd_init(&r, pl, len);
	if (rd_u8(&r, &type))
		return -EBADMSG;

	/* Anything else that comes now is out of place. */
	if (type != SSH_MSG_GLOBAL_REQUEST)
		return -EPROTO;

	if (rd_string(&r, &name, &n) || rd_bool(&r, &want_reply))
		return -EBADMSG;

	for (size_t i = 0; i < l->n_requests; i++) {
		struct loop_request_handler *h = &l->requests[i];

		if (n == strlen(h->name) && !memcmp(name, h->name, n)) {
			ok = h->fn(l, h->arg, &r);
			break;
		}
	}

	if (ok < 0 || !want_reply)
		return ok < 0 ? ok : 0;

	reply = ok ? SSH_MSG_REQUEST_SUCCESS : SSH_MSG_REQUEST_FAILURE;

	return packet_send(&l->c->p, &reply, 1);
}

static int dispatch(struct loop *l, const uint8_t *pl, size_t len)
{
	struct loop_owner *o;
	struct channel *ch;
	int ev;

	ev = channels_recv(&l->c->chans, pl, len, &ch);
	if (ev < 0)
		return ev;

	if (ev == CHANNEL_PASS)
		return global_request(l, pl, len);

	if (!ch)
		return 0;

	if (ev == CHANNEL_OPEN_REQUEST)
		return server_open(l, ch);

	o = ch->owner;
	if (o)
		return o->ops->event(l, o->arg, ch, ev);

	/* No one's: done with once it is. */
	if (ev == CHANNEL_CLOSED || ev == CHANNEL_REFUSED)
		return channel_free(ch);

	return 0;
}

/*
 * Each part's work. The output has room for little more than one
 * message of data, so the part that fills it goes last in the next
 * turn: one with much to send does not keep the others from sending.
 * Parts added meanwhile work too, those taken out do not.
 */
static int work_parts(struct loop *l)
{
	size_t n = l->n_parts, first = l->first < n ? l->first : 0;

	for (size_t i = 0; i < l->n_parts; i++) {
		size_t at = i < n ? (first + i) % n : i;
		struct loop_part *p = l->parts[at];
		bool room;
		int err;

		if (!p)
			continue;

		room = loop_may_send(l);
		err = p->ops->work(l, p->arg);
		if (err)
			return err;

		if (room && !loop_may_send(l))
			l->first = at + 1;
	}

	return 0;
}

/* Every message that has come, then what needs no wait. */
static int work(struct loop *l)
{
	struct conn *c = l->c;
	const uint8_t *pl;
	size_t len;
	int err;

	while (!(err = conn_take(c, &pl, &len))) {
		err = dispatch(l, pl, len);
		if (err)
			return err;
	}

	if (err != -EAGAIN)
		return err;

	if (!kex_busy(&c->k)) {
		err = channels_flush(&c->chans);
		if (!err && kex_rekey_due(&c->k))
			err = kex_rekey(&c->k);

		if (err)
			return err;
	}

	/* What the parts may do next depends on whether what they sent went. */
	err = work_parts(l);

	return err ? err : conn_flush(c);
}

/* Whether the loop may end: nothing holds it, nothing waits. */
static bool over(const struct loop *l)
{
	return !l->holds && !kex_busy(&l->c->k) &&
	       !channels_due(&l->c->chans);
}

/* Each part's descriptors after the connection's, and the timeout. */
static int gather(struct loop *l, size_t *n, int *timeout_ms)
{
	size_t total = TRANSPORT_POLLFDS_MAX + 1;
	int err;

	for (size_t i = 0; i < l->n_parts; i++)
		total += l->parts[i] ? l->parts[i]->nfds : 0;

	err = grow((void **)&l->fds, &l->fds_cap, total, sizeof(*l->fds));
	if (err)
		return err;

	err = conn_alive(l->c, timeout_ms);
	if (err)
		return err;

	/* The connection's, and its question's. */
	*n = TRANSPORT_POLLFDS_MAX;
	l->fds[(*n)++] = prompt_pollfd(&l->c->prompt);

	for (size_t i = 0; i < l->n_parts; i++) {
		struct loop_part *p = l->parts[i];

		if (!p)
			continue;

		p->at = *n;
		p->polled = true;

		for (size_t j = 0; j < p->nfds; j++)
			l->fds[*n + j] = (struct pollfd){ .fd = -1 };

		p->ops->pollfds(l, p->arg, l->fds + *n, p->nfds, timeout_ms);
		*n += p->nfds;
	}

	return 0;
}

/* The results, to the parts that were in the wait and are still in. */
static int results(struct loop *l)
{
	int err;

	err = prompt_process(&l->c->prompt, &l->fds[TRANSPORT_POLLFDS_MAX]);
	if (err)
		return err;

	for (size_t i = 0; i < l->n_parts; i++) {
		struct loop_part *p = l->parts[i];

		if (!p || !p->polled)
			continue;

		p->polled = false;
		err = p->ops->process(l, p->arg, l->fds + p->at, p->nfds);
		if (err)
			return err;
	}

	return 0;
}

int loop_turn(struct loop *l)
{
	int err;

	l->turns++;
	close_up(l);
	err = l->err;
	if (!err)
		err = work(l);

	return err ? err : l->err;
}

int loop_run(struct loop *l)
{
	for (;;) {
		const uint8_t *data;
		size_t n, out_len;
		int timeout, err;

		err = loop_turn(l);
		if (err || over(l))
			return err;

		err = gather(l, &n, &timeout);
		if (err)
			return err;

		packet_out(&l->c->p, &data, &out_len);
		err = transport_poll(l->c->t, out_len, l->fds,
				     n - TRANSPORT_POLLFDS_MAX, timeout);
		if (!err)
			err = results(l);

		if (err)
			return err;
	}
}
