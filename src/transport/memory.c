// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "transport/transport.h"

#define DEFAULT_CAPACITY	65536

/* One direction: a ring buffer between a writer and a reader. */
struct mem_pipe {
	uint8_t *buf;
	size_t start, len;
	bool writer_closed, reader_closed;
};

struct mem_shared {
	struct mem_pipe pipe[2];
	size_t capacity, max_read, max_write;
	int refs;
};

/* End @side writes pipe[side] and reads pipe[!side]. */
struct mem_end {
	struct transport t;
	struct mem_shared *s;
	int side;
};

static struct mem_end *to_end(const struct transport *t)
{
	return (struct mem_end *)t;
}

static size_t min_limit(size_t n, size_t limit)
{
	return limit && limit < n ? limit : n;
}

static int mem_connect(struct transport *t)
{
	t->state = TRANSPORT_OPEN;

	return 0;
}

static ssize_t mem_read(struct transport *t, void *buf, size_t len)
{
	struct mem_end *e = to_end(t);
	size_t cap, n, first;
	struct mem_pipe *p;

	p = &e->s->pipe[!e->side];
	cap = e->s->capacity;

	if (!p->len)
		return p->writer_closed ? 0 : -EAGAIN;

	n = min_limit(min_limit(len, p->len), e->s->max_read);
	first = min_limit(n, cap - p->start);
	memcpy(buf, p->buf + p->start, first);
	memcpy((uint8_t *)buf + first, p->buf, n - first);
	p->start = (p->start + n) % cap;
	p->len -= n;

	return n;
}

static ssize_t mem_write(struct transport *t, const void *buf, size_t len)
{
	struct mem_end *e = to_end(t);
	size_t cap, n, at, first;
	struct mem_pipe *p;

	p = &e->s->pipe[e->side];
	cap = e->s->capacity;

	if (p->reader_closed)
		return -EPIPE;

	if (p->len == cap)
		return -EAGAIN;

	n = min_limit(min_limit(len, cap - p->len), e->s->max_write);
	at = (p->start + p->len) % cap;
	first = min_limit(n, cap - at);
	memcpy(p->buf + at, buf, first);
	memcpy(p->buf, (const uint8_t *)buf + first, n - first);
	p->len += n;

	return n;
}

/* No descriptors: the other end lives in this process. */
static int mem_pollfds(struct transport *t, bool want_write,
		       struct pollfd *fds, size_t max)
{
	return 0;
}

/* Ready now if there is something to read, or the end of the stream. */
static int mem_timeout(const struct transport *t)
{
	const struct mem_end *e = to_end(t);
	const struct mem_pipe *p;

	p = &e->s->pipe[!e->side];

	return p->len || p->writer_closed ? 0 : -1;
}

static int mem_process(struct transport *t, const struct pollfd *fds,
		       size_t n)
{
	return 0;
}

static void mem_free(struct mem_shared *s)
{
	free(s->pipe[0].buf);
	free(s->pipe[1].buf);
	free(s);
}

static void mem_close(struct transport *t)
{
	struct mem_end *e = to_end(t);
	struct mem_shared *s = e->s;

	s->pipe[e->side].writer_closed = true;
	s->pipe[!e->side].reader_closed = true;
	free(e);

	if (!--s->refs)
		mem_free(s);
}

static const struct transport_ops mem_ops = {
	.connect = mem_connect,
	.read = mem_read,
	.write = mem_write,
	.pollfds = mem_pollfds,
	.timeout = mem_timeout,
	.process = mem_process,
	.close = mem_close,
};

static struct mem_end *mem_end_new(struct mem_shared *s, int side)
{
	struct mem_end *e = calloc(1, sizeof(*e));

	if (!e)
		return NULL;

	e->t.ops = &mem_ops;
	e->t.state = TRANSPORT_NEW;
	snprintf(e->t.desc, sizeof(e->t.desc), "memory end %d", side);
	e->s = s;
	e->side = side;
	s->refs++;

	return e;
}

int transport_memory_pair(struct transport **a, struct transport **b,
			  const struct transport_memory_opts *opts)
{
	struct mem_end *ea = NULL, *eb = NULL;
	struct mem_shared *s;

	*a = NULL;
	*b = NULL;
	s = calloc(1, sizeof(*s));
	if (!s)
		return -ENOMEM;

	if (opts) {
		s->capacity = opts->capacity;
		s->max_read = opts->max_read;
		s->max_write = opts->max_write;
	}

	if (!s->capacity)
		s->capacity = DEFAULT_CAPACITY;

	s->pipe[0].buf = malloc(s->capacity);
	s->pipe[1].buf = malloc(s->capacity);
	if (!s->pipe[0].buf || !s->pipe[1].buf)
		goto fail;

	ea = mem_end_new(s, 0);
	if (!ea)
		goto fail;

	eb = mem_end_new(s, 1);
	if (!eb)
		goto fail;

	*a = &ea->t;
	*b = &eb->t;
	return 0;

fail:
	if (ea)
		mem_close(&ea->t);
	else
		mem_free(s);

	return -ENOMEM;
}
