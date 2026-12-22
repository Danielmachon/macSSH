// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <poll.h>

#include "transport/transport.h"

int transport_connect(struct transport *t)
{
	int err;

	if (t->state != TRANSPORT_NEW)
		return -EINVAL;

	err = t->ops->connect(t);
	if (err)
		t->state = TRANSPORT_FAILED;

	return err;
}

enum transport_state transport_state(const struct transport *t)
{
	return t->state;
}

const char *transport_desc(const struct transport *t)
{
	return t->desc;
}

const char *transport_why(const struct transport *t)
{
	return t->why;
}

/* Reads and writes need an open transport; while connecting, wait. */
static int io_check(const struct transport *t, size_t len)
{
	if (!len)
		return -EINVAL;

	switch (t->state) {
	case TRANSPORT_OPEN:
		return 0;
	case TRANSPORT_CONNECTING:
		return -EAGAIN;
	default:
		return -ENOTCONN;
	}
}

/* Any error but -EAGAIN ends the transport. */
static ssize_t io_result(struct transport *t, ssize_t n)
{
	if (n < 0 && n != -EAGAIN)
		t->state = TRANSPORT_FAILED;

	return n;
}

ssize_t transport_read(struct transport *t, void *buf, size_t len)
{
	int err = io_check(t, len);

	if (err)
		return err;

	return io_result(t, t->ops->read(t, buf, len));
}

ssize_t transport_write(struct transport *t, const void *buf, size_t len)
{
	int err = io_check(t, len);

	if (err)
		return err;

	return io_result(t, t->ops->write(t, buf, len));
}

int transport_pollfds(struct transport *t, bool want_write,
		      struct pollfd *fds, size_t max)
{
	int n;

	if (t->state != TRANSPORT_OPEN && t->state != TRANSPORT_CONNECTING)
		return 0;

	n = t->ops->pollfds(t, want_write, fds, max);
	if (n < 0)
		t->state = TRANSPORT_FAILED;

	return n;
}

int transport_timeout(const struct transport *t)
{
	if (t->state != TRANSPORT_OPEN && t->state != TRANSPORT_CONNECTING)
		return -1;

	return t->ops->timeout(t);
}

int transport_process(struct transport *t, const struct pollfd *fds,
		      size_t n)
{
	int err;

	if (t->state != TRANSPORT_OPEN && t->state != TRANSPORT_CONNECTING)
		return t->state == TRANSPORT_FAILED ? -ENOTCONN : 0;

	err = t->ops->process(t, fds, n);
	if (err)
		t->state = TRANSPORT_FAILED;

	return err;
}

void transport_close(struct transport *t)
{
	if (t)
		t->ops->close(t);
}

/* The sooner of two poll timeouts, where -1 means none. */
static int sooner(int a, int b)
{
	if (a < 0)
		return b;

	if (b < 0)
		return a;

	return a < b ? a : b;
}

int transport_poll(struct transport *t, bool want_write, struct pollfd *fds,
		   size_t nextra, int timeout_ms)
{
	size_t all = TRANSPORT_POLLFDS_MAX + nextra;
	int n = 0, ret;

	if (t) {
		n = transport_pollfds(t, want_write, fds,
				      TRANSPORT_POLLFDS_MAX);
		timeout_ms = sooner(timeout_ms, transport_timeout(t));
	}

	if (n < 0)
		return n;

	/* What the transport left unused, poll() passes over. */
	for (size_t i = n; i < TRANSPORT_POLLFDS_MAX; i++)
		fds[i] = (struct pollfd){ .fd = -1 };

	ret = poll(fds, all, timeout_ms);
	if (ret < 0 && errno != EINTR)
		return -errno;

	/* Nothing is ready; timeouts are still due. */
	for (size_t i = 0; ret <= 0 && i < all; i++)
		fds[i].revents = 0;

	return t ? transport_process(t, fds, n) : 0;
}

int transport_wait(struct transport *t, bool want_write,
		   struct pollfd *extra, size_t nextra, int timeout_ms)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX + TRANSPORT_WAIT_EXTRA_MAX];
	int err;

	if (nextra > TRANSPORT_WAIT_EXTRA_MAX)
		return -EINVAL;

	for (size_t i = 0; i < nextra; i++)
		fds[TRANSPORT_POLLFDS_MAX + i] = extra[i];

	err = transport_poll(t, want_write, fds, nextra, timeout_ms);

	for (size_t i = 0; i < nextra; i++)
		extra[i].revents = fds[TRANSPORT_POLLFDS_MAX + i].revents;

	return err;
}
