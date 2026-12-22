// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "internal.h"

struct fd_transport {
	struct transport t;
	struct fdio io;
};

static struct fd_transport *to_fd(const struct transport *t)
{
	return (struct fd_transport *)t;
}

static int fd_connect(struct transport *t)
{
	t->state = TRANSPORT_OPEN;

	return 0;
}

static ssize_t fd_read(struct transport *t, void *buf, size_t len)
{
	return fdio_read(&to_fd(t)->io, buf, len);
}

static ssize_t fd_write(struct transport *t, const void *buf, size_t len)
{
	return fdio_write(&to_fd(t)->io, buf, len);
}

static int fd_pollfds(struct transport *t, bool want_write,
		      struct pollfd *fds, size_t max)
{
	return fdio_pollfds(&to_fd(t)->io, want_write, fds, max);
}

static int fd_timeout(const struct transport *t)
{
	return -1;
}

static int fd_process(struct transport *t, const struct pollfd *fds,
		      size_t n)
{
	return fdio_check(fds, n);
}

static void fd_close(struct transport *t)
{
	struct fd_transport *ft = to_fd(t);

	fdio_close(&ft->io);
	free(ft);
}

static const struct transport_ops fd_ops = {
	.connect = fd_connect,
	.read = fd_read,
	.write = fd_write,
	.pollfds = fd_pollfds,
	.timeout = fd_timeout,
	.process = fd_process,
	.close = fd_close,
};

int transport_fd_new(struct transport **tp, int in, int out)
{
	struct fd_transport *ft;
	int err;

	*tp = NULL;

	if (in < 0 || out < 0)
		return -EBADF;

	ft = calloc(1, sizeof(*ft));
	if (!ft)
		return -ENOMEM;

	ft->t.ops = &fd_ops;
	ft->t.state = TRANSPORT_NEW;

	if (in == out)
		snprintf(ft->t.desc, sizeof(ft->t.desc), "descriptor %d", in);
	else
		snprintf(ft->t.desc, sizeof(ft->t.desc),
			 "descriptors %d and %d", in, out);

	err = fdio_init(&ft->io, in, out);
	if (err) {
		free(ft);
		return err;
	}

	*tp = &ft->t;

	return 0;
}
