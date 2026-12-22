// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "internal.h"

/* Separate input and output: one pollfd each. */
#define FDIO_FDS	2
_Static_assert(FDIO_FDS <= TRANSPORT_POLLFDS_MAX, "fdio polls too many");

/* Set O_NONBLOCK on @fd, noting in @was_blocking if it was clear. */
static int set_nonblock(int fd, bool *was_blocking)
{
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -errno;

	*was_blocking = !(flags & O_NONBLOCK);

	return 0;
}

/*
 * The flags belong to the open file description, which others may
 * share, such as the shell that gave us stdin: leave it as it was.
 */
static void restore_blocking(int fd, bool was_blocking)
{
	int flags;

	if (fd < 0 || !was_blocking)
		return;

	flags = fcntl(fd, F_GETFL);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
}

int fdio_init(struct fdio *io, int in, int out)
{
	struct stat st;
	int err;

	io->in = in;
	io->out = out;
	io->out_is_socket = false;
	io->in_blocking = false;
	io->out_blocking = false;

	if (fstat(out, &st) < 0)
		return -errno;

	io->out_is_socket = S_ISSOCK(st.st_mode);
	err = set_nonblock(in, &io->in_blocking);
	if (err)
		return err;

	if (out != in) {
		err = set_nonblock(out, &io->out_blocking);
		if (err) {
			restore_blocking(in, io->in_blocking);
			io->in_blocking = false;
			return err;
		}
	}

	return 0;
}

/* errno after a failed read or write, as -EAGAIN or an error. */
static ssize_t io_error(void)
{
	if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
		return -EAGAIN;

	/* A virtual machine's connection that was reset. */
	if (errno == ENOTCONN)
		return -ECONNRESET;

	return -errno;
}

ssize_t fdio_read(struct fdio *io, void *buf, size_t len)
{
	ssize_t n = read(io->in, buf, len);

	return n < 0 ? io_error() : n;
}

ssize_t fdio_write(struct fdio *io, const void *buf, size_t len)
{
	ssize_t n;

	if (io->out_is_socket)
		n = send(io->out, buf, len, MSG_NOSIGNAL);
	else
		n = write(io->out, buf, len);

	if (n == 0)
		return -EAGAIN;

	return n < 0 ? io_error() : n;
}

int fdio_pollfds(const struct fdio *io, bool want_write,
		 struct pollfd *fds, size_t max)
{
	short out_events = want_write ? POLLOUT : 0;

	if (io->in == io->out) {
		if (max < 1)
			return -EINVAL;

		fds[0] = (struct pollfd){ io->in, POLLIN | out_events, 0 };
		return 1;
	}

	if (max < FDIO_FDS)
		return -EINVAL;

	/*
	 * An idle output is not polled at all: poll reports POLLERR on a
	 * pipe whose reader has gone even when asked for no events.
	 */
	fds[0] = (struct pollfd){ io->in, POLLIN, 0 };
	fds[1] = (struct pollfd){ want_write ? io->out : -1, POLLOUT, 0 };

	return FDIO_FDS;
}

int fdio_check(const struct pollfd *fds, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (fds[i].revents & POLLNVAL)
			return -EBADF;
	}

	return 0;
}

void fdio_close(struct fdio *io)
{
	restore_blocking(io->in, io->in_blocking);

	if (io->in >= 0)
		close(io->in);

	if (io->out >= 0 && io->out != io->in) {
		restore_blocking(io->out, io->out_blocking);
		close(io->out);
	}

	io->in = -1;
	io->out = -1;
}
