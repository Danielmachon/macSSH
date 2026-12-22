/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TRANSPORT_INTERNAL_H
#define MACSSH_TRANSPORT_INTERNAL_H

/* Shared by the transports that move bytes over descriptors. */

#include <stdbool.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "transport/transport.h"

/*
 * A pair of non-blocking descriptors, possibly the same one. Writes to a
 * socket never raise SIGPIPE; for a pipe the program must ignore it.
 */
struct fdio {
	int in, out;
	bool out_is_socket;
	/* Whether each was blocking before, as it is left on close. */
	bool in_blocking, out_blocking;
};

/*
 * Take over @in and @out, making them non-blocking until fdio_close().
 * On failure they are left as they were.
 */
int fdio_init(struct fdio *io, int in, int out);
ssize_t fdio_read(struct fdio *io, void *buf, size_t len);
ssize_t fdio_write(struct fdio *io, const void *buf, size_t len);
int fdio_pollfds(const struct fdio *io, bool want_write,
		 struct pollfd *fds, size_t max);
/* -EBADF if a descriptor was not open. */
int fdio_check(const struct pollfd *fds, size_t n);
void fdio_close(struct fdio *io);

struct tcp_addr {
	struct sockaddr_storage addr;
	socklen_t len;
};

/*
 * Bind @fd, a socket of @family, to the source address @opts asks for, if
 * any. -EADDRNOTAVAIL if it is not one of this host's, or of @family.
 */
int tcp_bind_source(int fd, int family, const struct tcp_opts *opts);

/*
 * Have the address families among the @n addresses at @a take turns, as
 * RFC 8305 section 4 says, each in the order it has.
 */
void tcp_interleave(struct tcp_addr *a, size_t n);

/*
 * A TCP transport to the @n addresses at @addrs, raced as those of a name
 * are, for tests.
 */
int transport_tcp_new_addrs(struct transport **t,
			    const struct tcp_addr *addrs, size_t n,
			    const struct tcp_opts *opts);

#endif
