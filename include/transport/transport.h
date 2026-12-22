/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TRANSPORT_TRANSPORT_H
#define MACSSH_TRANSPORT_TRANSPORT_H

/*
 * A transport is a reliable, ordered, two-way byte stream. No call
 * blocks except transport_wait(): reads and writes may be partial and
 * return -EAGAIN when they would block. The caller waits with
 * transport_wait(), or with poll() on the descriptors from
 * transport_pollfds() and the time from transport_timeout(), and then
 * calls transport_process().
 *
 * Functions return 0 or a negative errno value. read and write return
 * a byte count instead: read returns 0 once the peer has closed and
 * all its data has been read.
 */

#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/* The most descriptors one transport asks to poll. */
#define TRANSPORT_POLLFDS_MAX	8
/* What transport_desc() can hold. */
#define TRANSPORT_DESC_MAX	128

struct transport;

struct transport_ops {
	int (*connect)(struct transport *t);
	ssize_t (*read)(struct transport *t, void *buf, size_t len);
	ssize_t (*write)(struct transport *t, const void *buf, size_t len);
	int (*pollfds)(struct transport *t, bool want_write,
		       struct pollfd *fds, size_t max);
	int (*timeout)(const struct transport *t);
	int (*process)(struct transport *t, const struct pollfd *fds,
		       size_t n);
	void (*close)(struct transport *t);
	/* Only for those that send IP packets of their own. */
	void (*set_tos)(struct transport *t, int tos);
};

enum transport_state {
	TRANSPORT_NEW,
	TRANSPORT_CONNECTING,
	TRANSPORT_OPEN,
	TRANSPORT_FAILED,
};

/* Embedded at the start of each transport's own state. */
struct transport {
	const struct transport_ops *ops;
	enum transport_state state;
	/* What it is connected to, for messages. */
	char desc[TRANSPORT_DESC_MAX];
};

/*
 * Start connecting. The transport is open when transport_state() says
 * so; until then reads and writes return -EAGAIN. Can be called once.
 */
int transport_connect(struct transport *t);

enum transport_state transport_state(const struct transport *t);
const char *transport_desc(const struct transport *t);

/* Up to @len bytes; 0 at end of stream, -EAGAIN if none are ready. */
ssize_t transport_read(struct transport *t, void *buf, size_t len);

/* Up to @len bytes; -EAGAIN if none can be taken now. */
ssize_t transport_write(struct transport *t, const void *buf, size_t len);

/*
 * Fill @fds with what to poll for, asking for writability if
 * @want_write. Returns how many were filled, at most @max.
 */
int transport_pollfds(struct transport *t, bool want_write,
		      struct pollfd *fds, size_t max);

/*
 * Milliseconds until transport_process() must run even if no
 * descriptor is ready: 0 if it has work now, -1 if never.
 */
int transport_timeout(const struct transport *t);

/*
 * Act on the results of polling the @n descriptors from the last
 * transport_pollfds(), and on timeouts. An error here means the
 * transport failed; it can then only be closed.
 */
int transport_process(struct transport *t, const struct pollfd *fds,
		      size_t n);

/*
 * Mark the IP packets sent from now on, those of the connection attempts
 * too, with @tos: the byte IPv4 calls type of service and IPv6 traffic
 * class, whose upper six bits are the DSCP (RFC 2474). The system keeps
 * the lower two to itself. Best effort: nothing depends on it. Returns
 * whether there are such packets, as over TCP.
 */
bool transport_set_tos(struct transport *t, int tos);

/* Close and free; accepts NULL. */
void transport_close(struct transport *t);

/*
 * The one call that blocks: poll @t, and the @nextra descriptors at
 * @extra whose revents are set on return, for at most @timeout_ms
 * milliseconds (-1 for no limit), then run transport_process().
 */
int transport_wait(struct transport *t, bool want_write,
		   struct pollfd *extra, size_t nextra, int timeout_ms);

/*
 * Descriptor transport over @in and @out, which may be the same, such
 * as a connected socket, or stdin and stdout. They are made
 * non-blocking; once this succeeds the transport owns and closes them.
 */
int transport_fd_new(struct transport **t, int in, int out);

/*
 * How a TCP transport connects; all zero is as the system does it. The
 * strings are only read while it connects.
 */
struct tcp_opts {
	int family;	/* AF_INET or AF_INET6 for that one only */
	/* Where from: a name or number, or else an interface; or NULL. */
	const char *bind_address, *bind_interface;
	bool keepalive;	/* find out, in hours, that the peer is gone */
};

/*
 * TCP transport to @host and @port, a name or number each, connecting as
 * @opts says. That resolves the name, which blocks, then races its
 * addresses as RFC 8305 says: the families take turns, each address has
 * a quarter of a second, or until it fails, before the next one joins,
 * and the first to connect is taken. How long to wait in all is the
 * caller's to say. -ENOENT is a name with no address, and -EAGAIN one
 * that cannot be looked up for now: transport_desc() says why. For other
 * errors it names the address that failed last.
 */
int transport_tcp_new(struct transport **t, const char *host,
		      const char *port, const struct tcp_opts *opts);

/*
 * Command transport, like OpenSSH's ProxyCommand: /bin/sh -c
 * "exec @command" runs with its stdin and stdout on a socket to us,
 * and its stderr on ours. Closing ends the program's input, and gives
 * it half a second to pass on what it has and end by itself; then it
 * sends SIGHUP, and SIGKILL if the program has not ended at once. Only
 * the program is signalled, not others that @command starts.
 */
int transport_command_new(struct transport **t, const char *command);

/*
 * Memory transport: two connected ends in this process, for tests.
 * The options shape how bytes move. Zero, or NULL options, give 64 KiB
 * of buffer each way and no limit per read or write. Closing one end
 * is a sudden close: the other reads what was already sent, then the
 * end of the stream, and its writes fail with -EPIPE.
 */
struct transport_memory_opts {
	size_t capacity;	/* bytes buffered in each direction */
	size_t max_read;	/* bytes one read returns */
	size_t max_write;	/* bytes one write takes */
};

int transport_memory_pair(struct transport **a, struct transport **b,
			  const struct transport_memory_opts *opts);

#endif
