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
#include <stdint.h>
#include <sys/types.h>

/* The most descriptors one transport asks to poll. */
#define TRANSPORT_POLLFDS_MAX	2
/* What transport_desc() can hold: names and an address. */
#define TRANSPORT_DESC_MAX	1024
/* And transport_why(): what the system says of an error. */
#define TRANSPORT_WHY_MAX	128
/*
 * How many proxy commands a process runs inside of, in its environment,
 * and how many may run inside each other. OpenSSH counts in the same
 * variable since 10.7, so the limit holds for a mix of the two as well.
 */
#define TRANSPORT_DEPTH_ENV	"SSH_PROXY_DEPTH"
#define TRANSPORT_DEPTH_MAX	32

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
	/* What it is connected to, or tries to be, for messages. */
	char desc[TRANSPORT_DESC_MAX];
	uint64_t deadline;	/* see transport_deadline() */
	/* Why it could not connect, if it says so itself, or "". */
	char why[TRANSPORT_WHY_MAX];
};

/*
 * Start connecting. The transport is open when transport_state() says
 * so; until then reads and writes return -EAGAIN. Can be called once.
 */
int transport_connect(struct transport *t);

enum transport_state transport_state(const struct transport *t);
const char *transport_desc(const struct transport *t);

/*
 * When the time of the address that is tried, or has answered, is up, in
 * milliseconds of the monotonic clock; 0 if it has no limit.
 */
uint64_t transport_deadline(const struct transport *t);

/* Why it could not connect to transport_desc(), NULL if it did not say. */
const char *transport_why(const struct transport *t);

/* Up to @len bytes; 0 at end of stream, -EAGAIN if none are ready. */
ssize_t transport_read(struct transport *t, void *buf, size_t len);

/*
 * Up to @len bytes; -EAGAIN if none can be taken now. -EPIPE or
 * -ECONNRESET once the peer takes no more: what it sent before that can
 * still be read. Any other error ends the transport.
 */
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
 * TCP transport to @host and @port, a name or number each. Connecting
 * resolves the name, which blocks, then tries each address in turn,
 * each for at most @timeout_ms milliseconds if that is above 0. -EAGAIN
 * is a name that cannot be looked up for now, and -ENOENT one for which
 * that fails in another way, such as for want of an address. Of several
 * addresses the last one's error counts, unless our own system gave up
 * on it at once after another was tried on the network. transport_desc()
 * says which it was, and transport_why() why.
 */
int transport_tcp_new(struct transport **t, const char *host,
		      const char *port, int timeout_ms);

/*
 * Command transport, like OpenSSH's ProxyCommand: /bin/sh -c
 * "exec @command" runs with its stdin and stdout on a socket to us,
 * and its stderr on ours. Closing ends the program's input, and gives
 * it half a second to pass on what it has and end by itself; then it
 * sends SIGHUP, and SIGKILL if the program has not ended at once. Only
 * the program is signalled, not others that @command starts.
 *
 * transport_connect() gives the program a TRANSPORT_DEPTH_ENV of one more
 * than ours. It is -EMLINK if that is too many, or ours is no number: a
 * configuration may lead back to itself, ever deeper.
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
