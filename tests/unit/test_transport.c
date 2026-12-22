// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * One suite for every transport. Each fixture connects a transport to
 * an echo peer that may close suddenly after a number of bytes; the
 * suite moves data through it with small and large reads and writes.
 */

#define _GNU_SOURCE	/* pipe2, accept4, unshare */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "transport/transport.h"
#include "util/mem.h"
#include "../../src/transport/internal.h"

/* The tool that sets up interfaces, wherever it is. */
#define IP		"PATH=/usr/sbin:/sbin:/usr/bin:/bin ip "
/* A child's exit status where it cannot make a namespace. */
#define NO_NAMESPACE	77

/* As the TCP transport has them: attempts at once, and between them. */
#define TRIES_MAX	8
#define DELAY_MS	250
#define MIN_DELAY_MS	10
/* More descriptors than the tests here have open. */
#define FDS_MAX		256

#define NO_CLOSE	SIZE_MAX

/* Where the tests' files go. */
static char dir[TEST_DIR_MAX];

struct fixture;

/*
 * setup() opens f->t. Its peer echoes f->close_after bytes and then
 * closes: either f->peer, a transport in this process that the suite
 * serves, or a program of the fixture's own.
 */
struct fixture_ops {
	const char *name;
	int (*setup)(struct fixture *f);
	void (*teardown)(struct fixture *f);
};

struct fixture {
	const struct fixture_ops *ops;
	struct transport *t;
	struct transport *peer;
	uint8_t queue[4096];
	size_t queued, echoed, close_after;
	size_t peer_chunk;
	bool peer_closed;
};

static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void peer_close(struct fixture *f)
{
	transport_close(f->peer);
	f->peer = NULL;
	f->peer_closed = true;
}

/*
 * The echo peer over a transport of its own: read up to peer_chunk
 * bytes, write them back, and after close_after bytes close.
 */
static void echo_step(struct fixture *f)
{
	ssize_t n;

	while (!f->peer_closed) {
		if (f->queued) {
			n = transport_write(f->peer, f->queue, f->queued);
			if (n == -EAGAIN)
				return;

			if (n < 0) {
				peer_close(f);
				return;
			}

			memmove(f->queue, f->queue + n, f->queued - n);
			f->queued -= n;
			f->echoed += n;
			continue;
		}

		if (f->echoed >= f->close_after) {
			peer_close(f);
			return;
		}

		n = transport_read(f->peer, f->queue,
				   f->peer_chunk < f->close_after - f->echoed ?
				   f->peer_chunk : f->close_after - f->echoed);
		if (n == -EAGAIN)
			return;

		if (n <= 0) {
			peer_close(f);
			return;
		}

		f->queued = n;
	}
}

static void fixture_teardown(struct fixture *f)
{
	transport_close(f->t);
	transport_close(f->peer);
	f->t = NULL;
	f->peer = NULL;
	f->ops->teardown(f);
}

/* Memory: the peer is the other end of the pair. */

static struct transport_memory_opts mem_opts;

static int mem_setup(struct fixture *f)
{
	int err = transport_memory_pair(&f->t, &f->peer, &mem_opts);

	if (!err)
		err = transport_connect(f->t);

	if (!err)
		err = transport_connect(f->peer);

	return err;
}

static void no_teardown(struct fixture *f)
{
}

static const struct fixture_ops memory_fixture = {
	.name = "memory",
	.setup = mem_setup,
	.teardown = no_teardown,
};

static const struct fixture_ops memory_small_fixture = {
	.name = "memory, 1-byte reads, 3-byte writes, 7-byte buffer",
	.setup = mem_setup,
	.teardown = no_teardown,
};

/* Descriptors: the peer is a descriptor transport on the other end. */

static int fd_pair(struct fixture *f, int t_in, int t_out, int p_in,
		   int p_out)
{
	int err = transport_fd_new(&f->t, t_in, t_out);

	if (!err)
		err = transport_fd_new(&f->peer, p_in, p_out);

	if (!err)
		err = transport_connect(f->t);

	if (!err)
		err = transport_connect(f->peer);

	return err;
}

static int socketpair_setup(struct fixture *f)
{
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
		return -errno;

	return fd_pair(f, sv[0], sv[0], sv[1], sv[1]);
}

/* Small socket buffers: big writes are cut short. */
static int socketpair_small_setup(struct fixture *f)
{
	int size = 4096, sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
		return -errno;

	for (int i = 0; i < 2; i++) {
		if (setsockopt(sv[i], SOL_SOCKET, SO_SNDBUF, &size,
			       sizeof(size)) < 0)
			return -errno;
	}

	return fd_pair(f, sv[0], sv[0], sv[1], sv[1]);
}

/* Two pipes, as stdin and stdout would be. */
static int pipes_setup(struct fixture *f)
{
	int to_peer[2], from_peer[2];

	if (pipe2(to_peer, O_CLOEXEC) < 0)
		return -errno;

	if (pipe2(from_peer, O_CLOEXEC) < 0)
		return -errno;

	return fd_pair(f, from_peer[0], to_peer[1], to_peer[0],
		       from_peer[1]);
}

static const struct fixture_ops socketpair_fixture = {
	.name = "descriptor, socketpair",
	.setup = socketpair_setup,
	.teardown = no_teardown,
};

static const struct fixture_ops socketpair_small_fixture = {
	.name = "descriptor, socketpair with 4 KiB buffers",
	.setup = socketpair_small_setup,
	.teardown = no_teardown,
};

static const struct fixture_ops pipes_fixture = {
	.name = "descriptors, two pipes",
	.setup = pipes_setup,
	.teardown = no_teardown,
};

/*
 * TCP: a listener on the loopback; the peer is a descriptor transport
 * on the accepted socket.
 */

static int listen_fd = -1;
static char listen_port[16];

/*
 * Listen on 127.0.0.1 at a port of the kernel's choosing, written to
 * @port, which holds @len.
 */
static int tcp_listen(char *port, size_t len, int backlog)
{
	struct sockaddr_in sin = { .sin_family = AF_INET };
	socklen_t sl = sizeof(sin);
	int fd;

	/* Non-blocking: a test that goes wrong must fail, not hang. */
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    listen(fd, backlog) < 0 ||
	    getsockname(fd, (struct sockaddr *)&sin, &sl) < 0) {
		close(fd);
		return -errno;
	}

	snprintf(port, len, "%u", ntohs(sin.sin_port));

	return fd;
}

/* Wait until @t is open, or has failed. */
static int wait_open(struct transport *t)
{
	uint64_t deadline = now_ms() + 5000;
	int err = 0;

	while (!err && transport_state(t) == TRANSPORT_CONNECTING &&
	       now_ms() < deadline)
		err = transport_wait(t, false, NULL, 0, 100);

	if (err)
		return err;

	return transport_state(t) == TRANSPORT_OPEN ? 0 : -ETIMEDOUT;
}

static int tcp_setup_host(struct fixture *f, const char *host)
{
	const struct tcp_opts opts = { 0 };
	struct pollfd pfd;
	uint64_t deadline;
	int err, fd;

	if (listen_fd < 0)
		listen_fd = tcp_listen(listen_port, sizeof(listen_port), 8);

	if (listen_fd < 0)
		return listen_fd;

	err = transport_tcp_new(&f->t, host, listen_port, &opts);
	if (!err)
		err = transport_connect(f->t);

	if (err)
		return err;

	/*
	 * The kernel completes the handshake before we accept. Drive the
	 * transport meanwhile: a name may give an address first that no
	 * one listens on, such as ::1 for localhost in a container, and
	 * the transport moves on from it only as it runs.
	 */
	deadline = now_ms() + 5000;
	pfd = (struct pollfd){ listen_fd, POLLIN, 0 };
	while (!(pfd.revents & POLLIN)) {
		if (now_ms() >= deadline)
			return -ETIMEDOUT;

		err = transport_wait(f->t, false, &pfd, 1, 100);
		if (err)
			return err;
	}

	fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd < 0)
		return -errno;

	err = transport_fd_new(&f->peer, fd, fd);
	if (err) {
		close(fd);
		return err;
	}

	err = transport_connect(f->peer);
	if (!err)
		err = wait_open(f->t);

	return err;
}

static int tcp_setup(struct fixture *f)
{
	return tcp_setup_host(f, "127.0.0.1");
}

static const struct fixture_ops tcp_fixture = {
	.name = "tcp, 127.0.0.1",
	.setup = tcp_setup,
	.teardown = no_teardown,
};

/* A command: cat echoes; head -c closes after so many bytes. */

static int command_setup(struct fixture *f)
{
	char cmd[64];
	int err;

	if (f->close_after == NO_CLOSE)
		snprintf(cmd, sizeof(cmd), "cat");
	else
		snprintf(cmd, sizeof(cmd), "head -c %zu", f->close_after);

	err = transport_command_new(&f->t, cmd);
	if (!err)
		err = transport_connect(f->t);

	return err;
}

static const struct fixture_ops command_fixture = {
	.name = "command, cat",
	.setup = command_setup,
	.teardown = no_teardown,
};

static int fixture_setup(struct fixture *f, const struct fixture_ops *ops,
			 size_t close_after, size_t peer_chunk)
{
	memset(f, 0, sizeof(*f));
	f->ops = ops;
	f->close_after = close_after;
	f->peer_chunk = peer_chunk;

	if (ops == &memory_small_fixture) {
		mem_opts = (struct transport_memory_opts){
			.capacity = 7, .max_read = 1, .max_write = 3,
		};
	} else {
		mem_opts = (struct transport_memory_opts){ 0 };
	}

	return ops->setup(f);
}

/*
 * Wait on the transport and an in-process peer, then let the peer
 * work. A peer with work in hand must not wait.
 */
static int fixture_wait(struct fixture *f, bool want_write, int timeout_ms)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	int n = 0, err;

	if (f->peer) {
		n = transport_pollfds(f->peer, f->queued, fds,
				      ARRAY_SIZE(fds));
		CHECK(n >= 0);

		if (n < 0)
			n = 0;

		if (f->queued || !transport_timeout(f->peer))
			timeout_ms = 0;
	}

	err = transport_wait(f->t, want_write, fds, n, timeout_ms);

	if (f->peer) {
		if (transport_process(f->peer, fds, n))
			peer_close(f);
		else
			echo_step(f);
	}

	return err;
}

/*
 * Send @len bytes and read back what comes, writing at most @wchunk
 * and reading at most @rchunk at a time, until the stream ends or all
 * is back. Returns the bytes read back into @back.
 */
static size_t run_echo(struct fixture *f, const uint8_t *data, size_t len,
		       uint8_t *back, size_t wchunk, size_t rchunk)
{
	uint64_t deadline = now_ms() + 20000;
	bool eof = false, failed = false;
	size_t sent = 0, got = 0;

	while (got < len && !eof && !failed) {
		ssize_t n;

		CHECK(now_ms() < deadline);

		if (now_ms() >= deadline)
			break;

		while (sent < len) {
			size_t w = len - sent < wchunk ? len - sent : wchunk;

			n = transport_write(f->t, data + sent, w);
			if (n == -EAGAIN)
				break;

			if (n < 0) {
				failed = true;
				break;
			}

			CHECK(n > 0 && (size_t)n <= w);
			sent += n;
		}

		for (;;) {
			size_t r = len - got < rchunk ? len - got : rchunk;

			if (!r)
				break;

			n = transport_read(f->t, back + got, r);
			if (n == -EAGAIN)
				break;

			if (n == 0) {
				eof = true;
				break;
			}

			if (n < 0) {
				failed = true;
				break;
			}

			CHECK((size_t)n <= r);
			got += n;
		}

		if (got < len && !eof && !failed &&
		    fixture_wait(f, sent < len, 100) < 0)
			failed = true;
	}

	return got;
}

static void fill(uint8_t *p, size_t n)
{
	uint32_t x = 0x12345678;

	for (size_t i = 0; i < n; i++) {
		x = x * 1103515245 + 12345;
		p[i] = x >> 16;
	}
}

#define BIG	1048576

static uint8_t data[BIG], back[BIG];

/* Everything comes back intact, in big and in tiny pieces. */
static void suite_echo(const struct fixture_ops *ops)
{
	static const struct {
		size_t len, wchunk, rchunk, peer_chunk;
	} runs[] = {
		{ BIG, BIG, BIG, 4096 },
		{ BIG, 65536, 4096, 4096 },
		{ 20000, 1, 1, 1 },
		{ 20000, 4096, 1, 1 },
	};
	struct fixture f;

	fill(data, sizeof(data));

	for (size_t i = 0; i < ARRAY_SIZE(runs); i++) {
		size_t got;

		CHECK_EQ(fixture_setup(&f, ops, NO_CLOSE, runs[i].peer_chunk),
			 0);
		memset(back, 0, runs[i].len);
		got = run_echo(&f, data, runs[i].len, back, runs[i].wchunk,
			       runs[i].rchunk);
		if (got != runs[i].len)
			fprintf(stderr, "%s run %zu: %zu of %zu back\n",
				ops->name, i, got, runs[i].len);

		CHECK_EQ(got, runs[i].len);
		CHECK_MEM(back, data, runs[i].len);
		fixture_teardown(&f);
	}
}

/*
 * The peer closes after some bytes: what came back is a true prefix,
 * then the stream ends or fails, and nothing hangs.
 */
static void suite_sudden_close(const struct fixture_ops *ops)
{
	static const size_t at[] = { 0, 1, 1000, 100000 };
	struct fixture f;

	fill(data, sizeof(data));

	for (size_t i = 0; i < ARRAY_SIZE(at); i++) {
		size_t got;

		CHECK_EQ(fixture_setup(&f, ops, at[i], 4096), 0);
		got = run_echo(&f, data, BIG, back, 65536, 4096);
		CHECK(got <= at[i]);
		CHECK_MEM(back, data, got);
		fixture_teardown(&f);
	}
}

/* Nothing to read is -EAGAIN at once, and an idle wait times out. */
static void suite_idle(const struct fixture_ops *ops)
{
	struct fixture f;
	uint64_t t0;
	uint8_t b;

	CHECK_EQ(fixture_setup(&f, ops, NO_CLOSE, 4096), 0);
	t0 = now_ms();

	for (int i = 0; i < 3; i++) {
		CHECK_EQ(transport_read(f.t, &b, 1), -EAGAIN);
		CHECK_EQ(fixture_wait(&f, false, 50), 0);
	}

	CHECK(now_ms() - t0 >= 100);
	CHECK_EQ(transport_read(f.t, &b, 0), -EINVAL);
	CHECK_EQ(transport_write(f.t, &b, 0), -EINVAL);
	CHECK_EQ(transport_connect(f.t), -EINVAL);
	fixture_teardown(&f);
}

/* A peer that does not read: writes stop with -EAGAIN, never block. */
static void suite_backpressure(const struct fixture_ops *ops)
{
	struct fixture f;
	size_t total = 0;
	ssize_t n;

	CHECK_EQ(fixture_setup(&f, ops, NO_CLOSE, 4096), 0);
	fill(data, sizeof(data));

	while (total < 64 * (size_t)BIG) {
		n = transport_write(f.t, data, sizeof(data));
		if (n < 0)
			break;

		total += n;
	}

	CHECK_EQ(n, -EAGAIN);
	fixture_teardown(&f);
}

static const struct fixture_ops *const fixtures[] = {
	&memory_fixture,
	&memory_small_fixture,
	&socketpair_fixture,
	&socketpair_small_fixture,
	&pipes_fixture,
	&tcp_fixture,
	&command_fixture,
};

/* The memory transport on its own terms. */
TEST(memory_pair)
{
	struct transport *a, *b;
	uint8_t buf[16];

	CHECK_EQ(transport_memory_pair(&a, &b, NULL), 0);
	CHECK_EQ(transport_state(a), TRANSPORT_NEW);
	CHECK_EQ(transport_read(a, buf, 1), -ENOTCONN);
	CHECK_EQ(transport_connect(a), 0);
	CHECK_EQ(transport_connect(b), 0);
	CHECK_EQ(transport_timeout(a), -1);
	CHECK_EQ(transport_write(b, "hello", 5), 5);
	CHECK_EQ(transport_timeout(a), 0);
	CHECK_EQ(transport_read(a, buf, sizeof(buf)), 5);
	CHECK_MEM(buf, "hello", 5);

	/* Closing one end: data already sent still arrives, then EOF. */
	CHECK_EQ(transport_write(b, "bye", 3), 3);
	transport_close(b);
	CHECK_EQ(transport_read(a, buf, sizeof(buf)), 3);
	CHECK_EQ(transport_read(a, buf, sizeof(buf)), 0);
	CHECK_EQ(transport_write(a, "x", 1), -EPIPE);
	CHECK_EQ(transport_state(a), TRANSPORT_FAILED);
	CHECK_EQ(transport_read(a, buf, sizeof(buf)), -ENOTCONN);
	transport_close(a);
	transport_close(NULL);
}

/* Limits per call, and data that wraps around the ring buffer. */
TEST(memory_limits)
{
	const struct transport_memory_opts o = {
		.capacity = 5, .max_read = 4, .max_write = 3,
	};
	struct transport *a, *b;
	uint8_t buf[8];

	CHECK_EQ(transport_memory_pair(&a, &b, &o), 0);
	CHECK_EQ(transport_connect(a), 0);
	CHECK_EQ(transport_connect(b), 0);

	CHECK_EQ(transport_write(a, "abcdefgh", 8), 3);
	CHECK_EQ(transport_read(b, buf, 2), 2);
	CHECK_MEM(buf, "ab", 2);

	/* Free space runs past the end of the buffer. */
	CHECK_EQ(transport_write(a, "defgh", 5), 3);
	CHECK_EQ(transport_write(a, "gh", 2), 1);
	CHECK_EQ(transport_write(a, "h", 1), -EAGAIN);

	/* So does the data. */
	CHECK_EQ(transport_read(b, buf, sizeof(buf)), 4);
	CHECK_MEM(buf, "cdef", 4);
	CHECK_EQ(transport_read(b, buf, sizeof(buf)), 1);
	CHECK_MEM(buf, "g", 1);
	CHECK_EQ(transport_read(b, buf, sizeof(buf)), -EAGAIN);

	/* The end of the stream is something to act on at once. */
	CHECK_EQ(transport_timeout(b), -1);
	transport_close(a);
	CHECK_EQ(transport_timeout(b), 0);
	CHECK_EQ(transport_read(b, buf, sizeof(buf)), 0);
	transport_close(b);
}

/* The descriptor transport on its own terms. */
TEST(fd_transport)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	int sv[2], a[2], b[2], keep[3];
	struct transport *t;
	uint64_t t0;
	uint8_t c;

	CHECK_EQ(transport_fd_new(&t, -1, 1), -EBADF);
	CHECK(!t);

	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
	CHECK_EQ(transport_fd_new(&t, sv[0], sv[0]), 0);
	CHECK(fcntl(sv[0], F_GETFL) & O_NONBLOCK);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_pollfds(t, true, fds, ARRAY_SIZE(fds)), 1);
	CHECK_EQ(fds[0].fd, sv[0]);
	CHECK_EQ(fds[0].events, POLLIN | POLLOUT);
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), 1);
	CHECK_EQ(fds[0].events, POLLIN);
	CHECK(strstr(transport_desc(t), "descriptor"));

	/*
	 * The peer going away: end of stream, then writes fail. On a
	 * socket that must not raise SIGPIPE even when it is not ignored.
	 */
	signal(SIGPIPE, SIG_DFL);
	close(sv[1]);
	CHECK_EQ(transport_read(t, &c, 1), 0);
	CHECK_EQ(transport_write(t, "x", 1), -EPIPE);
	signal(SIGPIPE, SIG_IGN);
	transport_close(t);
	CHECK_EQ(fcntl(sv[0], F_GETFD), -1);

	/* Two pipes, the reader of ours gone: -EPIPE. */
	CHECK_EQ(pipe2(a, O_CLOEXEC), 0);
	CHECK_EQ(pipe2(b, O_CLOEXEC), 0);
	CHECK_EQ(transport_fd_new(&t, a[0], b[1]), 0);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_pollfds(t, true, fds, ARRAY_SIZE(fds)), 2);
	CHECK_EQ(fds[0].fd, a[0]);
	CHECK_EQ(fds[0].events, POLLIN);
	CHECK_EQ(fds[1].fd, b[1]);
	CHECK_EQ(fds[1].events, POLLOUT);
	CHECK_EQ(transport_pollfds(t, true, fds, 1), -EINVAL);
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), 2);
	CHECK_EQ(fds[1].fd, -1);
	CHECK_EQ(transport_write(t, "x", 1), 1);
	CHECK_EQ(read(b[0], &c, 1), 1);
	CHECK_EQ(transport_read(t, &c, 1), -EAGAIN);
	close(b[0]);

	/* Nothing to write: waiting must wait, not spin on POLLERR. */
	t0 = now_ms();
	CHECK_EQ(transport_wait(t, false, NULL, 0, 200), 0);
	CHECK(now_ms() - t0 >= 150);
	CHECK_EQ(transport_write(t, "x", 1), -EPIPE);
	close(a[1]);
	transport_close(t);
	CHECK_EQ(fcntl(a[0], F_GETFD), -1);
	CHECK_EQ(fcntl(b[1], F_GETFD), -1);

	/*
	 * Shared descriptions, like a shell's stdin and stdout: blocking
	 * again after close, and one that was non-blocking stays so.
	 */
	CHECK_EQ(pipe2(a, O_CLOEXEC), 0);
	CHECK_EQ(pipe2(b, O_CLOEXEC | O_NONBLOCK), 0);
	keep[0] = dup(a[0]);
	keep[1] = dup(b[1]);
	CHECK(keep[0] >= 0 && keep[1] >= 0);
	CHECK_EQ(transport_fd_new(&t, a[0], b[1]), 0);
	CHECK(fcntl(keep[0], F_GETFL) & O_NONBLOCK);
	transport_close(t);
	CHECK(!(fcntl(keep[0], F_GETFL) & O_NONBLOCK));
	CHECK(fcntl(keep[1], F_GETFL) & O_NONBLOCK);
	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
	keep[2] = dup(sv[0]);
	CHECK(keep[2] >= 0);
	CHECK_EQ(transport_fd_new(&t, sv[0], sv[0]), 0);
	transport_close(t);
	CHECK(!(fcntl(keep[2], F_GETFL) & O_NONBLOCK));

	for (size_t i = 0; i < ARRAY_SIZE(keep); i++)
		close(keep[i]);

	close(a[1]);
	close(b[0]);
	close(sv[1]);
}

/*
 * A port nobody listens on. It stays bound until the test ends, or
 * another process could get it and listen.
 */
static void closed_port(char *port, size_t len)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_in sin = { .sin_family = AF_INET };
	socklen_t sl = sizeof(sin);

	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&sin, sizeof(sin)), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&sin, &sl), 0);
	snprintf(port, len, "%u", ntohs(sin.sin_port));
}

/* Connect, then run until it is open or fails; the error, or 0. */
static int tcp_try(const char *host, const char *port,
		   const struct tcp_opts *opts, struct transport **tp)
{
	int err = transport_tcp_new(tp, host, port, opts);

	if (!err)
		err = transport_connect(*tp);

	if (!err)
		err = wait_open(*tp);

	return err;
}

/* The TCP transport on its own terms. */
TEST(tcp_transport)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	const struct tcp_opts opts = { 0 };
	socklen_t sl = sizeof(int);
	struct transport *t;
	struct fixture f;
	char port[16];
	int on = 0;

	CHECK_EQ(transport_tcp_new(&t, "", "22", &opts), -EINVAL);
	CHECK(!t);

	/* Nobody listening. */
	closed_port(port, sizeof(port));
	CHECK_EQ(tcp_try("127.0.0.1", port, &opts, &t), -ECONNREFUSED);
	CHECK_EQ(transport_state(t), TRANSPORT_FAILED);
	CHECK(strstr(transport_desc(t), "(127.0.0.1)"));
	transport_close(t);

	/* An unknown service is found out without asking the network. */
	CHECK_EQ(tcp_try("127.0.0.1", "no-such-service-x", &opts, &t),
		 -ENOENT);
	CHECK(strstr(transport_desc(t), "no-such-service-x: "));
	transport_close(t);

	/* Small writes, such as keystrokes, go out at once. */
	CHECK_EQ(fixture_setup(&f, &tcp_fixture, NO_CLOSE, 4096), 0);
	CHECK_EQ(transport_pollfds(f.t, false, fds, ARRAY_SIZE(fds)), 1);
	CHECK_EQ(getsockopt(fds[0].fd, IPPROTO_TCP, TCP_NODELAY, &on, &sl),
		 0);
	CHECK(on);
	fixture_teardown(&f);

	/* A name: resolved, then the same as an address. */
	memset(&f, 0, sizeof(f));
	f.ops = &tcp_fixture;
	f.close_after = NO_CLOSE;
	f.peer_chunk = 4096;
	CHECK_EQ(tcp_setup_host(&f, "localhost"), 0);
	CHECK(strstr(transport_desc(f.t), "localhost port"));
	fixture_teardown(&f);
}

/* Only addresses of the family asked for. */
TEST(tcp_family)
{
	struct tcp_opts opts = { .family = AF_INET };
	static const struct {
		int family;
		const char *host;
	} other[] = {
		{ AF_INET, "::1" },
		{ AF_INET6, "127.0.0.1" },
	};
	struct transport *t;
	char port[16];

	closed_port(port, sizeof(port));

	for (size_t i = 0; i < ARRAY_SIZE(other); i++) {
		opts.family = other[i].family;
		CHECK_EQ(tcp_try(other[i].host, port, &opts, &t), -ENOENT);
		CHECK(strstr(transport_desc(t), other[i].host));
		CHECK(!strstr(transport_desc(t), "("));
		transport_close(t);
	}

	opts.family = AF_INET;
	CHECK_EQ(tcp_try("localhost", port, &opts, &t), -ECONNREFUSED);
	CHECK(strstr(transport_desc(t), "(127.0.0.1)"));
	transport_close(t);
}

/* Where a connection made as @opts say comes from. */
static void source(const struct tcp_opts *opts, char *from, size_t len)
{
	struct sockaddr_storage peer;
	socklen_t sl = sizeof(peer);
	struct transport *t;
	struct pollfd pfd;
	int fd;

	if (listen_fd < 0)
		listen_fd = tcp_listen(listen_port, sizeof(listen_port), 8);

	CHECK_EQ(tcp_try("127.0.0.1", listen_port, opts, &t), 0);
	pfd = (struct pollfd){ listen_fd, POLLIN, 0 };
	CHECK_EQ(poll(&pfd, 1, 5000), 1);
	fd = accept4(listen_fd, (struct sockaddr *)&peer, &sl, SOCK_CLOEXEC);
	CHECK(fd >= 0);
	CHECK_EQ(getnameinfo((struct sockaddr *)&peer, sl, from, len, NULL, 0,
			     NI_NUMERICHOST), 0);
	close(fd);
	transport_close(t);
}

/*
 * From lo: 127.0.0.1, unless it has another address too, which is then
 * preferred as it may reach further.
 */
TEST(interface)
{
	const struct tcp_opts opts = { .bind_interface = "lo" };
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	in_addr_t want = htonl(INADDR_LOOPBACK);
	struct sockaddr_in got = { 0 };
	socklen_t len = sizeof(got);
	struct ifaddrs *all;

	CHECK_EQ(getifaddrs(&all), 0);

	for (struct ifaddrs *p = all; p; p = p->ifa_next) {
		const struct sockaddr_in *sin = (void *)p->ifa_addr;

		if (!strcmp(p->ifa_name, "lo") && sin &&
		    sin->sin_family == AF_INET &&
		    want == htonl(INADDR_LOOPBACK))
			want = sin->sin_addr.s_addr;
	}

	freeifaddrs(all);
	CHECK_EQ(tcp_bind_source(fd, AF_INET, &opts), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&got, &len), 0);
	CHECK_EQ(got.sin_addr.s_addr, want);
	close(fd);
}

/* The source tcp_bind_source() gives a socket of @family on @name. */
static int source_on(const char *name, int family, char *from, size_t len)
{
	const struct tcp_opts opts = { .bind_interface = name };
	int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_storage got = { 0 };
	socklen_t sl = sizeof(got);
	int err;

	from[0] = '\0';
	err = tcp_bind_source(fd, family, &opts);
	if (!err && (getsockname(fd, (struct sockaddr *)&got, &sl) ||
		     getnameinfo((struct sockaddr *)&got, sl, from, len, NULL,
				 0, NI_NUMERICHOST)))
		err = -EINVAL;

	close(fd);

	return err;
}

/* The first IPv6 address the system lists for the interface @name. */
static void first_on(const char *name, char *addr, size_t len)
{
	struct ifaddrs *all, *p;

	addr[0] = '\0';
	CHECK_EQ(getifaddrs(&all), 0);

	for (p = all; p; p = p->ifa_next) {
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET6 &&
		    !strcmp(p->ifa_name, name))
			break;
	}

	if (p)
		CHECK_EQ(getnameinfo(p->ifa_addr, sizeof(struct sockaddr_in6),
				     addr, len, NULL, 0, NI_NUMERICHOST), 0);

	freeifaddrs(all);
}

/* In a network namespace of our own, with the interfaces to choose from. */
static void namespace_sources(void)
{
	char from[NI_MAXHOST], first[NI_MAXHOST];

	/* A local address only if there is no other. */
	CHECK_EQ(system(IP "link set lo up && "
			IP "addr add 10.9.0.1/24 dev lo"), 0);
	CHECK_EQ(source_on("lo", AF_INET, from, sizeof(from)), 0);
	CHECK(!strcmp(from, "10.9.0.1"));
	CHECK_EQ(source_on("lo", AF_INET6, from, sizeof(from)), 0);
	CHECK(!strcmp(from, "::1"));

	if (system(IP "link add d1 type dummy 2>/dev/null")) {
		fprintf(stderr, "no dummy interfaces here: not tested\n");
		return;
	}

	/* One that is down has none. */
	CHECK_EQ(system(IP "addr add 10.8.0.1/24 dev d1"), 0);
	CHECK_EQ(source_on("d1", AF_INET, from, sizeof(from)), -EADDRNOTAVAIL);
	CHECK_EQ(system(IP "link set d1 up && "
			IP "addr add fe80::9/64 dev d1 nodad && "
			IP "addr add fe80::a/64 dev d1 nodad"), 0);
	CHECK_EQ(source_on("d1", AF_INET, from, sizeof(from)), 0);
	CHECK(!strcmp(from, "10.8.0.1"));
	CHECK_EQ(source_on("d1", AF_INET6, from, sizeof(from)), 0);
	CHECK(!strncmp(from, "fe80:", strlen("fe80:")) && strstr(from, "%d1"));

	/* Of local ones, the first. */
	first_on("d1", first, sizeof(first));
	CHECK(!strcmp(from, first));
}

TEST(interfaces)
{
	uid_t uid = getuid();
	int status = 0;
	char map[64];
	pid_t pid;
	int fd;

	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		if (unshare(CLONE_NEWUSER | CLONE_NEWNET))
			_exit(NO_NAMESPACE);

		/* Root there, which may add interfaces. */
		snprintf(map, sizeof(map), "0 %u 1", uid);
		fd = open("/proc/self/uid_map", O_WRONLY | O_CLOEXEC);
		if (write(fd, map, strlen(map)) < 0 ||
		    system(IP "link >/dev/null 2>&1"))
			_exit(NO_NAMESPACE);

		close(fd);
		namespace_sources();
		_exit(test_result());
	}

	CHECK_EQ(waitpid(pid, &status, 0), pid);

	if (WIFEXITED(status) && WEXITSTATUS(status) == NO_NAMESPACE)
		fprintf(stderr, "interfaces: no network namespace or ip here, "
			"so sources are not tested\n");
	else
		CHECK_EQ(status, 0);
}

/* Marks of IPv6 packets are an option of their own. */
TEST(tcp_tos)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	const struct tcp_opts opts = { 0 };
	struct sockaddr_in6 sin6 = {
		.sin6_family = AF_INET6,
		.sin6_addr = IN6ADDR_LOOPBACK_INIT,
	};
	struct transport *t;
	int fd, tos = 0;
	socklen_t len;
	char port[16];

	len = sizeof(sin6);

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&sin6, len)) {
		printf("no IPv6 here: not tested\n");
		close(fd);
		return;
	}

	CHECK_EQ(listen(fd, 1), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&sin6, &len), 0);
	snprintf(port, sizeof(port), "%u", ntohs(sin6.sin6_port));
	CHECK_EQ(transport_tcp_new(&t, "::1", port, &opts), 0);
	transport_set_tos(t, 8 << 2);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(wait_open(t), 0);
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), 1);
	len = sizeof(tos);
	CHECK_EQ(getsockopt(fds[0].fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, &len),
		 0);
	CHECK_EQ(tos, 8 << 2);
	transport_set_tos(t, 0);
	CHECK_EQ(getsockopt(fds[0].fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, &len),
		 0);
	CHECK_EQ(tos, 0);
	transport_close(t);
	close(fd);
}

/* From the address, or the interface, asked for. */
TEST(tcp_source)
{
	struct tcp_opts opts = { .bind_address = "127.0.0.2" };
	static const struct tcp_opts bad[] = {
		{ .bind_address = "192.0.2.1" },
		{ .bind_address = "::1" },
		{ .bind_address = "" },
		{ .bind_interface = "no-such-if" },
	};
	struct transport *t;
	char from[64];

	source(&opts, from, sizeof(from));
	CHECK(!strcmp(from, "127.0.0.2"));

	/* The address counts, not the interface too. */
	opts.bind_interface = "no-such-if";
	source(&opts, from, sizeof(from));
	CHECK(!strcmp(from, "127.0.0.2"));

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		CHECK_EQ(tcp_try("127.0.0.1", listen_port, &bad[i], &t),
			 -EADDRNOTAVAIL);
		CHECK(strstr(transport_desc(t), "(127.0.0.1) from "));
		transport_close(t);
	}
}

static struct tcp_addr loopback(const char *port)
{
	struct tcp_addr a = { .len = sizeof(struct sockaddr_in) };
	struct sockaddr_in *sin = (struct sockaddr_in *)&a.addr;

	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin->sin_port = htons(atoi(port));

	return a;
}

/*
 * A listener whose accept queue is full: Linux drops further SYNs, so
 * a connect to it hangs until it times out.
 */
static int full_listener(char *port, size_t len, int *filler)
{
	int fd = tcp_listen(port, len, 0);
	struct tcp_addr a;
	struct pollfd pfd;

	CHECK(fd >= 0);
	a = loopback(port);
	*filler = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK_EQ(connect(*filler, (struct sockaddr *)&a.addr, a.len), 0);

	/* On a loaded machine it can take a moment to get into the queue. */
	pfd = (struct pollfd){ fd, POLLIN, 0 };
	CHECK_EQ(poll(&pfd, 1, 5000), 1);

	return fd;
}

/* The next connection to listen_fd. */
static int accept_one(void)
{
	struct pollfd pfd = { listen_fd, POLLIN, 0 };
	int fd;

	CHECK_EQ(poll(&pfd, 1, 5000), 1);
	fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
	CHECK(fd >= 0);

	return fd;
}

/* Race @n addresses, up to the opening or the error, in @ms at most. */
static int race(const struct tcp_addr *addrs, size_t n, uint64_t *ms,
		struct transport **t)
{
	const struct tcp_opts opts = { 0 };
	uint64_t t0;
	int err;

	CHECK_EQ(transport_tcp_new_addrs(t, addrs, n, &opts), 0);
	t0 = now_ms();
	err = transport_connect(*t);
	if (!err)
		err = wait_open(*t);

	*ms = now_ms() - t0;

	return err;
}

/* How many descriptors are open. */
static int open_fds(void)
{
	int n = 0;

	for (int fd = 0; fd < FDS_MAX; fd++)
		n += fcntl(fd, F_GETFD) >= 0;

	return n;
}

/* Addresses that fail or hang do not keep others from connecting. */
TEST(tcp_race)
{
	struct tcp_addr closed, full, good, addrs[TRIES_MAX + 1];
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	int full_fd, filler, fd, fds_before;
	const struct tcp_opts opts = { 0 };
	char port[16], closed_at[16];
	struct sockaddr_in6 sin6 = {
		.sin6_family = AF_INET6,
		.sin6_addr = IN6ADDR_LOOPBACK_INIT,
	};
	struct transport *t;
	struct pollfd pfd;
	socklen_t len;
	uint64_t ms;

	if (listen_fd < 0)
		listen_fd = tcp_listen(listen_port, sizeof(listen_port), 8);

	CHECK(listen_fd >= 0);
	good = loopback(listen_port);
	closed_port(closed_at, sizeof(closed_at));
	closed = loopback(closed_at);
	full_fd = full_listener(port, sizeof(port), &filler);
	full = loopback(port);

	/* All refused: the error of the last, with no more wait than due. */
	for (size_t i = 0; i < ARRAY_SIZE(addrs); i++)
		addrs[i] = closed;

	CHECK_EQ(race(addrs, ARRAY_SIZE(addrs), &ms, &t), -ECONNREFUSED);
	CHECK(ms >= TRIES_MAX * MIN_DELAY_MS && ms < 2 * DELAY_MS);
	transport_close(t);

	/* As well if they fail at once: there is no TCP to a broadcast. */
	((struct sockaddr_in *)&closed.addr)->sin_addr.s_addr =
		INADDR_BROADCAST;

	for (size_t i = 0; i < ARRAY_SIZE(addrs); i++)
		addrs[i] = closed;

	CHECK_EQ(race(addrs, ARRAY_SIZE(addrs), &ms, &t), -ENETUNREACH);
	CHECK(ms >= TRIES_MAX * MIN_DELAY_MS && ms < 2 * DELAY_MS);
	transport_close(t);
	closed = loopback(closed_at);

	/* One that is refused after another has hung for a while. */
	addrs[0] = full;
	addrs[1] = closed;
	addrs[2] = good;
	CHECK_EQ(race(addrs, 3, &ms, &t), 0);
	CHECK(ms >= DELAY_MS + MIN_DELAY_MS && ms < 2 * DELAY_MS);
	transport_close(t);
	close(accept_one());
	addrs[0] = closed;

	/* One that hangs has its time, and is given up for the next. */
	addrs[1] = full;
	addrs[2] = good;
	fds_before = open_fds();
	CHECK_EQ(race(addrs, 3, &ms, &t), 0);
	CHECK(ms >= DELAY_MS && ms < 8 * DELAY_MS);
	CHECK(strstr(transport_desc(t), "(127.0.0.1)"));
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), 1);
	CHECK_EQ(open_fds(), fds_before + 1);

	/* The connection is that to the listener. */
	fd = accept_one();
	CHECK_EQ(transport_write(t, "ping", 4), 4);

	if (fd >= 0) {
		char buf[4];

		pfd = (struct pollfd){ fd, POLLIN, 0 };
		CHECK_EQ(poll(&pfd, 1, 5000), 1);
		CHECK_EQ(read(fd, buf, 4), 4);
		CHECK_MEM(buf, "ping", 4);
		close(fd);
	}

	transport_close(t);

	/* One that connects at once has no company. */
	addrs[0] = good;
	addrs[1] = full;
	CHECK_EQ(race(addrs, 2, &ms, &t), 0);
	CHECK(ms < DELAY_MS);
	transport_close(t);
	close(accept_one());

	/* No more at once than there is room for; one more waits. */
	for (size_t i = 0; i < TRIES_MAX; i++)
		addrs[i] = full;

	addrs[TRIES_MAX] = good;
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, ARRAY_SIZE(addrs), &opts),
		 0);
	CHECK_EQ(transport_connect(t), 0);

	for (int i = 1; i < TRIES_MAX; i++) {
		CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), i);
		CHECK(transport_timeout(t) > 0 &&
		      transport_timeout(t) <= DELAY_MS);
		CHECK_EQ(transport_wait(t, false, NULL, 0, 5000), 0);
	}

	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), TRIES_MAX);
	CHECK_EQ(transport_pollfds(t, false, fds, 1), -EINVAL);
	CHECK_EQ(transport_timeout(t), -1);

	/* Also when its time has come. */
	CHECK_EQ(transport_wait(t, false, NULL, 0, 2 * DELAY_MS), 0);
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), TRIES_MAX);
	CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
	transport_close(t);
	CHECK_EQ(open_fds(), fds_before);

	/* Unless it is of the other family, whose turn comes second. */
	fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	len = sizeof(sin6);

	if (fd < 0 || bind(fd, (struct sockaddr *)&sin6, len)) {
		fprintf(stderr, "no IPv6 here: the order is not tested\n");
	} else {
		CHECK_EQ(listen(fd, 1), 0);
		CHECK_EQ(getsockname(fd, (struct sockaddr *)&sin6, &len), 0);
		memcpy(&addrs[TRIES_MAX].addr, &sin6, sizeof(sin6));
		addrs[TRIES_MAX].len = len;
		CHECK_EQ(race(addrs, ARRAY_SIZE(addrs), &ms, &t), 0);
		CHECK(strstr(transport_desc(t), "(::1)"));
		transport_close(t);
	}

	close(fd);
	close(filler);
	close(full_fd);
}

/* One that is refused late leaves those after it under way. */
TEST(tcp_late_refusal)
{
	int listeners[2], fillers[2], second, n = 2;
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	const struct tcp_opts opts = { 0 };
	struct tcp_addr addrs[2];
	struct transport *t;
	char port[16];

	for (size_t i = 0; i < ARRAY_SIZE(addrs); i++) {
		listeners[i] = full_listener(port, sizeof(port), &fillers[i]);
		addrs[i] = loopback(port);
	}

	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, ARRAY_SIZE(addrs), &opts),
		 0);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_wait(t, false, NULL, 0, 5000), 0);
	CHECK_EQ(transport_pollfds(t, false, fds, ARRAY_SIZE(fds)), n);
	second = fds[1].fd;

	/* There is no other to wait for. */
	CHECK_EQ(transport_timeout(t), -1);

	/* Linux sends the SYN again after a second, and now gets an answer. */
	close(fillers[0]);
	close(listeners[0]);

	while (n == 2 && !transport_wait(t, false, NULL, 0, 5000))
		n = transport_pollfds(t, false, fds, ARRAY_SIZE(fds));

	CHECK_EQ(n, 1);
	CHECK_EQ(fds[0].fd, second);
	CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
	transport_close(t);
	close(fillers[1]);
	close(listeners[1]);
}

/* Families take turns, whichever comes first, each in its order. */
TEST(interleave)
{
	static const struct {
		const char *in, *out;
	} cases[] = {
		{ "", "" },
		{ "a", "a" },
		{ "abcXY", "aXbYc" },
		{ "XYab", "XaYb" },
		{ "aXbYZ", "aXbYZ" },
		{ "abXcd", "aXbcd" },
		{ "abc", "abc" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		size_t n = strlen(cases[i].in);
		struct tcp_addr a[8] = { 0 };
		char out[8] = "";

		/* Upper case for IPv4. */
		for (size_t j = 0; j < n; j++) {
			bool v6 = cases[i].in[j] >= 'a';

			a[j].addr.ss_family = v6 ? AF_INET6 : AF_INET;
			a[j].len = cases[i].in[j];
		}

		tcp_interleave(a, n);

		for (size_t j = 0; j < n; j++)
			out[j] = a[j].len;

		CHECK(!strcmp(out, cases[i].out));
	}
}

/*
 * Read one line, or up to the end of the stream, for at most five
 * seconds.
 */
static size_t read_line(struct transport *t, char *buf, size_t len)
{
	uint64_t deadline = now_ms() + 5000;
	size_t got = 0;
	ssize_t n;

	while (got < len && now_ms() < deadline) {
		n = transport_read(t, buf + got, len - got);
		if (n == -EAGAIN) {
			CHECK_EQ(transport_wait(t, false, NULL, 0, 100), 0);
			continue;
		}

		if (n <= 0)
			break;

		got += n;
		if (memchr(buf, '\n', got))
			break;
	}

	buf[got < len ? got : len - 1] = 0;

	return got;
}

static struct transport *command(const char *cmd)
{
	struct transport *t;

	CHECK_EQ(transport_command_new(&t, cmd), 0);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_state(t), TRANSPORT_OPEN);

	return t;
}

/* The command transport on its own terms. */
TEST(command_transport)
{
	char buf[256], *line, path[TEST_DIR_MAX + 8], cmd[2 * TEST_DIR_MAX];
	unsigned long long ignored = ~0ULL;
	struct transport *t;
	uint64_t t0;
	pid_t pid;
	FILE *f;

	snprintf(path, sizeof(path), "%s/out", dir);

	CHECK_EQ(transport_command_new(&t, ""), -EINVAL);
	CHECK(!t);

	t = command("echo hello");
	CHECK(strstr(transport_desc(t), "command 'echo hello'"));
	CHECK_EQ(read_line(t, buf, sizeof(buf)), 6);
	CHECK(!strcmp(buf, "hello\n"));
	transport_close(t);

	/* Not found: the shell says so on stderr and the stream ends. */
	t = command("/nonexistent/x 2>/dev/null");
	CHECK_EQ(read_line(t, buf, sizeof(buf)), 0);
	transport_close(t);

	/* We ignore SIGPIPE; the program must not inherit that. */
	t = command("grep SigIgn /proc/self/status");
	CHECK(read_line(t, buf, sizeof(buf)) > 0);
	line = strstr(buf, "SigIgn:");
	CHECK(line && sscanf(line, "SigIgn: %llx", &ignored) == 1);
	CHECK(!(ignored & 1ULL << (SIGPIPE - 1)));
	transport_close(t);

	/*
	 * The shell becomes the program, so closing ends it, even where
	 * /bin/sh would otherwise have run it as a child.
	 */
	t = command("sh -c 'echo $$; exec sleep 77'");
	CHECK(read_line(t, buf, 16) > 0);
	pid = atoi(buf);
	CHECK(pid > 0);
	transport_close(t);
	CHECK_EQ(kill(pid, 0), -1);
	CHECK_EQ(errno, ESRCH);

	/*
	 * A program that ignores SIGHUP is killed, closing waits no more
	 * than half a second for it, and nothing is left behind.
	 */
	t = command("sh -c 'trap \"\" HUP; echo $$; exec sleep 100'");
	CHECK(read_line(t, buf, 16) > 0);
	pid = atoi(buf);
	CHECK(pid > 0);
	t0 = now_ms();
	transport_close(t);
	CHECK(now_ms() - t0 >= 500 && now_ms() - t0 < 1500);
	CHECK_EQ(kill(pid, 0), -1);
	CHECK_EQ(errno, ESRCH);

	/*
	 * What was sent last still reaches a program that takes a while
	 * to pass it on once its input ends, and closing does not wait
	 * longer than it takes.
	 */
	snprintf(cmd, sizeof(cmd), "sh -c 'read x; sleep 0.1; echo $x >%s'",
		 path);
	unlink(path);
	t = command(cmd);
	CHECK_EQ(transport_write(t, "bye\n", 4), 4);
	t0 = now_ms();
	transport_close(t);
	CHECK(now_ms() - t0 < 450);
	f = fopen(path, "r");
	CHECK(f && fgets(buf, sizeof(buf), f) && !strcmp(buf, "bye\n"));

	if (f)
		fclose(f);

	unlink(path);
}

TEST(suite)
{
	for (size_t i = 0; i < ARRAY_SIZE(fixtures); i++) {
		int before = test_failures;

		suite_echo(fixtures[i]);
		suite_sudden_close(fixtures[i]);
		suite_idle(fixtures[i]);
		suite_backpressure(fixtures[i]);

		if (test_failures != before)
			fprintf(stderr, "transport %s failed\n",
				fixtures[i]->name);
	}
}

int main(void)
{
	/* A write to a closed pipe must be an error, not a signal. */
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_transport");
	RUN(memory_pair);
	RUN(memory_limits);
	RUN(fd_transport);
	RUN(tcp_transport);
	RUN(tcp_family);
	RUN(interface);
	RUN(interfaces);
	RUN(tcp_tos);
	RUN(tcp_source);
	RUN(tcp_race);
	RUN(tcp_late_refusal);
	RUN(interleave);
	RUN(command_transport);
	RUN(suite);

	return test_result();
}
