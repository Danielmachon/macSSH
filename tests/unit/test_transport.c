// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * One suite for every transport. Each fixture connects a transport to
 * an echo peer that may close suddenly after a number of bytes; the
 * suite moves data through it with small and large reads and writes.
 */

#define _GNU_SOURCE	/* pipe2, accept4, RTLD_NEXT */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "transport/transport.h"
#include "util/log.h"
#include "util/mem.h"
#include "../../src/transport/internal.h"

/*
 * A close that takes less has not ended the command with a signal: that
 * comes after 500 ms.
 */
#define CLOSE_IN_TIME_MS	450
/* How often a machine that is busy may make a close late. */
#define CLOSE_TRIES	5
#define NO_CLOSE	SIZE_MAX
/* How long a connection may take. */
#define CONNECT_MS	5000
/* A port as text. */
#define PORT_SIZE	sizeof("65535")
/* What could not be connected to, and why. */
#define DESC_SIZE	(TRANSPORT_DESC_MAX + TRANSPORT_WHY_MAX)
/* The longest name that the DNS can hold. */
#define NAME_LEN_MAX	253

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
	struct pollfd pfd;
	uint64_t deadline;
	int err, fd;

	if (listen_fd < 0)
		listen_fd = tcp_listen(listen_port, sizeof(listen_port), 8);

	if (listen_fd < 0)
		return listen_fd;

	err = transport_tcp_new(&f->t, host, listen_port, 5000);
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
	CHECK_EQ(transport_state(a), TRANSPORT_OPEN);
	CHECK_EQ(transport_read(a, buf, sizeof(buf)), 0);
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

	/* What comes is still read, to the end. */
	CHECK_EQ(transport_read(t, &c, 1), -EAGAIN);
	CHECK_EQ(write(a[1], "y", 1), 1);
	CHECK_EQ(transport_wait(t, false, NULL, 0, 5000), 0);
	CHECK_EQ(transport_read(t, &c, 1), 1);
	CHECK_EQ(c, 'y');
	CHECK_EQ(transport_write(t, "x", 1), -EPIPE);
	close(a[1]);
	CHECK_EQ(transport_read(t, &c, 1), 0);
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
static int run_open(struct transport *t)
{
	int err = transport_connect(t);

	return err ? err : wait_open(t);
}

static int tcp_try(const char *host, const char *port, int timeout_ms,
		   struct transport **tp)
{
	int err = transport_tcp_new(tp, host, port, timeout_ms);

	return err ? err : run_open(*tp);
}

/* How a look-up fails, if not 0, and the errno it leaves. */
static int lookup_error, lookup_errno;

/* In place of the C library's, which it calls unless it is to fail. */
int getaddrinfo(const char *host, const char *port,
		const struct addrinfo *hints, struct addrinfo **ai)
{
	typeof(getaddrinfo) *next;

	if (lookup_error) {
		errno = lookup_errno;
		return lookup_error;
	}

	next = (typeof(next))dlsym(RTLD_NEXT, "getaddrinfo");

	return next(host, port, hints, ai);
}

/* The TCP transport on its own terms. */
TEST(tcp_transport)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	socklen_t sl = sizeof(int);
	struct transport *t;
	struct fixture f;
	char port[16];
	int on = 0;

	CHECK_EQ(transport_tcp_new(&t, "", "22", 0), -EINVAL);
	CHECK(!t);

	/* Nobody listening. */
	closed_port(port, sizeof(port));
	CHECK_EQ(tcp_try("127.0.0.1", port, 1000, &t), -ECONNREFUSED);
	CHECK_EQ(transport_state(t), TRANSPORT_FAILED);
	CHECK(strstr(transport_desc(t), "(127.0.0.1)"));
	transport_close(t);

	/* An unknown service is found out without asking the network. */
	CHECK_EQ(tcp_try("127.0.0.1", "no-such-service-x", 0, &t),
		 -ENOENT);
	CHECK(strstr(transport_desc(t), " port no-such-service-x"));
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

/* A connection reset after the peer's last words: they are still read. */
TEST(tcp_reset)
{
	const struct linger reset = { .l_onoff = 1 };
	struct transport *t;
	uint64_t deadline;
	char port[16], c;
	struct pollfd p;
	int lfd, fd;
	ssize_t n;

	lfd = tcp_listen(port, sizeof(port), 1);
	CHECK(lfd >= 0);
	CHECK_EQ(tcp_try("127.0.0.1", port, 5000, &t), 0);
	p = (struct pollfd){ lfd, POLLIN, 0 };
	CHECK_EQ(poll(&p, 1, 5000), 1);
	fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
	CHECK(fd >= 0);
	CHECK_EQ(write(fd, "y", 1), 1);

	/* If it were still on its way, the reset could drop it. */
	CHECK_EQ(transport_wait(t, false, NULL, 0, 5000), 0);
	CHECK_EQ(setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)),
		 0);
	close(fd);

	/* The reset may take a moment to arrive. */
	deadline = now_ms() + 5000;
	while ((n = transport_write(t, "x", 1)) == 1 && now_ms() < deadline)
		usleep(1000);

	CHECK_EQ(n, -ECONNRESET);
	CHECK_EQ(transport_write(t, "x", 1), -EPIPE);
	CHECK_EQ(transport_read(t, &c, 1), 1);
	CHECK_EQ(c, 'y');
	CHECK_EQ(transport_read(t, &c, 1), 0);
	transport_close(t);
	close(lfd);
}

/* Why a name has no address: the resolver's words, or the system's. */
TEST(tcp_lookup)
{
	static const struct {
		int error, sys;		/* the resolver's, and errno */
		int err;
	} cases[] = {
		{ EAI_NONAME, 0, -ENOENT },
		{ EAI_AGAIN, 0, -EAGAIN },
		{ EAI_MEMORY, 0, -ENOMEM },
		{ EAI_SYSTEM, EMFILE, -EMFILE },
	};
	struct transport *t;
	const char *why;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		lookup_error = cases[i].error;
		lookup_errno = cases[i].sys;
		CHECK_EQ(tcp_try("h", "22", CONNECT_MS, &t), cases[i].err);
		lookup_error = 0;
		why = gai_strerror(cases[i].error);

		if (cases[i].sys)
			why = strerror(cases[i].sys);

		CHECK(!strcmp(transport_desc(t), "h port 22"));
		CHECK(!strcmp(transport_why(t), why));
		transport_close(t);
	}
}

/* Connect to @n addresses, which all fail: the error, and what is said. */
static int all_fail(const struct tcp_addr *addrs, size_t n, char *desc,
		    char *log, size_t len)
{
	enum log_level level = log_get_level();
	int saved = dup(STDERR_FILENO), err;
	FILE *tmp = tmpfile();
	struct transport *t;

	CHECK(tmp && saved >= 0);
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, n, CONNECT_MS), 0);
	fflush(stderr);
	dup2(fileno(tmp), STDERR_FILENO);
	log_set_level(LOG_DEBUG);
	err = run_open(t);
	log_set_level(level);
	dup2(saved, STDERR_FILENO);
	close(saved);

	rewind(tmp);
	log[fread(log, 1, len - 1, tmp)] = '\0';
	fclose(tmp);
	CHECK(transport_why(t));
	snprintf(desc, DESC_SIZE, "%s: %s", transport_desc(t),
		 transport_why(t) ?: "");
	transport_close(t);

	return err;
}

/* What failed of several addresses, and why: with the longest host name. */
TEST(tcp_reasons)
{
	char text[NAME_LEN_MAX + sizeof(" port no-such-service-x")];
	char port[PORT_SIZE], desc[DESC_SIZE], log[BUFSIZ];
	struct tcp_addr here, next, all, none, addrs[3];
	char name[NAME_LEN_MAX + 1];
	struct transport *t;
	int fd, filler;

	closed_port(port, sizeof(port));
	here = loopback(port);
	next = here;
	all = here;
	((struct sockaddr_in *)&next.addr)->sin_addr.s_addr =
		htonl(INADDR_LOOPBACK + 1);

	/* TCP never connects to everyone, so nothing is sent. */
	((struct sockaddr_in *)&all.addr)->sin_addr.s_addr =
		htonl(INADDR_BROADCAST);

	/* Each is said with -v; in the end the last that was tried. */
	addrs[0] = next;
	addrs[1] = here;
	addrs[2] = all;
	CHECK_EQ(all_fail(addrs, ARRAY_SIZE(addrs), desc, log, sizeof(log)),
		 -ECONNREFUSED);
	CHECK(!strcmp(desc, "test port 0 (127.0.0.1): Connection refused"));
	CHECK(strstr(log, "test port 0 (127.0.0.2): Connection refused\n"));
	CHECK(strstr(log, "test port 0 (127.0.0.1): Connection refused\n"));
	CHECK(strstr(log, "(255.255.255.255): Network is unreachable\n"));

	addrs[0] = all;
	addrs[1] = next;
	CHECK_EQ(all_fail(addrs, 2, desc, log, sizeof(log)), -ECONNREFUSED);
	CHECK(!strcmp(desc, "test port 0 (127.0.0.2): Connection refused"));
	CHECK_EQ(all_fail(addrs, 1, desc, log, sizeof(log)), -ENETUNREACH);
	CHECK(strstr(desc, "(255.255.255.255): Network is unreachable"));

	/* As an IPv6 address on a system that has no sockets for it. */
	none = here;
	none.addr.ss_family = AF_MAX;
	addrs[0] = here;
	addrs[1] = none;
	CHECK_EQ(all_fail(addrs, 2, desc, log, sizeof(log)), -ECONNREFUSED);
	CHECK(!strcmp(desc, "test port 0 (127.0.0.1): Connection refused"));
	CHECK(strstr(log, strerror(EAFNOSUPPORT)));
	addrs[0] = all;

	/* One that does not answer is told while we wait for it. */
	fd = full_listener(port, sizeof(port), &filler);
	addrs[1] = loopback(port);
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, 2, CONNECT_MS), 0);
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
	CHECK(!strcmp(transport_desc(t), "test port 0 (127.0.0.1)"));
	CHECK(!transport_why(t));
	transport_close(t);
	close(filler);
	close(fd);

	/* One that connects is told without what failed before it. */
	fd = tcp_listen(port, sizeof(port), 1);
	CHECK(fd >= 0);
	addrs[1] = loopback(port);
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, 2, CONNECT_MS), 0);
	CHECK_EQ(run_open(t), 0);
	CHECK(!transport_why(t));
	CHECK(!strcmp(transport_desc(t), "test port 0 (127.0.0.1)"));
	transport_close(t);
	close(fd);

	memset(name, 'a', NAME_LEN_MAX);
	name[NAME_LEN_MAX] = '\0';
	CHECK_EQ(tcp_try(name, "no-such-service-x", 0, &t), -ENOENT);
	snprintf(text, sizeof(text), "%s port no-such-service-x", name);
	CHECK(!strcmp(transport_desc(t), text));
	CHECK(transport_why(t));
	transport_close(t);
}

/* Each address in turn: refused, then timed out, then the right one. */
TEST(tcp_fallback)
{
	char closed[16], full[16];
	struct tcp_addr addrs[3];
	int full_fd, filler, fd;
	struct transport *t;
	struct pollfd pfd;
	uint64_t t0;

	if (listen_fd < 0)
		listen_fd = tcp_listen(listen_port, sizeof(listen_port), 8);

	CHECK(listen_fd >= 0);
	closed_port(closed, sizeof(closed));
	full_fd = full_listener(full, sizeof(full), &filler);

	/* Only the full one: -ETIMEDOUT after the timeout, not before. */
	addrs[0] = loopback(full);
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, 1, 200), 0);
	t0 = now_ms();
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(transport_state(t), TRANSPORT_CONNECTING);
	CHECK(transport_timeout(t) > 0 && transport_timeout(t) <= 200);
	CHECK_EQ(wait_open(t), -ETIMEDOUT);
	CHECK(now_ms() - t0 >= 200 && now_ms() - t0 < 2000);
	transport_close(t);

	addrs[0] = loopback(closed);
	addrs[1] = loopback(full);
	addrs[2] = loopback(listen_port);
	CHECK_EQ(transport_tcp_new_addrs(&t, addrs, 3, 200), 0);
	t0 = now_ms();
	CHECK_EQ(transport_connect(t), 0);
	CHECK_EQ(wait_open(t), 0);
	CHECK(now_ms() - t0 >= 200);
	CHECK(strstr(transport_desc(t), "(127.0.0.1)"));

	pfd = (struct pollfd){ listen_fd, POLLIN, 0 };
	CHECK_EQ(poll(&pfd, 1, 5000), 1);
	fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
	CHECK(fd >= 0);
	CHECK_EQ(transport_write(t, "ping", 4), 4);

	/* The time of its address is no time to wake up at any more. */
	CHECK_EQ(transport_timeout(t), -1);

	if (fd >= 0) {
		char buf[4];

		pfd = (struct pollfd){ fd, POLLIN, 0 };
		CHECK_EQ(poll(&pfd, 1, 5000), 1);
		CHECK_EQ(read(fd, buf, 4), 4);
		CHECK_MEM(buf, "ping", 4);
		close(fd);
	}

	transport_close(t);
	close(filler);
	close(full_fd);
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

/* Each program runs one proxy command deeper than we do, up to a limit. */
TEST(command_depth)
{
	char buf[256], want[256];
	static const struct {
		const char *ours, *theirs;	/* NULL: none, or refused */
	} cases[] = {
		{ NULL, "1" }, { "0", "1" }, { "7", "8" }, { "31", "32" },
		{ "32", NULL }, { "33", NULL }, { "", NULL }, { "x", NULL },
		{ "1x", NULL }, { "-1", NULL }, { "+1", NULL }, { " 1", NULL },
		{ "18446744073709551616", NULL },
	};
	struct transport *t;

	/* A longer name that begins with the same is another variable. */
	CHECK_EQ(setenv(TRANSPORT_DEPTH_ENV "X", "kept", 1), 0);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *ours = cases[i].ours;

		if (ours)
			CHECK_EQ(setenv(TRANSPORT_DEPTH_ENV, ours, 1), 0);
		else
			CHECK_EQ(unsetenv(TRANSPORT_DEPTH_ENV), 0);

		if (!cases[i].theirs) {
			CHECK_EQ(transport_command_new(&t, "true"), 0);
			CHECK_EQ(transport_connect(t), -EMLINK);
			transport_close(t);
			continue;
		}

		/*
		 * It is there once, and the rest of ours as it was. Asked of
		 * the kernel, as the shell would drop a second one.
		 */
		t = command("echo $(tr '\\0' '\\n' </proc/$$/environ | "
			    "grep -c ^SSH_PROXY_DEPTH=) "
			    "$SSH_PROXY_DEPTH $SSH_PROXY_DEPTHX");
		CHECK(read_line(t, buf, sizeof(buf)) > 0);
		snprintf(want, sizeof(want), "1 %s kept\n", cases[i].theirs);
		CHECK(!strcmp(buf, want));
		transport_close(t);

		/* Ours stays: other programs are not run for a proxy. */
		CHECK(ours ? !strcmp(getenv(TRANSPORT_DEPTH_ENV), ours) :
		      !getenv(TRANSPORT_DEPTH_ENV));
	}

	CHECK_EQ(unsetenv(TRANSPORT_DEPTH_ENV), 0);
	CHECK_EQ(unsetenv(TRANSPORT_DEPTH_ENV "X"), 0);
}

/* Whether a command that is started now ignores @sig. */
static bool command_ignores(int sig)
{
	unsigned long long ignored = 0;
	char buf[256], *line;
	struct transport *t;

	t = command("grep SigIgn /proc/self/status");
	CHECK(read_line(t, buf, sizeof(buf)) > 0);
	line = strstr(buf, "SigIgn:");
	CHECK(line && sscanf(line, "SigIgn: %llx", &ignored) == 1);
	transport_close(t);

	return ignored & 1ULL << (sig - 1);
}

/*
 * The program ignores what our caller told us to ignore, as nohup does, so
 * that it does not end before us; but neither SIGPIPE, which we ignore
 * ourselves, nor SIGCHLD.
 */
TEST(command_signals)
{
	static const struct {
		int sig;
		bool kept;
	} sigs[] = {
		{ SIGHUP, true }, { SIGINT, true }, { SIGQUIT, true },
		{ SIGTERM, true }, { SIGPIPE, false }, { SIGCHLD, false },
	};

	for (size_t i = 0; i < ARRAY_SIZE(sigs); i++) {
		struct sigaction before;

		sigaction(sigs[i].sig, NULL, &before);
		signal(sigs[i].sig, SIG_DFL);
		CHECK(!command_ignores(sigs[i].sig));
		signal(sigs[i].sig, SIG_IGN);
		CHECK_EQ(command_ignores(sigs[i].sig), sigs[i].kept);
		sigaction(sigs[i].sig, &before, NULL);
	}
}

/*
 * What was sent last still reaches a program that takes a while to pass
 * it on, in the file @path, once its input ends. Returns whether closing
 * did not wait longer than it takes: the program has then ended by itself,
 * and what was sent must be there. The time it takes to start is not
 * counted.
 */
static bool closes_in_time(const char *path)
{
	char buf[16] = "", cmd[2 * TEST_DIR_MAX];
	struct transport *t;
	uint64_t t0;
	FILE *f;

	snprintf(cmd, sizeof(cmd),
		 "sh -c 'read x; echo got; sleep 0.1; echo $x >%s'", path);
	unlink(path);
	t = command(cmd);
	CHECK_EQ(transport_write(t, "bye\n", 4), 4);
	CHECK(read_line(t, buf, sizeof(buf)) > 0);
	t0 = now_ms();
	transport_close(t);

	if (now_ms() - t0 >= CLOSE_IN_TIME_MS)
		return false;

	f = fopen(path, "r");
	CHECK(f && fgets(buf, sizeof(buf), f) && !strcmp(buf, "bye\n"));

	if (f)
		fclose(f);

	return true;
}

/* The command transport on its own terms. */
TEST(command_transport)
{
	char buf[256], path[TEST_DIR_MAX + 8];
	bool in_time = false;
	struct transport *t;
	uint64_t t0;
	pid_t pid;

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

	/* A busy machine may hold it up, but not each time. */
	for (int i = 0; i < CLOSE_TRIES && !in_time; i++)
		in_time = closes_in_time(path);

	CHECK(in_time);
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
	RUN(tcp_reset);
	RUN(tcp_lookup);
	RUN(tcp_reasons);
	RUN(tcp_fallback);
	RUN(command_signals);
	RUN(command_transport);
	RUN(command_depth);
	RUN(suite);

	return test_result();
}
