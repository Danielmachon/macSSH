// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * One suite for every transport. Each fixture connects a transport to
 * an echo peer that may close suddenly after a number of bytes; the
 * suite moves data through it with small and large reads and writes.
 */

#define _GNU_SOURCE	/* pipe2 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "transport/transport.h"
#include "util/mem.h"

#define NO_CLOSE	SIZE_MAX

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
	size_t sent = 0, got = 0;
	uint64_t deadline = now_ms() + 20000;
	bool eof = false, failed = false;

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
	uint8_t b;
	uint64_t t0;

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
	struct transport *t;
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	int sv[2], a[2], b[2], keep[3];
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
	RUN(memory_pair);
	RUN(memory_limits);
	RUN(fd_transport);
	RUN(suite);

	return test_result();
}
