// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * One suite for every transport. Each fixture connects a transport to
 * an echo peer that may close suddenly after a number of bytes; the
 * suite moves data through it with small and large reads and writes.
 */

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>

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
	RUN(suite);

	return test_result();
}
