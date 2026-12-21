// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The event loop against the scripted peer: messages go to their
 * channels' owners, server opens and global requests to their
 * handlers, parts come and go, and an idle loop waits.
 */

#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/loop.h"
#include "core/ssh.h"
#include "util/log.h"

#define SCRIPT_MAX	8192
#define KEXED		"version\nexpect-version\nkex\n"
/* Channel types and request names, as the peer sends them. */
#define SESSION_HEX	"00000007 73657373696f6e"
#define X11_HEX		"00000003 783131"
#define UNKNOWN_HEX	"0000000b 666f6f406578616d706c65"
#define TEST_REQ	"test@example.org"
#define TEST_REQ_HEX	"00000010 74657374406578616d706c652e6f7267"
#define DONE_REQ	"done@x"
#define DONE_REQ_HEX	"00000006 646f6e654078"
#define EVENTS_MAX	32

static char peer_path[4096], dir[TEST_DIR_MAX], known[TEST_DIR_MAX + 16];

struct run {
	struct config cfg;
	struct conn c;
	struct loop l;
};

/* Keyed with the peer running @script, its loop set up. */
static int start(struct run *r, const char *script)
{
	char opt[2 * TEST_DIR_MAX], cmd[SCRIPT_MAX + 4096];
	struct conn_opts o = { .ssh_dir = dir };
	int err;

	config_init(&r->cfg);
	snprintf(opt, sizeof(opt), "UserKnownHostsFile %s", known);
	CHECK_EQ(config_option(&r->cfg, opt), 0);
	CHECK_EQ(config_option(&r->cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&r->cfg, "StrictHostKeyChecking accept-new"),
		 0);
	CHECK_EQ(config_finish(&r->cfg, "testhost", NULL, dir, "u"), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s'", peer_path, script);
	r->cfg.proxy_command = strdup(cmd);
	CHECK(r->cfg.proxy_command);
	unlink(known);
	err = conn_open(&r->c, &r->cfg, &o);
	if (!err)
		err = conn_keyed(&r->c);

	loop_init(&r->l, &r->c);

	return err;
}

static void stop(struct run *r)
{
	loop_free(&r->l);
	conn_close(&r->c);
	config_free(&r->cfg);
}

/* An owner that notes its channel's events, and lets go once closed. */
struct noter {
	struct loop_owner own;
	struct channel *ch;
	int events[EVENTS_MAX];
	size_t n;
	char data[64];
	size_t data_len;
};

static int note(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct noter *t = arg;

	CHECK(ch == t->ch);

	if (t->n < EVENTS_MAX)
		t->events[t->n++] = ev;

	if (ev == CHANNEL_DATA && t->data_len + ch->data_len <=
	    sizeof(t->data)) {
		memcpy(t->data + t->data_len, ch->data, ch->data_len);
		t->data_len += ch->data_len;
	}

	if (ev == CHANNEL_CLOSED) {
		loop_release(l);
		return channel_free(ch);
	}

	return 0;
}

static const struct loop_owner_ops noter_ops = { .event = note };

static void noter_init(struct noter *t, struct channel *ch)
{
	memset(t, 0, sizeof(*t));
	t->own = (struct loop_owner){ &noter_ops, t };
	t->ch = ch;
	loop_own(ch, &t->own);
}

/* Two channels at once: each event goes to its own channel's owner. */
TEST(dispatch)
{
	struct channel *a, *b;
	struct noter na, nb;
	struct run r;

	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"expect 90 " SESSION_HEX " 00000001\n"
		"packet 5b 00000001 00000006 00001000 00001000\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"packet 5e 00000001 00000002 6869\n"
		"packet 5e 00000000 00000002 796f\n"
		"packet 5e 00000001 00000001 21\n"
		"packet 61 00000000\n"
		"packet 61 00000001\n"
		"expect 97 00000005\n"
		"expect 97 00000006\n"
		"sleep 500\n"), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &a), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &b), 0);
	noter_init(&na, a);
	noter_init(&nb, b);
	loop_hold(&r.l);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK_EQ(na.n, 3);
	CHECK(na.events[0] == CHANNEL_OPENED && na.events[1] == CHANNEL_DATA &&
	      na.events[2] == CHANNEL_CLOSED);
	CHECK(na.data_len == 2 && !memcmp(na.data, "yo", 2));
	CHECK_EQ(nb.n, 4);
	CHECK(nb.data_len == 3 && !memcmp(nb.data, "hi!", 3));
	CHECK_EQ(r.c.chans.n, 0);
	stop(&r);
}

/* The x11 handler: takes it, and notes it in the noter at @arg. */
static int take_x11(struct loop *l, void *arg, struct channel *ch)
{
	struct noter *t = arg;

	CHECK(!strcmp(ch->kind, "x11"));
	CHECK_EQ(ch->open_len, 4);
	CHECK(ch->open_len == 4 && !memcmp(ch->open_data, "abcd", 4));
	noter_init(t, ch);
	loop_hold(l);

	return channel_accept(ch);
}

static int asked;

static int test_request(struct loop *l, void *arg, struct rd *r)
{
	uint32_t v;

	asked++;

	/* Its own fields follow. */
	if (rd_u32(r, &v) || v != 7 || rd_end(r))
		return -EBADMSG;

	return 1;
}

static int done_request(struct loop *l, void *arg, struct rd *r)
{
	loop_release(l);

	return 0;
}

/* Opens and requests from the server go to their handlers, or not. */
TEST(handlers)
{
	struct noter x;
	struct run r;

	CHECK_EQ(start(&r, KEXED
		"packet 5a " X11_HEX " 00000009 00001000 00001000 61626364\n"
		"expect 91 00000009 00000000 00200000 00008000\n"
		"packet 5a " UNKNOWN_HEX " 0000000a 00001000 00001000\n"
		"expect 92 0000000a 00000003\n"
		"packet 5a 0000000f 666f727761726465642d7463706970"
		" 0000000b 00001000 00001000\n"
		"expect 92 0000000b 00000001\n"
		"packet 50 " TEST_REQ_HEX " 01 00000007\n"
		"expect 81\n"
		"packet 50 00000003 787878 01\n"
		"expect 82\n"
		"packet 50 " TEST_REQ_HEX " 00 00000007\n"
		"packet 5e 00000000 00000001 78\n"
		"packet 61 00000000\n"
		"expect 97 00000009\n"
		"packet 50 " DONE_REQ_HEX " 00\n"
		"sleep 500\n"), 0);
	CHECK_EQ(loop_on_open(&r.l, "x11", take_x11, &x), 0);
	CHECK_EQ(loop_on_request(&r.l, TEST_REQ, test_request, NULL), 0);
	CHECK_EQ(loop_on_request(&r.l, DONE_REQ, done_request, NULL), 0);
	CHECK_EQ(loop_on_open(&r.l, "", take_x11, &x), -EINVAL);
	asked = 0;
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK_EQ(asked, 2);
	CHECK(x.n == 2 && x.events[0] == CHANNEL_DATA &&
	      x.events[1] == CHANNEL_CLOSED);
	CHECK(x.data_len == 1 && x.data[0] == 'x');
	stop(&r);

	/* A message the loop does not take after login ends it. */
	CHECK_EQ(start(&r, KEXED "packet 34\nsleep 500\n"), 0);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), -EPROTO);
	stop(&r);

	/* So does an error from a handler. */
	CHECK_EQ(start(&r, KEXED "packet 50 " TEST_REQ_HEX " 01\n"
		       "sleep 500\n"), 0);
	CHECK_EQ(loop_on_request(&r.l, TEST_REQ, test_request, NULL), 0);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), -EBADMSG);
	stop(&r);
}

/* A part over a pipe, which takes itself out once it has read. */
struct piper {
	struct loop_part part;
	int fd;
	bool ready;
	int works, reads;
	int last;		/* how often it had worked when taken out */
	struct loop_part *then;	/* added once it has read */
	int fail;		/* loop_fail() with it, once read */
};

static int piper_work(struct loop *l, void *arg)
{
	struct piper *p = arg;
	char c;

	p->works++;

	if (!p->ready)
		return 0;

	p->ready = false;

	if (read(p->fd, &c, 1) == 1)
		p->reads++;

	loop_remove(l, &p->part);
	p->last = p->works;

	if (p->fail)
		loop_fail(l, p->fail);

	if (p->then)
		return loop_add(l, p->then);

	return 0;
}

static void piper_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			  size_t n, int *timeout_ms)
{
	struct piper *p = arg;

	CHECK_EQ(n, 1);
	fds[0] = (struct pollfd){ p->fd, POLLIN, 0 };
}

static int piper_process(struct loop *l, void *arg, const struct pollfd *fds,
			 size_t n)
{
	struct piper *p = arg;

	if (fds[0].revents & POLLIN)
		p->ready = true;

	return 0;
}

static const struct loop_part_ops piper_ops = {
	.work = piper_work,
	.pollfds = piper_pollfds,
	.process = piper_process,
};

/* A part that only lets the loop go, the third time it works. */
struct ender {
	struct loop_part part;
	int works;
};

static int ender_work(struct loop *l, void *arg)
{
	struct ender *e = arg;

	/* A few turns on, so that a part taken out would work again. */
	if (++e->works == 3)
		loop_release(l);

	return 0;
}

static void ender_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			  size_t n, int *timeout_ms)
{
	*timeout_ms = 0;
}

static int ender_process(struct loop *l, void *arg, const struct pollfd *fds,
			 size_t n)
{
	return 0;
}

static const struct loop_part_ops ender_ops = {
	.work = ender_work,
	.pollfds = ender_pollfds,
	.process = ender_process,
};

/* Adds another part as it takes its results. */
struct adder {
	struct loop_part part, other;
	int waits, results;	/* the other's */
};

static int adder_work(struct loop *l, void *arg)
{
	return 0;
}

static void adder_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			  size_t n, int *timeout_ms)
{
	/* Its results come at once. */
	*timeout_ms = 0;
}

static int adder_process(struct loop *l, void *arg, const struct pollfd *fds,
			 size_t n)
{
	struct adder *a = arg;

	return a->other.added ? 0 : loop_add(l, &a->other);
}

static void added_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			  size_t n, int *timeout_ms)
{
	struct adder *a = arg;

	a->waits++;
}

static int added_process(struct loop *l, void *arg, const struct pollfd *fds,
			 size_t n)
{
	struct adder *a = arg;

	if (++a->results == 2)
		loop_release(l);

	return 0;
}

static const struct loop_part_ops adder_ops = {
	.work = adder_work,
	.pollfds = adder_pollfds,
	.process = adder_process,
};

static const struct loop_part_ops added_ops = {
	.work = adder_work,
	.pollfds = added_pollfds,
	.process = added_process,
};

/* One added while results are given out has none until it has waited. */
TEST(added_late)
{
	struct adder a = {
		.part = { .ops = &adder_ops, .arg = &a, .nfds = 1 },
		.other = { .ops = &added_ops, .arg = &a, .nfds = 1 },
	};
	struct run r;

	CHECK_EQ(start(&r, KEXED "sleep 1000\n"), 0);
	CHECK_EQ(loop_add(&r.l, &a.part), 0);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK_EQ(a.waits, 2);
	CHECK_EQ(a.results, 2);
	stop(&r);
}

/* A channel no one owns gives its place back once it is over. */
TEST(no_owner)
{
	struct channel *ch;
	struct run r;

	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"expect 90 " SESSION_HEX " 00000001\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"packet 5e 00000000 00000001 78\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"packet 5c 00000001 00000001 00000000 00000000\n"
		"packet 50 " DONE_REQ_HEX " 00\n"
		"sleep 500\n"), 0);
	CHECK_EQ(loop_on_request(&r.l, DONE_REQ, done_request, NULL), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK_EQ(r.c.chans.n, 0);
	stop(&r);
}

/* With nothing to hold it, the loop still lets our key exchange end. */
TEST(ends_after_exchange)
{
	struct run r;

	CHECK_EQ(start(&r, KEXED "sleep 200\nkex\nsleep 500\n"), 0);
	CHECK_EQ(kex_rekey(&r.c.k), 0);
	CHECK(kex_busy(&r.c.k));
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK(!kex_busy(&r.c.k));
	stop(&r);
}

/* Parts come and go from within their callbacks; one can end it all. */
TEST(parts)
{
	struct ender e = { .part = { .ops = &ender_ops, .arg = &e } };
	struct piper p = {
		.part = { .ops = &piper_ops, .arg = &p, .nfds = 1 },
	};
	int pipes[2];
	struct run r;

	CHECK_EQ(pipe(pipes), 0);
	p.fd = pipes[0];
	p.then = &e.part;
	CHECK_EQ(start(&r, KEXED "sleep 2000\n"), 0);
	CHECK_EQ(loop_add(&r.l, &p.part), 0);
	CHECK_EQ(loop_add(&r.l, &p.part), -EINVAL);
	CHECK_EQ(write(pipes[1], "x", 1), 1);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK_EQ(p.reads, 1);
	CHECK(!p.part.added && e.part.added);

	/* Once out it is left alone, as it may be freed then. */
	CHECK_EQ(p.works, p.last);
	CHECK_EQ(e.works, 3);
	stop(&r);

	p = (struct piper){ .part = { .ops = &piper_ops, .arg = &p, .nfds = 1 },
			    .fd = pipes[0],
			    .fail = -ENOLINK };
	CHECK_EQ(start(&r, KEXED "sleep 2000\n"), 0);
	CHECK_EQ(loop_add(&r.l, &p.part), 0);
	CHECK_EQ(write(pipes[1], "y", 1), 1);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), -ENOLINK);
	stop(&r);
	close(pipes[0]);
	close(pipes[1]);
}

/* A part with a timer of @ms, which counts how often it works. */
struct timer {
	struct loop_part part;
	int ms;
	int works;
	/* Polled in the first turn, then no longer wanted. */
	int fd;
};

static int timer_work(struct loop *l, void *arg)
{
	struct timer *t = arg;

	t->works++;

	return 0;
}

static void timer_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			  size_t n, int *timeout_ms)
{
	struct timer *t = arg;

	if (t->ms >= 0 && (*timeout_ms < 0 || *timeout_ms > t->ms))
		*timeout_ms = t->ms;

	if (t->works == 1)
		fds[0] = (struct pollfd){ t->fd, POLLIN, 0 };
}

static const struct loop_part_ops timer_ops = {
	.work = timer_work,
	.pollfds = timer_pollfds,
	.process = ender_process,
};

static long ms_since(const struct timespec *a)
{
	struct timespec b;

	clock_gettime(CLOCK_MONOTONIC, &b);

	return (b.tv_sec - a->tv_sec) * 1000 +
	       (b.tv_nsec - a->tv_nsec) / 1000000;
}

/* An idle loop waits: a few turns, not a spin, until the server speaks. */
TEST(idle)
{
	struct timer t = {
		.part = { .ops = &timer_ops, .arg = &t, .nfds = 1 }, .ms = -1,
	};
	struct timespec a;
	struct run r;
	int gone[2];
	long ms;

	/* Its writer is gone, which poll() says for ever if it is asked. */
	CHECK_EQ(pipe(gone), 0);
	close(gone[1]);
	t.fd = gone[0];
	CHECK_EQ(start(&r, KEXED "sleep 1000\n"
		       "packet 50 " DONE_REQ_HEX " 00\nsleep 500\n"), 0);
	CHECK_EQ(loop_on_request(&r.l, DONE_REQ, done_request, NULL), 0);
	CHECK_EQ(loop_add(&r.l, &t.part), 0);
	loop_hold(&r.l);
	clock_gettime(CLOCK_MONOTONIC, &a);
	CHECK_EQ(loop_run(&r.l), 0);
	ms = ms_since(&a);
	CHECK(ms >= 800);
	CHECK(r.l.turns < 10);
	stop(&r);

	/* A part's timer of 100 ms: about ten turns in a second. */
	t = (struct timer){
		.part = { .ops = &timer_ops, .arg = &t, .nfds = 1 }, .ms = 100,
		.fd = gone[0],
	};
	CHECK_EQ(start(&r, KEXED "sleep 1000\n"
		       "packet 50 " DONE_REQ_HEX " 00\nsleep 500\n"), 0);
	CHECK_EQ(loop_on_request(&r.l, DONE_REQ, done_request, NULL), 0);
	CHECK_EQ(loop_add(&r.l, &t.part), 0);
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK(t.works >= 5 && t.works <= 30);
	stop(&r);
	close(gone[0]);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	test_tmpdir(dir, sizeof(dir), "test_loop");
	snprintf(known, sizeof(known), "%s/known_hosts", dir);

	if (crypto_init())
		return EXIT_FAILURE;

	/* The verdict and the host key added are not this test's. */
	log_set_level(LOG_ERR);
	RUN(dispatch);
	RUN(handlers);
	RUN(added_late);
	RUN(ends_after_exchange);
	RUN(no_owner);
	RUN(parts);
	RUN(idle);
	crypto_exit();

	return test_result();
}
