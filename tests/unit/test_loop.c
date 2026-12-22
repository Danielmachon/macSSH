// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The event loop against the scripted peer: messages go to their
 * channels' owners, server opens and global requests to their
 * handlers, parts come and go, and an idle loop waits. Then the pump
 * between a channel and descriptors.
 */

#include <errno.h>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/loop.h"
#include "client/pump.h"
#include "client/tty.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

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
/* A test that waits for what does not come is ended. */
#define ALARM_S		20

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

/* A channel's owner with a pump, as the session and forwards have. */
struct pumped {
	struct loop_owner own;
	struct pump p;
	bool opened, closed;
};

static int pumped_event(struct loop *l, void *arg, struct channel *ch,
			int ev)
{
	struct pumped *u = arg;
	int err;

	if (ev == CHANNEL_OPENED) {
		u->opened = true;
		pump_start(&u->p);
	}

	err = pump_event(&u->p, ev);
	if (err || (ev != CHANNEL_CLOSED && ev != CHANNEL_REFUSED))
		return err;

	/* The pump is still a part of the loop, without its channel. */
	u->closed = true;
	loop_release(l);

	return channel_free(ch);
}

static const struct loop_owner_ops pumped_ops = { .event = pumped_event };

/* A session channel through a pump on @o, until the server closes it. */
static int run_pump(struct run *r, struct pumped *u, const struct pump_opts *o,
		    const char *prefix)
{
	struct channel *ch;
	int err;

	CHECK_EQ(channel_open_session(&r->c.chans, &ch), 0);
	memset(u, 0, sizeof(*u));
	u->own = (struct loop_owner){ &pumped_ops, u };
	loop_own(ch, &u->own);
	CHECK_EQ(pump_init(&u->p, &r->l, ch, o), 0);

	if (prefix)
		CHECK_EQ(pump_put(&u->p, prefix, strlen(prefix)), 0);

	loop_hold(&r->l);
	err = loop_run(&r->l);
	pump_fini(&u->p);

	return err;
}

/* Someone who answers once the first data has come. */
struct answerer {
	struct loop_owner own;
	int master, calls;
	bool data;
};

static int answer_event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct answerer *a = arg;

	if (ev == CHANNEL_DATA) {
		CHECK_EQ(a->calls, 0);
		a->data = true;
		CHECK_EQ(write(a->master, "yes\n", 4), 4);
	}

	return 0;
}

static const struct loop_owner_ops answer_ops = { .event = answer_event };
static struct loop *answered_loop;

static int answered(void *arg, int err, const char *answer, size_t len)
{
	struct answerer *a = arg;

	a->calls++;
	CHECK(!err && !strcmp(answer, "yes"));
	loop_release(answered_loop);

	return 0;
}

/* The loop goes on while a question is out, and brings its answer. */
TEST(question)
{
	const struct prompt_question q = { .text = "well? ", .echo = true };
	struct answerer a = { 0 };
	struct channel *ch;
	char name[256];
	struct run r;
	int slave;

	CHECK_EQ(openpty(&a.master, &slave, name, NULL, NULL), 0);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"sleep 200\n"
		"packet 5e 00000000 00000001 78\n"
		"sleep 3000\n"), 0);
	prompt_init(&r.c.prompt, name);
	CHECK_EQ(conn_ask(&r.c, &q, answered, &a), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	a.own = (struct loop_owner){ &answer_ops, &a };
	loop_own(ch, &a.own);
	answered_loop = &r.l;
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK(a.data && a.calls == 1);
	CHECK(r.l.turns < 20);
	stop(&r);
	close(slave);
	close(a.master);
}

/* A terminal with a pump on it, and a question while that is there. */
struct ask_run {
	struct loop_owner own;
	struct loop_part part;
	struct pump pump;
	struct run *r;
	int master, data, answers;
	bool asked;
};

/* The pump's channel: what to type once the server sent something. */
static int ask_event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	static const char *const typed[] = { "yes\r", "go" };
	struct ask_run *a = arg;
	int err;

	if (ev == CHANNEL_DATA && a->data < (int)ARRAY_SIZE(typed)) {
		const char *s = typed[a->data++];

		/* The answer while asked, and input once answered. */
		CHECK_EQ(tty_asking(), a->data == 1);
		CHECK_EQ(write(a->master, s, strlen(s)), (ssize_t)strlen(s));
	}

	err = pump_event(&a->pump, ev);

	if (ev == CHANNEL_CLOSED)
		loop_release(l);

	return err;
}

static const struct loop_owner_ops ask_owner_ops = { .event = ask_event };

static int word_told(void *arg, int err, const char *answer, size_t len)
{
	struct ask_run *a = arg;

	a->answers++;
	CHECK(!err && !strcmp(answer, "yes"));

	return 0;
}

/* Before the pump's turn: asked when it was told that it may read. */
static int ask_work(struct loop *l, void *arg)
{
	const struct prompt_question q = { .text = "word: " };
	struct ask_run *a = arg;

	if (a->asked || !a->pump.in_ready)
		return 0;

	a->asked = true;

	return conn_ask(&a->r->c, &q, word_told, a);
}

static void ask_pollfds(struct loop *l, void *arg, struct pollfd *fds,
			size_t n, int *timeout_ms)
{
}

static int ask_process(struct loop *l, void *arg, const struct pollfd *fds,
		       size_t n)
{
	return 0;
}

static const struct loop_part_ops ask_part_ops = {
	.work = ask_work,
	.pollfds = ask_pollfds,
	.process = ask_process,
};

/*
 * While a question is out on a session's terminal, the pump does not
 * take the answer as input, nor write among the question; and it does
 * not read what the question dropped, which would block.
 */
TEST(question_and_pump)
{
	struct pump_opts o = { 0 };
	char name[256], shown[64];
	struct ask_run a = { 0 };
	struct channel *ch;
	struct run r;
	ssize_t n;
	int slave;

	CHECK_EQ(openpty(&a.master, &slave, name, NULL, NULL), 0);
	tty_enter_raw(slave);
	CHECK_EQ(write(a.master, "x", 1), 1);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"sleep 300\n"
		"packet 5f 00000000 00000001 00000002 6f6f\n"
		"packet 5e 00000000 00000004 6c617465\n"
		"sleep 300\n"
		"packet 5e 00000000 00000001 21\n"
		"expect 94 00000005 00000002 676f\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 300\n"), 0);
	prompt_init(&r.c.prompt, name);
	a.r = &r;
	a.part = (struct loop_part){ .ops = &ask_part_ops, .arg = &a };
	CHECK_EQ(loop_add(&r.l, &a.part), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	a.own = (struct loop_owner){ &ask_owner_ops, &a };
	loop_own(ch, &a.own);
	o.in = slave;
	o.out = slave;
	o.err = slave;
	CHECK_EQ(pump_init(&a.pump, &r.l, ch, &o), 0);
	pump_start(&a.pump);
	loop_hold(&r.l);

	/* A read that blocks would last for ever. */
	alarm(ALARM_S);
	CHECK_EQ(loop_run(&r.l), 0);
	alarm(0);
	CHECK(a.data == 2 && a.answers == 1);
	n = read(a.master, shown, sizeof(shown) - 1);
	shown[n > 0 ? n : 0] = '\0';
	CHECK(!strcmp(shown, "word: \r\nlateoo!"));
	pump_fini(&a.pump);
	loop_remove(&r.l, &a.part);
	tty_restore();
	stop(&r);
	close(slave);
	close(a.master);
}

static int never_told(void *arg, int err, const char *answer, size_t len)
{
	CHECK_EQ(err, -ECANCELED);

	return 0;
}

/* A session that is not on the terminal goes on beside the question. */
TEST(question_beside_pump)
{
	const struct prompt_question q = { .text = "word: " };
	struct ask_run a = { .data = EVENTS_MAX };
	int master, slave, in[2], out[2], err[2];
	struct pump_opts o = { 0 };
	char name[256], got[8];
	struct channel *ch;
	struct run r;

	CHECK_EQ(openpty(&master, &slave, name, NULL, NULL), 0);
	CHECK(!pipe(in) && !pipe(out) && !pipe(err));
	CHECK_EQ(write(in[1], "go", 2), 2);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"expect 94 00000005 00000002 676f\n"
		"packet 5f 00000000 00000001 00000002 6f6f\n"
		"packet 5e 00000000 00000004 6c617465\n"
		"sleep 300\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 300\n"), 0);
	prompt_init(&r.c.prompt, name);
	CHECK_EQ(conn_ask(&r.c, &q, never_told, NULL), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	a.own = (struct loop_owner){ &ask_owner_ops, &a };
	loop_own(ch, &a.own);
	o.in = in[0];
	o.out = out[1];
	o.err = err[1];
	CHECK_EQ(pump_init(&a.pump, &r.l, ch, &o), 0);
	pump_start(&a.pump);
	loop_hold(&r.l);
	alarm(ALARM_S);
	CHECK_EQ(loop_run(&r.l), 0);
	alarm(0);
	CHECK(prompt_asking(&r.c.prompt));
	CHECK(pump_drained(&a.pump));
	CHECK(read(out[0], got, sizeof(got)) == 4 && !memcmp(got, "late", 4));
	CHECK(read(err[0], got, sizeof(got)) == 2 && !memcmp(got, "oo", 2));
	pump_fini(&a.pump);
	stop(&r);
	CHECK(!tty_asking());

	for (int i = 0; i < 2; i++) {
		close(in[i]);
		close(out[i]);
		close(err[i]);
	}

	close(slave);
	close(master);
}

/* What @fd has, up to its end, into @buf. */
static size_t slurp(int fd, char *buf, size_t size)
{
	size_t n = 0;
	ssize_t got;

	while (n < size && (got = read(fd, buf + n, size - n)) > 0)
		n += got;

	return n;
}

#define CONFIRM_HEX(window, max) \
	"expect 90 " SESSION_HEX " 00000000\n" \
	"packet 5b 00000000 00000005 " window " " max "\n"

/* Both ways, within a small window and packet size, then the ends. */
TEST(pump_both_ways)
{
	int in[2], out[2], err[2];
	struct pumped u;
	struct run r;
	char got[64];
	size_t n;

	CHECK(!pipe(in) && !pipe(out) && !pipe(err));
	CHECK_EQ(write(in[1], "hello!", 6), 6);
	close(in[1]);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00000005", "00000003")
		"expect 94 00000005 00000003 68656c\n"
		"expect 94 00000005 00000002 6c6f\n"
		"packet 5d 00000000 00000010\n"
		"expect 94 00000005 00000001 21\n"
		"expect 96 00000005\n"
		"packet 5e 00000000 00000003 6f7574\n"
		"packet 5f 00000000 00000001 00000003 657272\n"
		"packet 60 00000000\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = in[0], .out = out[1], .err = err[1] }, NULL), 0);
	CHECK(u.opened && u.closed);
	close(out[1]);
	close(err[1]);
	n = slurp(out[0], got, sizeof(got));
	CHECK(n == 3 && !memcmp(got, "out", 3));
	n = slurp(err[0], got, sizeof(got));
	CHECK(n == 3 && !memcmp(got, "err", 3));
	stop(&r);
	close(in[0]);
	close(out[0]);
	close(err[0]);
}

/* Its reader gone: what comes is dropped, and the channel closed. */
TEST(pump_gone)
{
	struct pumped u;
	struct run r;
	int out[2];

	CHECK_EQ(pipe(out), 0);
	close(out[0]);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"packet 5e 00000000 00000001 78\n"
		"expect 97 00000005\n"
		"packet 5e 00000000 00000001 79\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = -1, .out = out[1], .err = -1, .close_if_gone = true },
		NULL), 0);
	CHECK(u.p.out_gone && u.closed);
	stop(&r);
	close(out[1]);
}

/*
 * A socket both ways: its write side shut on the server's EOF, then
 * ours sent at its end, and CLOSE once both ways have ended.
 */
TEST(pump_socket)
{
	struct pumped u;
	struct run r;
	char got[64];
	int sv[2];
	size_t n;

	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	CHECK_EQ(write(sv[1], "xyz", 3), 3);
	CHECK_EQ(shutdown(sv[1], SHUT_WR), 0);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"expect 94 00000005 00000003 78797a\n"
		"packet 5e 00000000 00000003 616263\n"
		"packet 60 00000000\n"
		"expect 96 00000005\n"
		"expect 97 00000005\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = sv[0], .out = sv[0], .err = -1, .shut_out = true,
		.close_at_end = true }, NULL), 0);
	CHECK(u.closed && u.p.out_shut);

	/* The data, and then the end, though our end is still open. */
	n = recv(sv[1], got, sizeof(got), MSG_DONTWAIT);
	CHECK(n == 3 && !memcmp(got, "abc", 3));
	CHECK_EQ(recv(sv[1], got, sizeof(got), MSG_DONTWAIT), 0);
	close(sv[0]);
	stop(&r);
	close(sv[1]);
}

/* Its input at an end, a pump waits for the server, without spinning. */
TEST(pump_ended)
{
	int null = open("/dev/null", O_RDONLY);
	struct pumped u;
	struct run r;

	CHECK(null >= 0);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"expect 96 00000005\n"
		"sleep 500\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = null, .out = -1, .err = -1 }, NULL), 0);
	CHECK(u.closed);
	CHECK(r.l.turns < 50);
	stop(&r);
	close(null);
}

/* A pump that holds the loop itself, and one end of its input. */
struct holder {
	struct loop_owner own;
	struct pump p;
	int in;
	bool told;		/* the last request came */
};

static int holder_told(struct loop *l, void *arg, struct rd *r)
{
	struct holder *h = arg;

	h->told = true;
	loop_release(l);

	return 0;
}

static int holder_event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct holder *h = arg;

	if (ev == CHANNEL_OPENED)
		pump_start(&h->p);

	/* Input after the server's EOF, which is no end of ours. */
	if (ev == CHANNEL_EOF)
		CHECK_EQ(write(h->in, "in", 2), 2);

	return pump_event(&h->p, ev);
}

static const struct loop_owner_ops holder_ops = { .event = holder_event };

/*
 * The hold of a pump goes once, when its channel is closed, or with the
 * pump: what else holds the loop holds it after.
 */
TEST(pump_holds)
{
	struct pump_opts o = { .out = -1, .err = -1, .hold = true };
	struct holder h = { 0 };
	struct channel *ch;
	struct run r;
	int in[2];

	CHECK_EQ(pipe(in), 0);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"packet 60 00000000\n"
		"expect 94 00000005 00000002 696e\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 200\n"
		"packet 50 " TEST_REQ_HEX " 01\n"
		"expect 82\n"
		"packet 50 " DONE_REQ_HEX " 00\n"
		"sleep 500\n"), 0);
	CHECK_EQ(loop_on_request(&r.l, DONE_REQ, holder_told, &h), 0);
	CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
	h.own = (struct loop_owner){ &holder_ops, &h };
	h.in = in[1];
	o.in = in[0];
	loop_own(ch, &h.own);
	CHECK_EQ(pump_init(&h.p, &r.l, ch, &o), 0);
	CHECK_EQ(r.l.holds, 1);

	/* This one is let go by the last request. */
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK(h.told);
	CHECK(ch->state == CHANNEL_DONE);
	CHECK_EQ(r.l.holds, 0);
	pump_fini(&h.p);
	CHECK_EQ(r.l.holds, 0);

	/* A pump that ends before its channel. */
	CHECK_EQ(pump_init(&h.p, &r.l, ch, &o), 0);
	CHECK_EQ(r.l.holds, 1);
	pump_fini(&h.p);
	CHECK_EQ(r.l.holds, 0);
	stop(&r);
	close(in[0]);
	close(in[1]);
}

/* Fill @fd, which does not block, until it takes no more. */
static size_t fill(int fd)
{
	static const char zeros[1024];
	size_t n = 0;
	ssize_t put;

	while ((put = write(fd, zeros, sizeof(zeros))) > 0)
		n += put;

	return n;
}

/*
 * Output whose reader is slow goes once it reads, though the server says
 * nothing more by then: to out, to err, and to a socket that is shut
 * after, not before.
 */
TEST(pump_slow_reader)
{
	enum { OUT, ERR, SOCKET, WAYS };

	for (int way = 0; way < WAYS; way++) {
		struct pump_opts o = { .in = -1, .out = -1, .err = -1 };
		int fds[2], status = -1;
		struct pumped u;
		struct run r;
		size_t full;
		pid_t pid;

		if (way == SOCKET) {
			CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
			o.shut_out = true;
		} else {
			CHECK_EQ(pipe(fds), 0);
		}

		CHECK_EQ(fcntl(fds[1], F_SETFL, O_NONBLOCK), 0);
		full = fill(fds[1]);

		if (way == ERR)
			o.err = fds[1];
		else
			o.out = fds[1];

		/* The reader is slow from when there is a connection. */
		CHECK_EQ(start(&r, way == ERR ?
			KEXED CONFIRM_HEX("00001000", "00001000")
			"packet 5f 00000000 00000001 00000002 6869\n"
			"packet 60 00000000\n"
			"sleep 2500\npacket 61 00000000\nsleep 500\n" :
			KEXED CONFIRM_HEX("00001000", "00001000")
			"packet 5e 00000000 00000002 6869\n"
			"packet 60 00000000\n"
			"sleep 2500\npacket 61 00000000\nsleep 500\n"), 0);
		fflush(stderr);
		pid = fork();
		CHECK(pid >= 0);

		if (!pid) {
			static char all[1 << 20];
			struct timespec since;
			size_t n = 0;
			ssize_t got;

			close(fds[1]);
			usleep(400000);
			clock_gettime(CLOCK_MONOTONIC, &since);

			while (n < full + 2 &&
			       (got = read(fds[0], all + n, full + 2 - n)) > 0)
				n += got;

			/* All of it, long before the server's next word. */
			_exit(n == full + 2 && !memcmp(all + full, "hi", 2) &&
			      ms_since(&since) < 2000 ? 0 : EXIT_FAILURE);
		}

		close(fds[0]);
		CHECK_EQ(run_pump(&r, &u, &o, NULL), 0);
		CHECK_EQ(u.p.out_shut, way == SOCKET);
		CHECK_EQ(waitpid(pid, &status, 0), pid);
		CHECK_EQ(status, 0);
		stop(&r);
		close(fds[1]);
	}
}

/* A channel that never opens takes no input: it is left to be read. */
TEST(pump_refused)
{
	struct pumped u;
	struct run r;
	char got[8];
	int in[2];

	CHECK_EQ(pipe(in), 0);
	CHECK_EQ(write(in[1], "kept", 4), 4);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"sleep 200\n"
		"packet 5c 00000000 00000001 00000000 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = in[0], .out = -1, .err = -1 }, NULL), 0);
	CHECK(!u.opened);
	CHECK_EQ(fcntl(in[0], F_SETFL, O_NONBLOCK), 0);
	CHECK_EQ(read(in[0], got, sizeof(got)), 4);
	stop(&r);
	close(in[0]);
	close(in[1]);
}

/* Output that cannot be written is said once, however much comes. */
TEST(pump_full_disk)
{
	int full = open("/dev/full", O_WRONLY), saved = dup(STDERR_FILENO);
	char said[1024], *first;
	FILE *err = tmpfile();
	struct pumped u;
	struct run r;
	int ret;

	CHECK(full >= 0 && saved >= 0 && err);
	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"packet 5e 00000000 00000001 78\n"
		"sleep 100\n"
		"packet 5e 00000000 00000001 79\n"
		"sleep 100\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	fflush(stderr);
	dup2(fileno(err), STDERR_FILENO);
	ret = run_pump(&r, &u, &(struct pump_opts){
		.in = -1, .out = full, .err = -1, .out_name = "stdout" },
		       NULL);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(err);
	said[fread(said, 1, sizeof(said) - 1, err)] = '\0';
	fclose(err);
	CHECK_EQ(ret, 0);
	CHECK(u.closed && u.p.out_gone);
	CHECK(strstr(said, "stdout: No space left on device"));
	first = strstr(said, strerror(ENOSPC));
	CHECK(first && !strstr(first + 1, strerror(ENOSPC)));
	stop(&r);
	close(full);
}

/* The most data in one message, and chunks of it that wait in a file. */
#define CHUNK		CHANNEL_PACKET
#define BIG_WINDOW	"7fffffff"
#define BIG_MAX		"00008000"

/* Two pumps, started together once both channels are open. */
struct pair {
	struct pumped u[2];
	int opened;
};

static struct pair pair;

static int pair_event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct pumped *u = arg;

	if (ev == CHANNEL_OPENED && ++pair.opened == 2) {
		pump_start(&pair.u[0].p);
		pump_start(&pair.u[1].p);
	}

	return pump_event(&u->p, ev);
}

static const struct loop_owner_ops pair_ops = { .event = pair_event };

/* A file of @n chunks to read. */
static int chunks(int n)
{
	static const uint8_t chunk[CHUNK];
	char path[TEST_DIR_MAX + 8];
	int fd;

	snprintf(path, sizeof(path), "%s/in", dir);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0);

	for (int i = 0; i < n; i++)
		CHECK_EQ(write(fd, chunk, sizeof(chunk)),
			 (ssize_t)sizeof(chunk));

	CHECK_EQ(lseek(fd, 0, SEEK_SET), 0);

	return fd;
}

/*
 * What a pump could not send for want of room in the output goes once
 * that has gone, with nothing else to wake the loop: a server that
 * reads late, and whose window never needs an adjust.
 */
TEST(pump_resumes)
{
	int fd = chunks(64);
	char script[2048];
	struct pumped u;
	struct run r;
	size_t at;

	at = snprintf(script, sizeof(script), "%s", KEXED
		      CONFIRM_HEX(BIG_WINDOW, BIG_MAX) "sleep 500\n");

	for (int i = 0; i < 64; i++)
		at += snprintf(script + at, sizeof(script) - at,
			       "expect 94 00000005 00008000\n");

	snprintf(script + at, sizeof(script) - at,
		 "expect 96 00000005\npacket 61 00000000\nsleep 500\n");
	CHECK_EQ(start(&r, script), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = fd, .out = -1, .err = -1 }, NULL), 0);
	CHECK(u.closed);

	/* And it waited for that rather than tried again and again. */
	CHECK(r.l.turns < 1000);
	stop(&r);
	close(fd);
}

/*
 * Two channels share the output: once the first has filled it, the
 * second goes next, whether the first has more to send or not.
 */
TEST(pump_turns)
{
	static const int waiting[] = { 1, 8 };

	for (size_t c = 0; c < ARRAY_SIZE(waiting); c++) {
		int fd = chunks(waiting[c]), hello[2];
		char script[2048];
		struct run r;
		size_t at;

		at = snprintf(script, sizeof(script), "%s", KEXED
			      "expect 90 " SESSION_HEX " 00000000\n"
			      "expect 90 " SESSION_HEX " 00000001\n"
			      "packet 5b 00000000 00000005 " BIG_WINDOW " "
			      BIG_MAX "\n"
			      "packet 5b 00000001 00000006 " BIG_WINDOW " "
			      BIG_MAX "\n"
			      "expect 94 00000005 00008000\n");

		/* The end of a file is seen only after its last chunk. */
		at += snprintf(script + at, sizeof(script) - at,
			       "expect 94 00000006 00000005 68656c6c6f\n");

		for (int i = 1; i < waiting[c]; i++)
			at += snprintf(script + at, sizeof(script) - at,
				       "expect 94 00000005 00008000\n");

		snprintf(script + at, sizeof(script) - at,
			 "expect 96 00000005\n"
			 "packet 50 " DONE_REQ_HEX " 00\nsleep 500\n");
		CHECK_EQ(start(&r, script), 0);
		CHECK_EQ(loop_on_request(&r.l, DONE_REQ, done_request, NULL),
			 0);
		CHECK_EQ(pipe(hello), 0);
		CHECK_EQ(write(hello[1], "hello", 5), 5);
		memset(&pair, 0, sizeof(pair));

		for (int i = 0; i < 2; i++) {
			struct pumped *u = &pair.u[i];
			struct channel *ch;

			CHECK_EQ(channel_open_session(&r.c.chans, &ch), 0);
			u->own = (struct loop_owner){ &pair_ops, u };
			loop_own(ch, &u->own);
			CHECK_EQ(pump_init(&u->p, &r.l, ch,
					   &(struct pump_opts){
				.in = i ? hello[0] : fd, .out = -1,
				.err = -1 }), 0);
		}

		loop_hold(&r.l);
		CHECK_EQ(loop_run(&r.l), 0);
		pump_fini(&pair.u[0].p);
		pump_fini(&pair.u[1].p);
		stop(&r);
		close(hello[0]);
		close(hello[1]);
		close(fd);
	}
}

/* The x11 handler for a socket: its pump goes at once. */
struct x11_pump {
	struct pumped u;
	int fd;
};

static int pump_x11(struct loop *l, void *arg, struct channel *ch)
{
	struct x11_pump *x = arg;
	int err;

	/* Taken while our key exchange runs, which this is about. */
	CHECK(kex_busy(&l->c->k));
	x->u.own = (struct loop_owner){ &pumped_ops, &x->u };
	loop_own(ch, &x->u.own);
	err = channel_accept(ch);
	if (!err)
		err = pump_init(&x->u.p, l, ch, &(struct pump_opts){
			.in = x->fd, .out = x->fd, .err = -1,
			.shut_out = true, .close_at_end = true });

	pump_start(&x->u.p);

	return err;
}

/*
 * A server's open taken during our key exchange, whose local end is
 * closed already: our answer, EOF and CLOSE go after the exchange.
 */
TEST(open_in_exchange)
{
	struct x11_pump x = { 0 };
	struct run r;
	int sv[2];

	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	close(sv[1]);
	x.fd = sv[0];
	CHECK_EQ(start(&r, KEXED "sleep 300\n"
		"packet 5a " X11_HEX " 00000009 00001000 00001000\n"
		"kex\n"
		"expect 91 00000009 00000000\n"
		"expect 96 00000009\n"
		"packet 60 00000000\n"
		"expect 97 00000009\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(loop_on_open(&r.l, "x11", pump_x11, &x), 0);
	CHECK_EQ(kex_rekey(&r.c.k), 0);

	/* pumped_event() lets go once the channel is closed. */
	loop_hold(&r.l);
	CHECK_EQ(loop_run(&r.l), 0);
	CHECK(x.u.closed);
	pump_fini(&x.u.p);
	stop(&r);
	close(sv[0]);
}

/* Bytes read before the pump came go first. */
TEST(pump_put)
{
	struct pumped u;
	struct run r;

	CHECK_EQ(start(&r, KEXED CONFIRM_HEX("00001000", "00001000")
		"expect 94 00000005 00000003 707265\n"
		"packet 61 00000000\n"
		"sleep 500\n"), 0);
	CHECK_EQ(run_pump(&r, &u, &(struct pump_opts){
		.in = -1, .out = -1, .err = -1 }, "pre"), 0);
	CHECK(u.closed && !u.p.in.len);
	stop(&r);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);

	/* A reader gone is for write() to say. */
	signal(SIGPIPE, SIG_IGN);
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
	RUN(question);
	RUN(question_and_pump);
	RUN(question_beside_pump);
	RUN(pump_both_ways);
	RUN(pump_gone);
	RUN(pump_socket);
	RUN(pump_ended);
	RUN(pump_holds);
	RUN(pump_slow_reader);
	RUN(pump_refused);
	RUN(pump_full_disk);
	RUN(pump_resumes);
	RUN(pump_turns);
	RUN(open_in_exchange);
	RUN(pump_put);
	crypto_exit();

	return test_result();
}
