// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The transport over a channel, with the scripted peer as the outer
 * server: its bytes both ways within the window, its end, a channel
 * refused, and the outer connection served, and explained, beneath it.
 */

#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/tunnel.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

#define SCRIPT_MAX	8192
#define KEXED		"version\nexpect-version\nkex\n"
/* The open of a direct-tcpip to host "in" port 22, from 127.0.0.1. */
#define OPEN		"expect 90 " \
			"0000000c 6469726563742d7463706970 00000000 " \
			"00200000 00008000 00000002 696e 00000016 " \
			"00000009 3132372e302e302e31 0000ffff\n"
#define CONFIRM(window)	"packet 5b 00000000 00000005 " window " 00008000\n"
#define WAIT_MS		5000
/* Far less than a wait that nothing but its end cuts short. */
#define PROMPT_MS	3000
/* Between looks for what the peer does. */
#define STEP_US		10000
/* More than the outer packet layer's output holds, in messages. */
#define CHUNKS		64

static char peer_path[4096], dir[TEST_DIR_MAX], known[TEST_DIR_MAX + 16];
/* What was said on stderr. */
static char said[4096];
/* There once the peer has got all it expected. */
static char ok_path[TEST_DIR_MAX + 8];

struct run {
	struct config cfg;
	struct conn c;
	struct loop l;
	struct transport *t;
	FILE *err;
	int saved, failures;
	struct timespec since;
};

static long ms_since(const struct timespec *a)
{
	struct timespec b;

	clock_gettime(CLOCK_MONOTONIC, &b);

	return (b.tv_sec - a->tv_sec) * 1000 +
	       (b.tv_nsec - a->tv_nsec) / 1000000;
}

/* A tunnel through the peer running @script, started. */
static void start(struct run *r, const char *script,
		  const char *const *opts)
{
	char opt[2 * TEST_DIR_MAX], cmd[SCRIPT_MAX + 4096];
	struct conn_opts o = { .ssh_dir = dir };

	config_init(&r->cfg);

	for (; opts && *opts; opts++)
		CHECK_EQ(config_option(&r->cfg, *opts), 0);

	snprintf(opt, sizeof(opt), "UserKnownHostsFile %s", known);
	CHECK_EQ(config_option(&r->cfg, opt), 0);
	CHECK_EQ(config_option(&r->cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&r->cfg, "StrictHostKeyChecking accept-new"),
		 0);
	CHECK_EQ(config_finish(&r->cfg, "outer", NULL, dir, "u"), 0);
	snprintf(cmd, sizeof(cmd), "sh -c \"%s -e '%s' && touch %s\"",
		 peer_path, script, ok_path);
	r->cfg.proxy_command = strdup(cmd);
	CHECK(r->cfg.proxy_command);
	unlink(known);
	unlink(ok_path);
	CHECK_EQ(conn_open(&r->c, &r->cfg, &o), 0);
	CHECK_EQ(conn_keyed(&r->c), 0);
	loop_init(&r->l, &r->c);
	CHECK_EQ(transport_tunnel_new(&r->t, &r->l, "in", 22), 0);
	CHECK(!strcmp(transport_desc(r->t), "in port 22 through outer"));

	r->failures = test_failures;
	r->err = tmpfile();
	r->saved = dup(STDERR_FILENO);
	fflush(stderr);
	dup2(fileno(r->err), STDERR_FILENO);
	CHECK_EQ(transport_connect(r->t), 0);
	CHECK_EQ(transport_state(r->t), TRANSPORT_CONNECTING);
	clock_gettime(CLOCK_MONOTONIC, &r->since);
}

static void stop(struct run *r)
{
	size_t n;

	transport_close(r->t);
	loop_free(&r->l);
	conn_close(&r->c);
	config_free(&r->cfg);
	fflush(stderr);
	dup2(r->saved, STDERR_FILENO);
	close(r->saved);
	rewind(r->err);
	n = fread(said, 1, sizeof(said) - 1, r->err);
	said[n] = '\0';
	fclose(r->err);

	/* A failed check said so there too. */
	if (test_failures != r->failures)
		fputs(said, stderr);
}

/* Wait until the transport is open, or an error. */
static int opened(struct run *r)
{
	int err = 0;

	while (!err && transport_state(r->t) == TRANSPORT_CONNECTING)
		err = transport_wait(r->t, false, NULL, 0, WAIT_MS);

	return err;
}

/* Read @len bytes, or up to the end: how many, or an error. */
static ssize_t get(struct run *r, char *buf, size_t len)
{
	size_t n = 0;

	while (n < len) {
		ssize_t got = transport_read(r->t, buf + n, len - n);
		int err;

		if (got > 0) {
			n += got;
			continue;
		}

		if (!got)
			break;

		if (got != -EAGAIN)
			return got;

		err = transport_wait(r->t, false, NULL, 0, WAIT_MS);
		if (err)
			return err;
	}

	return n;
}

/* Write all of the @len bytes: 0 or an error. */
static int put(struct run *r, const char *buf, size_t len)
{
	size_t n = 0;

	while (n < len) {
		ssize_t put = transport_write(r->t, buf + n, len - n);
		int err;

		if (put > 0) {
			n += put;
			continue;
		}

		if (put != -EAGAIN)
			return put;

		err = transport_wait(r->t, true, NULL, 0, WAIT_MS);
		if (err)
			return err;
	}

	return 0;
}

TEST(both_ways)
{
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	char buf[64];
	struct run r;

	start(&r, KEXED OPEN CONFIRM("00000005")
	      "expect 94 00000005 00000005 68656c6c6f\n"
	      "packet 5d 00000000 00000010\n"
	      "expect 94 00000005 00000001 21\n"
	      "packet 5e 00000000 00000003 616263\n"
	      "packet 5f 00000000 00000001 00000003 787878\n"
	      "packet 5e 00000000 00000002 6465\n"
	      "packet 60 00000000\n"
	      "expect 97 00000005\n"
	      "packet 61 00000000\n"
	      "sleep 300\n", NULL);

	/* Not open yet: neither way goes. */
	CHECK_EQ(transport_write(r.t, "x", 1), -EAGAIN);
	CHECK_EQ(transport_read(r.t, buf, 1), -EAGAIN);
	CHECK_EQ(opened(&r), 0);
	CHECK_EQ(transport_state(r.t), TRANSPORT_OPEN);

	/* Nothing to wait for with something to write that would go. */
	CHECK(transport_pollfds(r.t, false, fds, ARRAY_SIZE(fds)) > 0);
	CHECK(transport_timeout(r.t) != 0);
	CHECK(transport_pollfds(r.t, true, fds, ARRAY_SIZE(fds)) > 0);
	CHECK_EQ(transport_timeout(r.t), 0);

	/* No more than the window; the rest once it opens. */
	CHECK_EQ(transport_write(r.t, "hello!", 6), 5);
	CHECK_EQ(transport_write(r.t, "!", 1), -EAGAIN);
	CHECK(transport_pollfds(r.t, true, fds, ARRAY_SIZE(fds)) > 0);
	CHECK(transport_timeout(r.t) != 0);
	CHECK_EQ(put(&r, "!", 1), 0);

	/* A byte at a time, without what came as stderr; then the end. */
	for (int i = 0; i < 5; i++)
		CHECK_EQ(get(&r, buf + i, 1), 1);

	CHECK(!memcmp(buf, "abcde", 5));

	/* All of it counts for the server's window, read or dropped. */
	CHECK_EQ(r.c.chans.slot[0]->consumed, 8);
	CHECK_EQ(get(&r, buf, sizeof(buf)), 0);
	CHECK_EQ(transport_read(r.t, buf, 1), 0);
	CHECK_EQ(transport_timeout(r.t), 0);

	/* What came, and the end, woke us. */
	CHECK(ms_since(&r.since) < PROMPT_MS);
	stop(&r);
	CHECK(!said[0]);

	/* Our CLOSE went before the outer connection ended. */
	CHECK(!access(ok_path, F_OK));
}

/*
 * A CLOSE needs no EOF before it, and what came first is read first. A
 * caller that reads a part and waits is not kept waiting.
 */
TEST(closed)
{
	struct run r;
	char buf[8];

	start(&r, KEXED OPEN CONFIRM("00001000")
	      "packet 5e 00000000 00000003 616263\n"
	      "sleep 300\n"
	      "packet 61 00000000\n"
	      "expect 97 00000005\n"
	      "sleep 300\n", NULL);
	CHECK_EQ(opened(&r), 0);
	CHECK_EQ(get(&r, buf, 1), 1);
	CHECK_EQ(transport_timeout(r.t), 0);
	CHECK_EQ(get(&r, buf + 1, sizeof(buf) - 1), 2);
	CHECK(!memcmp(buf, "abc", 3));
	CHECK_EQ(transport_read(r.t, buf, 1), 0);
	CHECK_EQ(transport_write(r.t, "x", 1), -EPIPE);
	CHECK(ms_since(&r.since) < PROMPT_MS);
	stop(&r);
	CHECK(!said[0]);
	CHECK(!access(ok_path, F_OK));
}

/* Closed by us: the outer server is told at once, not with its next turn. */
TEST(let_go)
{
	struct run r;

	start(&r, KEXED OPEN CONFIRM("00001000")
	      "expect 97 00000005\n", NULL);
	CHECK_EQ(opened(&r), 0);
	transport_close(r.t);
	r.t = NULL;

	while (access(ok_path, F_OK) && ms_since(&r.since) < PROMPT_MS)
		usleep(STEP_US);

	CHECK(!access(ok_path, F_OK));
	stop(&r);
	CHECK(!said[0]);
}

/* The channel refused: said, with the outer server's words. */
TEST(refused)
{
	struct run r;

	start(&r, KEXED OPEN
	      "packet 5c 00000000 00000002 00000007 726566757365 64 00000000\n"
	      "sleep 300\n", NULL);
	CHECK_EQ(opened(&r), -ECONNREFUSED);
	CHECK_EQ(transport_state(r.t), TRANSPORT_FAILED);
	CHECK_EQ(transport_write(r.t, "x", 1), -ENOTCONN);
	stop(&r);
	CHECK(strstr(said, "outer would not connect to in port 22: refused"));
}

/*
 * The outer server goes, its bytes are changed on the way, or it stops
 * answering: said of it, and here always the one error for that.
 */
TEST(outer_lost)
{
	static const char *const opts[] = { "ServerAliveInterval 1",
					    "ServerAliveCountMax 1", NULL };
	static const struct {
		const char *script, *says;
	} cases[] = {
		{ "sleep 300\npacket 01 0000000b 00000003 627965 00000000\n",
		  "outer closed the connection: by application (11): \"bye\"" },
		{ "sleep 300\nflip 100\npacket 5e 00000000 00000002 6f6b\n"
		  "sleep 300\n", "outer: a packet was malformed" },

		/* Our one keepalive, and then nothing until we close. */
		{ "expect 80 00000015 "
		  "6b656570616c697665406f70656e7373682e636f6d 01\n"
		  "expect 01\n", "outer did not answer for 2 s" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		char script[SCRIPT_MAX], buf[8];
		struct run r;

		snprintf(script, sizeof(script), "%s%s",
			 KEXED OPEN CONFIRM("00001000"), cases[i].script);
		start(&r, script, opts);
		CHECK_EQ(opened(&r), 0);
		CHECK_EQ(get(&r, buf, sizeof(buf)), -ENOLINK);
		stop(&r);
		CHECK(strstr(said, cases[i].says));
	}
}

/*
 * While nothing comes through, the outer connection is served: its key
 * is renewed, its keepalives go, and we wait rather than spin.
 */
TEST(served_beneath)
{
	static const char *const opts[] = { "ServerAliveInterval 1", NULL };
	unsigned long turns;
	struct run r;
	char buf[8];
	clock_t cpu;

	start(&r, KEXED OPEN CONFIRM("00001000")
	      "kex\n"
	      "expect 80 00000015 6b656570616c697665406f70656e7373682e636f6d"
	      " 01\n"
	      "packet 52\n"
	      "packet 5e 00000000 00000002 6f6b\n"
	      "sleep 300\n", opts);
	CHECK_EQ(opened(&r), 0);
	turns = r.l.turns;
	cpu = clock();
	CHECK_EQ(get(&r, buf, 2), 2);
	CHECK(!memcmp(buf, "ok", 2));

	/* The keepalive went when it was due, a second after the rest. */
	CHECK(ms_since(&r.since) < PROMPT_MS);
	CHECK_EQ(r.c.k.done, 2);
	CHECK(r.l.turns - turns < 20);
	CHECK(clock() - cpu < CLOCKS_PER_SEC / 4);
	stop(&r);
	CHECK(!said[0]);
}

/*
 * More than the outer output takes at once, to a server that reads late
 * and never needs to adjust the window: it goes all the same.
 */
TEST(much)
{
	static char data[CHUNKS * CHANNEL_PACKET];
	char script[4096], buf[1];
	struct run r;
	size_t at;

	at = snprintf(script, sizeof(script), "%s",
		      KEXED OPEN CONFIRM("7fffffff") "sleep 300\n");

	for (int i = 0; i < CHUNKS; i++)
		at += snprintf(script + at, sizeof(script) - at,
			       "expect 94 00000005 00008000\n");

	snprintf(script + at, sizeof(script) - at,
		 "packet 5e 00000000 00000001 78\nsleep 300\n");
	start(&r, script, NULL);
	CHECK_EQ(opened(&r), 0);
	CHECK_EQ(put(&r, data, sizeof(data)), 0);
	CHECK_EQ(get(&r, buf, 1), 1);

	/* Nothing waited for a wake-up that does not come. */
	CHECK(ms_since(&r.since) < PROMPT_MS);
	stop(&r);
	CHECK(!said[0]);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_tunnel");
	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	snprintf(ok_path, sizeof(ok_path), "%s/ok", dir);

	if (crypto_init())
		return EXIT_FAILURE;

	log_set_level(LOG_ERR);
	RUN(both_ways);
	RUN(closed);
	RUN(let_go);
	RUN(refused);
	RUN(outer_lost);
	RUN(served_beneath);
	RUN(much);
	crypto_exit();

	return test_result();
}
