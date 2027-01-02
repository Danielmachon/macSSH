// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A connection that ends right after the last of a session, against the
 * scripted peer, while who reads the output is late: all of it is still
 * written, and a command that was over keeps its exit status.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/session.h"
#include "util/mem.h"

#define SCRIPT_MAX	4096
#define KEYED		"version\nexpect-version\nkex\n" \
			"expect 90 00000007 73657373696f6e 00000000\n"
/* The peer's channel 5 for our 0, and a command. */
#define ASKED		KEYED \
			"packet 5b 00000000 00000005 00001000 00001000\n" \
			"expect 98 00000005 00000004 65786563 01\n"
#define STARTED		"packet 63 00000000\n"
/* "out" on stdout and "err" on stderr. */
#define OUTPUT		"packet 5e 00000000 00000003 6f7574\n" \
			"packet 5f 00000000 00000001 00000003 657272\n"
/* exit-status 3, exit-signal TERM, and the channel's end. */
#define STATUS		"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000003\n"
#define SIGNAL		"packet 62 00000000 0000000b " \
			"657869742d7369676e616c 00 00000004 5445524d 00 " \
			"00000000 00000000\n"
#define ENDED		"packet 60 00000000\n"
#define CLOSED		ENDED "packet 61 00000000\n"
/* DISCONNECT, by application: "bye". */
#define BYE		"packet 01 0000000b 00000003 627965 00000000\n"
/* How late the reader is: the peer has ended long before. */
#define LATE_US		300000

static char peer_path[4096], dir[TEST_DIR_MAX];
/* Options for the next connection, or NULL. */
static const char *const *options;
/* The system's error that ends the next connection, or 0 for none. */
static int lost_with;
static const struct transport_ops *real_ops;
/* How often we write until then: to ask for a session and a command. */
#define WRITES		2
static int writes;

/* An output, whose reader is late, in a pipe that is full until then. */
struct output {
	int fd[2];
	pthread_t reader, writer;
	size_t filled, len;
	char last[3];		/* of what came */
};

static void *read_late(void *arg)
{
	struct output *o = arg;
	char c;

	/* A new size of the terminal meanwhile does not end the wait. */
	usleep(LATE_US / 2);
	pthread_kill(o->writer, SIGWINCH);
	usleep(LATE_US / 2);

	while (read(o->fd[0], &c, 1) == 1) {
		memmove(o->last, o->last + 1, sizeof(o->last) - 1);
		o->last[sizeof(o->last) - 1] = c;
		o->len++;
	}

	return NULL;
}

static void output_start(struct output *o)
{
	memset(o, 0, sizeof(*o));
	CHECK_EQ(pipe(o->fd), 0);
	CHECK_EQ(fcntl(o->fd[1], F_SETFL, O_NONBLOCK), 0);

	while (write(o->fd[1], "", 1) == 1)
		o->filled++;

	o->writer = pthread_self();
	CHECK_EQ(pthread_create(&o->reader, NULL, read_late, o), 0);
}

/* Whether @text, of three letters, came after what was there. */
static bool output_is(struct output *o, const char *text)
{
	size_t len = sizeof(o->last);

	close(o->fd[1]);
	CHECK_EQ(pthread_join(o->reader, NULL), 0);
	close(o->fd[0]);

	return o->len == o->filled + len && !memcmp(o->last, text, len);
}

/* As if the way there were gone: an error where the end would be. */
static ssize_t lost_read(struct transport *t, void *buf, size_t len)
{
	ssize_t n = real_ops->read(t, buf, len);

	return n ? n : lost_with;
}

static ssize_t lost_write(struct transport *t, const void *buf, size_t len)
{
	return writes++ < WRITES ? real_ops->write(t, buf, len) : lost_with;
}

/*
 * Run a command with the peer running @script: its status, and what we
 * say in @said, of @size.
 */
static int command(const char *script, int out, int err, char *said,
		   size_t size)
{
	int null = open("/dev/null", O_RDONLY), saved, ret;
	char cmd[SCRIPT_MAX + sizeof(peer_path)];
	struct conn_opts co = { .ssh_dir = dir };
	struct transport_ops ops;
	struct session_opts o = {
		.command = "cmd", .in = null, .out = out, .err = err,
	};
	FILE *f = tmpfile();
	struct config cfg;
	struct conn c;
	size_t n;

	/* The peer's key is a fresh one each time. */
	unlink("known_hosts");
	config_init(&cfg);

	for (const char *const *opt = options; opt && *opt; opt++)
		CHECK_EQ(config_option(&cfg, *opt), 0);

	CHECK_EQ(config_option(&cfg, "UserKnownHostsFile known_hosts"), 0);
	CHECK_EQ(config_option(&cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&cfg, "StrictHostKeyChecking accept-new"), 0);
	CHECK_EQ(config_finish(&cfg, "testhost", NULL, dir, "u"), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s'", peer_path, script);
	cfg.proxy_command = strdup(cmd);
	CHECK(cfg.proxy_command);
	CHECK_EQ(conn_open(&c, &cfg, &co), 0);
	CHECK_EQ(conn_keyed(&c), 0);

	if (lost_with) {
		real_ops = c.t->ops;
		ops = *real_ops;
		ops.read = lost_read;
		ops.write = lost_write;
		writes = 0;
		c.t->ops = &ops;
	}

	fflush(stderr);
	saved = dup(STDERR_FILENO);
	dup2(fileno(f), STDERR_FILENO);
	ret = session_run(&c, &o);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(f);
	n = fread(said, 1, size - 1, f);
	said[n] = '\0';
	fclose(f);
	conn_close(&c);
	config_free(&cfg);
	close(null);

	return ret;
}

TEST(endings)
{
	static const struct {
		const char *script, *says;
		int status;
	} cases[] = {
		/* The command had not ended, as far as the server said. */
		{ ASKED "together 4\n" STARTED OUTPUT BYE, "\"bye\"", 255 },
		{ ASKED "together 3\n" STARTED OUTPUT,
		  "testhost closed the connection", 255 },
		{ ASKED "together 5\n" STARTED OUTPUT STATUS BYE,
		  "\"bye\"", 255 },
		{ ASKED "together 5\n" STARTED OUTPUT ENDED BYE,
		  "\"bye\"", 255 },

		/* It had, and all of its output was there. */
		{ ASKED "together 6\n" STARTED OUTPUT STATUS ENDED BYE,
		  "\"bye\"", 3 },
		{ ASKED "together 6\n" STARTED OUTPUT ENDED STATUS BYE,
		  "\"bye\"", 3 },
		{ ASKED "together 5\n" STARTED OUTPUT STATUS ENDED,
		  "testhost closed the connection", 3 },
		{ ASKED "together 6\n" STARTED OUTPUT SIGNAL ENDED BYE,
		  "\"bye\"\n"
		  "macssh: error: testhost: the command was ended by signal "
		  "TERM\n", 255 },

		/* But not if what comes then is not as it should be. */
		{ ASKED STARTED OUTPUT STATUS ENDED OUTPUT "sleep 300\n",
		  "testhost sent a message out of order", 255 },
		{ ASKED STARTED OUTPUT STATUS ENDED "sleep 100\nflip 100\n"
		  OUTPUT "sleep 300\n", "failed its integrity check", 255 },

		/* The session was over, and there is nothing to say. */
		{ ASKED "together 7\n" STARTED OUTPUT STATUS CLOSED BYE,
		  NULL, 3 },
		{ ASKED "together 6\n" STARTED OUTPUT STATUS CLOSED, NULL,
		  3 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct output out, err;
		char said[512];

		output_start(&out);
		output_start(&err);
		CHECK_EQ(command(cases[i].script, out.fd[1], err.fd[1], said,
				 sizeof(said)), cases[i].status);
		CHECK(output_is(&out, "out"));
		CHECK(output_is(&err, "err"));

		if (cases[i].says)
			CHECK(strstr(said, cases[i].says));
		else
			CHECK(!said[0]);
	}
}

/*
 * The same if the server only falls silent, and is given up, or takes no
 * more, which a keepalive finds.
 */
TEST(silent)
{
	static const char *const few[] = {
		"ServerAliveInterval 1", "ServerAliveCountMax 1", NULL,
	};
	/* More, as the first may still be taken if the peer is late. */
	static const char *const more[] = {
		"ServerAliveInterval 1", "ServerAliveCountMax 9", NULL,
	};
	static const struct {
		const char *script, *says;
		const char *const *opts;
		int status;
	} cases[] = {
		{ ASKED STARTED STATUS ENDED "sleep 15000\n",
		  "testhost did not answer for 2 s", few, 3 },
		{ ASKED STARTED STATUS "sleep 15000\n",
		  "testhost did not answer for 2 s", few, 255 },
		{ ASKED STARTED STATUS ENDED "deaf\nsleep 15000\n",
		  "testhost closed the connection\n", more, 3 },
		{ ASKED STARTED STATUS "deaf\nsleep 15000\n",
		  "testhost closed the connection\n", more, 255 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		char said[512];

		options = cases[i].opts;
		CHECK_EQ(command(cases[i].script, STDOUT_FILENO,
				 STDERR_FILENO, said, sizeof(said)),
			 cases[i].status);
		CHECK(strstr(said, cases[i].says));
	}

	options = NULL;
}

/*
 * The same if the system ends it, for whatever reason: a route that is
 * gone, or a firewall, whose number is also that of a session refused.
 */
TEST(way_lost)
{
	static const int errors[] = { -EHOSTUNREACH, -ECONNREFUSED, -EACCES };
	static const struct {
		const char *script;
		bool says;
		int status;
	} cases[] = {
		{ ASKED "together 3\n" STARTED STATUS ENDED, true, 3 },
		{ ASKED "together 2\n" STARTED STATUS, true, 255 },
		/* Found as we send our CLOSE, when the session is over. */
		{ ASKED "together 4\n" STARTED STATUS CLOSED, false, 3 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(errors); i++) {
		for (size_t k = 0; k < ARRAY_SIZE(cases); k++) {
			char said[512], want[128] = "";

			if (cases[k].says)
				snprintf(want, sizeof(want),
					 "macssh: error: testhost: the "
					 "connection was lost: %s\n",
					 strerror(-errors[i]));

			lost_with = errors[i];
			CHECK_EQ(command(cases[k].script, STDOUT_FILENO,
					 STDERR_FILENO, said, sizeof(said)),
				 cases[k].status);
			CHECK(!strcmp(said, want));
		}
	}

	lost_with = 0;
}

/* No session at all, which is over as well: that is still said. */
TEST(refused)
{
	char said[256];

	CHECK_EQ(command(KEYED "packet 5c 00000000 00000001 00000002 6e6f "
			 "00000000\nsleep 300\n", STDOUT_FILENO,
			 STDERR_FILENO, said, sizeof(said)), 255);
	CHECK(strstr(said, "testhost would not open a session: "
		     "administratively prohibited (1): \"no\"\n"));
}

/* We have closed the session, and then its command is refused. */
TEST(closed_and_refused)
{
	char said[256];
	int out[2];

	CHECK_EQ(pipe(out), 0);
	close(out[0]);
	CHECK_EQ(command(ASKED "packet 5e 00000000 00000003 6f7574\n"
			 "expect 97 00000005\npacket 64 00000000\n" CLOSED,
			 out[1], STDERR_FILENO, said, sizeof(said)), 255);
	close(out[1]);
	CHECK(!strcmp(said, "macssh: error: testhost refused to run the "
		      "command\n"));
}

int main(int argc, char **argv)
{
	char *path = realpath(argv[0], NULL), *slash;

	/* The peer is built next to this test, which runs in @dir. */
	slash = path ? strrchr(path, '/') : NULL;
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - path + 1) : 0, path);
	free(path);
	test_tmpdir(dir, sizeof(dir), "test_ending");
	CHECK_EQ(chdir(dir), 0);
	signal(SIGPIPE, SIG_IGN);
	CHECK_EQ(crypto_init(), 0);

	RUN(endings);
	RUN(silent);
	RUN(way_lost);
	RUN(refused);
	RUN(closed_and_refused);
	crypto_exit();

	return test_result();
}
