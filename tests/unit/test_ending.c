// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A connection that ends right after the last of a session, against the
 * scripted peer, while who reads the output is late: all of it is still
 * written, and a session that was over keeps its exit status.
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
/* exit-status 3, and the channel's end. */
#define STATUS		"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000003\n"
#define CLOSED		"packet 60 00000000\npacket 61 00000000\n"
/* DISCONNECT, by application: "bye". */
#define BYE		"packet 01 0000000b 00000003 627965 00000000\n"
/* How late the reader is: the peer has ended long before. */
#define LATE_US		300000

static char peer_path[4096], dir[TEST_DIR_MAX];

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
	CHECK_EQ(config_option(&cfg, "UserKnownHostsFile known_hosts"), 0);
	CHECK_EQ(config_option(&cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&cfg, "StrictHostKeyChecking accept-new"), 0);
	CHECK_EQ(config_target(&cfg, "testhost", NULL, dir, "u"), 0);
	CHECK_EQ(config_finish(&cfg), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s'", peer_path, script);
	cfg.proxy_command = strdup(cmd);
	CHECK(cfg.proxy_command);
	CHECK_EQ(conn_open(&c, &cfg, &co), 0);
	CHECK_EQ(conn_keyed(&c), 0);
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

		/* The session was over, and there is nothing to say. */
		{ ASKED "together 7\n" STARTED OUTPUT STATUS CLOSED BYE,
		  NULL, 3 },
		{ ASKED "together 6\n" STARTED OUTPUT STATUS CLOSED, NULL,
		  3 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct output out, err;
		char said[256];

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

/* No session at all, which is over as well: that is still said. */
TEST(refused)
{
	char said[256];

	CHECK_EQ(command(KEYED "packet 5c 00000000 00000001 00000002 6e6f "
			 "00000000\nsleep 300\n", STDOUT_FILENO,
			 STDERR_FILENO, said, sizeof(said)), 255);
	CHECK(strstr(said, "testhost would not open a session: no"));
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
	RUN(refused);
	crypto_exit();

	return test_result();
}
