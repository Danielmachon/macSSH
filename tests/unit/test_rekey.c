// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A session whose keys are due for what it has received: they are
 * renewed once, also if the server's NEWKEYS comes long after our own,
 * and what goes to the server around that goes in the right order.
 */

#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/session.h"
#include "util/mem.h"

#define SCRIPT_MAX	4096
/* A session, whose channel is 5 for the server. */
#define OPENED		"version\nexpect-version\nkex\n" \
			"expect 90 00000007 73657373696f6e\n"
#define CONFIRMED	"packet 5b 00000000 00000005 00001000 00001000\n"
/* A command, its exit status 3, and the channel's end. */
#define RUN_AND_ENDED	"expect 98 00000005 00000004 65786563 01\n" \
			"packet 63 00000000\n" \
			"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000003\n" \
			"packet 60 00000000\npacket 61 00000000\n" \
			"expect 97\n"
#define STATUS		3
/* no-more-sessions@openssh.com, wanting no reply. */
#define NO_MORE		"expect 80 0000001c 6e6f2d6d6f72652d73657373696f6e73" \
			"406f70656e7373682e636f6d 00\n"

static char peer_path[4096], dir[TEST_DIR_MAX];

/*
 * Run a session that is due for new keys, as it has received so much:
 * its status, with the exchanges there were at @done. The peer has to
 * get all that its @script expects.
 */
static int session(const char *script, unsigned int *done)
{
	struct session_opts o = { .command = "cmd" };
	struct conn_opts co = { .ssh_dir = dir };
	char cmd[SCRIPT_MAX + sizeof(peer_path)];
	struct config cfg;
	int in[2], ret;
	struct conn c;

	/* The peer's key is a fresh one each time. */
	unlink("known_hosts");
	unlink("ok");
	config_init(&cfg);
	CHECK_EQ(config_option(&cfg, "UserKnownHostsFile known_hosts"), 0);
	CHECK_EQ(config_option(&cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&cfg, "StrictHostKeyChecking accept-new"), 0);
	CHECK_EQ(config_finish(&cfg, "testhost", NULL, dir, "u"), 0);
	snprintf(cmd, sizeof(cmd), "sh -c \"%s -e '%s' && touch ok\"",
		 peer_path, script);
	cfg.proxy_command = strdup(cmd);
	CHECK(cfg.proxy_command);

	/* An input that gives nothing and does not end. */
	CHECK_EQ(pipe(in), 0);
	o.in = in[0];
	o.out = open("/dev/null", O_WRONLY);
	o.err = o.out;
	CHECK_EQ(conn_open(&c, &cfg, &co), 0);
	CHECK_EQ(conn_keyed(&c), 0);
	c.p.recv_bytes = KEX_REKEY_BYTES;
	ret = session_run(&c, &o);
	*done = c.k.done;
	conn_close(&c);
	config_free(&cfg);
	close(o.out);
	close(in[0]);
	close(in[1]);
	CHECK_EQ(access("ok", F_OK), 0);

	return ret;
}

/* It is the session that asks for them, with a KEXINIT. */
TEST(asked_for)
{
	unsigned int done;

	session(OPENED "expect 20\n", &done);
	CHECK_EQ(done, 1);
}

/*
 * The peer writes its reply and its NEWKEYS a few bytes at a time, so
 * that we read and serve the session many times between our NEWKEYS and
 * its own, until which what came before still counts.
 */
TEST(in_pieces)
{
	unsigned int done;

	CHECK_EQ(session(OPENED "chunk 32 5\nkex\nchunk 0 0\n" CONFIRMED
			 RUN_AND_ENDED, &done), STATUS);
	CHECK_EQ(done, 2);
}

/*
 * The server is told that no more sessions will come, once it has opened
 * ours and before the command, whether the keys have been renewed by then
 * or not.
 */
TEST(no_more_sessions)
{
	static const char *const scripts[] = {
		OPENED "kex\n" CONFIRMED NO_MORE RUN_AND_ENDED,
		OPENED CONFIRMED "kex\n" NO_MORE RUN_AND_ENDED,
	};

	for (size_t i = 0; i < ARRAY_SIZE(scripts); i++) {
		unsigned int done;

		CHECK_EQ(session(scripts[i], &done), STATUS);
		CHECK_EQ(done, 2);
	}
}

int main(int argc, char **argv)
{
	char *path = realpath(argv[0], NULL), *slash;

	/* The peer is built next to this test, which runs in @dir. */
	slash = path ? strrchr(path, '/') : NULL;
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - path + 1) : 0, path);
	free(path);
	test_tmpdir(dir, sizeof(dir), "test_rekey");
	CHECK_EQ(chdir(dir), 0);
	signal(SIGPIPE, SIG_IGN);
	CHECK_EQ(crypto_init(), 0);

	RUN(asked_for);
	RUN(in_pieces);
	RUN(no_more_sessions);
	crypto_exit();

	return test_result();
}
