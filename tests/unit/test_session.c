// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * What runs once logged in, against the scripted peer, without a login,
 * which the peer does not ask for: a session's input, output and exit
 * status, our key exchange running across the server's messages, and
 * -W, which has no session.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/session.h"
#include "client/stdiofwd.h"
#include "core/ssh.h"
#include "util/log.h"

#define SCRIPT_MAX	8192
/* The most of an output that is looked at. */
#define SLURP_MAX	64
#define KEXED		"version\nexpect-version\nkex\n"
#define SESSION_HEX	"00000007 73657373696f6e"
/* exec, wanting a reply. */
#define EXEC_HEX	"00000004 65786563 01"
/* exit-status 3, wanting none. */
#define EXIT3_HEX	"0000000b 657869742d737461747573 00 00000003"
#define CONFIRM		"expect 90 " SESSION_HEX " 00000000\n" \
			"packet 5b 00000000 00000005 00001000 00001000\n"

static char peer_path[4096], dir[TEST_DIR_MAX], known[TEST_DIR_MAX + 16];
static char ok_path[TEST_DIR_MAX + 8];

struct run {
	struct config cfg;
	struct conn c;
};

/* Keyed with the peer running @script; ok_path made if it ends well. */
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
	snprintf(cmd, sizeof(cmd), "sh -c \"%s -e '%s' && touch %s\"",
		 peer_path, script, ok_path);
	r->cfg.proxy_command = strdup(cmd);
	CHECK(r->cfg.proxy_command);
	unlink(known);
	unlink(ok_path);
	err = conn_open(&r->c, &r->cfg, &o);
	if (!err)
		err = conn_keyed(&r->c);

	return err;
}

static void stop(struct run *r)
{
	conn_close(&r->c);
	config_free(&r->cfg);
}

static size_t slurp(int fd, char *buf, size_t size)
{
	size_t n = 0;
	ssize_t got;

	while (n < size && (got = read(fd, buf + n, size - n)) > 0)
		n += got;

	return n;
}

/* "SSH-2.0-OpenSSH_10.6 x", as the server's identification line. */
#define OPENSSH_HEX	"5353482d322e302d4f70656e5353485f31302e362078"
/* no-more-sessions@openssh.com, wanting no reply. */
#define NO_MORE_HEX	"0000001c 6e6f2d6d6f72652d73657373696f6e73" \
			"406f70656e7373682e636f6d 00"

/*
 * An OpenSSH server is told that no more sessions will come, and only
 * after the open of ours has come to it: an open that waits for a key
 * exchange goes later than a global request would.
 */
TEST(no_more_sessions)
{
	int null = open("/dev/null", O_RDWR);
	struct session_opts o = {
		.command = "cmd", .in = null, .out = null, .err = null,
	};
	struct run r;

	CHECK_EQ(start(&r, "version " OPENSSH_HEX "\nexpect-version\nkex\n"
		"kex\n"
		CONFIRM
		"expect 80 " NO_MORE_HEX "\n"
		"expect 98 00000005 " EXEC_HEX " 00000003 636d64\n"
		"packet 63 00000000\n"
		"expect 96 00000005\n"
		"packet 62 00000000 " EXIT3_HEX "\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 300\n"), 0);
	CHECK_EQ(kex_rekey(&r.c.k), 0);
	CHECK_EQ(session_run(&r.c, &o), 3);
	CHECK_EQ(r.c.k.done, 2);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(null);
}

/* hostkeys-00@openssh.com. */
#define HOSTKEYS_HEX	"00000017 686f73746b6579732d303040" \
			"6f70656e7373682e636f6d"
/* Its list is taken, and answered if asked, but once a connection. */
#define LISTED		"packet 50 " HOSTKEYS_HEX " 01\n" \
			"expect 81\n" \
			"packet 50 " HOSTKEYS_HEX " 00\n" \
			"expect 97 00000005\n" \
			"expect 1\n"

/* A session listens for the server's host keys. */
TEST(host_keys)
{
	int null = open("/dev/null", O_RDWR);
	struct session_opts o = {
		.command = "cmd", .in = null, .out = null, .err = null,
	};
	struct run r;

	CHECK_EQ(start(&r, KEXED CONFIRM
		"expect 98 00000005 " EXEC_HEX " 00000003 636d64\n"
		LISTED), 0);
	CHECK_EQ(session_run(&r.c, &o), SESSION_EXIT_ERROR);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(null);
}

/*
 * A command: its input, output, stderr and exit status. No input goes
 * before the server has taken the command: what it asks meanwhile is
 * answered first.
 */
TEST(command)
{
	struct session_opts o = { .command = "cmd" };
	int in[2], out[2], err[2];
	struct run r;
	char got[64];
	size_t n;

	CHECK(!pipe(in) && !pipe(out) && !pipe(err));
	CHECK_EQ(write(in[1], "in", 2), 2);
	close(in[1]);
	o.in = in[0];
	o.out = out[1];
	o.err = err[1];
	CHECK_EQ(start(&r, KEXED CONFIRM
		"expect 98 00000005 " EXEC_HEX " 00000003 636d64\n"
		"sleep 200\n"
		"packet 50 00000001 78 01\n"
		"expect 82\n"
		"packet 63 00000000\n"
		"packet 5e 00000000 00000002 6869\n"
		"packet 5f 00000000 00000001 00000002 6572\n"
		"expect 94 00000005 00000002 696e\n"
		"expect 96 00000005\n"
		"packet 62 00000000 " EXIT3_HEX "\n"
		"packet 60 00000000\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 300\n"), 0);
	CHECK_EQ(session_run(&r.c, &o), 3);

	/* It leaves no channel behind on the connection. */
	CHECK_EQ(r.c.chans.n, 0);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(out[1]);
	close(err[1]);
	n = slurp(out[0], got, sizeof(got));
	CHECK(n == 2 && !memcmp(got, "hi", 2));
	n = slurp(err[0], got, sizeof(got));
	CHECK(n == 2 && !memcmp(got, "er", 2));
	close(in[0]);
	close(out[0]);
	close(err[0]);
}

/*
 * Our key exchange starts at once; the server's confirmation, exit
 * status and CLOSE cross it. Nothing but the exchange goes until it
 * ends; then our CLOSE goes, the requests do not, as the channel is
 * closed, and the session ends with the server's status.
 */
TEST(rekey_across_close)
{
	int null = open("/dev/null", O_RDWR);
	struct session_opts o = {
		.command = "cmd", .in = null, .out = null, .err = null,
	};
	struct run r;

	CHECK(null >= 0);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"sleep 300\n"
		"packet 5b 00000000 00000005 00001000 00001000\n"
		"packet 62 00000000 " EXIT3_HEX "\n"
		"packet 61 00000000\n"
		"kex\n"
		"expect 97 00000005\n"
		"sleep 300\n"), 0);

	/* Due at the loop's first turn, and not again after it. */
	r.c.k.rekey_bytes = CHANNEL_WINDOW;
	r.c.p.send_bytes = CHANNEL_WINDOW;
	CHECK_EQ(session_run(&r.c, &o), 3);
	CHECK_EQ(r.c.k.done, 2);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(null);
}

/* direct-tcpip to "h" port 7, from 127.0.0.1 port 65535, as OpenSSH. */
#define TCPIP_HEX	"0000000c 6469726563742d7463706970 00000000 00200000 " \
			"00008000 00000001 68 00000007 " ORIGIN_HEX
#define ORIGIN_HEX	"00000009 3132372e302e302e31 0000ffff"
/* direct-streamlocal@openssh.com to "/s". */
#define UNIX_HEX	"0000001e 6469726563742d73747265616d6c6f63616c" \
			"406f70656e7373682e636f6d 00000000 00200000 " \
			"00008000 00000002 2f73 " ORIGIN_HEX
#define OPENED		"packet 5b 00000000 00000005 00001000 00001000\n"

/* -W to @to, with "in" and no end of it as stdin: the exit status. */
static int forward(const struct fwdspec_end *to, const char *script,
		   bool in_ends, char *got, size_t *n)
{
	int in[2], out[2], null = open("/dev/null", O_RDWR), ret;
	struct stdiofwd_opts o = { .to = to, .err = null };
	struct run r;

	CHECK(!pipe(in) && !pipe(out));
	CHECK_EQ(write(in[1], "in", 2), 2);

	if (in_ends)
		close(in[1]);

	o.in = in[0];
	o.out = out[1];
	CHECK_EQ(start(&r, script), 0);
	ret = stdiofwd_run(&r.c, &o);
	CHECK_EQ(r.c.chans.n, 0);
	stop(&r);
	close(out[1]);
	*n = slurp(out[0], got, SLURP_MAX);
	close(in[0]);
	close(out[0]);
	close(null);

	if (!in_ends)
		close(in[1]);

	return ret;
}

/* -W: no session, and what is sent and written is what goes through. */
TEST(stdio_forward)
{
	const struct fwdspec_end host = { .has_host = true, .host = "h",
					  .port = 7 };
	const struct fwdspec_end path = { .path = "/s" };
	char got[SLURP_MAX];
	size_t n;

	/* Our input ends first; an OpenSSH server is told as for sessions. */
	CHECK_EQ(forward(&host, "version " OPENSSH_HEX "\nexpect-version\n"
		"kex\n"
		"expect 90 " TCPIP_HEX "\n" OPENED
		"expect 80 " NO_MORE_HEX "\n"
		"expect 94 00000005 00000002 696e\n"
		"expect 96 00000005\n"
		"packet 5e 00000000 00000002 6869\n"
		"packet 60 00000000\n"
		"expect 97 00000005\n"
		"packet 61 00000000\n"
		"sleep 300\n", true, got, &n), 0);
	CHECK(!access(ok_path, F_OK));
	CHECK(n == 2 && !memcmp(got, "hi", 2));

	/* The server's end ends ours, though our input goes on. */
	CHECK_EQ(forward(&path, KEXED
		"expect 90 " UNIX_HEX "\n" OPENED
		"expect 94 00000005 00000002 696e\n"
		"packet 5e 00000000 00000002 6869\n"
		"packet 60 00000000\n"
		"expect 96 00000005\n"
		"expect 97 00000005\n"
		"packet 61 00000000\n"
		"sleep 300\n", false, got, &n), 0);
	CHECK(!access(ok_path, F_OK));
	CHECK(n == 2 && !memcmp(got, "hi", 2));

	/* What was read before that end still goes: there was no window. */
	CHECK_EQ(forward(&host, KEXED
		"expect 90 " TCPIP_HEX "\n"
		"packet 5b 00000000 00000005 00000000 00001000\n"
		"sleep 300\n"
		"packet 60 00000000\n"
		"sleep 300\n"
		"packet 5d 00000000 00000010\n"
		"expect 94 00000005 00000002 696e\n"
		"expect 96 00000005\n"
		"expect 97 00000005\n"
		"packet 61 00000000\n"
		"sleep 300\n", false, got, &n), 0);
	CHECK(!access(ok_path, F_OK));
	CHECK_EQ(n, 0);

	/* Refused: nothing of our input goes, only our DISCONNECT. */
	CHECK_EQ(forward(&host, KEXED
		"expect 90 " TCPIP_HEX "\n"
		"packet 5c 00000000 00000002 00000002 6e6f 00000000\n"
		"expect 1\n", true, got, &n), SESSION_EXIT_ERROR);
	CHECK(!access(ok_path, F_OK));
	CHECK_EQ(n, 0);
}

/* The server's host keys are listened for, as in a session. */
TEST(stdio_forward_host_keys)
{
	const struct fwdspec_end host = { .has_host = true, .host = "h",
					  .port = 7 };
	struct stdiofwd_opts o = { .to = &host };
	int null = open("/dev/null", O_RDWR);
	struct run r;

	o.in = null;
	o.out = null;
	o.err = null;
	CHECK_EQ(start(&r, KEXED
		"expect 90 " TCPIP_HEX "\n" OPENED
		"expect 96 00000005\n"
		LISTED), 0);
	CHECK_EQ(stdiofwd_run(&r.c, &o), SESSION_EXIT_ERROR);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(null);
}

/* -W whose output cannot be written did not do its work. */
TEST(stdio_forward_full)
{
	const struct fwdspec_end host = { .has_host = true, .host = "h",
					  .port = 7 };
	struct stdiofwd_opts o = { .to = &host };
	int null = open("/dev/null", O_RDWR);
	struct run r;
	int full;

	full = open("/dev/full", O_WRONLY);

	o.in = null;
	o.out = full;
	o.err = null;
	CHECK(null >= 0 && full >= 0);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " TCPIP_HEX "\n" OPENED
		"expect 96 00000005\n"
		"packet 5e 00000000 00000002 6869\n"
		"expect 97 00000005\n"
		"packet 61 00000000\n"
		"sleep 300\n"), 0);
	CHECK_EQ(stdiofwd_run(&r.c, &o), SESSION_EXIT_ERROR);
	stop(&r);
	CHECK(!access(ok_path, F_OK));
	close(null);
	close(full);
}

/* Fill the pipe @fd until it takes no more: how much went. */
static size_t fill(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	static const char zeros[4096];
	size_t n = 0;
	ssize_t put;

	CHECK_EQ(fcntl(fd, F_SETFL, flags | O_NONBLOCK), 0);

	while ((put = write(fd, zeros, sizeof(zeros))) > 0)
		n += put;

	CHECK_EQ(fcntl(fd, F_SETFL, flags), 0);

	return n;
}

/*
 * The command ends with its output still unwritten, as stdout is full:
 * the session ends once a late reader has let it out, though its input
 * was the last to fill the packet output.
 */
TEST(late_reader)
{
	int null = open("/dev/null", O_RDWR), in, out[2], status = -1;
	struct session_opts o = { .command = "cmd" };
	static const char chunk[CHANNEL_PACKET];
	char path[TEST_DIR_MAX + 8];
	struct run r;
	size_t full;
	pid_t pid;

	snprintf(path, sizeof(path), "%s/in", dir);
	in = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK_EQ(write(in, chunk, sizeof(chunk)), (ssize_t)sizeof(chunk));
	CHECK_EQ(lseek(in, 0, SEEK_SET), 0);
	CHECK_EQ(pipe(out), 0);
	full = fill(out[1]);
	CHECK_EQ(start(&r, KEXED
		"expect 90 " SESSION_HEX " 00000000\n"
		"packet 5b 00000000 00000005 00100000 00008000\n"
		"expect 98 00000005 " EXEC_HEX "\n"
		"packet 63 00000000\n"
		"expect 94 00000005 00008000\n"
		"expect 96 00000005\n"
		"packet 5e 00000000 00000002 6869\n"
		"packet 62 00000000 " EXIT3_HEX "\n"
		"packet 61 00000000\n"
		"expect 97 00000005\n"
		"sleep 3000\n"), 0);

	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		static char all[1 << 20];
		size_t n = 0;
		ssize_t got;

		usleep(500000);

		while (n < full + 2 &&
		       (got = read(out[0], all + n, full + 2 - n)) > 0)
			n += got;

		_exit(n == full + 2 && !memcmp(all + full, "hi", 2) ? 0 : 1);
	}

	o.in = in;
	o.out = out[1];
	o.err = null;
	CHECK_EQ(session_run(&r.c, &o), 3);
	stop(&r);
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK_EQ(status, 0);
	close(in);
	close(null);
	close(out[0]);
	close(out[1]);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_session");
	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	snprintf(ok_path, sizeof(ok_path), "%s/ok", dir);

	if (crypto_init())
		return EXIT_FAILURE;

	/* The verdict and the host key added are not this test's. */
	log_set_level(LOG_ERR);
	RUN(command);
	RUN(host_keys);
	RUN(no_more_sessions);
	RUN(rekey_across_close);
	RUN(late_reader);
	RUN(stdio_forward);
	RUN(stdio_forward_host_keys);
	RUN(stdio_forward_full);
	crypto_exit();

	return test_result();
}
