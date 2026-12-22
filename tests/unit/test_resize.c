// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A terminal that is resized when the server cannot be told at once,
 * against the scripted peer: while keys are renewed, and before the
 * shell has started. The server then hears of the last size, once. And
 * when it need not be told any more, as we have closed the channel.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/session.h"

#define SCRIPT_MAX	4096
/* The peer's channel 5 for our 0. */
#define OPENED		"version\nexpect-version\nkex\n" \
			"expect 90 00000007 73657373696f6e 00000000\n" \
			"packet 5b 00000000 00000005 00001000 00001000\n" \
			"expect 98 00000005 00000007 7074792d726571 01\n" \
			"packet 63 00000000\n" \
			"expect 98 00000005 00000005 7368656c6c 01\n"
#define STARTED		"packet 63 00000000\n"
/* The word for the resizing child to begin, and its own that it has. */
#define GO		"touch go\n"
#define DONE		"wait done\n"
/* window-change, wanting no reply, to 100 columns and 40 rows. */
#define TOLD		"expect 98 00000005 0000000d " \
			"77696e646f772d6368616e6765 00 00000064 00000028\n"
/* What the child types after the resize. */
#define TYPED		"expect 94 00000005 00000001 78\n"
/*
 * Requests that are answered at once, so that anything else we send is
 * seen: what the first of them wakes us for goes before the second's.
 */
#define ASKED		"packet 50 00000001 78 01\nexpect 82\n" \
			"packet 50 00000001 78 01\nexpect 82\n"
/* exit-status 3 and the channel's end. */
#define ENDS		"packet 62 00000000 0000000b " \
			"657869742d737461747573 00 00000003\n" \
			"packet 61 00000000\nsleep 300\n"
#define STATUS		3
#define COLS		100
#define ROWS		40
/* So often that a second has more than an exchange could hold. */
#define RESIZE_US	500
/* Looks for a file, as far apart: 20 seconds. */
#define WAITS_MAX	40000
/* Time for the word of a resize to be seen. */
#define NOTICE_US	50000

static char peer_path[PATH_MAX], dir[TEST_DIR_MAX];

/* How the child resizes. */
enum how {
	AGAIN,		/* and again until it is stopped */
	ONCE,
	HELD,		/* once, while the session is held up */
};

static void touch(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);

	if (fd >= 0)
		close(fd);
}

/* For as long as the peer lives, should the other process be gone. */
static void wait_for(const char *path)
{
	for (int i = 0; i < WAITS_MAX && access(path, F_OK); i++)
		usleep(RESIZE_US);
}

/* The session stands still until the child is done. */
static void hold_up(int sig)
{
	touch("held");
	wait_for("done");
}

static void set_size(int master, int cols, int rows)
{
	struct winsize ws = { .ws_col = cols, .ws_row = rows };

	if (ioctl(master, TIOCSWINSZ, &ws))
		_exit(EXIT_FAILURE);
}

/*
 * Resize the terminal @master and say so to @parent, which runs the
 * session. But for AGAIN, the size is another by the time the server is
 * told, and then a letter is typed.
 */
static void resize(int master, pid_t parent, enum how how)
{
	wait_for("go");

	if (how == HELD) {
		kill(parent, SIGUSR1);
		wait_for("held");
	}

	set_size(master, how == AGAIN ? COLS : 1, how == AGAIN ? ROWS : 1);

	do {
		kill(parent, SIGWINCH);
		usleep(how == AGAIN ? RESIZE_US : NOTICE_US);
	} while (how == AGAIN && getppid() == parent);

	set_size(master, COLS, ROWS);

	if (write(master, "x", 1) != 1)
		_exit(EXIT_FAILURE);

	touch("done");
	_exit(EXIT_SUCCESS);
}

/*
 * A shell on a terminal, with the peer running @script, and no one who
 * reads what it says: its status.
 */
static int shell(const char *script, enum how how)
{
	struct winsize ws = { .ws_col = 80, .ws_row = 24 };
	char cmd[SCRIPT_MAX + sizeof(peer_path)];
	struct conn_opts co = { .ssh_dir = dir };
	struct session_opts o = { .tty = true };
	int master, slave, out[2], ret;
	pid_t pid, parent = getpid();
	struct config cfg;
	struct conn c;

	config_init(&cfg);

	/* The peer's key is a fresh one each time. */
	unlink("known_hosts");
	unlink("go");
	unlink("held");
	unlink("done");
	CHECK_EQ(config_option(&cfg, "UserKnownHostsFile known_hosts"), 0);
	CHECK_EQ(config_option(&cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&cfg, "StrictHostKeyChecking accept-new"),
		 0);
	CHECK_EQ(config_target(&cfg, "testhost", NULL, dir, "u"), 0);
	CHECK_EQ(config_finish(&cfg), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s'", peer_path, script);
	cfg.proxy_command = strdup(cmd);
	CHECK(cfg.proxy_command);
	CHECK_EQ(openpty(&master, &slave, NULL, NULL, &ws), 0);
	CHECK_EQ(pipe(out), 0);
	close(out[0]);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		CHECK_EQ(errno, 0);
		return -1;
	}

	if (!pid)
		resize(master, parent, how);

	CHECK_EQ(conn_open(&c, &cfg, &co), 0);
	CHECK_EQ(conn_keyed(&c), 0);
	o.in = slave;
	o.out = out[1];
	o.err = STDERR_FILENO;
	ret = session_run(&c, &o);
	kill(pid, SIGKILL);
	conn_close(&c);
	config_free(&cfg);
	close(out[1]);
	close(master);
	close(slave);
	CHECK_EQ(waitpid(pid, NULL, 0), pid);

	return ret;
}

/*
 * Resized over and over while keys are renewed, which the slow reply
 * makes take a second: nothing but the exchange may be sent then (RFC
 * 4253 section 7.1), and the size goes once it is over.
 */
TEST(renewing)
{
	int status = shell(OPENED STARTED "chunk 1000 300\n" GO "kex\n" TOLD
			   ENDS, AGAIN);

	CHECK_EQ(status, STATUS);
}

/*
 * Resized when the shell was asked for and has not started: nothing is
 * said until it has.
 */
TEST(starting)
{
	int status = shell(OPENED GO DONE ASKED STARTED TOLD TYPED ASKED ENDS,
			   ONCE);

	CHECK_EQ(status, STATUS);
}

/* A resize and what is typed after it, both seen at once: in this order. */
TEST(typing)
{
	int status = shell(OPENED STARTED GO TOLD TYPED ASKED ENDS, HELD);

	CHECK_EQ(status, STATUS);
}

/* Resized once the shell's output can go nowhere and we have closed. */
TEST(closing)
{
	int status = shell(OPENED STARTED "packet 5e 00000000 00000001 6b\n"
			   "expect 97 00000005\n" GO DONE ASKED ENDS, ONCE);

	CHECK_EQ(status, STATUS);
}

int main(int argc, char **argv)
{
	char *path = realpath(argv[0], NULL), *slash;

	/* The peer is built next to this test, which runs in @dir. */
	slash = path ? strrchr(path, '/') : NULL;
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - path + 1) : 0, path);
	free(path);
	test_tmpdir(dir, sizeof(dir), "test_resize");
	CHECK_EQ(chdir(dir), 0);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGUSR1, hold_up);
	CHECK_EQ(crypto_init(), 0);

	RUN(renewing);
	RUN(starting);
	RUN(typing);
	RUN(closing);
	crypto_exit();

	return test_result();
}
