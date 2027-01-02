// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * ConnectTimeout over the addresses of a name. What the name is looked up
 * as, and how long that takes, is set here in place of the system's
 * look-up, and the addresses are listeners of this test.
 */

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "util/mem.h"

/* The most addresses that the name has. */
#define ADDRS_MAX	2
/* ConnectTimeout with time for a SYN that is lost on a busy machine. */
#define LONG_OPT	"ConnectTimeout 3"
#define LONG_MS		3000
/* One that only has to run out. */
#define SHORT_OPT	"ConnectTimeout 1"
#define SHORT_MS	1000
/* How late it may be on a busy machine: long before the kernel gives up. */
#define LATE_MS		5000
/* How much longer than ConnectTimeout a look-up or a hold-up takes. */
#define SLOWER_MS	200
/* How long this test waits for itself at most. */
#define WAIT_MS		20000
/* A server that is done once we say goodbye. */
#define SERVER		"version\nexpect-version\nkex\nexpect 1\n"

static char peer_path[4096], dir[TEST_DIR_MAX];
static char known[TEST_DIR_MAX + 16], known_opt[TEST_DIR_MAX + 48];

static struct {
	struct sockaddr_in to[ADDRS_MAX];
	struct addrinfo ai[ADDRS_MAX];
	int ms;
} name;

/* These two are found before the system's. */
int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	poll(NULL, 0, name.ms);
	*res = name.ai;

	return 0;
}

void freeaddrinfo(struct addrinfo *ai)
{
}

/* The name has the addresses of the @n listeners @fds, found in @ms. */
static void look_up_as(const int *fds, size_t n, int ms)
{
	memset(&name, 0, sizeof(name));
	name.ms = ms;

	for (size_t i = 0; i < n; i++) {
		socklen_t len = sizeof(name.to[i]);
		struct addrinfo *ai = &name.ai[i];

		ai->ai_family = AF_INET;
		ai->ai_socktype = SOCK_STREAM;
		ai->ai_addr = (struct sockaddr *)&name.to[i];
		ai->ai_addrlen = len;
		ai->ai_next = i + 1 < n ? ai + 1 : NULL;
		CHECK_EQ(getsockname(fds[i], ai->ai_addr, &len), 0);
	}
}

static int listener(int backlog)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_in sin = { .sin_family = AF_INET };

	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&sin, sizeof(sin)), 0);
	CHECK_EQ(listen(fd, backlog), 0);

	return fd;
}

/*
 * An address that never answers: its queue is full with @filler, and
 * Linux drops what comes then.
 */
static int silent_listener(int *filler)
{
	struct sockaddr_in sin;
	struct pollfd queued;
	socklen_t len;
	int fd;

	len = sizeof(sin);
	fd = listener(0);

	*filler = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(*filler >= 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&sin, &len), 0);
	CHECK_EQ(connect(*filler, (struct sockaddr *)&sin, len), 0);
	queued = (struct pollfd){ .fd = fd, .events = POLLIN };
	CHECK_EQ(poll(&queued, 1, WAIT_MS), 1);

	return fd;
}

/* A server for the first that connects to @fd within WAIT_MS. */
static pid_t serve(int fd)
{
	struct pollfd come = { .fd = fd, .events = POLLIN };
	pid_t pid = test_fork();
	int conn = -1;

	if (pid)
		return pid;

	if (poll(&come, 1, WAIT_MS) == 1)
		conn = accept(fd, NULL, NULL);

	if (conn < 0)
		_exit(EXIT_FAILURE);

	dup2(conn, STDIN_FILENO);
	dup2(conn, STDOUT_FILENO);
	close(conn);
	execl(peer_path, peer_path, "-e", SERVER, (char *)NULL);
	_exit(EXIT_FAILURE);
}

static uint64_t ms_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* What came of a connection, and after how long. */
struct result {
	int err;
	bool out_of_time;
	uint64_t ms;
};

/*
 * Connect to the name with the ConnectTimeout of @opt until keyed, held up
 * for @held_ms in between, as on a busy machine.
 */
static struct result try(const char *opt, int held_ms)
{
	struct conn_opts o = { .ssh_dir = dir };
	static const char *const opts[] = {
		"GlobalKnownHostsFile none", known_opt,
		"StrictHostKeyChecking accept-new", NULL,
	};
	struct result res;
	struct config cfg;
	uint64_t start;
	struct conn c;

	/* The peer's key is a fresh one each time. */
	unlink(known);
	config_init(&cfg);
	CHECK_EQ(config_option(&cfg, opt), 0);

	for (size_t i = 0; opts[i]; i++)
		CHECK_EQ(config_option(&cfg, opts[i]), 0);

	CHECK_EQ(config_finish(&cfg, "testhost", NULL, dir, "u"), 0);
	start = ms_now();
	res.err = conn_open(&c, &cfg, &o);
	poll(NULL, 0, held_ms);

	if (!res.err)
		res.err = conn_keyed(&c);

	res.ms = ms_now() - start;
	res.out_of_time = conn_out_of_time(&c);
	conn_close(&c);
	config_free(&cfg);

	return res;
}

static void served(pid_t pid)
{
	int status = -1;

	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
}

/* After a silent address the next one still has all of the time. */
TEST(silent_then_server)
{
	int fds[2], filler;
	struct result res;
	pid_t pid;

	fds[0] = silent_listener(&filler);
	fds[1] = listener(1);
	look_up_as(fds, ARRAY_SIZE(fds), 0);
	pid = serve(fds[1]);
	res = try(LONG_OPT, 0);
	CHECK_EQ(res.err, 0);
	CHECK(res.ms >= LONG_MS);
	served(pid);
	close(filler);
	close(fds[0]);
	close(fds[1]);
}

/* Held up until the time of the first is over, we still try the next. */
TEST(held_up)
{
	int fds[2], filler;
	struct result res;
	pid_t pid;

	fds[0] = silent_listener(&filler);
	fds[1] = listener(1);
	look_up_as(fds, ARRAY_SIZE(fds), 0);
	pid = serve(fds[1]);
	res = try(LONG_OPT, LONG_MS + SLOWER_MS);
	CHECK_EQ(res.err, 0);
	served(pid);
	close(filler);
	close(fds[0]);
	close(fds[1]);
}

/* However long the look-up takes, the server has all of the time. */
TEST(slow_look_up)
{
	int fd = listener(1);
	struct result res;
	pid_t pid;

	pid = serve(fd);

	look_up_as(&fd, 1, LONG_MS + SLOWER_MS);
	res = try(LONG_OPT, 0);
	CHECK_EQ(res.err, 0);
	CHECK(res.ms >= LONG_MS + SLOWER_MS);
	served(pid);
	close(fd);
}

/* If no address answers, it takes ConnectTimeout for each. */
TEST(all_silent)
{
	int fds[2], filler;
	struct result res;

	fds[0] = silent_listener(&filler);
	fds[1] = fds[0];
	look_up_as(fds, ARRAY_SIZE(fds), 0);
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ETIMEDOUT);
	CHECK(res.out_of_time);
	CHECK(res.ms >= 2 * SHORT_MS && res.ms < 2 * SHORT_MS + LATE_MS);
	close(filler);
	close(fds[0]);
}

/*
 * The time goes on once connected: here the kernel takes the connection,
 * and nobody reads from it.
 */
TEST(says_nothing)
{
	int fd = listener(1);
	struct result res;

	look_up_as(&fd, 1, 0);
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ETIMEDOUT);
	CHECK(res.out_of_time);
	CHECK(res.ms >= SHORT_MS && res.ms < SHORT_MS + LATE_MS);
	close(fd);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_timeout");
	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	snprintf(known_opt, sizeof(known_opt), "UserKnownHostsFile %s", known);

	if (crypto_init())
		return EXIT_FAILURE;

	RUN(silent_then_server);
	RUN(held_up);
	RUN(slow_look_up);
	RUN(all_silent);
	RUN(says_nothing);
	crypto_exit();

	return test_result();
}
