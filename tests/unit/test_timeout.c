// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * ConnectTimeout over the addresses of a name, and what is said of them.
 * What the name is looked up as, and how long that takes, is set here in
 * place of the system's look-up, and the addresses are listeners of this
 * test.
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
#include "client/explain.h"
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
/* In place of a listener: nothing to connect to. */
#define NOWHERE		(-1)
/* The most that is said of a connection, and what if its time is up. */
#define SAID_MAX	512
#define NO_ANSWER	"no answer within 1 s (ConnectTimeout)\n"
/* A server that is done once we say goodbye. */
#define SERVER		"version\nexpect-version\nkex\nexpect 1\n"

static char peer_path[4096], dir[TEST_DIR_MAX];
static char known[TEST_DIR_MAX + 16], known_opt[TEST_DIR_MAX + 48];

static struct {
	struct sockaddr_in to[ADDRS_MAX];
	struct addrinfo ai[ADDRS_MAX];
	int ms;
	int err;		/* what the look-up gives, without an errno */
} name;

/* These two are found before the system's. */
int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	poll(NULL, 0, name.ms);
	*res = name.ai;

	return name.err;
}

void freeaddrinfo(struct addrinfo *ai)
{
}

/*
 * The name has the addresses of the @n listeners @fds, found in @ms. One
 * that is NOWHERE fails at once, as IPv6 does without a route.
 */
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

		if (fds[i] == NOWHERE) {
			name.to[i].sin_family = AF_INET;
			name.to[i].sin_addr.s_addr = htonl(INADDR_BROADCAST);
			name.to[i].sin_port = htons(1);
			continue;
		}

		CHECK_EQ(getsockname(fds[i], ai->ai_addr, &len), 0);
	}
}

/* One at 127.0.0.@host. */
static int listener(int host, int backlog)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_in sin = { .sin_family = AF_INET };

	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK - 1 + host);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&sin, sizeof(sin)), 0);
	CHECK_EQ(listen(fd, backlog), 0);

	return fd;
}

/*
 * An address that never answers: its queue is full with @filler, and
 * Linux drops what comes then.
 */
static int silent_listener(int host, int *filler)
{
	struct sockaddr_in sin;
	struct pollfd queued;
	socklen_t len;
	int fd;

	len = sizeof(sin);
	fd = listener(host, 0);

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
	char said[SAID_MAX];
};

/* What we say of @err, at @said. */
static void explain(const struct conn *c, int err, char *said)
{
	int saved = dup(STDERR_FILENO);
	FILE *f = tmpfile();
	size_t n;

	CHECK(saved >= 0 && f);
	fflush(stderr);
	dup2(fileno(f), STDERR_FILENO);
	conn_explain(c, err);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(f);
	n = fread(said, 1, SAID_MAX - 1, f);
	said[n] = '\0';
	fclose(f);
}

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
	struct result res = { 0 };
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

	/* As an earlier call may leave it. */
	errno = EISDIR;
	res.err = conn_open(&c, &cfg, &o);
	poll(NULL, 0, held_ms);

	if (!res.err)
		res.err = conn_keyed(&c);

	res.ms = ms_now() - start;
	res.out_of_time = conn_out_of_time(&c);

	if (res.err)
		explain(&c, res.err, res.said);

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

	fds[0] = silent_listener(1, &filler);
	fds[1] = listener(1, 1);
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

	fds[0] = silent_listener(1, &filler);
	fds[1] = listener(1, 1);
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
	int fd = listener(1, 1);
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

/*
 * A look-up may fail without saying why: no success, and no connection,
 * nor is an older errno the reason.
 */
TEST(no_errno)
{
	struct result res;

	look_up_as(NULL, 0, 0);
	name.err = EAI_SYSTEM;
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ENOENT);
	CHECK(strstr(res.said, "error: testhost port 22: "));
	CHECK(strstr(res.said, gai_strerror(EAI_SYSTEM)));
}

/* If no address answers, it takes ConnectTimeout for each. */
TEST(all_silent)
{
	int fds[2], fillers[2];
	struct result res;

	for (int i = 0; i < 2; i++)
		fds[i] = silent_listener(1 + i, &fillers[i]);

	look_up_as(fds, ARRAY_SIZE(fds), 0);
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ETIMEDOUT);
	CHECK(res.out_of_time);
	CHECK(res.ms >= 2 * SHORT_MS && res.ms < 2 * SHORT_MS + LATE_MS);
	CHECK(strstr(res.said, "error: testhost port 22 (127.0.0.2): "
		     NO_ANSWER));

	for (int i = 0; i < 2; i++) {
		close(fillers[i]);
		close(fds[i]);
	}
}

/*
 * It is the silent address that is spoken of, and that it had its time,
 * also if the next one fails at once.
 */
TEST(silent_then_nowhere)
{
	int fds[2], filler;
	struct result res;

	fds[0] = silent_listener(1, &filler);
	fds[1] = NOWHERE;
	look_up_as(fds, ARRAY_SIZE(fds), 0);
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ETIMEDOUT);
	CHECK(res.out_of_time);
	CHECK(res.ms >= SHORT_MS && res.ms < SHORT_MS + LATE_MS);
	CHECK(strstr(res.said, "error: testhost port 22 (127.0.0.1): "
		     NO_ANSWER));
	close(filler);
	close(fds[0]);
}

/*
 * The time goes on once connected: here the kernel takes the connection,
 * and nobody reads from it.
 */
TEST(says_nothing)
{
	int fd = listener(1, 1);
	struct result res;

	look_up_as(&fd, 1, 0);
	res = try(SHORT_OPT, 0);
	CHECK_EQ(res.err, -ETIMEDOUT);
	CHECK(res.out_of_time);
	CHECK(res.ms >= SHORT_MS && res.ms < SHORT_MS + LATE_MS);
	CHECK(strstr(res.said, "error: testhost: " NO_ANSWER));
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
	RUN(no_errno);
	RUN(all_silent);
	RUN(silent_then_nowhere);
	RUN(says_nothing);
	crypto_exit();

	return test_result();
}
