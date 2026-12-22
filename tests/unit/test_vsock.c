// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A host in a virtual machine, on a machine that has none: the socket()
 * and connect() here come before libc's. They note which machine and
 * port the kernel is asked for, and lead to the scripted peer behind a
 * Unix socket.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/vm_sockets.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "util/mem.h"

/* How long the peer waits for a connection, in seconds. */
#define ACCEPT_S	10

static char peer_path[4096], dir[TEST_DIR_MAX];
static char ssh_dir[TEST_DIR_MAX + 8], known[TEST_DIR_MAX + 32];
/* Where the peer listens, instead of the machine. */
static struct sockaddr_un there = { .sun_family = AF_UNIX };
static struct sockaddr_vm asked;
static int vsocks, connects;

int socket(int domain, int type, int protocol)
{
	if (domain == AF_VSOCK) {
		domain = AF_UNIX;
		vsocks++;
	}

	return syscall(SYS_socket, domain, type, protocol);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (addr->sa_family == AF_VSOCK) {
		CHECK_EQ(len, sizeof(asked));
		memcpy(&asked, addr, sizeof(asked));
		addr = (const struct sockaddr *)&there;
		len = sizeof(there);
		connects++;
	}

	return syscall(SYS_connect, fd, addr, len);
}

/* A server for one connection: its pid. */
static pid_t serve(int listener)
{
	pid_t pid = fork();

	CHECK(pid >= 0);

	if (!pid) {
		int fd;

		alarm(ACCEPT_S);
		fd = accept(listener, NULL, NULL);
		alarm(0);
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		close(fd);
		execl(peer_path, peer_path, "-e",
		      "version\nexpect-version\nkex\nexpect 1\n", (char *)NULL);
		_exit(EXIT_FAILURE);
	}

	return pid;
}

/* The number in the name and the port reach the kernel as they are. */
TEST(hosts)
{
	int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	static const char *const always[] = {
		"GlobalKnownHostsFile none", "StrictHostKeyChecking accept-new",
	};
	static const struct {
		const char *host, *opts[3], *known;
		unsigned int cid, port;
	} cases[] = {
		{ "vsock/7", { "Port 2222" }, "[vsock/7]:2222 ", 7, 2222 },
		{ "vsock/4294967294", { NULL }, "vsock/4294967294 ",
		  4294967294, 22 },
		{ "guest", { "HostName vsock/3", "ConnectTimeout 5" },
		  "vsock/3 ", 3, 22 },
	};

	CHECK((size_t)snprintf(there.sun_path, sizeof(there.sun_path), "%s/s",
			       dir) < sizeof(there.sun_path));
	CHECK_EQ(bind(listener, (struct sockaddr *)&there, sizeof(there)), 0);
	CHECK_EQ(listen(listener, 1), 0);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct conn_opts o = { .ssh_dir = ssh_dir };
		const char *const *opt = cases[i].opts;
		char text[4096] = "";
		struct config cfg;
		struct conn c;
		pid_t pid;
		FILE *f;
		int st;

		vsocks = 0;
		connects = 0;
		memset(&asked, 0, sizeof(asked));
		unlink(known);
		config_init(&cfg);

		for (size_t j = 0; j < ARRAY_SIZE(always); j++)
			CHECK_EQ(config_option(&cfg, always[j]), 0);

		for (; *opt; opt++)
			CHECK_EQ(config_option(&cfg, *opt), 0);

		CHECK_EQ(config_finish(&cfg, cases[i].host, NULL, dir, "u"), 0);
		pid = serve(listener);
		CHECK_EQ(conn_open(&c, &cfg, &o), 0);
		CHECK_EQ(conn_keyed(&c), 0);
		CHECK_EQ(c.key, CONN_KEY_ADDED);
		CHECK(vsocks == 1 && connects == 1);
		CHECK_EQ(asked.svm_family, AF_VSOCK);
		CHECK_EQ(asked.svm_cid, cases[i].cid);
		CHECK_EQ(asked.svm_port, cases[i].port);
		conn_close(&c);
		config_free(&cfg);
		CHECK_EQ(waitpid(pid, &st, 0), pid);
		CHECK_EQ(st, 0);

		/* Its key is kept under the name that was given. */
		f = fopen(known, "r");
		CHECK(f);

		if (f) {
			CHECK(fgets(text, sizeof(text), f));
			fclose(f);
		}

		CHECK(!strncmp(text, cases[i].known, strlen(cases[i].known)));
	}

	close(listener);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	(void)argc;

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_vsock");

	if (crypto_init())
		return EXIT_FAILURE;

	snprintf(ssh_dir, sizeof(ssh_dir), "%s/.ssh", dir);
	snprintf(known, sizeof(known), "%s/known_hosts", ssh_dir);
	CHECK_EQ(mkdir(ssh_dir, 0700), 0);
	RUN(hosts);
	crypto_exit();

	return test_result();
}
