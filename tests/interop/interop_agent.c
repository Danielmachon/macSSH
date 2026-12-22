// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The agent client against OpenSSH's ssh-agent, holding the key that
 * tests/ext/openssh.sh made, added by ssh-add; and that key's file
 * read by keyfile_read().
 *
 * usage: interop_agent DIR, the directory that script built in.
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../unit/test.h"
#include "client/agent.h"
#include "client/keyfile.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.6p2"
#define PATH_SIZE	4352
/* The agent has 10 s to answer, in steps of 10 ms. */
#define WAIT_STEPS	1000

static const char *dir;
static char sock[PATH_SIZE], key[PATH_SIZE];

/* Whether the child @pid has ended; it is still to be waited for. */
static bool has_ended(pid_t pid)
{
	siginfo_t info = { 0 };

	return waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) ||
	       info.si_pid;
}

/* Start ssh-agent in the foreground on sock: its pid. */
static pid_t start_agent(void)
{
	struct timespec step = { 0, 10000000 };
	char path[PATH_SIZE];
	struct agent a;
	int err = -1;
	pid_t pid;

	snprintf(path, sizeof(path), "%s/" OPENSSH "/ssh-agent", dir);
	unlink(sock);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		if (!freopen("/dev/null", "w", stdout) ||
		    !freopen("/dev/null", "w", stderr))
			_exit(EXIT_FAILURE);

		execl(path, "ssh-agent", "-D", "-a", sock, (char *)NULL);
		_exit(EXIT_FAILURE);
	}

	/* Its socket is there before it listens: wait until it answers. */
	for (int i = 0; i < WAIT_STEPS && err && !has_ended(pid); i++) {
		nanosleep(&step, NULL);
		err = agent_open(&a, sock);
	}

	CHECK_EQ(err, 0);
	agent_close(&a);

	return pid;
}

static void add_key(void)
{
	char cmd[3 * PATH_SIZE];

	snprintf(cmd, sizeof(cmd),
		 "SSH_AUTH_SOCK=%s %s/" OPENSSH "/ssh-add -q %s 2>/dev/null",
		 sock, dir, key);
	CHECK_EQ(system(cmd), 0);
}

TEST(agent)
{
	static const char data[] = "the session's userauth request";
	uint8_t sig[CRYPTO_SIG_LEN];
	struct agent_key keys[4];
	struct keyfile k;
	struct agent a;
	size_t n = 0;
	pid_t pid;

	CHECK_EQ(keyfile_read(key, &k), 0);
	pid = start_agent();
	CHECK_EQ(agent_open(&a, sock), 0);
	CHECK_EQ(agent_keys(&a, keys, ARRAY_SIZE(keys), &n), 0);
	CHECK_EQ(n, 0);
	agent_close(&a);

	add_key();
	CHECK_EQ(agent_open(&a, sock), 0);
	CHECK_EQ(agent_keys(&a, keys, ARRAY_SIZE(keys), &n), 0);
	CHECK_EQ(n, 1);
	CHECK_MEM(keys[0].pub, k.pub, sizeof(k.pub));

	/* ssh-add gives the file's own comment. */
	CHECK(!strcmp(keys[0].comment, k.comment));

	/* Its signature verifies, and so does one made from the file. */
	CHECK_EQ(agent_sign(&a, keys[0].pub, data, sizeof(data), sig), 0);
	CHECK_EQ(crypto_sig_verify(k.pub, sizeof(k.pub), data, sizeof(data),
				   sig, sizeof(sig)), 0);

	/* A key it does not hold. */
	k.pub[0] ^= 1;
	CHECK_EQ(agent_sign(&a, k.pub, data, sizeof(data), sig), -EPERM);
	agent_close(&a);
	keyfile_wipe(&k);

	kill(pid, SIGTERM);
	CHECK_EQ(waitpid(pid, NULL, 0), pid);
}

int main(int argc, char **argv)
{
	char run[PATH_SIZE];

	if (argc != 2) {
		fputs("usage: interop_agent DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];
	snprintf(sock, sizeof(sock), "%s/run/agent.sock", dir);
	snprintf(key, sizeof(key), "%s/keys/user_mldsa", dir);
	snprintf(run, sizeof(run), "%s/run", dir);
	mkdir(run, 0700);

	if (crypto_init())
		return EXIT_FAILURE;

	RUN(agent);
	crypto_exit();

	return test_result();
}
