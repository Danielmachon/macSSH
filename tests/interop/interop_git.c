// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * git over macssh: push to a bare repository behind OpenSSH's sshd -i,
 * clone it, push from the clone and pull, with GIT_SSH_COMMAND set to
 * macssh and nothing else: git's probe, macssh -G, tells it that macssh
 * takes OpenSSH's options, so git passes -p and -o SendEnv=GIT_PROTOCOL,
 * which sshd takes, and protocol version 2 is used.
 *
 * usage: interop_git DIR, the directory tests/ext/openssh.sh built in.
 */

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../unit/test.h"

#define OPENSSH		"openssh-10.6p2"
#define HOST		"interop-host"
#define PATH_SIZE	4352
#define CMD_SIZE	(16 * PATH_SIZE)
#define OUT_LOG		"git.out"

static char macssh_path[PATH_SIZE], run_dir[PATH_SIZE];
static char git_dir[2 * PATH_SIZE], url[3 * PATH_SIZE];

/* Run the command @fmt makes, in git_dir: whether it succeeded. */
__attribute__((format(printf, 1, 2)))
static bool sh(const char *fmt, ...)
{
	char cmd[CMD_SIZE];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(cmd, sizeof(cmd) - sizeof(" >>" OUT_LOG " 2>&1"), fmt,
		      ap);
	va_end(ap);
	CHECK(n > 0 && (size_t)n < sizeof(cmd));
	strcat(cmd, " >>" OUT_LOG " 2>&1");

	return system(cmd) == 0;
}

static void put_env(const char *name, const char *value)
{
	CHECK_EQ(setenv(name, value, 1), 0);
}

static void setup(const char *dir)
{
	static char cfg[2 * PATH_SIZE], log[2 * PATH_SIZE];
	static char known[3 * PATH_SIZE];
	static char ssh[CMD_SIZE];
	FILE *f;

	snprintf(git_dir, sizeof(git_dir), "%s/git", run_dir);
	snprintf(cfg, sizeof(cfg), "%s/git.cfg", run_dir);
	snprintf(log, sizeof(log), "%s/git.log", run_dir);
	snprintf(known, sizeof(known), "%s/known_hosts", git_dir);
	snprintf(url, sizeof(url), "ssh://" HOST "%s/repo.git", git_dir);
	snprintf(ssh, sizeof(ssh), "rm -rf %s && mkdir -p %s", git_dir,
		 git_dir);
	CHECK_EQ(system(ssh), 0);
	CHECK_EQ(chdir(git_dir), 0);
	f = fopen(cfg, "w");
	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	fprintf(f,
		"HostKey %s/keys/host_mldsa\n"
		"PidFile none\n"
		"StrictModes no\n"
		"SshdSessionPath %s/" OPENSSH "/sshd-session\n"
		"SshdAuthPath %s/" OPENSSH "/sshd-auth\n"
		"AuthorizedKeysFile %s/keys/user_mldsa.pub\n"
		"AcceptEnv GIT_PROTOCOL\n"
		"LogLevel DEBUG1\n",
		dir, dir, dir, dir);
	fclose(f);
	snprintf(ssh, sizeof(ssh),
		 "%s -q -F none -o 'GlobalKnownHostsFile none' "
		 "-o 'UserKnownHostsFile %s' "
		 "-o 'StrictHostKeyChecking accept-new' "
		 "-o 'IdentityFile %s/keys/user_mldsa' "
		 "-o 'ProxyCommand %s/" OPENSSH "/sshd -i -f %s -E %s'",
		 macssh_path, known, dir, dir, cfg, log);
	put_env("GIT_SSH_COMMAND", ssh);
	CHECK_EQ(unsetenv("GIT_SSH_VARIANT"), 0);
	put_env("HOME", git_dir);
	put_env("GIT_CONFIG_NOSYSTEM", "1");
	put_env("GIT_AUTHOR_NAME", "t");
	put_env("GIT_AUTHOR_EMAIL", "t@t");
	put_env("GIT_COMMITTER_NAME", "t");
	put_env("GIT_COMMITTER_EMAIL", "t@t");
}

TEST(push_clone_pull)
{
	CHECK(sh("git init -q --bare -b main repo.git"));
	CHECK(sh("git init -q -b main work && cd work && echo one >f && "
		 "git add f && git commit -q -m one"));
	CHECK(sh("cd work && git push -q %s main", url));
	CHECK(sh("git --git-dir=repo.git log --oneline main | grep -q one"));

	/* Cloned over macssh, changed and pushed back, then pulled. */
	CHECK(sh("git clone -q %s clone", url));
	CHECK(sh("grep -qx one clone/f"));
	CHECK(sh("cd clone && echo two >>f && git commit -q -am two && "
		 "git push -q origin main"));
	CHECK(sh("cd work && git pull -q %s main && grep -qx two f", url));

	/* The scp-like form too, and protocol version 2 taken. */
	CHECK(sh("git ls-remote " HOST ":%s/repo.git | grep -q main",
		 git_dir));
	CHECK(sh("GIT_TRACE_PACKET=1 git ls-remote %s 2>&1 | "
		 "grep -q 'version 2'", url));

	/* A port, which git passes as -p only for the ssh variant. */
	CHECK(sh("git ls-remote ssh://" HOST ":2222%s/repo.git | grep -q main",
		 git_dir));

	if (test_failures)
		CHECK_EQ(system("cat " OUT_LOG " >&2"), 0);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	if (argc != 2) {
		fputs("usage: interop_git DIR\n", stderr);
		return EXIT_FAILURE;
	}

	if (slash)
		snprintf(macssh_path, sizeof(macssh_path), "%.*s../macssh",
			 (int)(slash - argv[0] + 1), argv[0]);
	else
		strcpy(macssh_path, "../macssh");

	/* git runs it from elsewhere. */
	if (macssh_path[0] != '/') {
		char *abs = realpath(macssh_path, NULL);

		CHECK(abs);

		if (!abs)
			return EXIT_FAILURE;

		snprintf(macssh_path, sizeof(macssh_path), "%s", abs);
		free(abs);
	}

	snprintf(run_dir, sizeof(run_dir), "%s/run", argv[1]);
	mkdir(run_dir, 0700);
	setup(argv[1]);
	RUN(push_clone_pull);

	return test_result();
}
