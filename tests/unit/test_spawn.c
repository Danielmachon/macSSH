// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"
#include "util/mem.h"
#include "util/spawn.h"

/* What the commands here count of SPAWN_DEPTH_MAX. */
#define LEVELS	1
/* How a program ends that could not be run. */
#define NOT_RUN	127

/* Our end of the socket, and the program's. */
enum { OURS, ITS, ENDS };

/*
 * Run @cmd with @ignored ignored by us, as whoever started us may have
 * left it. Returns what waitpid() says of its end, and its output's
 * first line in @out.
 */
static int run(const char *cmd, int ignored, char *out, size_t size)
{
	struct sigaction before, ignore = { .sa_handler = SIG_IGN };
	int fds[ENDS], status = -1;
	pid_t pid;
	FILE *f;

	CHECK_EQ(sigaction(ignored, &ignore, &before), 0);
	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds), 0);
	CHECK_EQ(spawn_shell(DEFAULT_SHELL, cmd, fds[ITS], LEVELS, &pid), 0);
	close(fds[ITS]);
	f = fdopen(fds[OURS], "r");
	CHECK(f);
	out[0] = '\0';

	if (f) {
		if (!fgets(out, size, f))
			out[0] = '\0';

		fclose(f);
	}

	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK_EQ(sigaction(ignored, &before, NULL), 0);

	return status;
}

/* Its errors go where ours do, not to its output. */
TEST(output)
{
	int saved = dup(STDERR_FILENO);
	char out[64], err[64] = "";
	FILE *tmp = tmpfile();

	CHECK(tmp && saved >= 0);
	CHECK(dup2(fileno(tmp), STDERR_FILENO) >= 0);
	run("echo err >&2; echo out", SIGUSR1, out, sizeof(out));
	CHECK(dup2(saved, STDERR_FILENO) >= 0);
	close(saved);
	rewind(tmp);
	CHECK(fgets(err, sizeof(err), tmp));
	fclose(tmp);
	CHECK(!strcmp(out, "out\n"));
	CHECK(!strcmp(err, "err\n"));
}

/* How a program ended is known, whoever started us. */
TEST(status)
{
	static const int ignored[] = { SIGUSR1, SIGCHLD };
	char out[64];

	for (size_t i = 0; i < ARRAY_SIZE(ignored); i++) {
		int status = run("echo out; exit 3", ignored[i], out,
				 sizeof(out));

		CHECK(WIFEXITED(status));
		CHECK_EQ(WEXITSTATUS(status), 3);
		CHECK(!strcmp(out, "out\n"));
	}
}

/*
 * A program has the signals as we got them: under nohup it must not end
 * with the terminal either. Only SIGPIPE is ignored by us.
 */
TEST(signals)
{
	static const int sig[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE };
	unsigned long long ignored;
	char out[64], *end;

	for (size_t i = 0; i < ARRAY_SIZE(sig); i++) {
		run("sed -n s/^SigIgn:.//p /proc/self/status", sig[i], out,
		    sizeof(out));
		ignored = strtoull(out, &end, 16);
		CHECK(end != out && *end == '\n');
		CHECK_EQ(!!(ignored & 1ULL << (sig[i] - 1)), sig[i] != SIGPIPE);
	}
}

TEST(no_shell)
{
	int err, status;
	pid_t pid;

	CHECK_EQ(spawn_shell("/nowhere/sh", "true", STDIN_FILENO, LEVELS, &pid),
		 -ENOENT);

	/* No program: an error, or, as under an emulator, a status. */
	err = spawn_shell("/", "true", STDIN_FILENO, LEVELS, &pid);
	if (err) {
		CHECK_EQ(err, -EACCES);
	} else {
		CHECK_EQ(waitpid(pid, &status, 0), pid);
		CHECK(WIFEXITED(status));
		CHECK_EQ(WEXITSTATUS(status), NOT_RUN);
	}
}

int main(void)
{
	RUN(output);
	RUN(status);
	RUN(signals);
	RUN(no_shell);

	return test_result();
}
