// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "util/mem.h"
#include "util/spawn.h"

#define DEFAULT_SHELL	"/bin/sh"

extern char **environ;

/* Signals the program must get with their default action. */
static const int default_signals[] = {
	SIGPIPE, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGCHLD,
};

int spawn_shell(const char *shell, const char *command, int in, int out,
		pid_t *pid)
{
	posix_spawn_file_actions_t fa;
	sigset_t none, defaults;
	posix_spawnattr_t attr;
	char *const argv[] = {
		(char *)shell, (char *)"-c", (char *)command, NULL
	};
	int err;

	/* Under an emulator, posix_spawn() does not say that it is missing. */
	if (access(shell, X_OK))
		return -errno;

	sigemptyset(&none);
	sigemptyset(&defaults);

	for (size_t i = 0; i < ARRAY_SIZE(default_signals); i++)
		sigaddset(&defaults, default_signals[i]);

	err = posix_spawn_file_actions_init(&fa);
	if (err)
		return -err;

	err = posix_spawnattr_init(&attr);
	if (err) {
		posix_spawn_file_actions_destroy(&fa);
		return -err;
	}

	err = posix_spawn_file_actions_adddup2(&fa, in, STDIN_FILENO);
	if (!err)
		err = posix_spawn_file_actions_adddup2(&fa, out, STDOUT_FILENO);

	if (!err)
		err = posix_spawnattr_setsigmask(&attr, &none);

	if (!err)
		err = posix_spawnattr_setsigdefault(&attr, &defaults);

	if (!err)
		err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK |
						      POSIX_SPAWN_SETSIGDEF);

	if (!err)
		err = posix_spawn(pid, shell, &fa, &attr, argv, environ);

	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);

	return -err;
}

const char *user_shell(void)
{
	const char *shell = getenv("SHELL");

	return shell && *shell ? shell : DEFAULT_SHELL;
}

int run_user_shell(const char *command, int in, int out, int *status)
{
	pid_t pid;
	int err;

	err = spawn_shell(user_shell(), command, in, out, &pid);
	if (err)
		return err;

	while (waitpid(pid, status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}

	return 0;
}
