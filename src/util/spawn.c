// SPDX-License-Identifier: GPL-3.0-or-later

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "util/spawn.h"

extern char **environ;

#define DECIMAL			10
/* Room for the depth as a variable: its name, '=' and any int. */
#define DEPTH_VAR_SIZE		(sizeof(SPAWN_DEPTH_ENV) + 12)
/* What an environment may need beside ours: the depth, and its end. */
#define ENV_MORE		2

/*
 * Whoever started us may have left SIGCHLD ignored: the kernel would reap
 * the program by itself then, and how it ended be lost.
 */
static void stop_ignoring_children(void)
{
	struct sigaction sa;

	if (!sigaction(SIGCHLD, NULL, &sa) && sa.sa_handler == SIG_IGN)
		signal(SIGCHLD, SIG_DFL);
}

/* Run @shell -c @command in @env, as spawn_shell() says. */
static int spawn_in(char *const *env, const char *shell, const char *command,
		    int fd, pid_t *pid)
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

	stop_ignoring_children();
	sigemptyset(&none);

	/* The only one that we ignore; those we catch are reset anyway. */
	sigemptyset(&defaults);
	sigaddset(&defaults, SIGPIPE);

	err = posix_spawn_file_actions_init(&fa);
	if (err)
		return -err;

	err = posix_spawnattr_init(&attr);
	if (err) {
		posix_spawn_file_actions_destroy(&fa);
		return -err;
	}

	err = posix_spawn_file_actions_adddup2(&fa, fd, STDIN_FILENO);
	if (!err)
		err = posix_spawn_file_actions_adddup2(&fa, fd, STDOUT_FILENO);

	if (!err)
		err = posix_spawnattr_setsigmask(&attr, &none);

	if (!err)
		err = posix_spawnattr_setsigdefault(&attr, &defaults);

	if (!err)
		err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK |
						      POSIX_SPAWN_SETSIGDEF);

	if (!err)
		err = posix_spawn(pid, shell, &fa, &attr, argv, env);

	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);

	return -err;
}

/* Our depth and @levels more: -EMLINK if that is too deep, or no number. */
static int depth_with(int levels)
{
	const char *s = getenv(SPAWN_DEPTH_ENV);
	unsigned long depth;
	char *end;

	if (!s)
		return levels;

	if (!isdigit((unsigned char)*s))
		return -EMLINK;

	depth = strtoul(s, &end, DECIMAL);
	if (*end || depth > SPAWN_DEPTH_MAX ||
	    depth + levels > SPAWN_DEPTH_MAX)
		return -EMLINK;

	return depth + levels;
}

/* Our environment with @depth in place of ours, or NULL; to free(). */
static char **environ_with(const char *depth)
{
	size_t name = strlen(SPAWN_DEPTH_ENV "="), n = 0;
	char **env;

	while (environ[n])
		n++;

	env = calloc(n + ENV_MORE, sizeof(*env));
	if (!env)
		return NULL;

	n = 0;

	for (char **e = environ; *e; e++) {
		if (strncmp(*e, depth, name))
			env[n++] = *e;
	}

	env[n] = (char *)depth;

	return env;
}

int spawn_shell(const char *shell, const char *command, int fd, int levels,
		pid_t *pid)
{
	char var[DEPTH_VAR_SIZE];
	int depth, err;
	char **env;

	depth = depth_with(levels);
	if (depth < 0)
		return depth;

	snprintf(var, sizeof(var), SPAWN_DEPTH_ENV "=%d", depth);
	env = environ_with(var);
	if (!env)
		return -ENOMEM;

	err = spawn_in(env, shell, command, fd, pid);
	free(env);

	return err;
}
