/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_SPAWN_H
#define MACSSH_UTIL_SPAWN_H

#include <sys/types.h>

/* The shell for who has set none, and for a ProxyCommand. */
#define DEFAULT_SHELL	"/bin/sh"
/* For a program that gets nothing to read, or nobody to write to. */
#define DEV_NULL	"/dev/null"

/*
 * How many commands of the user's a process runs inside of, in its
 * environment, and how many may run inside each other. OpenSSH counts
 * its ProxyCommand in the same variable since 10.7, so the limit holds
 * for a mix of the two as well.
 */
#define SPAWN_DEPTH_ENV		"SSH_PROXY_DEPTH"
#define SPAWN_DEPTH_MAX		32
/* For a message: SPAWN_DEPTH_ENV, its value, and what it must be below. */
#define SPAWN_TOO_DEEP		"%s is \"%s\", not a number below %d: does " \
				"the configuration lead back to itself?"

/*
 * Run @shell -c @command with @fd as its stdin and stdout and our
 * stderr, no signal blocked, and SIGPIPE, which we ignore, back at its
 * default; what was ignored when we started stays so. Its process is in
 * *@pid. SIGCHLD is not ignored by us from then on, so that waitpid()
 * can tell how the program ended. An error if there is no such shell.
 *
 * It counts as @levels in its SPAWN_DEPTH_ENV: -EMLINK if that were too
 * many, or ours is no number, as a configuration may lead back to itself,
 * ever deeper.
 */
int spawn_shell(const char *shell, const char *command, int fd, int levels,
		pid_t *pid);

#endif
