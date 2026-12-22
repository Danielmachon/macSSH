/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_SPAWN_H
#define MACSSH_UTIL_SPAWN_H

#include <sys/types.h>

/*
 * Run @shell -c @command with @in as its stdin, @out as its stdout and
 * our stderr, no signal blocked, and those we may ignore or catch back
 * at their defaults: its process in *@pid.
 */
int spawn_shell(const char *shell, const char *command, int in, int out,
		pid_t *pid);

/* $SHELL, or /bin/sh. */
const char *user_shell(void);

/*
 * The same by the user_shell(), to its end: *@status as from waitpid().
 * An error if there was none, as if there is no such shell.
 */
int run_user_shell(const char *command, int in, int out, int *status);

#endif
