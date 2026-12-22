/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_SPAWN_H
#define MACSSH_UTIL_SPAWN_H

#include <sys/types.h>

/*
 * Run @command by the user's shell with @in as its stdin, @out as its
 * stdout and our stderr, no signal blocked, and those we may ignore or
 * catch back at their defaults: its process in *@pid. An error if there
 * is none, as if there is no such shell.
 */
int spawn_shell(const char *command, int in, int out, pid_t *pid);

/* That shell: $SHELL, or /bin/sh. */
const char *user_shell(void);

/* The same, to its end: *@status as from waitpid(). */
int run_user_shell(const char *command, int in, int out, int *status);

#endif
