/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_SPAWN_H
#define MACSSH_UTIL_SPAWN_H

#include <sys/types.h>

/*
 * Run @shell -c @command with @fd as its stdin and stdout and our
 * stderr, no signal blocked, and those we may ignore or catch back at
 * their defaults: its process in *@pid.
 */
int spawn_shell(const char *shell, const char *command, int fd, pid_t *pid);

#endif
