/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_SESSION_H
#define MACSSH_CLIENT_SESSION_H

/*
 * A command or a shell on a connection that is logged in, with its
 * input and output, and a pty if asked for. What goes wrong is said
 * on stderr as it happens.
 */

#include <stdbool.h>

#include "client/conn.h"

/* What macssh exits with when the session did not end by itself. */
#define SESSION_EXIT_ERROR	255

struct session_opts {
	const char *command;	/* NULL for a shell */
	bool tty;		/* ask for a pty, and make ours raw */
	int in, out, err;	/* our ends: 0, 1 and 2 */
};

/*
 * Run a command, or a shell, on @c, logged in: stdin goes to it, its
 * output to stdout and stderr, with a pty if asked for. Returns its
 * exit status, or SESSION_EXIT_ERROR, as OpenSSH, when it ended by a
 * signal or the connection ended first, which is said.
 */
int session_run(struct conn *c, const struct session_opts *o);

#endif
