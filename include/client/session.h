/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_SESSION_H
#define MACSSH_CLIENT_SESSION_H

/*
 * Logging in over a keyed connection, with the agent's ML-DSA keys and
 * then the identity files, as the configuration names them. What goes
 * wrong is said on stderr as it happens.
 */

#include <stdbool.h>

#include "client/conn.h"

/* Most agent keys tried, as OpenSSH tries about as many. */
#define SESSION_AGENT_KEYS_MAX	16
/* What macssh exits with when the session did not end by itself. */
#define SESSION_EXIT_ERROR	255

struct session_opts {
	const char *command;	/* NULL for a shell */
	bool tty;		/* ask for a pty, and make ours raw */
	int in, out, err;	/* our ends: 0, 1 and 2 */
};

/*
 * Log in as the configuration's user: 0, -EACCES if no key is taken
 * or the server takes none, -ENOKEY if there is no key to try,
 * -ENOTSUP if the server does not take ssh-mldsa44-ed25519 user keys,
 * -EINVAL if the user name is one that cannot be sent; these are said.
 * Another error is the connection's, for conn_explain().
 */
int session_login(struct conn *c);

/*
 * Run a command, or a shell, on @c, logged in: stdin goes to it, its
 * output to stdout and stderr, with a pty if asked for. Returns its
 * exit status, or SESSION_EXIT_ERROR, as OpenSSH, when it ended by a
 * signal or the connection ended first, which is said.
 */
int session_run(struct conn *c, const struct session_opts *o);

#endif
