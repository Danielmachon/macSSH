/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_LOGIN_H
#define MACSSH_CLIENT_LOGIN_H

/*
 * Logging in over a keyed connection, with the agent's ML-DSA keys and
 * then the identity files, as the configuration names them. What goes
 * wrong is said on stderr as it happens.
 */

#include "client/conn.h"

/* Most agent keys tried, as OpenSSH tries about as many. */
#define LOGIN_AGENT_KEYS_MAX	16

/*
 * Log in as the configuration's user: 0, -EACCES if no key is taken
 * or the server takes none, -ENOKEY if there is no key to try,
 * -ENOTSUP if the server does not take ssh-mldsa44-ed25519 user keys,
 * -EINVAL if the user name is one that cannot be sent; these are said.
 * Another error is the connection's, for conn_explain().
 */
int login_run(struct conn *c);

/* The same, with the connection's errors said too. */
int login_explained(struct conn *c);

#endif
