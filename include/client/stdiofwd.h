/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_STDIOFWD_H
#define MACSSH_CLIENT_STDIOFWD_H

/*
 * -W: our stdin and stdout passed to a host and port, or to a Unix
 * socket, as the server reaches them, and no session. As a ProxyCommand
 * it makes the server a jump host.
 */

#include "client/conn.h"
#include "client/fwdspec.h"

struct stdiofwd_opts {
	const struct fwdspec_end *to;	/* a host and port, or a path */
	int in, out, err;		/* our ends: 0, 1 and 2 */
};

/*
 * Run it on @c, logged in, until both ways have ended. The end of either
 * ends the other, once what was read has gone, as OpenSSH does for -W.
 * Returns the exit status: 0, or SESSION_EXIT_ERROR if the server would
 * not connect, the connection ended first or the output could not be
 * written, which is said.
 */
int stdiofwd_run(struct conn *c, const struct stdiofwd_opts *o);

#endif
