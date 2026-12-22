/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_JUMP_H
#define MACSSH_CLIENT_JUMP_H

/*
 * The way to a host through others (ProxyJump, -J). Each of them is a
 * connection of its own in this process, inside the one before: with its
 * own key exchange and host key, checked under its own name, and its own
 * login. None sees more of the next than its encrypted bytes.
 *
 * As with OpenSSH, a jump host is configured by the file, as if it were
 * named on the command line, and by nothing of the destination's.
 */

#include <stdbool.h>

#include "client/config.h"
#include "client/conn.h"

/* Most hosts on the way, each of which is a whole connection. */
#define JUMP_MAX	16

struct jump_opts {
	/* The file their configurations come from. */
	const struct config_source *src;
	/*
	 * How each is opened, its transport apart. With probe set, only the
	 * destination is a probe, but no jump host is asked about or added
	 * to known_hosts either.
	 */
	struct conn_opts conn;
};

struct jump;

/*
 * Connect to each host that ProxyJump names in @cfg, the configuration
 * of @host, and log in there: *@t is a transport to @host through them
 * all, or NULL if it names none. What goes wrong is said. *@j is to
 * jump_close() also after an error, once the connection over *@t is
 * closed.
 */
int jump_open(struct jump **j, struct config *cfg, const char *host,
	      const struct jump_opts *o, struct transport **t);

/* Whether a jump host was refused for what it is, as conn_refused(). */
bool jump_refused(const struct jump *j);

void jump_close(struct jump *j);

#endif
