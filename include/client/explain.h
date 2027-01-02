/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_EXPLAIN_H
#define MACSSH_CLIENT_EXPLAIN_H

/*
 * What the user is told about a connection: why it failed, in words
 * that say what the server lacks or did, or what protects it.
 */

#include "client/conn.h"
#include "core/channel.h"

/* Most of a list from the server shown in a message. */
#define EXPLAIN_LIST_MAX	200
/* The server's text on a channel, and the name and number before it. */
#define EXPLAIN_REFUSED_MAX	(CHANNEL_TEXT_MAX + 64)

/*
 * Say on stderr why @c failed with @err, from conn_open() or
 * conn_keyed(). What the host key check refused, and a host name
 * conn_open() cannot check, are said already, as it happened, and are
 * not said again.
 */
void conn_explain(const struct conn *c, int err);

/*
 * Why the server refused to open @ch, from the CHANNEL_REFUSED event, in
 * the standard's words and then its own, which may say nothing or be
 * empty. Returns @buf.
 */
const char *explain_refused(const struct channel *ch,
			    char buf[EXPLAIN_REFUSED_MAX]);

/* Say what protects @c, keyed: the verdict, one line at LOG_INFO. */
void conn_verdict(const struct conn *c);

#endif
