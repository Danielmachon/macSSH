/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_EXPLAIN_H
#define MACSSH_CLIENT_EXPLAIN_H

/*
 * What the user is told about a connection: why it failed, in words
 * that say what the server lacks or did, or what protects it.
 */

#include "client/conn.h"

/* Most of a list from the server shown in a message. */
#define EXPLAIN_LIST_MAX	200

/*
 * Say on stderr why @c failed with @err, from conn_open() or
 * conn_keyed(). What the host key check refused, and a host name
 * conn_open() cannot check, are said already, as it happened, and are
 * not said again.
 */
void conn_explain(const struct conn *c, int err);

/* Say what protects @c, keyed: the verdict, one line at LOG_INFO. */
void conn_verdict(const struct conn *c);

#endif
