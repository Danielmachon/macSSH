/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_TUNNEL_H
#define MACSSH_CLIENT_TUNNEL_H

/*
 * A transport over a direct-tcpip channel of another connection, so that
 * a connection to a host behind it can run inside, as for a jump host.
 * It is a transport like any other: whoever waits for it waits for the
 * outer connection, whose messages, key exchanges and keepalives are
 * served as the transport is processed. One tunnel may run in another.
 *
 * It is here and not with the other transports as it drives a channel
 * and an event loop, which src/transport knows nothing of.
 */

#include <stdint.h>

#include "client/loop.h"
#include "transport/transport.h"

/*
 * A transport to @host and @port, as the server of @l's connection
 * reaches them, for transport_connect() to open. @l and its connection,
 * logged in, must outlive it. While it is in use nothing else may run
 * or wait for @l, whose parts and questions are not polled. What ends
 * the outer connection, or keeps the channel from opening, is said on
 * stderr with the outer host's name; the first of the two is -ENOLINK
 * here, whatever it was.
 */
int transport_tunnel_new(struct transport **t, struct loop *l,
			 const char *host, uint16_t port);

#endif
