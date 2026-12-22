/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TRANSPORT_PROXY_H
#define MACSSH_TRANSPORT_PROXY_H

/*
 * A connection through a proxy: SOCKS 4 with its extension 4A (NEC's
 * notes, doc/rfc/socks4*.protocol), SOCKS 5 (RFC 1928) and HTTP's
 * CONNECT (RFC 9110 section 9.3.6).
 */

#include <stdbool.h>

#include "transport/transport.h"

/* A user's name and password, each: RFC 1929 has one byte for a length. */
#define PROXY_LOGIN_MAX	255
/* The longest name of a host: RFC 1928 has one byte for that too. */
#define PROXY_HOST_MAX	255
/* The most a proxy may answer to CONNECT, all header lines together. */
#define PROXY_HEADERS_MAX	16384

enum proxy_kind {
	PROXY_SOCKS4,
	PROXY_SOCKS5,
	PROXY_HTTP,
};

struct proxy_opts {
	enum proxy_kind kind;
	/* To log in to the proxy with, in the clear; NULL for none. */
	const char *user, *password;
};

/*
 * Whether this kind of proxy can be sent that login: SOCKS 4 has a user
 * only, the others need a password with it, SOCKS 5 not an empty one,
 * and HTTP cannot have a colon in the user's name. Control characters
 * are for none of them.
 */
bool proxy_login_ok(const struct proxy_opts *o);

/*
 * Reach @host at @port through the proxy that @via connects to: the
 * transport is open once the proxy says that the connection is there.
 * The name goes to the proxy as it is, which looks it up. @via belongs
 * to the transport, also if this fails. -EINVAL for a login that this
 * kind of proxy cannot be sent.
 *
 * transport_connect() refuses a host that is neither a name as in a URI
 * nor an address, before anything is sent: -EINVAL, or -EAFNOSUPPORT
 * for an IPv6 address and SOCKS 4.
 *
 * While connecting, transport_process() fails with -ECONNREFUSED if the
 * proxy will not connect us, -EACCES if it does not take our login,
 * -EPROTO if it does not speak its protocol and -ECONNRESET if it hangs
 * up; transport_why() says more.
 */
int transport_proxy_new(struct transport **t, struct transport *via,
			const struct proxy_opts *o, const char *host,
			unsigned int port);

#endif
