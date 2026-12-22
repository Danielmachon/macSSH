/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_HOSTKEYS_H
#define MACSSH_CLIENT_HOSTKEYS_H

/*
 * The host key update of draft-ietf-sshm-hostkey-update, as OpenSSH's
 * client does it for UpdateHostKeys. Once logged in, the server lists
 * its host keys (hostkeys-00@openssh.com). Its ML-DSA keys that the
 * user's known_hosts does not list are asked to be proved
 * (hostkeys-prove-00@openssh.com), each by a signature over the session
 * ID, and are added only then; the host's ML-DSA keys it no longer
 * lists are removed. Only for a host whose key was taken from, or just
 * added to, the user's known_hosts, on lines that name it alone; lines
 * with other key types are never touched.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "client/conn.h"
#include "client/knownhosts.h"
#include "client/loop.h"
#include "util/buf.h"

#define HOSTKEYS_ADVERT		"hostkeys-00@openssh.com"
#define HOSTKEYS_PROVE		"hostkeys-prove-00@openssh.com"
/* Most host keys of any type taken from the server's list. */
#define HOSTKEYS_LISTED_MAX	64

struct hostkeys {
	struct conn *c;
	bool seen;		/* the server's list came */
	/* Its ML-DSA keys, and those asked to be proved. */
	uint8_t keys[KH_UPDATE_KEYS_MAX][CRYPTO_SIG_PUB_LEN];
	size_t n;
	bool asked[KH_UPDATE_KEYS_MAX];
};

/*
 * The server's hostkeys-00@openssh.com, read by @r up to its keys.
 * A list that cannot be used is passed over, with a debug message;
 * -EPROTO for a second one, which the draft forbids.
 */
int hostkeys_offered(struct hostkeys *h, struct conn *c, struct rd *r);

/*
 * Take the list from the server of @l's connection when it comes. @h is
 * zeroed before, and conn_forget() ends what it waits for.
 */
int hostkeys_watch(struct hostkeys *h, struct loop *l);

/*
 * The reply to our hostkeys-prove-00@openssh.com, @len bytes at @pl:
 * known_hosts is updated if every signature is good. Problems are
 * said and leave the files as they were; only errors in sending end
 * the session.
 */
int hostkeys_proved(struct hostkeys *h, struct conn *c, const uint8_t *pl,
		    size_t len);

/*
 * The signed data for @pub: string HOSTKEYS_PROVE, string @session_id
 * and the key's blob, in @b.
 */
int hostkeys_signed_data(struct buf *b, const uint8_t *session_id,
			 size_t id_len, const uint8_t pub[CRYPTO_SIG_PUB_LEN]);

#endif
