/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_CONN_H
#define MACSSH_CLIENT_CONN_H

/*
 * A connection to a server: transport, version exchange, packet layer
 * and key exchange in one event loop, with the server's host key looked
 * up in known_hosts and taken or refused as the configuration says.
 * What is refused is said on stderr as it happens.
 */

#include <poll.h>
#include <stdbool.h>
#include <stdint.h>

#include "client/config.h"
#include "client/knownhosts.h"
#include "core/kex.h"
#include "core/packet.h"
#include "core/version.h"
#include "transport/transport.h"

/* What is kept of a DISCONNECT's description. */
#define CONN_DISCONNECT_TEXT_MAX	256

/* What became of the server's host key. */
enum conn_key {
	CONN_KEY_NONE,		/* not seen */
	CONN_KEY_KNOWN,		/* in a known_hosts file */
	CONN_KEY_ADDED,		/* new, and added to the user's file */
	CONN_KEY_UNSAVED,	/* new, taken, but it could not be added */
	CONN_KEY_PROBED,	/* new, seen by a probe, which adds nothing */
	CONN_KEY_REFUSED,	/* a message said why */
};

/* What a global request of ours awaits, in conn's queue. */
enum conn_reply {
	CONN_REPLY_NONE,	/* a reply to nothing we asked */
	CONN_REPLY_KEEPALIVE,	/* taken by conn_take() */
	CONN_REPLY_PROVE,	/* hostkeys-prove-00: the session's */
};

/* Most global requests that await their replies. */
#define CONN_REPLIES_MAX	64

struct conn_opts {
	/* Look, but never ask about a host key or write one. */
	bool probe;
	/* The directory that may be made for the user's known_hosts. */
	const char *ssh_dir;
	/* The terminal to ask on about a new host key; NULL for none. */
	const char *tty;
};

struct conn {
	const struct config *cfg;
	struct conn_opts opts;
	char name[KH_NAME_MAX + 1];	/* the host in known_hosts */
	struct transport *t;
	int lost;			/* the system's error, for -ENOLINK */
	struct version v;
	struct packet p;
	struct kex k;
	/* The server's first KEXINIT, to say what it offers. */
	struct buf kexinit;
	struct kh_result kh;
	enum conn_key key;
	uint8_t host_pub[CRYPTO_SIG_PUB_LEN];
	/* A DISCONNECT from the server, and whether keys protected it. */
	bool disconnected, disconnect_keyed;
	uint32_t disconnect_code;
	char disconnect_text[CONN_DISCONNECT_TEXT_MAX];
	uint64_t deadline;		/* in ms, 0 for none */
	/*
	 * Once the server takes no more: what it sent, which may say why,
	 * is read until its end or this time, in ms. 0 before.
	 */
	uint64_t read_until;
	/* ServerAliveInterval: when the next keepalive is due, in ms. */
	uint64_t alive_at;
	uint64_t read_at;		/* when any bytes last came */
	int alive_missed;
	bool alive_lost;		/* too many went unanswered */
	/* Our global requests that await replies, oldest first. */
	uint8_t replies[CONN_REPLIES_MAX];
	size_t reply_first, n_replies;
	/* What the reply conn_take() passed on last was for. */
	enum conn_reply reply_for;
};

/*
 * Start connecting to the host @cfg names, which must outlive @c:
 * through its ProxyCommand, or over TCP. -EINVAL if the host name is
 * one known_hosts cannot hold.
 */
int conn_open(struct conn *c, const struct config *cfg,
	      const struct conn_opts *opts);

/* Whether ConnectTimeout has run out for the first key exchange. */
bool conn_out_of_time(const struct conn *c);

/*
 * Run until the first key exchange is done. Errors are those of the
 * layers, -ECONNRESET if the server closed or disconnected, and
 * -ETIMEDOUT after ConnectTimeout or if the system gives up.
 *
 * Here and below, -ENOLINK is for a connection that the system did not
 * keep up, with its own error in lost: the same number may mean something
 * else when it is ours.
 */
int conn_keyed(struct conn *c);

/*
 * The next message for the session once keyed: 0, with it at @pl and
 * @len until the next call, or -EAGAIN when none has come. Messages of
 * the key exchange, IGNORE, DEBUG and UNIMPLEMENTED are taken here, as
 * are the replies to keepalives, and numbers macSSH does not know are
 * answered with UNIMPLEMENTED; a DISCONNECT is noted and ends with
 * -ECONNRESET. Another reply to a global request of ours comes with
 * reply_for saying what it is for; one asked by nobody comes too.
 */
int conn_take(struct conn *c, const uint8_t **pl, size_t *len);

/* Send what waits, as much as the transport takes now. */
int conn_flush(struct conn *c);

/*
 * Send the global request @msg, which wants a reply of @kind: replies
 * come in the order of the requests (RFC 4254 section 4). -ENOBUFS if
 * CONN_REPLIES_MAX await theirs.
 */
int conn_global_request(struct conn *c, const uint8_t *msg, size_t len,
			enum conn_reply kind);

/*
 * Tell the server that no more sessions will be opened, so that no one
 * else can have one opened: no-more-sessions@openssh.com. A server that
 * does not know this extension passes over it. Only once the server has
 * answered the open of the last session, as an open that came after this
 * would end the connection.
 */
int conn_no_more_sessions(struct conn *c);

/*
 * Keepalives, as OpenSSH sends them for ServerAliveInterval: once an
 * interval has gone with nothing from the server, a keepalive@openssh.com
 * global request that wants a reply. Any whole message from the server
 * counts as an answer, as of when it came. Past ServerAliveCountMax
 * unanswered, -ETIMEDOUT, with alive_lost set. @timeout_ms is how long to
 * wait before the next call, -1 for ever; 0 if something has come that is
 * still to be taken.
 */
int conn_alive(struct conn *c, int *timeout_ms);

/*
 * Send what waits, then wait at most @timeout_ms, or for ever if -1,
 * for the server or one of the @nextra descriptors at @extra.
 */
int conn_wait(struct conn *c, struct pollfd *extra, size_t nextra,
	      int timeout_ms);

/*
 * Whether @err from conn_keyed() is a refusal: the server lacks what
 * macSSH needs, or its host key is not taken.
 */
bool conn_refused(const struct conn *c, int err);

/* Say goodbye to the server if keys are set, then close and free. */
void conn_close(struct conn *c);

#endif
