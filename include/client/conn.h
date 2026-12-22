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
#include "client/prompt.h"
#include "core/channel.h"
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

/*
 * What becomes of the reply to a global request of ours: @ok for
 * REQUEST_SUCCESS, and the whole reply, @len bytes at @msg, type first.
 * An error ends the connection.
 */
typedef int (*conn_reply_fn)(void *arg, bool ok, const uint8_t *msg,
			     size_t len);

/* A global request of ours that awaits its reply, in conn's queue. */
struct conn_reply {
	conn_reply_fn fn;	/* NULL: the reply only counts */
	void *arg;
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
	/*
	 * The transport to use, new and the connection's from now on, not
	 * one to the host itself or its ProxyCommand; NULL for none.
	 */
	struct transport *transport;
};

struct conn {
	const struct config *cfg;
	struct conn_opts opts;
	char name[KH_NAME_MAX + 1];	/* the host in known_hosts */
	struct transport *t;
	struct version v;
	struct packet p;
	struct kex k;
	/* Its channels, once logged in. */
	struct channels chans;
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
	/* The question out about this connection, if any. */
	struct prompt prompt;
	/* Why the server went while the host key was asked about, or 0. */
	int lost;
	/* ServerAliveInterval: when the next keepalive is due, in ms. */
	uint64_t alive_at;
	int alive_missed;
	bool alive_lost;		/* too many went unanswered */
	/* Our global requests that await replies, oldest first. */
	struct conn_reply replies[CONN_REPLIES_MAX];
	size_t reply_first, n_replies;
};

/*
 * Start connecting to the host @cfg names, which must outlive @c:
 * through its ProxyCommand, or over TCP. -EINVAL if the host name is
 * one known_hosts cannot hold.
 */
int conn_open(struct conn *c, const struct config *cfg,
	      const struct conn_opts *opts);

/*
 * Run until the first key exchange is done. Errors are those of the
 * layers, -ECONNRESET if the server closed or disconnected, and
 * -ETIMEDOUT after ConnectTimeout.
 */
int conn_keyed(struct conn *c);

/*
 * The next message for the session once keyed: 0, with it at @pl and
 * @len until the next call, or -EAGAIN when none has come. Messages of
 * the key exchange, IGNORE, DEBUG and UNIMPLEMENTED are taken here, and
 * numbers macSSH does not know are answered with UNIMPLEMENTED; a
 * DISCONNECT is noted and ends with -ECONNRESET. The replies to our
 * global requests are taken here too, each given to what its request
 * named; one to no request is -EPROTO.
 */
int conn_take(struct conn *c, const uint8_t **pl, size_t *len);

/* Send what waits, as much as the transport takes now. */
int conn_flush(struct conn *c);

/*
 * Send the global request @msg. If it wants a reply, @fn gets it with
 * @arg, which must last until then, until conn_forget(), or until the
 * connection ends. Replies come in the order of the requests (RFC 4254
 * section 4). -ENOBUFS if CONN_REPLIES_MAX await theirs, -EINVAL if
 * @msg is not a global request.
 */
int conn_global_request(struct conn *c, const uint8_t *msg, size_t len,
			conn_reply_fn fn, void *arg);

/*
 * Tell an OpenSSH server that no more sessions will be opened, so that
 * no one else can have one opened: no-more-sessions@openssh.com, section
 * 2.2 of OpenSSH's PROTOCOL. Others are told nothing. Only once the
 * server has answered the open of the last session: during a key
 * exchange an open is held back longer than this is, and one that came
 * after it would end the connection.
 */
int conn_no_more_sessions(struct conn *c);

/* @arg is going: the replies it waits for will only be counted. */
void conn_forget(struct conn *c, void *arg);

/*
 * Keepalives, as OpenSSH sends them for ServerAliveInterval: once an
 * interval has gone with nothing from the server, a keepalive@openssh.com
 * global request that wants a reply. Any message from the server counts
 * as an answer. Past ServerAliveCountMax unanswered, -ETIMEDOUT, with
 * alive_lost set. @timeout_ms is how long to wait before the next call,
 * -1 for ever.
 */
int conn_alive(struct conn *c, int *timeout_ms);

/*
 * Ask @q on the terminal: @done gets the answer from within conn_wait()
 * or loop_run(), which go on serving the connection until then. As
 * prompt_ask(), with -ENXIO if there is no terminal.
 */
int conn_ask(struct conn *c, const struct prompt_question *q,
	     prompt_done_fn done, void *arg);

/*
 * Send what waits, then wait at most @timeout_ms, or for ever if -1,
 * for the server, the answer to a question, or one of the @nextra
 * descriptors at @extra, at most TRANSPORT_WAIT_EXTRA_MAX.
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
