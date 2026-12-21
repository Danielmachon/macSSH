/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_USERAUTH_H
#define MACSSH_CORE_USERAUTH_H

/*
 * The client's side of user authentication (RFC 4252) with
 * ssh-mldsa44-ed25519 keys, over a packet layer whose first key
 * exchange is done. It asks for the ssh-userauth service, tries "none"
 * to learn the methods, then each key the caller gives: first without
 * a signature, and signed once the server would take it. Signatures
 * come from a callback, so that core holds no keys and does no I/O.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/kex.h"
#include "core/packet.h"
#include "crypto/crypto.h"

/* Longer method lists and banners are cut. */
#define USERAUTH_METHODS_MAX	256
#define USERAUTH_BANNER_MAX	4096
/* RFC 4252 section 5: user names are UTF-8; OpenSSH takes up to this. */
#define USERAUTH_USER_MAX	255

/* What userauth_recv() reports, besides errors. */
enum userauth_event {
	USERAUTH_WAIT,		/* for the server */
	USERAUTH_NEXT_KEY,	/* give the next key, or stop */
	USERAUTH_BANNER_SHOWN,	/* banner holds text to show */
	USERAUTH_DONE,		/* logged in */
	USERAUTH_PASS,		/* not ours: the message is the caller's */
};

/* Sign the @len bytes at @data with the key @pub. */
typedef int (*userauth_sign_fn)(void *arg, const uint8_t *pub,
				const uint8_t *data, size_t len,
				uint8_t sig[CRYPTO_SIG_LEN]);

enum userauth_state {
	USERAUTH_IDLE,
	USERAUTH_SERVICE,	/* SERVICE_REQUEST sent */
	USERAUTH_NONE,		/* "none" sent */
	USERAUTH_READY,		/* for a key */
	USERAUTH_QUERY,		/* a key sent without a signature */
	USERAUTH_SIGNED,	/* and with one */
	USERAUTH_OVER,		/* logged in */
};

struct userauth {
	struct packet *p;
	/* For server-sig-algs, which comes in EXT_INFO after the keys. */
	const struct kex *k;
	uint8_t session_id[KEX_HASH_LEN];
	char user[USERAUTH_USER_MAX + 1];
	userauth_sign_fn sign;
	void *sign_arg;
	enum userauth_state state;
	uint8_t pub[CRYPTO_SIG_PUB_LEN];	/* the key being tried */
	/* What the server last said may go on, from USERAUTH_FAILURE. */
	char methods[USERAUTH_METHODS_MAX + 1];
	bool partial;
	char banner[USERAUTH_BANNER_MAX + 1];
	int err;
};

/*
 * Set up for @user, over @p, after the exchange @k, which must outlive
 * @ua. -EINVAL if the user name is too long.
 */
int userauth_setup(struct userauth *ua, struct packet *p,
		   const struct kex *k, const char *user,
		   userauth_sign_fn sign, void *arg);

/* Ask for the service. */
int userauth_start(struct userauth *ua);

/*
 * Try the key @pub, once userauth_recv() has said USERAUTH_NEXT_KEY. If
 * the server takes it but it will not sign, the next key is asked for.
 * -EACCES if the server takes no public keys at all, -ENOTSUP if it
 * sent a server-sig-algs without ssh-mldsa44-ed25519.
 */
int userauth_try(struct userauth *ua, const uint8_t pub[CRYPTO_SIG_PUB_LEN]);

/*
 * Take a received message: an event, or an error that stays. Messages
 * that are not user authentication's are passed, and IGNORE, DEBUG and
 * a second EXT_INFO, which OpenSSH sends before USERAUTH_SUCCESS, are
 * the caller's to take.
 */
int userauth_recv(struct userauth *ua, const uint8_t *pl, size_t len);

#endif
