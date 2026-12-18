/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CORE_KEX_H
#define MACSSH_CORE_KEX_H

/*
 * The key exchange, RFC 4253 section 7, with the one method and host
 * key type macSSH takes: mlkem768x25519-sha256 (RFC 10042) and
 * ssh-mldsa44-ed25519 (draft-ietf-sshm-composite-sigs). Strict KEX is
 * required of the server.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "crypto/crypto.h"
#include "util/buf.h"

#define KEX_METHOD		"mlkem768x25519-sha256"
#define KEX_HOST_KEY_ALG	"ssh-mldsa44-ed25519"
#define KEX_AES256_GCM		"aes256-gcm@openssh.com"
#define KEX_CHACHA20		"chacha20-poly1305@openssh.com"

/* The ten name-lists of a KEXINIT, in their order on the wire. */
enum kex_list {
	KEX_LIST_KEX,
	KEX_LIST_HOST_KEY,
	KEX_LIST_CIPHER_C2S,
	KEX_LIST_CIPHER_S2C,
	KEX_LIST_MAC_C2S,
	KEX_LIST_MAC_S2C,
	KEX_LIST_COMP_C2S,
	KEX_LIST_COMP_S2C,
	KEX_LIST_LANG_C2S,
	KEX_LIST_LANG_S2C,
	KEX_LISTS,
};

/* A KEXINIT as parsed. The lists point into the payload. */
struct kex_init {
	const uint8_t *cookie;
	const uint8_t *list[KEX_LISTS];
	size_t list_len[KEX_LISTS];
	bool first_kex_packet_follows;
};

/* What was agreed. */
struct kex_algs {
	enum crypto_aead_alg cipher_c2s, cipher_s2c;
};

/* Why a server's KEXINIT is refused; 0 if it is not. */
enum kex_refusal {
	KEX_OK,
	KEX_NO_METHOD,		/* no mlkem768x25519-sha256 */
	KEX_NO_HOST_KEY,	/* no ssh-mldsa44-ed25519 */
	KEX_NO_CIPHER_C2S,
	KEX_NO_CIPHER_S2C,
	KEX_NO_COMPRESSION,	/* "none" not offered */
	KEX_NO_STRICT,		/* no strict KEX marker */
	KEX_GUESS,		/* a guessed packet would follow */
};

/* A short description of @why, for messages. */
const char *kex_refusal_str(enum kex_refusal why);

/*
 * Append our KEXINIT payload to @out, with a fresh cookie. @first is
 * true for the first key exchange of the connection, the only one that
 * carries the strict KEX and ext-info-c markers.
 */
int kex_put_kexinit(struct buf *out, bool first);

/*
 * Parse a KEXINIT payload, message number included: -EBADMSG if it is
 * malformed or another message. @ki points into @payload.
 */
int kex_parse_kexinit(const uint8_t *payload, size_t len,
		      struct kex_init *ki);

/*
 * Agree on algorithms with the server's KEXINIT @ki, choosing as RFC
 * 4253 section 7.1 does: the first of ours that the server also has.
 * Strict KEX is checked only in the @first exchange.
 */
enum kex_refusal kex_choose(const struct kex_init *ki, bool first,
			    struct kex_algs *algs);

/* The exchange hash H and the session ID are SHA-256 digests. */
#define KEX_HASH_LEN	CRYPTO_SHA256_LEN

/* What goes into H, RFC 10042 section 2.5. Each is hashed as a string. */
struct kex_hash_input {
	const char *v_c, *v_s;		/* identification lines, no CR LF */
	const uint8_t *i_c, *i_s;	/* KEXINIT payloads */
	const uint8_t *k_s;		/* the server's host key blob */
	const uint8_t *c_init, *s_reply;
	const uint8_t *k;		/* the shared secret */
	size_t i_c_len, i_s_len, k_s_len, c_init_len, s_reply_len, k_len;
};

int kex_exchange_hash(const struct kex_hash_input *in, uint8_t *h,
		      size_t len);

/*
 * Derive @len bytes of key material for @letter, 'A' to 'F', as RFC
 * 4253 section 7.2 does, with K as a string (RFC 10042), from the
 * shared secret @k, the exchange hash @h and the @session_id, which is
 * the first exchange's H.
 */
int kex_derive(const uint8_t *k, size_t k_len, const uint8_t *h,
	       const uint8_t *session_id, char letter, uint8_t *out,
	       size_t len);

/* A cipher of @alg for one direction, with its key and IV derived. */
int kex_new_aead(struct crypto_aead **a, enum crypto_aead_alg alg, bool c2s,
		 const uint8_t *k, size_t k_len, const uint8_t *h,
		 const uint8_t *session_id);

#endif
