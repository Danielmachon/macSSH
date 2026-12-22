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

#include "core/packet.h"
#include "core/version.h"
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
	/* The client asked for EXT_INFO: ext-info-c, in the first KEXINIT. */
	bool ext_info;
	/* The server's guessed packet follows, and is wrong: drop it. */
	bool drop_guess;
};

/* Why the server's side of an exchange is refused; 0 if it is not. */
enum kex_refusal {
	KEX_OK,
	KEX_NO_METHOD,		/* no mlkem768x25519-sha256 */
	KEX_NO_HOST_KEY,	/* no ssh-mldsa44-ed25519 */
	KEX_NO_CIPHER_C2S,
	KEX_NO_CIPHER_S2C,
	KEX_NO_COMPRESSION,	/* "none" not offered */
	KEX_NO_STRICT,		/* no strict KEX marker */
	KEX_GUESS,		/* a guess of ours would follow: none can */
	KEX_BAD_HOST_KEY,	/* not an ssh-mldsa44-ed25519 key */
	KEX_BAD_SIGNATURE,	/* the exchange hash's signature */
	KEX_HOST_KEY_REFUSED,	/* by the host key callback */
	KEX_HOST_KEY_CHANGED,	/* in a rekey */
};

/* A short description of @why, for messages. */
const char *kex_refusal_str(enum kex_refusal why);

/*
 * Append our KEXINIT payload to @out, with a fresh cookie, as the
 * client or the @server. @first is true for the first key exchange of
 * the connection, the only one that carries the strict KEX and
 * ext-info markers.
 */
int kex_put_kexinit(struct buf *out, bool first, bool server);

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

/*
 * The server's choice from the client's KEXINIT @ki: the client's first
 * that we also have. The same refusals, with the client's markers.
 */
enum kex_refusal kex_choose_server(const struct kex_init *ki, bool first,
				   struct kex_algs *algs);

/*
 * Parse a host key or signature blob: string "ssh-mldsa44-ed25519" and
 * a string of exactly @want bytes, which *@data is set to. -EBADMSG for
 * anything else.
 */
int kex_parse_blob(const uint8_t *blob, size_t blob_len, size_t want,
		   const uint8_t **data);

/*
 * Append, as a string, the blob of string "ssh-mldsa44-ed25519" and
 * string @data: a host key, a user key or a signature.
 */
int kex_put_blob(struct buf *out, const uint8_t *data, size_t len);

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

/*
 * Either side of the key exchange, over a packet layer and the version
 * exchange, which must be done before the method's messages come.
 * kex_start() sends our first KEXINIT, and the peer's KEXINIT also
 * starts an exchange: the first, or a rekey. Every received message
 * goes to kex_recv(). It answers what belongs to the exchange, and
 * sets the new keys in the packet layer: the send key right after our
 * NEWKEYS, the receive key on the peer's.
 *
 * The client sends KEX_HYBRID_INIT and checks the server's reply. The
 * server answers KEX_HYBRID_INIT with the reply, signed by its host
 * key, and sends EXT_INFO after its first NEWKEYS if the client asked.
 *
 * Messages of the key exchange are sent from within these calls. All
 * that one side sends in an exchange fits in KEX_OUT_ROOM, so the
 * session leaves that much free in the packet layer's output when it
 * sends its own messages, and while kex_busy() it sends none.
 *
 * Any error ends the exchange for good, and every later call returns
 * it. Errors: -EPROTO for a message out of place, -EBADMSG for a
 * malformed one or a bad signature, -EPERM if what the server offers
 * is refused, and those of the packet layer and the crypto API. Where
 * there is a reason to give, kex.why holds it.
 */

/* Room in the packet layer's output for all of one exchange's sends. */
#define KEX_OUT_ROOM		8192

/* Keys are renewed after 2^31 packets or 1 GiB, whichever way. */
#define KEX_REKEY_PACKETS	0x80000000U
#define KEX_REKEY_BYTES		(1024ULL * 1024 * 1024)

/*
 * Asked about the server's host key in the first exchange, once the
 * key has signed the exchange hash: 0 accepts it, and any negative
 * errno refuses it and is returned. In a rekey the key must be the
 * same, and is not asked about again.
 */
typedef int (*kex_host_key_fn)(void *arg, const uint8_t *pub, size_t len);

/*
 * Its other answer: a person is being asked, and kex_host_key_verdict()
 * says what came of it. Until then the exchange stands still, with our
 * NEWKEYS not sent.
 */
#define KEX_HOST_KEY_ASKED	1

enum kex_state {
	KEX_IDLE,	/* none running */
	KEX_INIT,	/* our KEXINIT is sent; the peer's may come */
	KEX_HYBRID,	/* both are in: KEX_HYBRID_INIT, then the reply */
	KEX_VERDICT,	/* the reply is in, and a person asked about its key */
	KEX_NEWKEYS,	/* our NEWKEYS is sent */
};

struct kex {
	struct packet *p;
	const struct version *v;
	bool server;
	/* The client asks about the host key; the server signs with it. */
	kex_host_key_fn host_key;
	void *host_key_arg;
	const struct crypto_sig_key *sign_key;
	enum kex_state state;
	bool got_kexinit;	/* the peer's, in this exchange */
	unsigned int done;	/* exchanges completed */
	struct kex_algs algs;
	struct buf i_c, i_s;	/* both KEXINIT payloads */
	struct crypto_kem *kem;
	uint8_t c_init[CRYPTO_KEM_INIT_LEN];
	/* The peer's keys, set at its NEWKEYS; ours, at our own. */
	struct crypto_aead *recv_aead, *send_aead;
	uint8_t session_id[KEX_HASH_LEN];
	uint8_t host_pub[CRYPTO_SIG_PUB_LEN];
	/*
	 * The client's side of EXT_INFO, RFC 8308: only as the first
	 * message after the first NEWKEYS.
	 */
	bool ext_info_next;
	bool ext_info;		/* one came */
	bool ext_sig_algs;	/* with server-sig-algs */
	bool ext_sig_alg;	/* which lists ssh-mldsa44-ed25519 */
	bool ext_ping;		/* ping@openssh.com */
	enum kex_refusal why;
	/*
	 * The volume either way after which kex_rekey_due() says so:
	 * KEX_REKEY_BYTES, unless the caller sets less.
	 */
	uint64_t rekey_bytes;
	int err;
};

/* What kex_recv() returns for a message that is not the exchange's. */
#define KEX_PASS	1

void kex_setup(struct kex *k, struct packet *p, const struct version *v,
	       kex_host_key_fn host_key, void *arg);

/*
 * The server's side, with the host key @key, which must outlive @k.
 * Marks @p as the server's.
 */
int kex_setup_server(struct kex *k, struct packet *p,
		     const struct version *v,
		     const struct crypto_sig_key *key);
/* Free, and wipe what was secret. */
void kex_free(struct kex *k);

/* Send our first KEXINIT. */
int kex_start(struct kex *k);

/*
 * Take a received message: 0 if it was the exchange's, KEX_PASS if it
 * is the session's to handle, or an error. A message the session
 * handles may not come while the peer is in an exchange.
 */
int kex_recv(struct kex *k, const uint8_t *payload, size_t len);

/*
 * Whether the host key's verdict is awaited. Take no message then: what
 * the server has sent comes after our answer, and any message given to
 * kex_recv() ends the exchange.
 */
bool kex_waiting(const struct kex *k);

/* The verdict: 0 takes the host key, and an error refuses it. */
int kex_host_key_verdict(struct kex *k, int err);

/*
 * A later EXT_INFO, which kex_recv() passes on: the server's before
 * USERAUTH_SUCCESS. It replaces the first (RFC 8308 section 2.4). An
 * error, as for a malformed one, ends the exchange.
 */
int kex_ext_info(struct kex *k, const uint8_t *payload, size_t len);

/* True until our first NEWKEYS, and from our KEXINIT to our NEWKEYS. */
bool kex_busy(const struct kex *k);

/* Whether the keys in use are due for renewal, by packets or volume. */
bool kex_rekey_due(const struct kex *k);

/* Start a rekey: -EBUSY while an exchange runs or before the first. */
int kex_rekey(struct kex *k);

#endif
