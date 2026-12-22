// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "core/kex.h"
#include "core/ssh.h"
#include "util/mem.h"

/* Our KEXINIT is a few hundred bytes; the peer's may be any packet. */
#define KEX_OWN_MAX	1024
#define KEX_PEER_MAX	PACKET_LEN_MAX

#define EXT_SERVER_SIG_ALGS	"server-sig-algs"
#define EXT_PING		"ping@openssh.com"

/* A blob of string "ssh-mldsa44-ed25519" and string @n bytes. */
#define KEX_BLOB_LEN(n)	(4 + sizeof(KEX_HOST_KEY_ALG) - 1 + 4 + (n))

/* The server's reply: string K_S, string S_REPLY, string signature. */
#define KEX_REPLY_LEN	(1 + 4 + KEX_BLOB_LEN(CRYPTO_SIG_PUB_LEN) + \
			 4 + CRYPTO_KEM_REPLY_LEN + \
			 4 + KEX_BLOB_LEN(CRYPTO_SIG_LEN))

/* Our EXT_INFO, and what a packet adds at most: length, padding, tag. */
#define KEX_EXT_INFO_MAX	64
#define KEX_PACKET_EXTRA	(4 + 1 + 255 + CRYPTO_AEAD_TAG_LEN)

/*
 * The most one side sends in an exchange: the server's KEXINIT, reply,
 * NEWKEYS and EXT_INFO. The client's KEXINIT, C_INIT and NEWKEYS are
 * less.
 */
_Static_assert(KEX_OWN_MAX + KEX_REPLY_LEN + 1 + KEX_EXT_INFO_MAX +
	       4 * KEX_PACKET_EXTRA <= KEX_OUT_ROOM,
	       "KEX_OUT_ROOM is too small for the server's messages");

void kex_setup(struct kex *k, struct packet *p, const struct version *v,
	       kex_host_key_fn host_key, void *arg)
{
	memset(k, 0, sizeof(*k));
	k->p = p;
	k->v = v;
	k->host_key = host_key;
	k->host_key_arg = arg;
	k->rekey_bytes = KEX_REKEY_BYTES;
	buf_init(&k->i_c, KEX_OWN_MAX);
	buf_init(&k->i_s, KEX_PEER_MAX);
}

int kex_setup_server(struct kex *k, struct packet *p,
		     const struct version *v,
		     const struct crypto_sig_key *key)
{
	memset(k, 0, sizeof(*k));
	k->p = p;
	k->v = v;
	k->server = true;
	k->sign_key = key;
	k->rekey_bytes = KEX_REKEY_BYTES;
	p->server = true;
	buf_init(&k->i_c, KEX_PEER_MAX);
	buf_init(&k->i_s, KEX_OWN_MAX);

	return crypto_sig_key_public(key, k->host_pub, sizeof(k->host_pub));
}

static struct buf *own_kexinit(struct kex *k)
{
	return k->server ? &k->i_s : &k->i_c;
}

static struct buf *peer_kexinit(struct kex *k)
{
	return k->server ? &k->i_c : &k->i_s;
}

/* Drop what one exchange needed. */
static void kex_reset(struct kex *k)
{
	buf_reset(&k->i_c);
	buf_reset(&k->i_s);
	crypto_kem_free(k->kem);
	k->kem = NULL;
	mem_wipe(k->c_init, sizeof(k->c_init));
	crypto_aead_free(k->recv_aead);
	k->recv_aead = NULL;
	crypto_aead_free(k->send_aead);
	k->send_aead = NULL;
	k->got_kexinit = false;
	k->state = KEX_IDLE;
}

void kex_free(struct kex *k)
{
	kex_reset(k);
	buf_free(&k->i_c);
	buf_free(&k->i_s);
	mem_wipe(k->session_id, sizeof(k->session_id));
}

static int kex_fail(struct kex *k, int err, enum kex_refusal why)
{
	k->err = err;
	k->why = why;
	kex_reset(k);

	return err;
}

static int send_kexinit(struct kex *k)
{
	struct buf *own = own_kexinit(k);
	int err;

	buf_reset(own);
	err = kex_put_kexinit(own, !k->done, k->server);
	if (!err)
		err = packet_send(k->p, own->data, own->len);

	if (err)
		return kex_fail(k, err, KEX_OK);

	k->state = KEX_INIT;

	return 0;
}

int kex_start(struct kex *k)
{
	if (k->err)
		return k->err;

	if (k->done || k->state != KEX_IDLE)
		return -EBUSY;

	return send_kexinit(k);
}

int kex_rekey(struct kex *k)
{
	if (k->err)
		return k->err;

	if (!k->done || k->state != KEX_IDLE)
		return -EBUSY;

	return send_kexinit(k);
}

bool kex_busy(const struct kex *k)
{
	return !k->done || k->state == KEX_INIT || k->state == KEX_HYBRID;
}

bool kex_rekey_due(const struct kex *k)
{
	const struct packet *p = k->p;

	return p->send_seq >= KEX_REKEY_PACKETS ||
	       p->recv_seq >= KEX_REKEY_PACKETS ||
	       p->send_bytes >= k->rekey_bytes ||
	       p->recv_bytes >= k->rekey_bytes;
}

/*
 * The peer's KEXINIT: answer with ours if need be. The client then
 * sends C_INIT; the server waits for it.
 */
static int recv_kexinit(struct kex *k, const uint8_t *payload, size_t len)
{
	enum kex_refusal why;
	struct kex_init ki;
	struct buf b;
	int err;

	/* It stays set until the peer's NEWKEYS. */
	if (k->got_kexinit)
		return kex_fail(k, -EPROTO, KEX_OK);

	err = kex_parse_kexinit(payload, len, &ki);
	if (err)
		return kex_fail(k, err, KEX_OK);

	if (k->server)
		why = kex_choose_server(&ki, !k->done, &k->algs);
	else
		why = kex_choose(&ki, !k->done, &k->algs);

	if (why)
		return kex_fail(k, -EPERM, why);

	if (k->algs.drop_guess)
		packet_drop_guess(k->p);

	err = buf_put_bytes(peer_kexinit(k), payload, len);
	if (err)
		return kex_fail(k, err, KEX_OK);

	k->got_kexinit = true;

	if (k->state == KEX_IDLE) {
		err = send_kexinit(k);
		if (err)
			return err;
	}

	if (k->server) {
		k->state = KEX_HYBRID;
		return 0;
	}

	err = crypto_kem_client_new(&k->kem, k->c_init, sizeof(k->c_init));
	if (err)
		return kex_fail(k, err, KEX_OK);

	buf_init(&b, 1 + BUF_U32_LEN + CRYPTO_KEM_INIT_LEN);
	err = buf_put_u8(&b, SSH_MSG_KEX_HYBRID_INIT);
	if (!err)
		err = buf_put_string(&b, k->c_init, sizeof(k->c_init));

	if (!err)
		err = packet_send(k->p, b.data, b.len);

	buf_free(&b);

	if (err)
		return kex_fail(k, err, KEX_OK);

	k->state = KEX_HYBRID;

	return 0;
}

int kex_parse_blob(const uint8_t *blob, size_t blob_len, size_t want,
		   const uint8_t **data)
{
	size_t name_len, len;
	const uint8_t *name;
	struct rd r;
	int err;

	rd_init(&r, blob, blob_len);
	err = rd_string(&r, &name, &name_len);
	if (!err && (name_len != strlen(KEX_HOST_KEY_ALG) ||
		     memcmp(name, KEX_HOST_KEY_ALG, name_len)))
		err = -EBADMSG;

	if (!err)
		err = rd_string(&r, data, &len);

	if (!err && len != want)
		err = -EBADMSG;

	if (!err)
		err = rd_end(&r);

	return err;
}

/* What KEX_HYBRID_REPLY carries. */
struct kex_reply {
	const uint8_t *k_s, *pub, *s_reply, *sig;
	size_t k_s_len, s_reply_len;
};

static int parse_reply(const uint8_t *payload, size_t len,
		       struct kex_reply *rp, enum kex_refusal *why)
{
	const uint8_t *sig_blob;
	size_t sig_blob_len;
	uint8_t type;
	struct rd r;
	int err;

	rd_init(&r, payload, len);
	err = rd_u8(&r, &type);
	if (!err)
		err = rd_string(&r, &rp->k_s, &rp->k_s_len);

	if (!err)
		err = rd_string(&r, &rp->s_reply, &rp->s_reply_len);

	if (!err)
		err = rd_string(&r, &sig_blob, &sig_blob_len);

	if (!err)
		err = rd_end(&r);

	if (err)
		return err;

	err = kex_parse_blob(rp->k_s, rp->k_s_len, CRYPTO_SIG_PUB_LEN,
			     &rp->pub);
	if (err) {
		*why = KEX_BAD_HOST_KEY;
		return err;
	}

	err = kex_parse_blob(sig_blob, sig_blob_len, CRYPTO_SIG_LEN, &rp->sig);
	if (err)
		*why = KEX_BAD_SIGNATURE;

	return err;
}

/* Both directions' ciphers from K and H. */
static int new_keys(struct kex *k, const uint8_t *key, const uint8_t *h,
		    struct crypto_aead **send)
{
	enum crypto_aead_alg send_alg = k->algs.cipher_c2s;
	enum crypto_aead_alg recv_alg = k->algs.cipher_s2c;
	int err;

	if (k->server) {
		send_alg = k->algs.cipher_s2c;
		recv_alg = k->algs.cipher_c2s;
	}

	err = kex_new_aead(send, send_alg, !k->server, key, CRYPTO_KEM_K_LEN,
			   h, k->session_id);
	if (!err)
		err = kex_new_aead(&k->recv_aead, recv_alg, k->server, key,
				   CRYPTO_KEM_K_LEN, h, k->session_id);

	if (err) {
		crypto_aead_free(*send);
		*send = NULL;
	}

	return err;
}

/* The host key is taken: NEWKEYS, and our new key from there on. */
static int send_newkeys(struct kex *k)
{
	static const uint8_t newkeys = SSH_MSG_NEWKEYS;
	struct crypto_aead *send = k->send_aead;
	int err;

	err = packet_send(k->p, &newkeys, 1);
	if (err)
		return err;

	/* The packet layer has it now, and frees it. */
	k->send_aead = NULL;
	err = packet_set_send_key(k->p, send);
	if (!err)
		k->state = KEX_NEWKEYS;

	return err;
}

/*
 * The client's side of the server's reply: derive K, check that the
 * host key signed H, make the new keys, and ask about the host key;
 * once it is taken, now or later, NEWKEYS goes.
 */
static int recv_reply(struct kex *k, const uint8_t *payload, size_t len)
{
	uint8_t key[CRYPTO_KEM_K_LEN], h[KEX_HASH_LEN];
	enum kex_refusal why = KEX_OK;
	struct kex_hash_input in;
	struct kex_reply rp;
	int err;

	if (k->server || k->state != KEX_HYBRID)
		return kex_fail(k, -EPROTO, KEX_OK);

	if (!k->v->done)
		return kex_fail(k, -EINVAL, KEX_OK);

	err = parse_reply(payload, len, &rp, &why);
	if (err)
		return kex_fail(k, err, why);

	err = crypto_kem_client_finish(k->kem, rp.s_reply, rp.s_reply_len,
				       key, sizeof(key));
	crypto_kem_free(k->kem);
	k->kem = NULL;

	if (err)
		return kex_fail(k, err, KEX_OK);

	in = (struct kex_hash_input){
		.v_c = k->v->local, .v_s = k->v->peer,
		.i_c = k->i_c.data, .i_c_len = k->i_c.len,
		.i_s = k->i_s.data, .i_s_len = k->i_s.len,
		.k_s = rp.k_s, .k_s_len = rp.k_s_len,
		.c_init = k->c_init, .c_init_len = sizeof(k->c_init),
		.s_reply = rp.s_reply, .s_reply_len = rp.s_reply_len,
		.k = key, .k_len = sizeof(key),
	};
	err = kex_exchange_hash(&in, h, sizeof(h));
	if (err)
		goto out;

	err = crypto_sig_verify(rp.pub, CRYPTO_SIG_PUB_LEN, h, sizeof(h),
				rp.sig, CRYPTO_SIG_LEN);
	if (err) {
		why = KEX_BAD_SIGNATURE;
		goto out;
	}

	if (!k->done) {
		memcpy(k->session_id, h, sizeof(h));
		err = k->host_key(k->host_key_arg, rp.pub, CRYPTO_SIG_PUB_LEN);
		if (err == KEX_HOST_KEY_ASKED) {
			k->state = KEX_VERDICT;
		} else if (err) {
			why = KEX_HOST_KEY_REFUSED;
			goto out;
		}

		memcpy(k->host_pub, rp.pub, CRYPTO_SIG_PUB_LEN);
	} else if (memcmp(k->host_pub, rp.pub, CRYPTO_SIG_PUB_LEN)) {
		err = -EPERM;
		why = KEX_HOST_KEY_CHANGED;
		goto out;
	}

	/* Made now, so that K need not be kept for the verdict. */
	err = new_keys(k, key, h, &k->send_aead);
	if (!err && k->state != KEX_VERDICT)
		err = send_newkeys(k);

out:
	mem_wipe(key, sizeof(key));
	mem_wipe(h, sizeof(h));

	return err ? kex_fail(k, err, why) : 0;
}

bool kex_waiting(const struct kex *k)
{
	return k->state == KEX_VERDICT;
}

int kex_host_key_verdict(struct kex *k, int err)
{
	if (k->err)
		return k->err;

	if (!kex_waiting(k))
		return -EINVAL;

	if (err)
		return kex_fail(k, err, KEX_HOST_KEY_REFUSED);

	err = send_newkeys(k);

	return err ? kex_fail(k, err, KEX_OK) : 0;
}

int kex_put_blob(struct buf *out, const uint8_t *data, size_t len)
{
	size_t start = out->len;
	int err;

	err = buf_put_u32(out, 0);
	if (!err)
		err = buf_put_cstring(out, KEX_HOST_KEY_ALG);

	if (!err)
		err = buf_put_string(out, data, len);

	if (!err)
		err = buf_set_u32(out, start, out->len - start - BUF_U32_LEN);

	return err;
}

/* RFC 8308 section 3.1: the one signature algorithm we take. */
static int send_ext_info(struct kex *k)
{
	struct buf b;
	int err;

	buf_init(&b, KEX_EXT_INFO_MAX);
	err = buf_put_u8(&b, SSH_MSG_EXT_INFO);
	if (!err)
		err = buf_put_u32(&b, 1);

	if (!err)
		err = buf_put_cstring(&b, EXT_SERVER_SIG_ALGS);

	if (!err)
		err = buf_put_cstring(&b, KEX_HOST_KEY_ALG);

	if (!err)
		err = packet_send(k->p, b.data, b.len);

	buf_free(&b);

	return err;
}

/*
 * The client's C_INIT: encapsulate, sign H, and send the reply and
 * NEWKEYS, then EXT_INFO under the new keys if it was asked for.
 */
static int recv_init(struct kex *k, const uint8_t *payload, size_t len)
{
	uint8_t s_reply[CRYPTO_KEM_REPLY_LEN], sig[CRYPTO_SIG_LEN];
	static const uint8_t newkeys = SSH_MSG_NEWKEYS;
	uint8_t key[CRYPTO_KEM_K_LEN], h[KEX_HASH_LEN];
	struct crypto_aead *send = NULL;
	struct kex_hash_input in;
	const uint8_t *c_init;
	size_t c_init_len;
	struct buf b;
	uint8_t type;
	struct rd r;
	int err;

	if (k->state != KEX_HYBRID)
		return kex_fail(k, -EPROTO, KEX_OK);

	if (!k->v->done)
		return kex_fail(k, -EINVAL, KEX_OK);

	rd_init(&r, payload, len);
	err = rd_u8(&r, &type);
	if (!err)
		err = rd_string(&r, &c_init, &c_init_len);

	if (!err)
		err = rd_end(&r);

	if (!err)
		err = crypto_kem_server(c_init, c_init_len, s_reply,
					sizeof(s_reply), key, sizeof(key));

	if (err)
		return kex_fail(k, err, KEX_OK);

	buf_init(&b, KEX_REPLY_LEN);
	err = buf_put_u8(&b, SSH_MSG_KEX_HYBRID_REPLY);
	if (!err)
		err = kex_put_blob(&b, k->host_pub, sizeof(k->host_pub));

	if (err)
		goto out;

	in = (struct kex_hash_input){
		.v_c = k->v->peer, .v_s = k->v->local,
		.i_c = k->i_c.data, .i_c_len = k->i_c.len,
		.i_s = k->i_s.data, .i_s_len = k->i_s.len,
		/* The blob just put, without its length. */
		.k_s = b.data + 1 + BUF_U32_LEN,
		.k_s_len = b.len - 1 - BUF_U32_LEN,
		.c_init = c_init, .c_init_len = c_init_len,
		.s_reply = s_reply, .s_reply_len = sizeof(s_reply),
		.k = key, .k_len = sizeof(key),
	};
	err = kex_exchange_hash(&in, h, sizeof(h));
	if (!err)
		err = crypto_sig_sign(k->sign_key, h, sizeof(h), sig,
				      sizeof(sig));

	if (!err)
		err = buf_put_string(&b, s_reply, sizeof(s_reply));

	if (!err)
		err = kex_put_blob(&b, sig, sizeof(sig));

	if (err)
		goto out;

	if (!k->done)
		memcpy(k->session_id, h, sizeof(h));

	err = new_keys(k, key, h, &send);
	if (!err)
		err = packet_send(k->p, b.data, b.len);

	if (!err)
		err = packet_send(k->p, &newkeys, 1);

	if (err)
		goto out;

	err = packet_set_send_key(k->p, send);
	send = NULL;

	/* Set only in the first exchange. */
	if (!err && k->algs.ext_info)
		err = send_ext_info(k);

	k->state = KEX_NEWKEYS;

out:
	buf_free(&b);
	crypto_aead_free(send);
	mem_wipe(key, sizeof(key));
	mem_wipe(h, sizeof(h));

	return err ? kex_fail(k, err, KEX_OK) : 0;
}

static int recv_newkeys(struct kex *k)
{
	if (k->state != KEX_NEWKEYS)
		return kex_fail(k, -EPROTO, KEX_OK);

	packet_set_recv_key(k->p, k->recv_aead);
	k->recv_aead = NULL;

	/* The client asked for it in the first KEXINIT only. */
	k->ext_info_next = !k->server && !k->done;
	k->done++;
	kex_reset(k);

	return 0;
}

/* RFC 8308 section 2.3: keep the extensions we use, skip the rest. */
int kex_ext_info(struct kex *k, const uint8_t *payload, size_t len)
{
	const uint8_t *name, *value;
	size_t name_len, value_len;
	uint32_t n = 0;
	uint8_t type;
	struct rd r;
	int err;

	if (k->err)
		return k->err;

	/* A second one replaces the first. */
	k->ext_sig_algs = false;
	k->ext_sig_alg = false;
	k->ext_ping = false;
	rd_init(&r, payload, len);
	err = rd_u8(&r, &type);
	if (!err && type != SSH_MSG_EXT_INFO)
		err = -EINVAL;

	if (!err)
		err = rd_u32(&r, &n);

	for (uint32_t i = 0; i < n && !err; i++) {
		err = rd_string(&r, &name, &name_len);
		if (!err)
			err = rd_string(&r, &value, &value_len);

		if (err)
			break;

		if (name_len == strlen(EXT_SERVER_SIG_ALGS) &&
		    !memcmp(name, EXT_SERVER_SIG_ALGS, name_len)) {
			k->ext_sig_algs = true;
			k->ext_sig_alg = name_list_has(value, value_len,
						       KEX_HOST_KEY_ALG);
		} else if (name_len == strlen(EXT_PING) &&
			 !memcmp(name, EXT_PING, name_len))
			k->ext_ping = value_len == 1 && value[0] == '0';
	}

	if (!err)
		err = rd_end(&r);

	if (err)
		return kex_fail(k, err, KEX_OK);

	k->ext_info = true;

	return 0;
}

int kex_recv(struct kex *k, const uint8_t *payload, size_t len)
{
	bool ext_info_next = k->ext_info_next;
	uint8_t type;

	if (k->err)
		return k->err;

	if (!len)
		return kex_fail(k, -EBADMSG, KEX_OK);

	/* Nothing goes past the question about the host key. */
	if (kex_waiting(k))
		return kex_fail(k, -EPROTO, KEX_OK);

	k->ext_info_next = false;
	type = payload[0];
	switch (type) {
	case SSH_MSG_KEXINIT:
		return recv_kexinit(k, payload, len);
	case SSH_MSG_KEX_HYBRID_INIT:
		if (k->server)
			return recv_init(k, payload, len);
		break;
	case SSH_MSG_KEX_HYBRID_REPLY:
		return recv_reply(k, payload, len);
	case SSH_MSG_NEWKEYS:
		return recv_newkeys(k);
	case SSH_MSG_EXT_INFO:
		/*
		 * A later one, before USERAUTH_SUCCESS, is the session's, as
		 * is the client's on the server.
		 */
		if (ext_info_next)
			return kex_ext_info(k, payload, len);
		break;
	}

	/*
	 * Other numbers of the exchange: never in the first, which strict
	 * KEX keeps to its messages, nor the method's that is not the
	 * peer's to send. Later the others are unrecognized: the caller
	 * answers them with UNIMPLEMENTED (RFC 4253 sections 7.1, 11.4).
	 */
	if (type >= SSH_MSG_KEXINIT && type < SSH_MSG_USERAUTH_REQUEST) {
		if (!k->done || type == SSH_MSG_KEX_HYBRID_INIT)
			return kex_fail(k, -EPROTO, KEX_OK);

		return KEX_PASS;
	}

	/*
	 * Between its KEXINIT and NEWKEYS, only generic transport messages
	 * (RFC 4253 section 7.1).
	 */
	if (k->got_kexinit && (type >= SSH_MSG_USERAUTH_REQUEST ||
			       type == SSH_MSG_SERVICE_REQUEST ||
			       type == SSH_MSG_SERVICE_ACCEPT))
		return kex_fail(k, -EPROTO, KEX_OK);

	return KEX_PASS;
}
