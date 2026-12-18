// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <string.h>

#include "core/kex.h"
#include "core/ssh.h"
#include "util/mem.h"

/* Our KEXINIT is a few hundred bytes; the server's may be any packet. */
#define KEX_I_C_MAX	1024
#define KEX_I_S_MAX	PACKET_LEN_MAX

#define EXT_SERVER_SIG_ALGS	"server-sig-algs"
#define EXT_PING		"ping@openssh.com"

void kex_setup(struct kex *k, struct packet *p, const struct version *v,
	       kex_host_key_fn host_key, void *arg)
{
	memset(k, 0, sizeof(*k));
	k->p = p;
	k->v = v;
	k->host_key = host_key;
	k->host_key_arg = arg;
	buf_init(&k->i_c, KEX_I_C_MAX);
	buf_init(&k->i_s, KEX_I_S_MAX);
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
	int err;

	buf_reset(&k->i_c);
	err = kex_put_kexinit(&k->i_c, !k->done);
	if (!err)
		err = packet_send(k->p, k->i_c.data, k->i_c.len);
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
	return !k->done || k->state == KEX_INIT || k->state == KEX_REPLY;
}

bool kex_rekey_due(const struct kex *k)
{
	const struct packet *p = k->p;

	return p->send_seq >= KEX_REKEY_PACKETS ||
	       p->recv_seq >= KEX_REKEY_PACKETS ||
	       p->send_bytes >= KEX_REKEY_BYTES ||
	       p->recv_bytes >= KEX_REKEY_BYTES;
}

/* The server's KEXINIT: answer with ours if need be, then C_INIT. */
static int recv_kexinit(struct kex *k, const uint8_t *payload, size_t len)
{
	struct kex_init ki;
	enum kex_refusal why;
	struct buf b;
	int err;

	/* It stays set until the server's NEWKEYS. */
	if (k->got_kexinit)
		return kex_fail(k, -EPROTO, KEX_OK);
	err = kex_parse_kexinit(payload, len, &ki);
	if (err)
		return kex_fail(k, err, KEX_OK);
	why = kex_choose(&ki, !k->done, &k->algs);
	if (why)
		return kex_fail(k, -EPERM, why);
	err = buf_put_bytes(&k->i_s, payload, len);
	if (err)
		return kex_fail(k, err, KEX_OK);
	k->got_kexinit = true;
	if (k->state == KEX_IDLE) {
		err = send_kexinit(k);
		if (err)
			return err;
	}

	err = crypto_kem_client_new(&k->kem, k->c_init, sizeof(k->c_init));
	if (err)
		return kex_fail(k, err, KEX_OK);
	buf_init(&b, 1 + 4 + CRYPTO_KEM_INIT_LEN);
	err = buf_put_u8(&b, SSH_MSG_KEX_HYBRID_INIT);
	if (!err)
		err = buf_put_string(&b, k->c_init, sizeof(k->c_init));
	if (!err)
		err = packet_send(k->p, b.data, b.len);
	buf_free(&b);
	if (err)
		return kex_fail(k, err, KEX_OK);
	k->state = KEX_REPLY;

	return 0;
}

/* A blob of string "ssh-mldsa44-ed25519" and a string of @want bytes. */
static int parse_blob(const uint8_t *blob, size_t blob_len, size_t want,
		      const uint8_t **data)
{
	const uint8_t *name;
	size_t name_len, len;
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
	struct rd r;
	uint8_t type;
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
	err = parse_blob(rp->k_s, rp->k_s_len, CRYPTO_SIG_PUB_LEN, &rp->pub);
	if (err) {
		*why = KEX_BAD_HOST_KEY;
		return err;
	}
	err = parse_blob(sig_blob, sig_blob_len, CRYPTO_SIG_LEN, &rp->sig);
	if (err)
		*why = KEX_BAD_SIGNATURE;

	return err;
}

/* Both directions' ciphers from K and H. */
static int new_keys(struct kex *k, const uint8_t *key, const uint8_t *h,
		    struct crypto_aead **send)
{
	int err;

	err = kex_new_aead(send, k->algs.cipher_c2s, true, key,
			   CRYPTO_KEM_K_LEN, h, k->session_id);
	if (!err)
		err = kex_new_aead(&k->recv_aead, k->algs.cipher_s2c, false,
				   key, CRYPTO_KEM_K_LEN, h, k->session_id);
	if (err) {
		crypto_aead_free(*send);
		*send = NULL;
	}

	return err;
}

/*
 * The server's reply: derive K, check that the host key signed H, ask
 * about the key, then send NEWKEYS and switch to the new send key.
 */
static int recv_reply(struct kex *k, const uint8_t *payload, size_t len)
{
	static const uint8_t newkeys = SSH_MSG_NEWKEYS;
	enum kex_refusal why = KEX_OK;
	uint8_t key[CRYPTO_KEM_K_LEN], h[KEX_HASH_LEN];
	struct crypto_aead *send = NULL;
	struct kex_hash_input in;
	struct kex_reply rp;
	int err;

	if (k->state != KEX_REPLY)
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
		err = k->host_key(k->host_key_arg, rp.pub, CRYPTO_SIG_PUB_LEN);
		if (err) {
			why = KEX_HOST_KEY_REFUSED;
			goto out;
		}
		memcpy(k->host_pub, rp.pub, CRYPTO_SIG_PUB_LEN);
		memcpy(k->session_id, h, sizeof(h));
	} else if (memcmp(k->host_pub, rp.pub, CRYPTO_SIG_PUB_LEN)) {
		err = -EPERM;
		why = KEX_HOST_KEY_CHANGED;
		goto out;
	}

	err = new_keys(k, key, h, &send);
	if (!err)
		err = packet_send(k->p, &newkeys, 1);
	if (err)
		goto out;
	packet_set_send_key(k->p, send);
	send = NULL;
	k->state = KEX_NEWKEYS;
out:
	crypto_aead_free(send);
	mem_wipe(key, sizeof(key));
	mem_wipe(h, sizeof(h));

	return err ? kex_fail(k, err, why) : 0;
}

static int recv_newkeys(struct kex *k)
{
	if (k->state != KEX_NEWKEYS)
		return kex_fail(k, -EPROTO, KEX_OK);
	packet_set_recv_key(k->p, k->recv_aead);
	k->recv_aead = NULL;
	/* We asked for it in the first KEXINIT only. */
	k->ext_info_next = !k->done;
	k->done++;
	kex_reset(k);

	return 0;
}

/* RFC 8308 section 2.3: keep the extensions we use, skip the rest. */
static int recv_ext_info(struct kex *k, const uint8_t *payload, size_t len)
{
	const uint8_t *name, *value;
	size_t name_len, value_len;
	uint32_t n = 0;
	uint8_t type;
	struct rd r;
	int err;

	rd_init(&r, payload, len);
	err = rd_u8(&r, &type);
	if (!err)
		err = rd_u32(&r, &n);
	for (uint32_t i = 0; i < n && !err; i++) {
		err = rd_string(&r, &name, &name_len);
		if (!err)
			err = rd_string(&r, &value, &value_len);
		if (err)
			break;
		if (name_len == strlen(EXT_SERVER_SIG_ALGS) &&
		    !memcmp(name, EXT_SERVER_SIG_ALGS, name_len))
			k->ext_sig_alg = name_list_has(value, value_len,
						       KEX_HOST_KEY_ALG);
		else if (name_len == strlen(EXT_PING) &&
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
	k->ext_info_next = false;
	type = payload[0];
	switch (type) {
	case SSH_MSG_KEXINIT:
		return recv_kexinit(k, payload, len);
	case SSH_MSG_KEX_HYBRID_REPLY:
		return recv_reply(k, payload, len);
	case SSH_MSG_NEWKEYS:
		return recv_newkeys(k);
	case SSH_MSG_EXT_INFO:
		/* A later one, before USERAUTH_SUCCESS, is the session's. */
		if (ext_info_next)
			return recv_ext_info(k, payload, len);
		break;
	}
	/* Other key exchange messages are never the server's to send. */
	if (type >= SSH_MSG_KEXINIT && type < SSH_MSG_USERAUTH_REQUEST)
		return kex_fail(k, -EPROTO, KEX_OK);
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
