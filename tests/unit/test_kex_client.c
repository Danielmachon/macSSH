// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The client key exchange against a server in the same process, made
 * of the server halves of the crypto API, with faults on request.
 */

#define _GNU_SOURCE	/* memmem */

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "core/kex.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "crypto/crypto.h"
#include "util/mem.h"

#define CIPHERS		"chacha20-poly1305@openssh.com," \
			"aes256-gcm@openssh.com"
#define MACS		"hmac-sha2-256-etm@openssh.com"

static const char *const lists_openssh[KEX_LISTS] = {
	[KEX_LIST_KEX] = "mlkem768x25519-sha256,curve25519-sha256,"
			 "ext-info-s,kex-strict-s-v00@openssh.com",
	[KEX_LIST_HOST_KEY] = "ssh-mldsa44-ed25519,ssh-ed25519",
	[KEX_LIST_CIPHER_C2S] = CIPHERS,
	[KEX_LIST_CIPHER_S2C] = CIPHERS,
	[KEX_LIST_MAC_C2S] = MACS,
	[KEX_LIST_MAC_S2C] = MACS,
	[KEX_LIST_COMP_C2S] = "none,zlib@openssh.com",
	[KEX_LIST_COMP_S2C] = "none,zlib@openssh.com",
	[KEX_LIST_LANG_C2S] = "",
	[KEX_LIST_LANG_S2C] = "",
};

/* What the server gets wrong in its reply. */
enum fault {
	F_NONE,
	F_SIG_FLIP,		/* a bit of the signature */
	F_SIG_OTHER_KEY,	/* signed by another key than K_S */
	F_SIG_OTHER_HASH,	/* over something else than H */
	F_SIG_NAME,
	F_SIG_SHORT,
	F_SIG_TRAILING,		/* a byte after the signature in its blob */
	F_KEY_NAME,
	F_KEY_SHORT,
	F_KEY_LONG,
	F_KEY_TRAILING,
	F_REPLY_SHORT,		/* S_REPLY a byte short */
	F_REPLY_X25519,		/* an all-zero X25519 key in S_REPLY */
	F_TRAILING,		/* a byte after the last string */
};

struct server {
	struct packet p;
	struct crypto_sig_key *key, *other;
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	const char *const *lists;
	enum fault fault;
	bool ext_info;		/* send EXT_INFO after the first NEWKEYS */
	bool guess;		/* a guessed packet after KEXINIT */
	bool kexinit_sent;
	struct buf i_c, i_s;
	struct kex_algs algs;
	uint8_t h[KEX_HASH_LEN], sid[KEX_HASH_LEN];
	unsigned int done;
	struct crypto_aead *recv_next;
	unsigned int got[256];
	int err;
};

struct conn {
	struct version v;
	struct packet p;
	struct kex k;
	struct server s;
	unsigned int host_key_calls;
	int host_key_ret;
	unsigned int passed[256];
};

static int host_key_cb(void *arg, const uint8_t *pub, size_t len)
{
	struct conn *c = arg;

	c->host_key_calls++;
	CHECK_EQ(len, CRYPTO_SIG_PUB_LEN);
	CHECK_MEM(pub, c->s.pub, CRYPTO_SIG_PUB_LEN);

	return c->host_key_ret;
}

static struct crypto_sig_key *key_a, *key_b;
static uint8_t pub_a[CRYPTO_SIG_PUB_LEN];

static void conn_init(struct conn *c, const char *const *lists)
{
	memset(c, 0, sizeof(*c));
	version_init(&c->v);
	snprintf(c->v.peer, sizeof(c->v.peer), "SSH-2.0-OpenSSH_10.6");
	c->v.done = true;
	packet_init(&c->p);
	kex_setup(&c->k, &c->p, &c->v, host_key_cb, c);

	packet_init(&c->s.p);
	c->s.p.recv_kex_done = true;
	c->s.p.send_kex_done = true;
	c->s.key = key_a;
	c->s.other = key_b;
	memcpy(c->s.pub, pub_a, sizeof(pub_a));
	c->s.lists = lists ? lists : lists_openssh;
	c->s.ext_info = true;
	buf_init(&c->s.i_c, PACKET_LEN_MAX);
	buf_init(&c->s.i_s, PACKET_LEN_MAX);
}

static void conn_free(struct conn *c)
{
	kex_free(&c->k);
	packet_free(&c->p);
	packet_free(&c->s.p);
	crypto_aead_free(c->s.recv_next);
	buf_free(&c->s.i_c);
	buf_free(&c->s.i_s);
}

static void srv_send(struct server *s, const uint8_t *payload, size_t len)
{
	int err = packet_send(&s->p, payload, len);

	CHECK_EQ(err, 0);

	if (err && !s->err)
		s->err = err;
}

static void srv_send_buf(struct server *s, struct buf *b)
{
	srv_send(s, b->data, b->len);
	buf_free(b);
}

static void srv_kexinit(struct server *s)
{
	struct buf b;

	buf_reset(&s->i_s);
	CHECK_EQ(buf_put_u8(&s->i_s, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(buf_put_bytes(&s->i_s, "fedcba9876543210", 16), 0);

	for (int i = 0; i < KEX_LISTS; i++)
		CHECK_EQ(buf_put_cstring(&s->i_s, s->lists[i]), 0);

	CHECK_EQ(buf_put_bool(&s->i_s, s->guess), 0);
	CHECK_EQ(buf_put_u32(&s->i_s, 0), 0);
	buf_init(&b, PACKET_LEN_MAX);
	CHECK_EQ(buf_put_bytes(&b, s->i_s.data, s->i_s.len), 0);
	srv_send_buf(s, &b);
	s->kexinit_sent = true;

	if (s->guess) {
		/* Of a method's numbers, the only one it may send now. */
		static const uint8_t guessed[] = {
			SSH_MSG_KEX_HYBRID_REPLY, 0xde, 0xad,
		};

		srv_send(s, guessed, sizeof(guessed));
	}
}

/* The client's first cipher that the server has too. */
static enum crypto_aead_alg srv_cipher(const struct server *s,
				       const struct kex_init *ki,
				       enum kex_list l)
{
	const uint8_t *list = ki->list[l], *name;
	size_t list_len = ki->list_len[l], len;
	char n[SSH_NAME_MAX + 1];

	while (name_list_next(&list, &list_len, &name, &len)) {
		if (len > SSH_NAME_MAX)
			continue;

		memcpy(n, name, len);
		n[len] = 0;

		if (!name_list_has((const uint8_t *)s->lists[l],
				   strlen(s->lists[l]), n))
			continue;

		if (!strcmp(n, KEX_AES256_GCM))
			return CRYPTO_AES256_GCM;

		if (!strcmp(n, KEX_CHACHA20))
			return CRYPTO_CHACHA20_POLY1305;
	}

	CHECK(0);

	return CRYPTO_AES256_GCM;
}

static void srv_recv_kexinit(struct server *s, const uint8_t *pl, size_t len)
{
	struct kex_init ki;

	CHECK_EQ(kex_parse_kexinit(pl, len, &ki), 0);
	buf_reset(&s->i_c);
	CHECK_EQ(buf_put_bytes(&s->i_c, pl, len), 0);
	s->algs.cipher_c2s = srv_cipher(s, &ki, KEX_LIST_CIPHER_C2S);
	s->algs.cipher_s2c = srv_cipher(s, &ki, KEX_LIST_CIPHER_S2C);

	if (!s->kexinit_sent)
		srv_kexinit(s);
}

/* A blob of string @name and string @data. */
static void put_blob(struct buf *out, const char *name, const uint8_t *data,
		     size_t len, bool trailing)
{
	struct buf b;

	buf_init(&b, 4096);
	CHECK_EQ(buf_put_cstring(&b, name), 0);
	CHECK_EQ(buf_put_string(&b, data, len), 0);

	if (trailing)
		CHECK_EQ(buf_put_u8(&b, 0), 0);

	CHECK_EQ(buf_put_string(out, b.data, b.len), 0);
	buf_free(&b);
}

static void srv_recv_init(struct server *s, const struct version *v,
			  const uint8_t *pl, size_t len)
{
	const char *key_name = KEX_HOST_KEY_ALG, *sig_name = KEX_HOST_KEY_ALG;
	size_t sig_len = CRYPTO_SIG_LEN, reply_len = CRYPTO_KEM_REPLY_LEN;
	uint8_t sig[CRYPTO_SIG_LEN], pub[CRYPTO_SIG_PUB_LEN + 1] = { 0 };
	uint8_t reply[CRYPTO_KEM_REPLY_LEN], key[CRYPTO_KEM_K_LEN];
	size_t c_init_len, pub_len = CRYPTO_SIG_PUB_LEN;
	static const uint8_t newkeys = SSH_MSG_NEWKEYS;
	const struct crypto_sig_key *signer = s->key;
	struct crypto_aead *send;
	struct kex_hash_input in;
	const uint8_t *c_init;
	struct buf k_s, b;
	uint8_t type;
	struct rd r;

	rd_init(&r, pl, len);
	CHECK_EQ(rd_u8(&r, &type), 0);
	CHECK_EQ(rd_string(&r, &c_init, &c_init_len), 0);
	CHECK_EQ(rd_end(&r), 0);
	CHECK_EQ(crypto_kem_server(c_init, c_init_len, reply, sizeof(reply),
				   key, sizeof(key)), 0);
	memcpy(pub, s->pub, CRYPTO_SIG_PUB_LEN);

	switch (s->fault) {
	case F_KEY_NAME:
		key_name = "ssh-ed25519";
		break;
	case F_KEY_SHORT:
		pub_len--;
		break;
	case F_KEY_LONG:
		pub_len++;
		break;
	case F_SIG_NAME:
		sig_name = "ssh-mldsa65-ed25519";
		break;
	case F_SIG_SHORT:
		sig_len--;
		break;
	case F_SIG_OTHER_KEY:
		signer = s->other;
		break;
	case F_REPLY_SHORT:
		reply_len--;
		break;
	case F_REPLY_X25519:
		memset(reply + CRYPTO_KEM_REPLY_LEN - 32, 0, 32);
		break;
	default:
		break;
	}

	buf_init(&k_s, 4096);
	put_blob(&k_s, key_name, pub, pub_len, s->fault == F_KEY_TRAILING);
	in = (struct kex_hash_input){
		.v_c = v->local, .v_s = v->peer,
		.i_c = s->i_c.data, .i_c_len = s->i_c.len,
		.i_s = s->i_s.data, .i_s_len = s->i_s.len,
		/* Without its outer length. */
		.k_s = k_s.data + 4, .k_s_len = k_s.len - 4,
		.c_init = c_init, .c_init_len = c_init_len,
		.s_reply = reply, .s_reply_len = reply_len,
		.k = key, .k_len = sizeof(key),
	};
	CHECK_EQ(kex_exchange_hash(&in, s->h, sizeof(s->h)), 0);

	if (!s->done)
		memcpy(s->sid, s->h, sizeof(s->h));

	if (s->fault == F_SIG_OTHER_HASH)
		s->h[0] ^= 1;

	CHECK_EQ(crypto_sig_sign(signer, s->h, sizeof(s->h), sig,
				 sizeof(sig)), 0);

	if (s->fault == F_SIG_OTHER_HASH)
		s->h[0] ^= 1;

	if (s->fault == F_SIG_FLIP)
		sig[100] ^= 0x10;

	buf_init(&b, 8192);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_KEX_HYBRID_REPLY), 0);
	CHECK_EQ(buf_put_bytes(&b, k_s.data, k_s.len), 0);
	CHECK_EQ(buf_put_string(&b, reply, reply_len), 0);
	put_blob(&b, sig_name, sig, sig_len, s->fault == F_SIG_TRAILING);

	if (s->fault == F_TRAILING)
		CHECK_EQ(buf_put_u8(&b, 0), 0);

	buf_free(&k_s);
	srv_send_buf(s, &b);

	srv_send(s, &newkeys, 1);
	CHECK_EQ(kex_new_aead(&send, s->algs.cipher_s2c, false, key,
			      sizeof(key), s->h, s->sid), 0);
	CHECK_EQ(packet_set_send_key(&s->p, send), 0);
	crypto_aead_free(s->recv_next);
	CHECK_EQ(kex_new_aead(&s->recv_next, s->algs.cipher_c2s, true, key,
			      sizeof(key), s->h, s->sid), 0);
	mem_wipe(key, sizeof(key));
}

static void srv_ext_info_with(struct server *s, const char *ping,
			      bool trailing)
{
	struct buf b;

	buf_init(&b, 1024);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_EXT_INFO), 0);
	CHECK_EQ(buf_put_u32(&b, 3), 0);
	CHECK_EQ(buf_put_cstring(&b, "server-sig-algs"), 0);
	CHECK_EQ(buf_put_cstring(&b, "ssh-ed25519,ssh-mldsa44-ed25519"), 0);
	CHECK_EQ(buf_put_cstring(&b, "publickey-hostbound@openssh.com"), 0);
	CHECK_EQ(buf_put_cstring(&b, "0"), 0);
	CHECK_EQ(buf_put_cstring(&b, "ping@openssh.com"), 0);
	CHECK_EQ(buf_put_cstring(&b, ping), 0);

	if (trailing)
		CHECK_EQ(buf_put_u8(&b, 0), 0);

	srv_send_buf(s, &b);
}

static void srv_ext_info(struct server *s)
{
	srv_ext_info_with(s, "0", false);
}

static void srv_recv(struct conn *c, const uint8_t *pl, size_t len)
{
	struct server *s = &c->s;
	struct buf b;

	s->got[pl[0]]++;

	switch (pl[0]) {
	case SSH_MSG_KEXINIT:
		srv_recv_kexinit(s, pl, len);
		break;
	case SSH_MSG_KEX_HYBRID_INIT:
		srv_recv_init(s, &c->v, pl, len);
		break;
	case SSH_MSG_NEWKEYS:
		packet_set_recv_key(&s->p, s->recv_next);
		s->recv_next = NULL;
		s->kexinit_sent = false;

		if (!s->done++ && s->ext_info)
			srv_ext_info(s);
		break;
	case SSH_MSG_SERVICE_REQUEST:
		buf_init(&b, 1024);
		CHECK_EQ(buf_put_bytes(&b, pl, len), 0);
		b.data[0] = SSH_MSG_SERVICE_ACCEPT;
		srv_send_buf(s, &b);
		break;
	}
}

/* Move what @from has to send into @to; true if anything moved. */
static bool carry(struct packet *from, struct packet *to)
{
	const uint8_t *data;
	size_t len;

	packet_out(from, &data, &len);
	if (!len)
		return false;

	CHECK(len <= packet_room(to));
	CHECK_EQ(packet_feed(to, data, len), 0);
	CHECK_EQ(packet_out_done(from, len), 0);

	return true;
}

/*
 * Run both sides until neither has anything to send. Returns the
 * client's first error.
 */
static int run(struct conn *c)
{
	const uint8_t *pl;
	bool moved = true;
	size_t len;
	int err;

	while (moved) {
		moved = carry(&c->p, &c->s.p);
		while ((err = packet_next(&c->s.p, &pl, &len)) == 0)
			srv_recv(c, pl, len);

		CHECK_EQ(err, -EAGAIN);

		if (c->s.err)
			return c->s.err;

		moved |= carry(&c->s.p, &c->p);
		err = -EAGAIN;

		/* A question about the host key holds what comes after. */
		while (!kex_waiting(&c->k) &&
		       (err = packet_next(&c->p, &pl, &len)) == 0) {
			err = kex_recv(&c->k, pl, len);
			if (err == KEX_PASS)
				c->passed[pl[0]]++;
			else if (err)
				return err;
		}

		if (err && err != -EAGAIN)
			return err;
	}

	return 0;
}

/* A message of @type with a byte of body, from the client. */
static int client_send(struct conn *c, uint8_t type)
{
	uint8_t msg[2] = { type, 0x42 };

	return packet_send(&c->p, msg, sizeof(msg));
}

/* SERVICE_REQUEST and its answer, over the keys in use. */
static void check_service(struct conn *c)
{
	unsigned int want = c->passed[SSH_MSG_SERVICE_ACCEPT] + 1;

	CHECK(!kex_busy(&c->k));
	CHECK_EQ(client_send(c, SSH_MSG_SERVICE_REQUEST), 0);
	CHECK_EQ(run(c), 0);
	CHECK_EQ(c->passed[SSH_MSG_SERVICE_ACCEPT], want);
}

static int first_kex(struct conn *c)
{
	CHECK(kex_busy(&c->k));
	CHECK_EQ(kex_rekey(&c->k), -EBUSY);
	CHECK_EQ(kex_start(&c->k), 0);
	CHECK_EQ(kex_start(&c->k), -EBUSY);
	CHECK_EQ(kex_rekey(&c->k), -EBUSY);

	return run(c);
}

/* What is left of one exchange once it is over. */
static void check_clean(const struct kex *k)
{
	static const uint8_t zero[CRYPTO_KEM_INIT_LEN];

	CHECK(!k->kem);
	CHECK(!k->recv_aead);
	CHECK(!k->send_aead);
	CHECK_EQ(k->i_c.len, 0);
	CHECK_EQ(k->i_s.len, 0);
	CHECK_MEM(k->c_init, zero, sizeof(zero));
}

/* The usual lists, but @v for list @l. */
static const char *const *lists_with(enum kex_list l, const char *v)
{
	static const char *lists[KEX_LISTS];

	memcpy(lists, lists_openssh, sizeof(lists));
	lists[l] = v;

	return lists;
}

/* The whole exchange, with each choice of ciphers. */
TEST(exchange)
{
	static const struct {
		const char *c2s, *s2c;
		enum crypto_aead_alg want_c2s, want_s2c;
	} cases[] = {
		{ CIPHERS, CIPHERS, CRYPTO_AES256_GCM, CRYPTO_AES256_GCM },
		{ KEX_CHACHA20, KEX_CHACHA20, CRYPTO_CHACHA20_POLY1305,
		  CRYPTO_CHACHA20_POLY1305 },
		{ KEX_CHACHA20, KEX_AES256_GCM, CRYPTO_CHACHA20_POLY1305,
		  CRYPTO_AES256_GCM },
		{ "aes128-ctr," KEX_AES256_GCM, KEX_CHACHA20 ",aes128-ctr",
		  CRYPTO_AES256_GCM, CRYPTO_CHACHA20_POLY1305 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		static const char *lists[KEX_LISTS];
		struct conn c;

		memcpy(lists, lists_openssh, sizeof(lists));
		lists[KEX_LIST_CIPHER_C2S] = cases[i].c2s;
		lists[KEX_LIST_CIPHER_S2C] = cases[i].s2c;
		conn_init(&c, lists);
		CHECK_EQ(first_kex(&c), 0);
		CHECK_EQ(c.k.done, 1);
		CHECK_EQ(c.k.algs.cipher_c2s, cases[i].want_c2s);
		CHECK_EQ(c.k.algs.cipher_s2c, cases[i].want_s2c);
		CHECK_EQ(crypto_aead_get_alg(c.p.send_aead),
			 cases[i].want_c2s);
		CHECK_EQ(crypto_aead_get_alg(c.p.recv_aead),
			 cases[i].want_s2c);
		CHECK_EQ(c.host_key_calls, 1);
		CHECK_MEM(c.k.session_id, c.s.sid, KEX_HASH_LEN);
		CHECK_MEM(c.k.host_pub, pub_a, CRYPTO_SIG_PUB_LEN);
		CHECK(c.p.send_kex_done && c.p.recv_kex_done);
		CHECK_EQ(c.s.got[SSH_MSG_KEXINIT], 1);
		CHECK_EQ(c.s.got[SSH_MSG_KEX_HYBRID_INIT], 1);
		CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 1);
		CHECK(c.k.ext_info && c.k.ext_sig_alg && c.k.ext_ping);
		check_clean(&c.k);
		check_service(&c);
		conn_free(&c);
	}
}

/* The server's KEXINIT first: ours goes out before C_INIT. */
TEST(server_first)
{
	struct conn c;

	conn_init(&c, NULL);
	srv_kexinit(&c.s);
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(c.k.done, 1);
	CHECK_EQ(kex_start(&c.k), -EBUSY);
	check_service(&c);
	conn_free(&c);
}

/*
 * A guessed packet after the server's KEXINIT (RFC 4253 section 7): a
 * wrong guess is dropped, in the first exchange and later. A right one
 * cannot be, as the server never speaks first in this method.
 */
TEST(guess)
{
	struct conn c;

	conn_init(&c, lists_with(KEX_LIST_KEX, "curve25519-sha256,"
				 "mlkem768x25519-sha256,ext-info-s,"
				 "kex-strict-s-v00@openssh.com"));
	c.s.guess = true;
	CHECK_EQ(first_kex(&c), 0);
	CHECK_EQ(c.k.done, 1);
	srv_kexinit(&c.s);
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(c.k.done, 2);
	conn_free(&c);

	conn_init(&c, lists_with(KEX_LIST_HOST_KEY,
				 "ssh-ed25519,ssh-mldsa44-ed25519"));
	c.s.guess = true;
	CHECK_EQ(first_kex(&c), 0);
	conn_free(&c);

	conn_init(&c, NULL);
	c.s.guess = true;
	CHECK_EQ(first_kex(&c), -EPERM);
	CHECK_EQ(c.k.why, KEX_GUESS);
	conn_free(&c);
}

/* EXT_INFO counts only as the first message after the first NEWKEYS. */
TEST(ext_info)
{
	static const uint8_t short_ext[] = { SSH_MSG_EXT_INFO, 0, 0, 0, 1 };
	static const uint8_t none_ext[] = { SSH_MSG_EXT_INFO, 0, 0, 0, 0 };
	static const uint8_t ignore[] = { SSH_MSG_IGNORE, 0, 0, 0, 0 };
	struct conn c;

	/* After another message it is the session's. */
	conn_init(&c, NULL);
	c.s.ext_info = false;
	CHECK_EQ(first_kex(&c), 0);
	CHECK(!c.k.ext_info && !c.k.ext_sig_alg && !c.k.ext_ping);
	srv_send(&c.s, ignore, sizeof(ignore));
	srv_ext_info(&c.s);
	CHECK_EQ(run(&c), 0);
	CHECK(!c.k.ext_info);
	CHECK_EQ(c.passed[SSH_MSG_IGNORE], 1);
	CHECK_EQ(c.passed[SSH_MSG_EXT_INFO], 1);
	CHECK_EQ(kex_recv(&c.k, short_ext, sizeof(short_ext)), KEX_PASS);
	conn_free(&c);

	/* Another version of ping, and a byte too many. */
	conn_init(&c, NULL);
	c.s.ext_info = false;
	CHECK_EQ(first_kex(&c), 0);
	srv_ext_info_with(&c.s, "1", false);
	CHECK_EQ(run(&c), 0);
	CHECK(c.k.ext_info && c.k.ext_sig_algs && c.k.ext_sig_alg &&
	      !c.k.ext_ping);
	conn_free(&c);

	/* A second replaces the first (RFC 8308 section 2.4). */
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK(c.k.ext_sig_algs && c.k.ext_sig_alg && c.k.ext_ping);
	CHECK_EQ(kex_ext_info(&c.k, none_ext, sizeof(none_ext)), 0);
	CHECK(!c.k.ext_sig_algs && !c.k.ext_sig_alg && !c.k.ext_ping);
	CHECK_EQ(kex_ext_info(&c.k, short_ext, sizeof(short_ext)), -EBADMSG);
	CHECK_EQ(kex_recv(&c.k, ignore, sizeof(ignore)), -EBADMSG);
	CHECK_EQ(kex_ext_info(&c.k, none_ext, sizeof(none_ext)), -EBADMSG);
	conn_free(&c);
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK_EQ(kex_ext_info(&c.k, ignore, sizeof(ignore)), -EINVAL);
	conn_free(&c);
	conn_init(&c, NULL);
	c.s.ext_info = false;
	CHECK_EQ(first_kex(&c), 0);
	srv_ext_info_with(&c.s, "0", true);
	CHECK_EQ(run(&c), -EBADMSG);
	CHECK(!c.k.ext_info);
	conn_free(&c);

	/* Not after a rekey's NEWKEYS either. */
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK_EQ(kex_rekey(&c.k), 0);
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(kex_recv(&c.k, short_ext, sizeof(short_ext)), KEX_PASS);
	conn_free(&c);

	/* Malformed: one extension announced, none there; no count. */
	for (size_t len = 1; len <= sizeof(short_ext); len++) {
		conn_init(&c, NULL);
		c.s.ext_info = false;
		CHECK_EQ(first_kex(&c), 0);
		CHECK_EQ(kex_recv(&c.k, short_ext, len), -EBADMSG);
		CHECK_EQ(kex_recv(&c.k, ignore, sizeof(ignore)), -EBADMSG);
		conn_free(&c);
	}
}

/* Rekeys from either side keep the session ID and the host key. */
TEST(rekey)
{
	uint8_t sid[KEX_HASH_LEN];
	struct conn c;

	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	memcpy(sid, c.k.session_id, sizeof(sid));

	for (unsigned int i = 0; i < 4; i++) {
		if (i % 2) {
			srv_kexinit(&c.s);
		} else {
			CHECK_EQ(kex_rekey(&c.k), 0);
			CHECK(kex_busy(&c.k));
			CHECK_EQ(kex_rekey(&c.k), -EBUSY);
		}

		CHECK_EQ(run(&c), 0);
		CHECK_EQ(c.k.done, 2 + i);
		CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 2 + i);
		CHECK(memcmp(c.s.h, sid, sizeof(sid)));
		CHECK(!memmem(c.s.i_c.data, c.s.i_c.len, "ext-info-c", 10));
		CHECK(!memmem(c.s.i_c.data, c.s.i_c.len, "kex-strict", 10));
		CHECK_MEM(c.k.session_id, sid, sizeof(sid));
		CHECK_EQ(c.p.send_seq, 0);
		check_clean(&c.k);
		check_service(&c);
	}

	CHECK_EQ(c.host_key_calls, 1);

	/* No markers and no EXT_INFO after the first. */
	CHECK_EQ(c.passed[SSH_MSG_EXT_INFO], 0);
	conn_free(&c);

	/* The host key may not change. */
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	c.s.key = key_b;
	CHECK_EQ(crypto_sig_key_public(key_b, c.s.pub, sizeof(c.s.pub)), 0);
	CHECK_EQ(kex_rekey(&c.k), 0);
	CHECK_EQ(run(&c), -EPERM);
	CHECK_EQ(c.k.why, KEX_HOST_KEY_CHANGED);
	CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 1);
	check_clean(&c.k);
	conn_free(&c);
}

/* In a rekey, busy from our KEXINIT to our NEWKEYS only. */
static void next_to_client(struct conn *c)
{
	const uint8_t *pl;
	size_t len;

	carry(&c->s.p, &c->p);
	CHECK_EQ(packet_next(&c->p, &pl, &len), 0);
	CHECK_EQ(kex_recv(&c->k, pl, len), 0);
}

static void all_to_server(struct conn *c)
{
	const uint8_t *pl;
	size_t len;

	carry(&c->p, &c->s.p);
	while (packet_next(&c->s.p, &pl, &len) == 0)
		srv_recv(c, pl, len);
}

TEST(busy)
{
	struct conn c;

	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK(!kex_busy(&c.k));
	CHECK_EQ(kex_rekey(&c.k), 0);
	CHECK(kex_busy(&c.k));
	all_to_server(&c);
	next_to_client(&c);
	CHECK_EQ(c.k.state, KEX_HYBRID);
	CHECK(kex_busy(&c.k));
	all_to_server(&c);
	next_to_client(&c);
	CHECK_EQ(c.k.state, KEX_NEWKEYS);
	CHECK(!kex_busy(&c.k));
	next_to_client(&c);
	CHECK_EQ(c.k.state, KEX_IDLE);
	CHECK(!kex_busy(&c.k));
	CHECK_EQ(c.k.done, 2);
	check_service(&c);
	conn_free(&c);
}

/* Each fault of the reply refuses the exchange, before NEWKEYS. */
TEST(bad_reply)
{
	static const struct {
		enum fault fault;
		int err;
		enum kex_refusal why;
	} cases[] = {
		{ F_SIG_FLIP, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_SIG_OTHER_KEY, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_SIG_OTHER_HASH, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_SIG_NAME, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_SIG_SHORT, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_SIG_TRAILING, -EBADMSG, KEX_BAD_SIGNATURE },
		{ F_KEY_NAME, -EBADMSG, KEX_BAD_HOST_KEY },
		{ F_KEY_SHORT, -EBADMSG, KEX_BAD_HOST_KEY },
		{ F_KEY_LONG, -EBADMSG, KEX_BAD_HOST_KEY },
		{ F_KEY_TRAILING, -EBADMSG, KEX_BAD_HOST_KEY },
		{ F_REPLY_SHORT, -EBADMSG, KEX_OK },
		{ F_REPLY_X25519, -EBADMSG, KEX_OK },
		{ F_TRAILING, -EBADMSG, KEX_OK },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct conn c;

		conn_init(&c, NULL);
		c.s.fault = cases[i].fault;
		CHECK_EQ(first_kex(&c), cases[i].err);
		CHECK_EQ(c.k.why, cases[i].why);
		CHECK_EQ(c.host_key_calls, 0);
		CHECK(!c.p.send_kex_done);
		CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 0);
		CHECK_EQ(kex_recv(&c.k, (const uint8_t *)"\x02", 1),
			 cases[i].err);
		check_clean(&c.k);
		conn_free(&c);
	}
}

/* A refused host key ends it before NEWKEYS, with the callback's error. */
TEST(host_key_refused)
{
	struct conn c;

	conn_init(&c, NULL);
	c.host_key_ret = -EACCES;
	CHECK_EQ(first_kex(&c), -EACCES);
	CHECK_EQ(c.k.why, KEX_HOST_KEY_REFUSED);
	CHECK_EQ(c.host_key_calls, 1);
	CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 0);
	check_clean(&c.k);
	conn_free(&c);
}

/*
 * A person is asked: nothing of ours goes until the verdict, and then
 * the exchange ends as if the key had been taken, or refused, at once.
 */
TEST(host_key_asked)
{
	static const uint8_t early[] = {
		SSH_MSG_NEWKEYS, SSH_MSG_IGNORE, SSH_MSG_KEXINIT,
	};
	struct conn c;

	conn_init(&c, NULL);
	CHECK(!kex_waiting(&c.k));
	CHECK_EQ(kex_host_key_verdict(&c.k, 0), -EINVAL);
	c.host_key_ret = KEX_HOST_KEY_ASKED;
	CHECK_EQ(first_kex(&c), 0);
	CHECK(kex_waiting(&c.k) && kex_busy(&c.k));
	CHECK_EQ(c.k.done, 0);
	CHECK_EQ(kex_rekey(&c.k), -EBUSY);
	CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 0);
	CHECK_EQ(kex_host_key_verdict(&c.k, 0), 0);
	CHECK(!kex_waiting(&c.k));
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(c.k.done, 1);
	CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 1);
	check_clean(&c.k);
	check_service(&c);
	CHECK_EQ(kex_host_key_verdict(&c.k, 0), -EINVAL);

	/* Not asked again in a rekey. */
	CHECK_EQ(kex_rekey(&c.k), 0);
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(c.k.done, 2);
	CHECK_EQ(c.host_key_calls, 1);
	check_service(&c);
	conn_free(&c);

	conn_init(&c, NULL);
	c.host_key_ret = KEX_HOST_KEY_ASKED;
	CHECK_EQ(first_kex(&c), 0);
	CHECK_EQ(kex_host_key_verdict(&c.k, -EACCES), -EACCES);
	CHECK_EQ(c.k.why, KEX_HOST_KEY_REFUSED);
	CHECK_EQ(run(&c), -EACCES);
	CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 0);
	check_clean(&c.k);
	CHECK_EQ(kex_host_key_verdict(&c.k, 0), -EACCES);
	conn_free(&c);

	/* Any message given meanwhile ends it, whatever the verdict then. */
	for (size_t i = 0; i < ARRAY_SIZE(early); i++) {
		conn_init(&c, NULL);
		c.host_key_ret = KEX_HOST_KEY_ASKED;
		CHECK_EQ(first_kex(&c), 0);
		CHECK_EQ(kex_recv(&c.k, &early[i], 1), -EPROTO);
		CHECK_EQ(kex_host_key_verdict(&c.k, 0), -EPROTO);
		all_to_server(&c);
		CHECK_EQ(c.s.got[SSH_MSG_NEWKEYS], 0);
		conn_free(&c);
	}

	/* Freed while the person is asked. */
	conn_init(&c, NULL);
	c.host_key_ret = KEX_HOST_KEY_ASKED;
	CHECK_EQ(first_kex(&c), 0);
	conn_free(&c);
}

/* What the server's KEXINIT lacks refuses it, and nothing follows. */
TEST(refused_kexinit)
{
	struct conn c;

	conn_init(&c, lists_with(KEX_LIST_KEX, "mlkem768x25519-sha256"));
	CHECK_EQ(first_kex(&c), -EPERM);
	CHECK_EQ(c.k.why, KEX_NO_STRICT);
	CHECK_EQ(c.s.got[SSH_MSG_KEX_HYBRID_INIT], 0);
	conn_free(&c);

	conn_init(&c, lists_with(KEX_LIST_HOST_KEY, "ssh-ed25519"));
	CHECK_EQ(first_kex(&c), -EPERM);
	CHECK_EQ(c.k.why, KEX_NO_HOST_KEY);
	conn_free(&c);

	/* In a rekey the marker is not needed. */
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	c.s.lists = lists_with(KEX_LIST_KEX, "mlkem768x25519-sha256");
	srv_kexinit(&c.s);
	CHECK_EQ(run(&c), 0);
	CHECK_EQ(c.k.done, 2);
	conn_free(&c);
}

/* Deliver the server's messages up to its reply, not that. */
static void up_to_reply(struct conn *c)
{
	const uint8_t *pl;
	size_t len;

	CHECK_EQ(kex_start(&c->k), 0);
	carry(&c->p, &c->s.p);
	srv_kexinit(&c->s);
	carry(&c->s.p, &c->p);
	CHECK_EQ(packet_next(&c->p, &pl, &len), 0);
	CHECK_EQ(kex_recv(&c->k, pl, len), 0);
	CHECK_EQ(c->k.state, KEX_HYBRID);
}

/*
 * Messages out of place end the exchange. Numbers of its range it does
 * not know do too in the first exchange; later they are passed on, to
 * be answered with UNIMPLEMENTED.
 */
TEST(order)
{
	static const uint8_t bad_any[] = { SSH_MSG_KEX_HYBRID_INIT };
	static const uint8_t unknown[] = { 22, 29, 32, 49 };
	static const uint8_t bad_in_kex[] = {
		SSH_MSG_SERVICE_REQUEST, SSH_MSG_SERVICE_ACCEPT,
		SSH_MSG_USERAUTH_REQUEST, SSH_MSG_USERAUTH_SUCCESS,
		SSH_MSG_CHANNEL_DATA, 255,
	};
	static const uint8_t ok_in_kex[] = {
		SSH_MSG_DISCONNECT, SSH_MSG_IGNORE, SSH_MSG_UNIMPLEMENTED,
		SSH_MSG_DEBUG, SSH_MSG_EXT_INFO, 8, 19,
	};
	uint8_t msg[2] = { 0, 0 };
	const uint8_t *pl;
	struct conn c;
	size_t len;

	for (size_t i = 0; i < ARRAY_SIZE(bad_any); i++) {
		conn_init(&c, NULL);
		CHECK_EQ(first_kex(&c), 0);
		msg[0] = bad_any[i];
		CHECK_EQ(kex_recv(&c.k, msg, 2), -EPROTO);
		conn_free(&c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(unknown); i++) {
		conn_init(&c, NULL);
		up_to_reply(&c);
		msg[0] = unknown[i];
		CHECK_EQ(kex_recv(&c.k, msg, 2), -EPROTO);
		conn_free(&c);
		conn_init(&c, NULL);
		CHECK_EQ(first_kex(&c), 0);
		CHECK_EQ(kex_recv(&c.k, msg, 2), KEX_PASS);

		/* In a rekey too (RFC 4253 section 7.1). */
		CHECK_EQ(kex_rekey(&c.k), 0);
		CHECK_EQ(kex_recv(&c.k, msg, 2), KEX_PASS);
		CHECK(kex_busy(&c.k) && !c.k.err);
		conn_free(&c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(bad_in_kex); i++) {
		conn_init(&c, NULL);
		up_to_reply(&c);
		msg[0] = bad_in_kex[i];
		CHECK_EQ(kex_recv(&c.k, msg, 2), -EPROTO);
		check_clean(&c.k);
		conn_free(&c);

		/* Before the server's KEXINIT in a rekey, they are fine. */
		conn_init(&c, NULL);
		CHECK_EQ(first_kex(&c), 0);
		CHECK_EQ(kex_rekey(&c.k), 0);
		CHECK_EQ(kex_recv(&c.k, msg, 2), KEX_PASS);
		CHECK_EQ(run(&c), 0);
		CHECK_EQ(c.k.done, 2);
		conn_free(&c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(ok_in_kex); i++) {
		conn_init(&c, NULL);
		c.s.ext_info = false;
		up_to_reply(&c);
		msg[0] = ok_in_kex[i];
		CHECK_EQ(kex_recv(&c.k, msg, 2), KEX_PASS);
		CHECK_EQ(run(&c), 0);
		CHECK_EQ(c.k.done, 1);
		conn_free(&c);
	}

	/* The server's own message of the method, while we wait for it. */
	conn_init(&c, NULL);
	up_to_reply(&c);
	msg[0] = SSH_MSG_KEX_HYBRID_INIT;
	CHECK_EQ(kex_recv(&c.k, msg, 2), -EPROTO);
	conn_free(&c);

	/* A second KEXINIT, before the reply or before NEWKEYS. */
	conn_init(&c, NULL);
	up_to_reply(&c);
	CHECK_EQ(kex_recv(&c.k, c.s.i_s.data, c.s.i_s.len), -EPROTO);
	conn_free(&c);
	conn_init(&c, NULL);
	up_to_reply(&c);
	carry(&c.p, &c.s.p);
	CHECK_EQ(packet_next(&c.s.p, &pl, &len), 0);
	srv_recv(&c, pl, len);
	CHECK_EQ(packet_next(&c.s.p, &pl, &len), 0);
	srv_recv(&c, pl, len);
	carry(&c.s.p, &c.p);
	CHECK_EQ(packet_next(&c.p, &pl, &len), 0);
	CHECK_EQ(kex_recv(&c.k, pl, len), 0);
	CHECK_EQ(c.k.state, KEX_NEWKEYS);
	CHECK_EQ(kex_recv(&c.k, c.s.i_s.data, c.s.i_s.len), -EPROTO);
	conn_free(&c);

	/* NEWKEYS before the reply. */
	conn_init(&c, NULL);
	up_to_reply(&c);
	msg[0] = SSH_MSG_NEWKEYS;
	CHECK_EQ(kex_recv(&c.k, msg, 1), -EPROTO);
	conn_free(&c);

	/* A reply or NEWKEYS with no exchange running. */
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK_EQ(kex_recv(&c.k, msg, 1), -EPROTO);
	conn_free(&c);
	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	msg[0] = SSH_MSG_KEX_HYBRID_REPLY;
	CHECK_EQ(kex_recv(&c.k, msg, 1), -EPROTO);
	conn_free(&c);

	/* A reply before the server's KEXINIT. */
	conn_init(&c, NULL);
	CHECK_EQ(kex_start(&c.k), 0);
	CHECK_EQ(kex_recv(&c.k, msg, 1), -EPROTO);
	conn_free(&c);

	/* Empty. */
	conn_init(&c, NULL);
	CHECK_EQ(kex_recv(&c.k, msg, 0), -EBADMSG);
	conn_free(&c);
}

/* The reply needs the server's identification line. */
TEST(no_version)
{
	struct conn c;

	conn_init(&c, NULL);
	c.v.done = false;
	CHECK_EQ(first_kex(&c), -EINVAL);
	conn_free(&c);
}

TEST(rekey_due)
{
	struct conn c;

	conn_init(&c, NULL);
	CHECK_EQ(first_kex(&c), 0);
	CHECK(!kex_rekey_due(&c.k));
	c.p.send_seq = KEX_REKEY_PACKETS - 1;
	CHECK(!kex_rekey_due(&c.k));
	c.p.send_seq = KEX_REKEY_PACKETS;
	CHECK(kex_rekey_due(&c.k));
	c.p.send_seq = 0;
	c.p.recv_seq = KEX_REKEY_PACKETS;
	CHECK(kex_rekey_due(&c.k));
	c.p.recv_seq = 0;
	c.p.send_bytes = KEX_REKEY_BYTES - 1;
	CHECK(!kex_rekey_due(&c.k));
	c.p.send_bytes = KEX_REKEY_BYTES;
	CHECK(kex_rekey_due(&c.k));
	c.p.send_bytes = 0;
	c.p.recv_bytes = KEX_REKEY_BYTES;
	CHECK(kex_rekey_due(&c.k));
	c.p.recv_bytes = 0;

	/* A lower volume, as a test or RekeyLimit sets it. */
	CHECK_EQ(c.k.rekey_bytes, KEX_REKEY_BYTES);
	c.k.rekey_bytes = 1024;
	c.p.send_bytes = 1023;
	CHECK(!kex_rekey_due(&c.k));
	c.p.recv_bytes = 1024;
	CHECK(kex_rekey_due(&c.k));
	c.p.send_bytes = 0;
	c.p.recv_bytes = 0;
	CHECK_EQ(kex_rekey(&c.k), 0);
	CHECK_EQ(run(&c), 0);
	CHECK(!kex_rekey_due(&c.k));
	conn_free(&c);
}

int main(void)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];

	if (crypto_init() ||
	    crypto_sig_key_generate(&key_a, priv, sizeof(priv)) ||
	    crypto_sig_key_generate(&key_b, priv, sizeof(priv)) ||
	    crypto_sig_key_public(key_a, pub_a, sizeof(pub_a)))
		return EXIT_FAILURE;

	RUN(exchange);
	RUN(server_first);
	RUN(guess);
	RUN(ext_info);
	RUN(rekey);
	RUN(busy);
	RUN(bad_reply);
	RUN(host_key_refused);
	RUN(host_key_asked);
	RUN(refused_kexinit);
	RUN(order);
	RUN(no_version);
	RUN(rekey_due);
	crypto_sig_key_free(key_a);
	crypto_sig_key_free(key_b);
	crypto_exit();

	return test_result();
}
