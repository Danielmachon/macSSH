// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>

#include "test.h"
#include "core/ssh.h"
#include "core/userauth.h"
#include "util/buf.h"
#include "util/mem.h"

#define MSG_MAX		PACKET_PAYLOAD_MAX

static struct crypto_sig_key *key_a, *key_b;
static uint8_t pub_a[CRYPTO_SIG_PUB_LEN], pub_b[CRYPTO_SIG_PUB_LEN];

/* A client's packet layer, and one to read what it sends. */
struct side {
	struct packet p, peer;
	struct kex k;
	struct userauth ua;
	int sign_err;		/* what the signing callback returns */
	int signed_count;
};

static int sign(void *arg, const uint8_t *pub, const uint8_t *data,
		size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	struct crypto_sig_key *key = !memcmp(pub, pub_a, sizeof(pub_a)) ?
				     key_a : key_b;
	struct side *s = arg;

	s->signed_count++;

	if (s->sign_err)
		return s->sign_err;

	return crypto_sig_sign(key, data, len, sig, CRYPTO_SIG_LEN);
}

static void setup(struct side *s, const char *user)
{
	memset(s, 0, sizeof(*s));
	packet_init(&s->p);
	packet_init(&s->peer);

	/* The exchange is done; packets are plain for the test. */
	s->p.send_kex_done = true;
	s->p.recv_kex_done = true;
	s->peer.send_kex_done = true;
	s->peer.recv_kex_done = true;
	memset(s->k.session_id, 0x5e, sizeof(s->k.session_id));
	s->k.ext_sig_algs = true;
	s->k.ext_sig_alg = true;
	CHECK_EQ(userauth_setup(&s->ua, &s->p, &s->k, user, sign, s), 0);
}

static void teardown(struct side *s)
{
	packet_free(&s->p);
	packet_free(&s->peer);
}

/* The next message the client sent, into @b: its type, or -1. */
static int sent(struct side *s, struct buf *b)
{
	const uint8_t *data, *pl;
	size_t len;

	packet_out(&s->p, &data, &len);
	if (len) {
		CHECK_EQ(packet_feed(&s->peer, data, len), 0);
		CHECK_EQ(packet_out_done(&s->p, len), 0);
	}

	if (packet_next(&s->peer, &pl, &len))
		return -1;

	buf_init(b, MSG_MAX);
	CHECK_EQ(buf_put_bytes(b, pl, len), 0);

	return pl[0];
}

static int recv_hex(struct side *s, const char *hex)
{
	uint8_t msg[MSG_MAX];
	size_t n;

	n = test_hex(hex, msg, sizeof(msg));

	return userauth_recv(&s->ua, msg, n);
}

static int recv_buf(struct side *s, struct buf *b)
{
	int ret = userauth_recv(&s->ua, b->data, b->len);

	buf_free(b);

	return ret;
}

static void put_failure(struct buf *b, const char *methods, bool partial)
{
	buf_init(b, MSG_MAX);
	CHECK_EQ(buf_put_u8(b, SSH_MSG_USERAUTH_FAILURE), 0);
	CHECK_EQ(buf_put_cstring(b, methods), 0);
	CHECK_EQ(buf_put_bool(b, partial), 0);
}

static int failure(struct side *s, const char *methods, bool partial)
{
	struct buf b;

	put_failure(&b, methods, partial);

	return recv_buf(s, &b);
}

static int pk_ok(struct side *s, const char *alg, const uint8_t *pub)
{
	struct buf b;

	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_USERAUTH_PK_OK), 0);
	CHECK_EQ(buf_put_cstring(&b, alg), 0);
	CHECK_EQ(kex_put_blob(&b, pub, CRYPTO_SIG_PUB_LEN), 0);

	return recv_buf(s, &b);
}

/* "6", SERVICE_ACCEPT, for @service. */
static int accept_service(struct side *s, const char *service)
{
	struct buf b;

	buf_init(&b, MSG_MAX);
	CHECK_EQ(buf_put_u8(&b, SSH_MSG_SERVICE_ACCEPT), 0);
	CHECK_EQ(buf_put_cstring(&b, service), 0);

	return recv_buf(s, &b);
}

static bool string_is(struct rd *r, const char *want)
{
	const uint8_t *p;
	size_t n;

	return !rd_string(r, &p, &n) && n == strlen(want) &&
	       !memcmp(p, want, n);
}

/* Check a request's start: user, service and @method. */
static void check_request(struct rd *r, const char *user, const char *method)
{
	uint8_t type;

	CHECK(!rd_u8(r, &type) && type == SSH_MSG_USERAUTH_REQUEST);
	CHECK(string_is(r, user));
	CHECK(string_is(r, "ssh-connection"));
	CHECK(string_is(r, method));
}

/* Up to the methods: "none" sent and refused, publickey allowed. */
static void to_ready(struct side *s, const char *user)
{
	struct buf b;
	struct rd r;

	setup(s, user);
	CHECK_EQ(userauth_start(&s->ua), 0);
	CHECK_EQ(sent(s, &b), SSH_MSG_SERVICE_REQUEST);
	rd_init(&r, b.data + 1, b.len - 1);
	CHECK(string_is(&r, "ssh-userauth"));
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	CHECK_EQ(accept_service(s, "ssh-userauth"), USERAUTH_WAIT);
	CHECK_EQ(sent(s, &b), SSH_MSG_USERAUTH_REQUEST);
	rd_init(&r, b.data, b.len);
	check_request(&r, user, "none");
	CHECK_EQ(rd_end(&r), 0);
	buf_free(&b);
	CHECK_EQ(failure(s, "publickey,password", false), USERAUTH_NEXT_KEY);
	CHECK(!strcmp(s->ua.methods, "publickey,password"));
}

/* Check a publickey request for @pub, @signed or not. */
static void check_key_request(struct side *s, const char *user,
			      const uint8_t *pub, bool want_signed)
{
	const uint8_t *blob, *key, *sig_blob, *sig;
	size_t blob_len, sig_blob_len, start;
	struct buf b, data;
	struct rd r;
	bool sgn;

	CHECK_EQ(sent(s, &b), SSH_MSG_USERAUTH_REQUEST);
	rd_init(&r, b.data, b.len);
	check_request(&r, user, "publickey");
	CHECK(!rd_bool(&r, &sgn) && sgn == want_signed);
	CHECK(string_is(&r, KEX_HOST_KEY_ALG));
	CHECK_EQ(rd_string(&r, &blob, &blob_len), 0);
	CHECK_EQ(kex_parse_blob(blob, blob_len, CRYPTO_SIG_PUB_LEN, &key), 0);
	CHECK_MEM(key, pub, CRYPTO_SIG_PUB_LEN);

	if (!want_signed) {
		CHECK_EQ(rd_end(&r), 0);
		buf_free(&b);
		return;
	}

	/* RFC 4252 section 7: signed are the session ID and the request. */
	start = r.off;
	CHECK_EQ(rd_string(&r, &sig_blob, &sig_blob_len), 0);
	CHECK_EQ(rd_end(&r), 0);
	CHECK_EQ(kex_parse_blob(sig_blob, sig_blob_len, CRYPTO_SIG_LEN, &sig),
		 0);
	buf_init(&data, MSG_MAX);
	CHECK_EQ(buf_put_string(&data, s->k.session_id,
				sizeof(s->k.session_id)), 0);
	CHECK_EQ(buf_put_bytes(&data, b.data, start), 0);
	CHECK_EQ(crypto_sig_verify(pub, CRYPTO_SIG_PUB_LEN, data.data, data.len,
				   sig, CRYPTO_SIG_LEN), 0);
	buf_free(&data);
	buf_free(&b);
}

TEST(login)
{
	struct side s;
	struct buf b;

	to_ready(&s, "alice");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	check_key_request(&s, "alice", pub_a, false);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), USERAUTH_WAIT);
	CHECK_EQ(s.signed_count, 1);
	check_key_request(&s, "alice", pub_a, true);
	CHECK_EQ(recv_hex(&s, "34"), USERAUTH_DONE);
	CHECK_EQ(s.ua.state, USERAUTH_OVER);
	CHECK_EQ(sent(&s, &b), -1);

	/* No more of it once logged in; other messages are the caller's. */
	CHECK_EQ(recv_hex(&s, "0200000000"), USERAUTH_PASS);
	CHECK_EQ(recv_hex(&s, "5d"), USERAUTH_PASS);
	CHECK_EQ(recv_hex(&s, "35000000016800000000"), -EPROTO);
	CHECK_EQ(recv_hex(&s, "0200000000"), -EPROTO);
	teardown(&s);
}

/* A key refused unsigned, then one refused signed, then one taken. */
TEST(keys)
{
	struct side s;

	to_ready(&s, "bob");
	CHECK_EQ(userauth_try(&s.ua, pub_b), 0);
	check_key_request(&s, "bob", pub_b, false);
	CHECK_EQ(failure(&s, "publickey", false), USERAUTH_NEXT_KEY);
	CHECK_EQ(s.signed_count, 0);
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	check_key_request(&s, "bob", pub_a, false);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), USERAUTH_WAIT);
	check_key_request(&s, "bob", pub_a, true);
	CHECK_EQ(failure(&s, "publickey", false), USERAUTH_NEXT_KEY);

	/* Partly done: another key is wanted. */
	CHECK_EQ(userauth_try(&s.ua, pub_b), 0);
	check_key_request(&s, "bob", pub_b, false);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_b), USERAUTH_WAIT);
	check_key_request(&s, "bob", pub_b, true);
	CHECK_EQ(failure(&s, "publickey", true), USERAUTH_NEXT_KEY);
	CHECK(s.ua.partial);
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	check_key_request(&s, "bob", pub_a, false);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), USERAUTH_WAIT);
	check_key_request(&s, "bob", pub_a, true);
	CHECK_EQ(recv_hex(&s, "34"), USERAUTH_DONE);
	teardown(&s);
}

TEST(none_taken)
{
	struct side s;
	struct buf b;

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(sent(&s, &b), SSH_MSG_SERVICE_REQUEST);
	buf_free(&b);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), USERAUTH_WAIT);
	CHECK_EQ(sent(&s, &b), SSH_MSG_USERAUTH_REQUEST);
	buf_free(&b);
	CHECK_EQ(recv_hex(&s, "34"), USERAUTH_DONE);
	teardown(&s);
}

TEST(no_publickey)
{
	struct side s;
	struct buf b;

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), USERAUTH_WAIT);
	CHECK_EQ(failure(&s, "password,keyboard-interactive", false), -EACCES);
	CHECK(!strcmp(s.ua.methods, "password,keyboard-interactive"));
	CHECK_EQ(userauth_try(&s.ua, pub_a), -EACCES);
	CHECK_EQ(recv_hex(&s, "34"), -EACCES);
	while (sent(&s, &b) >= 0)
		buf_free(&b);

	teardown(&s);

	/* Partly done, and publickey is not what more it wants. */
	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), USERAUTH_WAIT);
	CHECK_EQ(failure(&s, "password", true), -EACCES);
	CHECK(s.ua.partial);
	teardown(&s);
}

/* A long list of methods is cut, but read. */
TEST(long_methods)
{
	char list[USERAUTH_METHODS_MAX * 2];
	struct side s;
	size_t n;

	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	n = snprintf(list, sizeof(list), "publickey");
	while (n + 10 < sizeof(list))
		n += snprintf(list + n, sizeof(list) - n, ",abcdefgh");

	CHECK_EQ(failure(&s, list, false), USERAUTH_NEXT_KEY);
	CHECK_EQ(strlen(s.ua.methods), USERAUTH_METHODS_MAX);
	CHECK(!strncmp(s.ua.methods, list, USERAUTH_METHODS_MAX));
	teardown(&s);
}

TEST(banner)
{
	char hex[2 * (1 + 4 + USERAUTH_BANNER_MAX + 2 + 4) + 1];
	struct side s;
	int n;

	setup(&s, "u");

	/* Not before the service is asked for. */
	CHECK_EQ(recv_hex(&s, "35000000016800000000"), -EPROTO);
	teardown(&s);

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(recv_hex(&s, "3500000003686921" "00000000"),
		 USERAUTH_BANNER_SHOWN);
	CHECK(!strcmp(s.ua.banner, "hi!"));
	CHECK_EQ(accept_service(&s, "ssh-userauth"), USERAUTH_WAIT);

	/* A long one is cut. */
	n = snprintf(hex, sizeof(hex), "35%08x", USERAUTH_BANNER_MAX + 1);

	for (int i = 0; i <= USERAUTH_BANNER_MAX; i++)
		n += snprintf(hex + n, sizeof(hex) - n, "41");

	snprintf(hex + n, sizeof(hex) - n, "00000000");
	CHECK_EQ(recv_hex(&s, hex), USERAUTH_BANNER_SHOWN);
	CHECK_EQ(strlen(s.ua.banner), USERAUTH_BANNER_MAX);
	CHECK_EQ(recv_hex(&s, "3500000001"), -EBADMSG);
	teardown(&s);
}

/* Out of place, malformed or for something else: refused, for good. */
TEST(bad)
{
	struct side s;

	setup(&s, "u");
	CHECK_EQ(failure(&s, "publickey", false), -EPROTO);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), -EPROTO);
	teardown(&s);

	setup(&s, "u");
	CHECK_EQ(accept_service(&s, "ssh-userauth"), -EPROTO);
	teardown(&s);

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(userauth_start(&s.ua), -EINVAL);
	CHECK_EQ(accept_service(&s, "ssh-connection"), -EBADMSG);
	teardown(&s);
	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(accept_service(&s, "ssh-userautx"), -EBADMSG);
	teardown(&s);
	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), USERAUTH_WAIT);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), -EPROTO);
	teardown(&s);

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(recv_hex(&s, "34"), -EPROTO);
	teardown(&s);

	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(recv_hex(&s, "060000000c7373682d7573657261757468" "00"),
		 -EBADMSG);
	teardown(&s);

	to_ready(&s, "u");
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), -EPROTO);
	teardown(&s);

	to_ready(&s, "u");
	CHECK_EQ(recv_hex(&s, "34"), -EPROTO);
	teardown(&s);

	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(userauth_try(&s.ua, pub_a), -EINVAL);
	CHECK_EQ(recv_hex(&s, "34"), -EPROTO);
	teardown(&s);

	/* PK_OK for another key, or another algorithm. */
	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_b), -EBADMSG);
	CHECK_EQ(s.signed_count, 0);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(pk_ok(&s, "ssh-ed25519", pub_a), -EBADMSG);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(pk_ok(&s, "ssh-mldsa44-ed25518", pub_a), -EBADMSG);
	teardown(&s);

	/* Another message of user authentication's. */
	to_ready(&s, "u");
	CHECK_EQ(recv_hex(&s, "3d"), -EPROTO);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(recv_hex(&s, "4f"), -EPROTO);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(recv_hex(&s, "32"), -EPROTO);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(recv_hex(&s, "50"), USERAUTH_PASS);
	CHECK_EQ(recv_hex(&s, ""), -EBADMSG);
	CHECK_EQ(userauth_try(&s.ua, pub_a), -EBADMSG);
	teardown(&s);

	/* Trailing bytes, and a failure without its flag. */
	setup(&s, "u");
	CHECK_EQ(userauth_start(&s.ua), 0);
	CHECK_EQ(accept_service(&s, "ssh-userauth"), USERAUTH_WAIT);
	CHECK_EQ(recv_hex(&s, "3400"), -EBADMSG);
	teardown(&s);
	to_ready(&s, "u");
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(recv_hex(&s, "33000000097075626c69636b6579"), -EBADMSG);
	teardown(&s);
}

TEST(setup_and_signing)
{
	char user[USERAUTH_USER_MAX + 2];
	struct userauth ua;
	struct side s;

	memset(&s, 0, sizeof(s));
	s.k.ext_sig_alg = true;
	CHECK_EQ(userauth_setup(&ua, &s.p, &s.k, "", sign, &s), -EINVAL);
	memset(user, 'u', sizeof(user) - 1);
	user[sizeof(user) - 1] = '\0';
	CHECK_EQ(userauth_setup(&ua, &s.p, &s.k, user, sign, &s), -EINVAL);
	user[sizeof(user) - 2] = '\0';
	CHECK_EQ(userauth_setup(&ua, &s.p, &s.k, user, sign, &s), 0);

	/* server-sig-algs, seen once a key is tried, lacked our algorithm. */
	to_ready(&s, "u");
	s.k.ext_sig_algs = true;
	s.k.ext_sig_alg = false;
	CHECK_EQ(userauth_try(&s.ua, pub_a), -ENOTSUP);
	CHECK_EQ(recv_hex(&s, "34"), -ENOTSUP);
	teardown(&s);

	/* Without server-sig-algs, the key is tried (RFC 8308 3.1). */
	to_ready(&s, "u");
	s.k.ext_sig_algs = false;
	s.k.ext_sig_alg = false;
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	teardown(&s);

	/* The signer fails, as an agent refuses: the next key is tried. */
	to_ready(&s, "u");
	s.sign_err = -EPERM;
	CHECK_EQ(userauth_try(&s.ua, pub_a), 0);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_a), USERAUTH_NEXT_KEY);
	s.sign_err = 0;
	CHECK_EQ(userauth_try(&s.ua, pub_b), 0);
	CHECK_EQ(pk_ok(&s, KEX_HOST_KEY_ALG, pub_b), USERAUTH_WAIT);
	teardown(&s);
}

static void make_key(struct crypto_sig_key **k, uint8_t *pub)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];

	CHECK_EQ(crypto_sig_key_generate(k, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(*k, pub, CRYPTO_SIG_PUB_LEN), 0);
	mem_wipe(priv, sizeof(priv));
}

int main(void)
{
	if (crypto_init())
		return EXIT_FAILURE;

	make_key(&key_a, pub_a);
	make_key(&key_b, pub_b);
	RUN(login);
	RUN(keys);
	RUN(none_taken);
	RUN(no_publickey);
	RUN(long_methods);
	RUN(banner);
	RUN(bad);
	RUN(setup_and_signing);
	crypto_sig_key_free(key_a);
	crypto_sig_key_free(key_b);
	crypto_exit();

	return test_result();
}
