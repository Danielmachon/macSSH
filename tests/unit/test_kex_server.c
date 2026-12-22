// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The server side of the key exchange, against our client in the same
 * process, and on its own for what a client may get wrong.
 */

#include <errno.h>
#include <stdbool.h>

#include "test.h"
#include "core/kex.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "crypto/crypto.h"
#include "util/mem.h"

static struct crypto_sig_key *host_key;
static uint8_t host_pub[CRYPTO_SIG_PUB_LEN];

struct side {
	struct version v;
	struct packet p;
	struct kex k;
	unsigned int passed[256];
};

struct pair {
	struct side c, s;
	unsigned int host_key_calls;
};

static int host_key_cb(void *arg, const uint8_t *pub, size_t len)
{
	struct pair *pr = arg;

	pr->host_key_calls++;
	CHECK_EQ(len, CRYPTO_SIG_PUB_LEN);
	CHECK_MEM(pub, host_pub, CRYPTO_SIG_PUB_LEN);

	return 0;
}

static void pair_init(struct pair *pr)
{
	memset(pr, 0, sizeof(*pr));
	version_init(&pr->c.v);
	version_init(&pr->s.v);

	/* Each has the other's line, as the version exchange leaves it. */
	snprintf(pr->c.v.peer, sizeof(pr->c.v.peer), "SSH-2.0-server_1");
	snprintf(pr->s.v.peer, sizeof(pr->s.v.peer), "%s", pr->c.v.local);
	snprintf(pr->s.v.local, sizeof(pr->s.v.local), "SSH-2.0-server_1");
	pr->c.v.done = true;
	pr->s.v.done = true;
	packet_init(&pr->c.p);
	packet_init(&pr->s.p);
	kex_setup(&pr->c.k, &pr->c.p, &pr->c.v, host_key_cb, pr);
	CHECK_EQ(kex_setup_server(&pr->s.k, &pr->s.p, &pr->s.v, host_key), 0);
	CHECK(pr->s.p.server);
}

static void pair_free(struct pair *pr)
{
	kex_free(&pr->c.k);
	kex_free(&pr->s.k);
	packet_free(&pr->c.p);
	packet_free(&pr->s.p);
}

static bool carry(struct packet *from, struct packet *to)
{
	const uint8_t *data;
	size_t len;

	packet_out(from, &data, &len);
	if (!len)
		return false;

	CHECK_EQ(packet_feed(to, data, len), 0);
	CHECK_EQ(packet_out_done(from, len), 0);

	return true;
}

/* Take what @sd has received: its first error, or 0. */
static int take(struct side *sd)
{
	const uint8_t *pl;
	size_t len;
	int err;

	while ((err = packet_next(&sd->p, &pl, &len)) == 0) {
		err = kex_recv(&sd->k, pl, len);
		if (err == KEX_PASS)
			sd->passed[pl[0]]++;
		else if (err)
			return err;
	}

	return err == -EAGAIN ? 0 : err;
}

/*
 * Fill @p's output with IGNORE until less than a packet more than
 * KEX_OUT_ROOM is free, as a session that keeps the room would.
 */
static void fill(struct packet *p)
{
	static uint8_t ignore[PACKET_PAYLOAD_MAX] = { SSH_MSG_IGNORE };
	size_t room, n;

	for (;;) {
		room = p->out.max - p->out.len + p->out_off;

		/* A packet adds at most 40 bytes to its payload here. */
		if (room < KEX_OUT_ROOM + 41)
			break;

		n = room - KEX_OUT_ROOM - 40;
		if (n > sizeof(ignore))
			n = sizeof(ignore);

		CHECK_EQ(packet_send(p, ignore, n), 0);
	}

	CHECK(room >= KEX_OUT_ROOM);
}

/*
 * As take(), but with the output filled before each message of the
 * exchange that comes while the session could send, when the exchange
 * is not busy: the peer's KEXINIT, and its NEWKEYS after ours.
 */
static int take_filled(struct side *sd)
{
	const uint8_t *pl;
	size_t len;
	int err;

	while ((err = packet_next(&sd->p, &pl, &len)) == 0) {
		if (!kex_busy(&sd->k) && pl[0] >= SSH_MSG_KEXINIT &&
		    pl[0] < SSH_MSG_USERAUTH_REQUEST)
			fill(&sd->p);

		err = kex_recv(&sd->k, pl, len);
		if (err == KEX_PASS)
			sd->passed[pl[0]]++;
		else if (err)
			return err;
	}

	return err == -EAGAIN ? 0 : err;
}

/* Move what fits, taking what came in to make room: true if any moved. */
static bool carry_some(struct side *from, struct side *to, int *err)
{
	const uint8_t *data;
	bool moved = false;
	size_t len, n;

	packet_out(&from->p, &data, &len);
	while (len && !*err) {
		n = len < packet_room(&to->p) ? len : packet_room(&to->p);
		CHECK_EQ(packet_feed(&to->p, data, n), 0);
		CHECK_EQ(packet_out_done(&from->p, n), 0);
		moved = true;
		*err = take_filled(to);
		packet_out(&from->p, &data, &len);
	}

	return moved;
}

/* Run until quiet: the first error, the client's before the server's. */
static int run(struct pair *pr)
{
	bool moved = true;
	int err;

	while (moved) {
		moved = carry(&pr->c.p, &pr->s.p);
		err = take(&pr->s);
		if (err)
			return err;

		moved |= carry(&pr->s.p, &pr->c.p);
		err = take(&pr->c);
		if (err)
			return err;
	}

	return 0;
}

static void send_msg(struct side *sd, uint8_t type)
{
	uint8_t msg[2] = { type, 0x42 };

	CHECK_EQ(packet_send(&sd->p, msg, sizeof(msg)), 0);
}

/* A message each way over the keys in use. */
static void check_traffic(struct pair *pr)
{
	unsigned int s = pr->s.passed[SSH_MSG_SERVICE_REQUEST];
	unsigned int c = pr->c.passed[SSH_MSG_SERVICE_ACCEPT];

	CHECK(!kex_busy(&pr->c.k) && !kex_busy(&pr->s.k));
	send_msg(&pr->c, SSH_MSG_SERVICE_REQUEST);
	send_msg(&pr->s, SSH_MSG_SERVICE_ACCEPT);
	CHECK_EQ(run(pr), 0);
	CHECK_EQ(pr->c.passed[SSH_MSG_SERVICE_ACCEPT], c + 1);
	CHECK_EQ(pr->s.passed[SSH_MSG_SERVICE_REQUEST], s + 1);
}

/* Either side may send its KEXINIT first, or both at once. */
TEST(exchange)
{
	for (int order = 0; order < 3; order++) {
		struct pair pr;

		pair_init(&pr);

		if (order != 1)
			CHECK_EQ(kex_start(&pr.c.k), 0);

		if (order != 0)
			CHECK_EQ(kex_start(&pr.s.k), 0);

		CHECK_EQ(run(&pr), 0);
		CHECK_EQ(pr.c.k.done, 1);
		CHECK_EQ(pr.s.k.done, 1);
		CHECK_EQ(pr.host_key_calls, 1);
		CHECK_MEM(pr.c.k.session_id, pr.s.k.session_id, KEX_HASH_LEN);
		CHECK_EQ(pr.s.k.algs.cipher_c2s, CRYPTO_AES256_GCM);
		CHECK_EQ(pr.s.k.algs.cipher_s2c, CRYPTO_AES256_GCM);
		CHECK(pr.s.k.algs.ext_info);

		/* Our server offers server-sig-algs alone. */
		CHECK(pr.c.k.ext_info && pr.c.k.ext_sig_alg);
		CHECK(!pr.c.k.ext_ping);
		CHECK(!pr.s.k.kem && !pr.s.k.recv_aead);
		CHECK_EQ(pr.s.k.i_c.len, 0);
		check_traffic(&pr);
		pair_free(&pr);
	}
}

/* Each direction's cipher, set after both KEXINITs are in. */
TEST(directions)
{
	static const enum crypto_aead_alg algs[][2] = {
		{ CRYPTO_CHACHA20_POLY1305, CRYPTO_AES256_GCM },
		{ CRYPTO_AES256_GCM, CRYPTO_CHACHA20_POLY1305 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(algs); i++) {
		struct pair pr;

		pair_init(&pr);
		CHECK_EQ(kex_start(&pr.c.k), 0);
		CHECK_EQ(kex_start(&pr.s.k), 0);
		carry(&pr.c.p, &pr.s.p);
		carry(&pr.s.p, &pr.c.p);
		CHECK_EQ(take(&pr.s), 0);
		CHECK_EQ(take(&pr.c), 0);
		CHECK_EQ(pr.c.k.state, KEX_HYBRID);
		CHECK_EQ(pr.s.k.state, KEX_HYBRID);
		pr.c.k.algs.cipher_c2s = algs[i][0];
		pr.c.k.algs.cipher_s2c = algs[i][1];
		pr.s.k.algs.cipher_c2s = algs[i][0];
		pr.s.k.algs.cipher_s2c = algs[i][1];
		CHECK_EQ(run(&pr), 0);
		CHECK_EQ(crypto_aead_get_alg(pr.c.p.send_aead), algs[i][0]);
		CHECK_EQ(crypto_aead_get_alg(pr.s.p.recv_aead), algs[i][0]);
		CHECK_EQ(crypto_aead_get_alg(pr.s.p.send_aead), algs[i][1]);
		CHECK_EQ(crypto_aead_get_alg(pr.c.p.recv_aead), algs[i][1]);
		check_traffic(&pr);
		pair_free(&pr);
	}
}

/* Rekeys with each side's output full but for KEX_OUT_ROOM. */
TEST(out_room)
{
	for (int server = 0; server < 2; server++) {
		struct side *from;
		bool moved = true;
		struct pair pr;
		int err = 0;

		pair_init(&pr);
		CHECK_EQ(kex_start(&pr.c.k), 0);
		CHECK_EQ(run(&pr), 0);
		from = server ? &pr.s : &pr.c;
		fill(&from->p);
		CHECK_EQ(kex_rekey(&from->k), 0);

		while (moved && !err) {
			moved = carry_some(&pr.c, &pr.s, &err);
			if (!err)
				moved |= carry_some(&pr.s, &pr.c, &err);
		}

		CHECK_EQ(err, 0);
		CHECK_EQ(pr.c.k.done, 2);
		CHECK_EQ(pr.s.k.done, 2);
		CHECK(pr.c.passed[SSH_MSG_IGNORE] > 0);
		check_traffic(&pr);
		pair_free(&pr);
	}
}

/* Rekeys from each side, and from both at once. */
TEST(rekey)
{
	uint8_t sid[KEX_HASH_LEN];
	struct pair pr;

	pair_init(&pr);
	CHECK_EQ(kex_start(&pr.c.k), 0);
	CHECK_EQ(run(&pr), 0);
	memcpy(sid, pr.c.k.session_id, sizeof(sid));

	for (unsigned int i = 0; i < 6; i++) {
		if (i % 3 != 1)
			CHECK_EQ(kex_rekey(&pr.c.k), 0);

		if (i % 3 != 0)
			CHECK_EQ(kex_rekey(&pr.s.k), 0);

		CHECK_EQ(run(&pr), 0);
		CHECK_EQ(pr.c.k.done, 2 + i);
		CHECK_EQ(pr.s.k.done, 2 + i);
		CHECK_MEM(pr.c.k.session_id, sid, sizeof(sid));
		CHECK_MEM(pr.s.k.session_id, sid, sizeof(sid));
		check_traffic(&pr);
	}

	CHECK_EQ(pr.host_key_calls, 1);

	/* EXT_INFO only once. */
	CHECK_EQ(pr.c.passed[SSH_MSG_EXT_INFO], 0);
	pair_free(&pr);
}

/* A client KEXINIT with these lists, as a payload in @b. */
static void client_kexinit(struct buf *b, const char *kex, const char *c2s,
			   const char *s2c, bool follows)
{
	const char *lists[KEX_LISTS] = {
		kex, KEX_HOST_KEY_ALG, c2s, s2c, "", "", "none", "none", "",
		"",
	};

	buf_init(b, 4096);
	CHECK_EQ(buf_put_u8(b, SSH_MSG_KEXINIT), 0);
	CHECK_EQ(buf_put_bytes(b, "0123456789abcdef", 16), 0);

	for (int i = 0; i < KEX_LISTS; i++)
		CHECK_EQ(buf_put_cstring(b, lists[i]), 0);

	CHECK_EQ(buf_put_bool(b, follows), 0);
	CHECK_EQ(buf_put_u32(b, 0), 0);
}

#define STRICT_C	"kex-strict-c-v00@openssh.com"

/* The client's order decides, as RFC 4253 section 7.1 says. */
TEST(choose)
{
	static const struct {
		const char *kex, *c2s, *s2c;
		enum kex_refusal why;
		enum crypto_aead_alg c2s_alg, s2c_alg;
		bool ext_info;
	} cases[] = {
		{ "curve25519-sha256," KEX_METHOD ",ext-info-c," STRICT_C,
		  KEX_CHACHA20 "," KEX_AES256_GCM, "aes128-ctr," KEX_AES256_GCM,
		  KEX_OK, CRYPTO_CHACHA20_POLY1305, CRYPTO_AES256_GCM, true },
		{ KEX_METHOD ",kex-strict-c", KEX_AES256_GCM, KEX_CHACHA20,
		  KEX_OK, CRYPTO_AES256_GCM, CRYPTO_CHACHA20_POLY1305, false },
		{ "curve25519-sha256," STRICT_C, KEX_AES256_GCM, KEX_AES256_GCM,
		  KEX_NO_METHOD, 0, 0, false },
		{ KEX_METHOD ",ext-info-c", KEX_AES256_GCM, KEX_AES256_GCM,
		  KEX_NO_STRICT, 0, 0, false },
		/* The server's marker is not the client's. */
		{ KEX_METHOD ",kex-strict-s-v00@openssh.com", KEX_AES256_GCM,
		  KEX_AES256_GCM, KEX_NO_STRICT, 0, 0, false },
		{ KEX_METHOD "," STRICT_C, "aes128-gcm@openssh.com",
		  KEX_AES256_GCM, KEX_NO_CIPHER_C2S, 0, 0, false },
		{ KEX_METHOD "," STRICT_C, KEX_AES256_GCM, "aes256-ctr",
		  KEX_NO_CIPHER_S2C, 0, 0, false },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct kex_algs algs = { 0 };
		struct kex_init ki;
		struct buf b;

		client_kexinit(&b, cases[i].kex, cases[i].c2s, cases[i].s2c,
			       false);
		CHECK_EQ(kex_parse_kexinit(b.data, b.len, &ki), 0);
		CHECK_EQ(kex_choose_server(&ki, true, &algs), cases[i].why);

		if (!cases[i].why) {
			CHECK_EQ(algs.cipher_c2s, cases[i].c2s_alg);
			CHECK_EQ(algs.cipher_s2c, cases[i].s2c_alg);
			CHECK_EQ(algs.ext_info, cases[i].ext_info);
		}

		/* Neither marker counts after the first. */
		if (cases[i].why == KEX_NO_STRICT) {
			CHECK_EQ(kex_choose_server(&ki, false, &algs), KEX_OK);
			CHECK(!algs.ext_info);
		}

		buf_free(&b);
	}
}

/*
 * Our KEXINIT as a server: its markers, the first time only. Both forms
 * of the strict marker, so that a client with either has strict KEX
 * (draft-ietf-sshm-strict-kex section 3.1).
 */
#define SERVER_KEX	KEX_METHOD ",ext-info-s,kex-strict-s-v00@openssh.com," \
			"kex-strict-s"

TEST(server_kexinit)
{
	struct kex_init ki;
	struct buf b;

	buf_init(&b, 1024);
	CHECK_EQ(kex_put_kexinit(&b, true, true), 0);
	CHECK_EQ(kex_parse_kexinit(b.data, b.len, &ki), 0);
	CHECK(ki.list_len[KEX_LIST_KEX] == strlen(SERVER_KEX) &&
	      !memcmp(ki.list[KEX_LIST_KEX], SERVER_KEX,
		      ki.list_len[KEX_LIST_KEX]));
	buf_reset(&b);
	CHECK_EQ(kex_put_kexinit(&b, false, true), 0);
	CHECK_EQ(kex_parse_kexinit(b.data, b.len, &ki), 0);
	CHECK(ki.list_len[KEX_LIST_KEX] == strlen(KEX_METHOD));
	buf_free(&b);
}

/*
 * The strict case: a server rekey with its output filled down to
 * KEX_OUT_ROOM and nothing taken from it, so that all it sends in the
 * exchange must fit.
 */
TEST(out_room_undrained)
{
	uint8_t init[1 + 4 + CRYPTO_KEM_INIT_LEN] = {
		SSH_MSG_KEX_HYBRID_INIT, 0, 0,
		CRYPTO_KEM_INIT_LEN >> 8, CRYPTO_KEM_INIT_LEN & 0xff,
	};
	struct crypto_kem *kem;
	struct pair pr;
	struct buf b;

	CHECK_EQ(crypto_kem_client_new(&kem, init + 5, CRYPTO_KEM_INIT_LEN),
		 0);
	crypto_kem_free(kem);
	pair_init(&pr);
	CHECK_EQ(kex_start(&pr.c.k), 0);
	CHECK_EQ(run(&pr), 0);
	fill(&pr.s.p);
	client_kexinit(&b, KEX_METHOD, KEX_AES256_GCM, KEX_AES256_GCM, false);
	CHECK_EQ(kex_recv(&pr.s.k, b.data, b.len), 0);
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init)), 0);
	CHECK_EQ(pr.s.k.state, KEX_NEWKEYS);
	buf_free(&b);
	pair_free(&pr);
}

/* A server @pr.s that has the client's KEXINIT: waiting for C_INIT. */
static void server_waiting(struct pair *pr)
{
	struct buf b;

	pair_init(pr);
	client_kexinit(&b, KEX_METHOD "," STRICT_C, KEX_AES256_GCM,
		       KEX_AES256_GCM, false);
	CHECK_EQ(kex_recv(&pr->s.k, b.data, b.len), 0);
	CHECK_EQ(pr->s.k.state, KEX_HYBRID);
	CHECK(kex_busy(&pr->s.k));
	buf_free(&b);
}

/* What a client may get wrong. */
TEST(bad_client)
{
	uint8_t init[1 + 4 + CRYPTO_KEM_INIT_LEN + 1] = {
		SSH_MSG_KEX_HYBRID_INIT, 0, 0,
		CRYPTO_KEM_INIT_LEN >> 8, CRYPTO_KEM_INIT_LEN & 0xff,
	};
	static const uint8_t bad_in_kex[] = {
		SSH_MSG_SERVICE_REQUEST, SSH_MSG_USERAUTH_REQUEST,
		SSH_MSG_CHANNEL_DATA,
	};
	static const uint8_t bad_any[] = {
		SSH_MSG_KEX_HYBRID_REPLY, SSH_MSG_NEWKEYS, 22, 49,
	};
	uint8_t msg[2] = { 0, 0 };
	struct crypto_kem *kem;
	struct pair pr;
	struct buf b;

	/* A real C_INIT, so that only the framing is wrong. */
	CHECK_EQ(crypto_kem_client_new(&kem, init + 5, CRYPTO_KEM_INIT_LEN),
		 0);
	crypto_kem_free(kem);

	for (size_t i = 0; i < ARRAY_SIZE(bad_any); i++) {
		server_waiting(&pr);
		msg[0] = bad_any[i];
		CHECK_EQ(kex_recv(&pr.s.k, msg, 2), -EPROTO);
		pair_free(&pr);
	}

	for (size_t i = 0; i < ARRAY_SIZE(bad_in_kex); i++) {
		server_waiting(&pr);
		msg[0] = bad_in_kex[i];
		CHECK_EQ(kex_recv(&pr.s.k, msg, 2), -EPROTO);
		pair_free(&pr);
	}

	/* C_INIT before KEXINIT, too short, too long, or not a key. */
	pair_init(&pr);
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init) - 1), -EPROTO);
	pair_free(&pr);
	server_waiting(&pr);
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init) - 1), 0);
	CHECK_EQ(pr.s.k.state, KEX_NEWKEYS);
	pair_free(&pr);
	server_waiting(&pr);
	init[4]--;
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init) - 2), -EBADMSG);
	init[4]++;
	pair_free(&pr);
	server_waiting(&pr);
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init)), -EBADMSG);
	pair_free(&pr);
	server_waiting(&pr);
	memset(init + 5, 0xff, CRYPTO_KEM_INIT_LEN);
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init) - 1), -EBADMSG);
	CHECK(!pr.s.p.send_kex_done);
	pair_free(&pr);

	/* A second KEXINIT, a guess, and no strict marker. */
	server_waiting(&pr);
	client_kexinit(&b, KEX_METHOD "," STRICT_C, KEX_AES256_GCM,
		       KEX_AES256_GCM, false);
	CHECK_EQ(kex_recv(&pr.s.k, b.data, b.len), -EPROTO);
	buf_free(&b);
	pair_free(&pr);
	pair_init(&pr);
	client_kexinit(&b, KEX_METHOD "," STRICT_C, KEX_AES256_GCM,
		       KEX_AES256_GCM, true);
	CHECK_EQ(kex_recv(&pr.s.k, b.data, b.len), -EPERM);
	CHECK_EQ(pr.s.k.why, KEX_GUESS);
	buf_free(&b);
	pair_free(&pr);
	pair_init(&pr);
	client_kexinit(&b, KEX_METHOD, KEX_AES256_GCM, KEX_AES256_GCM, false);
	CHECK_EQ(kex_recv(&pr.s.k, b.data, b.len), -EPERM);
	CHECK_EQ(pr.s.k.why, KEX_NO_STRICT);
	buf_free(&b);
	pair_free(&pr);

	/* The client's EXT_INFO is the session's. */
	pair_init(&pr);
	CHECK_EQ(kex_start(&pr.c.k), 0);
	CHECK_EQ(run(&pr), 0);
	msg[0] = SSH_MSG_EXT_INFO;
	CHECK_EQ(kex_recv(&pr.s.k, msg, 2), KEX_PASS);
	pair_free(&pr);

	/* No identification line from the client yet. */
	server_waiting(&pr);
	pr.s.v.done = false;
	CHECK_EQ(kex_recv(&pr.s.k, init, sizeof(init) - 1), -EINVAL);
	pair_free(&pr);
}

int main(void)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];

	if (crypto_init() ||
	    crypto_sig_key_generate(&host_key, priv, sizeof(priv)) ||
	    crypto_sig_key_public(host_key, host_pub, sizeof(host_pub)))
		return EXIT_FAILURE;

	mem_wipe(priv, sizeof(priv));
	RUN(exchange);
	RUN(directions);
	RUN(rekey);
	RUN(out_room);
	RUN(out_room_undrained);
	RUN(choose);
	RUN(server_kexinit);
	RUN(bad_client);
	crypto_sig_key_free(host_key);
	crypto_exit();

	return test_result();
}
