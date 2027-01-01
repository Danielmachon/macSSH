// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The version exchange and the packet layer against the scripted peer,
 * tests/peer, over the command transport.
 */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#include "test.h"
#include "../lib/tclient.h"
#include "core/kex.h"
#include "core/packet.h"
#include "core/ssh.h"
#include "core/version.h"
#include "transport/transport.h"
#include "util/mem.h"

/* A KEXINIT payload: the packet layer looks only at its first byte. */
#define KEXINIT_HEX	"1400112233445566778899aabbccddeeff" \
			"0000000000000000000000000000000000000000" \
			"0000000000000000000000000000000000000000" \
			"0000000000"

/* Long enough for any test; the peer itself gives up after 20 s. */
#define WAIT_MS		5000
/*
 * A refusal must come while the peer is still there, so that it is not
 * taken for the end of the stream: the peer stays far longer than the
 * test waits, which is long enough for a loaded machine.
 */
#define REFUSE_WAIT_MS	10000
#define PEER_STAY_MS	15000

/* Seeds for a fixed host key: 32 bytes of ML-DSA, 32 of Ed25519. */
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"

/* hostkey gives the same key in each of these runs. */
#define KEY_RUNS	2

static char peer_path[4096];

struct client {
	struct transport *t;
	struct version v;
	struct packet p;
};

static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The command that runs the peer on @script, quietly if @quiet. */
static const char *peer_cmd(const char *script, bool quiet)
{
	static char cmd[16384];
	size_t n;

	n = snprintf(cmd, sizeof(cmd), "%s -e '", peer_path);
	for (const char *s = script; *s && n < sizeof(cmd) - 32; s++) {
		/* A ' ends the quoting, is escaped, and starts it again. */
		if (*s == '\'')
			n += snprintf(cmd + n, sizeof(cmd) - n, "'\\''");
		else
			cmd[n++] = *s;
	}

	snprintf(cmd + n, sizeof(cmd) - n, "'%s", quiet ? " 2>/dev/null" : "");

	return cmd;
}

/*
 * Run the peer on @script, with its stderr dropped if @quiet, and send
 * our identification line.
 */
static void client_start(struct client *c, const char *script, bool quiet)
{
	version_init(&c->v);
	packet_init(&c->p);
	CHECK_EQ(version_put(&c->v, &c->p.out), 0);
	CHECK_EQ(transport_command_new(&c->t, peer_cmd(script, quiet)), 0);
	CHECK_EQ(transport_connect(c->t), 0);
	CHECK_EQ(transport_state(c->t), TRANSPORT_OPEN);
}

static void client_stop(struct client *c)
{
	transport_close(c->t);
	packet_free(&c->p);
}

/* Hand what waits to be sent to the transport, or drop it at its end. */
static int client_write(struct client *c)
{
	const uint8_t *data;
	size_t len;
	ssize_t n;

	packet_out(&c->p, &data, &len);
	if (!len)
		return 0;

	n = transport_write(c->t, data, len);
	if (n == -EAGAIN)
		return 0;

	/* The peer may have closed already: what it sent is still read. */
	if (n == -EPIPE || n == -ECONNRESET)
		n = len;

	if (n < 0)
		return n;

	return packet_out_done(&c->p, n);
}

/* Feed what the transport has: -ECONNRESET at the end of the stream. */
static int client_read(struct client *c)
{
	size_t len, used = 0;
	uint8_t data[4096];
	ssize_t n;
	int err;

	len = sizeof(data);
	if (c->v.done && len > packet_room(&c->p))
		len = packet_room(&c->p);

	n = transport_read(c->t, data, len);
	if (n == 0)
		return -ECONNRESET;

	if (n < 0)
		return n;

	if (!c->v.done) {
		err = version_feed(&c->v, data, n, &used);
		if (err != -EAGAIN && err)
			return err;
	}

	if (used < (size_t)n)
		return packet_feed(&c->p, data + used, n - used);

	return 0;
}

/*
 * Run until the peer's identification line is in, and with @payload,
 * until a packet is: 0, an error from either layer or the transport,
 * -ECONNRESET if the stream ended first, or -ETIMEDOUT.
 */
static int client_run(struct client *c, const uint8_t **payload,
		      size_t *len, int timeout_ms)
{
	uint64_t deadline = now_ms() + timeout_ms;
	const uint8_t *data;
	size_t out_len;
	int err;

	for (;;) {
		if (c->v.done && !payload)
			return 0;

		if (c->v.done) {
			err = packet_next(&c->p, payload, len);
			if (err != -EAGAIN)
				return err;
		}

		err = client_write(c);
		if (err)
			return err;

		err = client_read(c);
		if (err != -EAGAIN) {
			if (err)
				return err;

			continue;
		}

		if (now_ms() >= deadline)
			return -ETIMEDOUT;

		packet_out(&c->p, &data, &out_len);
		err = transport_wait(c->t, out_len, NULL, 0,
				     deadline - now_ms());
		if (err)
			return err;
	}
}

static int client_next(struct client *c, const uint8_t **payload,
		       size_t *len)
{
	return client_run(c, payload, len, WAIT_MS);
}

/* Lines before the identification, ours back, KEXINIT both ways. */
TEST(exchange)
{
	static const char *const prefixes[] = { "", "chunk 1 1\n" };
	uint8_t kexinit[128];
	size_t kexinit_len;
	char script[1024];

	kexinit_len = test_hex(KEXINIT_HEX, kexinit, sizeof(kexinit));

	for (size_t i = 0; i < ARRAY_SIZE(prefixes); i++) {
		uint64_t t0 = now_ms();
		const uint8_t *pl;
		struct client c;
		size_t len;

		/* The rest comes only once the peer has read ours. */
		snprintf(script, sizeof(script),
			 "%s"
			 "line hello\n"
			 "line Second line, not the version\n"
			 "version\n"
			 "packet " KEXINIT_HEX "\n"
			 "expect-version\n"
			 "expect 20\n"
			 "packet 1f\n"
			 "packet 15\n",
			 prefixes[i]);
		client_start(&c, script, false);
		CHECK_EQ(packet_send(&c.p, kexinit, kexinit_len), 0);
		CHECK_EQ(client_next(&c, &pl, &len), 0);
		CHECK(!strcmp(c.v.peer, c.v.local));
		CHECK_EQ(len, kexinit_len);
		CHECK_MEM(pl, kexinit, len);
		CHECK_EQ(client_next(&c, &pl, &len), 0);
		CHECK_EQ(len, 1);
		CHECK_EQ(pl[0], SSH_MSG_KEX_HYBRID_REPLY);
		CHECK_EQ(client_next(&c, &pl, &len), 0);
		CHECK_EQ(len, 1);
		CHECK_EQ(pl[0], SSH_MSG_NEWKEYS);
		CHECK(c.p.recv_kex_done);
		CHECK_EQ(client_next(&c, &pl, &len), -ECONNRESET);

		/* Over 100 bytes, each 1 ms after the last. */
		if (i == 1)
			CHECK(now_ms() - t0 >= 100);

		client_stop(&c);
	}
}

/* The peer checks what it reads: a wrong message ends it. */
TEST(peer_expect)
{
	uint8_t init = SSH_MSG_KEX_HYBRID_INIT;
	static const uint8_t init_ab[] = {
		SSH_MSG_KEX_HYBRID_INIT, 0xaa, 0xbb,
	};
	static const struct {
		const char *script;
		int want;
	} goes_on[] = {
		{ "version\nexpect-version\nexpect 30 aabb\npacket 14\n", 0 },
		{ "version\nexpect-version\nexpect 30 aa\npacket 14\n", 0 },
		{ "version\nexpect-version\nexpect 30 aa bb\npacket 14\n", 0 },
		{ "version\nexpect-version\nexpect 30 aabbcc\npacket 14\n",
		  -ECONNRESET },
		{ "version\nexpect-version\nexpect 30 aacc\npacket 14\n",
		  -ECONNRESET },
	};
	const uint8_t *pl;
	struct client c;
	size_t len;

	client_start(&c, "version\nexpect-version\nexpect 20\npacket 15\n",
		     true);
	CHECK_EQ(packet_send(&c.p, &init, 1), 0);
	CHECK_EQ(client_next(&c, &pl, &len), -ECONNRESET);
	client_stop(&c);

	/* What follows the message number: as given, or shorter. */
	for (size_t i = 0; i < ARRAY_SIZE(goes_on); i++) {
		client_start(&c, goes_on[i].script, true);
		CHECK_EQ(packet_send(&c.p, init_ab, sizeof(init_ab)), 0);
		CHECK_EQ(client_next(&c, &pl, &len), goes_on[i].want);
		client_stop(&c);
	}
}

/* Bad identification lines, each refused before the peer goes. */
TEST(bad_version)
{
	static char long_line[400];
	static const struct {
		const char *script;
		int err;
	} cases[] = {
		{ "line SSH-1.5-old\n", -EPROTONOSUPPORT },
		{ "line SSH-2.1-new\n", -EPROTONOSUPPORT },
		{ "line SSH-2.0-\n", -EBADMSG },
		{ "line SSH-2.0\n", -EBADMSG },
		/* SSH-2.0-a, NUL, CR LF */
		{ "raw 5353482d322e302d61 00 0d0a\n", -EBADMSG },
		/* The same in a line before it. */
		{ "raw 6869 00 0d0a\nversion\n", -EBADMSG },
		{ long_line, -EMSGSIZE },
	};
	char script[512];

	snprintf(long_line, sizeof(long_line), "line SSH-2.0-%0300d\n", 0);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct client c;

		snprintf(script, sizeof(script), "%ssleep %d\n",
			 cases[i].script, PEER_STAY_MS);
		client_start(&c, script, false);
		CHECK_EQ(client_run(&c, NULL, NULL, REFUSE_WAIT_MS),
			 cases[i].err);
		client_stop(&c);
	}

	/* A close before any identification line. */
	{
		struct client c;

		client_start(&c, "line hello\nclose\n", false);
		CHECK_EQ(client_run(&c, NULL, NULL, WAIT_MS), -ECONNRESET);
		CHECK(!c.v.done);
		client_stop(&c);
	}
}

/*
 * Bad packets, each refused at once, while the peer stays: before any
 * other message, and with a length or padding that cannot be right.
 */
TEST(bad_packet)
{
	static const struct {
		const char *script;
		int err;
		uint32_t seq;	/* packets taken before */
	} cases[] = {
		/* Terrapin's added message, before KEXINIT or after. */
		{ "packet 02 00000000\npacket " KEXINIT_HEX "\n", -EPROTO, 0 },
		{ "packet " KEXINIT_HEX "\npacket 02 00000000\n", -EPROTO, 1 },
		{ "packet 15\n", -EPROTO, 0 },
		/* NEWKEYS before the reply. */
		{ "packet " KEXINIT_HEX "\npacket 15\n", -EPROTO, 1 },
		/* One byte too long, sent alone: refused without the rest. */
		{ "raw 00040001\n", -EMSGSIZE, 0 },
		/* Bit 13 adds 2^18 to the length. */
		{ "flip 13\npacket " KEXINIT_HEX "\n", -EMSGSIZE, 0 },
		/* Bit 32 adds 128 to the padding length. */
		{ "flip 32\npacket " KEXINIT_HEX "\n", -EBADMSG, 0 },
		/* Bit 30 breaks the alignment. */
		{ "flip 30\npacket " KEXINIT_HEX "\n", -EBADMSG, 0 },
		/* Padding that leaves no payload. */
		{ "raw 0000000c 0b 0000000000000000000000\n", -EBADMSG, 0 },
	};
	char script[1024];

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const uint8_t *pl;
		struct client c;
		size_t len;

		snprintf(script, sizeof(script), "version\n%ssleep %d\n",
			 cases[i].script, PEER_STAY_MS);
		client_start(&c, script, false);
		while (c.p.recv_seq < cases[i].seq &&
		       !client_run(&c, &pl, &len, REFUSE_WAIT_MS))
			;

		CHECK_EQ(client_run(&c, &pl, &len, REFUSE_WAIT_MS),
			 cases[i].err);
		CHECK_EQ(c.p.recv_seq, cases[i].seq);
		client_stop(&c);
	}
}

/* A close in the middle of a packet: nothing comes out of it. */
TEST(close_mid_packet)
{
	const uint8_t *pl;
	struct client c;
	size_t len;

	client_start(&c, "version\nraw 0000004c 0a 14 0011223344\nclose\n",
		     false);
	CHECK_EQ(client_next(&c, &pl, &len), -ECONNRESET);
	CHECK(c.v.done);
	CHECK_EQ(c.p.recv_seq, 0);
	client_stop(&c);
}

/* ssh-userauth, as a string. */
#define USERAUTH_HEX	"0000000c7373682d7573657261757468"

/* The peer as a server: exchanges and rekeys both ways, then traffic. */
TEST(kex)
{
	static const uint8_t ignore[] = { SSH_MSG_IGNORE, 0, 0, 0, 0 };
	uint8_t request[] = { SSH_MSG_SERVICE_REQUEST, 0, 0, 0, 12,
			      's', 's', 'h', '-', 'u', 's', 'e', 'r', 'a',
			      'u', 't', 'h' };
	const uint8_t *pl;
	struct tclient c;
	size_t len;

	CHECK_EQ(tclient_start(&c, peer_cmd("version\n"
					    "expect-version\n"
					    "kex\n"
					    "expect 5\n"
					    "packet 06" USERAUTH_HEX "\n"
					    "kex\n"
					    "kex\n"
					    "expect 2\n"
					    "packet 01 0000000b 00000003 627965"
					    " 00000000\n"
					    "sleep 1000\n", false), true), 0);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
	CHECK_EQ(c.host_key_calls, 1);
	CHECK(c.k.ext_info && c.k.ext_sig_alg);
	CHECK_EQ(tclient_send(&c, request, sizeof(request)), 0);
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), 0);
	CHECK_EQ(pl[0], SSH_MSG_SERVICE_ACCEPT);

	/* The peer's rekey, then ours as its next one starts. */
	CHECK_EQ(tclient_keyed(&c, 2, WAIT_MS), 0);
	CHECK(kex_rekey(&c.k) == 0 || kex_busy(&c.k));
	CHECK_EQ(tclient_keyed(&c, 3, WAIT_MS), 0);
	CHECK_EQ(c.host_key_calls, 1);
	CHECK_EQ(tclient_send(&c, ignore, sizeof(ignore)), 0);
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), 0);
	CHECK_EQ(pl[0], SSH_MSG_DISCONNECT);
	CHECK_EQ(len, 1 + 4 + 4 + 3 + 4);
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), -ECONNRESET);
	tclient_stop(&c);
}

/* Each fault the peer can put in its side of the exchange. */
/* With hostkey, the peer's key is the same each time. */
TEST(host_key)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN], pub[CRYPTO_SIG_PUB_LEN];
	struct crypto_sig_key *key;
	const uint8_t *pl;
	struct tclient c;
	size_t len;

	test_hex(SEED_HEX, priv, sizeof(priv));
	CHECK_EQ(crypto_sig_key_new(&key, priv, sizeof(priv)), 0);
	CHECK_EQ(crypto_sig_key_public(key, pub, sizeof(pub)), 0);
	crypto_sig_key_free(key);

	for (int i = 0; i < KEY_RUNS; i++) {
		CHECK_EQ(tclient_start(&c, peer_cmd("version\nexpect-version\n"
						    "hostkey " SEED_HEX "\n"
						    "kex\nsleep 1000\n", false),
				       true), 0);
		CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
		CHECK_MEM(c.host_pub, pub, sizeof(pub));
		tclient_stop(&c);
	}

	/* Too short, or too late: the peer stops. */
	CHECK_EQ(tclient_start(&c, peer_cmd("version\nexpect-version\n"
					    "hostkey 0001\nkex\n", true),
			       true), 0);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), -ECONNRESET);
	tclient_stop(&c);
	CHECK_EQ(tclient_start(&c, peer_cmd("version\nexpect-version\nkex\n"
					    "hostkey " SEED_HEX "\n"
					    "sleep 1000\n", true), true), 0);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
	CHECK(memcmp(c.host_pub, pub, sizeof(pub)));
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), -ECONNRESET);
	tclient_stop(&c);
}

TEST(kex_faults)
{
	static const struct {
		const char *fault;
		int err;
		enum kex_refusal why;
	} cases[] = {
		{ "sig-flip", -EBADMSG, KEX_BAD_SIGNATURE },
		{ "sig-name", -EBADMSG, KEX_BAD_SIGNATURE },
		{ "sig-short", -EBADMSG, KEX_BAD_SIGNATURE },
		{ "key-name", -EBADMSG, KEX_BAD_HOST_KEY },
		{ "key-short", -EBADMSG, KEX_BAD_HOST_KEY },
		{ "reply-short", -EBADMSG, KEX_OK },
		{ "trailing", -EBADMSG, KEX_OK },
		{ "no-strict", -EPERM, KEX_NO_STRICT },
	};
	char script[256];

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct tclient c;

		snprintf(script, sizeof(script),
			 "version\nexpect-version\nkex %s\n",
			 cases[i].fault);
		CHECK_EQ(tclient_start(&c, peer_cmd(script, true), true), 0);
		CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), cases[i].err);
		CHECK_EQ(c.k.why, cases[i].why);
		CHECK_EQ(c.host_key_calls, 0);
		CHECK(!c.p.send_kex_done);
		tclient_stop(&c);
	}
}

/* A refused host key, and messages out of place. */
TEST(kex_order)
{
	static const struct {
		const char *script;
		int err;
	} cases[] = {
		/* The reply before any KEXINIT. */
		{ "version\nexpect-version\npacket 1f00\n", -EPROTO },
		/* NEWKEYS with no exchange running. */
		{ "version\nexpect-version\nkex\npacket 15\n", -EPROTO },
	};
	struct tclient c;

	CHECK_EQ(tclient_start(&c, peer_cmd("version\nexpect-version\n"
					    "kex\n", true), true), 0);
	c.host_key_ret = -EACCES;
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), -EACCES);
	CHECK_EQ(c.k.why, KEX_HOST_KEY_REFUSED);
	tclient_stop(&c);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		CHECK_EQ(tclient_start(&c, peer_cmd(cases[i].script, true),
				       true), 0);
		CHECK_EQ(tclient_keyed(&c, 2, WAIT_MS), cases[i].err);
		tclient_stop(&c);
	}
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);

	if (crypto_init())
		return EXIT_FAILURE;

	RUN(exchange);
	RUN(peer_expect);
	RUN(bad_version);
	RUN(bad_packet);
	RUN(close_mid_packet);
	RUN(kex);
	RUN(host_key);
	RUN(kex_faults);
	RUN(kex_order);
	crypto_exit();

	return test_result();
}
