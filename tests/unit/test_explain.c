// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdint.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/explain.h"
#include "client/hostkey.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

#define DIR_SIZE	TEST_DIR_MAX
#define PATH_SIZE	(DIR_SIZE + 32)
#define SAID_MAX	8192
#define COOKIE_LEN	16
#define TIMEOUT		5
#define UNKNOWN_CODE	99

/* OpenSSH 10.6's lists, and others for the refusals. */
#define KEX_OPENSSH	"mlkem768x25519-sha256,curve25519-sha256," \
			"kex-strict-s-v00@openssh.com"
#define HOSTKEY_OPENSSH	"ssh-mldsa44-ed25519,ssh-ed25519"
#define CIPHER_OPENSSH	"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"

static char dir[DIR_SIZE], known[PATH_SIZE];
static char said[SAID_MAX];

/* The lists of a KEXINIT, OpenSSH's unless changed. */
struct lists {
	const char *list[KEX_LISTS];
	bool guess;
};

static void openssh_lists(struct lists *l)
{
	memset(l, 0, sizeof(*l));
	l->list[KEX_LIST_KEX] = KEX_OPENSSH;
	l->list[KEX_LIST_HOST_KEY] = HOSTKEY_OPENSSH;
	l->list[KEX_LIST_CIPHER_C2S] = CIPHER_OPENSSH;
	l->list[KEX_LIST_CIPHER_S2C] = CIPHER_OPENSSH;
	l->list[KEX_LIST_MAC_C2S] = "hmac-sha2-256";
	l->list[KEX_LIST_MAC_S2C] = "hmac-sha2-256";
	l->list[KEX_LIST_COMP_C2S] = "none,zlib@openssh.com";
	l->list[KEX_LIST_COMP_S2C] = "none,zlib@openssh.com";
	l->list[KEX_LIST_LANG_C2S] = "";
	l->list[KEX_LIST_LANG_S2C] = "";
}

/* A connection's state as the tests want it, with a config. */
struct state {
	struct config cfg;
	struct conn c;
};

static void setup(struct state *s, const struct lists *l)
{
	config_init(&s->cfg);
	CHECK_EQ(config_option(&s->cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_finish(&s->cfg, "example.org", NULL, dir, "u"), 0);

	/* Only the test's file. */
	for (size_t i = 0; i < s->cfg.user_known_hosts.n; i++)
		free(s->cfg.user_known_hosts.path[i]);

	s->cfg.user_known_hosts.path[0] = strdup(known);
	s->cfg.user_known_hosts.n = 1;
	memset(&s->c, 0, sizeof(s->c));
	s->c.cfg = &s->cfg;
	strcpy(s->c.name, "example.org");
	buf_init(&s->c.kexinit, PACKET_LEN_MAX);
	s->c.v.done = true;

	if (!l)
		return;

	CHECK_EQ(buf_put_u8(&s->c.kexinit, SSH_MSG_KEXINIT), 0);

	for (int i = 0; i < COOKIE_LEN; i++)
		CHECK_EQ(buf_put_u8(&s->c.kexinit, 0), 0);

	for (int i = 0; i < KEX_LISTS; i++)
		CHECK_EQ(buf_put_cstring(&s->c.kexinit, l->list[i]), 0);

	CHECK_EQ(buf_put_bool(&s->c.kexinit, l->guess), 0);
	CHECK_EQ(buf_put_u32(&s->c.kexinit, 0), 0);
}

static void teardown(struct state *s)
{
	buf_free(&s->c.kexinit);
	config_free(&s->cfg);
}

/* Run @fn on @c with stderr going to said. */
static void capture(void (*explain)(const struct conn *, int),
		    void (*verdict)(const struct conn *), const struct conn *c,
		    int err)
{
	FILE *tmp = tmpfile();
	int saved;
	size_t n;

	saved = dup(STDERR_FILENO);
	CHECK(tmp && saved >= 0);
	fflush(stderr);
	dup2(fileno(tmp), STDERR_FILENO);

	if (explain)
		explain(c, err);
	else
		verdict(c);

	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(tmp);
	n = fread(said, 1, sizeof(said) - 1, tmp);
	said[n] = '\0';
	fclose(tmp);
}

static void explain(const struct conn *c, int err)
{
	capture(conn_explain, NULL, c, err);
}

static void has(const char *what)
{
	if (!strstr(said, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, said);

	CHECK(strstr(said, what));
}

static void lacks(const char *what)
{
	if (strstr(said, what))
		fprintf(stderr, "did not want \"%s\" in: %s\n", what, said);

	CHECK(!strstr(said, what));
}

/* Refuse with @why, the server's lists being @l. */
static void refuse(const struct lists *l, enum kex_refusal why)
{
	struct state s;

	setup(&s, l);
	s.c.k.why = why;
	explain(&s.c, -EPERM);
	teardown(&s);
}

TEST(no_method)
{
	struct lists l;

	openssh_lists(&l);
	l.list[KEX_LIST_KEX] = "curve25519-sha256,"
			       "sntrup761x25519-sha512@openssh.com,"
			       "kex-strict-s-v00@openssh.com";
	refuse(&l, KEX_NO_METHOD);
	has("example.org has no post-quantum key exchange in common");
	has("mlkem768x25519-sha256, which OpenSSH has from 9.9");
	has("offers key exchange: curve25519-sha256,sntrup761x25519-sha512@");
	has("OpenSSH 8.5 to 9.8");
	l.list[KEX_LIST_KEX] = "sntrup761x25519-sha512";
	refuse(&l, KEX_NO_METHOD);
	has("OpenSSH 8.5 to 9.8");
	l.list[KEX_LIST_KEX] = "curve25519-sha256";
	refuse(&l, KEX_NO_METHOD);
	lacks("8.5");
	l.list[KEX_LIST_KEX] = "";
	refuse(&l, KEX_NO_METHOD);
	has("example.org offers no key exchange");
}

TEST(lacks_others)
{
	struct lists l;

	openssh_lists(&l);
	l.list[KEX_LIST_HOST_KEY] = "ssh-ed25519,rsa-sha2-512";
	refuse(&l, KEX_NO_HOST_KEY);
	has("has no post-quantum host key: macSSH needs ssh-mldsa44-ed25519");
	has("which OpenSSH has from 10.6 (ssh-keygen -t mldsa44-ed25519");
	has("offers host keys: ssh-ed25519,rsa-sha2-512");

	openssh_lists(&l);
	l.list[KEX_LIST_CIPHER_C2S] = "aes128-ctr";
	refuse(&l, KEX_NO_CIPHER_C2S);
	has("no cipher in common to the server");
	has("offers ciphers: aes128-ctr");
	openssh_lists(&l);
	l.list[KEX_LIST_CIPHER_S2C] = "aes128-gcm@openssh.com";
	refuse(&l, KEX_NO_CIPHER_S2C);
	has("no cipher in common from the server");
	has("offers ciphers: aes128-gcm@openssh.com");

	openssh_lists(&l);
	l.list[KEX_LIST_COMP_S2C] = "zlib@openssh.com";
	refuse(&l, KEX_NO_COMPRESSION);
	has("does not offer to go without compression");
	has("offers compression: zlib@openssh.com");

	openssh_lists(&l);
	refuse(&l, KEX_NO_STRICT);
	has("does not offer strict key exchange");
	has("CVE-2023-48795");
	l.guess = true;
	refuse(&l, KEX_GUESS);
	has("said a guessed packet of mlkem768x25519-sha256 follows");
}

/* A long list is cut. Names are printable, as rd_name_list() checks. */
TEST(lists_shown)
{
	char long_list[2 * EXPLAIN_LIST_MAX];
	struct lists l;

	for (size_t i = 0; i + 1 < sizeof(long_list); i++)
		long_list[i] = i % 2 ? ',' : 'a';

	long_list[sizeof(long_list) - 1] = '\0';
	openssh_lists(&l);
	l.list[KEX_LIST_HOST_KEY] = long_list;
	refuse(&l, KEX_NO_HOST_KEY);
	has("offers host keys: a,a,a");
	has("...\n");
	CHECK_EQ(strlen(strstr(said, "a,a,a")),
		 EXPLAIN_LIST_MAX + strlen("...\n"));
}

/* known_hosts with @before, a line that is too long, and @after. */
static void put_endless(const char *before, const char *after)
{
	FILE *f = fopen(known, "w");

	CHECK(f);

	if (!f)
		return;

	fprintf(f, "%s\n#%*s\n%s\n", before, KH_LINE_MAX, "", after);
	CHECK_EQ(fclose(f), 0);
}

/* A host known with ML-DSA that now lacks it may be under attack. */
TEST(known_pq)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN] = { 0x42 };
	char line[KH_ENTRY_MAX];
	struct lists l;
	FILE *f;

	CHECK_EQ(kh_entry(line, "example.org", pub, false), 0);
	f = fopen(known, "w");
	CHECK(f);

	if (f) {
		fprintf(f, "%s\n", line);
		fclose(f);
	}

	openssh_lists(&l);
	l.list[KEX_LIST_HOST_KEY] = "ssh-ed25519";
	refuse(&l, KEX_NO_HOST_KEY);
	has("example.org has a post-quantum host key in ");
	has(known);
	has(":1: the server no longer offers what it did");
	refuse(&l, KEX_NO_STRICT);
	has("has a post-quantum host key in ");
	refuse(&l, KEX_BAD_SIGNATURE);
	lacks("has a post-quantum host key in ");

	/* A line that is too long hides what follows, not what it is after. */
	put_endless(line, "");
	refuse(&l, KEX_NO_HOST_KEY);
	has(":1: the server no longer offers what it did");
	lacks("could not be read");
	put_endless("", line);
	refuse(&l, KEX_NO_HOST_KEY);
	has(" could not be read to its end, so it is not known whether "
	    "example.org had a post-quantum host key before\n");
	lacks("has a post-quantum host key in ");

	/* A line whose key cannot be read shows it as well. */
	f = fopen(known, "w");
	CHECK(f && fputs("\nexample.org " KEX_HOST_KEY_ALG "\n", f) >= 0);
	CHECK(f && !fclose(f));
	refuse(&l, KEX_NO_HOST_KEY);
	has("example.org has a post-quantum host key in ");
	has(":2: the server no longer offers what it did");

	/* But not before one that can, nor if it does not say what it was. */
	f = fopen(known, "w");
	CHECK(f && fprintf(f, "example.org " KEX_HOST_KEY_ALG "\n%s\n",
			   line) > 0);
	CHECK(f && !fclose(f));
	refuse(&l, KEX_NO_HOST_KEY);
	has(":2: the server no longer offers what it did");
	f = fopen(known, "w");
	CHECK(f && fputs("example.org\nexample.org ssh-\n", f) >= 0);
	CHECK(f && !fclose(f));
	refuse(&l, KEX_NO_HOST_KEY);
	lacks("has a post-quantum host key in ");
	unlink(known);
	refuse(&l, KEX_NO_HOST_KEY);
	lacks("has a post-quantum host key in ");
	lacks("could not be read");
}

TEST(kex_errors)
{
	refuse(NULL, KEX_BAD_HOST_KEY);
	has("example.org sent a malformed host key");
	refuse(NULL, KEX_BAD_SIGNATURE);
	has("signature on the key exchange does not verify");
	refuse(NULL, KEX_HOST_KEY_CHANGED);
	has("the host key changed within the connection");

	/* The host key check spoke already. */
	refuse(NULL, KEX_HOST_KEY_REFUSED);
	CHECK(!said[0]);

	/* No KEXINIT kept: the reason, without the lists. */
	refuse(NULL, KEX_NO_METHOD);
	has("no post-quantum key exchange in common");
	lacks("offers");
}

TEST(disconnect)
{
	struct state s;

	setup(&s, NULL);
	s.c.disconnected = true;
	s.c.disconnect_code = SSH_DISCONNECT_PROTOCOL_ERROR;
	strcpy(s.c.disconnect_text, "go away\n");
	explain(&s.c, -ECONNRESET);
	has("example.org closed the connection: protocol error (2): "
	    "\"go away\\x0a\"");
	has("not authenticated");
	s.c.disconnect_keyed = true;
	s.c.disconnect_code = UNKNOWN_CODE;
	s.c.disconnect_text[0] = '\0';
	explain(&s.c, -ECONNRESET);
	has("closed the connection: unknown reason (99)\n");
	lacks("not authenticated");

	/* Code 0 has no name either. */
	s.c.disconnect_code = 0;
	explain(&s.c, -ECONNRESET);
	has("closed the connection: unknown reason (0)\n");
	teardown(&s);
}

#define LOST	"org: the connection was lost: "

/* The kernel gives up as well, in its own time: that is not our limit. */
TEST(timeouts)
{
	static const struct {
		uint64_t deadline;
		bool version_done;
		unsigned int keyed;
		const char *msg;
	} cases[] = {
		/* Passed, as any time but 0 has. */
		{ 1, false, 0, "org: no answer within 5 s (ConnectTimeout)\n" },
		{ 1, true, 0, "org: no answer within 5 s (ConnectTimeout)\n" },
		/* None, one to come, and one that ended with the keys. */
		{ 0, false, 0, "org: Connection timed out\n" },
		{ UINT64_MAX, false, 0, "org: Connection timed out\n" },
		{ UINT64_MAX, true, 0, LOST "Connection timed out\n" },
		{ 1, true, 1, LOST "Connection timed out\n" },
	};
	struct transport *t;
	struct state s;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		setup(&s, NULL);
		s.cfg.connect_timeout = TIMEOUT;
		s.c.deadline = cases[i].deadline;
		s.c.v.done = cases[i].version_done;
		s.c.k.done = cases[i].keyed;
		explain(&s.c, -ETIMEDOUT);
		has(cases[i].msg);
		teardown(&s);
	}

	/* If no address took us, the one that ran out of time is said. */
	setup(&s, NULL);
	s.cfg.connect_timeout = TIMEOUT;
	s.c.deadline = 1;
	CHECK_EQ(transport_tcp_new(&t, "::1", "22", 0), 0);
	t->state = TRANSPORT_FAILED;
	strcpy(t->desc, "h port 22 (::1)");
	strcpy(t->why, strerror(ETIMEDOUT));
	s.c.t = t;
	explain(&s.c, -ETIMEDOUT);
	has("error: h port 22 (::1): no answer within 5 s (ConnectTimeout)\n");

	/* A reset before we saw it connect is no word of the server's. */
	strcpy(t->why, strerror(ECONNRESET));
	explain(&s.c, -ECONNRESET);
	has("error: h port 22 (::1): Connection reset by peer\n");

	/* Once connected, it is the host that does not answer. */
	t->state = TRANSPORT_OPEN;
	t->why[0] = '\0';
	explain(&s.c, -ETIMEDOUT);
	has("error: example.org: no answer within 5 s (ConnectTimeout)\n");

	/* Or the kernel gives up on an address, without a limit of ours. */
	t->state = TRANSPORT_FAILED;
	strcpy(t->why, strerror(ETIMEDOUT));
	s.cfg.connect_timeout = 0;
	s.c.deadline = 0;
	explain(&s.c, -ETIMEDOUT);
	has("error: h port 22 (::1): Connection timed out\n");
	transport_close(t);
	teardown(&s);
}

TEST(errors)
{
	static const struct {
		int err;
		bool version_done;
		const char *msg;
	} cases[] = {
		{ -EPROTONOSUPPORT, false, "does not speak SSH 2.0" },
		{ -EBADMSG, false, "did not send a valid SSH identification" },
		{ -EMSGSIZE, false, "did not send a valid SSH identification" },
		{ -EBADMSG, true, "failed its integrity check" },
		{ -EPROTO, true, "sent a message out of order" },
		{ -ECONNRESET, false, "closed the connection before" },
		{ -ECONNRESET, true, "closed the connection\n" },
		{ -ECONNREFUSED, false, "example.org: Connection refused" },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct state s;

		setup(&s, NULL);
		s.cfg.connect_timeout = TIMEOUT;
		s.c.v.done = cases[i].version_done;
		explain(&s.c, cases[i].err);
		has(cases[i].msg);
		teardown(&s);
	}

	/* A proxy command that was not run, for what the variable holds. */
	{
		struct state s;

		setup(&s, NULL);
		CHECK_EQ(setenv(TRANSPORT_DEPTH_ENV, "", 1), 0);
		explain(&s.c, -EMLINK);
		has("example.org: ProxyCommand not run: SSH_PROXY_DEPTH is "
		    "\"\", not a number below 32: ");
		CHECK_EQ(unsetenv(TRANSPORT_DEPTH_ENV), 0);
		teardown(&s);
	}

	/* No connection came about: the transport has the reason. */
	{
		struct state s;
		int err;

		setup(&s, NULL);
		CHECK_EQ(transport_tcp_new(&s.c.t, "::1", "no-such-service",
					   0), 0);
		err = transport_connect(s.c.t);
		CHECK_EQ(err, -ENOENT);
		explain(&s.c, err);
		has("error: ::1 port no-such-service: ");
		lacks(strerror(ENOENT));

		/* One that did, and was lost before the server spoke. */
		s.c.t->why[0] = '\0';
		s.c.v.done = false;
		s.c.lost = -EHOSTUNREACH;
		explain(&s.c, -ENOLINK);
		has("error: example.org: No route to host\n");
		transport_close(s.c.t);
		teardown(&s);
	}

	/* A key exchange message the kex code could not parse. */
	{
		struct state s;

		setup(&s, NULL);
		s.c.k.err = -EBADMSG;
		explain(&s.c, -EBADMSG);
		has("example.org sent a malformed key exchange message");
		lacks("tampered");
		teardown(&s);
	}

	/* conn_open() said it already. */
	{
		struct state s;

		setup(&s, NULL);
		s.c.name[0] = '\0';
		explain(&s.c, -EINVAL);
		CHECK(!said[0]);
		teardown(&s);
	}
}

TEST(verdict)
{
	char fp[HOSTKEY_FP_SIZE];
	static const struct {
		enum conn_key key;
		const char *where;
	} cases[] = {
		{ CONN_KEY_KNOWN, "(known, /k:3)" },
		{ CONN_KEY_ADDED, "(added to " },
		{ CONN_KEY_UNSAVED, "(taken, not saved)" },
		{ CONN_KEY_PROBED, "(not in known_hosts)" },
	};
	struct state s;

	setup(&s, NULL);
	s.c.host_pub[0] = 1;
	CHECK_EQ(hostkey_fingerprint(s.c.host_pub, fp), 0);
	s.c.kh.at.file = "/k";
	s.c.kh.at.line = 3;

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		s.c.key = cases[i].key;
		capture(NULL, conn_verdict, &s.c, 0);
		has("example.org: post-quantum: mlkem768x25519-sha256, host "
		    "key ssh-mldsa44-ed25519 SHA256:");
		has(fp);
		has(cases[i].where);
		has(", aes256-gcm@openssh.com, strict key exchange\n");
	}

	s.c.k.algs.cipher_s2c = CRYPTO_CHACHA20_POLY1305;
	capture(NULL, conn_verdict, &s.c, 0);
	has("aes256-gcm@openssh.com out, chacha20-poly1305@openssh.com in");

	/* At LOG_INFO: -q hides it. */
	log_set_level(LOG_ERR);
	capture(NULL, conn_verdict, &s.c, 0);
	CHECK(!said[0]);
	log_set_level(LOG_INFO);
	teardown(&s);
}

int main(void)
{
	test_tmpdir(dir, sizeof(dir), "test_explain");

	if (crypto_init())
		return EXIT_FAILURE;

	snprintf(known, sizeof(known), "%s/known_hosts", dir);
	RUN(no_method);
	RUN(lacks_others);
	RUN(lists_shown);
	RUN(known_pq);
	RUN(kex_errors);
	RUN(disconnect);
	RUN(timeouts);
	RUN(errors);
	RUN(verdict);
	crypto_exit();

	return test_result();
}
