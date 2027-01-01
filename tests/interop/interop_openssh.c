// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Interop with OpenSSH: sshd -i, as built by tests/ext/openssh.sh,
 * runs as this user behind the command transport, as OpenSSH's own
 * regression tests run it.
 *
 * usage: interop_openssh DIR, the directory that script built in.
 */

#include <errno.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../unit/test.h"
#include "../lib/tclient.h"
#include "client/hostkey.h"
#include "client/keyfile.h"
#include "core/ssh.h"
#include "core/userauth.h"
#include "util/buf.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.6p2"
#define WAIT_MS		10000
/* How often to look into sshd's log. */
#define LOG_POLL_MS	10

static const char *dir;
static char run_dir[4096];
static char peer_path[4096];

/* Write a config with @extra lines, and start sshd -i with it. */
static void start(struct tclient *c, const char *name, const char *extra,
		  const char *host_key)
{
	char cfg[4352], log[4352], cmd[16384];
	FILE *f;

	snprintf(cfg, sizeof(cfg), "%s/%s.cfg", run_dir, name);
	snprintf(log, sizeof(log), "%s/%s.log", run_dir, name);

	/* sshd adds to it. */
	unlink(log);
	f = fopen(cfg, "w");
	CHECK(f);

	if (!f)
		exit(EXIT_FAILURE);

	fprintf(f,
		"HostKey %s/keys/%s\n"
		"PidFile none\n"
		"StrictModes no\n"
		"AuthorizedKeysFile %s/keys/user_mldsa.pub\n"
		"SshdSessionPath %s/" OPENSSH "/sshd-session\n"
		"SshdAuthPath %s/" OPENSSH "/sshd-auth\n"
		"LogLevel DEBUG3\n"
		"%s",
		dir, host_key ? host_key : "host_mldsa", dir, dir, dir,
		extra ? extra : "");
	fclose(f);
	snprintf(cmd, sizeof(cmd), "%s/" OPENSSH "/sshd -i -f %s -E %s",
		 dir, cfg, log);
	CHECK_EQ(tclient_start(c, cmd, true), 0);
}

static int b64(char ch)
{
	static const char set[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const char *p;

	p = strchr(set, ch);

	return ch && p ? p - set : -1;
}

/* The public key from an OpenSSH .pub file's blob. */
static void read_pub(const char *name, uint8_t *pub)
{
	unsigned int acc = 0, bits = 0;
	size_t n = 0, s_len, key_len;
	static char line[8192];
	const uint8_t *s, *key;
	char path[4352], *p;
	uint8_t blob[4096];
	struct rd r;
	FILE *f;

	snprintf(path, sizeof(path), "%s/keys/%s", dir, name);
	f = fopen(path, "r");
	CHECK(f && fgets(line, sizeof(line), f));

	if (f)
		fclose(f);

	p = strchr(line, ' ');
	for (p = p ? p + 1 : line; b64(*p) >= 0 && n < sizeof(blob); p++) {
		acc = acc << 6 | b64(*p);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			blob[n++] = acc >> bits;
		}
	}

	rd_init(&r, blob, n);
	CHECK_EQ(rd_string(&r, &s, &s_len), 0);
	CHECK(s_len == strlen(KEX_HOST_KEY_ALG) &&
	      !memcmp(s, KEX_HOST_KEY_ALG, s_len));
	CHECK_EQ(rd_string(&r, &key, &key_len), 0);
	CHECK_EQ(key_len, CRYPTO_SIG_PUB_LEN);

	if (key_len == CRYPTO_SIG_PUB_LEN)
		memcpy(pub, key, key_len);
}

/* A message of @type with string arguments, NULL-terminated. */
static int send_strings(struct tclient *c, int type, ...)
{
	const char *s;
	struct buf b;
	va_list ap;
	int err;

	buf_init(&b, 4096);
	err = buf_put_u8(&b, type);
	va_start(ap, type);

	while (!err && (s = va_arg(ap, const char *)))
		err = buf_put_cstring(&b, s);

	va_end(ap);

	if (!err)
		err = tclient_send(c, b.data, b.len);

	buf_free(&b);

	return err;
}

/* The next message must be of @type. */
static void expect(struct tclient *c, uint8_t type)
{
	const uint8_t *pl;
	size_t len;
	int err;

	err = tclient_next(c, &pl, &len, WAIT_MS);
	CHECK_EQ(err, 0);

	if (!err) {
		if (pl[0] != type)
			fprintf(stderr, "got message %u, not %u\n", pl[0],
				type);

		CHECK_EQ(pl[0], type);
	}
}

/* ssh-userauth, then a "none" request, which fails as it should. */
static void service_and_none(struct tclient *c)
{
	CHECK_EQ(send_strings(c, SSH_MSG_SERVICE_REQUEST, "ssh-userauth",
			      NULL), 0);
	expect(c, SSH_MSG_SERVICE_ACCEPT);
	CHECK_EQ(send_strings(c, SSH_MSG_USERAUTH_REQUEST, "macssh",
			      "ssh-connection", "none", NULL), 0);
	expect(c, SSH_MSG_USERAUTH_FAILURE);
}

/* The exchange, EXT_INFO, and the service over the new keys. */
TEST(exchange)
{
	uint8_t pub[CRYPTO_SIG_PUB_LEN];
	static const struct {
		const char *ciphers;
		enum crypto_aead_alg want;
	} cases[] = {
		{ NULL, CRYPTO_AES256_GCM },
		{ "Ciphers " KEX_CHACHA20 "\n", CRYPTO_CHACHA20_POLY1305 },
		{ "Ciphers aes128-ctr," KEX_AES256_GCM "\n",
		  CRYPTO_AES256_GCM },
	};

	read_pub("host_mldsa.pub", pub);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct tclient c;

		start(&c, "exchange", cases[i].ciphers, NULL);
		CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
		CHECK(!strncmp(c.v.peer, "SSH-2.0-OpenSSH_10.6", 20));
		CHECK_EQ(c.host_key_calls, 1);
		CHECK_MEM(c.host_pub, pub, sizeof(pub));
		CHECK_EQ(c.k.algs.cipher_c2s, cases[i].want);
		CHECK_EQ(c.k.algs.cipher_s2c, cases[i].want);
		service_and_none(&c);

		/* EXT_INFO came first, before anything of the session. */
		CHECK(c.k.ext_info && c.k.ext_sig_alg && c.k.ext_ping);
		tclient_stop(&c);
	}
}

/*
 * OpenSSH takes no KEXINIT before authentication: it answers with
 * UNIMPLEMENTED. Rekeys are tested once there is a login.
 */
TEST(no_rekey_before_auth)
{
	struct tclient c;

	start(&c, "rekey", NULL, NULL);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
	CHECK_EQ(send_strings(&c, SSH_MSG_SERVICE_REQUEST, "ssh-userauth",
			      NULL), 0);
	expect(&c, SSH_MSG_SERVICE_ACCEPT);
	CHECK_EQ(kex_rekey(&c.k), 0);
	expect(&c, SSH_MSG_UNIMPLEMENTED);
	tclient_stop(&c);
}

/* What we refuse in the server's KEXINIT, before sending anything more. */
TEST(refusals)
{
	static const struct {
		const char *name, *extra, *host_key;
		enum kex_refusal why;
	} cases[] = {
		{ "curve25519", "KexAlgorithms curve25519-sha256\n", NULL,
		  KEX_NO_METHOD },
		{ "sntrup", "KexAlgorithms sntrup761x25519-sha512\n", NULL,
		  KEX_NO_METHOD },
		{ "ed25519", NULL, "host_ed25519", KEX_NO_HOST_KEY },
		{ "ctr", "Ciphers aes128-ctr,aes256-ctr\n", NULL,
		  KEX_NO_CIPHER_C2S },
		{ "aes128gcm", "Ciphers aes128-gcm@openssh.com\n", NULL,
		  KEX_NO_CIPHER_C2S },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		struct tclient c;

		start(&c, cases[i].name, cases[i].extra, cases[i].host_key);
		CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), -EPERM);
		CHECK_EQ(c.k.why, cases[i].why);
		CHECK_EQ(c.host_key_calls, 0);
		tclient_stop(&c);
	}
}

/* A refused host key ends it, and nothing goes out under the keys. */
TEST(host_key_refused)
{
	struct tclient c;

	start(&c, "refused", NULL, NULL);
	c.host_key_ret = -EACCES;
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), -EACCES);
	CHECK_EQ(c.k.why, KEX_HOST_KEY_REFUSED);
	CHECK(!c.p.send_kex_done);
	tclient_stop(&c);
}

/* The server's DISCONNECT comes through, with its reason. */
TEST(disconnect)
{
	const uint8_t *pl, *reason;
	size_t len, reason_len;
	struct tclient c;
	uint32_t code;
	uint8_t type;
	struct rd r;

	start(&c, "disconnect", NULL, NULL);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
	CHECK_EQ(send_strings(&c, SSH_MSG_SERVICE_REQUEST, "no-such-service",
			      NULL), 0);
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), 0);
	rd_init(&r, pl, len);
	CHECK_EQ(rd_u8(&r, &type), 0);
	CHECK_EQ(type, SSH_MSG_DISCONNECT);
	CHECK_EQ(rd_u32(&r, &code), 0);
	CHECK_EQ(rd_string(&r, &reason, &reason_len), 0);
	CHECK(reason_len >= 19 && !memcmp(reason, "bad service request", 19));
	CHECK_EQ(tclient_next(&c, &pl, &len, WAIT_MS), -ECONNRESET);
	tclient_stop(&c);
}

static int sign_with(void *arg, const uint8_t *pub, const uint8_t *data,
		     size_t len, uint8_t sig[CRYPTO_SIG_LEN])
{
	return crypto_sig_sign(arg, data, len, sig, CRYPTO_SIG_LEN);
}

/* Messages to user authentication until it has news, or an error. */
static int auth_news(struct tclient *c, struct userauth *ua)
{
	const uint8_t *pl;
	size_t len;
	int ret;

	for (;;) {
		ret = tclient_next(c, &pl, &len, WAIT_MS);
		if (ret)
			return ret;

		ret = userauth_recv(ua, pl, len);

		/* OpenSSH sends EXT_INFO again before success. */
		if (ret == USERAUTH_PASS && pl[0] == SSH_MSG_EXT_INFO)
			continue;

		if (ret == USERAUTH_PASS)
			return -EPROTO;

		if (ret != USERAUTH_WAIT)
			return ret;
	}
}

/*
 * Whether sshd says in its log @name, soon, that it has accepted the key
 * with the fingerprint @fp.
 */
static bool accepted(const char *name, const char *fp)
{
	char path[4352], text[65536];

	snprintf(path, sizeof(path), "%s/%s.log", run_dir, name);

	for (int ms = 0; ms < WAIT_MS; ms += LOG_POLL_MS) {
		FILE *f = fopen(path, "r");
		size_t n = 0;
		char *line;

		if (f) {
			n = fread(text, 1, sizeof(text) - 1, f);
			fclose(f);
		}

		text[n] = '\0';
		line = strstr(text, "Accepted publickey for ");
		if (line && strchr(line, '\n')) {
			*strchr(line, '\n') = '\0';
			return strstr(line, fp);
		}

		usleep(LOG_POLL_MS * 1000);
	}

	return false;
}

/* A key sshd does not list is refused; the user's is taken. */
TEST(userauth)
{
	uint8_t other_pub[CRYPTO_SIG_PUB_LEN], other_priv[CRYPTO_SIG_PRIV_LEN];
	struct passwd *pw = getpwuid(getuid());
	char path[4352], fp[HOSTKEY_FP_SIZE];
	struct crypto_sig_key *key, *other;
	struct userauth ua;
	struct tclient c;
	struct keyfile k;

	snprintf(path, sizeof(path), "%s/keys/user_mldsa", dir);
	CHECK_EQ(keyfile_read(path, &k), 0);
	CHECK_EQ(crypto_sig_key_new(&key, k.priv, sizeof(k.priv)), 0);
	CHECK_EQ(crypto_sig_key_generate(&other, other_priv,
					 sizeof(other_priv)), 0);
	CHECK_EQ(crypto_sig_key_public(other, other_pub, sizeof(other_pub)),
		 0);
	CHECK(pw);

	if (!pw)
		return;

	start(&c, "userauth", NULL, NULL);
	CHECK_EQ(tclient_keyed(&c, 1, WAIT_MS), 0);
	CHECK_EQ(userauth_setup(&ua, &c.p, &c.k, pw->pw_name, sign_with, key),
		 0);
	CHECK_EQ(userauth_start(&ua), 0);
	CHECK_EQ(auth_news(&c, &ua), USERAUTH_NEXT_KEY);
	CHECK(strstr(ua.methods, "publickey"));
	CHECK_EQ(userauth_try(&ua, other_pub), 0);
	CHECK_EQ(auth_news(&c, &ua), USERAUTH_NEXT_KEY);
	CHECK_EQ(userauth_try(&ua, k.pub), 0);
	CHECK_EQ(auth_news(&c, &ua), USERAUTH_DONE);

	/* sshd says so too, before we go: then it may end. */
	CHECK_EQ(hostkey_fingerprint(k.pub, fp), 0);
	CHECK(accepted("userauth", fp));
	tclient_stop(&c);
	crypto_sig_key_free(key);
	crypto_sig_key_free(other);
	mem_wipe(other_priv, sizeof(other_priv));
	keyfile_wipe(&k);
}

/* What our server sends after the exchange, then a DISCONNECT. */
#define SERVER_SCRIPT							\
	"version\n"							\
	"expect-version\n"						\
	"kex\n"								\
	"expect 7\n"							\
	"expect 5\n"							\
	"packet 06 0000000c 7373682d7573657261757468\n"			\
	"expect 50\n"							\
	"packet 01 0000000b 00000003 627965 00000000\n"			\
	"sleep 500\n"

/*
 * OpenSSH's client against our server, the peer: the exchange, its
 * EXT_INFO and ours, and messages each way under the keys.
 */
TEST(server)
{
	static const char *const want[] = {
		"kex: algorithm: mlkem768x25519-sha256",
		"kex: host key algorithm: ssh-mldsa44-ed25519",
		"server-sig-algs=<ssh-mldsa44-ed25519>",
		"SSH2_MSG_SERVICE_ACCEPT received",
		"Received disconnect from UNKNOWN port 65535:11: bye",
	};
	char script[4352], cmd[16384];
	static char out[1 << 20];
	static const struct {
		const char *ciphers, *want;
	} cases[] = {
		{ NULL, "server->client cipher: " KEX_CHACHA20 },
		{ KEX_AES256_GCM, "server->client cipher: " KEX_AES256_GCM },
		{ KEX_CHACHA20, "client->server cipher: " KEX_CHACHA20 },
	};
	size_t n;
	FILE *f;

	snprintf(script, sizeof(script), "%s/server.script", run_dir);
	f = fopen(script, "w");
	CHECK(f && fputs(SERVER_SCRIPT, f) >= 0);

	if (f)
		fclose(f);

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *c = "", *opt = "";

		if (cases[i].ciphers) {
			c = cases[i].ciphers;
			opt = "-c ";
		}

		snprintf(cmd, sizeof(cmd),
			 "%s/" OPENSSH "/ssh -F none -vv"
			 " -o 'ProxyCommand=%s %s'"
			 " -o UserKnownHostsFile=/dev/null"
			 " -o GlobalKnownHostsFile=/dev/null"
			 " -o StrictHostKeyChecking=no -o BatchMode=yes"
			 " -o IdentityAgent=none -o IdentitiesOnly=yes"
			 " %s%s macssh-peer true 2>&1",
			 dir, peer_path, script, opt, c);
		f = popen(cmd, "r");
		CHECK(f);

		if (!f)
			continue;

		n = fread(out, 1, sizeof(out) - 1, f);
		out[n] = 0;
		pclose(f);

		for (size_t j = 0; j < ARRAY_SIZE(want); j++)
			CHECK(strstr(out, want[j]));

		CHECK(strstr(out, cases[i].want));
		CHECK(!strstr(out, "peer: "));

		if (test_failures)
			fputs(out, stderr);
	}
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');

	if (argc != 2) {
		fputs("usage: interop_openssh DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];

	/* The peer is built in ../tests from here. */
	snprintf(peer_path, sizeof(peer_path), "%.*s../tests/macssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);

	if (crypto_init())
		return EXIT_FAILURE;

	RUN(exchange);
	RUN(no_rekey_before_auth);
	RUN(refusals);
	RUN(host_key_refused);
	RUN(disconnect);
	RUN(userauth);
	RUN(server);
	crypto_exit();

	return test_result();
}
