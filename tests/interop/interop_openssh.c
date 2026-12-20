// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Interop with OpenSSH: sshd -i, as built by tests/ext/openssh.sh,
 * runs as this user behind the command transport, as OpenSSH's own
 * regression tests run it.
 *
 * usage: interop_openssh DIR, the directory that script built in.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "../unit/test.h"
#include "../lib/tclient.h"
#include "core/ssh.h"
#include "util/buf.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.6p2"
#define WAIT_MS		10000

static const char *dir;
static char run_dir[4096];

/* Write a config with @extra lines, and start sshd -i with it. */
static void start(struct tclient *c, const char *name, const char *extra,
		  const char *host_key)
{
	char cfg[4352], log[4352], cmd[16384];
	FILE *f;

	snprintf(cfg, sizeof(cfg), "%s/%s.cfg", run_dir, name);
	snprintf(log, sizeof(log), "%s/%s.log", run_dir, name);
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
	const char *p = strchr(set, ch);

	return ch && p ? p - set : -1;
}

/* The public key from an OpenSSH .pub file's blob. */
static void read_pub(const char *name, uint8_t *pub)
{
	static char line[8192];
	uint8_t blob[4096];
	const uint8_t *s, *key;
	size_t n = 0, s_len, key_len;
	char path[4352], *p;
	unsigned int acc = 0, bits = 0;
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
	int err = tclient_next(c, &pl, &len, WAIT_MS);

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
	static const struct {
		const char *ciphers;
		enum crypto_aead_alg want;
	} cases[] = {
		{ NULL, CRYPTO_AES256_GCM },
		{ "Ciphers " KEX_CHACHA20 "\n", CRYPTO_CHACHA20_POLY1305 },
		{ "Ciphers aes128-ctr," KEX_AES256_GCM "\n",
		  CRYPTO_AES256_GCM },
	};
	uint8_t pub[CRYPTO_SIG_PUB_LEN];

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
	uint32_t code;
	struct tclient c;
	struct rd r;
	uint8_t type;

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

int main(int argc, char **argv)
{
	if (argc != 2) {
		fputs("usage: interop_openssh DIR\n", stderr);
		return EXIT_FAILURE;
	}
	dir = argv[1];
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);
	if (crypto_init())
		return EXIT_FAILURE;
	RUN(exchange);
	RUN(no_rekey_before_auth);
	RUN(refusals);
	RUN(host_key_refused);
	RUN(disconnect);
	crypto_exit();

	return test_result();
}
