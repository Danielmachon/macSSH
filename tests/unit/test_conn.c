// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "client/conn.h"
#include "client/hostkey.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* The peer's fixed host key: 32 bytes of ML-DSA seed, 32 of Ed25519. */
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"

#define KEXED		"version\nexpect-version\nhostkey " SEED_HEX \
			"\nkex\nsleep 2000\n"

static char peer_path[4096], dir[64], user_file[160], ssh_dir[80];
static uint8_t pub[CRYPTO_SIG_PUB_LEN], other[CRYPTO_SIG_PUB_LEN];
static char fp[HOSTKEY_FP_SIZE], other_fp[HOSTKEY_FP_SIZE];

/* What a connection said on stderr. */
static char said[8192];

struct run {
	struct config cfg;
	struct conn c;
	int err;
};

/* Write @text as the user's known_hosts, or remove it if NULL. */
static void put_known(const char *text, mode_t mode)
{
	FILE *f;

	unlink(user_file);
	if (!text)
		return;
	f = fopen(user_file, "w");
	CHECK(f);
	if (!f)
		return;
	fputs(text, f);
	fclose(f);
	CHECK_EQ(chmod(user_file, mode), 0);
}

static const char *known_text(void)
{
	static char text[4096];
	FILE *f = fopen(user_file, "r");
	size_t n = 0;

	if (f) {
		n = fread(text, 1, sizeof(text) - 1, f);
		fclose(f);
	}
	text[n] = '\0';

	return text;
}

/* A known_hosts line for @name with @key. */
static const char *line_for(const char *name, const uint8_t *key)
{
	static char line[KH_ENTRY_MAX + 1];

	CHECK_EQ(kh_entry(line, name, key, false), 0);
	strcat(line, "\n");

	return line;
}

/*
 * Connect to the peer running @script as host "testhost", with the -o
 * options in @opts (NULL-terminated), until keyed. stderr goes to said.
 */
static void run(struct run *r, const char *script, const char *const *opts,
		bool probe)
{
	struct conn_opts o = { .probe = probe, .ssh_dir = ssh_dir };
	char cmd[8192];
	FILE *tmp = tmpfile();
	int saved = dup(STDERR_FILENO);
	size_t n;

	config_init(&r->cfg);
	for (; opts && *opts; opts++)
		CHECK_EQ(config_option(&r->cfg, *opts), 0);
	CHECK_EQ(config_option(&r->cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_finish(&r->cfg, "testhost", NULL, dir, "u"), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s' 2>/dev/null", peer_path,
		 script);
	if (!r->cfg.proxy_command_set) {
		r->cfg.proxy_command = strdup(cmd);
		CHECK(r->cfg.proxy_command);
	}

	CHECK(tmp && saved >= 0);
	fflush(stderr);
	dup2(fileno(tmp), STDERR_FILENO);
	r->err = conn_open(&r->c, &r->cfg, &o);
	if (!r->err)
		r->err = conn_keyed(&r->c);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(tmp);
	n = fread(said, 1, sizeof(said) - 1, tmp);
	said[n] = '\0';
	fclose(tmp);
}

static void done(struct run *r)
{
	conn_close(&r->c);
	config_free(&r->cfg);
}

static void check_said(const char *what)
{
	if (!strstr(said, what))
		fprintf(stderr, "wanted \"%s\" in: %s\n", what, said);
	CHECK(strstr(said, what));
}

TEST(known)
{
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
	CHECK_EQ(r.c.kh.at.line, 1);
	CHECK(!said[0]);
	CHECK_MEM(r.c.host_pub, pub, sizeof(pub));
	CHECK(r.c.kexinit.len > 0 && r.c.kexinit.data[0] == SSH_MSG_KEXINIT);
	done(&r);
}

TEST(accept_new)
{
	static const char *const opts[] = {
		"StrictHostKeyChecking accept-new", NULL,
	};
	struct run r;

	/* Added, made in a new ~/.ssh, then known. */
	put_known(NULL, 0);
	CHECK(rmdir(ssh_dir) == 0 || errno == ENOENT);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	CHECK(!strcmp(known_text(), line_for("testhost", pub)));
	done(&r);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
	done(&r);

	/* Hashed. */
	put_known("", 0600);
	{
		static const char *const hashed[] = {
			"StrictHostKeyChecking accept-new",
			"HashKnownHosts yes", NULL,
		};

		run(&r, KEXED, hashed, false);
	}
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	CHECK(!strncmp(known_text(), "|1|", 3));
	done(&r);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
	done(&r);

	/* No file to remember it in: refused, but a probe sees it. */
	{
		static const char *const none[] = {
			"StrictHostKeyChecking accept-new",
			"UserKnownHostsFile none", NULL,
		};

		run(&r, KEXED, none, false);
		CHECK_EQ(r.err, -EPERM);
		CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
		check_said("UserKnownHostsFile is none");
		done(&r);
		run(&r, KEXED, none, true);
		CHECK_EQ(r.err, 0);
		CHECK_EQ(r.c.key, CONN_KEY_PROBED);
		done(&r);
	}

	/* Not writable: taken, with a warning. */
	put_known("", 0400);
	run(&r, KEXED, opts, false);
	if (geteuid()) {
		CHECK_EQ(r.err, 0);
		CHECK_EQ(r.c.key, CONN_KEY_UNSAVED);
		check_said("warning: cannot add testhost");
		check_said("taken for this connection only");
	}
	done(&r);
}

/* Every file of a list is looked in: here the user's second. */
TEST(files)
{
	char second[sizeof(ssh_dir) + sizeof("/known_hosts2")];
	struct run r;
	FILE *f;

	snprintf(second, sizeof(second), "%s/known_hosts2", ssh_dir);
	f = fopen(second, "w");
	CHECK(f);
	if (f) {
		fputs(line_for("testhost", pub), f);
		fclose(f);
	}
	put_known("", 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
	CHECK(r.c.kh.at.file && strstr(r.c.kh.at.file, "known_hosts2"));
	done(&r);
	unlink(second);
}

TEST(port)
{
	static const char *const opts[] = { "Port 2222", NULL };
	struct run r;

	put_known(line_for("[testhost]:2222", pub), 0600);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, 0);
	CHECK(!strcmp(r.c.name, "[testhost]:2222"));
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
	done(&r);
	put_known(line_for("testhost", pub), 0600);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, -EPERM);
	done(&r);
}

TEST(refused)
{
	static const char *const yes[] = { "StrictHostKeyChecking yes", NULL };
	static const char *const accept_new[] = {
		"StrictHostKeyChecking accept-new", NULL,
	};
	char text[2 * KH_ENTRY_MAX];
	struct run r;

	/* Not known: yes, and ask without a terminal. */
	put_known("", 0600);
	run(&r, KEXED, yes, false);
	CHECK_EQ(r.err, -EPERM);
	CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
	CHECK_EQ(r.c.k.why, KEX_HOST_KEY_REFUSED);
	check_said(fp);
	check_said("StrictHostKeyChecking yes refuses unknown hosts");
	done(&r);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("no terminal to ask on");
	check_said("macssh --probe testhost");
	done(&r);
	CHECK(!known_text()[0]);

	/* Changed: both fingerprints, and the line to remove. */
	snprintf(text, sizeof(text), "# x\n%s", line_for("testhost", other));
	put_known(text, 0600);
	run(&r, KEXED, accept_new, false);
	CHECK_EQ(r.err, -EPERM);
	check_said(fp);
	check_said(other_fp);
	check_said("remove line 2 of");
	check_said(user_file);
	done(&r);

	/* Revoked, even though listed. */
	snprintf(text, sizeof(text), "%s@revoked * %s",
		 line_for("testhost", pub),
		 line_for("testhost", pub) + strlen("testhost "));
	put_known(text, 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("is revoked in");
	check_said(":2");
	done(&r);

	/* Known with another type: accept-new does not take it. */
	put_known("testhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n", 0600);
	run(&r, KEXED, accept_new, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("known with a ssh-ed25519 key in");
	check_said("accept-new does not take");
	done(&r);
	CHECK(!strncmp(known_text(), "testhost ssh-ed25519", 20));
	run(&r, KEXED, yes, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("known with a ssh-ed25519 key in");
	done(&r);
}

TEST(probe)
{
	static const char *const opts[] = {
		"StrictHostKeyChecking accept-new", NULL,
	};
	char text[2 * KH_ENTRY_MAX];
	struct run r;

	put_known("", 0600);
	run(&r, KEXED, opts, true);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_PROBED);
	CHECK(!said[0]);
	CHECK(!known_text()[0]);
	done(&r);

	/* A probe still refuses a changed key. */
	snprintf(text, sizeof(text), "%s", line_for("testhost", other));
	put_known(text, 0600);
	run(&r, KEXED, NULL, true);
	CHECK_EQ(r.err, -EPERM);
	check_said("the host key has changed");
	done(&r);
}

TEST(unreadable)
{
	struct run r;

	put_known(line_for("testhost", pub), 0);
	run(&r, KEXED, NULL, false);
	if (geteuid()) {
		CHECK_EQ(r.err, -EACCES);
		CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
		check_said("cannot read ");
		check_said(user_file);
	}
	done(&r);
}

TEST(disconnect)
{
	struct run r;

	run(&r, "version\nexpect-version\n"
		"packet 01 0000000b 00000005 62 79 65 0a 00 00000000\n"
		"sleep 1000\n", NULL, false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(r.c.disconnected);
	CHECK(!r.c.disconnect_keyed);
	CHECK_EQ(r.c.disconnect_code, SSH_DISCONNECT_BY_APPLICATION);
	CHECK(!memcmp(r.c.disconnect_text, "bye\n\0", 5));
	done(&r);

	/* Cut short: noted, without a code or text. */
	run(&r, "version\nexpect-version\npacket 01 0000\nsleep 1000\n", NULL,
	    false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(r.c.disconnected);
	CHECK(!r.c.disconnect_text[0]);
	done(&r);

	/* Long text is cut. */
	{
		char script[2048];
		int n;

		n = snprintf(script, sizeof(script),
			     "version\nexpect-version\npacket 01 00000002 "
			     "00000190 ");
		for (int i = 0; i < 400; i++)
			n += snprintf(script + n, sizeof(script) - n, "41");
		snprintf(script + n, sizeof(script) - n,
			 " 00000000\nsleep 1000\n");
		run(&r, script, NULL, false);
	}
	CHECK_EQ(r.c.disconnect_code, SSH_DISCONNECT_PROTOCOL_ERROR);
	CHECK_EQ(strlen(r.c.disconnect_text), 255);
	done(&r);
}

/*
 * The ProxyCommand option that runs the peer on @script and then
 * leaves the file ok if the peer got to the end of it.
 */
static const char *peer_then_ok(const char *script, char *ok)
{
	static char opt[8192];
	char path[sizeof(dir) + 16];
	FILE *f;

	snprintf(path, sizeof(path), "%s/script", dir);
	snprintf(ok, sizeof(dir) + 16, "%s/ok", dir);
	unlink(ok);
	f = fopen(path, "w");
	CHECK(f && fputs(script, f) >= 0);
	if (f)
		fclose(f);
	snprintf(opt, sizeof(opt),
		 "ProxyCommand sh -c '%s %s 2>/dev/null && touch %s'",
		 peer_path, path, ok);

	return opt;
}

/* A KEXINIT with no names in any list: nothing macSSH can take. */
#define EMPTY_KEXINIT	"14 00112233445566778899aabbccddeeff" \
			" 00000000 00000000 00000000 00000000 00000000" \
			" 00000000 00000000 00000000 00000000 00000000" \
			" 00 00000000"

/*
 * Closing a keyed connection says goodbye: DISCONNECT, by application.
 * A failed key exchange ends with one too, saying why.
 */
TEST(goodbye)
{
	const char *opts[2] = { 0 };
	char ok[sizeof(dir) + 16];
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	opts[0] = peer_then_ok("version\nexpect-version\nhostkey " SEED_HEX
			       "\nkex\nexpect 1 0000000b\n", ok);
	run(&r, "", opts, false);
	CHECK_EQ(r.err, 0);
	done(&r);
	CHECK(!access(ok, F_OK));

	opts[0] = peer_then_ok("version\nexpect-version\nexpect 20\n"
			       "packet " EMPTY_KEXINIT "\nexpect 1 00000003\n",
			       ok);
	run(&r, "", opts, false);
	CHECK_EQ(r.err, -EPERM);
	CHECK_EQ(r.c.k.why, KEX_NO_METHOD);
	done(&r);
	CHECK(!access(ok, F_OK));
}

TEST(early_message)
{
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"packet 02 00000000\nsleep 1000\n", NULL, false);
	/* The exchange is done before the IGNORE is read. */
	CHECK_EQ(r.err, 0);
	done(&r);
	run(&r, "version\nexpect-version\npacket 02 00000000\nsleep 1000\n",
	    NULL, false);
	CHECK_EQ(r.err, -EPROTO);
	done(&r);
}

TEST(timeout)
{
	static const char *const opts[] = { "ConnectTimeout 1", NULL };
	struct timespec a, b;
	struct run r;
	long ms;

	clock_gettime(CLOCK_MONOTONIC, &a);
	run(&r, "sleep 5000\n", opts, false);
	clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK_EQ(r.err, -ETIMEDOUT);
	ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
	CHECK(ms >= 900 && ms < 3000);
	done(&r);
}

TEST(bad_name)
{
	static const char *const opts[] = { "HostName a,b", NULL };
	struct run r;

	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, -EINVAL);
	check_said("a,b: not a host name macSSH can check");
	done(&r);
}

/* A server that sends a malformed version line. */
TEST(bad_server)
{
	struct run r;

	run(&r, "line SSH-1.5-old\nsleep 1000\n", NULL, false);
	CHECK_EQ(r.err, -EPROTONOSUPPORT);
	done(&r);
	run(&r, "close\n", NULL, false);
	CHECK_EQ(r.err, -ECONNRESET);
	done(&r);
}

static void make_key(const char *seed_hex, uint8_t *key, char *key_fp)
{
	uint8_t priv[CRYPTO_SIG_PRIV_LEN];
	struct crypto_sig_key *k;

	if (seed_hex) {
		test_hex(seed_hex, priv, sizeof(priv));
		CHECK_EQ(crypto_sig_key_new(&k, priv, sizeof(priv)), 0);
	} else {
		CHECK_EQ(crypto_sig_key_generate(&k, priv, sizeof(priv)), 0);
	}
	CHECK_EQ(crypto_sig_key_public(k, key, CRYPTO_SIG_PUB_LEN), 0);
	crypto_sig_key_free(k);
	mem_wipe(priv, sizeof(priv));
	CHECK_EQ(hostkey_fingerprint(key, key_fp), 0);
}

int main(int argc, char **argv)
{
	char *slash = strrchr(argv[0], '/');
	char cmd[96];

	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	strcpy(dir, "/tmp/test_conn.XXXXXX");
	if (crypto_init() || !mkdtemp(dir))
		return EXIT_FAILURE;
	snprintf(ssh_dir, sizeof(ssh_dir), "%s/.ssh", dir);
	snprintf(user_file, sizeof(user_file), "%s/known_hosts", ssh_dir);
	make_key(SEED_HEX, pub, fp);
	make_key(NULL, other, other_fp);
	CHECK_EQ(mkdir(ssh_dir, 0700), 0);
	RUN(known);
	RUN(accept_new);
	RUN(files);
	RUN(port);
	RUN(refused);
	RUN(probe);
	RUN(unreadable);
	RUN(disconnect);
	RUN(goodbye);
	RUN(early_message);
	RUN(timeout);
	RUN(bad_name);
	RUN(bad_server);
	crypto_exit();
	snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
	CHECK_EQ(system(cmd), 0);

	return test_result();
}
