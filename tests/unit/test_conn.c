// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/explain.h"
#include "client/hostkey.h"
#include "core/ssh.h"
#include "util/log.h"
#include "util/mem.h"

/* The peer's fixed host key: 32 bytes of ML-DSA seed, 32 of Ed25519. */
/* How long a test waits for the peer at most. */
#define WAIT_MS		5000
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"

#define KEXED		"version\nexpect-version\nhostkey " SEED_HEX \
			"\nkex\nexpect 1\n"

static char peer_path[4096], dir[TEST_DIR_MAX];
static char user_file[TEST_DIR_MAX + 32], ssh_dir[TEST_DIR_MAX + 8];
static uint8_t pub[CRYPTO_SIG_PUB_LEN], other[CRYPTO_SIG_PUB_LEN];
static char fp[HOSTKEY_FP_SIZE], other_fp[HOSTKEY_FP_SIZE];

/* What a connection said on stderr. */
static char said[8192];
/* The terminal a connection asks on, if any. */
static const char *ask_tty;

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
	FILE *f = fopen(user_file, "r");
	static char text[4096];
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
	struct conn_opts o = {
		.probe = probe, .ssh_dir = ssh_dir, .tty = ask_tty,
	};
	FILE *tmp = tmpfile();
	char cmd[8192];
	int saved;
	size_t n;

	saved = dup(STDERR_FILENO);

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

/*
 * Our KEXINIT waits for the server's line: GitHub's server closes the
 * connection on one that arrives before it has sent its own.
 */
TEST(waits_for_line)
{
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "expect-version\nquiet 300\nversion\nhostkey " SEED_HEX
		"\nkex\nsleep 2000\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_KNOWN);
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
	CHECK(conn_refused(&r.c, r.err));
	check_said(fp);
	check_said("StrictHostKeyChecking yes refuses unknown hosts");

	/* Only with a reason from the exchange. */
	r.c.k.why = KEX_OK;
	CHECK(!conn_refused(&r.c, r.err));
	r.c.k.why = KEX_HOST_KEY_REFUSED;
	CHECK(!conn_refused(&r.c, -EBADMSG));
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
	char path[sizeof(dir) + 16];
	static char opt[8192];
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

	/* The server writes once ours has come: it must not die of it. */
	opts[0] = peer_then_ok("version\nexpect-version\nhostkey " SEED_HEX
			       "\nkex\nexpect 1 0000000b\nsleep 100\n"
			       "raw 0000000c\nsleep 100\n", ok);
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

/*
 * Once keyed, a number macSSH does not know gets UNIMPLEMENTED with its
 * sequence number, here after the peer's EXT_INFO (0): 200, then 22,
 * which the exchange has not taken. The connection goes on.
 */
TEST(unimplemented)
{
	const char *opts[2] = { 0 };
	char ok[sizeof(dir) + 16];
	const uint8_t *pl;
	struct run r;
	int err = 0;
	size_t len;

	put_known(line_for("testhost", pub), 0600);
	opts[0] = peer_then_ok("version\nexpect-version\nhostkey " SEED_HEX
			       "\nkex\npacket c8 00\npacket 16\n"
			       "expect 3 00000001\nexpect 3 00000002\n"
			       "packet 02 00000000\nsleep 100\n", ok);
	run(&r, "", opts, false);
	CHECK_EQ(r.err, 0);

	for (int i = 0; i < 50 && !err; i++) {
		err = conn_take(&r.c, &pl, &len);
		if (err == -EAGAIN)
			err = conn_wait(&r.c, NULL, 0, WAIT_MS);
		else if (!err)
			CHECK(!"no message passed");
	}

	/* The peer ended once it had both. */
	CHECK_EQ(err, -ECONNRESET);
	done(&r);
	CHECK(!access(ok, F_OK));
}

/* keepalive@openssh.com, wanting a reply, as the peer expects it. */
#define KEEPALIVE_HEX	"00000015 6b656570616c697665406f70656e7373682e636f6d 01"

/*
 * Take messages, with keepalives as the session sends them, until an
 * error: that, and how many messages came through in @passed.
 */
static int keep_alive(struct run *r, int *passed)
{
	int err = 0, timeout;
	const uint8_t *pl;
	size_t len;

	*passed = 0;

	while (!err) {
		err = conn_take(&r->c, &pl, &len);
		if (!err) {
			(*passed)++;
			continue;
		}

		if (err != -EAGAIN)
			break;

		err = conn_alive(&r->c, &timeout);
		if (!err)
			err = conn_wait(&r->c, NULL, 0, timeout);
	}

	return err;
}

/*
 * After ServerAliveInterval with nothing heard, a keepalive; replies
 * are taken. Unanswered past ServerAliveCountMax, the connection is
 * lost, and said so. A reply nobody asked for is an error.
 */
TEST(keepalive)
{
	static const char *const opts[] = {
		"ServerAliveInterval 1", "ServerAliveCountMax 2", NULL,
	};
	FILE *tmp = tmpfile();
	struct timespec a, b;
	int passed, saved;
	struct run r;
	long ms;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80 " KEEPALIVE_HEX "\npacket 52\n"
		"expect 80 " KEEPALIVE_HEX "\npacket 51\n"
		"expect 80 " KEEPALIVE_HEX "\npacket 52\npacket 52\n"
		"sleep 100\n", opts, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(keep_alive(&r, &passed), -EPROTO);

	/* Three replies taken; the fourth, unasked for, ends it. */
	CHECK_EQ(passed, 0);
	CHECK(!r.c.alive_lost);
	CHECK_EQ(r.c.n_replies, 0);
	done(&r);

	/* A server that keeps talking is not asked. */
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\n", opts, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(keep_alive(&r, &passed), -ECONNRESET);
	CHECK_EQ(r.c.n_replies, 0);
	done(&r);

	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80 " KEEPALIVE_HEX "\nexpect 80 " KEEPALIVE_HEX "\n"
		"sleep 10000\n", opts, false);
	CHECK_EQ(r.err, 0);
	clock_gettime(CLOCK_MONOTONIC, &a);
	CHECK_EQ(keep_alive(&r, &passed), -ETIMEDOUT);
	clock_gettime(CLOCK_MONOTONIC, &b);
	ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
	CHECK(r.c.alive_lost);
	CHECK(ms >= 2500 && ms < 4500);
	CHECK(tmp);
	saved = dup(STDERR_FILENO);
	fflush(stderr);
	dup2(fileno(tmp), STDERR_FILENO);
	conn_explain(&r.c, -ETIMEDOUT);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(tmp);
	said[fread(said, 1, sizeof(said) - 1, tmp)] = '\0';
	fclose(tmp);
	check_said("testhost did not answer for 3 s: the connection is taken "
		   "as lost (ServerAliveInterval 1, ServerAliveCountMax 2)");
	done(&r);
}

/* What a reply callback was given, and what it answers. */
struct got_reply {
	int calls;
	bool ok;
	uint8_t msg[8];
	size_t len;
	int ret;
};

static int got(void *arg, bool ok, const uint8_t *msg, size_t len)
{
	struct got_reply *g = arg;

	g->calls++;
	g->ok = ok;
	g->len = len;
	memcpy(g->msg, msg, len < sizeof(g->msg) ? len : sizeof(g->msg));

	return g->ret;
}

/* Take what comes until @want, an error, or the end. */
static int take_until(struct run *r, int want)
{
	const uint8_t *pl;
	size_t len;
	int err;

	while ((err = conn_take(&r->c, &pl, &len)) == -EAGAIN) {
		err = conn_wait(&r->c, NULL, 0, WAIT_MS);
		if (err)
			return err;
	}

	if (!err && pl[0] != want)
		return -EBADMSG;

	return err;
}

/*
 * Replies to our global requests go to what each request named, in
 * order: a keepalive's only counts, the others are given the reply.
 */
TEST(replies)
{
	static const uint8_t req[] = { SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 1 };
	struct got_reply a = { 0 }, b = { 0 };
	static const uint8_t no_reply[] = {
		SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 0,
	};
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80 00000000 01\nexpect 80 00000000 01\n"
		"expect 80 00000000 01\n"
		"packet 52\npacket 51 0000\npacket 52\n"
		"packet 50 00000001 78 00\nsleep 300\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), NULL, NULL), 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), got, &a), 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), got, &b), 0);
	CHECK_EQ(r.c.n_replies, 3);

	/* The replies are taken; the request after them comes through. */
	CHECK_EQ(take_until(&r, SSH_MSG_GLOBAL_REQUEST), 0);
	CHECK_EQ(r.c.n_replies, 0);
	CHECK(a.calls == 1 && a.ok && a.len == 3);
	CHECK(a.msg[0] == SSH_MSG_REQUEST_SUCCESS);
	CHECK(b.calls == 1 && !b.ok && b.len == 1);
	CHECK(b.msg[0] == SSH_MSG_REQUEST_FAILURE);

	/* At most CONN_REPLIES_MAX await; one that wants none is not one. */
	for (int i = 0; i < CONN_REPLIES_MAX; i++)
		CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), NULL,
					     NULL), 0);

	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), NULL, NULL),
		 -ENOBUFS);
	CHECK_EQ(conn_global_request(&r.c, no_reply, sizeof(no_reply), got,
				     &a), 0);
	CHECK_EQ(r.c.n_replies, CONN_REPLIES_MAX);

	/* Not a global request, or cut short. */
	CHECK_EQ(conn_global_request(&r.c, req + 1, sizeof(req) - 1, NULL,
				     NULL), -EINVAL);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req) - 1, NULL, NULL),
		 -EINVAL);
	done(&r);

	/* A reply to nothing ends it; so does an error from the callback. */
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"packet 52\nsleep 300\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(take_until(&r, SSH_MSG_GLOBAL_REQUEST), -EPROTO);
	done(&r);
	a = (struct got_reply){ .ret = -ENOSPC };
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80\npacket 51\nsleep 300\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), got, &a), 0);
	CHECK_EQ(take_until(&r, SSH_MSG_GLOBAL_REQUEST), -ENOSPC);
	CHECK_EQ(a.calls, 1);
	done(&r);

	/* What is forgotten only counts. */
	a = (struct got_reply){ 0 };
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80\nexpect 80\npacket 51\npacket 51\n"
		"packet 50 00000001 78 00\nsleep 300\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), got, &a), 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req), got, &b), 0);
	b = (struct got_reply){ 0 };
	conn_forget(&r.c, &a);
	CHECK_EQ(take_until(&r, SSH_MSG_GLOBAL_REQUEST), 0);
	CHECK_EQ(a.calls, 0);
	CHECK_EQ(b.calls, 1);
	done(&r);
}

/*
 * A server's identification with UTF-8 and control bytes in its
 * comments is taken, and kept as it is for the exchange hash; in the
 * softwareversion it is refused.
 */
TEST(comments)
{
	static const char line[] = "SSH-2.0-peer S\xc3\xb8\t\x01\x7f\x1b[m";
	struct run r;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version 5353482d322e302d70656572 20 53c3b8 09 01 7f 1b5b6d\n"
		"expect-version\nhostkey " SEED_HEX "\nkex\nsleep 1000\n",
	    NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK(!strcmp(r.c.v.peer, line));
	done(&r);
	run(&r, "version 5353482d322e302d70c3b8 20 78\nsleep 1000\n", NULL,
	    false);
	CHECK_EQ(r.err, -EBADMSG);
	done(&r);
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

/* A terminal to be asked on: the person's side, and its own held open. */
struct pty {
	int master, slave;
	char name[256];
	/* What it showed. */
	char shown[8192];
};

static void pty_open(struct pty *t)
{
	CHECK_EQ(openpty(&t->master, &t->slave, t->name, NULL, NULL), 0);
	ask_tty = t->name;
}

static void pty_close(struct pty *t)
{
	close(t->slave);
	close(t->master);
	ask_tty = NULL;
}

/* Type @s before anything is asked, and see it echoed. */
static void pty_type_ahead(struct pty *t, const char *s)
{
	struct pollfd p = { .fd = t->master, .events = POLLIN };
	size_t n = 0, len = strlen(s);
	char echo[256];

	CHECK_EQ(write(t->master, s, len), (ssize_t)len);

	while (n + 1 < sizeof(echo) && poll(&p, 1, 2000) == 1) {
		ssize_t got = read(t->master, echo + n, sizeof(echo) - 1 - n);

		if (got <= 0)
			break;

		n += got;
		echo[n] = '\0';

		if (n >= len - 1 && !strncmp(echo, s, len - 1))
			return;
	}

	CHECK(!"echoed");
}

/* Someone at the terminal, who answers each question once shown. */
struct person {
	struct pty *t;
	const char *const *answers;	/* NULL-terminated */
	long delay_ms;			/* before each answer */
	atomic_bool done;		/* the connection has ended */
	pthread_t thread;
};

static void *person_run(void *arg)
{
	struct pollfd pfd = { .events = POLLIN };
	struct timespec wait = { 0 };
	struct person *p = arg;
	size_t n = 0, seen = 0;
	const char *const *a;
	struct pty *t;
	ssize_t got;

	t = p->t;
	a = p->answers;
	pfd.fd = t->master;
	wait.tv_sec = p->delay_ms / 1000;
	wait.tv_nsec = p->delay_ms % 1000 * 1000000;

	for (;;) {
		bool done = atomic_load(&p->done);

		if (poll(&pfd, 1, 100) != 1) {
			if (done)
				break;

			continue;
		}

		got = read(t->master, t->shown + n, sizeof(t->shown) - 1 - n);
		if (got <= 0)
			break;

		n += got;
		t->shown[n] = '\0';

		/* A question ends in "? ", asking again in ": ". */
		if (!*a || (!strstr(t->shown + seen, "? ") &&
			    !strstr(t->shown + seen, "fingerprint: ")))
			continue;

		seen = n;
		nanosleep(&wait, NULL);

		if (write(t->master, *a, strlen(*a)) != (ssize_t)strlen(*a))
			break;

		a++;
	}

	return NULL;
}

/* run(), with someone at @t giving @answers, each after @delay_ms. */
static void run_asked(struct run *r, struct pty *t, const char *script,
		      const char *const *opts, const char *const *answers,
		      long delay_ms)
{
	struct person p = { .t = t, .answers = answers, .delay_ms = delay_ms };

	t->shown[0] = '\0';
	atomic_init(&p.done, false);
	CHECK_EQ(pthread_create(&p.thread, NULL, person_run, &p), 0);
	run(r, script, opts, false);
	atomic_store(&p.done, true);
	CHECK_EQ(pthread_join(p.thread, NULL), 0);
}

static void check_shown(const struct pty *t, const char *what)
{
	if (!strstr(t->shown, what))
		fprintf(stderr, "wanted \"%s\" on the terminal: %s\n", what,
			t->shown);

	CHECK(strstr(t->shown, what));
}

TEST(prompt)
{
	static const char *const yes[] = { "StrictHostKeyChecking yes", NULL };
	static const char *const none[] = { "UserKnownHostsFile none", NULL };
	char text[2 * KH_ENTRY_MAX], fp_line[HOSTKEY_FP_SIZE + 1];
	static const char *const say_yes[] = { "yes\n", NULL };
	static const char *const say_no[] = { "no\n", NULL };
	const char *answers[3] = { 0 };
	struct termios tio;
	char eof[2] = "";
	struct pty t;
	struct run r;

	pty_open(&t);

	/* yes: added. */
	put_known("", 0600);
	run_asked(&r, &t, KEXED, NULL, say_yes, 0);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	CHECK(!strcmp(known_text(), line_for("testhost", pub)));
	check_shown(&t, "The authenticity of host 'testhost' cannot be "
		    "established.");
	check_shown(&t, "Its ssh-mldsa44-ed25519 key fingerprint is ");
	check_shown(&t, fp);
	check_shown(&t, "(yes/no/[fingerprint])? ");
	CHECK(!said[0]);
	done(&r);

	/* The fingerprint, after an answer that is neither. */
	put_known("", 0600);
	snprintf(fp_line, sizeof(fp_line), "%s\n", fp);
	answers[0] = "maybe\n";
	answers[1] = fp_line;
	run_asked(&r, &t, KEXED, NULL, answers, 0);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	check_shown(&t, "Please type 'yes', 'no' or the fingerprint: ");
	done(&r);

	/* no, and the end of input: refused, nothing added. */
	put_known("", 0600);
	run_asked(&r, &t, KEXED, NULL, say_no, 0);
	CHECK_EQ(r.err, -EPERM);
	CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
	CHECK_EQ(r.c.k.why, KEX_HOST_KEY_REFUSED);
	check_said("testhost: the host key ");
	check_said(" was not taken");
	CHECK(!known_text()[0]);
	done(&r);
	CHECK_EQ(tcgetattr(t.slave, &tio), 0);
	eof[0] = tio.c_cc[VEOF];
	answers[0] = eof;
	answers[1] = NULL;
	run_asked(&r, &t, KEXED, NULL, answers, 0);
	CHECK_EQ(r.err, -EPERM);
	check_said(" was not taken");
	CHECK(!known_text()[0]);
	done(&r);

	/* What was typed before the question does not answer it. */
	pty_type_ahead(&t, "yes\n");
	run_asked(&r, &t, KEXED, NULL, say_no, 0);
	CHECK_EQ(r.err, -EPERM);
	CHECK(!known_text()[0]);
	done(&r);

	/* Known with another type: said there, and taken if asked. */
	put_known("testhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n", 0600);
	run_asked(&r, &t, KEXED, NULL, say_yes, 0);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	check_shown(&t, "testhost is known with a ssh-ed25519 key in ");
	check_shown(&t, ":1, which macSSH cannot check this key against.");
	CHECK(!said[0]);
	snprintf(text, sizeof(text), "%s%s",
		 "testhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n",
		 line_for("testhost", pub));
	CHECK(!strcmp(known_text(), text));
	done(&r);

	/* Not asked when the key could not be kept, or must be known. */
	put_known("", 0600);
	run_asked(&r, &t, KEXED, none, say_yes, 0);
	CHECK_EQ(r.err, -EPERM);
	check_said("cannot be remembered");
	CHECK(!strstr(t.shown, "authenticity"));
	done(&r);
	run_asked(&r, &t, KEXED, yes, say_yes, 0);
	CHECK_EQ(r.err, -EPERM);
	CHECK(!strstr(t.shown, "authenticity"));
	CHECK(!known_text()[0]);
	done(&r);
	pty_close(&t);

	/* A terminal that cannot be asked on, and none. */
	ask_tty = "/dev/null";
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -ENOTTY);
	CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
	check_said("testhost: cannot ask on /dev/null: ");
	done(&r);
	snprintf(text, sizeof(text), "%s/no-tty", dir);
	ask_tty = text;
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("no terminal to ask on");
	done(&r);
	ask_tty = NULL;
	CHECK(!known_text()[0]);
	put_known("testhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n", 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("testhost is known with a ssh-ed25519 key in ");
	check_said("no terminal to ask on");
	done(&r);
}

static uint64_t ms_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The time the person takes to answer is not the server's. */
TEST(prompt_deadline)
{
	static const char *const opts[] = { "ConnectTimeout 1", NULL };
	static const char *const say_yes[] = { "yes\n", NULL };
	uint64_t start;
	struct pty t;
	struct run r;

	pty_open(&t);
	put_known("", 0600);
	start = ms_now();
	run_asked(&r, &t, "version\nexpect-version\nhostkey " SEED_HEX
		  "\nkex\nsleep 5000\n", opts, say_yes, 1500);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	CHECK(r.c.deadline >= start + 1500 + 1000);
	done(&r);
	pty_close(&t);
}

/* A server that goes, or sends too much, @after its reply. */
static const char *peer_goes(const char *after)
{
	static char opt[8192];

	snprintf(opt, sizeof(opt), "ProxyCommand sh -c \"%s -e 'version\n"
		 "expect-version\nhostkey " SEED_HEX "\nleave\nkex\n' "
		 "2>/dev/null; sleep 0.3; %s\"", peer_path, after);

	return opt;
}

/*
 * What the server does while the person is asked does not end the
 * question, nor keep us busy: the key has signed, so a yes adds it, and
 * a server that went is told after.
 */
TEST(prompt_meanwhile)
{
	static const char *const then_yes[] = { "what\n", "yes\n", NULL };
	static const char *const say_yes[] = { "yes\n", NULL };
	static const char *const say_no[] = { "no\n", NULL };
	static const struct {
		const char *after;	/* NULL: the server waits */
		const char *const *answers;
		int err;
		enum conn_key key;
	} cases[] = {
		{ NULL, say_yes, 0, CONN_KEY_ADDED },
		{ "true", say_yes, -ECONNRESET, CONN_KEY_ADDED },
		/* Asked again, though the server has gone by then. */
		{ "true", then_yes, -ECONNRESET, CONN_KEY_ADDED },
		{ "true", say_no, -EPERM, CONN_KEY_REFUSED },
		/* No packets, and more than we hold: not the exchange's. */
		{ "head -c 1000000 /dev/zero; sleep 3", say_yes, 0,
		  CONN_KEY_ADDED },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *opts[2] = { NULL };
		struct pty t;
		struct run r;
		clock_t cpu;

		if (cases[i].after)
			opts[0] = peer_goes(cases[i].after);

		pty_open(&t);
		put_known("", 0600);
		cpu = clock();
		run_asked(&r, &t, KEXED, opts, cases[i].answers, 1000);
		cpu = clock() - cpu;
		CHECK_EQ(r.err, cases[i].err);
		CHECK_EQ(r.c.key, cases[i].key);
		CHECK_EQ(!!known_text()[0], cases[i].key == CONN_KEY_ADDED);

		/* A second of waiting, not of work. */
		CHECK(cpu < CLOCKS_PER_SEC / 2);

		if (cases[i].after && !cases[i].err)
			CHECK_EQ(take_until(&r, SSH_MSG_GLOBAL_REQUEST),
				 -EBADMSG);

		done(&r);
		pty_close(&t);
	}
}

/*
 * After its NEWKEYS a server may send messages to ignore (RFC 4253
 * section 11.2), here more than we hold while the person is asked.
 */
TEST(prompt_ignores)
{
	static const char *const say_yes[] = { "yes\n", NULL };
	struct pty t;
	struct run r;
	clock_t cpu;

	pty_open(&t);
	put_known("", 0600);
	cpu = clock();
	run_asked(&r, &t, "version\nexpect-version\nignores 300\nkex\n"
		  "sleep 200\n", NULL, say_yes, 1000);
	cpu = clock() - cpu;
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	CHECK(cpu < CLOCKS_PER_SEC / 2);
	done(&r);
	pty_close(&t);
}

/* What an asker was told. */
struct told {
	int calls, err;
	char text[32];
};

static int told(void *arg, int err, const char *answer, size_t len)
{
	struct told *d = arg;

	d->calls++;
	d->err = err;
	snprintf(d->text, sizeof(d->text), "%s", answer ? answer : "");

	return 0;
}

/*
 * A question on a connection that is keyed: the server is heard while
 * it is out, conn_wait() brings the answer, and closing takes it back.
 */
TEST(prompt_keyed)
{
	const struct prompt_question q = { .text = "well? ", .echo = true };
	struct told d = { 0 };
	const uint8_t *pl;
	struct run r;
	struct pty t;
	size_t len;
	int err;

	pty_open(&t);
	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"sleep 200\npacket 50 00000001 78 00\nsleep 3000\n", NULL,
	    false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_ask(&r.c, &q, told, &d), 0);

	while ((err = conn_take(&r.c, &pl, &len)) == -EAGAIN)
		CHECK_EQ(conn_wait(&r.c, NULL, 0, WAIT_MS), 0);

	CHECK_EQ(err, 0);
	CHECK_EQ(pl[0], SSH_MSG_GLOBAL_REQUEST);
	CHECK_EQ(d.calls, 0);
	CHECK_EQ(write(t.master, "fine\n", 5), 5);

	for (int i = 0; i < 10 && !d.calls; i++)
		CHECK_EQ(conn_wait(&r.c, NULL, 0, WAIT_MS), 0);

	CHECK(d.calls == 1 && !d.err && !strcmp(d.text, "fine"));
	CHECK_EQ(conn_ask(&r.c, &q, told, &d), 0);
	done(&r);
	CHECK(d.calls == 2 && d.err == -ECANCELED);
	pty_close(&t);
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
	/* The peer is built next to this test. */
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - argv[0] + 1) : 0, argv[0]);
	signal(SIGPIPE, SIG_IGN);
	test_tmpdir(dir, sizeof(dir), "test_conn");

	if (crypto_init())
		return EXIT_FAILURE;

	snprintf(ssh_dir, sizeof(ssh_dir), "%s/.ssh", dir);
	snprintf(user_file, sizeof(user_file), "%s/known_hosts", ssh_dir);
	make_key(SEED_HEX, pub, fp);
	make_key(NULL, other, other_fp);
	CHECK_EQ(mkdir(ssh_dir, 0700), 0);
	RUN(known);
	RUN(waits_for_line);
	RUN(accept_new);
	RUN(files);
	RUN(port);
	RUN(refused);
	RUN(probe);
	RUN(unreadable);
	RUN(disconnect);
	RUN(goodbye);
	RUN(unimplemented);
	RUN(keepalive);
	RUN(replies);
	RUN(comments);
	RUN(early_message);
	RUN(timeout);
	RUN(bad_name);
	RUN(bad_server);
	RUN(prompt);
	RUN(prompt_deadline);
	RUN(prompt_meanwhile);
	RUN(prompt_ignores);
	RUN(prompt_keyed);
	crypto_exit();

	return test_result();
}
