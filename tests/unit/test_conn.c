// SPDX-License-Identifier: GPL-3.0-or-later

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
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

/* How long a test waits for the peer at most. */
#define WAIT_MS		5000
/* The peer's fixed host key: 32 bytes of ML-DSA seed, 32 of Ed25519. */
#define SEED_HEX	"000102030405060708090a0b0c0d0e0f" \
			"101112131415161718191a1b1c1d1e1f" \
			"202122232425262728292a2b2c2d2e2f" \
			"303132333435363738393a3b3c3d3e3f"

#define PEER_KEXED	"version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
#define KEXED		PEER_KEXED "expect 1\n"
/* As much of a DEBUG message as is shown. */
#define DEBUG_SHOWN	900

/* The type and key of a line that was cut. */
#define BAD_KEY		KEX_HOST_KEY_ALG " AAAA"
/* What is said of one that is revoked, before its place and after. */
#define MAYBE		" may be the one that is revoked in "
#define DAMAGED		": the key there cannot be read"
/* And after the place of any other. */
#define UNREADABLE	", but the key there cannot be read"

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

/* stderr while it goes to said: from hear() to heard(). */
struct hearing {
	FILE *tmp;
	int saved;
};

static void hear(struct hearing *h)
{
	h->tmp = tmpfile();
	h->saved = dup(STDERR_FILENO);
	CHECK(h->tmp && h->saved >= 0);
	fflush(stderr);
	dup2(fileno(h->tmp), STDERR_FILENO);
}

static void heard(struct hearing *h)
{
	size_t n;

	fflush(stderr);
	dup2(h->saved, STDERR_FILENO);
	close(h->saved);
	rewind(h->tmp);
	n = fread(said, 1, sizeof(said) - 1, h->tmp);
	said[n] = '\0';
	fclose(h->tmp);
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
	struct hearing h;
	char cmd[8192];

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

	hear(&h);
	r->err = conn_open(&r->c, &r->cfg, &o);
	if (!r->err)
		r->err = conn_keyed(&r->c);

	heard(&h);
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

/* @fmt with "KEY" and "OTHER", at the end of lines, for the two keys. */
static const char *with_keys(const char *fmt)
{
	static char text[3 * KH_ENTRY_MAX];
	size_t n = 0;

	for (const char *p = fmt; *p; p++) {
		const uint8_t *key = NULL;

		if (!strncmp(p, "KEY\n", strlen("KEY\n")))
			key = pub;
		else if (!strncmp(p, "OTHER\n", strlen("OTHER\n")))
			key = other;

		if (!key) {
			text[n++] = *p;
			continue;
		}

		/* A line has its newline. */
		n += sprintf(text + n, "%s", strchr(line_for("x", key), ' ') +
			     1);
		p = strchr(p, '\n');
	}

	text[n] = '\0';

	return text;
}

/* A key revoked for the host without a port: as is, by a probe too. */
TEST(revoked_on_every_port)
{
	char text[3 * KH_ENTRY_MAX], want[sizeof(user_file) + 32];
	static const char *const port[] = { "Port 2222", NULL };
	static const char *const accept_new[] = {
		"Port 2222", "StrictHostKeyChecking accept-new", NULL,
	};
	static const char *const real[] = {
		"Port 2222", "HostName real",
		"StrictHostKeyChecking accept-new", NULL,
	};
	static const struct {
		const char *const *opts;
		const char *known;
		/* The line it is revoked in, or else how it is taken. */
		int revoked;
		enum conn_key taken;
	} t[] = {
		{ port, "[testhost]:2222 KEY\n@revoked testhost KEY\n", 2, 0 },
		{ accept_new, "@revoked testhost KEY\n", 1, 0 },
		{ real, "[real]:2222 KEY\n@revoked real KEY\n", 2, 0 },
		{ real, "[real]:2222 KEY\n@revoked testhost KEY\n", 0,
		  CONN_KEY_KNOWN },
		/* For a port, it is so on that one only. */
		{ port, "testhost KEY\n@revoked [testhost]:2222 KEY\n", 2, 0 },
		{ port, "[testhost]:2222 KEY\n@revoked [testhost]:2223 KEY\n",
		  0, CONN_KEY_KNOWN },
		{ NULL, "testhost KEY\n@revoked [testhost]:2222 KEY\n", 0,
		  CONN_KEY_KNOWN },
		/* By a pattern, also one that leaves the port out. */
		{ port, "[testhost]:2222 KEY\n@revoked test* KEY\n", 2, 0 },
		{ port, "[testhost]:2222 KEY\n"
			"@revoked *,![testhost]:2222 KEY\n", 2, 0 },
		/* It is said before that the key has changed. */
		{ port, "[testhost]:2222 OTHER\n@revoked testhost KEY\n", 2,
		  0 },
		/* Nothing else of the host alone counts. */
		{ port, "[testhost]:2222 KEY\n@revoked testhost OTHER\n", 0,
		  CONN_KEY_KNOWN },
		{ accept_new, "testhost OTHER\n", 0, CONN_KEY_ADDED },
		{ accept_new, "testhost ssh-ed25519 AAAA\n", 0,
		  CONN_KEY_ADDED },
	};
	struct run r;

	for (size_t i = 0; i < 2 * ARRAY_SIZE(t); i++) {
		enum conn_key taken = t[i / 2].taken;
		int revoked = t[i / 2].revoked;
		bool probe = i % 2;

		snprintf(text, sizeof(text), "%s", with_keys(t[i / 2].known));
		put_known(text, 0600);
		run(&r, KEXED, t[i / 2].opts, probe);

		if (revoked) {
			CHECK_EQ(r.err, -EPERM);
			CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
			snprintf(want, sizeof(want), "is revoked in %s:%d\n",
				 user_file, revoked);
			check_said(want);
		} else {
			CHECK_EQ(r.err, 0);
			CHECK_EQ(r.c.key, probe && taken == CONN_KEY_ADDED ?
				 CONN_KEY_PROBED : taken);
			CHECK(!said[0]);
		}

		done(&r);

		if (probe || taken != CONN_KEY_ADDED)
			CHECK(!strcmp(known_text(), text));
	}
}

/* Also by the system's file, and where each file can be read only once. */
TEST(revoked_elsewhere)
{
	char opt[sizeof(user_file) + 32], want[sizeof(user_file) + 32];
	char global[sizeof(user_file)];
	const char *const opts[] = {
		"Port 2222", opt, "UpdateHostKeys no", NULL,
	};
	const char *text;
	struct run r;
	int fds[2];
	FILE *f;

	snprintf(global, sizeof(global), "%s/global", dir);
	f = fopen(global, "w");
	CHECK(f && fputs(with_keys("@revoked testhost KEY\n"), f) >= 0);
	CHECK(f && !fclose(f));
	put_known(line_for("[testhost]:2222", pub), 0600);
	snprintf(opt, sizeof(opt), "GlobalKnownHostsFile %s", global);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, -EPERM);
	snprintf(want, sizeof(want), "is revoked in %s:1\n", global);
	check_said(want);
	done(&r);
	unlink(global);

	CHECK_EQ(pipe(fds), 0);
	text = with_keys("[testhost]:2222 KEY\n@revoked testhost KEY\n");
	CHECK_EQ(write(fds[1], text, strlen(text)), (ssize_t)strlen(text));
	close(fds[1]);
	snprintf(opt, sizeof(opt), "UserKnownHostsFile /dev/fd/%d", fds[0]);
	run(&r, KEXED, opts, false);
	CHECK_EQ(r.err, -EPERM);
	check_said("is revoked in /dev/fd/");
	done(&r);
	close(fds[0]);
}

/* Lines for the host whose key cannot be read. */
TEST(damaged_lines)
{
	static const char *const yes[] = { "StrictHostKeyChecking yes", NULL };
	char text[3 * KH_ENTRY_MAX], want[sizeof(user_file) + 128];
	static const char *const port[] = { "Port 2222", NULL };
	static const char *const accept_new[] = {
		"StrictHostKeyChecking accept-new", NULL,
	};
	static const struct {
		const char *const *opts;
		const char *known;
		/* How it is taken, and what is said of which line. */
		enum conn_key key;
		int line;
		const char *before, *after;
	} t[] = {
		/* It is not a new host, so a person has to say so. */
		{ accept_new, "testhost " BAD_KEY "\n", CONN_KEY_REFUSED, 1,
		  "testhost is known in ", UNREADABLE },
		{ yes, "testhost " BAD_KEY "\n", CONN_KEY_REFUSED, 1,
		  "testhost is known in ", UNREADABLE },
		{ NULL, "testhost " BAD_KEY "\n", CONN_KEY_REFUSED, 1,
		  "testhost is known in ", UNREADABLE },
		{ accept_new, "testhost " BAD_KEY "\ntesthost KEY\n",
		  CONN_KEY_KNOWN, 0, NULL, NULL },
		{ accept_new, "testhost " BAD_KEY "\ntesthost OTHER\n",
		  CONN_KEY_REFUSED, 2, ", but ", " has " },
		/* The revoked key may be this one, whatever else is known. */
		{ accept_new, "@revoked testhost " BAD_KEY "\n",
		  CONN_KEY_REFUSED, 1, MAYBE, DAMAGED },
		{ NULL, "testhost KEY\n@revoked * " BAD_KEY "\n",
		  CONN_KEY_REFUSED, 2, MAYBE, DAMAGED },
		{ NULL, "testhost OTHER\n@revoked testhost " BAD_KEY "\n",
		  CONN_KEY_REFUSED, 2, MAYBE, DAMAGED },
		{ NULL, "@revoked testhost " BAD_KEY "\n"
			"@revoked testhost KEY\n", CONN_KEY_REFUSED, 2,
		  " is revoked in ", "\n" },
		/* On every port, if the line has none. */
		{ port, "[testhost]:2222 KEY\n@revoked testhost " BAD_KEY "\n",
		  CONN_KEY_REFUSED, 2, MAYBE, DAMAGED },
		{ port, "[testhost]:2222 KEY\n@revoked [testhost]:2223 "
			BAD_KEY "\n", CONN_KEY_KNOWN, 0, NULL, NULL },
	};
	struct run r;

	for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
		snprintf(text, sizeof(text), "%s", with_keys(t[i].known));
		put_known(text, 0600);
		run(&r, KEXED, t[i].opts, false);
		CHECK_EQ(r.err, t[i].line ? -EPERM : 0);
		CHECK_EQ(r.c.key, t[i].key);

		if (t[i].line) {
			snprintf(want, sizeof(want), "%s%s:%d%s", t[i].before,
				 user_file, t[i].line, t[i].after);
			check_said(want);
		} else {
			CHECK(!said[0]);
		}

		done(&r);
		CHECK(!strcmp(known_text(), text));
	}

	put_known(NULL, 0);
}

/* What is said of such a line next to other things, and to a probe. */
TEST(damaged_and_more)
{
	char global[sizeof(user_file) + sizeof("GlobalKnownHostsFile ")];
	static const char *const accept_new[] = {
		"StrictHostKeyChecking accept-new", NULL,
	};
	const char *const global_only[] = {
		"UserKnownHostsFile none", global, NULL,
	};
	struct run r;

	/* With another type, or another key, each line is said. */
	put_known(with_keys("testhost ssh-rsa AAAA\ntesthost " BAD_KEY "\n"),
		  0600);
	run(&r, KEXED, accept_new, false);
	CHECK_EQ(r.err, -EPERM);
	check_said(":1, which macSSH cannot check this key against");
	check_said(":2" UNREADABLE);
	done(&r);
	put_known(with_keys("testhost " BAD_KEY "\ntesthost OTHER\n"), 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EPERM);
	check_said(":1" UNREADABLE);
	check_said("remove line 2 of ");
	done(&r);

	/* So it is if the key could not be remembered anyway. */
	put_known("testhost " BAD_KEY "\n", 0600);
	snprintf(global, sizeof(global), "GlobalKnownHostsFile %s", user_file);
	run(&r, KEXED, global_only, false);
	CHECK_EQ(r.err, -EPERM);
	check_said(":1" UNREADABLE);
	check_said("cannot be remembered");
	done(&r);

	/* A probe shows the line to put in its place, but not if revoked. */
	run(&r, KEXED, NULL, true);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_PROBED);
	check_said(":1" UNREADABLE);
	done(&r);
	put_known("@revoked testhost " BAD_KEY "\n", 0600);
	run(&r, KEXED, NULL, true);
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

/* A line that is too long may be for any host, and revoke its key. */
TEST(endless_line)
{
	static char text[KH_LINE_MAX + KH_ENTRY_MAX];
	char want[sizeof(user_file) + 64];
	struct run r;
	size_t n;

	n = snprintf(text, sizeof(text), "%s#", line_for("testhost", pub));
	memset(text + n, 'x', KH_LINE_MAX);
	text[n + KH_LINE_MAX] = '\0';
	put_known(text, 0600);
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -EMSGSIZE);
	CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
	snprintf(want, sizeof(want), "%s:2: the line is longer than %d bytes\n",
		 user_file, KH_LINE_MAX);
	check_said(want);
	CHECK(!strstr(said, "cannot read "));
	done(&r);
	put_known(NULL, 0);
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

/* The one letter of the server's next global request, or an error. */
static int next_letter(struct run *r)
{
	const uint8_t *pl;
	size_t len;
	int err;

	while ((err = conn_take(&r->c, &pl, &len)) == -EAGAIN)
		CHECK_EQ(conn_wait(&r->c, NULL, 0, WAIT_MS), 0);

	return err ? err : pl[1 + BUF_U32_LEN];
}

static long ms_since(const struct timespec *a)
{
	struct timespec b;

	clock_gettime(CLOCK_MONOTONIC, &b);

	return (b.tv_sec - a->tv_sec) * 1000 +
	       (b.tv_nsec - a->tv_nsec) / 1000000;
}

/* Longer than the server has to say why it ended. */
static void hold_up(int sig)
{
	const struct timespec t = { .tv_sec = 1, .tv_nsec = 300000000 };
	int err = errno;

	nanosleep(&t, NULL);
	errno = err;
}

/*
 * A server that takes no more, so that our writes fail: what it sends
 * after that still says why it ended, and it has a second to do so.
 */
TEST(takes_no_more)
{
	static const uint8_t req[] = { SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 0 };
	/* Much later than the second. */
	static const char *const opts[] = { "ConnectTimeout 30", NULL };
	const struct itimerval soon = { .it_value.tv_usec = 150000 };
	struct sigaction act = { .sa_handler = hold_up }, old;
	struct timespec since;
	struct run r;

	/* Our KEXINIT fails, between its line and its DISCONNECT. */
	run(&r, "deaf\nversion\nsleep 100\n"
		"packet 01 0000000c 00000004 66756c6c 00000000\n",
	    NULL, false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(r.c.disconnected);
	CHECK_EQ(r.c.disconnect_code, SSH_DISCONNECT_TOO_MANY_CONNECTIONS);
	CHECK(!strcmp(r.c.disconnect_text, "full"));
	done(&r);

	/* It ends without a word. */
	run(&r, "deaf\nversion\nsleep 100\n", NULL, false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(r.c.v.done);
	CHECK(!r.c.disconnected);
	done(&r);

	/* It says so in time, but we are held up and read it later. */
	CHECK_EQ(sigaction(SIGALRM, &act, &old), 0);
	CHECK_EQ(setitimer(ITIMER_REAL, &soon, NULL), 0);
	run(&r, "deaf\nversion\nsleep 300\n"
		"packet 01 0000000c 00000004 66756c6c 00000000\n",
	    NULL, false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(r.c.disconnected);
	done(&r);
	CHECK_EQ(sigaction(SIGALRM, &old, NULL), 0);

	/* It does not end. */
	clock_gettime(CLOCK_MONOTONIC, &since);
	run(&r, "deaf\nversion\nsleep 15000\n", opts, false);
	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(ms_since(&since) < WAIT_MS);
	done(&r);

	/* Once keyed: its messages are taken, in their order, to the end. */
	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"deaf\npacket 50 00000001 78 00\nsleep 100\n"
		"packet 50 00000001 79 00\n"
		"packet 01 0000000b 00000003 627965 00000000\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(next_letter(&r), 'x');
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
				     CONN_REPLY_PROVE), 0);
	CHECK_EQ(conn_flush(&r.c), 0);
	CHECK_EQ(next_letter(&r), 'y');
	CHECK_EQ(next_letter(&r), -ECONNRESET);
	CHECK(r.c.disconnected && r.c.disconnect_keyed);
	CHECK(!strcmp(r.c.disconnect_text, "bye"));
	done(&r);

	/* We have read all there was, and are held up before we wait. */
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"deaf\npacket 50 00000001 78 00\nsleep 300\n"
		"packet 01 0000000b 00000003 627965 00000000\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(next_letter(&r), 'x');
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
				     CONN_REPLY_NONE), 0);
	CHECK_EQ(conn_flush(&r.c), 0);
	hold_up(0);
	CHECK_EQ(conn_wait(&r.c, NULL, 0, -1), 0);
	CHECK_EQ(next_letter(&r), -ECONNRESET);
	CHECK(r.c.disconnected);
	done(&r);

	/* Nor does it end here, and what we go on sending changes nothing. */
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"deaf\npacket 50 00000001 78 00\nsleep 15000\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(next_letter(&r), 'x');
	clock_gettime(CLOCK_MONOTONIC, &since);

	while (!r.err && ms_since(&since) < WAIT_MS) {
		CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
					     CONN_REPLY_NONE), 0);
		r.err = conn_wait(&r.c, NULL, 0, -1);
	}

	CHECK_EQ(r.err, -ECONNRESET);
	CHECK(ms_since(&since) < WAIT_MS);
	done(&r);
}

/*
 * How long it takes to close the connection to a server that takes no
 * more, which a write shows first, if @write. The shortest of three, as
 * the machine may be slow now and then.
 */
static long closed_in(bool write)
{
	static const uint8_t req[] = { SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 0 };
	long best = WAIT_MS;

	put_known(line_for("testhost", pub), 0600);

	for (int i = 0; i < 3; i++) {
		struct timespec since;
		struct run r;
		long ms;

		run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
			"deaf\npacket 50 00000001 78 00\nsleep 15000\n", NULL,
		    false);
		CHECK_EQ(r.err, 0);
		CHECK_EQ(next_letter(&r), 'x');

		if (write)
			CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
						     CONN_REPLY_NONE), 0);

		CHECK_EQ(conn_flush(&r.c), 0);
		clock_gettime(CLOCK_MONOTONIC, &since);
		done(&r);
		ms = ms_since(&since);

		if (ms < best)
			best = ms;
	}

	return best;
}

/*
 * It hears no goodbye, so its end is not waited for: that would take a
 * second, and the half that the command gets to end comes on top.
 */
TEST(no_goodbye)
{
	CHECK(closed_in(true) < 1000);
	CHECK(closed_in(false) < 1000);
}

/* A server's line, and "full" as above in a packet before any keys. */
static const char said_why[] =
	"SSH-2.0-x\r\n"
	"\0\0\0\x1c\x0a"
	"\x01\0\0\0\x0c\0\0\0\x04" "full\0\0\0\0"
	"\0\0\0\0\0\0\0\0\0";

/* A server over TCP that says why, and resets the connection at once. */
TEST(says_why_and_resets)
{
	const struct linger reset = { .l_onoff = 1 };
	struct conn_opts o = { .ssh_dir = ssh_dir };
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	struct sockaddr_in sin = { 0 };
	socklen_t len = sizeof(sin);
	int lfd, fd, n, err = 0;
	char port[32];
	struct run r;

	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK_EQ(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)), 0);
	CHECK_EQ(listen(lfd, 1), 0);
	CHECK_EQ(getsockname(lfd, (struct sockaddr *)&sin, &len), 0);
	snprintf(port, sizeof(port), "Port %u", ntohs(sin.sin_port));
	config_init(&r.cfg);
	CHECK_EQ(config_option(&r.cfg, port), 0);
	CHECK_EQ(config_option(&r.cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_finish(&r.cfg, "127.0.0.1", NULL, dir, "u"), 0);
	CHECK_EQ(conn_open(&r.c, &r.cfg, &o), 0);

	while (!err && transport_state(r.c.t) == TRANSPORT_CONNECTING)
		err = transport_wait(r.c.t, false, NULL, 0, WAIT_MS);

	CHECK_EQ(transport_state(r.c.t), TRANSPORT_OPEN);
	fd = accept(lfd, NULL, NULL);
	CHECK_EQ(write(fd, said_why, sizeof(said_why)), sizeof(said_why));

	/* If it were still on its way, the reset could drop it. */
	CHECK_EQ(transport_wait(r.c.t, false, NULL, 0, WAIT_MS), 0);
	CHECK_EQ(setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)),
		 0);
	close(fd);

	/* Our first write is to find it reset. */
	n = transport_pollfds(r.c.t, false, fds, ARRAY_SIZE(fds));
	CHECK_EQ(n, 1);
	fds[0].events = 0;
	CHECK_EQ(poll(fds, n, WAIT_MS), 1);
	CHECK(fds[0].revents & POLLERR);
	CHECK_EQ(conn_keyed(&r.c), -ECONNRESET);
	CHECK(r.c.disconnected);
	CHECK(!strcmp(r.c.disconnect_text, "full"));
	done(&r);
	close(lfd);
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

/* Take messages until an error, and return it: what @level shows is in said. */
static int take_all(struct run *r, enum log_level level)
{
	const uint8_t *pl;
	struct hearing h;
	int err = 0;
	size_t len;

	log_set_level(level);
	hear(&h);

	for (int i = 0; i < 50 && !err; i++) {
		err = conn_take(&r->c, &pl, &len);
		if (err == -EAGAIN)
			err = conn_wait(&r->c, NULL, 0, WAIT_MS);
		else if (!err)
			CHECK(!"no message passed");
	}

	heard(&h);
	log_set_level(LOG_INFO);

	return err;
}

/*
 * The server's DEBUG messages (RFC 4253 section 11.3): shown when it
 * says always_display, any non-zero value being TRUE, else only with
 * -v; line by line, CR LF taken as a line's end, and escaped.
 */
TEST(debug)
{
	static const char script[] = PEER_KEXED
		/* "first\r\nsecond", always shown. */
		"packet 04 01 0000000d 66697273740d0a7365636f6e64 00000000\n"
		/* "hidden", shown with -v. */
		"packet 04 00 00000006 68696464656e 00000000\n"
		/* "two", with always_display 2. */
		"packet 04 02 00000003 74776f 00000002 656e\n"
		/* "a", ESC "[31mb". */
		"packet 04 01 00000007 611b5b33316d62 00000000\n"
		/* "\nthird". */
		"packet 04 01 00000006 0a7468697264 00000000\n"
		/* "x", a NUL and "y". */
		"packet 04 01 00000003 780079 00000000\n"
		"sleep 100\n";
	char ok[sizeof(dir) + 16], text[4096];
	static const char *const bad[] = {
		PEER_KEXED "packet 04 01 00000005 6162\nsleep 1000\n",
		PEER_KEXED "packet 04 01 00000002 6162 00000002 65\n"
			   "sleep 1000\n",
	};
	const char *opts[2] = { 0 }, *p;
	struct run r;
	int n;

	put_known(line_for("testhost", pub), 0600);

	for (int verbose = 0; verbose < 2; verbose++) {
		opts[0] = peer_then_ok(script, ok);
		run(&r, "", opts, false);
		CHECK_EQ(r.err, 0);
		CHECK_EQ(take_all(&r, verbose ? LOG_DEBUG : LOG_INFO),
			 -ECONNRESET);
		done(&r);
		check_said("macssh: testhost says: first\n"
			   "macssh: testhost says: second\n");
		check_said("macssh: testhost says: two\n");
		check_said("testhost says: a\\x1b[31mb\n");
		check_said("testhost says:\x20\n"
			   "macssh: testhost says: third\n");
		check_said("macssh: testhost says: x\n"
			   "macssh: testhost says: y\n");
		CHECK(!strstr(said, "\x1b"));
		CHECK(!strstr(said, "\\x0d"));
		CHECK(!strstr(said, "testhost says: hidden\n") == !verbose);
	}

	/* No more of one than 900 bytes. */
	n = snprintf(text, sizeof(text), PEER_KEXED "packet 04 01 %08x ",
		     DEBUG_SHOWN + 1);

	for (int i = 0; i < DEBUG_SHOWN; i++)
		n += snprintf(text + n, sizeof(text) - n, "%02x", 'y');

	snprintf(text + n, sizeof(text) - n, "%02x 00000000\nsleep 100\n",
		 'z');
	opts[0] = peer_then_ok(text, ok);
	run(&r, "", opts, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(take_all(&r, LOG_INFO), -ECONNRESET);
	done(&r);
	p = strstr(said, "says: ");
	p = p ? p + strlen("says: ") : "";
	CHECK_EQ(strspn(p, "y"), DEBUG_SHOWN);
	CHECK(p[strspn(p, "y")] == '\n');

	/* One cut short, in its text or its language, ends the connection. */
	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		opts[0] = peer_then_ok(bad[i], ok);
		run(&r, "", opts, false);
		CHECK_EQ(r.err, 0);
		CHECK_EQ(take_all(&r, LOG_INFO), -EBADMSG);
		done(&r);
	}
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
 * lost, and said so. A reply nobody asked for is the session's.
 */
TEST(keepalive)
{
	static const char *const slow[] = { "ServerAliveInterval 2", NULL };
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
	CHECK_EQ(keep_alive(&r, &passed), -ECONNRESET);

	/* Three replies taken; the fourth, unasked for, came through. */
	CHECK_EQ(passed, 1);
	CHECK(!r.c.alive_lost);
	CHECK_EQ(r.c.n_replies, 0);
	done(&r);

	/* A server that keeps talking is not asked. */
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\npacket 02 00000000\nsleep 300\n"
		"packet 02 00000000\nsleep 300\n", slow, false);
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

/* A reply counts also if it came after we last read, and we were held up. */
TEST(alive_held_up)
{
	const struct timespec held = { .tv_sec = 1, .tv_nsec = 200000000 };
	struct pollfd fds[TRANSPORT_POLLFDS_MAX];
	static const char *const opts[] = {
		"ServerAliveInterval 1", "ServerAliveCountMax 1", NULL,
	};
	const uint8_t *pl;
	struct run r;
	int timeout;
	size_t len;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80 " KEEPALIVE_HEX "\npacket 52\nsleep 15000\n", opts,
	    false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_alive(&r.c, &timeout), 0);
	nanosleep(&held, NULL);
	CHECK_EQ(conn_take(&r.c, &pl, &len), -EAGAIN);
	CHECK_EQ(conn_alive(&r.c, &timeout), 0);
	CHECK_EQ(r.c.n_replies, 1);
	CHECK_EQ(conn_flush(&r.c), 0);
	CHECK_EQ(transport_pollfds(r.c.t, false, fds, ARRAY_SIZE(fds)), 1);
	CHECK_EQ(poll(fds, 1, WAIT_MS), 1);
	nanosleep(&held, NULL);
	CHECK_EQ(conn_alive(&r.c, &timeout), 0);
	CHECK_EQ(timeout, 0);
	CHECK_EQ(conn_take(&r.c, &pl, &len), -EAGAIN);
	CHECK_EQ(r.c.n_replies, 0);

	/* And then it is an interval until the next. */
	CHECK_EQ(conn_alive(&r.c, &timeout), 0);
	CHECK(timeout > 0);
	done(&r);
}

/*
 * Bytes of a message that never gets whole are no sign of life, however
 * often they come: they may be anyone's.
 */
TEST(alive_trickle)
{
	static const char *const opts[] = {
		"ServerAliveInterval 1", "ServerAliveCountMax 1", NULL,
	};
	struct timespec a, b;
	struct run r;
	int passed;
	long ms;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"chunk 1 200\npacket 02 00000000\n", opts, false);
	CHECK_EQ(r.err, 0);
	clock_gettime(CLOCK_MONOTONIC, &a);
	CHECK_EQ(keep_alive(&r, &passed), -ETIMEDOUT);
	clock_gettime(CLOCK_MONOTONIC, &b);
	ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
	CHECK(r.c.alive_lost);
	CHECK(ms >= 1500 && ms < 4500);
	done(&r);
}

/*
 * Replies to our global requests are matched to them in order: a
 * keepalive's is taken, the next one's passed on, saying what for.
 */
TEST(replies)
{
	static const uint8_t req[] = { SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 1 };
	const uint8_t *pl;
	struct run r;
	size_t len;
	int err;

	put_known(line_for("testhost", pub), 0600);
	run(&r, "version\nexpect-version\nhostkey " SEED_HEX "\nkex\n"
		"expect 80 00000000 01\nexpect 80 00000000 01\n"
		"packet 52\npacket 51 0000\nsleep 100\n", NULL, false);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
				     CONN_REPLY_KEEPALIVE), 0);
	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
				     CONN_REPLY_PROVE), 0);
	while ((err = conn_take(&r.c, &pl, &len)) == -EAGAIN)
		CHECK_EQ(conn_wait(&r.c, NULL, 0, WAIT_MS), 0);

	CHECK_EQ(err, 0);
	CHECK_EQ(pl[0], SSH_MSG_REQUEST_SUCCESS);
	CHECK_EQ(len, 3);
	CHECK_EQ(r.c.reply_for, CONN_REPLY_PROVE);
	CHECK_EQ(r.c.n_replies, 0);

	/* At most CONN_REPLIES_MAX await. */
	for (int i = 0; i < CONN_REPLIES_MAX; i++)
		CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
					     CONN_REPLY_KEEPALIVE), 0);

	CHECK_EQ(conn_global_request(&r.c, req, sizeof(req),
				     CONN_REPLY_KEEPALIVE), -ENOBUFS);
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

	/* The same for one whose line cannot be read. */
	put_known("testhost " BAD_KEY "\n", 0600);
	run_asked(&r, &t, KEXED, NULL, say_yes, 0);
	CHECK_EQ(r.err, 0);
	CHECK_EQ(r.c.key, CONN_KEY_ADDED);
	check_shown(&t, "testhost is known in ");
	check_shown(&t, ":1" UNREADABLE ", so this one");
	CHECK(!said[0]);
	done(&r);

	/* And for both. */
	put_known("testhost ssh-rsa AAAA\ntesthost " BAD_KEY "\n", 0600);
	run_asked(&r, &t, KEXED, NULL, say_no, 0);
	CHECK_EQ(r.err, -EPERM);
	check_shown(&t, ":1, which macSSH cannot check this key against.");
	check_shown(&t, ":2" UNREADABLE);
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
	ask_tty = "/dev/full";
	run(&r, KEXED, NULL, false);
	CHECK_EQ(r.err, -ENOSPC);
	CHECK_EQ(r.c.key, CONN_KEY_REFUSED);
	check_said("testhost: cannot ask on /dev/full: ");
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
	RUN(revoked_on_every_port);
	RUN(revoked_elsewhere);
	RUN(damaged_lines);
	RUN(damaged_and_more);
	RUN(refused);
	RUN(probe);
	RUN(endless_line);
	RUN(unreadable);
	RUN(disconnect);
	RUN(takes_no_more);
	RUN(no_goodbye);
	RUN(says_why_and_resets);
	RUN(goodbye);
	RUN(unimplemented);
	RUN(debug);
	RUN(keepalive);
	RUN(alive_held_up);
	RUN(alive_trickle);
	RUN(replies);
	RUN(comments);
	RUN(early_message);
	RUN(timeout);
	RUN(bad_name);
	RUN(bad_server);
	RUN(prompt);
	RUN(prompt_deadline);
	crypto_exit();

	return test_result();
}
