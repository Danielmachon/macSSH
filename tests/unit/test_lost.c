// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A connection that the system did not keep up: its error is said in its
 * own words, also where the same number means something else when it is
 * ours, such as a channel the server refuses.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

#include "test.h"
#include "../lib/tmpdir.h"
#include "client/conn.h"
#include "client/explain.h"
#include "client/session.h"
#include "util/log.h"
#include "util/mem.h"

/* The peer answers the key exchange, takes a request and is gone. */
#define KEXED		"version\nexpect-version\nkex\n"
#define ASKED		KEXED "expect 90\n"
#define SAID_MAX	512

static char peer_path[4096], dir[TEST_DIR_MAX];

/* All but the first are ours as well. */
static const int errors[] = {
	-EHOSTUNREACH, -ECONNREFUSED, -EACCES, -EPERM, -EPROTO, -EMSGSIZE,
	-EINVAL, -EOPNOTSUPP,
};

/* What the system calls of a transport give once they fail. */
static const struct transport_ops *real_ops;
static int fail_with;

static ssize_t read_fails(struct transport *t, void *buf, size_t len)
{
	ssize_t n = real_ops->read(t, buf, len);

	/* In place of the end: what came before it is still read. */
	return n ? n : fail_with;
}

/* So that an end is not found before the wait for it has failed. */
static ssize_t read_nothing(struct transport *t, void *buf, size_t len)
{
	return -EAGAIN;
}

static ssize_t write_fails(struct transport *t, const void *buf, size_t len)
{
	return fail_with;
}

static int process_fails(struct transport *t, const struct pollfd *fds,
			 size_t n)
{
	return fail_with;
}

/* Start connecting to a peer that runs @script. */
static int start(struct conn *c, struct config *cfg, const char *script)
{
	struct conn_opts o = { .ssh_dir = dir };
	char cmd[sizeof(peer_path) + SAID_MAX];

	/* The peer's key is a fresh one each time. */
	unlink("known_hosts");
	config_init(cfg);
	CHECK_EQ(config_target(cfg, "testhost", NULL, dir, "u"), 0);
	CHECK_EQ(config_option(cfg, "UserKnownHostsFile known_hosts"), 0);
	CHECK_EQ(config_option(cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(cfg, "StrictHostKeyChecking accept-new"), 0);
	CHECK_EQ(config_finish(cfg), 0);
	snprintf(cmd, sizeof(cmd), "%s -e '%s' 2>/dev/null", peer_path,
		 script);
	cfg->proxy_command = strdup(cmd);
	CHECK(cfg->proxy_command);

	return conn_open(c, cfg, &o);
}

/* Run a session if @session, or only say @err: whether @want is said. */
static bool says(struct conn *c, int err, bool session, const char *want)
{
	int saved = dup(STDERR_FILENO), null = open("/dev/null", O_RDWR);
	struct session_opts o = {
		.command = "cmd", .in = null, .out = null, .err = null,
	};
	FILE *f = tmpfile();
	char said[SAID_MAX];

	CHECK(f && saved >= 0 && null >= 0);
	fflush(stderr);
	dup2(fileno(f), STDERR_FILENO);

	if (session)
		err = session_run(c, &o);
	else
		conn_explain(c, err);

	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	close(null);
	rewind(f);
	said[fread(said, 1, sizeof(said) - 1, f)] = '\0';
	fclose(f);

	if (session)
		CHECK_EQ(err, SESSION_EXIT_ERROR);

	if (strcmp(said, want))
		fprintf(stderr, "wanted \"%s\", got \"%s\"\n", want, said);

	return !strcmp(said, want);
}

/* Put what is to be said of @err at @text, of SAID_MAX bytes. */
static const char *message(char *text, bool session, int err)
{
	snprintf(text, SAID_MAX, "macssh: error: testhost: %s%s\n",
		 session ? "the connection was lost: " : "", strerror(-err));

	return text;
}

/*
 * Connect to a peer that runs @script, with the calls of @fail in place
 * of the transport's: from the start, whether that gives @err and @want
 * is said, or if @session, in a session, which says it itself.
 */
static bool ends(const struct transport_ops *fail, const char *script,
		 bool session, int err, const char *want)
{
	struct transport_ops ops;
	struct config cfg;
	struct conn c;
	int ret = 0;
	bool ok;

	CHECK_EQ(start(&c, &cfg, script), 0);

	if (session)
		CHECK_EQ(conn_keyed(&c), 0);

	real_ops = c.t->ops;
	ops = *real_ops;
	ops.read = fail->read ? fail->read : ops.read;
	ops.write = fail->write ? fail->write : ops.write;
	ops.process = fail->process ? fail->process : ops.process;
	c.t->ops = &ops;

	if (!session)
		ret = conn_keyed(&c);

	ok = says(&c, ret, session, want) && (session || ret == err);

	if (err == -ENOLINK)
		CHECK_EQ(c.lost, fail_with);

	c.t->ops = real_ops;
	conn_close(&c);
	config_free(&cfg);

	return ok;
}

/*
 * Wherever it comes up and whatever its number, before there are keys and
 * in a session: -ECONNREFUSED is not the server's refusal of one here.
 */
TEST(connected)
{
	static const struct transport_ops fails[] = {
		{ .read = read_fails },
		{ .write = write_fails },
		{ .read = read_nothing, .process = process_fails },
	};

	for (size_t i = 0; i < ARRAY_SIZE(errors); i++) {
		char before[SAID_MAX], in[SAID_MAX];

		fail_with = errors[i];
		message(before, false, fail_with);
		message(in, true, fail_with);

		for (size_t k = 0; k < ARRAY_SIZE(fails); k++) {
			CHECK(ends(&fails[k], "expect-version\n", false,
				   -ENOLINK, before));
			CHECK(ends(&fails[k], ASKED, true, -ENOLINK, in));
		}
	}
}

/* An end and a timeout mean the same whoever finds them. */
TEST(same_meaning)
{
	static const struct transport_ops fail = { .read = read_fails };
	char want[SAID_MAX];

	fail_with = -ETIMEDOUT;
	CHECK(ends(&fail, "expect-version\n", false, fail_with,
		   message(want, false, fail_with)));
	CHECK(ends(&fail, ASKED, true, fail_with,
		   message(want, true, fail_with)));
	fail_with = -ECONNRESET;
	CHECK(ends(&fail, "expect-version\n", false, fail_with,
		   "macssh: error: testhost closed the connection before "
		   "identifying itself\n"));
}

int main(int argc, char **argv)
{
	char *path = realpath(argv[0], NULL), *slash;

	/* The peer is built next to this test, which runs in @dir. */
	slash = path ? strrchr(path, '/') : NULL;
	snprintf(peer_path, sizeof(peer_path), "%.*smacssh-peer",
		 slash ? (int)(slash - path + 1) : 0, path);
	free(path);
	test_tmpdir(dir, sizeof(dir), "test_lost");
	CHECK_EQ(chdir(dir), 0);
	signal(SIGPIPE, SIG_IGN);
	CHECK_EQ(crypto_init(), 0);
	log_set_level(LOG_ERR);

	RUN(connected);
	RUN(same_meaning);
	crypto_exit();

	return test_result();
}
