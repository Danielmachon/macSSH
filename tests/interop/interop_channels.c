// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Many channels at once on one connection to OpenSSH's sshd -i, through
 * the event loop and its pumps: commands in several session channels,
 * one fed on its input, one with an exit status of its own, and a
 * direct-tcpip channel to an echo listener here.
 *
 * usage: interop_channels DIR, the directory tests/ext/openssh.sh built in.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../unit/test.h"
#include "client/conn.h"
#include "client/login.h"
#include "client/loop.h"
#include "client/pump.h"
#include "core/ssh.h"
#include "util/log.h"

#define OPENSSH		"openssh-10.6p2"
#define RUN_DIR_SIZE	4096
#define PATH_SIZE	(RUN_DIR_SIZE + 256)
/* sshd's MaxSessions is 10: this many commands at once, and the echo. */
#define COMMANDS	9
#define OUT_MAX		256
#define ECHO_DATA	"through the server and back"

static const char *dir;
static char run_dir[RUN_DIR_SIZE];

/* One channel: its command, if a session, its pipes and what came. */
struct chan {
	struct loop_owner own;
	struct pump p;
	struct channel *ch;
	const char *command;
	int out[2];
	bool started, closed, exited;
	uint32_t status;
};

static int chan_event(struct loop *l, void *arg, struct channel *ch, int ev)
{
	struct chan *c = arg;

	switch (ev) {
	case CHANNEL_OPENED:
		if (!c->command) {
			pump_start(&c->p);
			return 0;
		}

		return channel_exec(ch, c->command);
	case CHANNEL_REFUSED:
		fprintf(stderr, "channel %u refused: %s\n", ch->id, ch->text);
		return -ECONNREFUSED;
	case CHANNEL_REPLY:
		if (!ch->reply_ok)
			return -EPERM;

		c->started = true;
		pump_start(&c->p);
		return 0;
	case CHANNEL_EXIT:
		c->exited = true;
		c->status = ch->exit_status;
		return 0;
	case CHANNEL_CLOSED:
		c->closed = true;
		loop_release(l);
		return pump_event(&c->p, ev);
	default:
		return pump_event(&c->p, ev);
	}
}

static const struct loop_owner_ops chan_ops = { .event = chan_event };

static void chan_start(struct chan *c, struct loop *l, struct channel *ch,
		       const struct pump_opts *o)
{
	c->own = (struct loop_owner){ &chan_ops, c };
	c->ch = ch;
	loop_own(ch, &c->own);
	CHECK_EQ(pump_init(&c->p, l, ch, o), 0);
	loop_hold(l);
}

/* A listener on 127.0.0.1 that echoes one connection, in a child. */
static pid_t echo_server(uint16_t *port)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	socklen_t len = sizeof(a);
	pid_t pid;

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&a, sizeof(a)), 0);
	CHECK_EQ(listen(fd, 1), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&a, &len), 0);
	*port = ntohs(a.sin_port);
	pid = fork();
	if (!pid) {
		int s = accept(fd, NULL, NULL);
		char buf[OUT_MAX];
		ssize_t n;

		while (s >= 0 && (n = read(s, buf, sizeof(buf))) > 0)
			if (write(s, buf, n) != n)
				break;

		_exit(0);
	}

	close(fd);

	return pid;
}

static size_t slurp(int fd, char *buf, size_t size)
{
	size_t n = 0;
	ssize_t got;

	while (n < size - 1 && (got = read(fd, buf + n, size - 1 - n)) > 0)
		n += got;

	buf[n] = '\0';

	return n;
}

TEST(many_channels)
{
	char cfg[PATH_SIZE], log[PATH_SIZE], opt[3 * PATH_SIZE];
	char known[PATH_SIZE], out[OUT_MAX], want[OUT_MAX];
	struct conn_opts o = { .ssh_dir = run_dir };
	static struct chan cmd[COMMANDS], echo;
	struct config config;
	struct channel *ch;
	int in[2], sv[2];
	pid_t echo_pid;
	struct loop l;
	struct conn c;
	uint16_t port;
	FILE *f;

	snprintf(cfg, sizeof(cfg), "%s/channels.cfg", run_dir);
	snprintf(log, sizeof(log), "%s/channels.log", run_dir);
	snprintf(known, sizeof(known), "%s/channels_known", run_dir);
	unlink(known);
	f = fopen(cfg, "w");
	CHECK(f);

	if (!f)
		return;

	fprintf(f, "HostKey %s/keys/host_mldsa\nPidFile none\n"
		"StrictModes no\nAuthorizedKeysFile %s/keys/user_mldsa.pub\n"
		"SshdSessionPath %s/" OPENSSH "/sshd-session\n"
		"SshdAuthPath %s/" OPENSSH "/sshd-auth\nLogLevel DEBUG3\n",
		dir, dir, dir, dir);
	fclose(f);

	config_init(&config);
	snprintf(opt, sizeof(opt), "ProxyCommand %s/" OPENSSH "/sshd -i -f %s"
		 " -E %s", dir, cfg, log);
	CHECK_EQ(config_option(&config, opt), 0);
	snprintf(opt, sizeof(opt), "UserKnownHostsFile %s", known);
	CHECK_EQ(config_option(&config, opt), 0);
	snprintf(opt, sizeof(opt), "IdentityFile %s/keys/user_mldsa", dir);
	CHECK_EQ(config_option(&config, opt), 0);
	CHECK_EQ(config_option(&config, "IdentityAgent none"), 0);
	CHECK_EQ(config_option(&config, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&config, "StrictHostKeyChecking accept-new"),
		 0);

	/* sshd takes only its own user, as it does not run as root. */
	CHECK_EQ(config_finish(&config, "interop-host", NULL, run_dir,
			       getpwuid(getuid())->pw_name), 0);
	CHECK_EQ(conn_open(&c, &config, &o), 0);
	CHECK_EQ(conn_keyed(&c), 0);
	if (login_run(&c)) {
		CHECK(0);
		conn_close(&c);
		config_free(&config);
		return;
	}

	loop_init(&l, &c);

	/* The commands, each in its own channel, all open at once. */
	CHECK_EQ(pipe(in), 0);

	for (int i = 0; i < COMMANDS; i++) {
		static char commands[COMMANDS][32];
		struct chan *k = &cmd[i];

		if (i == 0)
			snprintf(commands[i], sizeof(commands[i]), "cat");
		else if (i == 1)
			snprintf(commands[i], sizeof(commands[i]), "exit 7");
		else
			snprintf(commands[i], sizeof(commands[i]), "echo %d",
				 i);

		k->command = commands[i];
		CHECK_EQ(pipe(k->out), 0);
		CHECK_EQ(channel_open_session(&c.chans, &ch), 0);
		chan_start(k, &l, ch, &(struct pump_opts){
			.in = i ? -1 : in[0], .out = k->out[1], .err = -1 });
	}

	CHECK_EQ(write(in[1], "fed", 3), 3);
	close(in[1]);

	/* And a TCP connection through the server, both ways. */
	echo_pid = echo_server(&port);
	CHECK_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	CHECK_EQ(write(sv[1], ECHO_DATA, strlen(ECHO_DATA)), strlen(ECHO_DATA));
	CHECK_EQ(shutdown(sv[1], SHUT_WR), 0);
	CHECK_EQ(channel_open_direct_tcpip(&c.chans, "127.0.0.1", port,
					   "127.0.0.1", 65535, &ch), 0);
	chan_start(&echo, &l, ch, &(struct pump_opts){
		.in = sv[0], .out = sv[0], .err = -1, .shut_out = true,
		.close_at_end = true });
	CHECK_EQ(c.chans.n, COMMANDS + 1);

	CHECK_EQ(loop_run(&l), 0);

	for (int i = 0; i < COMMANDS; i++) {
		struct chan *k = &cmd[i];

		CHECK(k->started && k->closed && k->exited);
		close(k->out[1]);
		slurp(k->out[0], out, sizeof(out));
		close(k->out[0]);

		if (i == 0)
			snprintf(want, sizeof(want), "fed");
		else if (i == 1)
			want[0] = '\0';
		else
			snprintf(want, sizeof(want), "%d\n", i);

		if (strcmp(out, want))
			fprintf(stderr, "channel %d: '%s', not '%s'\n", i, out,
				want);

		CHECK(!strcmp(out, want));
		CHECK_EQ(k->status, i == 1 ? 7 : 0);
		pump_fini(&k->p);
		CHECK_EQ(channel_free(k->ch), 0);
	}

	CHECK(echo.closed);
	close(sv[0]);
	slurp(sv[1], out, sizeof(out));
	CHECK(!strcmp(out, ECHO_DATA));
	close(sv[1]);
	pump_fini(&echo.p);
	CHECK_EQ(channel_free(echo.ch), 0);
	CHECK_EQ(c.chans.n, 0);
	close(in[0]);
	loop_free(&l);
	conn_close(&c);
	config_free(&config);
	waitpid(echo_pid, NULL, 0);
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fputs("usage: interop_channels DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);
	signal(SIGPIPE, SIG_IGN);

	if (crypto_init())
		return EXIT_FAILURE;

	log_set_level(LOG_ERR);
	RUN(many_channels);
	crypto_exit();

	return test_result();
}
