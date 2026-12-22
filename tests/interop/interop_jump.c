// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Connections inside connections, all to OpenSSH's sshd: the first over
 * a ProxyCommand, each further one over a tunnel through the one before
 * to a listener here that runs sshd -i. Every hop has its own key
 * exchange, host key check and login; both sides renew keys often.
 *
 * usage: interop_jump DIR, the directory tests/ext/openssh.sh built in.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pty.h>
#include <pwd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../unit/test.h"
#include "client/conn.h"
#include "client/login.h"
#include "client/session.h"
#include "client/tunnel.h"
#include "util/log.h"

#define OPENSSH		"openssh-10.6p2"
#define RUN_DIR_SIZE	4096
#define PATH_SIZE	(RUN_DIR_SIZE + 256)
#define HOPS		3
#define BULK		(3 * 1024 * 1024)
/* Both sides renew their keys after about this much. */
#define REKEY_BYTES	(256 * 1024)

static const char *dir;
static char run_dir[RUN_DIR_SIZE], known[PATH_SIZE], sshd_cmd[3 * PATH_SIZE];
static uint16_t port;

struct hop {
	struct config cfg;
	struct conn c;
	struct loop l;
};

/* A listener that runs sshd -i for each connection, until killed. */
static pid_t inetd(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET };
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	socklen_t len = sizeof(a);
	pid_t pid;

	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(fd >= 0);
	CHECK_EQ(bind(fd, (struct sockaddr *)&a, sizeof(a)), 0);
	CHECK_EQ(listen(fd, HOPS), 0);
	CHECK_EQ(getsockname(fd, (struct sockaddr *)&a, &len), 0);
	port = ntohs(a.sin_port);
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		signal(SIGCHLD, SIG_IGN);

		for (;;) {
			int s = accept(fd, NULL, NULL);

			if (s < 0)
				_exit(EXIT_FAILURE);

			if (!fork()) {
				signal(SIGCHLD, SIG_DFL);
				dup2(s, STDIN_FILENO);
				dup2(s, STDOUT_FILENO);
				execl("/bin/sh", "sh", "-c", sshd_cmd, NULL);
				_exit(EXIT_FAILURE);
			}

			close(s);
		}
	}

	close(fd);

	return pid;
}

/* The terminal to ask about new host keys on; none, and all are taken. */
static const char *ask_tty;

/*
 * Connect @h, through @via if there is one, up to the keys: 0, or the
 * error. The known_hosts file is @file.
 */
static int hop_open(struct hop *h, struct hop *via, const char *file)
{
	struct conn_opts o = { .ssh_dir = run_dir, .tty = ask_tty };
	char opt[4 * PATH_SIZE];
	int err;

	config_init(&h->cfg);

	if (via) {
		snprintf(opt, sizeof(opt), "Port %u", port);
		CHECK_EQ(transport_tunnel_new(&o.transport, &via->l,
					      "127.0.0.1", port), 0);
	} else {
		snprintf(opt, sizeof(opt), "ProxyCommand %s", sshd_cmd);
	}

	CHECK_EQ(config_option(&h->cfg, opt), 0);
	snprintf(opt, sizeof(opt), "UserKnownHostsFile %s", file);
	CHECK_EQ(config_option(&h->cfg, opt), 0);
	snprintf(opt, sizeof(opt), "IdentityFile %s/keys/user_mldsa", dir);
	CHECK_EQ(config_option(&h->cfg, opt), 0);
	CHECK_EQ(config_option(&h->cfg, "IdentityAgent none"), 0);
	CHECK_EQ(config_option(&h->cfg, "GlobalKnownHostsFile none"), 0);
	CHECK_EQ(config_option(&h->cfg, ask_tty ? "StrictHostKeyChecking ask" :
			       "StrictHostKeyChecking accept-new"), 0);
	CHECK_EQ(config_option(&h->cfg, "ServerAliveInterval 1"), 0);

	/* sshd takes only its own user, as it does not run as root. */
	CHECK_EQ(config_finish(&h->cfg, via ? "127.0.0.1" : "first-hop", NULL,
			       run_dir, getpwuid(getuid())->pw_name), 0);
	err = conn_open(&h->c, &h->cfg, &o);
	if (!err)
		err = conn_keyed(&h->c);

	loop_init(&h->l, &h->c);
	h->c.k.rekey_bytes = REKEY_BYTES;

	return err;
}

static void hop_close(struct hop *h)
{
	loop_free(&h->l);
	conn_close(&h->c);
	config_free(&h->cfg);
}

/* What the file at @path holds, up to @size bytes, into @buf. */
static size_t slurp(const char *path, char *buf, size_t size)
{
	FILE *f = fopen(path, "r");
	size_t n = 0;

	if (f) {
		n = fread(buf, 1, size, f);
		fclose(f);
	}

	return n;
}

/* Three hops, and a session through them all, each way in bulk. */
TEST(nested)
{
	struct session_opts o = { .command = "cat; exit 5" };
	char in[PATH_SIZE], out[PATH_SIZE], text[8192];
	static char data[BULK], back[BULK + 1];
	static struct hop hop[HOPS];
	size_t n;
	FILE *f;

	unlink(known);

	for (int i = 0; i < HOPS; i++) {
		CHECK_EQ(hop_open(&hop[i], i ? &hop[i - 1] : NULL, known), 0);
		CHECK_EQ(login_run(&hop[i].c), 0);
	}

	for (size_t i = 0; i < sizeof(data); i++)
		data[i] = i * 7 + i / 251;

	snprintf(in, sizeof(in), "%s/jump.in", run_dir);
	snprintf(out, sizeof(out), "%s/jump.out", run_dir);
	f = fopen(in, "w");
	CHECK(f && fwrite(data, 1, sizeof(data), f) == sizeof(data));
	CHECK(f && !fclose(f));
	o.in = open(in, O_RDONLY);
	o.out = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	o.err = STDERR_FILENO;
	CHECK_EQ(session_run(&hop[HOPS - 1].c, &o), 5);
	close(o.in);
	close(o.out);
	n = slurp(out, back, sizeof(back));
	CHECK(n == sizeof(data) && !memcmp(back, data, n));

	/* Every connection renewed its keys under the load. */
	for (int i = 0; i < HOPS; i++)
		CHECK(hop[i].c.k.done > 5);

	for (int i = HOPS - 1; i >= 0; i--)
		hop_close(&hop[i]);

	/* The hops have names of their own in known_hosts. */
	n = slurp(known, text, sizeof(text) - 1);
	text[n] = '\0';
	CHECK(strstr(text, "first-hop ssh-mldsa44-ed25519 "));
	snprintf(in, sizeof(in), "[127.0.0.1]:%u ssh-mldsa44-ed25519 ", port);
	CHECK(strstr(text, in));
	unlink(out);
}

/*
 * A host behind the first whose key has changed is refused, whatever the
 * first is; the first goes on, and takes another through.
 */
TEST(inner_refused)
{
	char bad[PATH_SIZE], line[8192], *key;
	int saved = dup(STDERR_FILENO), ret;
	static struct hop outer, inner;
	char name[64], said[1024];
	FILE *f, *err = tmpfile();

	/* The inner host's name with another key, by one letter of it. */
	snprintf(bad, sizeof(bad), "%s/jump_bad", run_dir);
	line[slurp(known, line, sizeof(line) - 1)] = '\0';
	key = strstr(line, "[127.0.0.1]");
	CHECK(key);

	if (!key)
		return;

	key += strcspn(key, "\n") - 10;
	*key = *key == 'A' ? 'B' : 'A';
	f = fopen(bad, "w");
	CHECK(f && fputs(line, f) >= 0 && !fclose(f));

	CHECK_EQ(hop_open(&outer, NULL, known), 0);
	CHECK_EQ(login_run(&outer.c), 0);

	/* Said of the inner host, by its own name. */
	CHECK(err && saved >= 0);
	fflush(stderr);
	dup2(fileno(err), STDERR_FILENO);
	ret = hop_open(&inner, &outer, bad);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	rewind(err);
	said[fread(said, 1, sizeof(said) - 1, err)] = '\0';
	fclose(err);
	CHECK_EQ(ret, -EPERM);
	snprintf(name, sizeof(name), "[127.0.0.1]:%u: the host key has "
		 "changed", port);
	CHECK(strstr(said, name));
	CHECK(conn_refused(&inner.c, -EPERM));
	hop_close(&inner);

	CHECK_EQ(hop_open(&inner, &outer, known), 0);
	CHECK_EQ(login_run(&inner.c), 0);
	hop_close(&inner);

	/* Both channels are closed by now, or will be once served. */
	CHECK_EQ(loop_turn(&outer.l), 0);
	hop_close(&outer);
}

/*
 * A person who takes their time over an inner host's key does not stop
 * the connection beneath: its keepalives go and are answered.
 */
TEST(asked_inside)
{
	char fresh[PATH_SIZE], name[256], text[4096];
	int master, slave, status = -1;
	static struct hop outer, inner;
	unsigned long turns;
	pid_t pid;
	size_t n;

	snprintf(fresh, sizeof(fresh), "%s/jump_fresh", run_dir);
	unlink(fresh);
	CHECK_EQ(openpty(&master, &slave, name, NULL, NULL), 0);
	CHECK_EQ(hop_open(&outer, NULL, known), 0);
	CHECK_EQ(login_run(&outer.c), 0);
	turns = outer.l.turns;
	fflush(stderr);
	pid = fork();
	CHECK(pid >= 0);

	if (!pid) {
		n = 0;

		/*
		 * The question, and an answer after some thought: halfway
		 * between two keepalives, so that none waits for its reply.
		 */
		while (n + 1 < sizeof(text)) {
			ssize_t got = read(master, text + n,
					   sizeof(text) - 1 - n);

			if (got <= 0)
				_exit(EXIT_FAILURE);

			n += got;
			text[n] = '\0';

			if (strstr(text, "? "))
				break;
		}

		usleep(2500000);
		_exit(write(master, "yes\n", 4) == 4 ? 0 : EXIT_FAILURE);
	}

	ask_tty = name;
	CHECK_EQ(hop_open(&inner, &outer, fresh), 0);
	ask_tty = NULL;
	CHECK_EQ(waitpid(pid, &status, 0), pid);
	CHECK_EQ(status, 0);
	CHECK_EQ(inner.c.key, CONN_KEY_ADDED);

	/* At least two keepalives and their replies, and no spinning. */
	CHECK(outer.l.turns - turns >= 4 && outer.l.turns - turns < 100);
	CHECK_EQ(outer.c.alive_missed, 0);
	CHECK_EQ(login_run(&inner.c), 0);
	hop_close(&inner);
	hop_close(&outer);
	n = slurp(fresh, text, sizeof(text) - 1);
	text[n] = '\0';
	CHECK(strstr(text, "[127.0.0.1]:"));
	unlink(fresh);
	close(master);
	close(slave);
}

int main(int argc, char **argv)
{
	char cfg[PATH_SIZE];
	pid_t pid;
	FILE *f;

	if (argc != 2) {
		fputs("usage: interop_jump DIR\n", stderr);
		return EXIT_FAILURE;
	}

	dir = argv[1];
	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	mkdir(run_dir, 0700);
	snprintf(known, sizeof(known), "%s/jump_known", run_dir);
	snprintf(cfg, sizeof(cfg), "%s/jump.cfg", run_dir);
	f = fopen(cfg, "w");
	CHECK(f);

	if (!f)
		return EXIT_FAILURE;

	fprintf(f, "HostKey %s/keys/host_mldsa\nPidFile none\n"
		"StrictModes no\nAuthorizedKeysFile %s/keys/user_mldsa.pub\n"
		"SshdSessionPath %s/" OPENSSH "/sshd-session\n"
		"SshdAuthPath %s/" OPENSSH "/sshd-auth\n"
		"RekeyLimit 300K\nLogLevel ERROR\n", dir, dir, dir, dir);
	fclose(f);
	snprintf(sshd_cmd, sizeof(sshd_cmd), "%s/" OPENSSH "/sshd -i -f %s"
		 " -E %s/jump.log", dir, cfg, run_dir);

	signal(SIGPIPE, SIG_IGN);

	if (crypto_init())
		return EXIT_FAILURE;

	log_set_level(LOG_ERR);
	pid = inetd();
	RUN(nested);
	RUN(inner_refused);
	RUN(asked_inside);
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	crypto_exit();

	return test_result();
}
