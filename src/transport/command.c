// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "internal.h"
#include "util/mem.h"

extern char **environ;

/*
 * How long a closed program may take to end by itself, and to be torn
 * down once killed, looked at every CMD_POLL_MS.
 */
#define CMD_CLOSE_MS		500
#define CMD_KILL_MS		500
#define CMD_POLL_MS		5
#define MS_PER_SEC		1000
#define NS_PER_MS		1000000

/* Signals the program must get with their default action. */
static const int default_signals[] = {
	SIGPIPE, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGCHLD,
};

struct command_transport {
	struct transport t;
	struct fdio io;
	char *command;		/* with "exec " in front */
	bool fdpass;		/* it passes us the connection */
	pid_t pid;
};

static struct command_transport *to_cmd(const struct transport *t)
{
	return (struct command_transport *)t;
}

/*
 * Run /bin/sh -c "exec command" with stdin and stdout on @fd, so that
 * the shell becomes the program, as with OpenSSH's ProxyCommand, and
 * the signals on close reach it. Its stderr is ours, so its messages
 * reach the user.
 */
static int cmd_spawn(struct command_transport *ct, int fd)
{
	char *const argv[] = { "sh", "-c", ct->command, NULL };
	posix_spawn_file_actions_t fa;
	sigset_t none, defaults;
	posix_spawnattr_t attr;
	int err;

	sigemptyset(&none);
	sigemptyset(&defaults);

	for (size_t i = 0; i < ARRAY_SIZE(default_signals); i++)
		sigaddset(&defaults, default_signals[i]);

	err = posix_spawn_file_actions_init(&fa);
	if (err)
		return -err;

	err = posix_spawnattr_init(&attr);
	if (err) {
		posix_spawn_file_actions_destroy(&fa);
		return -err;
	}

	err = posix_spawn_file_actions_adddup2(&fa, fd, STDIN_FILENO);
	if (!err)
		err = posix_spawn_file_actions_adddup2(&fa, fd, STDOUT_FILENO);

	if (!err)
		err = posix_spawnattr_setsigmask(&attr, &none);

	if (!err)
		err = posix_spawnattr_setsigdefault(&attr, &defaults);

	if (!err)
		err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK |
						      POSIX_SPAWN_SETSIGDEF);

	if (!err)
		err = posix_spawn(&ct->pid, "/bin/sh", &fa, &attr, argv,
				  environ);

	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);

	return -err;
}

static int cmd_connect(struct transport *t)
{
	struct command_transport *ct = to_cmd(t);
	int sv[2], err;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
		return -errno;

	err = cmd_spawn(ct, sv[1]);
	close(sv[1]);

	if (!err)
		err = fdio_init(&ct->io, sv[0], sv[0]);

	if (err) {
		close(sv[0]);
		return err;
	}

	t->state = ct->fdpass ? TRANSPORT_CONNECTING : TRANSPORT_OPEN;

	return 0;
}

/*
 * Take the connection the program passes, which comes with one byte,
 * in place of the socket to the program. If it passes more than one,
 * the kernel closes those there is no room for. Until it has come
 * there is nothing to do.
 */
static int cmd_receive(struct command_transport *ct)
{
	const struct cmsghdr *cmsg;
	int fd, one = 1, err;
	char byte;
	struct iovec iov = { .iov_base = &byte, .iov_len = sizeof(byte) };
	union {
		struct cmsghdr first;
		char room[CMSG_SPACE(sizeof(int))];
	} control;
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = &control,
		.msg_controllen = CMSG_LEN(sizeof(int)),
	};

	if (recvmsg(ct->io.in, &msg, MSG_CMSG_CLOEXEC) < 0)
		return errno == EAGAIN || errno == EINTR ? 0 : -errno;

	cmsg = CMSG_FIRSTHDR(&msg);
	if (!cmsg || cmsg->cmsg_level != SOL_SOCKET ||
	    cmsg->cmsg_type != SCM_RIGHTS)
		return -ENOTCONN;

	memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	fdio_close(&ct->io);

	/* As for our own TCP connections; others do not have it. */
	(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

	err = fdio_init(&ct->io, fd, fd);
	if (!err)
		ct->t.state = TRANSPORT_OPEN;

	return err;
}

static ssize_t cmd_read(struct transport *t, void *buf, size_t len)
{
	return fdio_read(&to_cmd(t)->io, buf, len);
}

static ssize_t cmd_write(struct transport *t, const void *buf, size_t len)
{
	return fdio_write(&to_cmd(t)->io, buf, len);
}

static int cmd_pollfds(struct transport *t, bool want_write,
		       struct pollfd *fds, size_t max)
{
	/* Until the connection is there, nothing is written. */
	want_write = want_write && t->state == TRANSPORT_OPEN;

	return fdio_pollfds(&to_cmd(t)->io, want_write, fds, max);
}

static int cmd_timeout(const struct transport *t)
{
	return -1;
}

static int cmd_process(struct transport *t, const struct pollfd *fds,
		       size_t n)
{
	int err = fdio_check(fds, n);

	if (!err && t->state == TRANSPORT_CONNECTING)
		err = cmd_receive(to_cmd(t));

	return err;
}

static bool cmd_reaped(pid_t pid)
{
	pid_t r;

	do {
		r = waitpid(pid, NULL, WNOHANG);
	} while (r < 0 && errno == EINTR);

	return r != 0;
}

/* A clock that fails reads as 0, so the waits below end at once. */
static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * MS_PER_SEC + ts.tv_nsec / NS_PER_MS;
}

/* Whether the program has ended, or ends within @ms. */
static bool cmd_ends_within(pid_t pid, unsigned int ms)
{
	struct timespec step = { 0, CMD_POLL_MS * NS_PER_MS };
	uint64_t end = now_ms() + ms;

	while (!cmd_reaped(pid)) {
		if (now_ms() >= end)
			return false;

		nanosleep(&step, NULL);
	}

	return true;
}

/*
 * End the program. Its input has ended, so it may first pass on what
 * we sent last, such as a DISCONNECT, and end by itself. If it has not
 * within CMD_CLOSE_MS, it gets SIGHUP, as OpenSSH sends, and SIGKILL
 * if that has not ended it at once. One that the kernel cannot tear
 * down, being stuck in I/O, is not waited for longer than CMD_KILL_MS:
 * it is reaped once we end.
 */
static void cmd_reap(pid_t pid)
{
	if (cmd_ends_within(pid, CMD_CLOSE_MS))
		return;

	kill(pid, SIGHUP);

	if (cmd_reaped(pid))
		return;

	kill(pid, SIGKILL);

	/* If it has not ended by then, it is left for when we end. */
	(void)cmd_ends_within(pid, CMD_KILL_MS);
}

static void cmd_close(struct transport *t)
{
	struct command_transport *ct = to_cmd(t);

	fdio_close(&ct->io);

	if (ct->pid > 0)
		cmd_reap(ct->pid);

	free(ct->command);
	free(ct);
}

static const struct transport_ops cmd_ops = {
	.connect = cmd_connect,
	.read = cmd_read,
	.write = cmd_write,
	.pollfds = cmd_pollfds,
	.timeout = cmd_timeout,
	.process = cmd_process,
	.close = cmd_close,
};

int transport_command_new(struct transport **tp, const char *command)
{
	struct command_transport *ct;
	size_t len;

	*tp = NULL;

	if (!*command)
		return -EINVAL;

	ct = calloc(1, sizeof(*ct));
	if (!ct)
		return -ENOMEM;

	ct->t.ops = &cmd_ops;
	ct->t.state = TRANSPORT_NEW;
	ct->io.in = -1;
	ct->io.out = -1;
	len = strlen("exec ") + strlen(command) + 1;
	ct->command = malloc(len);
	if (!ct->command) {
		free(ct);
		return -ENOMEM;
	}

	snprintf(ct->command, len, "exec %s", command);
	snprintf(ct->t.desc, sizeof(ct->t.desc), "command '%s'", command);
	*tp = &ct->t;

	return 0;
}

int transport_fdpass_new(struct transport **tp, const char *command)
{
	int err = transport_command_new(tp, command);

	if (!err)
		to_cmd(*tp)->fdpass = true;

	return err;
}
