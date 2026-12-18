// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "internal.h"
#include "util/mem.h"

extern char **environ;

struct command_transport {
	struct transport t;
	struct fdio io;
	char *command;		/* with "exec " in front */
	pid_t pid;
};

static struct command_transport *to_cmd(const struct transport *t)
{
	return (struct command_transport *)t;
}

/* Signals the program must get with their default action. */
static const int default_signals[] = {
	SIGPIPE, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGCHLD,
};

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
	posix_spawnattr_t attr;
	sigset_t none, defaults;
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
	t->state = TRANSPORT_OPEN;

	return 0;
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
	return fdio_pollfds(&to_cmd(t)->io, want_write, fds, max);
}

static int cmd_timeout(const struct transport *t)
{
	return -1;
}

static int cmd_process(struct transport *t, const struct pollfd *fds,
		       size_t n)
{
	return fdio_check(fds, n);
}

static bool cmd_reaped(pid_t pid)
{
	pid_t r;

	do {
		r = waitpid(pid, NULL, WNOHANG);
	} while (r < 0 && errno == EINTR);

	return r != 0;
}

/*
 * End the program without waiting for it. It gets SIGHUP, as OpenSSH
 * sends, and SIGKILL if that has not ended it at once; reaping it
 * then takes only as long as the kernel needs to tear it down.
 */
static void cmd_reap(pid_t pid)
{
	if (cmd_reaped(pid))
		return;
	kill(pid, SIGHUP);
	if (cmd_reaped(pid))
		return;
	kill(pid, SIGKILL);
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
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
