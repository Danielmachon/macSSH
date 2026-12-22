// SPDX-License-Identifier: GPL-3.0-or-later

#include <ctype.h>
#include <errno.h>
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
 * How long a closed program may take to end by itself, to clean up on
 * SIGHUP, and to be torn down once killed, looked at every CMD_POLL_MS.
 */
#define CMD_CLOSE_MS		500
#define CMD_HANGUP_MS		250
#define CMD_KILL_MS		500
#define CMD_POLL_MS		5
#define MS_PER_SEC		1000
#define NS_PER_MS		1000000

#define DECIMAL			10
/* Room for the depth as a variable: its name, '=' and any int. */
#define DEPTH_VAR_SIZE		(sizeof(TRANSPORT_DEPTH_ENV) + 12)
/* What an environment may need beside ours: the depth, and its end. */
#define ENV_MORE		2

/*
 * Signals the program must get with their default action: we ignore
 * SIGPIPE, which a pipe in it relies on, and with SIGCHLD ignored it could
 * not wait for programs of its own. Any other it ignores as we do if our
 * caller did, as under nohup: it has to last as long as we.
 */
static const int default_signals[] = { SIGPIPE, SIGCHLD };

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

/* How many proxy commands we run inside of, or -EMLINK. */
static int cmd_depth(void)
{
	const char *s = getenv(TRANSPORT_DEPTH_ENV);
	unsigned long depth;
	char *end;

	if (!s)
		return 0;

	if (!isdigit((unsigned char)*s))
		return -EMLINK;

	depth = strtoul(s, &end, DECIMAL);
	if (*end || depth >= TRANSPORT_DEPTH_MAX)
		return -EMLINK;

	return depth;
}

/* Our environment with @depth in place of ours, or NULL; to free(). */
static char **cmd_environ(const char *depth)
{
	size_t name = strlen(TRANSPORT_DEPTH_ENV "="), n = 0;
	char **env;

	while (environ[n])
		n++;

	env = calloc(n + ENV_MORE, sizeof(*env));
	if (!env)
		return NULL;

	n = 0;

	for (char **e = environ; *e; e++) {
		if (strncmp(*e, depth, name))
			env[n++] = *e;
	}

	env[n] = (char *)depth;

	return env;
}

/*
 * Run /bin/sh -c "exec command" with stdin and stdout on @fd, so that
 * the shell becomes the program, as with OpenSSH's ProxyCommand, and
 * the signals on close reach it. Its stderr is ours, so its messages
 * reach the user. Its environment is @env.
 */
static int cmd_spawn(struct command_transport *ct, int fd, char **env)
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
		err = posix_spawn(&ct->pid, "/bin/sh", &fa, &attr, argv, env);

	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);

	return -err;
}

static int cmd_connect(struct transport *t)
{
	struct command_transport *ct = to_cmd(t);
	char var[DEPTH_VAR_SIZE];
	int sv[2], err;
	char **env;
	int depth;

	depth = cmd_depth();
	if (depth < 0)
		return depth;

	snprintf(var, sizeof(var), TRANSPORT_DEPTH_ENV "=%d", depth + 1);
	env = cmd_environ(var);
	if (!env)
		return -ENOMEM;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {
		err = -errno;
		free(env);
		return err;
	}

	err = cmd_spawn(ct, sv[1], env);
	free(env);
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
 * within CMD_CLOSE_MS, it gets SIGHUP, to clean up on, and SIGKILL if
 * that has not ended it within CMD_HANGUP_MS. One that the kernel cannot
 * tear down, being stuck in I/O, is not waited for longer than
 * CMD_KILL_MS: it is reaped once we end.
 */
static void cmd_reap(pid_t pid)
{
	if (cmd_ends_within(pid, CMD_CLOSE_MS))
		return;

	kill(pid, SIGHUP);

	if (cmd_ends_within(pid, CMD_HANGUP_MS))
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
