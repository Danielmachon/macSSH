// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include "client/tty.h"
#include "util/log.h"
#include "util/mem.h"

/* Wake-ups taken from SIGWINCH's pipe at once. */
#define WINCH_DRAIN	16

/* The ends of a pipe(2). */
enum { PIPE_READ, PIPE_WRITE, PIPE_ENDS };

/* Signals that end us, after we put back what we changed. */
static const int fatal[] = { SIGHUP, SIGTERM, SIGQUIT, SIGINT };

/*
 * Signals are the process's, not the session's: the terminal and the
 * descriptors to put back when one ends us, and the pipe that wakes us
 * for SIGWINCH.
 */
static struct termios saved_tio;
static int saved_tio_fd = -1;
/* stdin, stdout and stderr where we made them non-blocking, else -1. */
static int nonblocked[TTY_STD_FDS] = { -1, -1, -1 };
/* What each of fatal did before the session, put back after it. */
static struct sigaction fatal_saved[ARRAY_SIZE(fatal)];
static int winch_pipe[PIPE_ENDS] = { -1, -1 };

/* What a signal handler may call as well. */
void tty_restore(void)
{
	if (saved_tio_fd >= 0)
		tcsetattr(saved_tio_fd, TCSADRAIN, &saved_tio);

	saved_tio_fd = -1;
	log_set_raw(false);

	for (int i = 0; i < TTY_STD_FDS; i++) {
		int fd = nonblocked[i], flags;

		nonblocked[i] = -1;
		flags = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
		if (flags >= 0)
			fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
	}
}

static void on_fatal(int sig)
{
	tty_restore();
	signal(sig, SIG_DFL);
	raise(sig);
}

static void on_winch(int sig)
{
	int saved = errno;

	/* A full pipe has a wake-up waiting already. */
	if (write(winch_pipe[PIPE_WRITE], "", 1) < 0)
		errno = saved;

	errno = saved;
}

/* Raw mode, as OpenSSH's enter_raw_mode() makes it. */
void tty_enter_raw(int fd)
{
	struct termios t;

	if (tcgetattr(fd, &saved_tio))
		return;

	t = saved_tio;
	t.c_iflag |= IGNPAR;
	t.c_iflag &= ~(ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF);
	t.c_lflag &= ~(ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | IEXTEN);
	t.c_oflag &= ~OPOST;
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;

	if (tcsetattr(fd, TCSADRAIN, &t))
		return;

	saved_tio_fd = fd;
	log_set_raw(true);
}

int tty_modes(int fd, struct termios *t)
{
	if (fd == saved_tio_fd) {
		*t = saved_tio;
		return 0;
	}

	return tcgetattr(fd, t) ? -errno : 0;
}

/* A pipe that never blocks, and is closed for programs we run. */
static int make_pipe(int fds[PIPE_ENDS])
{
	if (pipe(fds))
		return -errno;

	for (int i = 0; i < PIPE_ENDS; i++) {
		if (fcntl(fds[i], F_SETFL, O_NONBLOCK) ||
		    fcntl(fds[i], F_SETFD, FD_CLOEXEC))
			return -errno;
	}

	return 0;
}

/*
 * As OpenSSH: a terminal is shared with the shell and others, so it is
 * left blocking; anything else is made non-blocking if it was not, and
 * noted in @slot of nonblocked. Descriptors may share one file: only
 * the first counts.
 */
static int nonblock(int fd, int slot)
{
	int flags;

	if (isatty(fd))
		return 0;

	flags = fcntl(fd, F_GETFL);
	if (flags < 0)
		return -errno;

	if (flags & O_NONBLOCK)
		return 0;

	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -errno;

	nonblocked[slot] = fd;

	return 0;
}

static void catch_fatal(void)
{
	struct sigaction sa = { .sa_handler = on_fatal };

	sigemptyset(&sa.sa_mask);

	for (size_t i = 0; i < ARRAY_SIZE(fatal); i++) {
		sigaction(fatal[i], NULL, &fatal_saved[i]);

		/* As OpenSSH: one our caller ignores stays ignored. */
		if (fatal_saved[i].sa_handler != SIG_IGN)
			sigaction(fatal[i], &sa, NULL);
	}
}

static void uncatch_fatal(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(fatal); i++)
		sigaction(fatal[i], &fatal_saved[i], NULL);
}

int tty_start(const int fds[TTY_STD_FDS])
{
	int err;

	/* Before anything is changed that they must put back. */
	catch_fatal();
	err = make_pipe(winch_pipe);
	for (int i = 0; !err && i < TTY_STD_FDS; i++)
		err = nonblock(fds[i], i);

	if (!err)
		signal(SIGWINCH, on_winch);

	return err;
}

int tty_winch_fd(void)
{
	return winch_pipe[PIPE_READ];
}

void tty_winch_clear(void)
{
	char drain[WINCH_DRAIN];

	while (read(winch_pipe[PIPE_READ], drain, sizeof(drain)) > 0)
		;
}

void tty_end(void)
{
	signal(SIGWINCH, SIG_DFL);
	tty_restore();
	uncatch_fatal();

	for (int i = 0; i < PIPE_ENDS; i++) {
		close(winch_pipe[i]);
		winch_pipe[i] = -1;
	}
}
