// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include "client/tty.h"
#include "util/mem.h"

/* Wake-ups taken from SIGWINCH's pipe at once. */
#define WINCH_DRAIN	16

/* The ends of a pipe(2). */
enum { PIPE_READ, PIPE_WRITE, PIPE_ENDS };

/* Signals that end us, after we put back what we changed. */
static const int fatal[] = { SIGHUP, SIGTERM, SIGQUIT, SIGINT };
/* Signals that stop us: the terminal is the shell's until we go on. */
static const int stops[] = { SIGTSTP, SIGTTIN, SIGTTOU };

/*
 * Signals are the process's, not the session's: the terminal and the
 * descriptors to put back when one ends us, and the pipe that wakes us
 * for SIGWINCH.
 */
static struct termios raw_saved, raw_mode;
static int raw_fd = -1;
/* The same for a question, whose mode goes before raw mode. */
static struct termios ask_saved, ask_mode;
static int ask_fd = -1;
/* How often a question was stopped and went on. */
static volatile sig_atomic_t ask_stops;
/* How many ask for the fatal signals to be caught. */
static int catches;
/* stdin, stdout and stderr where we made them non-blocking, else -1. */
static int nonblocked[TTY_STD_FDS] = { -1, -1, -1 };
/* What each did before we caught it, put back after. */
static struct sigaction fatal_saved[ARRAY_SIZE(fatal)];
static struct sigaction stops_saved[ARRAY_SIZE(stops)];
static int winch_pipe[PIPE_ENDS] = { -1, -1 };

/* Down to tty_restore(), what a signal handler may call as well. */

/*
 * Put back the mode of the terminal @fd. In the background it is another
 * job's: the shell has set it since, and changing it would stop us.
 */
static void put_back(int fd, int how, const struct termios *t)
{
	pid_t foreground = tcgetpgrp(fd);

	if (foreground > 0 && foreground != getpgrp())
		return;

	tcsetattr(fd, how, t);
}

/* What was typed at a question that hides it is for no one else. */
static void put_back_ask(void)
{
	if (ask_mode.c_lflag != ask_saved.c_lflag)
		put_back(ask_fd, TCSAFLUSH, &ask_saved);
}

void tty_restore(void)
{
	if (raw_fd >= 0 && ask_fd < 0)
		put_back(raw_fd, TCSADRAIN, &raw_saved);

	raw_fd = -1;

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
	if (ask_fd >= 0)
		put_back_ask();

	ask_fd = -1;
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

	if (tty_modes(fd, &raw_saved))
		return;

	t = raw_saved;
	t.c_iflag |= IGNPAR;
	t.c_iflag &= ~(ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF);
	t.c_lflag &= ~(ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | IEXTEN);
	t.c_oflag &= ~OPOST;
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	raw_mode = t;

	/* While a question is out, its end sets it. */
	if (tty_asking() || !tcsetattr(fd, TCSADRAIN, &t))
		raw_fd = fd;
}

int tty_modes(int fd, struct termios *t)
{
	if (tcgetattr(fd, t))
		return -errno;

	if (fd == raw_fd)
		*t = raw_saved;
	else if (tty_asking())
		*t = ask_saved;

	return 0;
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

/* As OpenSSH: a signal our caller ignores stays ignored. */
static void catch(const int *sigs, size_t n, const struct sigaction *sa,
		  struct sigaction *saved)
{
	for (size_t i = 0; i < n; i++) {
		sigaction(sigs[i], NULL, &saved[i]);

		if (saved[i].sa_handler != SIG_IGN)
			sigaction(sigs[i], sa, NULL);
	}
}

static void uncatch(const int *sigs, size_t n, const struct sigaction *saved)
{
	for (size_t i = 0; i < n; i++)
		sigaction(sigs[i], &saved[i], NULL);
}

/* The first to ask catches them, the last to let go puts them back. */
static void catch_fatal(void)
{
	struct sigaction sa = { .sa_handler = on_fatal };

	if (catches++)
		return;

	sigemptyset(&sa.sa_mask);
	catch(fatal, ARRAY_SIZE(fatal), &sa, fatal_saved);
}

static void uncatch_fatal(void)
{
	if (!catches || --catches)
		return;

	uncatch(fatal, ARRAY_SIZE(fatal), fatal_saved);
}

static void on_stop(int sig);

/* A read or write that stops us goes on after, not with an error. */
static void catch_stops(void)
{
	struct sigaction sa = { .sa_handler = on_stop, .sa_flags = SA_RESTART };

	sigemptyset(&sa.sa_mask);
	catch(stops, ARRAY_SIZE(stops), &sa, stops_saved);
}

/* Block the signals that stop us, or let them through. */
static void mask_stops(int how, sigset_t *old)
{
	sigset_t set;

	sigemptyset(&set);

	for (size_t i = 0; i < ARRAY_SIZE(stops); i++)
		sigaddset(&set, stops[i]);

	sigprocmask(how, &set, old);
}

/*
 * Stop with the terminal as it was, and make it ready for the question
 * again once we go on. Set from the background, its mode would be set
 * under another job: that stops us again, as the signal is not caught
 * here, until we are in the foreground.
 */
static void on_stop(int sig)
{
	int saved = errno;

	put_back_ask();
	uncatch(stops, ARRAY_SIZE(stops), stops_saved);
	mask_stops(SIG_UNBLOCK, NULL);
	raise(sig);

	tcsetattr(ask_fd, TCSAFLUSH, &ask_mode);
	catch_stops();
	ask_stops++;
	errno = saved;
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

bool tty_asking(void)
{
	return ask_fd >= 0;
}

unsigned int tty_ask_stops(void)
{
	return ask_stops;
}

int tty_ask(int fd, bool echo)
{
	int err = 0;

	if (tty_asking())
		return -EBUSY;

	if (raw_fd >= 0 && tcsetattr(raw_fd, TCSADRAIN, &raw_saved))
		return -errno;

	if (tcgetattr(fd, &ask_saved)) {
		err = -errno;

		if (raw_fd >= 0)
			put_back(raw_fd, TCSADRAIN, &raw_mode);

		return err;
	}

	ask_mode = ask_saved;

	if (!echo)
		ask_mode.c_lflag &= ~(ECHO | ECHONL);

	/* What must put the mode back comes before it is changed. */
	ask_fd = fd;
	catch_fatal();
	catch_stops();

	/* In the background, this stops us until we are not. */
	if (tcsetattr(fd, TCSAFLUSH, &ask_mode)) {
		err = -errno;
		tty_ask_end();
	}

	return err;
}

void tty_ask_end(void)
{
	sigset_t old;

	if (!tty_asking())
		return;

	/* Going on after a stop would make it ready for a question again. */
	mask_stops(SIG_BLOCK, &old);
	put_back_ask();
	ask_fd = -1;

	if (raw_fd >= 0)
		put_back(raw_fd, TCSADRAIN, &raw_mode);

	uncatch(stops, ARRAY_SIZE(stops), stops_saved);
	uncatch_fatal();
	sigprocmask(SIG_SETMASK, &old, NULL);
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
