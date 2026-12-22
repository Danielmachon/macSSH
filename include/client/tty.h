/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_TTY_H
#define MACSSH_CLIENT_TTY_H

/*
 * What a session changes of the process, and puts back however it
 * ends: the terminal's mode, the descriptors it makes non-blocking, and
 * the signals that would end us, which put both back first. SIGWINCH
 * comes as a descriptor to poll. This is the process's state, not a
 * session's: there is one session at a time.
 */

#include <stdbool.h>
#include <termios.h>

/* stdin, stdout and stderr, in this order. */
#define TTY_STD_FDS	3

/*
 * Catch the signals that end us, but those our caller ignores, make the
 * descriptor for SIGWINCH, and make @fds non-blocking where they are
 * not terminals. tty_end() is called after, also after an error.
 */
int tty_start(const int fds[TTY_STD_FDS]);

/* Put the terminal @fd in raw mode, if it is one. */
void tty_enter_raw(int fd);

/*
 * The mode of the terminal @fd as it was before raw mode, which is what
 * the server's pty starts with, as OpenSSH sends it, and before the
 * mode of a question: 0, or -errno.
 */
int tty_modes(int fd, struct termios *t);

/*
 * Put back the terminal's mode and the descriptors' flags; the mode only
 * once no question is out, which has its own. A signal handler calls
 * this too.
 */
void tty_restore(void);

/* Readable once SIGWINCH has come; and taking what it holds. */
int tty_winch_fd(void);
void tty_winch_clear(void);

/* tty_restore(), the signals as they were, and the descriptor closed. */
void tty_end(void);

/*
 * Get the terminal @fd ready for a question, which is out until
 * tty_ask_end(): out of a session's raw mode, with its echo off unless
 * @echo, and without what was typed before. The session's stdin is taken
 * to be the same terminal, as OpenSSH takes it. -EBUSY if a question is
 * out already: there is one terminal.
 *
 * The mode is put back however we end, also by a fatal signal, which is
 * caught meanwhile. So are the signals that stop us: the terminal is as
 * it was while we are stopped, and once we go on in the foreground it is
 * ready again, without what was typed so far. tty_ask_stops() counts
 * those times, for the question to be shown again.
 */
int tty_ask(int fd, bool echo);
void tty_ask_end(void);
unsigned int tty_ask_stops(void);

/* Whether a question is out: the terminal is no one else's meanwhile. */
bool tty_asking(void);

#endif
