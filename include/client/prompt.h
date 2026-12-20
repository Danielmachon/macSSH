/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_PROMPT_H
#define MACSSH_CLIENT_PROMPT_H

/*
 * Asking the person at the terminal, as OpenSSH asks about a new host
 * key. The terminal is an open descriptor, read and written directly,
 * so that stdin and stdout stay the session's.
 */

/* The terminal a client asks on. */
#define PROMPT_TTY	"/dev/tty"

enum prompt_answer {
	PROMPT_NO,
	PROMPT_YES,
};

/*
 * Show one line on @fd. Bytes that are not printable ASCII, and the
 * backslash, are shown as \xNN, as in log messages.
 */
int prompt_say(int fd, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/*
 * Ask on @fd whether to go on connecting with the host key whose
 * fingerprint is @fp. "yes" or @fp itself is PROMPT_YES, case ignored
 * but in @fp; "no", an empty line or the end of input is PROMPT_NO.
 * Anything else asks again. What was typed before a question is
 * dropped. Returns the answer or an error.
 */
int prompt_host_key(int fd, const char *fp);

#endif
