/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_PROMPT_H
#define MACSSH_CLIENT_PROMPT_H

/*
 * Asking the person at the terminal without stopping anything else: the
 * question is written and its answer read as poll() says the terminal is
 * ready, in the loop that waits for the connection, which goes on
 * meanwhile. The terminal is opened anew for each question, so that
 * stdin and stdout stay the session's, and so that making it
 * non-blocking changes no one else's. It is the question's alone while
 * that is out: a session neither reads from it nor writes to it.
 */

#include <poll.h>
#include <stdbool.h>
#include <stddef.h>

/* The terminal a client asks on. */
#define PROMPT_TTY		"/dev/tty"
/* The longest answer taken, with a NUL: OpenSSH reads 1023 bytes. */
#define PROMPT_ANSWER_MAX	1024
/* The longest text of a question, with a NUL. */
#define PROMPT_TEXT_MAX		16384

struct prompt_question {
	/* Shown as it is: the asker escapes what came from the server. */
	const char *text;
	bool echo;		/* the answer is shown as it is typed */
};

/*
 * The answer, @len bytes at @answer without the line's end and with a
 * NUL after them, wiped once this returns; or why there is none in @err:
 * -ENODATA at the end of input, -EMSGSIZE for a line too long or holding
 * a NUL, which can be no answer, -ECANCELED once the question is taken
 * back, or the terminal's error. It may ask again. What it returns,
 * prompt_process() returns.
 */
typedef int (*prompt_done_fn)(void *arg, int err, const char *answer,
			      size_t len);

struct prompt {
	const char *tty;	/* where to ask; NULL for nowhere */
	int fd;			/* the terminal while asking, else -1 */
	/* The question, and how much of it is shown. */
	char text[PROMPT_TEXT_MAX];
	size_t text_len, shown;
	/* The answer so far; not whole if too long or with a NUL. */
	char line[PROMPT_ANSWER_MAX];
	size_t len;
	bool whole;
	bool hidden;		/* the answer is not shown */
	unsigned int stops;	/* tty_ask_stops() when it was last shown */
	prompt_done_fn done;
	void *arg;
};

/* Ask on the terminal at @tty, NULL for none. */
void prompt_init(struct prompt *p, const char *tty);

/*
 * Ask @q; @done gets the answer. -ENXIO at once if there is no terminal,
 * and -EBUSY while another question is out, also another connection's.
 * What was typed before the question is shown is dropped, as OpenSSH
 * drops it: it must not answer what was not yet seen. If we are stopped
 * meanwhile, as by ^Z, it is asked anew once we go on.
 */
int prompt_ask(struct prompt *p, const struct prompt_question *q,
	       prompt_done_fn done, void *arg);

bool prompt_asking(const struct prompt *p);

/* What to poll for, with fd -1 when nothing is asked. */
struct pollfd prompt_pollfd(const struct prompt *p);

/* Go on with the question as @pfd, which poll() filled, allows. */
int prompt_process(struct prompt *p, const struct pollfd *pfd);

/* Take the question back, if one is out. */
void prompt_cancel(struct prompt *p);

/*
 * Add a line to the string of at most @size bytes at @text: bytes that
 * log messages would escape are escaped the same way. -ENOSPC, with
 * @text as it was, if it does not fit.
 */
int prompt_line(char *text, size_t size, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

/* The question about a new host key, first and once more. */
#define PROMPT_HOST_KEY \
	"Are you sure you want to continue connecting (yes/no/[fingerprint])? "
#define PROMPT_HOST_KEY_AGAIN \
	"Please type 'yes', 'no' or the fingerprint: "

enum prompt_verdict {
	PROMPT_NO,
	PROMPT_YES,
	PROMPT_AGAIN,		/* it is no answer */
};

/*
 * What @answer says of the host key whose fingerprint is @fp: "yes" in
 * any case, or @fp itself, is PROMPT_YES; "no" in any case, or nothing,
 * is PROMPT_NO. Blanks around it do not count.
 */
enum prompt_verdict prompt_host_key(const char *answer, const char *fp);

#endif
