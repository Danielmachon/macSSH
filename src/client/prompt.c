// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <unistd.h>

#include "client/prompt.h"

/* Longer lines are cut, as in log messages. */
#define PROMPT_LINE_MAX		1024
/* A byte shown as \xNN takes four. */
#define PROMPT_ESC_LEN		4
/* The longest answer taken, as OpenSSH reads at most 1023 bytes. */
#define PROMPT_ANSWER_MAX	1024
/* Taken off both ends of an answer. */
#define PROMPT_SPACE		" \t\r"
#define PROMPT_QUESTION \
	"Are you sure you want to continue connecting (yes/no/[fingerprint])? "
#define PROMPT_AGAIN		"Please type 'yes', 'no' or the fingerprint: "

static int write_all(int fd, const char *s, size_t len)
{
	while (len) {
		ssize_t n = write(fd, s, len);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -errno;
		s += n;
		len -= n;
	}

	return 0;
}

/* Put @c at @out as it is shown, with a NUL after it: its length. */
static size_t escape(char *out, unsigned char c)
{
	if (c >= ' ' && c <= '~' && c != '\\') {
		out[0] = c;
		out[1] = '\0';
		return 1;
	}
	snprintf(out, PROMPT_ESC_LEN + 1, "\\x%02x", c);

	return PROMPT_ESC_LEN;
}

int prompt_say(int fd, const char *fmt, ...)
{
	/* Each byte of text but its NUL shown, then a newline and a NUL. */
	char text[PROMPT_LINE_MAX], line[PROMPT_ESC_LEN * PROMPT_LINE_MAX];
	va_list ap;
	size_t n = 0;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (len < 0)
		return -EINVAL;
	for (const char *p = text; *p; p++)
		n += escape(line + n, *p);
	line[n++] = '\n';

	return write_all(fd, line, n);
}

/*
 * Read one line, without its newline: 0 or -ENODATA at the end of
 * input. @whole is false if the line is too long or holds a NUL, and so
 * cannot be an answer.
 */
static int read_line(int fd, char *line, size_t size, bool *whole)
{
	size_t n = 0;
	char c;

	*whole = true;

	for (;;) {
		ssize_t got = read(fd, &c, 1);

		if (got < 0 && errno == EINTR)
			continue;
		if (got < 0)
			return -errno;
		if (!got)
			return -ENODATA;
		if (c == '\n')
			break;
		if (!c || n + 1 == size)
			*whole = false;
		else
			line[n++] = c;
	}
	line[n] = '\0';

	return 0;
}

/*
 * Drop what was typed before the question, as OpenSSH does: a line
 * typed ahead must not answer what was not yet shown. Not a terminal
 * is no error.
 */
static int drop_typed(int fd)
{
	if (tcflush(fd, TCIFLUSH) && errno != ENOTTY)
		return -errno;

	return 0;
}

static char *trim(char *s)
{
	size_t n;

	s += strspn(s, PROMPT_SPACE);
	n = strlen(s);
	while (n && strchr(PROMPT_SPACE, s[n - 1]))
		n--;
	s[n] = '\0';

	return s;
}

int prompt_host_key(int fd, const char *fp)
{
	const char *question = PROMPT_QUESTION;
	char line[PROMPT_ANSWER_MAX];

	for (;;) {
		int err = drop_typed(fd);
		bool whole;
		char *a;

		if (!err)
			err = write_all(fd, question, strlen(question));
		if (!err)
			err = read_line(fd, line, sizeof(line), &whole);
		/* End the line the question left open. */
		if (err == -ENODATA) {
			err = write_all(fd, "\n", 1);
			return err ? err : PROMPT_NO;
		}
		if (err)
			return err;
		question = PROMPT_AGAIN;
		if (!whole)
			continue;
		a = trim(line);
		if (!strcasecmp(a, "yes") || !strcmp(a, fp))
			return PROMPT_YES;
		if (!*a || !strcasecmp(a, "no"))
			return PROMPT_NO;
	}
}
