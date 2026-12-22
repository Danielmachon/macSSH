// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "client/prompt.h"
#include "client/tty.h"
#include "util/log.h"
#include "util/mem.h"

/* Longer lines are cut, as in log messages. */
#define PROMPT_LINE_MAX		1024
/* Taken off both ends of an answer. */
#define PROMPT_SPACE		" \t\r"

void prompt_init(struct prompt *p, const char *tty)
{
	memset(p, 0, sizeof(*p));
	p->tty = tty;
	p->fd = -1;
}

bool prompt_asking(const struct prompt *p)
{
	return p->fd >= 0;
}

/* -errno, or 0 for what only means later. */
static int io_error(void)
{
	return errno == EAGAIN || errno == EINTR ? 0 : -errno;
}

/*
 * The question is over: the terminal as it was. The line is ended if
 * what was typed did not end it, being hidden or the end of input.
 */
static int leave(struct prompt *p, bool line_open)
{
	int err = 0;

	if (line_open && write(p->fd, "\n", 1) < 0)
		err = io_error();

	tty_ask_end();
	close(p->fd);
	p->fd = -1;

	return err;
}

/* Give the asker what came, or @err. */
static int finish(struct prompt *p, int err)
{
	bool line_open = p->hidden || err == -ENODATA;
	char answer[PROMPT_ANSWER_MAX];
	size_t len = p->len;
	int ret;

	memcpy(answer, p->line, len);
	answer[len] = '\0';
	mem_wipe(p->line, sizeof(p->line));
	p->len = 0;

	/* A line that could not be ended is the terminal's error. */
	ret = leave(p, line_open);
	if (ret)
		err = ret;

	if (!err && !p->whole)
		err = -EMSGSIZE;

	/* The next question may be asked from here. */
	ret = p->done(p->arg, err, err ? NULL : answer, err ? 0 : len);
	mem_wipe(answer, sizeof(answer));

	return ret;
}

/*
 * Show what is left of the question. What was typed before is dropped
 * each time, as it was typed at something else.
 */
static int show(struct prompt *p)
{
	ssize_t n;

	if (tcflush(p->fd, TCIFLUSH))
		return -errno;

	n = write(p->fd, p->text + p->shown, p->text_len - p->shown);
	if (n < 0)
		return io_error();

	p->shown += n;

	return 0;
}

/* Nothing of the question is shown, nor of the answer read. */
static void start_over(struct prompt *p)
{
	p->stops = tty_ask_stops();
	p->shown = 0;
	mem_wipe(p->line, sizeof(p->line));
	p->len = 0;
	p->whole = true;
}

int prompt_ask(struct prompt *p, const struct prompt_question *q,
	       prompt_done_fn done, void *arg)
{
	size_t len = strlen(q->text);
	int err;

	if (prompt_asking(p))
		return -EBUSY;

	if (len >= sizeof(p->text))
		return -EMSGSIZE;

	if (!p->tty)
		return -ENXIO;

	p->fd = open(p->tty, O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
	if (p->fd < 0)
		return -ENXIO;

	err = tty_ask(p->fd, q->echo);
	if (err) {
		close(p->fd);
		p->fd = -1;
		return err;
	}

	memcpy(p->text, q->text, len + 1);
	p->text_len = len;
	p->hidden = !q->echo;
	p->done = done;
	p->arg = arg;
	start_over(p);
	err = show(p);
	if (err)
		leave(p, false);

	return err;
}

/* We were stopped since: the question is to be shown again. */
static bool was_stopped(const struct prompt *p)
{
	return p->stops != tty_ask_stops();
}

struct pollfd prompt_pollfd(const struct prompt *p)
{
	bool show_it = p->shown < p->text_len || was_stopped(p);

	return (struct pollfd){
		.fd = p->fd,
		.events = show_it ? POLLOUT : POLLIN,
	};
}

int prompt_process(struct prompt *p, const struct pollfd *pfd)
{
	char data[PROMPT_ANSWER_MAX];
	ssize_t n;
	int err;

	if (!prompt_asking(p))
		return 0;

	if (was_stopped(p))
		start_over(p);

	if (!pfd->revents)
		return 0;

	if (p->shown < p->text_len) {
		err = show(p);
		return err ? finish(p, err) : 0;
	}

	n = read(p->fd, data, sizeof(data));
	if (n < 0) {
		err = io_error();
		return err ? finish(p, err) : 0;
	}

	if (!n)
		return finish(p, -ENODATA);

	for (ssize_t i = 0; i < n; i++) {
		if (data[i] == '\n') {
			mem_wipe(data, sizeof(data));
			return finish(p, 0);
		}

		if (!data[i] || p->len + 1 == sizeof(p->line))
			p->whole = false;
		else
			p->line[p->len++] = data[i];
	}

	mem_wipe(data, sizeof(data));

	return 0;
}

void prompt_cancel(struct prompt *p)
{
	/* The asker is going: what it says to this changes nothing. */
	if (prompt_asking(p))
		(void)finish(p, -ECANCELED);
}

int prompt_line(char *text, size_t size, const char *fmt, ...)
{
	/* Each byte of the line but its NUL escaped, then a newline. */
	char line[PROMPT_LINE_MAX], shown[LOG_ESC_LEN * PROMPT_LINE_MAX];
	size_t at = strlen(text), n;
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);

	if (len < 0)
		return -EINVAL;

	n = log_escape(shown, line);
	shown[n++] = '\n';

	if (n >= size - at)
		return -ENOSPC;

	memcpy(text + at, shown, n);
	text[at + n] = '\0';

	return 0;
}

enum prompt_verdict prompt_host_key(const char *answer, const char *fp)
{
	size_t len;

	answer += strspn(answer, PROMPT_SPACE);
	len = strlen(answer);

	while (len && strchr(PROMPT_SPACE, answer[len - 1]))
		len--;

	if ((len == strlen("yes") && !strncasecmp(answer, "yes", len)) ||
	    (len == strlen(fp) && !strncmp(answer, fp, len)))
		return PROMPT_YES;

	if (!len || (len == strlen("no") && !strncasecmp(answer, "no", len)))
		return PROMPT_NO;

	return PROMPT_AGAIN;
}
