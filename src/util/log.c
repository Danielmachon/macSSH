// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "util/log.h"
#include "util/mem.h"

/* Longer messages are cut and end in LOG_CUT. */
#define LOG_LINE_MAX	1024
#define LOG_CUT		"..."
#define LOG_PROGRAM	"macssh: "
/* Room for the longest of log_prefix, with its NUL. */
#define LOG_PREFIX_MAX	sizeof("warning: ")

/* UTF-8: a continuation byte is 10xxxxxx, with 6 bits of the value. */
#define UTF8_CONT_MASK	0xc0
#define UTF8_CONT	0x80
#define UTF8_CONT_BITS	6
#define UTF8_CONT_VALUE	0x3f
#define UTF8_MAX	0x10ffff
#define UTF8_SURR_FIRST	0xd800
#define UTF8_SURR_LAST	0xdfff

/*
 * Each length from UTF8_FORM_FIRST to UTF8_FORM_LAST bytes: the mask and
 * bits of its lead byte, and the least value it may encode.
 */
#define UTF8_FORM_FIRST	2
#define UTF8_FORM_LAST	4
static const struct {
	unsigned char mask, lead;
	uint32_t min;
} utf8_forms[] = {
	{ 0xe0, 0xc0, 0x80 },
	{ 0xf0, 0xe0, 0x800 },
	{ 0xf8, 0xf0, 0x10000 },
};

/*
 * Never shown as themselves: C1 controls, characters that reorder the
 * text around them or end a line, and invisible ones, which could hide
 * text from the reader.
 */
static const struct {
	uint32_t first, last;
} utf8_hidden[] = {
	{ 0x80, 0x9f },		/* C1 controls */
	{ 0x61c, 0x61c },	/* ARABIC LETTER MARK */
	{ 0x200b, 0x200f },	/* zero width space, ZWNJ, ZWJ, LRM, RLM */
	{ 0x2028, 0x202e },	/* LINE and PARAGRAPH SEPARATOR, LRE..RLO */
	{ 0x2060, 0x2064 },	/* WORD JOINER, invisible operators */
	{ 0x2066, 0x2069 },	/* LRI..PDI */
	{ 0xfeff, 0xfeff },	/* ZERO WIDTH NO-BREAK SPACE */
	{ 0xe0000, 0xe007f },	/* tags */
};

/* Process-wide settings, not session state. */
static enum log_level log_level = LOG_INFO;
static bool log_utf8;
/* Set by a signal handler too, as it puts the terminal back. */
static volatile sig_atomic_t log_raw;

static const char *const log_prefix[] = {
	[LOG_ERR]	= "error: ",
	[LOG_WARN]	= "warning: ",
	[LOG_INFO]	= "",
	[LOG_DEBUG]	= "debug: ",
	[LOG_TRACE]	= "trace: ",
};

void log_set_level(enum log_level level)
{
	if (level > LOG_TRACE)
		level = LOG_TRACE;

	log_level = level;
}

enum log_level log_get_level(void)
{
	return log_level;
}

void log_set_utf8(bool on)
{
	log_utf8 = on;
}

/*
 * The length of the UTF-8 character at @s, of the @len bytes left, if
 * it is well formed and may be shown as itself; else 0. Overlong forms,
 * surrogates and values past U+10FFFF are not well formed.
 */
static size_t utf8_shown(const unsigned char *s, size_t len)
{
	size_t n = 0;
	uint32_t v;

	for (size_t f = 0; f < ARRAY_SIZE(utf8_forms) && !n; f++)
		if ((s[0] & utf8_forms[f].mask) == utf8_forms[f].lead)
			n = f + UTF8_FORM_FIRST;

	if (!n || n > len)
		return 0;

	v = s[0] & ~utf8_forms[n - UTF8_FORM_FIRST].mask;

	for (size_t i = 1; i < n; i++) {
		if ((s[i] & UTF8_CONT_MASK) != UTF8_CONT)
			return 0;

		v = v << UTF8_CONT_BITS | (s[i] & UTF8_CONT_VALUE);
	}

	if (v < utf8_forms[n - UTF8_FORM_FIRST].min || v > UTF8_MAX ||
	    (v >= UTF8_SURR_FIRST && v <= UTF8_SURR_LAST))
		return 0;

	for (size_t h = 0; h < ARRAY_SIZE(utf8_hidden); h++)
		if (v >= utf8_hidden[h].first && v <= utf8_hidden[h].last)
			return 0;

	return n;
}

/*
 * Messages will carry text from servers, so every byte that is not
 * printable ASCII, and the backslash, is written as \xNN, except, when
 * the locale is UTF-8, the characters utf8_shown() takes. A server
 * cannot send terminal control sequences or fake extra lines.
 */
size_t log_escape(char *out, const char *in)
{
	const unsigned char *s = (const unsigned char *)in;
	size_t n = 0, len = strlen(in), k;

	while (len) {
		k = log_utf8 ? utf8_shown(s, len) : 0;

		if (s[0] >= ' ' && s[0] <= '~' && s[0] != '\\') {
			out[n++] = s[0];
			k = 1;
		} else if (k) {
			memcpy(out + n, s, k);
			n += k;
		} else {
			snprintf(out + n, LOG_ESC_LEN + 1, "\\x%02x", s[0]);
			n += LOG_ESC_LEN;
			k = 1;
		}

		s += k;
		len -= k;
	}

	out[n] = '\0';

	return n;
}

void log_set_raw(bool on)
{
	log_raw = on;
}

/* What ends a line on stderr. */
static const char *line_end(void)
{
	return log_raw && isatty(STDERR_FILENO) ? "\r\n" : "\n";
}

/*
 * All of @line to @fd. While a session runs, stderr does not block: if it
 * is a full pipe, wait for its reader, as if it did. A line that cannot
 * be written is lost, as there is nowhere else to say so.
 */
static void put(int fd, const char *line, size_t len)
{
	struct pollfd room = { .fd = fd, .events = POLLOUT };

	while (len) {
		ssize_t n = write(fd, line, len);

		if (n > 0) {
			line += n;
			len -= n;
		} else if (n < 0 && errno == EAGAIN) {
			/* A signal only tries again sooner. */
			poll(&room, 1, -1);
		} else if (!n || errno != EINTR) {
			break;
		}
	}
}

size_t log_cut(const char *text, size_t len, size_t max)
{
	size_t n = len < max ? len : max;

	while (n < len && n > max - UTF8_FORM_LAST + 1 &&
	       (text[n] & UTF8_CONT_MASK) == UTF8_CONT)
		n--;

	return n;
}

void log_show(const char *text, size_t len)
{
	char part[LOG_LINE_MAX], line[LOG_ESC_LEN * LOG_LINE_MAX + 1];
	int saved = errno;
	const char *end;

	if (log_level < LOG_INFO)
		return;

	put(STDERR_FILENO, LOG_PROGRAM, strlen(LOG_PROGRAM));

	while (len) {
		size_t n = log_cut(text, len, sizeof(part) - 1);

		memcpy(part, text, n);
		part[n] = '\0';
		put(STDERR_FILENO, line, log_escape(line, part));
		text += n;
		len -= n;
	}

	end = line_end();
	put(STDERR_FILENO, end, strlen(end));
	errno = saved;
}

void log_msg(enum log_level level, const char *fmt, ...)
{
	/* Each byte escaped, then the cut mark and a NUL. */
	char line[LOG_ESC_LEN * LOG_LINE_MAX + sizeof(LOG_CUT)];
	char text[sizeof(LOG_PROGRAM) + LOG_PREFIX_MAX + sizeof(line) + 1];
	char msg[LOG_LINE_MAX];
	int saved = errno;
	va_list ap;
	size_t n;
	int len;

	if (level > log_level)
		return;

	if (level > LOG_TRACE)
		level = LOG_TRACE;

	va_start(ap, fmt);
	len = vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (len < 0)
		msg[0] = '\0';

	n = log_escape(line, msg);

	if (len >= (int)sizeof(msg)) {
		memcpy(line + n, LOG_CUT, strlen(LOG_CUT));
		n += strlen(LOG_CUT);
	}

	line[n] = '\0';
	n = snprintf(text, sizeof(text), LOG_PROGRAM "%s%s%s",
		     log_prefix[level], line, line_end());
	put(STDERR_FILENO, text, n);
	errno = saved;
}
