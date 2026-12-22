// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "util/log.h"
#include "util/logsys.h"
#include "util/match.h"
#include "util/mem.h"

/* A log file of -E, if it is new: as OpenSSH makes it. */
#define LOG_FILE_MODE	0600
/* Longer messages are cut and end in LOG_CUT. */
#define LOG_LINE_MAX	1024
#define LOG_CUT		"..."
#define LOG_PROGRAM	"macssh: "
/* A place, "file:function():line", as OpenSSH cuts it. */
#define LOG_PLACE_FMT	"%.48s:%.48s():%d"
#define LOG_PLACE_MAX	128
/* Room for the longest of log_prefix. */
#define LOG_PREFIX_MAX	sizeof("warning: ")
/* What the system log names us. */
#define LOG_IDENT	"macssh"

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
/* Where messages go instead of stderr; -1 for stderr. */
static int log_fd = -1;
static bool log_syslog;
/* LogVerbose's pattern lists. */
static char *log_verbose[LOG_VERBOSE_MAX];
static size_t log_n_verbose;

static const char *const log_prefix[] = {
	[LOG_ERR]	= "error: ",
	[LOG_WARN]	= "warning: ",
	[LOG_INFO]	= "",
	[LOG_VERBOSE]	= "",
	/* As OpenSSH's, for those who look for them. */
	[LOG_DEBUG]	= "debug1: ",
	[LOG_DEBUG2]	= "debug2: ",
	[LOG_DEBUG3]	= "debug3: ",
};

/* What the system log is told of each, as OpenSSH tells it. */
static const enum logsys_severity log_severity[] = {
	[LOG_ERR]	= LOGSYS_ERR,
	[LOG_WARN]	= LOGSYS_WARNING,
	[LOG_INFO]	= LOGSYS_INFO,
	[LOG_VERBOSE]	= LOGSYS_INFO,
	[LOG_DEBUG]	= LOGSYS_DEBUG,
	[LOG_DEBUG2]	= LOGSYS_DEBUG,
	[LOG_DEBUG3]	= LOGSYS_DEBUG,
};

void log_set_level(enum log_level level)
{
	if (level > LOG_DEBUG3)
		level = LOG_DEBUG3;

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

int log_to_file(const char *path)
{
	int fd = -1;

	if (path) {
		fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
			  LOG_FILE_MODE);
		if (fd < 0)
			return -errno;
	}

	if (log_fd >= 0)
		close(log_fd);

	log_fd = fd;

	return 0;
}

int log_set_verbose(char *const *lists, size_t n)
{
	char *copy[LOG_VERBOSE_MAX];

	if (n > LOG_VERBOSE_MAX)
		return -EINVAL;

	for (size_t i = 0; i < n; i++) {
		copy[i] = strdup(lists[i]);
		if (!copy[i]) {
			while (i)
				free(copy[--i]);

			return -ENOMEM;
		}
	}

	for (size_t i = 0; i < log_n_verbose; i++)
		free(log_verbose[i]);

	memcpy(log_verbose, copy, n * sizeof(copy[0]));
	log_n_verbose = n;

	return 0;
}

/* Whether a LogVerbose list matches @place, which is then put there. */
static bool forced(char place[LOG_PLACE_MAX], const char *file,
		   const char *func, int line)
{
	const char *base = strrchr(file, '/');

	snprintf(place, LOG_PLACE_MAX, LOG_PLACE_FMT, base ? base + 1 : file,
		 func, line);

	for (size_t i = 0; i < log_n_verbose; i++) {
		if (match_list(log_verbose[i], place, false) == MATCH_FOUND)
			return true;
	}

	return false;
}

void log_to_syslog(enum logsys_facility facility)
{
	logsys_open(LOG_IDENT, facility);
	log_syslog = true;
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

void log_show(const char *text, size_t len)
{
	char part[LOG_LINE_MAX], line[LOG_ESC_LEN * LOG_LINE_MAX + 1];

	if (log_level < LOG_INFO)
		return;

	fputs(LOG_PROGRAM, stderr);

	while (len) {
		size_t n = len < sizeof(part) - 1 ? len : sizeof(part) - 1;

		/* Not within a character. */
		while (n < len && n > sizeof(part) - UTF8_FORM_LAST &&
		       (text[n] & UTF8_CONT_MASK) == UTF8_CONT)
			n--;

		memcpy(part, text, n);
		part[n] = '\0';
		log_escape(line, part);
		fputs(line, stderr);
		text += n;
		len -= n;
	}

	fputc('\n', stderr);
}

bool log_may_show(enum log_level level)
{
	return level <= log_level || log_n_verbose;
}

void log_msg(enum log_level level, const char *file, const char *func,
	     int at, const char *fmt, ...)
{
	/* Each byte escaped, then the cut mark, a newline and a NUL. */
	char line[LOG_ESC_LEN * LOG_LINE_MAX + sizeof(LOG_CUT) + 1];
	char msg[LOG_LINE_MAX], place[LOG_PLACE_MAX];
	size_t n, start = 0;
	va_list ap;
	int len;

	if (!log_may_show(level))
		return;

	/* As OpenSSH: a message LogVerbose wants says where it is from. */
	if (log_n_verbose && forced(place, file, func, at))
		start = snprintf(msg, sizeof(msg), "%s: ", place);
	else if (level > log_level)
		return;

	if (level > LOG_DEBUG3)
		level = LOG_DEBUG3;

	va_start(ap, fmt);
	len = vsnprintf(msg + start, sizeof(msg) - start, fmt, ap);
	va_end(ap);

	if (len < 0)
		msg[start] = '\0';

	len += start;

	n = log_escape(line, msg);

	if (len >= (int)sizeof(msg)) {
		memcpy(line + n, LOG_CUT, strlen(LOG_CUT));
		n += strlen(LOG_CUT);
	}

	line[n] = '\0';

	if (log_syslog) {
		char text[LOG_PREFIX_MAX + sizeof(line)];

		snprintf(text, sizeof(text), "%s%s", log_prefix[level], line);
		logsys_write(log_severity[level], text);
		return;
	}

	line[n++] = '\n';
	line[n] = '\0';

	if (log_fd >= 0)
		dprintf(log_fd, LOG_PROGRAM "%s%s", log_prefix[level], line);
	else
		fprintf(stderr, LOG_PROGRAM "%s%s", log_prefix[level], line);
}
