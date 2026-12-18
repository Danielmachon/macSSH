// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "util/log.h"

/* Process-wide setting, not session state. */
static enum log_level log_level = LOG_INFO;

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

/* Longer messages are cut and end in "...". */
#define LOG_LINE_MAX	1024

/*
 * Messages will carry text from servers, so every byte that is not
 * printable ASCII, and the backslash, is written as \xNN. A server
 * cannot send terminal control sequences or fake extra lines.
 */
static size_t log_escape(char *out, const char *in)
{
	static const char hex[] = "0123456789abcdef";
	size_t n = 0;

	for (; *in; in++) {
		unsigned char c = *in;

		if (c >= 0x20 && c < 0x7f && c != '\\') {
			out[n++] = c;
			continue;
		}
		out[n++] = '\\';
		out[n++] = 'x';
		out[n++] = hex[c >> 4];
		out[n++] = hex[c & 0xf];
	}

	return n;
}

void log_msg(enum log_level level, const char *fmt, ...)
{
	char msg[LOG_LINE_MAX], line[4 * LOG_LINE_MAX + 8];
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
		memcpy(line + n, "...", 3);
		n += 3;
	}
	line[n++] = '\n';
	line[n] = '\0';

	fprintf(stderr, "macssh: %s%s", log_prefix[level], line);
}
