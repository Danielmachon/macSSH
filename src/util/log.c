// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "util/log.h"

/* Longer messages are cut and end in LOG_CUT. */
#define LOG_LINE_MAX	1024
#define LOG_CUT		"..."
#define LOG_PROGRAM	"macssh: "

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

/*
 * Messages will carry text from servers, so every byte that is not
 * printable ASCII, and the backslash, is written as \xNN. A server
 * cannot send terminal control sequences or fake extra lines.
 */
size_t log_escape_char(char out[LOG_ESC_LEN + 1], unsigned char c)
{
	if (c >= ' ' && c <= '~' && c != '\\') {
		out[0] = c;
		out[1] = '\0';
		return 1;
	}
	snprintf(out, LOG_ESC_LEN + 1, "\\x%02x", c);

	return LOG_ESC_LEN;
}

static size_t log_escape(char *out, const char *in)
{
	size_t n = 0;

	for (; *in; in++)
		n += log_escape_char(out + n, *in);

	return n;
}

void log_msg(enum log_level level, const char *fmt, ...)
{
	/* Each byte escaped, then the cut mark, a newline and a NUL. */
	char msg[LOG_LINE_MAX];
	char line[LOG_ESC_LEN * LOG_LINE_MAX + sizeof(LOG_CUT) + 1];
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
	line[n++] = '\n';
	line[n] = '\0';

	fprintf(stderr, LOG_PROGRAM "%s%s", log_prefix[level], line);
}
