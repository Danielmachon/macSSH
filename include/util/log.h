/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_LOG_H
#define MACSSH_UTIL_LOG_H

#include <stdbool.h>
#include <stddef.h>

/* A byte that is not shown as itself is \xNN. */
#define LOG_ESC_LEN	4

enum log_level {
	LOG_ERR,
	LOG_WARN,
	LOG_INFO,
	LOG_DEBUG,
	LOG_TRACE,
};

/* Messages above @level are dropped. The default is LOG_INFO. */
void log_set_level(enum log_level level);
enum log_level log_get_level(void);

/*
 * Whether well-formed UTF-8 is shown as itself, for a locale whose
 * codeset is UTF-8. Off by default.
 */
void log_set_utf8(bool on);

/*
 * Whether the terminal is in raw mode, where the driver does not move the
 * cursor back at a line's end: a message on it then ends in CR LF. A
 * signal handler may call this.
 */
void log_set_raw(bool on);

/*
 * Print one line to stderr; a trailing newline is added. Text is shown
 * as log_escape() puts it.
 */
void log_msg(enum log_level level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/*
 * Put @in at @out as messages show it, with a NUL after it: printable
 * ASCII but the backslash as itself; with UTF-8 on, a well-formed
 * character that is not a control or a bidirectional mark or override
 * as itself; any other byte as \xNN. @out has room for LOG_ESC_LEN
 * bytes for each byte of @in, and the NUL. Returns the length put.
 */
size_t log_escape(char *out, const char *in);

/*
 * How many of @text's @len bytes to take for a part of @max at most, 4 or
 * more, that does not end within a character of UTF-8.
 */
size_t log_cut(const char *text, size_t len, size_t max);

/*
 * Show the user the @len bytes of @text, a line of what a server has to
 * say to them: escaped and whole, but not at a level under LOG_INFO.
 */
void log_show(const char *text, size_t len);

#define log_err(...)	log_msg(LOG_ERR, __VA_ARGS__)
#define log_warn(...)	log_msg(LOG_WARN, __VA_ARGS__)
#define log_info(...)	log_msg(LOG_INFO, __VA_ARGS__)
#define log_debug(...)	log_msg(LOG_DEBUG, __VA_ARGS__)
#define log_trace(...)	log_msg(LOG_TRACE, __VA_ARGS__)

#endif
