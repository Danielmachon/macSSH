/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_LOG_H
#define MACSSH_UTIL_LOG_H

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
 * Print one line to stderr; a trailing newline is added. Bytes that are
 * not printable ASCII, and the backslash, are printed as \xNN.
 */
void log_msg(enum log_level level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/*
 * Put @c at @out as messages show it, with a NUL after it: itself if it
 * is printable ASCII but the backslash, else \xNN. Returns its length.
 */
size_t log_escape_char(char out[LOG_ESC_LEN + 1], unsigned char c);

#define log_err(...)	log_msg(LOG_ERR, __VA_ARGS__)
#define log_warn(...)	log_msg(LOG_WARN, __VA_ARGS__)
#define log_info(...)	log_msg(LOG_INFO, __VA_ARGS__)
#define log_debug(...)	log_msg(LOG_DEBUG, __VA_ARGS__)
#define log_trace(...)	log_msg(LOG_TRACE, __VA_ARGS__)

#endif
