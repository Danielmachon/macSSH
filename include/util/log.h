/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_LOG_H
#define MACSSH_UTIL_LOG_H

#include <stdbool.h>
#include <stddef.h>

#include "util/logsys.h"

/* A byte that is not shown as itself is \xNN. */
#define LOG_ESC_LEN	4

/* OpenSSH's levels, but for a warning of our own and no QUIET or FATAL. */
enum log_level {
	LOG_ERR,
	LOG_WARN,
	LOG_INFO,
	LOG_VERBOSE,
	LOG_DEBUG,	/* -v, DEBUG1 */
	LOG_DEBUG2,	/* -vv */
	LOG_DEBUG3,	/* -vvv */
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
 * From now on, write messages to the end of the file @path, made with
 * mode 0600 if it is new, instead of stderr, as OpenSSH's -E does; NULL
 * for stderr again. 0, or a negative errno with nothing changed.
 */
int log_to_file(const char *path);

/* From now on, send messages to the system log's @facility, as -y. */
void log_to_syslog(enum logsys_facility facility);

/* Most LogVerbose pattern lists kept. */
#define LOG_VERBOSE_MAX	16

/*
 * Show every message from a place one of the @n pattern lists at @lists
 * matches, whatever the level, as OpenSSH's LogVerbose: the place is
 * "file:function():line", the file without its directory, and goes
 * before the message. Replaces any given before. 0, -EINVAL past
 * LOG_VERBOSE_MAX, or -ENOMEM.
 */
int log_set_verbose(char *const *lists, size_t n);

/*
 * Whether a message at @level may be printed: by the level set, or as
 * LogVerbose may want it, which depends on where it comes from.
 */
bool log_may_show(enum log_level level);

/*
 * Print one line to stderr, or where log_to_file() or log_to_syslog()
 * said; a trailing newline is added. Text is shown as log_escape() puts
 * it. @file, @func and @line say where it comes from, for LogVerbose.
 */
void log_msg(enum log_level level, const char *file, const char *func,
	     int line, const char *fmt, ...)
	__attribute__((format(printf, 5, 6)));

/*
 * Put @in at @out as messages show it, with a NUL after it: printable
 * ASCII but the backslash as itself; with UTF-8 on, a well-formed
 * character that is not a control or a bidirectional mark or override
 * as itself; any other byte as \xNN. @out has room for LOG_ESC_LEN
 * bytes for each byte of @in, and the NUL. Returns the length put.
 */
size_t log_escape(char *out, const char *in);

/*
 * Show the user the @len bytes of @text, a line of what a server has to
 * say to them: escaped, whole, and on stderr wherever messages go, but
 * not at a level under LOG_INFO.
 */
void log_show(const char *text, size_t len);

#define LOG_AT(level, ...) \
	log_msg(level, __FILE__, __func__, __LINE__, __VA_ARGS__)
#define log_err(...)		LOG_AT(LOG_ERR, __VA_ARGS__)
#define log_warn(...)		LOG_AT(LOG_WARN, __VA_ARGS__)
#define log_info(...)		LOG_AT(LOG_INFO, __VA_ARGS__)
#define log_verbose(...)	LOG_AT(LOG_VERBOSE, __VA_ARGS__)
#define log_debug(...)		LOG_AT(LOG_DEBUG, __VA_ARGS__)
#define log_debug2(...)		LOG_AT(LOG_DEBUG2, __VA_ARGS__)
#define log_debug3(...)		LOG_AT(LOG_DEBUG3, __VA_ARGS__)

#endif
