/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_LOGSYS_H
#define MACSSH_UTIL_LOGSYS_H

/*
 * The system log, syslog(3), kept apart from util/log.h, whose levels
 * <syslog.h> has macros of the same names for.
 */

/* SyslogFacility's facilities, in OpenSSH's order (log.c). */
enum logsys_facility {
	LOGSYS_DAEMON,
	LOGSYS_USER,
	LOGSYS_AUTH,
	LOGSYS_AUTHPRIV,
	LOGSYS_LOCAL0,
	LOGSYS_LOCAL1,
	LOGSYS_LOCAL2,
	LOGSYS_LOCAL3,
	LOGSYS_LOCAL4,
	LOGSYS_LOCAL5,
	LOGSYS_LOCAL6,
	LOGSYS_LOCAL7,
};

enum logsys_severity {
	LOGSYS_ERR,
	LOGSYS_WARNING,
	LOGSYS_INFO,
	LOGSYS_DEBUG,
};

/* Log from now on as @ident, with its pid, to @facility. */
void logsys_open(const char *ident, enum logsys_facility facility);

/* One message, a line without its newline. */
void logsys_write(enum logsys_severity severity, const char *msg);

#endif
