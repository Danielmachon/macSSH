// SPDX-License-Identifier: GPL-3.0-or-later

#include <syslog.h>

#include "util/logsys.h"
#include "util/mem.h"

/* As OpenSSH sends them: at most this much of a message. */
#define LOGSYS_FMT	"%.500s"

static const int facilities[] = {
	[LOGSYS_DAEMON]		= LOG_DAEMON,
	[LOGSYS_USER]		= LOG_USER,
	[LOGSYS_AUTH]		= LOG_AUTH,
	[LOGSYS_AUTHPRIV]	= LOG_AUTHPRIV,
	[LOGSYS_LOCAL0]		= LOG_LOCAL0,
	[LOGSYS_LOCAL1]		= LOG_LOCAL1,
	[LOGSYS_LOCAL2]		= LOG_LOCAL2,
	[LOGSYS_LOCAL3]		= LOG_LOCAL3,
	[LOGSYS_LOCAL4]		= LOG_LOCAL4,
	[LOGSYS_LOCAL5]		= LOG_LOCAL5,
	[LOGSYS_LOCAL6]		= LOG_LOCAL6,
	[LOGSYS_LOCAL7]		= LOG_LOCAL7,
};

static const int severities[] = {
	[LOGSYS_ERR]		= LOG_ERR,
	[LOGSYS_WARNING]	= LOG_WARNING,
	[LOGSYS_INFO]		= LOG_INFO,
	[LOGSYS_DEBUG]		= LOG_DEBUG,
};

void logsys_open(const char *ident, enum logsys_facility facility)
{
	openlog(ident, LOG_PID, (size_t)facility < ARRAY_SIZE(facilities) ?
				facilities[facility] : LOG_USER);
}

void logsys_write(enum logsys_severity severity, const char *msg)
{
	syslog((size_t)severity < ARRAY_SIZE(severities) ?
	       severities[severity] : LOG_ERR, LOGSYS_FMT, msg);
}
