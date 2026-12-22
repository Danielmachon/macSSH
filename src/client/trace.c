// SPDX-License-Identifier: GPL-3.0-or-later

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "client/trace.h"
#include "core/ssh.h"
#include "util/buf.h"
#include "util/log.h"
#include "util/mem.h"

/* Bytes of a message on one line of the dump, and room for that line. */
#define TRACE_PER_LINE	16
#define TRACE_HEX_LEN	3
#define TRACE_LINE_SIZE	(TRACE_PER_LINE * TRACE_HEX_LEN + 1)
#define TRACE_PASSWORD	"password"
#define TRACE_ENV	"env"
#define TRACE_X11	"x11-req"

static const char *const names[] = {
	[SSH_MSG_DISCONNECT]			= "DISCONNECT",
	[SSH_MSG_IGNORE]			= "IGNORE",
	[SSH_MSG_UNIMPLEMENTED]			= "UNIMPLEMENTED",
	[SSH_MSG_DEBUG]				= "DEBUG",
	[SSH_MSG_SERVICE_REQUEST]		= "SERVICE_REQUEST",
	[SSH_MSG_SERVICE_ACCEPT]		= "SERVICE_ACCEPT",
	[SSH_MSG_EXT_INFO]			= "EXT_INFO",
	[SSH_MSG_KEXINIT]			= "KEXINIT",
	[SSH_MSG_NEWKEYS]			= "NEWKEYS",
	[SSH_MSG_KEX_HYBRID_INIT]		= "KEX_HYBRID_INIT",
	[SSH_MSG_KEX_HYBRID_REPLY]		= "KEX_HYBRID_REPLY",
	[SSH_MSG_USERAUTH_REQUEST]		= "USERAUTH_REQUEST",
	[SSH_MSG_USERAUTH_FAILURE]		= "USERAUTH_FAILURE",
	[SSH_MSG_USERAUTH_SUCCESS]		= "USERAUTH_SUCCESS",
	[SSH_MSG_USERAUTH_BANNER]		= "USERAUTH_BANNER",
	[SSH_MSG_USERAUTH_PK_OK]		= "USERAUTH_PK_OK",
	[SSH_MSG_USERAUTH_INFO_RESPONSE]	= "USERAUTH_INFO_RESPONSE",
	[SSH_MSG_GLOBAL_REQUEST]		= "GLOBAL_REQUEST",
	[SSH_MSG_REQUEST_SUCCESS]		= "REQUEST_SUCCESS",
	[SSH_MSG_REQUEST_FAILURE]		= "REQUEST_FAILURE",
	[SSH_MSG_CHANNEL_OPEN]			= "CHANNEL_OPEN",
	[SSH_MSG_CHANNEL_OPEN_CONFIRMATION]	= "CHANNEL_OPEN_CONFIRMATION",
	[SSH_MSG_CHANNEL_OPEN_FAILURE]		= "CHANNEL_OPEN_FAILURE",
	[SSH_MSG_CHANNEL_WINDOW_ADJUST]		= "CHANNEL_WINDOW_ADJUST",
	[SSH_MSG_CHANNEL_DATA]			= "CHANNEL_DATA",
	[SSH_MSG_CHANNEL_EXTENDED_DATA]		= "CHANNEL_EXTENDED_DATA",
	[SSH_MSG_CHANNEL_EOF]			= "CHANNEL_EOF",
	[SSH_MSG_CHANNEL_CLOSE]			= "CHANNEL_CLOSE",
	[SSH_MSG_CHANNEL_REQUEST]		= "CHANNEL_REQUEST",
	[SSH_MSG_CHANNEL_SUCCESS]		= "CHANNEL_SUCCESS",
	[SSH_MSG_CHANNEL_FAILURE]		= "CHANNEL_FAILURE",
};

/* Whether the string @s of @len bytes is @want. */
static bool is(const uint8_t *s, size_t len, const char *want)
{
	return len == strlen(want) && !memcmp(s, want, len);
}

size_t trace_shown(bool sent, const uint8_t *pl, size_t len, bool *secret)
{
	const uint8_t *s;
	uint8_t type;
	struct rd r;
	size_t n;
	bool b;

	*secret = false;
	rd_init(&r, pl, len);
	if (rd_u8(&r, &type))
		return len;

	switch (type) {
	case SSH_MSG_CHANNEL_DATA:
		return len < TRACE_DATA_HEAD ? len : TRACE_DATA_HEAD;
	case SSH_MSG_CHANNEL_EXTENDED_DATA:
		return len < TRACE_EXT_HEAD ? len : TRACE_EXT_HEAD;
	case SSH_MSG_USERAUTH_INFO_RESPONSE:
		*secret = sent;

		return sent ? sizeof(type) : len;
	case SSH_MSG_USERAUTH_REQUEST:
		/* User, service and method. */
		if (rd_string(&r, &s, &n) || rd_string(&r, &s, &n) ||
		    rd_string(&r, &s, &n) || !is(s, n, TRACE_PASSWORD))
			return len;

		*secret = true;
		break;
	case SSH_MSG_CHANNEL_REQUEST:
		/* Channel, request, want reply. */
		if (rd_bytes(&r, BUF_U32_LEN, &s) || rd_string(&r, &s, &n) ||
		    rd_bool(&r, &b))
			return len;

		/* Whether for one connection only. */
		if (is(s, n, TRACE_X11)) {
			if (rd_bool(&r, &b))
				return len;
		} else if (!is(s, n, TRACE_ENV)) {
			return len;
		}

		/* The variable's name, or the cookie's protocol. */
		if (rd_string(&r, &s, &n))
			return len;
		break;
	default:
		return len;
	}

	return len - rd_left(&r);
}

void trace_packet(void *arg, bool sent, uint32_t seq, const uint8_t *payload,
		  size_t len)
{
	const char *name = payload[0] < ARRAY_SIZE(names) &&
			   names[payload[0]] ? names[payload[0]] : "";
	const char *way = sent ? "sent" : "taken";
	unsigned int type = payload[0];
	size_t keep, show;
	bool secret;

	keep = trace_shown(sent, payload, len, &secret);
	show = keep;

	if (secret)
		log_debug3("packet %s #%" PRIu32 ": %u %s", way, seq, type,
			   name);
	else
		log_debug3("packet %s #%" PRIu32 ": %u %s, %zu bytes", way,
			   seq, type, name, len);

	if (show > TRACE_DUMP_MAX)
		show = TRACE_DUMP_MAX;

	for (size_t off = 0; off < show; off += TRACE_PER_LINE) {
		char line[TRACE_LINE_SIZE];
		size_t n = 0;

		for (size_t i = off; i < show && i < off + TRACE_PER_LINE; i++)
			n += snprintf(line + n, sizeof(line) - n, " %02x",
				      payload[i]);

		log_debug3("  %04zx:%s", off, line);
	}

	if (show < keep)
		log_debug3("  %zu bytes more", keep - show);

	if (secret)
		log_debug3("  the rest blanked");
	else if (keep < len)
		log_debug3("  %zu bytes blanked", len - keep);
}
