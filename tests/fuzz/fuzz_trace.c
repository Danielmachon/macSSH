// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The packet trace's choice of what to show, for any message either
 * way: never more than the message, never a channel's data past its
 * head, never anything after a keyboard-interactive answer's type; and
 * the trace itself, at debug3, to a file that takes it all.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "client/trace.h"
#include "core/ssh.h"
#include "util/log.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static bool ready;

	if (!ready) {
		assert(!log_to_file("/dev/null"));
		log_set_level(LOG_DEBUG3);
		ready = true;
	}

	if (!size)
		return 0;

	for (int sent = 0; sent < 2; sent++) {
		bool secret;
		size_t n;

		n = trace_shown(sent, data, size, &secret);
		assert(n <= size);

		if (data[0] == SSH_MSG_CHANNEL_DATA)
			assert(n <= TRACE_DATA_HEAD);

		if (data[0] == SSH_MSG_CHANNEL_EXTENDED_DATA)
			assert(n <= TRACE_EXT_HEAD);

		if (sent && data[0] == SSH_MSG_USERAUTH_INFO_RESPONSE)
			assert(n == 1 && secret);

		trace_packet(NULL, sent, 0, data, size);
	}

	return 0;
}
