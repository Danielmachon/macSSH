// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A session channel fed a run of server messages, each two bytes of
 * length and that many bytes, once it has asked to be opened. Data that
 * comes is taken at once, and some is sent back while there is room.
 * Nothing may crash or leak, the windows must hold, and an error must
 * stay.
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "core/channel.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const uint8_t out[] = "x";
	struct channel ch;
	struct packet p;
	int ret;

	packet_init(&p);
	p.send_kex_done = true;
	p.recv_kex_done = true;
	assert(channel_open(&ch, &p) == 0);

	while (size >= 2) {
		size_t n = (size_t)data[0] << 8 | data[1];
		const uint8_t *sent;
		uint8_t *msg;
		size_t len;

		data += 2;
		size -= 2;
		if (n > size)
			n = size;

		msg = malloc(n ? n : 1);
		assert(msg);
		memcpy(msg, data, n);
		ret = n ? channel_recv(&ch, msg, n) : CHANNEL_WAIT;
		if (ret == CHANNEL_DATA || ret == CHANNEL_STDERR)
			assert(channel_consumed(&ch, ch.data_len) == 0);

		free(msg);
		data += n;
		size -= n;
		assert(ch.recv_window <= CHANNEL_WINDOW);

		if (ret < 0) {
			assert(channel_recv(&ch, (const uint8_t *)"\x61", 1) ==
			       ret);
			break;
		}

		if (channel_room(&ch))
			assert(channel_send(&ch, out, 1) == 0);

		packet_out(&p, &sent, &len);
		assert(packet_out_done(&p, len) == 0);
	}

	packet_free(&p);

	return 0;
}
