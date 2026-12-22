// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A table of channels fed a run of server messages, each two bytes of
 * length and that many bytes, once it has asked to open three: a
 * session, a direct-tcpip and one more; the server may open x11
 * channels, taken if their number is odd. Data that comes is taken at
 * once, some is sent back while there is room, and a channel closed by
 * both sides or refused is freed and another opened. An empty message
 * starts or ends a key exchange. Nothing may crash or leak, the windows
 * must hold, every event must name a channel in the table, no data may
 * go while keys are renewed and nothing may wait after, and an error
 * must stay.
 */

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "core/channel.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Every channel in use is the table's, at its own place. */
static void check_table(const struct channels *t)
{
	size_t i = 0, n = 0;
	struct channel *ch;

	while ((ch = channels_next(t, &i))) {
		assert(ch->tab == t && t->slot[ch->id] == ch);
		assert(ch->recv_window + ch->consumed <= CHANNEL_WINDOW);
		n++;
	}

	assert(n == t->n);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const uint8_t out[] = "x";
	struct channel *ch;
	struct channels t;
	struct packet p;
	struct kex k;
	int ret;

	packet_init(&p);
	p.send_kex_done = true;
	p.recv_kex_done = true;
	memset(&k, 0, sizeof(k));
	k.done = 1;
	channels_init(&t, &p, &k);
	assert(channels_allow(&t, "x11", true) == 0);
	assert(channel_open_session(&t, &ch) == 0);
	assert(channel_open_direct_tcpip(&t, "h", 1, "127.0.0.1", 2,
					 &ch) == 0);
	assert(channel_open(&t, "x", NULL, 0, &ch) == 0);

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
		ch = NULL;
		ret = n ? channels_recv(&t, msg, n, &ch) : CHANNEL_WAIT;

		if (!n)
			k.state = k.state == KEX_IDLE ? KEX_INIT : KEX_IDLE;

		if (ret > CHANNEL_WAIT && ret != CHANNEL_PASS)
			assert(ch && t.slot[ch->id] == ch);

		if (ret == CHANNEL_DATA || ret == CHANNEL_STDERR)
			assert(channel_consumed(ch, ch->data_len) == 0);

		if (ret == CHANNEL_OPEN_REQUEST) {
			assert(ch->state == CHANNEL_ASKED);
			assert(ch->open_data + ch->open_len <= msg + n);

			if (ch->peer_id & 1)
				assert(channel_accept(ch) == 0);
			else
				assert(channel_refuse(ch, 2, "") == 0);
		}

		if (ret == CHANNEL_OPENED && channel_room(ch))
			assert(channel_send(ch, out, 1) == 0);

		/* Freed, and its place taken again. */
		if (ret == CHANNEL_CLOSED || ret == CHANNEL_REFUSED) {
			assert(channel_free(ch) == 0);
			assert(channel_open_session(&t, &ch) == 0);
		}

		free(msg);
		data += n;
		size -= n;
		check_table(&t);

		if (ret < 0) {
			assert(channels_recv(&t, (const uint8_t *)"\x61", 1,
					     &ch) == ret);
			break;
		}

		if (ret >= 0)
			ret = channels_flush(&t);

		packet_out(&p, &sent, &len);

		/* Nothing waits once keys are renewed, no data meanwhile. */
		assert(ret < 0 || k.state != KEX_IDLE || !channels_due(&t));

		for (size_t i = 0; k.state != KEX_IDLE && i < CHANNELS_MAX; i++)
			assert(!t.slot[i] || !channel_room(t.slot[i]));

		assert(packet_out_done(&p, len) == 0);
	}

	channels_free(&t);
	assert(t.n == 0);
	packet_free(&p);

	return 0;
}
