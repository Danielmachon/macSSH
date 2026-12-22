// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdbool.h>
#include <unistd.h>

#include "test.h"
#include "client/ttymodes.h"
#include "util/buf.h"

/* Opcodes 0 to 255: whether each came, and with what. */
struct modes {
	bool seen[256];
	uint32_t value[256];
	size_t count;
	bool ok;
};

/* Decode @n bytes: each opcode once, all in RFC 4254's ranges. */
static void decode(const uint8_t *p, size_t n, struct modes *m)
{
	size_t i = 0;

	memset(m, 0, sizeof(*m));
	m->ok = true;

	while (i + 5 <= n && p[i]) {
		uint8_t op = p[i];
		bool known = (op >= 1 && op <= 18) || (op >= 30 && op <= 42) ||
			     (op >= 50 && op <= 62) || (op >= 70 && op <= 75) ||
			     (op >= 90 && op <= 93) || op == 128 || op == 129;

		if (!known || m->seen[op])
			m->ok = false;

		m->seen[op] = true;
		m->value[op] = buf_load_u32(p + i + 1);
		m->count++;
		i += 5;
	}

	/* TTY_OP_END, last. */
	if (i + 1 != n || p[i])
		m->ok = false;
}

TEST(encode)
{
	uint8_t out[TTYMODES_MAX];
	struct termios t;
	struct modes m;
	size_t n;

	memset(&t, 0, sizeof(t));
	t.c_iflag = ICRNL | IXON;
	t.c_lflag = ISIG | ICANON | ECHO;
	t.c_oflag = OPOST | ONLCR;
	t.c_cflag = CS8 | CREAD;
	t.c_cc[VINTR] = 3;
	t.c_cc[VEOF] = 4;
	t.c_cc[VERASE] = 0x7f;
	t.c_cc[VSTART] = _POSIX_VDISABLE;

	/* On Linux the input speed follows the output's. */
	CHECK_EQ(cfsetspeed(&t, B38400), 0);
	n = ttymodes_encode(&t, out);
	CHECK(n <= TTYMODES_MAX);
	decode(out, n, &m);
	CHECK(m.ok);
	CHECK(m.count > 50);
	CHECK(m.seen[128] && m.value[128] == 38400);
	CHECK(m.seen[129] && m.value[129] == 38400);
	CHECK(m.seen[1] && m.value[1] == 3);
	CHECK(m.seen[5] && m.value[5] == 4);
	CHECK(m.seen[3] && m.value[3] == 0x7f);

	/* A character that is off. */
	CHECK(m.seen[8] && m.value[8] == 255);
	CHECK(m.seen[36] && m.value[36] == 1);
	CHECK(m.seen[38] && m.value[38] == 1);
	CHECK(m.seen[30] && m.value[30] == 0);
	CHECK(m.seen[50] && m.value[50] == 1);
	CHECK(m.seen[51] && m.value[51] == 1);
	CHECK(m.seen[53] && m.value[53] == 1);
	CHECK(m.seen[54] && m.value[54] == 0);
	CHECK(m.seen[70] && m.value[70] == 1);
	CHECK(m.seen[72] && m.value[72] == 1);
	CHECK(m.seen[73] && m.value[73] == 0);
	CHECK(m.seen[91] && m.value[91] == 1);
	CHECK(m.seen[90] && m.value[90] == 0);
	CHECK(m.seen[92] && m.value[92] == 0);

	/* Seven bits, parity, and a speed outside the list. */
	t.c_cflag = CS7 | PARENB | PARODD;
	t.c_iflag = IUTF8;
	CHECK_EQ(cfsetospeed(&t, B460800), 0);
	n = ttymodes_encode(&t, out);
	decode(out, n, &m);
	CHECK(m.ok);
	CHECK(m.value[90] == 1 && m.value[91] == 0);
	CHECK(m.value[92] == 1 && m.value[93] == 1);
	CHECK(m.seen[42] && m.value[42] == 1);
	CHECK(m.value[36] == 0);
	CHECK_EQ(m.value[129], 9600);
}

int main(void)
{
	RUN(encode);

	return test_result();
}
