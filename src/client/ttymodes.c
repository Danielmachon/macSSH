// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdbool.h>
#include <string.h>
#include <unistd.h>

#include "client/ttymodes.h"
#include "util/buf.h"
#include "util/mem.h"

/* RFC 4254 section 8. */
#define TTY_OP_END	0
#define TTY_OP_ISPEED	128
#define TTY_OP_OSPEED	129
#define TTY_OP_CS7	90
#define TTY_OP_CS8	91
/* A character that is off, as OpenSSH sends it. */
#define TTY_CHAR_OFF	255
/* An opcode and its uint32. */
#define TTY_MODE_LEN	(1 + BUF_U32_LEN)

/* Special characters: an opcode, and the index in c_cc. */
static const struct {
	uint8_t op;
	int index;
} chars[] = {
	{ 1, VINTR }, { 2, VQUIT }, { 3, VERASE }, { 4, VKILL },
	{ 5, VEOF }, { 6, VEOL }, { 7, VEOL2 }, { 8, VSTART },
	{ 9, VSTOP }, { 10, VSUSP },
#ifdef VDSUSP
	{ 11, VDSUSP },
#endif
	{ 12, VREPRINT }, { 13, VWERASE }, { 14, VLNEXT },
#ifdef VFLUSH
	{ 15, VFLUSH },
#endif
#ifdef VSWTC
	{ 16, VSWTC },
#endif
#ifdef VSTATUS
	{ 17, VSTATUS },
#endif
	{ 18, VDISCARD },
};

/* Flags: an opcode, which of the termios fields, and the bit. */
enum field { IFLAG, LFLAG, OFLAG, CFLAG };

static const struct {
	uint8_t op;
	enum field field;
	tcflag_t bit;
} flags[] = {
	{ 30, IFLAG, IGNPAR }, { 31, IFLAG, PARMRK }, { 32, IFLAG, INPCK },
	{ 33, IFLAG, ISTRIP }, { 34, IFLAG, INLCR }, { 35, IFLAG, IGNCR },
	{ 36, IFLAG, ICRNL },
#ifdef IUCLC
	{ 37, IFLAG, IUCLC },
#endif
	{ 38, IFLAG, IXON }, { 39, IFLAG, IXANY }, { 40, IFLAG, IXOFF },
	{ 41, IFLAG, IMAXBEL },
#ifdef IUTF8
	{ 42, IFLAG, IUTF8 },
#endif
	{ 50, LFLAG, ISIG }, { 51, LFLAG, ICANON },
#ifdef XCASE
	{ 52, LFLAG, XCASE },
#endif
	{ 53, LFLAG, ECHO }, { 54, LFLAG, ECHOE }, { 55, LFLAG, ECHOK },
	{ 56, LFLAG, ECHONL }, { 57, LFLAG, NOFLSH }, { 58, LFLAG, TOSTOP },
	{ 59, LFLAG, IEXTEN }, { 60, LFLAG, ECHOCTL }, { 61, LFLAG, ECHOKE },
	{ 62, LFLAG, PENDIN },
	{ 70, OFLAG, OPOST },
#ifdef OLCUC
	{ 71, OFLAG, OLCUC },
#endif
	{ 72, OFLAG, ONLCR }, { 73, OFLAG, OCRNL }, { 74, OFLAG, ONOCR },
	{ 75, OFLAG, ONLRET },
	{ 92, CFLAG, PARENB }, { 93, CFLAG, PARODD },
};

/* The speeds, as the numbers termios names. */
static const struct {
	speed_t speed;
	uint32_t baud;
} speeds[] = {
	{ B0, 0 }, { B50, 50 }, { B75, 75 }, { B110, 110 }, { B134, 134 },
	{ B150, 150 }, { B200, 200 }, { B300, 300 }, { B600, 600 },
	{ B1200, 1200 }, { B1800, 1800 }, { B2400, 2400 }, { B4800, 4800 },
	{ B9600, 9600 }, { B19200, 19200 }, { B38400, 38400 },
	{ B57600, 57600 }, { B115200, 115200 }, { B230400, 230400 },
};

/* What OpenSSH sends for a speed it does not know. */
#define TTY_BAUD_DEFAULT	9600

_Static_assert(TTY_MODE_LEN * (ARRAY_SIZE(chars) + ARRAY_SIZE(flags) + 4) + 1
	       <= TTYMODES_MAX, "every mode fits");

static size_t put(uint8_t *out, uint8_t op, uint32_t v)
{
	out[0] = op;
	buf_store_u32(out + 1, v);

	return TTY_MODE_LEN;
}

static uint32_t baud(speed_t s)
{
	for (size_t i = 0; i < ARRAY_SIZE(speeds); i++) {
		if (speeds[i].speed == s)
			return speeds[i].baud;
	}

	return TTY_BAUD_DEFAULT;
}

static tcflag_t field_of(const struct termios *t, enum field f)
{
	switch (f) {
	case IFLAG:
		return t->c_iflag;
	case LFLAG:
		return t->c_lflag;
	case OFLAG:
		return t->c_oflag;
	case CFLAG:
		return t->c_cflag;
	}

	return 0;
}

size_t ttymodes_encode(const struct termios *t, uint8_t out[TTYMODES_MAX])
{
	size_t n = 0;

	n += put(out + n, TTY_OP_ISPEED, baud(cfgetispeed(t)));
	n += put(out + n, TTY_OP_OSPEED, baud(cfgetospeed(t)));

	for (size_t i = 0; i < ARRAY_SIZE(chars); i++) {
		cc_t c = t->c_cc[chars[i].index];

		n += put(out + n, chars[i].op,
			 c == _POSIX_VDISABLE ? TTY_CHAR_OFF : c);
	}

	for (size_t i = 0; i < ARRAY_SIZE(flags); i++) {
		bool on = field_of(t, flags[i].field) & flags[i].bit;

		n += put(out + n, flags[i].op, on);
	}

	n += put(out + n, TTY_OP_CS7, (t->c_cflag & CSIZE) == CS7);
	n += put(out + n, TTY_OP_CS8, (t->c_cflag & CSIZE) == CS8);
	out[n++] = TTY_OP_END;

	return n;
}
