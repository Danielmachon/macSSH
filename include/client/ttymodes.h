/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_TTYMODES_H
#define MACSSH_CLIENT_TTYMODES_H

/*
 * The terminal modes a pty-req carries (RFC 4254 section 8, and IUTF8
 * from RFC 8160): an opcode byte and a uint32 for each, ending with
 * TTY_OP_END, taken from the local terminal as OpenSSH takes them.
 */

#include <stddef.h>
#include <stdint.h>
#include <termios.h>

/* Room for every mode this platform has. */
#define TTYMODES_MAX	512

/* Encode @t into @out: the length, at most TTYMODES_MAX. */
size_t ttymodes_encode(const struct termios *t, uint8_t out[TTYMODES_MAX]);

#endif
