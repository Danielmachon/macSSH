/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_TRACE_H
#define MACSSH_CLIENT_TRACE_H

/*
 * A trace of the messages a connection sends and takes, at debug3, as
 * PuTTY's SSH packet log has it: each one's sequence number, name and
 * length, and its bytes in hex, but for what may be secret or private,
 * which is blanked: the data of channels, a password and the answers
 * to keyboard-interactive prompts, the values of variables sent, and
 * the cookie of an X11 display. Of a password and answers the length
 * is not told either.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/packet.h"
#include "util/buf.h"

/* The most of a message's bytes shown; the rest is only counted. */
#define TRACE_DUMP_MAX		1024

/* A CHANNEL_DATA's type, channel and length; EXTENDED_DATA's code too. */
#define TRACE_DATA_HEAD	(1 + BUF_U32_LEN + BUF_U32_LEN)
#define TRACE_EXT_HEAD	(TRACE_DATA_HEAD + BUF_U32_LEN)

/* For packet_set_trace(); @arg is not used. */
packet_trace_fn trace_packet;

/*
 * How many of the @len bytes at @pl, a message @sent or taken, may be
 * shown: the rest of a password request, of keyboard-interactive
 * answers, of channel data, of a variable's value and from an X11
 * cookie on is blanked. What cannot be parsed is shown, as no secret
 * has a place in it. @secret says whether @len is not to be told.
 */
size_t trace_shown(bool sent, const uint8_t *pl, size_t len, bool *secret);

#endif
