/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_SOCKS_H
#define MACSSH_UTIL_SOCKS_H

/*
 * SOCKS numbers: version 4 and its 4A extension (the protocol notes
 * of NEC's SOCKS 4 and 4A), and version 5 (RFC 1928). For -D, where
 * macSSH is the server for local programs, and for a proxy client.
 */

#define SOCKS4_VERSION		4
#define SOCKS5_VERSION		5

/* Commands, the same in both versions. */
#define SOCKS_CMD_CONNECT	1
#define SOCKS_CMD_BIND		2
#define SOCKS5_CMD_UDP		3

/* A SOCKS4 request's version, command, port and address. */
#define SOCKS4_HEADER_LEN	8
/* A SOCKS4 reply: version 0, then the code, port and address. */
#define SOCKS4_REPLY_VERSION	0
#define SOCKS4_GRANTED		90
#define SOCKS4_REJECTED		91
/* 4A: an address 0.0.0.x, x not 0, means a name follows the user. */
#define SOCKS4A_MARK_LEN	3

/* RFC 1928 section 3: methods. */
#define SOCKS5_AUTH_NONE	0x00
#define SOCKS5_AUTH_GSSAPI	0x01
#define SOCKS5_AUTH_PASSWORD	0x02
#define SOCKS5_AUTH_REFUSED	0xff

/* Section 5: address types, and their lengths. */
#define SOCKS5_ATYP_IPV4	0x01
#define SOCKS5_ATYP_DOMAIN	0x03
#define SOCKS5_ATYP_IPV6	0x04
#define SOCKS_IPV4_LEN		4
#define SOCKS_IPV6_LEN		16
/* A name's length is one byte. */
#define SOCKS5_DOMAIN_MAX	255

/* Section 6: replies. */
#define SOCKS5_RSV		0x00
#define SOCKS5_SUCCEEDED	0x00
#define SOCKS5_FAILURE		0x01
#define SOCKS5_NOT_ALLOWED	0x02
#define SOCKS5_NET_UNREACHABLE	0x03
#define SOCKS5_HOST_UNREACHABLE	0x04
#define SOCKS5_REFUSED		0x05
#define SOCKS5_TTL_EXPIRED	0x06
#define SOCKS5_CMD_UNSUPPORTED	0x07
#define SOCKS5_ATYP_UNSUPPORTED	0x08

#endif
