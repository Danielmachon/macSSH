// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <string.h>

#include "internal.h"

/* The first address of @family that @name has, as OpenSSH takes it. */
static int from_name(const char *name, int family, struct tcp_addr *from)
{
	const struct addrinfo hints = {
		.ai_family = family,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_PASSIVE,
	};
	struct addrinfo *ai;

	if (getaddrinfo(name, NULL, &hints, &ai))
		return -EADDRNOTAVAIL;

	memcpy(&from->addr, ai->ai_addr, ai->ai_addrlen);
	from->len = ai->ai_addrlen;
	freeaddrinfo(ai);

	return 0;
}

/* Whether @sa reaches no further than this host or its link. */
static bool is_local(const struct sockaddr *sa)
{
	const struct in6_addr *v6;

	if (sa->sa_family == AF_INET)
		return ((const struct sockaddr_in *)sa)->sin_addr.s_addr ==
		       htonl(INADDR_LOOPBACK);

	v6 = &((const struct sockaddr_in6 *)sa)->sin6_addr;

	return IN6_IS_ADDR_LOOPBACK(v6) || IN6_IS_ADDR_LINKLOCAL(v6);
}

/*
 * The first address of @family on the interface @name, if it is up; as
 * OpenSSH, one that is only local if there is no other.
 */
static int from_interface(const char *name, int family, struct tcp_addr *from)
{
	const struct ifaddrs *local = NULL, *found = NULL;
	struct ifaddrs *all;

	if (getifaddrs(&all))
		return -errno;

	for (const struct ifaddrs *p = all; p && !found; p = p->ifa_next) {
		if (!p->ifa_addr || p->ifa_addr->sa_family != family ||
		    !(p->ifa_flags & IFF_UP) || strcmp(p->ifa_name, name))
			continue;

		if (!is_local(p->ifa_addr))
			found = p;
		else if (!local)
			local = p;
	}

	if (!found)
		found = local;

	if (found) {
		from->len = family == AF_INET ? sizeof(struct sockaddr_in) :
						sizeof(struct sockaddr_in6);
		memcpy(&from->addr, found->ifa_addr, from->len);
	}

	freeifaddrs(all);

	return found ? 0 : -EADDRNOTAVAIL;
}

int tcp_bind_source(int fd, int family, const struct tcp_opts *opts)
{
	struct tcp_addr from;
	int err;

	if (opts->bind_address)
		err = from_name(opts->bind_address, family, &from);
	else if (opts->bind_interface)
		err = from_interface(opts->bind_interface, family, &from);
	else
		return 0;

	if (!err && bind(fd, (const struct sockaddr *)&from.addr, from.len))
		err = -errno;

	return err;
}
