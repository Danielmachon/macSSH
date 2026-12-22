// SPDX-License-Identifier: GPL-3.0-or-later
/* Sockets on this machine: Unix sockets, and those of virtual machines. */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <linux/vm_sockets.h>

#include "internal.h"

int transport_unix_new(struct transport **tp, const char *path,
		       int timeout_ms)
{
	struct tcp_addr a = { .len = sizeof(struct sockaddr_un) };
	struct sockaddr_un *un = (struct sockaddr_un *)&a.addr;
	char desc[TRANSPORT_DESC_MAX];

	*tp = NULL;

	if (!*path)
		return -EINVAL;

	if (strlen(path) >= sizeof(un->sun_path))
		return -ENAMETOOLONG;

	un->sun_family = AF_UNIX;
	strcpy(un->sun_path, path);
	snprintf(desc, sizeof(desc), "socket %s", path);

	return transport_addr_new(tp, &a, desc, timeout_ms);
}

int transport_vsock_new(struct transport **tp, unsigned int cid,
			unsigned int port, int timeout_ms)
{
	struct tcp_addr a = { .len = sizeof(struct sockaddr_vm) };
	struct sockaddr_vm *vm = (struct sockaddr_vm *)&a.addr;
	char desc[TRANSPORT_DESC_MAX];

	vm->svm_family = AF_VSOCK;
	vm->svm_cid = cid;
	vm->svm_port = port;
	snprintf(desc, sizeof(desc), "virtual machine %u port %u", cid, port);

	return transport_addr_new(tp, &a, desc, timeout_ms);
}
