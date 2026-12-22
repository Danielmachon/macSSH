// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A configuration file, for a host, then filled in as for a connection.
 * The first byte picks the host: one of a few, or the first line of
 * the input, which is also given as an -o option first.
 *
 * An Include of a name with SELF in it reads the input again; no other
 * finds a file. A Match exec runs nothing. Some names are in the DNS,
 * which is not asked; the input is read again if it wants to be.
 *
 * Nothing may crash or leak; a mistake must say where it is; what is
 * filled in must be complete and within its limits, and -G prints it
 * starting with the host.
 */

#define _GNU_SOURCE	/* memfd_create(), RTLD_NEXT */

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <glob.h>
#include <netdb.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "util/mem.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static const char *const hosts[] = {
	"h", "example.org", "10.0.0.1", "a.b.c",
};

/* The input less its first byte, for Include. */
static const char *self;
static size_t self_len;

/* Instead of the C library's, so that no file is read but the input. */
int glob(const char *pattern, int flags, int (*err)(const char *, int),
	 glob_t *files)
{
	static char name[32], *names[] = { name, NULL };
	static int fd = -1;

	memset(files, 0, sizeof(*files));

	if (!strstr(pattern, "SELF"))
		return GLOB_NOMATCH;

	if (fd < 0) {
		fd = memfd_create("self", MFD_CLOEXEC);
		assert(fd >= 0 && !fchmod(fd, 0600));
		snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
	}

	assert(!ftruncate(fd, 0));
	assert(pwrite(fd, self, self_len, 0) == (ssize_t)self_len);
	files->gl_pathc = 1;
	files->gl_pathv = names;

	return 0;
}

void globfree(glob_t *files)
{
}

/* The same: the input is no command to run. */
int posix_spawn(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *fa,
		const posix_spawnattr_t *attr, char *const argv[],
		char *const envp[])
{
	int err = ENOENT;

	return err;
}

/* The same: a name with an x is there, as an alias of what follows it. */
int getaddrinfo(const char *name, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	struct addrinfo numeric = { .ai_flags = AI_NUMERICHOST };
	typeof(getaddrinfo) *next;
	const char *alias;
	int err;

	next = (typeof(next))dlsym(RTLD_NEXT, "getaddrinfo");

	if (hints->ai_flags & AI_NUMERICHOST)
		return next(name, service, hints, res);

	alias = strchr(name, 'x');
	if (!alias)
		return EAI_NONAME;

	err = next("192.0.2.1", NULL, &numeric, res);
	if (!err)
		(*res)->ai_canonname = strdup(alias + 1);

	return err;
}

/* Should ours not be the one called, there is no shell to run it. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	return setenv("SHELL", "/dev/null", 1);
}

static void check_filled(const struct config *c)
{
	assert(c->host_name && c->user);
	assert(c->port >= 1 && c->port <= CONFIG_PORT_MAX);
	assert(c->connect_timeout >= CONFIG_UNSET &&
	       c->connect_timeout <= CONFIG_TIMEOUT_MAX);
	assert(c->strict == CONFIG_STRICT_ASK ||
	       c->strict == CONFIG_STRICT_YES ||
	       c->strict == CONFIG_STRICT_ACCEPT_NEW);
	assert(c->hash_known_hosts == 0 || c->hash_known_hosts == 1);
	assert(c->update_host_keys == 0 || c->update_host_keys == 1);
	assert(c->log_level >= 0);
	assert(c->user_known_hosts.n <= CONFIG_FILES_MAX);
	assert(c->global_known_hosts.n <= CONFIG_FILES_MAX);

	for (size_t i = 0; i < c->user_known_hosts.n; i++)
		assert(c->user_known_hosts.path[i]);

	for (size_t i = 0; i < c->global_known_hosts.n; i++)
		assert(c->global_known_hosts.path[i]);

	assert(c->identities.n >= 1 && c->identities.n <= CONFIG_LIST_MAX);
	assert(c->send_env.n <= CONFIG_LIST_MAX);
	assert(c->canonical_domains.n <= CONFIG_LIST_MAX);
	assert(c->permitted_cnames.n <= CONFIG_LIST_MAX);
	assert(c->identity_agent_set);
	assert(c->request_tty >= CONFIG_TTY_AUTO &&
	       c->request_tty <= CONFIG_TTY_FORCE);
	assert(c->alive_interval >= 0 && c->alive_count_max >= 0);
}

/* -G's output, which must begin with the host. */
static void check_dumped(const struct config *c, const char *host)
{
	size_t n = strlen("host ");
	static char out[1 << 16];
	FILE *f;

	f = fmemopen(out, sizeof(out), "w");

	check_filled(c);
	assert(f);

	/* A full buffer is a failed write. */
	if (!config_dump(c, f))
		assert(!strncmp(out, "host ", n) &&
		       !strncmp(out + n, host, strlen(host)));

	fclose(f);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *text, *first = NULL;
	const char *host;
	struct config c;
	bool again;
	int err;

	if (!size)
		return 0;

	/* A copy of the exact size, so that ASan sees any overread. */
	text = malloc(size - 1 ? size - 1 : 1);
	assert(text);
	memcpy(text, data + 1, size - 1);
	self = text;
	self_len = size - 1;
	config_init(&c);

	if (data[0] < ARRAY_SIZE(hosts)) {
		host = hosts[data[0]];
	} else {
		const char *nl = memchr(text, '\n', size - 1);
		size_t n;

		n = nl ? (size_t)(nl - text) : size - 1;

		first = strndup(text, n);
		assert(first);
		host = first;
	}

	err = config_target(&c, host, NULL, "/home/u", "u");

	if (!err && first)
		err = config_option(&c, first);

	if (!err)
		err = config_parse(&c, text, size - 1, "fuzz");

	if (!err)
		err = config_again(&c, &again);

	if (!err && again)
		err = config_parse(&c, text, size - 1, "fuzz");

	if (!err)
		err = config_finish(&c);

	if (err == -EINVAL)
		assert(c.err[0]);
	else if (!err)
		check_dumped(&c, host);
	else
		assert(err == -ENOMEM);

	config_free(&c);
	free(first);
	free(text);

	return 0;
}
