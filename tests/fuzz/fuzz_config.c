// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A configuration file, for a host, then filled in as for a connection.
 * The first byte picks the host: one of a few, or the first line of
 * the input, which is also given as an -o option first.
 *
 * An Include of a name with MORE in it reads what follows the first
 * FILE_END of the input, which may hold another; one with SHUT is in a
 * directory that cannot be listed; no other finds a file. A Match exec
 * runs nothing.
 *
 * Nothing may crash or leak; a mistake must say where it is; what is
 * filled in must be complete and within its limits, and -G prints it
 * starting with the host.
 */

#define _GNU_SOURCE	/* memfd_create() */

#include <assert.h>
#include <errno.h>
#include <glob.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "client/config.h"
#include "util/mem.h"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Where a shell has its command: after its name and -c. */
#define COMMAND_ARG	2

static const char *const hosts[] = {
	"h", "example.org", "10.0.0.1", "a.b.c",
};

/* What ends the file itself; the rest of the input is for Include. */
#define FILE_END	'\f'

static const void *more;
static size_t more_len;

/* Instead of the C library's, so that no file is read but the input. */
int glob(const char *pattern, int flags, int (*err)(const char *, int),
	 glob_t *files)
{
	static char name[32], *names[] = { name, NULL };
	static int fd = -1;

	memset(files, 0, sizeof(*files));

	if (strstr(pattern, "SHUT"))
		return GLOB_ABORTED;

	if (!strstr(pattern, "MORE"))
		return GLOB_NOMATCH;

	if (fd < 0) {
		fd = memfd_create("more", MFD_CLOEXEC);
		assert(fd >= 0 && !fchmod(fd, 0600));
		snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
	}

	assert(!ftruncate(fd, 0));
	assert(pwrite(fd, more, more_len, 0) == (ssize_t)more_len);
	files->gl_pathc = 1;
	files->gl_pathv = names;

	return 0;
}

void globfree(glob_t *files)
{
}

/* How the command "ended" that posix_spawn() was last given. */
static int ended;

/*
 * The same: the input is no command to run. Its length says what comes of
 * it: it cannot be run, ends with status 0 or 1, or by a signal.
 */
int posix_spawn(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *fa,
		const posix_spawnattr_t *attr, char *const argv[],
		char *const envp[])
{
	static const int ends[] = { 0, W_EXITCODE(1, 0), SIGKILL };
	int err = ENOENT;
	size_t n;

	n = strlen(argv[COMMAND_ARG]) % (ARRAY_SIZE(ends) + 1);
	if (n < ARRAY_SIZE(ends)) {
		ended = ends[n];
		*pid = getpid();
		err = 0;
	}

	return err;
}

pid_t waitpid(pid_t pid, int *status, int options)
{
	*status = ended;

	return pid;
}

/* Should ours not be the one called, there is no shell to run it. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	/* Looked for, but never run. */
	return setenv("SHELL", "/bin/sh", 1);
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
	assert(c->identity_agent || c->identity_agent_set);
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
	const uint8_t *end;
	const char *host;
	struct config c;
	size_t len;
	int err;

	if (!size)
		return 0;

	end = memchr(data + 1, FILE_END, size - 1);
	len = (end ? end : data + size) - (data + 1);
	more = end ? end + 1 : data;
	more_len = end ? data + size - (end + 1) : 0;

	/* A copy of the exact size, so that ASan sees any overread. */
	text = malloc(len ? len : 1);
	assert(text);
	memcpy(text, data + 1, len);
	config_init(&c);

	if (data[0] < ARRAY_SIZE(hosts)) {
		host = hosts[data[0]];
	} else {
		const char *nl = memchr(text, '\n', len);
		size_t n;

		n = nl ? (size_t)(nl - text) : len;

		first = strndup(text, n);
		assert(first);
		host = first;
	}

	err = config_target(&c, host, NULL, "/home/u", "u");

	if (!err && first)
		err = config_option(&c, first);

	if (!err)
		err = config_parse(&c, text, len, "fuzz");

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
