// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Forwarding specs read as OpenSSH reads them: generated specs, from
 * pieces that hit each rule of parse_forward(), are given to OpenSSH's
 * ssh -G as -L, -R and -D, and what it prints is compared with what
 * fwdspec_parse() makes of them. Where OpenSSH takes one that macSSH
 * refuses on purpose (fwdspec.h), the reason must be the one expected.
 *
 * usage: interop_fwdspec DIR, the directory tests/ext/openssh.sh built in.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../unit/test.h"
#include "client/fwdspec.h"
#include "util/mem.h"

#define OPENSSH		"openssh-10.6p2"
#define PATH_SIZE	4352
#define OUT_SIZE	65536
#define SPECS		1500
#define PIECES_MAX	6
/* In a hundred: how often pieces are joined by a colon. */
#define COLON_PCT	70
#define PCT		100

static char ssh_path[PATH_SIZE];

/* Pieces of specs: numbers, names, paths, and what escapes or breaks. */
static const char *const pieces[] = {
	"8080", "80", "0", "1", "65535", "65536", "007", "h", "localhost",
	"*", "", "::1", "[", "]", "[::1]", "[a/b]", "/", "/tmp/s", "\\",
	"\\:", "\\/", "\\\\", "a", " ", "+80", "-0", "http", "x y", "a]b",
};

static const struct {
	const char *flag, *line;
	enum fwdspec_kind kind;
} kinds[] = {
	{ "-L", "localforward ", FWDSPEC_LOCAL },
	{ "-R", "remoteforward ", FWDSPEC_REMOTE },
	{ "-D", "dynamicforward ", FWDSPEC_DYNAMIC },
};

/* Refusals of what OpenSSH takes, each with the reason that says so. */
static const char *const deliberate[] = {
	"a Unix socket's path where a host belongs",
	"no host to connect to",
	"a SOCKS forward has no target",
	"a remote SOCKS forward cannot listen on a Unix socket",
	"a backslash at the end",
};

static unsigned long long seed = 1;

static unsigned int next_random(void)
{
	seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;

	return seed >> 33;
}

static void make_spec(char *s, size_t size)
{
	int n = 1 + next_random() % PIECES_MAX;

	s[0] = '\0';

	for (int i = 0; i < n; i++) {
		if (i && next_random() % PCT < COLON_PCT)
			strncat(s, ":", size - strlen(s) - 1);

		strncat(s, pieces[next_random() % ARRAY_SIZE(pieces)],
			size - strlen(s) - 1);
	}
}

/* ssh -G's output for one forward, in @out: false if it refused it. */
static bool openssh(const char *flag, const char *spec, char *out,
		    size_t size)
{
	int fds[2], status;
	size_t len = 0;
	ssize_t n;
	pid_t pid;

	if (pipe(fds))
		return false;

	pid = fork();
	if (!pid) {
		dup2(fds[1], STDOUT_FILENO);
		close(STDERR_FILENO);
		close(fds[0]);
		execl(ssh_path, "ssh", "-F", "/dev/null", "-G", flag, spec,
		      "h", (char *)NULL);
		_exit(EXIT_FAILURE);
	}

	close(fds[1]);

	while (len + 1 < size &&
	       (n = read(fds[0], out + len, size - len - 1)) > 0)
		len += n;

	out[len] = '\0';
	close(fds[0]);

	if (pid < 0 || waitpid(pid, &status, 0) != pid)
		return false;

	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* The line of @out that starts with @prefix, without it. */
static bool find_line(const char *out, const char *prefix, char *line,
		      size_t size)
{
	for (const char *p = out; p && *p; p = strchr(p, '\n'), p += !!p) {
		size_t n = strcspn(p, "\n");

		if (strncmp(p, prefix, strlen(prefix)))
			continue;

		snprintf(line, size, "%.*s", (int)(n - strlen(prefix)),
			 p + strlen(prefix));
		return true;
	}

	return false;
}

static void put_end(char *out, size_t size, const struct fwdspec_end *e)
{
	size_t n = strlen(out);

	if (e->path[0])
		snprintf(out + n, size - n, "%s", e->path);
	else if (!e->has_host)
		snprintf(out + n, size - n, "%u", e->port);
	else
		snprintf(out + n, size - n, "[%s]:%u", e->host, e->port);
}

/* @f as ssh -G prints it; remote SOCKS has OpenSSH's "socks" target. */
static void as_openssh(char *out, size_t size, const struct fwdspec *f)
{
	out[0] = '\0';
	put_end(out, size, &f->listen);

	if (f->kind == FWDSPEC_REMOTE_DYNAMIC)
		strncat(out, " [socks]:0", size - strlen(out) - 1);

	if (fwdspec_dynamic(f->kind))
		return;

	strncat(out, " ", size - strlen(out) - 1);
	put_end(out, size, &f->connect);
}

/* Whether @why is one we mean; OpenSSH's strtonum() takes a sign. */
static bool deliberate_refusal(const char *why, const char *spec)
{
	for (size_t i = 0; i < ARRAY_SIZE(deliberate); i++) {
		if (!strcmp(why, deliberate[i]))
			return true;
	}

	return strstr(why, "port") && strpbrk(spec, "+- ");
}

TEST(as_openssh)
{
	char spec[PATH_SIZE], out[OUT_SIZE], want[OUT_SIZE];
	char got[FWDSPEC_TEXT_SIZE + sizeof(" [socks]:0")];
	int taken = 0, refused = 0, stricter = 0, bad = 0;

	for (int i = 0; i < SPECS; i++) {
		for (size_t k = 0; k < ARRAY_SIZE(kinds); k++) {
			const char *why = NULL, *why2 = NULL;
			struct fwdspec f;
			bool ok, ours;

			make_spec(spec, sizeof(spec));
			ok = openssh(kinds[k].flag, spec, out, sizeof(out)) &&
			     find_line(out, kinds[k].line, want, sizeof(want));
			ours = !fwdspec_parse(&f, spec, kinds[k].kind, &why);

			/* -R is remote SOCKS when it is nothing else. */
			if (!ours && kinds[k].kind == FWDSPEC_REMOTE)
				ours = !fwdspec_parse(&f, spec,
						      FWDSPEC_REMOTE_DYNAMIC,
						      &why2);

			if (ours)
				as_openssh(got, sizeof(got), &f);

			if (ok && ours && !strcmp(got, want)) {
				taken++;
			} else if (!ok && !ours) {
				refused++;
			} else if (ok && !ours &&
				   (deliberate_refusal(why, spec) ||
				    (why2 && deliberate_refusal(why2, spec)))) {
				stricter++;
			} else {
				fprintf(stderr, "%s '%s': OpenSSH %s, macSSH "
					"%s\n", kinds[k].flag, spec,
					ok ? want : "refuses",
					ours ? got : why);
				bad++;
			}
		}
	}

	printf("  forwarding specs: %d taken, %d refused, %d refused only "
	       "by macSSH\n", taken, refused, stricter);
	CHECK(taken > SPECS / 10);
	CHECK(refused > SPECS / 10);
	CHECK_EQ(bad, 0);
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fputs("usage: interop_fwdspec DIR\n", stderr);
		return EXIT_FAILURE;
	}

	snprintf(ssh_path, sizeof(ssh_path), "%s/%s/ssh", argv[1], OPENSSH);
	RUN(as_openssh);

	return test_result();
}
