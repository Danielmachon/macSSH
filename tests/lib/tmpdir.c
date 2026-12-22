// SPDX-License-Identifier: GPL-3.0-or-later

#define _XOPEN_SOURCE 700	/* nftw */

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

#include "tmpdir.h"

/* Descriptors nftw() may keep open. */
#define NFTW_FDS	16
#define DEFAULT_BASE	"/tmp"

static char made[TEST_DIR_MAX];
static pid_t owner;

static int remove_one(const char *path, const struct stat *st, int flag,
		      struct FTW *ftw)
{
	if (remove(path))
		perror(path);

	return 0;
}

static void remove_all(void)
{
	/*
	 * A child that exits must not take its parent's files. What cannot
	 * be removed was said by remove_one(); the test is over anyway.
	 */
	if (made[0] && getpid() == owner)
		(void)nftw(made, remove_one, NFTW_FDS, FTW_DEPTH | FTW_PHYS);
}

void test_tmpdir(char *dir, size_t size, const char *name)
{
	const char *base = getenv("TMPDIR");
	int n;

	if (made[0]) {
		fprintf(stderr, "%s: one directory per test\n", name);
		exit(EXIT_FAILURE);
	}

	if (!base || *base != '/')
		base = DEFAULT_BASE;

	n = snprintf(made, sizeof(made), "%s/%s.XXXXXX", base, name);
	if (n < 0 || (size_t)n >= sizeof(made) || (size_t)n >= size ||
	    !mkdtemp(made)) {
		fprintf(stderr, "%s: cannot make a directory under %s\n", name,
			base);
		made[0] = '\0';
		exit(EXIT_FAILURE);
	}

	owner = getpid();

	if (atexit(remove_all)) {
		remove_all();
		exit(EXIT_FAILURE);
	}

	snprintf(dir, size, "%s", made);
}
