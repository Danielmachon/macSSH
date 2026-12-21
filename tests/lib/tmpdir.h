/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_TESTS_TMPDIR_H
#define MACSSH_TESTS_TMPDIR_H

#include <stddef.h>

/* Room for the name of a test's directory, with its NUL. */
#define TEST_DIR_MAX	256

/*
 * Make a new directory for the test's files, under $TMPDIR if that is
 * set and absolute, else /tmp, named after @name, into @dir of @size
 * bytes. It is removed with all it holds when the test returns from
 * main() or calls exit(), but not when a child it forked does, nor
 * when it is killed by a signal. Exits if it cannot be made.
 */
void test_tmpdir(char *dir, size_t size, const char *name);

#endif
