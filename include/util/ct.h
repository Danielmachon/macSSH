/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_UTIL_CT_H
#define MACSSH_UTIL_CT_H

/*
 * For make ct, which runs the glue under valgrind with its secrets
 * marked undefined: CT_PUBLIC() marks the @n bytes at @p defined again,
 * where they hold what the protocol reveals anyway, such as whether a
 * tag matched or a signature that is about to be sent. It does nothing
 * in any other build.
 */
#ifdef MACSSH_CT
#include <valgrind/memcheck.h>
#define CT_PUBLIC(p, n)	((void)VALGRIND_MAKE_MEM_DEFINED(p, n))
#else
#define CT_PUBLIC(p, n)	((void)(p), (void)(n))
#endif

#endif
