#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Magic values: literals other than 0 and 1 in code, and #define and
enum lines after the first function.

usage: magic.py FILE...               list every finding, exit 0
       magic.py --since REV FILE...   only those not in REV's version of
                                      the same file; exit 1 if any

Rough: comments, strings and character literals are blanked first. The
sizes of test vectors and tables are reported too, so the full list is
read by hand; --since is what CI fails on.
"""

import collections
import re
import subprocess
import sys

NUM = re.compile(r'(?<![\w.])(0[xX][0-9a-fA-F]+|\d+)[uUlL]*(?![\w.])')


def blank(m):
    return re.sub(r'[^\n]', ' ', m.group(0))


def scan(src):
    """(line, message) for every finding in the text of one file."""
    s = re.sub(r'/\*.*?\*/', blank, src, flags=re.S)
    s = re.sub(r'//[^\n]*', blank, s)
    s = re.sub(r'"(\\.|[^"\\\n])*"', '""', s)
    s = re.sub(r"'(\\.|[^'\\\n])+'", "''", s)
    lines = s.split('\n')
    out = []
    seen_func = False
    depth = 0
    for no, line in enumerate(lines, 1):
        t = line.strip()
        if t.startswith('#'):
            if seen_func and re.match(r'#\s*define\b', t) and depth == 0:
                out.append((no, 'define after the first function'))
            continue
        # A definition, not a function that returns an enum.
        if depth == 0 and re.match(r'enum(\s+\w+)?\s*(\{|$)', t) and \
           seen_func:
            out.append((no, 'enum after the first function'))
        opens = line.count('{')
        closes = line.count('}')
        prev = lines[no - 2] if no > 1 else ''
        if depth == 0 and opens and re.search(r'\)\s*$', prev):
            seen_func = True
        if depth > 0 or opens:
            for m in NUM.finditer(line):
                v = m.group(1)
                if v in ('0', '1'):
                    continue
                out.append((no, '%s: %s' % (v, t[:70])))
        depth += opens - closes

    return out


def main():
    args = sys.argv[1:]
    since = None
    if args[:1] == ['--since']:
        since = args[1]
        args = args[2:]
    total = 0
    for path in args:
        with open(path) as f:
            found = scan(f.read())
        if since:
            r = subprocess.run(['git', 'show', '%s:%s' % (since, path)],
                               capture_output=True, text=True)
            old = collections.Counter(
                msg for _, msg in scan(r.stdout if r.returncode == 0
                                       else ''))
            new = []
            for no, msg in found:
                if old[msg]:
                    old[msg] -= 1
                else:
                    new.append((no, msg))
            found = new
        for no, msg in found:
            print('%s:%d: %s' % (path, no, msg))
        total += len(found)
    if since:
        print('%d new findings since %s' % (total, since))
        return 1 if total else 0
    print('%d findings' % total)

    return 0


if __name__ == '__main__':
    sys.exit(main())
