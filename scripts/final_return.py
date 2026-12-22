#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Functions whose final return has no blank line before it, unless the
# return is the whole body. usage: final_return.py FILE...; exit 1 if any.
import sys
bad = 0
for path in sys.argv[1:]:
    lines = open(path).read().split('\n')
    for i, l in enumerate(lines):
        if l != '}':
            continue
        j = i - 1
        while j >= 0 and lines[j] not in ('{', '}'):
            j -= 1
        if j < 0 or lines[j] != '{':
            continue
        k = i - 1
        while k > j and lines[k].strip() == '':
            k -= 1
        s = k
        while s > j and not lines[s].startswith('\treturn'):
            if lines[s].startswith('\t') and not lines[s].startswith('\t\t') \
               and s != k:
                break
            s -= 1
        if s <= j or not lines[s].startswith('\treturn'):
            continue
        if s - 1 == j:
            continue
        if lines[s - 1].strip() != '':
            print(f'{path}:{s + 1}: no blank line before the final return')
            bad += 1
print(f'{bad} functions without a blank line before the final return')
sys.exit(1 if bad else 0)
