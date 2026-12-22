#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Lines over 80 columns, tabs at 8. usage: cols.py FILE...; exit 1 if any."""

import sys

LIMIT = 80


def main():
    n = 0
    for path in sys.argv[1:]:
        with open(path, errors='replace') as f:
            for i, line in enumerate(f, 1):
                w = len(line.rstrip('\n').expandtabs(8))
                if w > LIMIT:
                    print('%s:%d: %d columns' % (path, i, w))
                    n += 1
    print('%d lines over %d columns' % (n, LIMIT))

    return 1 if n else 0


if __name__ == '__main__':
    sys.exit(main())
