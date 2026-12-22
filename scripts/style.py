#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Function style, as in the kernel's sparx5 and lan969x drivers:

1. Local declarations in reverse Christmas tree order: longest line first.
   An initializer that must run in a set order, or that uses another
   variable of the block, is moved out of the declaration into an
   assignment after the declarations, as the kernel code does.
2. Blank lines between logical blocks:
   - after every if, for, while, do, switch and bare { } block;
   - before every if, for, while, do and switch, unless the statement just
     before computes what its condition tests (err = f(); if (err));
   - before every goto label, and before a comment that opens a block.
   A case label or a break never gets one.

usage: style.py [--fix] FILE...  (default: check; exit 1 if anything is off)

Needs libclang and its Python bindings: Debian's python3-clang-19, or
a copy of them in tests/ext/build/tools/pyclang (MACSSH_TOOLS names
another tools directory).
"""

import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.environ.get('MACSSH_TOOLS', HERE + '/tests/ext/build/tools')
try:
    import clang.cindex as ci
except ImportError:
    sys.path.insert(0, TOOLS + '/pyclang')
    import clang.cindex as ci  # noqa: E402

LIBCLANG = sorted(glob.glob('/usr/lib/*/libclang-[0-9]*.so.1') +
                  glob.glob('/usr/lib/llvm-*/lib/libclang-[0-9]*.so.1'))
if LIBCLANG:
    ci.Config.set_library_file(LIBCLANG[-1])
K = ci.CursorKind

COMPOUND_KW = ('if', 'for', 'while', 'do', 'switch')
JUMPS = ('return', 'goto', 'break', 'continue')
ASSIGN_OPS = ('=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=',
              '>>=')
PURE_CALLS = ('strlen', 'strnlen')


TOKEN = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|[A-Za-z_]\w*|"
                   r"\d[\w.]*|->|\+\+|--|<<=|>>=|[-+*/%&|^!=<>]=|&&|\|\||"
                   r"<<|>>|\S")
SOURCES = {}


def toks(c):
    t = [t.spelling for t in c.get_tokens()]
    if t or c.extent.start.file is None:
        return t
    # libclang gives no tokens for some declarations: read the source.
    name = c.extent.start.file.name
    if name not in SOURCES:
        with open(name) as f:
            SOURCES[name] = f.read().split('\n')
    lines = SOURCES[name][c.extent.start.line - 1:c.extent.end.line]
    if not lines:
        return []
    lines[-1] = lines[-1][:c.extent.end.column - 1]
    lines[0] = lines[0][c.extent.start.column - 1:]
    return TOKEN.findall('\n'.join(lines))


def kind_of(c):
    if c.kind in (K.CASE_STMT, K.DEFAULT_STMT):
        return 'case'
    if c.kind == K.LABEL_STMT:
        return 'label'
    t = toks(c)
    first = t[0] if t else ''
    if first in COMPOUND_KW:
        return first
    if first == '{':
        return 'block'
    if first in JUMPS:
        return first
    if c.kind == K.DECL_STMT:
        return 'decl'
    return 'simple'


def effective(c):
    """The statement under any case or goto labels."""
    while c.kind in (K.CASE_STMT, K.DEFAULT_STMT, K.LABEL_STMT):
        kids = list(c.get_children())
        if not kids:
            break
        c = kids[-1]
    return c


def paren_group(t, i):
    """Tokens inside the parentheses that open at t[i]."""
    depth = 0
    for j in range(i, len(t)):
        if t[j] == '(':
            depth += 1
        elif t[j] == ')':
            depth -= 1
            if depth == 0:
                return t[i + 1:j]
    return t[i + 1:]


def condition(c):
    t = toks(c)
    if not t:
        return []
    if t[0] == 'do':
        for j in range(len(t) - 1, -1, -1):
            if t[j] == 'while':
                return paren_group(t, j + 1)
        return []
    if len(t) > 1 and t[1] == '(':
        return paren_group(t, 1)
    return []


def contains(seq, sub):
    n = len(sub)
    return n and any(seq[i:i + n] == sub for i in range(len(seq) - n + 1))


def written(c):
    """Token sequences a simple statement writes or hands out by address."""
    out = []
    if c.kind == K.DECL_STMT:
        for v in c.get_children():
            if v.kind == K.VAR_DECL:
                out.append([v.spelling])
        return out
    t = toks(c)
    depth = 0
    for i, s in enumerate(t):
        if s in '([':
            depth += 1
        elif s in ')]':
            depth -= 1
        elif depth == 0 and s in ASSIGN_OPS:
            lhs = t[:i]
            while lhs and lhs[0] in ('*', '('):
                lhs = lhs[1:]
            out.append(lhs)
            break
    if t and t[-1] == ';':
        t = t[:-1]
    if len(t) >= 2 and t[-1] in ('++', '--'):
        out.append(t[:-1])
    if len(t) >= 2 and t[0] in ('++', '--'):
        out.append(t[1:])
    for i, s in enumerate(t):
        if s == '&' and i > 0 and t[i - 1] in ('(', ','):
            j = i + 1
            arg = []
            depth = 0
            while j < len(t):
                if t[j] in '([':
                    depth += 1
                elif t[j] in ')]':
                    if depth == 0:
                        break
                    depth -= 1
                elif t[j] == ',' and depth == 0:
                    break
                arg.append(t[j])
                j += 1
            out.append(arg)
    return [w for w in out if w]


def feeds(a, b):
    cond = condition(b)
    for w in written(a):
        if contains(cond, w):
            return True
        if len(w) == 1 and w[0] in cond:
            return True

    return False


def impure(c):
    for d in c.walk_preorder():
        if d.kind == K.CALL_EXPR and d.spelling not in PURE_CALLS:
            return True
        if d.kind in (K.UNARY_OPERATOR, K.BINARY_OPERATOR,
                      K.COMPOUND_ASSIGNMENT_OPERATOR):
            t = toks(d)
            if any(s in ('++', '--') for s in t):
                return True
            if d.kind == K.COMPOUND_ASSIGNMENT_OPERATOR:
                return True
            if d.kind == K.BINARY_OPERATOR and '=' in t:
                return True

    return False


def reads_memory(d):
    if d.kind in (K.MEMBER_REF_EXPR, K.ARRAY_SUBSCRIPT_EXPR):
        return True
    if d.kind == K.UNARY_OPERATOR:
        t = toks(d)
        return bool(t) and t[0] == '*'
    return False


class Unit:
    def __init__(self, c, lines):
        self.c = c
        self.start = c.extent.start.line
        self.end = c.extent.end.line
        self.text = lines[self.start - 1:self.end]
        self.vars = [v for v in c.get_children() if v.kind == K.VAR_DECL]
        t = toks(c)
        self.has_init = '=' in t
        self.impure = self.has_init and impure(c)
        # Reads no memory a call could change: constants, and variables
        # and parameters by value. Free to move past any call.
        self.constant = self.has_init and not self.impure and not any(
            reads_memory(d) for d in c.walk_preorder())
        self.split = None  # (decl line, [assignment lines])

    def key(self):
        line = self.split[0] if self.split else self.text[0]
        return len(line.strip())

    def lines(self):
        return [self.split[0]] if self.split else self.text

    def refs(self, others):
        names = set()
        for d in self.c.walk_preorder():
            if d.kind == K.DECL_REF_EXPR and d.referenced is not None:
                names.add(d.referenced.hash)
        return [o for o in others if o is not self and
                any(v.hash in names for v in o.vars)]

    def try_split(self, units):
        """Move every initializer but plain constants out of the line:
        'T a = f(), b = 0;' becomes 'T a, b = 0;' and 'a = f();'."""
        if self.split or len(self.text) != 1:
            return False
        line = self.text[0]
        code = line.rstrip()
        if not code.endswith(';') or '/*' in code or '//' in code:
            return False
        t = toks(self.c)
        if not t or t[0] in ('static', 'register', 'extern'):
            return False
        indent = line[:len(line) - len(line.lstrip())]
        parts = top_split(code.strip()[:-1], ',')
        if parts is None:
            return False
        block = set(v.hash for u in units for v in u.vars)
        by_name = {v.spelling: v for v in self.vars}
        keep, moved = [], []
        for i, part in enumerate(parts):
            eq = top_split(part, '=')
            if eq is None or len(eq) > 2:
                return False
            if len(eq) == 1:
                keep.append(part)
                continue
            left, init = eq[0].rstrip(), eq[1].strip()
            name = IDENT.findall(left)[-1] if IDENT.findall(left) else ''
            v = by_name.get(name)
            if v is None or init.startswith('{') or '[' in left:
                return False
            if strictly_constant(v, block):
                keep.append(part)
                continue
            words = IDENT.findall(left)
            if i == 0:
                stars = left[:left.rindex(name)]
                if 'const' in stars[stars.rfind('*') + 1:] if '*' in stars \
                   else 'const' in words:
                    return False
            elif 'const' in words:
                return False
            keep.append(left)
            moved.append(indent + name + ' = ' + init + ';')
        if not moved:
            return False
        self.split = (indent + ','.join(keep) + ';', moved)
        self.impure = False
        self.constant = True
        return True


IDENT = re.compile(r'[A-Za-z_]\w*')


def top_split(text, sep):
    """Split at sep outside brackets and quotes; '=' only alone."""
    out, depth, cur, i, quote = [], 0, '', 0, None
    while i < len(text):
        ch = text[i]
        if quote:
            cur += ch
            if ch == '\\':
                cur += text[i + 1:i + 2]
                i += 1
            elif ch == quote:
                quote = None
        elif ch in '\'"':
            quote = ch
            cur += ch
        elif ch in '([{':
            depth += 1
            cur += ch
        elif ch in ')]}':
            depth -= 1
            cur += ch
        elif ch == sep and depth == 0 and (sep != '=' or (
                text[i + 1:i + 2] != '=' and
                (i == 0 or text[i - 1] not in '=!<>+-*/%&|^'))):
            out.append(cur)
            cur = ''
        else:
            cur += ch
        i += 1
    if depth or quote:
        return None
    out.append(cur)

    return out


def strictly_constant(v, block):
    """An initializer with no call, no memory read, no block variable."""
    for d in v.walk_preorder():
        if d.kind == K.CALL_EXPR or reads_memory(d):
            return False
        if d.kind == K.DECL_REF_EXPR and d.referenced is not None and \
           d.referenced.kind in (K.VAR_DECL, K.PARM_DECL):
            return False
        if d.kind in (K.UNARY_OPERATOR, K.COMPOUND_ASSIGNMENT_OPERATOR):
            if any(s in ('++', '--', '+=', '-=') for s in toks(d)):
                return False

    return True


def must_precede(a, b, units):
    """a comes before b in the source: may b go before it?"""
    if b.split:
        return False
    if a in b.refs(units):
        return True
    if a.constant or b.constant:
        return False
    if a.has_init and not a.split and b.has_init and (a.impure or b.impure):
        return True
    return False


def plan_decls(units):
    """Sort each group by key; split inits until the order is safe."""
    while True:
        order = []
        for g in sorted(set(u.group for u in units)):
            grp = [u for u in units if u.group == g]
            order += sorted(grp, key=lambda u: -u.key())
        pos = {id(u): i for i, u in enumerate(order)}
        bad = None
        for i, a in enumerate(units):
            for b in units[i + 1:]:
                if pos[id(b)] < pos[id(a)] and must_precede(a, b, units):
                    bad = b
                    break
            if bad:
                break
        if not bad:
            return order
        saved = [u.split for u in units]
        if not split_closure(bad, units):
            for u, sp in zip(units, saved):
                u.split = sp
            return constrained(units)


def constrained(units):
    """Longest first, as far as what must come first allows."""
    order = []
    for g in sorted(set(u.group for u in units)):
        left = [u for u in units if u.group == g]
        while left:
            free = [b for b in left
                    if not any(must_precede(a, b, units) for a in left
                               if units.index(a) < units.index(b))]
            pick = max(free, key=lambda u: u.key())
            order.append(pick)
            left.remove(pick)

    return order


def split_closure(b, units):
    todo = [b]
    while todo:
        u = todo.pop()
        if u.split:
            continue
        was_impure = u.impure
        if not u.try_split(units):
            return False
        i = units.index(u)
        for c in units[i + 1:]:
            if c.split or not c.has_init:
                continue
            if u in c.refs(units):
                todo.append(c)
            elif not c.constant and (c.impure or was_impure):
                todo.append(c)

    return True


def repo_root(path):
    """The top of the macSSH tree a file belongs to."""
    d = os.path.dirname(os.path.abspath(path))
    while d != '/':
        if os.path.isdir(d + '/include') and os.path.isdir(d + '/src') and \
           os.path.isfile(d + '/Makefile'):
            return d
        d = os.path.dirname(d)
    sys.exit('%s: not in a macSSH tree' % path)


class File:
    def __init__(self, path):
        self.path = path
        with open(path) as f:
            self.lines = f.read().split('\n')
        # The headers of the tree the file is in, which may be a copy.
        args = ['-std=gnu11', '-I' + repo_root(path) + '/include',
                '-I' + TOOLS + '/valgrind-root/usr/include',
                '-DMACSSH_VERSION="0"']
        if path.endswith('.h'):
            args = ['-x', 'c', '-include', 'stdbool.h', '-include',
                    'stdint.h', '-include', 'stddef.h'] + args
        tu = ci.Index.create().parse(path, args=args)
        self.errors = [d for d in tu.diagnostics if d.severity >= 3]
        self.tu = tu
        self.blank_after = {}
        self.decl_edits = []  # (start, end, new lines, assignments after)
        self.notes = []

    def mine(self, c):
        f = c.location.file
        return f is not None and os.path.samefile(f.name, self.path)

    def walk(self):
        for c in self.tu.cursor.walk_preorder():
            if c.kind == K.COMPOUND_STMT and self.mine(c):
                t = list(c.get_tokens())
                if t and t[0].spelling == '{' and \
                   t[0].location.line == c.extent.start.line:
                    self.compound(c)

    def gap(self, a_end, b_start):
        return self.lines[a_end:b_start - 1]

    def compound(self, c):
        kids = list(c.get_children())
        n = 0
        while n < len(kids) and kids[n].kind == K.DECL_STMT and \
                kind_of(kids[n]) == 'decl':
            n += 1
        if n > 1:
            self.decls(kids[:n], kids[n] if n < len(kids) else None)
        for i in range(n, len(kids) - 1):
            self.between(kids[i], kids[i + 1])

    def decls(self, kids, first_stmt):
        units = [Unit(k, self.lines) for k in kids]
        g = 0
        for i, u in enumerate(units):
            if i and (u.start <= units[i - 1].end or
                      any(not ln.strip() or ln.strip().startswith(('/*',
                          '*', '//', '#'))
                          for ln in self.gap(units[i - 1].end, u.start))):
                if u.start <= units[i - 1].end:
                    return
                g += 1
            u.group = g
        order = plan_decls(units)
        if order is None:
            self.notes.append((units[0].start, 'declarations: order by '
                               'hand (an initializer cannot move)'))
            return
        if order == units and not any(u.split for u in units):
            return
        new = []
        for i, u in enumerate(order):
            if i and u.group != order[i - 1].group:
                prev = [x for x in units if x.group == u.group - 1][-1]
                first = [x for x in units if x.group == u.group][0]
                new += self.gap(prev.end, first.start)
            new += u.lines()
        assigns = [a for u in units if u.split for a in u.split[1]]
        self.decl_edits.append((units[0].start, units[-1].end, new,
                                assigns, first_stmt))

    def between(self, a, b):
        a_end = a.extent.end.line
        b_start = b.extent.start.line
        if b_start <= a_end:
            return
        gap = self.gap(a_end, b_start)
        if any(not ln.strip() for ln in gap):
            return
        if any(ln.lstrip().startswith('#') for ln in gap):
            return
        if self.lines[a_end - 1].rstrip().endswith('\\'):
            return
        kb = kind_of(b)
        if kb == 'case' or kind_of(effective(b)) == 'break':
            return
        ea = effective(a)
        ka = kind_of(ea)
        need = False
        why = ''
        if kb == 'label':
            need, why = True, 'before a label'
        elif ka in COMPOUND_KW + ('block',):
            need, why = True, 'after ' + ka
        elif gap:
            need, why = True, 'before a comment'
        elif kb in COMPOUND_KW and not feeds(ea, b):
            need, why = True, 'before ' + kb
        if need:
            self.blank_after.setdefault(a_end, why)

    def check(self):
        out = []
        for line, why in sorted(self.blank_after.items()):
            out.append((line, 'blank line missing after this line (%s)'
                        % why))
        for start, end, new, assigns, _ in self.decl_edits:
            out.append((start, 'declarations not in reverse Christmas '
                        'tree order' + (' (initializer to move out)'
                                        if assigns else '')))
        out += self.notes
        return sorted(out)

    def fix(self):
        lines = self.lines
        edits = []
        for line in self.blank_after:
            edits.append((line, line, None))
        for start, end, new, assigns, first in self.decl_edits:
            edits.append((start, end, (new, assigns, first)))
        for start, end, e in sorted(edits, key=lambda x: -x[0]):
            if e is None:
                lines.insert(start, '')
                continue
            new, assigns, first = e
            after = lines[end:]
            # after[0] is the blank line after the declarations
            if assigns:
                tail = [''] + assigns
                if first is not None and not feeds_names(assigns, first):
                    tail.append('')
                after = tail + after[1:] if after and not after[0].strip() \
                    else tail + after
            lines[start - 1:] = new + after
        with open(self.path, 'w') as f:
            f.write('\n'.join(lines))


def feeds_names(assigns, stmt):
    cond = condition(stmt)
    for a in assigns:
        if a.strip().split(' ')[0] in cond:
            return True

    return False


def main():
    fix = '--fix' in sys.argv
    paths = [p for p in sys.argv[1:] if p != '--fix']
    bad = 0
    for p in paths:
        f = File(p)
        if f.errors:
            print('%s: not parsed, so not checked: %s' % (p, f.errors[0]))
            bad = 1
            continue
        f.walk()
        if fix:
            f.fix()
        else:
            for line, msg in f.check():
                print('%s:%d: %s' % (p, line, msg))
                bad = 1
    return bad


if __name__ == '__main__':
    sys.exit(main())
