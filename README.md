# macSSH

A small, strictly post-quantum SSH client in C.

macSSH connects only when the connection is protected by post-quantum
key exchange (mlkem768x25519-sha256) and the server proves its
identity with a post-quantum host key (ssh-mldsa44-ed25519). Servers
that cannot do both are refused, with a message saying what they lack.
In practice that means OpenSSH 10.6 or newer with an ML-DSA host key.

macSSH is in early development and not ready for use.

## Building

You need a C compiler, make and OpenSSL 3.5 or newer with its headers.

    make
    make check

See `doc/design.md` for the design and the rules for contributions.

## Licence

GPL-3.0-or-later; see `COPYING`.
