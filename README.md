# macSSH

A small, strictly post-quantum SSH client in C.

macSSH connects only if both the key exchange (mlkem768x25519-sha256)
and the server's host key (ssh-mldsa44-ed25519) are post-quantum. Other
servers are refused, with a message saying what they lack. In practice
that means OpenSSH 10.6 or newer with an ML-DSA host key.

This is macSSH 0.1.1. `CHANGELOG.md` lists what each release changed, and
the manual page, `man doc/macssh.1`, has every option and keyword.

## Features

### Protocol and cryptography

- Key exchange with mlkem768x25519-sha256 (RFC 10042), and nothing else
- Host keys and login keys of type ssh-mldsa44-ed25519, and no other
- Ciphers aes256-gcm@openssh.com and chacha20-poly1305@openssh.com
- Strict key exchange, required, against the Terrapin attack
- Key renewal, started by either side
- Cryptography from OpenSSL 3.5, self-tested before it connects

### Host keys

- `~/.ssh/known_hosts` and the system-wide files, shared with OpenSSH
- New hosts are asked about; changed and revoked keys are refused
- Host key rotation: after login, a known server's new keys are learnt
  and its old ones removed
- `--probe` prints a host's known_hosts line, writing nothing

### Login

- Public-key login, with keys from ssh-agent or from files without a
  passphrase

### Sessions

- Remote commands, with their exit status
- Interactive shells on a pseudo-terminal
- Variables sent to the server, with SendEnv
- Keepalives, with ServerAliveInterval
- git: clone, fetch and push

### Connections and configuration

- IPv4 and IPv6, trying each address of a host in turn
- ProxyCommand
- A configuration file in `ssh_config` syntax, with Host blocks
- `-G` prints the configuration for a host, without connecting
- One line on stderr for each connection says what protected it

### Not yet

- Password and keyboard-interactive login
- Key files with a passphrase, and OpenSSH certificates
- Port, agent and X11 forwarding, and jump hosts (`-J`)
- sftp and scp, and connection sharing
- Escape sequences (`~.`) and `ssh://` addresses

Classical algorithms, such as Ed25519, ECDSA, RSA and curve25519 alone,
are left out on purpose.

## Servers

Tested with 0.1 on 21 December 2026:

- Reached: Codeberg, Hugging Face, the AUR and GitLab
- Refused: GitHub and Dropbear 2026.95, which have no ML-DSA host key,
  and OpenSSH before 10.6

## Building

You need a C compiler, make and OpenSSL 3.5 or newer with its headers.

    make
    make check

The program is `build/macssh`; put it in your PATH.

More tests, for work on macSSH itself:

- `make SAN=1 check`: with AddressSanitizer and UBSan
- `make interop`: against OpenSSH and Dropbear, built from their sources
- `make fuzz`: the parsers, with libFuzzer
- `make ct`: no secret decides a branch or a memory access in macSSH's
  own code
- `make cross TRIPLET=s390x-linux-gnu`: on another architecture, in QEMU

`doc/design.md` has the design and the rules for contributions.

## Use

    macssh [-GqtTv] [-F file] [-l user] [-o option] [-p port] [--probe]
           [user@]host [command]

- Without a command you get a shell.
- You log in with a key made by `ssh-keygen -t mldsa44-ed25519` (OpenSSH
  10.6 or newer), from ssh-agent or `~/.ssh/id_mldsa44_ed25519`. A key
  with a passphrase goes through ssh-agent (`ssh-add`).
- The configuration is `~/.config/macssh/config`, not `~/.ssh/config`.
- For git, set `GIT_SSH_COMMAND=macssh`.
- The exit status is the command's, 1 if the server is refused, and 255
  for other errors.

## Licence

GPL-3.0-or-later; see `COPYING`.
