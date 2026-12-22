# macSSH design

macSSH is a small, strictly post-quantum SSH client. It refuses any
connection that is not protected by post-quantum key exchange and a
post-quantum host key, and it says plainly what protected each
connection. A server may follow after 0.1.

## Algorithms

Only these are offered or accepted. There is no fallback and no option
to weaken them.

| Purpose | Algorithm | Specification |
|---|---|---|
| Key exchange | mlkem768x25519-sha256 | RFC 10042 |
| Host and user keys | ssh-mldsa44-ed25519 | draft-ietf-sshm-composite-sigs |
| Encryption | aes256-gcm@openssh.com | RFC 5647, OpenSSH PROTOCOL |
| Encryption | chacha20-poly1305@openssh.com | draft-ietf-sshm-chacha20-poly1305 |
| Compression | none | RFC 4253 |

Strict key exchange (draft-ietf-sshm-strict-kex) is required, under
both its draft and its OpenSSH names. Both ciphers are AEAD, so no
MAC is used; the MAC lists name hmac-sha2-256-etm@openssh.com and
hmac-sha2-256 only because RFC 4253 section 7.1 wants a name in each
list, as OpenSSH sends its MACs whatever the cipher. A server that
lacks any of these is refused with a message saying what it lacks.

## Security rules

- Data from the network is read only through the bounds-checked
  reader in `util/buf.h`.
- Any protocol or crypto error ends the connection. Messages that are
  not expected in the current state are errors.
- Secrets are wiped after use and compared in constant time.
- Randomness comes only from the kernel, through OpenSSL.
- OpenSSL runs in a library context of our own with only its default
  provider, and reads no configuration file, so the system setup
  cannot change which implementations are used.
- Key exchange and host key rules have no exceptions, per host or
  global.

## Modules

| Directory | Contents | May use |
|---|---|---|
| `src/util` | Wire buffers, logging, memory helpers | libc |
| `src/crypto` | Our crypto API and its OpenSSL backend | util, OpenSSL |
| `src/core` | SSH protocol: packets, key exchange, login, channels | util, crypto API |
| `src/transport` | Memory, TCP, descriptor and command transports | util, libc |
| `src/client` | The macssh program: config, known_hosts, terminal | all of the above |

`core` does no I/O and never calls OpenSSL. It takes received bytes
and produces bytes to send; the client moves them through a transport.
Shared headers are in `include/`, one directory per module.

## Transports

A transport is a reliable, ordered, two-way byte stream behind
`struct transport_ops`: connect, read, write, close, and pollfds,
timeout and process for the event loop. Calls never block, and reads
and writes may be partial. The one call that waits is
`transport_poll()`, the event loop's poll, over the transport and any
number of other descriptors; `transport_wait()` is the same for a
few. The one exception is name
resolution, which happens once, when a TCP transport starts
connecting; it then tries each address in turn. SSH encryption and
host key checks stay on whatever the transport is. 0.1 has memory,
TCP, descriptor and command transports; MPTCP and QUIC may follow. The
proxy transport (`transport/proxy.h`) wraps another, to a SOCKS or HTTP
proxy, and is connecting until the proxy says that the host is there.
It takes no byte more than the proxy's answer, so once it is open there
is nothing between the two.

One more transport is the client's (`client/tunnel.h`), as it drives a
channel: a connection to a host that another connection's server can
reach runs over a direct-tcpip channel of that one. Waiting for it
serves the outer connection. Each has its own key exchange, host key
check and login, so each is as protected as if it were direct.
Jump hosts (`client/jump.h`) are such connections in one process, where
OpenSSH runs an `ssh -W` for each: no command line is put together, so
no name can add to one, and the whole way is known, and checked for
circles, before anything is connected.

## Channels and the event loop

A connection has a table of channels (`core/channel.h`): ours, opened
with any channel type, and the server's, taken only for the kinds a
part of the client has asked for; others are refused at once. Our
own channel messages wait in the table while keys are renewed. Once
logged in, one event loop (`client/loop.h`) serves the connection:
it gives each message to the owner of its channel or the handler of
its global request, lets each part of the client do what needs no
wait, and polls the connection and every part's descriptors in one
`transport_poll()`. A pump (`client/pump.h`) moves the data between a
channel and local descriptors, such as the session's stdin, stdout
and stderr.

A question to the person at the terminal (`client/prompt.h`) belongs
to a connection and stops nothing: it is written, and its answer read,
as the poll that waits for the connection allows. The key exchange
stands still meanwhile, if the question is about the host key. The
terminal is the question's until it is answered (`client/tty.h`): a
session on it leaves raw mode and neither reads nor writes there, and
if we are stopped (^Z) the shell gets it as it was, and the question
is asked anew once we go on.

## Conventions

- Linux kernel coding style, C11 with GNU extensions.
- One `SPDX-License-Identifier: GPL-3.0-or-later` line per file.
- Functions return 0 or a negative errno value, and clean up with
  `goto`. Results are never ignored.
- No global state for sessions: pass `struct session *`.
- Names are prefixed by module, such as `kex_`, `packet_`,
  `transport_`.

## Testing

- `make check`: unit tests and `macssh --selftest`, also run with
  `make SAN=1 check`.
- `make fuzz`: libFuzzer harnesses for every parser.
- Interop tests against OpenSSH and Dropbear built from pinned sources
  under `tests/ext/`.
- A misbehaving test server in `tests/peer/` that sends wrong, early
  or malformed messages.
- Self-tests built into macssh: at every start it checks the OpenSSL
  version, runs known-answer tests for each algorithm, checks that
  forged packets and signatures are refused, runs pairwise tests with
  fresh keys and checks randomness, and refuses to start if one fails.
  They take about 2.5 ms. `macssh --selftest` runs them and prints
  each result with its time.

## Commits

Kernel style: one logical change per commit, and every commit builds
and passes `make check`. The subject is `area: summary`, where the
area is usually the module. The body is brief: why the change is
needed, and how it was tested when that is not obvious. No trailers.
