// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The criteria of a Match line, as OpenSSH's match_cfg_line() takes them:
 * words that are a name and its value, or both in one as name=value, with
 * a ! in front to turn one round.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#include "client/expand.h"
#include "client/match_line.h"
#include "core/version.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"
#include "util/spawn.h"

#define DIGITS		"0123456789"
#define DECIMAL		10
/* What an IPv4 address is made of; the rest are IPv6. */
#define IPV4_CHARS	DIGITS "."
/* The most digits of a prefix's length. */
#define PREFIX_DIGITS	3
/* The most criteria before "all", as OpenSSH: canonical, for one. */
#define BEFORE_ALL_MAX	1
/*
 * What the command of exec counts of SPAWN_DEPTH_MAX. If it runs macssh
 * with the same configuration, the last one's error is a condition that
 * is false for the one before, which goes on to the next exec: two such
 * lines are 30 runs with four inside each other, and 510 with eight.
 */
#define EXEC_LEVELS	8

struct criterion {
	const char *name;
	/*
	 * *@yes: whether @value is it. Without @run it does not matter, and
	 * only mistakes in @value are looked for: no command may run.
	 * NULL for what macSSH does not have yet.
	 */
	int (*is)(struct config *c, const char *value, bool run, bool *yes);
	bool empty;		/* the value may be, for what is not set */
};

/* An address, and how many bits of it count. */
struct network {
	int family;
	uint8_t addr[sizeof(struct in6_addr)];
	unsigned int bits;
};

static int in_list(const char *list, const char *s, bool fold, bool *yes)
{
	*yes = match_list(list, s, fold) == MATCH_FOUND;

	return 0;
}

/* The host to connect to, by the HostName there is so far. */
static int is_host(struct config *c, const char *value, bool run, bool *yes)
{
	struct tokens t = { 0 };
	int err;

	err = tokens_now(&t, c);
	if (!err)
		err = in_list(value, t.value['h'], true, yes);

	tokens_free(&t);

	return err;
}

static int is_original_host(struct config *c, const char *value, bool run,
			    bool *yes)
{
	return in_list(value, c->host, true, yes);
}

static int is_user(struct config *c, const char *value, bool run, bool *yes)
{
	return in_list(value, c->user ? c->user : c->login, false, yes);
}

static int is_local_user(struct config *c, const char *value, bool run,
			 bool *yes)
{
	return in_list(value, c->login, false, yes);
}

static int is_version(struct config *c, const char *value, bool run,
		      bool *yes)
{
	return in_list(value, VERSION_SOFTWARE, false, yes);
}

/* Of what may not be set, which an empty @list stands for. */
static int in_list_or_unset(const char *list, const char *s, bool *yes)
{
	if (s && *s)
		return in_list(list, s, false, yes);

	*yes = !*list;

	return 0;
}

/* The command of the command line. */
static int is_command(struct config *c, const char *value, bool run, bool *yes)
{
	return in_list_or_unset(value, c->command, yes);
}

static int is_tagged(struct config *c, const char *value, bool run, bool *yes)
{
	return in_list_or_unset(value, c->tag, yes);
}

static int is_session_type(struct config *c, const char *value, bool run,
			   bool *yes)
{
	bool command = c->command && *c->command;

	return in_list(value, command ? "exec" : "shell", false, yes);
}

/* Whether the bits of @a from @bits on are all 0, up to @size bytes. */
static bool is_zero_from(const uint8_t *a, unsigned int bits, size_t size)
{
	for (unsigned int i = bits; i < size * CHAR_BIT; i++) {
		if (a[i / CHAR_BIT] & 1 << (CHAR_BIT - 1 - i % CHAR_BIT))
			return false;
	}

	return true;
}

/* An address or a network, address/length, of @len bytes at @s. */
static bool parse_network(const char *s, size_t len, struct network *n)
{
	char text[INET6_ADDRSTRLEN + 1 + PREFIX_DIGITS + 1], *slash;
	unsigned long bits;
	size_t size;

	memset(n, 0, sizeof(*n));

	if (len >= sizeof(text))
		return false;

	memcpy(text, s, len);
	text[len] = '\0';

	slash = strchr(text, '/');
	if (slash)
		*slash++ = '\0';

	/* As OpenSSH's getaddrinfo(), 10.0 is 10.0.0.0. */
	if (!text[strspn(text, IPV4_CHARS)]) {
		struct in_addr v4;

		if (!inet_aton(text, &v4))
			return false;

		n->family = AF_INET;
		size = sizeof(v4);
		memcpy(n->addr, &v4, size);
	} else {
		n->family = AF_INET6;
		size = sizeof(n->addr);

		if (inet_pton(AF_INET6, text, n->addr) != 1)
			return false;
	}

	n->bits = size * CHAR_BIT;

	if (!slash)
		return true;

	if (!*slash || strlen(slash) > PREFIX_DIGITS ||
	    slash[strspn(slash, DIGITS)])
		return false;

	bits = strtoul(slash, NULL, DECIMAL);
	if (bits > n->bits)
		return false;

	n->bits = bits;

	return is_zero_from(n->addr, n->bits, size);
}

static bool in_network(const struct network *n, const struct sockaddr *sa)
{
	uint8_t a[sizeof(n->addr)];
	size_t size;

	if (sa->sa_family != n->family)
		return false;

	if (sa->sa_family == AF_INET) {
		size = sizeof(struct in_addr);
		memcpy(a, &((const struct sockaddr_in *)sa)->sin_addr, size);
	} else {
		const struct sockaddr_in6 *v6 = (const void *)sa;

		/* As in OpenSSH 10.7, of whichever link it is. */
		size = sizeof(a);
		memcpy(a, &v6->sin6_addr, size);
	}

	for (size_t i = 0; i < size; i++)
		a[i] ^= n->addr[i];

	for (unsigned int i = 0; i < n->bits; i++) {
		if (a[i / CHAR_BIT] & 1 << (CHAR_BIT - 1 - i % CHAR_BIT))
			return false;
	}

	return true;
}

/*
 * Whether an interface that is up has an address in one of the networks.
 * As OpenSSH: none has where the system cannot list them, which is said.
 */
static int is_local_network(struct config *c, const char *value, bool run,
			    bool *yes)
{
	struct ifaddrs *all = NULL;
	int err = 0;

	*yes = false;

	if (run && getifaddrs(&all)) {
		log_warn("Match localnetwork: cannot tell this machine's "
			 "addresses: %s", strerror(errno));
		all = NULL;
	}

	for (const char *s = value;; s++) {
		size_t len = strcspn(s, ",");
		struct network n;

		if (!parse_network(s, len, &n)) {
			err = config_error(c, "Match localnetwork: %.*s is not "
					   "a network", (int)len, s);
			break;
		}

		for (struct ifaddrs *i = all; i; i = i->ifa_next) {
			if (i->ifa_addr && i->ifa_flags & IFF_UP &&
			    in_network(&n, i->ifa_addr))
				*yes = true;
		}

		s += len;
		if (!*s)
			break;
	}

	if (all)
		freeifaddrs(all);

	return err;
}

/* Run @cmd by the user's shell, with no input and no output but errors. */
static int run_command(struct config *c, const char *cmd, bool *yes)
{
	const char *shell = getenv("SHELL");
	int err, null, status;
	pid_t pid;

	if (!shell)
		shell = DEFAULT_SHELL;

	log_debug("Match exec: running %s", cmd);

	null = open(DEV_NULL, O_RDWR | O_CLOEXEC);
	if (null < 0)
		return -errno;

	err = spawn_shell(shell, cmd, null, EXEC_LEVELS, &pid);
	close(null);

	if (err == -EMLINK)
		return config_error(c, "Match exec: not run: " SPAWN_TOO_DEEP,
				    SPAWN_DEPTH_ENV, getenv(SPAWN_DEPTH_ENV),
				    SPAWN_DEPTH_MAX - EXEC_LEVELS + 1);

	if (err)
		return config_error(c, "Match exec: cannot run %s: %s", shell,
				    strerror(-err));

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}

	if (!WIFEXITED(status))
		return config_error(c, "Match exec: ended by a signal: %s",
				    cmd);

	*yes = !WEXITSTATUS(status);

	return 0;
}

static int is_exec(struct config *c, const char *value, bool run, bool *yes)
{
	char *cmd = strdup(value);
	struct tokens t = { 0 };
	int err = -ENOMEM;

	if (!cmd)
		return err;

	/* It is checked in the end too, but %r goes to a shell now. */
	if (run && c->user_from_option && !expand_shell_safe(c->user, ""))
		err = config_error(c, "%s: not a user name macSSH takes",
				   c->user);
	else
		err = tokens_now(&t, c);

	if (!err)
		err = expand(c, "Match exec", &cmd, &t, TOKENS_ALL, false);

	tokens_free(&t);

	if (!err && run)
		err = run_command(c, cmd, yes);

	free(cmd);

	return err;
}

static const struct criterion criteria[] = {
	{ .name = "canonical" },
	{ .name = "command", .is = is_command, .empty = true },
	{ .name = "exec", .is = is_exec },
	{ .name = "final" },
	{ .name = "host", .is = is_host },
	{ .name = "localnetwork", .is = is_local_network },
	{ .name = "localuser", .is = is_local_user },
	{ .name = "originalhost", .is = is_original_host },
	{ .name = "sessiontype", .is = is_session_type },
	{ .name = "tagged", .is = is_tagged, .empty = true },
	{ .name = "user", .is = is_user },
	{ .name = "version", .is = is_version },
};

/* The criterion that @word names, alone or before its =. */
static const struct criterion *find_criterion(const char *word)
{
	size_t n = strcspn(word, "=");

	for (size_t i = 0; i < ARRAY_SIZE(criteria); i++) {
		if (!strncasecmp(criteria[i].name, word, n) &&
		    !criteria[i].name[n])
			return &criteria[i];
	}

	return NULL;
}

int match_line(struct config *c, char **arg, int argc, bool dead, bool *holds)
{
	*holds = true;

	if (!argc)
		return config_error(c, "Match needs a criterion");

	for (int i = 0, n = 0; i < argc; i++, n++) {
		bool turned = *arg[i] == '!', yes = false;
		const struct criterion *k;
		const char *word, *value;
		int err;

		word = arg[i] + turned;
		if (!strcasecmp(word, "all")) {
			if (n > BEFORE_ALL_MAX || i + 1 < argc)
				return config_error(c, "Match all takes no "
						    "other criteria");

			*holds = *holds && !turned;
			break;
		}

		k = find_criterion(word);
		if (!k)
			return config_error(c, "Match: unknown criterion %s",
					    word);

		if (!k->is)
			return config_error(c, "Match %s: not in macSSH yet",
					    k->name);

		value = strchr(word, '=');
		if (value)
			value++;
		else if (i + 1 < argc)
			value = arg[++i];

		if (!value || (!*value && !k->empty))
			return config_error(c, "Match %s needs a value",
					    k->name);

		/* As OpenSSH: no command once a criterion does not hold. */
		err = k->is(c, value, *holds && !dead, &yes);
		if (err)
			return err;

		if (yes == turned)
			*holds = false;
	}

	return 0;
}
