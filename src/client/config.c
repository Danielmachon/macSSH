// SPDX-License-Identifier: GPL-3.0-or-later

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "client/hostspec.h"
#include "client/proxyurl.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"

#define DECIMAL		10
/* The user's own configuration, under $XDG_CONFIG_HOME or ~/.config. */
#define CONFIG_HOME	".config"
#define CONFIG_FILE	"macssh/config"
/* How much an expansion's room grows when it runs out. */
#define EXPAND_GROWTH	2
/* Who besides us may write to the file. */
#define WRITABLE_BY_OTHERS	0022
/* What ends a host in ProxyJump, and what makes it a URL. */
#define JUMP_ENDS	","
#define URL_MARK	"://"
#define SSH_URL		"ssh" URL_MARK

enum kind {
	K_HOST,
	K_HOST_NAME,
	K_PORT,
	K_USER,
	K_PROXY_COMMAND,
	K_PROXY_JUMP,
	K_PROXY_URL,
	K_CONNECT_TIMEOUT,
	K_USER_KNOWN_HOSTS,
	K_GLOBAL_KNOWN_HOSTS,
	K_STRICT,
	K_HASH_KNOWN_HOSTS,
	K_LOG_LEVEL,
	K_IDENTITY_FILE,
	K_IDENTITY_AGENT,
	K_SEND_ENV,
	K_REQUEST_TTY,
	K_ALIVE_INTERVAL,
	K_ALIVE_COUNT,
	K_UPDATE_HOST_KEYS,
	K_FIXED,	/* refused: macSSH's algorithms are fixed */
};

static const struct {
	const char *name;
	enum kind kind;
} keywords[] = {
	{ "Host", K_HOST },
	{ "HostName", K_HOST_NAME },
	{ "Port", K_PORT },
	{ "User", K_USER },
	{ "ProxyCommand", K_PROXY_COMMAND },
	{ "ProxyJump", K_PROXY_JUMP },
	{ "ProxyURL", K_PROXY_URL },
	{ "ConnectTimeout", K_CONNECT_TIMEOUT },
	{ "UserKnownHostsFile", K_USER_KNOWN_HOSTS },
	{ "GlobalKnownHostsFile", K_GLOBAL_KNOWN_HOSTS },
	{ "StrictHostKeyChecking", K_STRICT },
	{ "HashKnownHosts", K_HASH_KNOWN_HOSTS },
	{ "LogLevel", K_LOG_LEVEL },
	{ "IdentityFile", K_IDENTITY_FILE },
	{ "IdentityAgent", K_IDENTITY_AGENT },
	{ "SendEnv", K_SEND_ENV },
	{ "RequestTTY", K_REQUEST_TTY },
	{ "ServerAliveInterval", K_ALIVE_INTERVAL },
	{ "ServerAliveCountMax", K_ALIVE_COUNT },
	{ "UpdateHostKeys", K_UPDATE_HOST_KEYS },
	{ "KexAlgorithms", K_FIXED },
	{ "HostKeyAlgorithms", K_FIXED },
	{ "Ciphers", K_FIXED },
	{ "MACs", K_FIXED },
	{ "PubkeyAcceptedAlgorithms", K_FIXED },
	{ "PubkeyAcceptedKeyTypes", K_FIXED },
	{ "CASignatureAlgorithms", K_FIXED },
	{ "HostbasedAcceptedAlgorithms", K_FIXED },
	{ "HostbasedKeyTypes", K_FIXED },
	{ "RequiredRSASize", K_FIXED },
	{ "Compression", K_FIXED },
	{ "FingerprintHash", K_FIXED },
};

/* The known_hosts files OpenSSH reads. */
static const char *const user_files[] = {
	"~/.ssh/known_hosts",
	"~/.ssh/known_hosts2",
};

static const char *const global_files[] = {
	"/etc/ssh/ssh_known_hosts",
	"/etc/ssh/ssh_known_hosts2",
};

static const struct {
	const char *name;
	int level;
} log_levels[] = {
	{ "QUIET", LOG_ERR },
	{ "FATAL", LOG_ERR },
	{ "ERROR", LOG_ERR },
	{ "INFO", LOG_INFO },
	{ "VERBOSE", LOG_DEBUG },
	{ "DEBUG", LOG_DEBUG },
	{ "DEBUG1", LOG_DEBUG },
	{ "DEBUG2", LOG_TRACE },
	{ "DEBUG3", LOG_TRACE },
};

static const struct {
	const char *name;
	enum config_tty mode;
} tty_modes[] = {
	{ "auto", CONFIG_TTY_AUTO },
	{ "yes", CONFIG_TTY_YES },
	{ "true", CONFIG_TTY_YES },
	{ "no", CONFIG_TTY_NO },
	{ "false", CONFIG_TTY_NO },
	{ "force", CONFIG_TTY_FORCE },
};

/* What a SendEnv pattern may hold: a variable's name, * and ?. */
#define ENV_PATTERN_CHARS \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_*?"

/* Where a line comes from, for messages. */
struct where {
	const char *file;
	unsigned long line;
};

static int fail(struct config *c, const struct where *w, const char *fmt,
		...)
	__attribute__((format(printf, 3, 4)));

static int fail(struct config *c, const struct where *w, const char *fmt,
		...)
{
	size_t n = 0;
	va_list ap;

	/* "file:line: ", or "file: " for the whole file. */
	if (w->file && w->line)
		n = snprintf(c->err, sizeof(c->err), "%s:%lu: ", w->file,
			     w->line);
	else if (w->file)
		n = snprintf(c->err, sizeof(c->err), "%s: ", w->file);

	if (n >= sizeof(c->err))
		n = 0;

	va_start(ap, fmt);
	vsnprintf(c->err + n, sizeof(c->err) - n, fmt, ap);
	va_end(ap);

	return -EINVAL;
}

void config_init(struct config *c)
{
	memset(c, 0, sizeof(*c));
	c->connect_timeout = -1;
	c->hash_known_hosts = -1;
	c->log_level = -1;
	c->alive_interval = -1;
	c->alive_count_max = -1;
	c->update_host_keys = -1;
}

static void free_list(struct config_list *l)
{
	for (size_t i = 0; i < l->n; i++)
		free(l->item[i]);

	l->n = 0;
}

static void free_files(struct config_files *f)
{
	for (size_t i = 0; i < f->n; i++)
		free(f->path[i]);

	f->n = 0;
}

void config_free(struct config *c)
{
	free(c->host_name);
	free(c->user);
	free(c->proxy_command);
	free(c->proxy_jump);

	/* It may have a password in it. */
	if (c->proxy_url)
		mem_wipe(c->proxy_url, strlen(c->proxy_url));

	free(c->proxy_url);
	free_files(&c->user_known_hosts);
	free_files(&c->global_known_hosts);
	free_list(&c->identities);
	free_list(&c->send_env);
	free(c->identity_agent);
	config_init(c);
}

static bool is_blank(char c)
{
	return c == ' ' || c == '\t';
}

/* A backslash at @s that drops itself, inside @quote or none. */
static bool escapes(const char *s, char quote)
{
	if (s[0] != '\\')
		return false;

	return s[1] == '\'' || s[1] == '"' || s[1] == '\\' ||
	       (!quote && s[1] == ' ');
}

/*
 * Split @s into arguments in place, as OpenSSH's argv_split() does:
 * separated by blanks, with '...' and "..." quoting. A backslash before
 * ', ", \\ or, outside quotes, a space is dropped and the character
 * taken as it is; before anything else it stays. A # where an argument
 * would start ends the line.
 */
static int split(struct config *c, const struct where *w, char *s,
		 char **argv, int *argc)
{
	int n = 0;

	for (;;) {
		char quote = 0, *out;

		while (is_blank(*s))
			s++;

		if (!*s || *s == '#')
			break;

		if (n == CONFIG_ARGS_MAX)
			return fail(c, w, "too many arguments");

		out = s;
		argv[n++] = s;

		while (*s && (quote || !is_blank(*s))) {
			if (escapes(s, quote)) {
				s++;
				*out++ = *s++;
			} else if (*s == quote) {
				quote = 0;
				s++;
			} else if (!quote && (*s == '"' || *s == '\'')) {
				quote = *s++;
			} else {
				*out++ = *s++;
			}
		}

		if (quote)
			return fail(c, w, "unterminated quote");

		if (*s)
			s++;

		*out = '\0';
	}

	*argc = n;

	return 0;
}

static bool empty_free(char **argv, int argc)
{
	for (int i = 0; i < argc; i++) {
		if (!argv[i][0])
			return false;
	}

	return true;
}

/*
 * Whether @host, as given, matches the Host line's patterns: any, and
 * no !pattern. Case counts here, as in OpenSSH.
 */
static bool host_matches(char **argv, int argc, const char *host)
{
	bool any = false;

	for (int i = 0; i < argc; i++) {
		const char *p = argv[i];
		bool negated;

		negated = *p == '!';

		p += negated;
		if (!match_pattern(p, strlen(p), host, false))
			continue;

		if (negated)
			return false;

		any = true;
	}

	return any;
}

static int find_keyword(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		if (!strcasecmp(name, keywords[i].name))
			return i;
	}

	return -1;
}

/* A decimal number from @min to @max, nothing else. */
static int get_number(struct config *c, const struct where *w,
		      const char *what, const char *s, long min, long max,
		      long *v)
{
	char *end;

	errno = 0;
	*v = s[0] >= '0' && s[0] <= '9' ? strtol(s, &end, DECIMAL) : 0;
	if (s[0] < '0' || s[0] > '9' || *end || errno || *v < min || *v > max)
		return fail(c, w, "%s must be a number from %ld to %ld", what,
			    min, max);

	return 0;
}

/* yes or true is 1, no or false is 0. */
static int yes_no(struct config *c, const struct where *w, const char *what,
		  const char *s, int *v)
{
	if (!strcasecmp(s, "yes") || !strcasecmp(s, "true"))
		*v = 1;
	else if (!strcasecmp(s, "no") || !strcasecmp(s, "false"))
		*v = 0;
	else
		return fail(c, w, "%s takes yes or no", what);

	return 0;
}

static int strict_mode(struct config *c, const struct where *w,
		       const char *s, enum config_strict *v)
{
	if (!strcasecmp(s, "ask"))
		*v = CONFIG_STRICT_ASK;
	else if (!strcasecmp(s, "yes") || !strcasecmp(s, "true"))
		*v = CONFIG_STRICT_YES;
	else if (!strcasecmp(s, "accept-new"))
		*v = CONFIG_STRICT_ACCEPT_NEW;
	else if (!strcasecmp(s, "no") || !strcasecmp(s, "off") ||
		 !strcasecmp(s, "false"))
		return fail(c, w, "macSSH always checks host keys: "
			    "StrictHostKeyChecking takes ask, yes or "
			    "accept-new");
	else
		return fail(c, w, "StrictHostKeyChecking takes ask, yes or "
			    "accept-new");

	return 0;
}

static int set_string(char **field, const char *s)
{
	if (*field)
		return 0;

	*field = strdup(s);

	return *field ? 0 : -ENOMEM;
}

static int set_files(struct config *c, const struct where *w,
		     struct config_files *f, char **argv, int argc,
		     bool active)
{
	bool none = argc == 1 && !strcmp(argv[0], "none");

	if (argc > CONFIG_FILES_MAX)
		return fail(c, w, "at most %d files", CONFIG_FILES_MAX);

	for (int i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "none") && !none)
			return fail(c, w, "none must stand alone");
	}

	if (!active || f->set)
		return 0;

	f->set = true;

	if (none)
		return 0;

	for (int i = 0; i < argc; i++) {
		f->path[i] = strdup(argv[i]);
		if (!f->path[i])
			return -ENOMEM;

		f->n++;
	}

	return 0;
}

/* The rest of @line after its keyword: for ProxyCommand, taken whole. */
static const char *rest(const char *line)
{
	line += strspn(line, " \t");
	line += strcspn(line, " \t=");
	line += strspn(line, " \t");
	if (*line == '=')
		line++;

	return line + strspn(line, " \t");
}

/* Drop blanks and a CR from the end of @s. */
static void trim(char *s)
{
	size_t n = strlen(s);

	while (n && (is_blank(s[n - 1]) || s[n - 1] == '\r'))
		s[--n] = '\0';
}

/* One argument, the only one, or a message naming @name. */
/* Add @s to @l, which @name fills, if it is not there already. */
static int add_item(struct config *c, const struct where *w,
		    struct config_list *l, const char *name, const char *s)
{
	for (size_t i = 0; i < l->n; i++) {
		if (!strcmp(l->item[i], s))
			return 0;
	}

	if (l->n == CONFIG_LIST_MAX)
		return fail(c, w, "at most %d %s values", CONFIG_LIST_MAX,
			    name);

	l->item[l->n] = strdup(s);
	if (!l->item[l->n])
		return -ENOMEM;

	l->n++;

	return 0;
}

static int send_env(struct config *c, const struct where *w, char **argv,
		    int argc, bool active)
{
	int err = 0;

	if (!argc)
		return fail(c, w, "SendEnv needs a pattern");

	for (int i = 0; !err && i < argc; i++) {
		if (strspn(argv[i], ENV_PATTERN_CHARS) != strlen(argv[i]))
			err = fail(c, w, "SendEnv: %s is not a variable's name "
				   "or pattern", argv[i]);
		else if (active)
			err = add_item(c, w, &c->send_env, "SendEnv",
				       argv[i]);
	}

	return err;
}

static int one_arg(struct config *c, const struct where *w, const char *name,
		   int argc)
{
	if (argc == 1)
		return 0;

	if (argc)
		return fail(c, w, "%s takes one argument", name);

	return fail(c, w, "%s needs an argument", name);
}

/* Whether one of the hosts in @list is a URL other than ssh://. */
static bool other_url(const char *list)
{
	const char *s = list, *mark;
	size_t len;

	do {
		if (!strncmp(s, SSH_URL, strlen(SSH_URL)))
			s += strlen(SSH_URL);

		len = strcspn(s, JUMP_ENDS);
		mark = strstr(s, URL_MARK);
		if (mark && mark < s + len)
			return true;

		s += len;
	} while (*s++);

	return false;
}

/* The hosts are checked even where the line does not apply. */
static int proxy_jump(struct config *c, const struct where *w, const char *name,
		      char **argv, int argc, bool active)
{
	struct hostspec h = { 0 };
	const char *why = "";
	bool none;
	int err;

	err = one_arg(c, w, name, argc);
	if (err)
		return err;

	/* It may have a password in it, so it is not repeated. */
	if (other_url(argv[0]))
		return fail(c, w, "%s: a jump host is [user@]host[:port] or "
			    "ssh://; a proxy goes in ProxyURL", name);

	none = !strcasecmp(argv[0], "none");

	for (size_t n = 0; !none && !err && (!n || h.host); n++) {
		hostspec_free(&h);
		err = hostspec_from_last(&h, argv[0], n, &why);
	}

	hostspec_free(&h);

	if (err == -EINVAL)
		return fail(c, w, "%s: %s: %s", name, argv[0], why);

	if (err || !active || c->proxy_set || c->jump_none)
		return err;

	/* As OpenSSH's, which leaves a later ProxyCommand to count. */
	if (none) {
		c->jump_none = true;
		return 0;
	}

	c->proxy_jump = strdup(argv[0]);
	if (!c->proxy_jump)
		return -ENOMEM;

	c->proxy_set = true;

	return 0;
}

/* The URL is not repeated in a message: it may have a password in it. */
static int proxy_url(struct config *c, const struct where *w, const char *name,
		     char **argv, int argc, bool active)
{
	const char *why = "";
	struct proxyurl u;
	bool none;
	int err;

	err = one_arg(c, w, name, argc);
	if (err)
		return err;

	none = !strcasecmp(argv[0], "none");

	if (!none) {
		err = proxyurl_parse(&u, argv[0], &why);
		proxyurl_free(&u);
	}

	if (err == -EINVAL)
		return fail(c, w, "%s: %s", name, why);

	if (err || !active || c->proxy_set)
		return err;

	c->proxy_set = true;

	return none ? 0 : set_string(&c->proxy_url, argv[0]);
}

/*
 * One line, which may be changed. *@active says whether the lines apply
 * to the host, and a Host line changes it; @host is NULL for -o.
 */
static int line(struct config *c, const struct where *w, char *s,
		const char *host, bool *active)
{
	char *argv[CONFIG_ARGS_MAX + 1], **arg, *kw, *raw = strdup(s);
	int argc, k, len, err;
	long v = 0;

	if (!raw)
		return -ENOMEM;

	/* "Keyword=value" and "Keyword = value": the = is a blank. */
	kw = s + strspn(s, " \t");
	kw += strcspn(kw, " \t=");
	kw += strspn(kw, " \t");
	if (*kw == '=')
		*kw = ' ';

	err = split(c, w, s, argv, &argc);
	if (err || !argc)
		goto out;

	/* What follows it may be a value, which is not repeated. */
	len = config_keyword_len(argv[0]);
	if (argv[0][len]) {
		err = fail(c, w, "a keyword must come first, and a blank or = "
			   "after it");
		goto out;
	}

	k = find_keyword(argv[0]);
	if (k < 0) {
		err = fail(c, w, "unknown keyword %s", argv[0]);
		goto out;
	}

	kw = argv[0];
	arg = argv + 1;
	argc--;

	switch (keywords[k].kind) {
	case K_HOST:
		if (!host)
			err = fail(c, w, "Host is not an option");
		else if (!argc)
			err = fail(c, w, "Host needs a pattern");
		else if (!empty_free(arg, argc))
			err = fail(c, w, "Host: an empty pattern");
		else
			*active = host_matches(arg, argc, host);
		break;
	case K_HOST_NAME:
		err = one_arg(c, w, kw, argc);
		if (!err && *active)
			err = set_string(&c->host_name, arg[0]);
		break;
	case K_USER:
		err = one_arg(c, w, kw, argc);

		/* One from -o is checked as the command line's is. */
		if (!err && *active && !c->user)
			c->user_from_option = !host;

		if (!err && *active)
			err = set_string(&c->user, arg[0]);
		break;
	case K_PORT:
		err = one_arg(c, w, kw, argc);
		if (!err)
			err = get_number(c, w, "Port", arg[0], 1,
					 CONFIG_PORT_MAX, &v);

		if (!err && *active && !c->port)
			c->port = v;
		break;
	case K_PROXY_COMMAND:
		if (!argc) {
			err = fail(c, w, "ProxyCommand needs a command");
			break;
		}

		if (!*active || c->proxy_set)
			break;

		c->proxy_set = true;

		if (argc == 1 && !strcmp(arg[0], "none"))
			break;

		err = set_string(&c->proxy_command, rest(raw));
		break;
	case K_PROXY_JUMP:
		err = proxy_jump(c, w, kw, arg, argc, *active);
		break;
	case K_PROXY_URL:
		err = proxy_url(c, w, kw, arg, argc, *active);
		break;
	case K_CONNECT_TIMEOUT:
		err = one_arg(c, w, kw, argc);
		if (!err && strcasecmp(arg[0], "none"))
			err = get_number(c, w, "ConnectTimeout", arg[0], 0,
					 CONFIG_TIMEOUT_MAX, &v);

		if (!err && *active && c->connect_timeout < 0)
			c->connect_timeout = v;
		break;
	case K_USER_KNOWN_HOSTS:
	case K_GLOBAL_KNOWN_HOSTS:
		if (!argc) {
			err = fail(c, w, "%s needs a file", kw);
			break;
		}

		err = set_files(c, w, keywords[k].kind == K_USER_KNOWN_HOSTS ?
				&c->user_known_hosts : &c->global_known_hosts,
				arg, argc, *active);
		break;
	case K_STRICT: {
		enum config_strict mode;

		err = one_arg(c, w, kw, argc);
		if (!err)
			err = strict_mode(c, w, arg[0], &mode);

		if (!err && *active && !c->strict)
			c->strict = mode;
		break;
	}
	case K_HASH_KNOWN_HOSTS: {
		int yes;

		err = one_arg(c, w, kw, argc);
		if (!err)
			err = yes_no(c, w, kw, arg[0], &yes);

		if (!err && *active && c->hash_known_hosts < 0)
			c->hash_known_hosts = yes;
		break;
	}
	case K_UPDATE_HOST_KEYS: {
		int yes;

		err = one_arg(c, w, kw, argc);
		if (!err && !strcasecmp(arg[0], "ask"))
			err = fail(c, w, "UpdateHostKeys ask: macSSH does not "
				   "ask, but takes keys the server proves it "
				   "has: yes or no");

		if (!err)
			err = yes_no(c, w, kw, arg[0], &yes);

		if (!err && *active && c->update_host_keys < 0)
			c->update_host_keys = yes;
		break;
	}
	case K_LOG_LEVEL: {
		size_t i = 0;

		err = one_arg(c, w, kw, argc);
		while (!err && i < ARRAY_SIZE(log_levels) &&
		       strcasecmp(arg[0], log_levels[i].name))
			i++;

		if (!err && i == ARRAY_SIZE(log_levels))
			err = fail(c, w, "unknown LogLevel %s", arg[0]);

		if (!err && *active && c->log_level < 0)
			c->log_level = log_levels[i].level;
		break;
	}
	case K_IDENTITY_FILE:
		err = one_arg(c, w, kw, argc);
		if (!err && *active)
			err = add_item(c, w, &c->identities, kw, arg[0]);
		break;
	case K_IDENTITY_AGENT:
		err = one_arg(c, w, kw, argc);
		if (err || !*active || c->identity_agent_set)
			break;

		c->identity_agent_set = true;

		if (strcmp(arg[0], "none"))
			err = set_string(&c->identity_agent, arg[0]);
		break;
	case K_SEND_ENV:
		err = send_env(c, w, arg, argc, *active);
		break;
	case K_REQUEST_TTY: {
		size_t i = 0;

		err = one_arg(c, w, kw, argc);
		while (!err && i < ARRAY_SIZE(tty_modes) &&
		       strcasecmp(arg[0], tty_modes[i].name))
			i++;

		if (!err && i == ARRAY_SIZE(tty_modes))
			err = fail(c, w, "RequestTTY: %s is not auto, yes, no "
				   "or force", arg[0]);

		if (!err && *active && !c->request_tty)
			c->request_tty = tty_modes[i].mode;
		break;
	}
	case K_ALIVE_INTERVAL:
	case K_ALIVE_COUNT: {
		int *field = keywords[k].kind == K_ALIVE_INTERVAL ?
			     &c->alive_interval : &c->alive_count_max;

		err = one_arg(c, w, kw, argc);
		if (!err)
			err = get_number(c, w, kw, arg[0], 0,
					 CONFIG_TIMEOUT_MAX, &v);

		if (!err && *active && *field < 0)
			*field = v;
		break;
	}
	case K_FIXED:
		err = fail(c, w, "%s: macSSH's algorithms are fixed "
			   "(mlkem768x25519-sha256, ssh-mldsa44-ed25519, "
			   "AES-256-GCM or ChaCha20-Poly1305), there is no "
			   "choice to make", keywords[k].name);
		break;
	}

out:
	free(raw);

	return err;
}

int config_option(struct config *c, const char *opt)
{
	struct where w = { 0 };
	bool active = true;
	char *s;
	int err;

	if (strlen(opt) > CONFIG_LINE_MAX)
		return fail(c, &w, "option too long");

	s = strdup(opt);
	if (!s)
		return -ENOMEM;

	trim(s);
	err = line(c, &w, s, NULL, &active);
	free(s);

	return err;
}

int config_parse(struct config *c, const char *text, size_t len,
		 const char *file, const char *host)
{
	struct where w = { .file = file };
	char buf[CONFIG_LINE_MAX + 1];
	bool active = true;
	size_t off = 0;
	int err = 0;

	if (memchr(text, '\0', len))
		return fail(c, &w, "a NUL byte in the file");

	while (!err && off < len) {
		const char *nl = memchr(text + off, '\n', len - off);
		size_t n;

		n = nl ? (size_t)(nl - text) - off : len - off;

		w.line++;

		if (n > CONFIG_LINE_MAX)
			return fail(c, &w, "line too long");

		memcpy(buf, text + off, n);
		buf[n] = '\0';
		trim(buf);
		err = line(c, &w, buf, host, &active);
		off += n + 1;
	}

	return err;
}

int config_read(struct config *c, const char *path, const char *host,
		bool required)
{
	struct where w = { .file = path };
	struct stat st;
	ssize_t n = 0;
	int err, fd;
	char *text;

	/* Read nothing, as with -F none. */
	if (!strcmp(path, "/dev/null"))
		return 0;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0 && errno == ENOENT && !required)
		return 0;

	if (fd < 0)
		return fail(c, &w, "cannot open: %s", strerror(errno));

	if (fstat(fd, &st)) {
		err = fail(c, &w, "%s", strerror(errno));
		goto out;
	}

	/* It can name a command to run: no one else may change it. */
	if (!S_ISREG(st.st_mode) || (st.st_uid && st.st_uid != getuid()) ||
	    st.st_mode & WRITABLE_BY_OTHERS) {
		err = fail(c, &w, "bad owner or permissions");
		goto out;
	}

	if (st.st_size > CONFIG_SIZE_MAX) {
		err = fail(c, &w, "larger than %d bytes", CONFIG_SIZE_MAX);
		goto out;
	}

	text = malloc(st.st_size + 1);
	if (!text) {
		err = -ENOMEM;
		goto out;
	}

	while (n < st.st_size) {
		ssize_t r = read(fd, text + n, st.st_size - n);

		if (r <= 0)
			break;

		n += r;
	}

	if (n < st.st_size)
		err = fail(c, &w, "cannot read");
	else
		err = config_parse(c, text, n, path, host);

	free(text);

out:
	close(fd);

	return err;
}

/* What the % tokens of a string stand for. */
struct tokens {
	const char *h, *n, *p, *r;
	const char *allowed;
};

static const char *token(const struct tokens *t, char k)
{
	if (!strchr(t->allowed, k))
		return NULL;

	switch (k) {
	case 'h':
		return t->h;
	case 'n':
		return t->n;
	case 'p':
		return t->p;
	case 'r':
		return t->r;
	}

	return NULL;
}

/* Replace *@s by its expansion, or fail naming @what. */
static int expand(struct config *c, const char *what, char **s,
		  const struct tokens *t)
{
	size_t len = 0, cap = strlen(*s) + 1;
	char *out = malloc(cap);

	if (!out)
		return -ENOMEM;

	for (const char *p = *s; *p; p++) {
		const char *add = p;
		size_t n = 1;

		if (*p == '%') {
			add = p[1] == '%' ? "%" : token(t, p[1]);
			if (!add) {
				free(out);
				return fail(c, &(struct where){ 0 },
					    "%s: unknown token %%%.1s", what,
					    p + 1);
			}

			n = strlen(add);
			p++;
		}

		if (len + n + 1 > cap) {
			char *more;

			cap = EXPAND_GROWTH * (len + n + 1);
			more = realloc(out, cap);

			if (!more) {
				free(out);
				return -ENOMEM;
			}

			out = more;
		}

		memcpy(out + len, add, n);
		len += n;
	}

	out[len] = '\0';
	free(*s);
	*s = out;

	return 0;
}

/* A leading ~/ becomes @home; ~user is not taken. */
static int tilde(struct config *c, char **path, const char *home)
{
	char *p = *path, *out;

	if (p[0] != '~')
		return 0;

	if (p[1] && p[1] != '/')
		return fail(c, &(struct where){ 0 }, "%s: ~user is not taken",
			    p);

	if (asprintf(&out, "%s%s", home, p + 1) < 0)
		return -ENOMEM;

	free(p);
	*path = out;

	return 0;
}

static int default_files(struct config_files *f, const char *const *paths,
			 size_t n)
{
	if (f->set)
		return 0;

	f->set = true;

	for (size_t i = 0; i < n; i++) {
		f->path[i] = strdup(paths[i]);
		if (!f->path[i])
			return -ENOMEM;

		f->n++;
	}

	return 0;
}

int config_jump(struct config *c, const char *host, size_t n,
		struct hostspec *h)
{
	char port[CONFIG_PORT_SIZE];
	const struct tokens t = { .h = c->host_name, .n = host, .p = port,
				  .r = c->user, .allowed = "hnpr" };
	const char *why = "";
	int err;

	memset(h, 0, sizeof(*h));

	if (!c->proxy_jump)
		return 0;

	err = hostspec_from_last(h, c->proxy_jump, n, &why);
	if (err == -EINVAL)
		return fail(c, &(struct where){ 0 }, "ProxyJump: %s", why);

	if (err || !h->host)
		return err;

	snprintf(port, sizeof(port), "%u", c->port);
	err = expand(c, "ProxyJump", &h->host, &t);
	if (!err && h->user)
		err = expand(c, "ProxyJump", &h->user, &t);

	return err;
}

int config_finish(struct config *c, const char *host, const char *user,
		  const char *home, const char *login)
{
	struct tokens t = { .h = host, .n = host, .allowed = "h" };
	char port[CONFIG_PORT_SIZE];
	struct where w = { 0 };
	int err;

	if (!hostspec_safe(host, ","))
		return fail(c, &w, "%s: not a host name macSSH takes", host);

	if (user && !hostspec_safe(user, ""))
		return fail(c, &w, "%s: not a user name macSSH takes", user);

	if (!user && c->user_from_option && !hostspec_safe(c->user, ""))
		return fail(c, &w, "%s: not a user name macSSH takes", c->user);

	if (user) {
		free(c->user);
		c->user = strdup(user);
		if (!c->user)
			return -ENOMEM;
	}

	if (!c->port)
		c->port = CONFIG_DEFAULT_PORT;

	/* Only a HostName given is expanded: a host may hold a %. */
	if (c->host_name)
		err = expand(c, "HostName", &c->host_name, &t);
	else
		err = set_string(&c->host_name, host);

	if (!err)
		err = set_string(&c->user, login);

	if (!err && c->proxy_command) {
		snprintf(port, sizeof(port), "%u", c->port);
		t = (struct tokens){ .h = c->host_name, .n = host, .p = port,
				     .r = c->user, .allowed = "hnpr" };
		err = expand(c, "ProxyCommand", &c->proxy_command, &t);
	}

	/* As OpenSSH: only for the user's known_hosts, not files of choice. */
	if (c->update_host_keys < 0)
		c->update_host_keys = !c->user_known_hosts.set ||
				      (c->user_known_hosts.n == 1 &&
				       !strcmp(c->user_known_hosts.path[0],
					       user_files[0]));

	if (!err)
		err = default_files(&c->user_known_hosts, user_files,
				    ARRAY_SIZE(user_files));

	if (!err)
		err = default_files(&c->global_known_hosts, global_files,
				    ARRAY_SIZE(global_files));

	for (size_t i = 0; !err && i < c->user_known_hosts.n; i++)
		err = tilde(c, &c->user_known_hosts.path[i], home);

	for (size_t i = 0; !err && i < c->global_known_hosts.n; i++)
		err = tilde(c, &c->global_known_hosts.path[i], home);

	if (!c->strict)
		c->strict = CONFIG_STRICT_ASK;

	if (c->connect_timeout < 0)
		c->connect_timeout = 0;

	if (c->hash_known_hosts < 0)
		c->hash_known_hosts = 0;

	if (c->log_level < 0)
		c->log_level = LOG_INFO;

	if (!err && !c->identities.n)
		err = add_item(c, &w, &c->identities, "IdentityFile",
			       CONFIG_DEFAULT_IDENTITY);

	for (size_t i = 0; !err && i < c->identities.n; i++)
		err = tilde(c, &c->identities.item[i], home);

	if (!err && !c->identity_agent_set) {
		c->identity_agent_set = true;
		err = set_string(&c->identity_agent, CONFIG_AGENT_FROM_ENV);
	}

	if (!err && c->identity_agent)
		err = tilde(c, &c->identity_agent, home);

	if (!c->request_tty)
		c->request_tty = CONFIG_TTY_AUTO;

	if (c->alive_interval < 0)
		c->alive_interval = 0;

	if (c->alive_count_max < 0)
		c->alive_count_max = CONFIG_ALIVE_COUNT_DEFAULT;

	return err;
}

/* The file of @src for @host; the user's own need not exist. */
static int read_source(struct config *c, const struct config_source *src,
		       const char *host)
{
	const char *xdg = getenv("XDG_CONFIG_HOME");
	char path[PATH_MAX];
	int n;

	if (src->file && !strcmp(src->file, "none"))
		return 0;

	if (src->file)
		return config_read(c, src->file, host, true);

	/* A relative one is to be ignored, says the XDG spec. */
	if (xdg && *xdg == '/')
		n = snprintf(path, sizeof(path), "%s/%s", xdg, CONFIG_FILE);
	else
		n = snprintf(path, sizeof(path), "%s/%s/%s", src->home,
			     CONFIG_HOME, CONFIG_FILE);

	if (n < 0 || (size_t)n >= sizeof(path))
		return -ENAMETOOLONG;

	return config_read(c, path, host, false);
}

int config_load(struct config *c, const struct config_source *src,
		const char *host, const char *user)
{
	int err;

	err = read_source(c, src, host);
	if (err)
		return err;

	return config_finish(c, host, user, src->home, src->login);
}

int config_keyword_len(const char *s)
{
	int n = 0;

	while (isalnum((unsigned char)s[n]))
		n++;

	return n;
}

const char *config_strerror(const struct config *c, int err)
{
	return err == -EINVAL && c->err[0] ? c->err : strerror(-err);
}
