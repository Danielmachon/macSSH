// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "client/canonical.h"
#include "client/expand.h"
#include "client/match_line.h"
#include "core/kex.h"
#include "util/log.h"
#include "util/match.h"
#include "util/mem.h"

#define DECIMAL		10
/* Who besides us may write to the file. */
#define WRITABLE_BY_OTHERS	0022
/* What glob() treats apart. */
#define GLOB_SPECIAL	"*?[\\"
/* The most one byte becomes for glob() to take it as it is: \ and it. */
#define GLOB_QUOTED_MAX	2
/* The most names a keyword takes; a NULL name ends a shorter list. */
#define CHOICES_MAX	12
/* The value of a name that macSSH refuses, saying why. */
#define REFUSED		INT_MIN
/* What -G says of a value with no name, as OpenSSH says it. */
#define UNKNOWN		"UNKNOWN"
/* What a SendEnv pattern may hold: a variable's name, * and ?. */
#define ENV_PATTERN_CHARS \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_*?"

/* How a keyword's values are taken. */
enum type {
	T_CHOICE,	/* one of the names of its choices, in an int */
	T_COMMAND,	/* the rest of the line, or none, in a char * */
	T_FIXED,	/* refused: macSSH's algorithms are fixed */
	T_FLAG,		/* yes or no, 1 or 0 in an int */
	T_LATER,	/* refused: not in macSSH yet, and never ignored */
	T_NUMBER,	/* a decimal number from min to max, in an int */
	T_SECONDS,	/* seconds up to CONFIG_TIMEOUT_MAX, or none: unset */
	T_SPECIAL,	/* a case of its own in special() */
	T_STRING,	/* one word, in a char * */
};

/* The keywords with a case of their own. */
enum special {
	S_NONE,
	S_CANONICAL_DOMAINS,
	S_GLOBAL_KNOWN_HOSTS,
	S_HOST,
	S_IDENTITY_AGENT,
	S_IDENTITY_FILE,
	S_INCLUDE,
	S_MATCH,
	S_PERMITTED_CNAMES,
	S_PORT,
	S_PROXY_COMMAND,
	S_REFUSE_CONNECTION,
	S_SEND_ENV,
	S_USER,
	S_USER_KNOWN_HOSTS,
};

/*
 * The names a keyword takes and what each stands for. -G shows the
 * first name of a value, so each list is in the order of OpenSSH's
 * multistate tables in readconf.c.
 */
struct choices {
	const char *takes;	/* the names, for messages */
	const char *refused;	/* why a REFUSED name is refused */
	struct {
		const char *name;
		int value;
	} list[CHOICES_MAX];
};

static const struct choices flags = {
	"yes or no", NULL, {
		{ "true", 1 },
		{ "false", 0 },
		{ "yes", 1 },
		{ "no", 0 },
	},
};

static const struct choices canonicals = {
	"yes, no or always", NULL, {
		{ "true", CONFIG_CANONICAL_YES },
		{ "false", CONFIG_CANONICAL_NO },
		{ "yes", CONFIG_CANONICAL_YES },
		{ "no", CONFIG_CANONICAL_NO },
		{ "always", CONFIG_CANONICAL_ALWAYS },
	},
};

/* What macSSH does not do yet: only its "no" is taken. */
static const struct choices only_no = {
	"no", "not in macSSH yet", {
		{ "no", 0 },
		{ "false", 0 },
		{ "yes", REFUSED },
		{ "true", REFUSED },
	},
};

/* Compression: only no, which is what macSSH does. */
static const struct choices compressions = {
	"no", "macSSH does not compress", {
		{ "yes", REFUSED },
		{ "no", 0 },
	},
};

/* ControlMaster: only no, until macSSH shares connections. */
static const struct choices control_masters = {
	"no", "macSSH does not share connections yet", {
		{ "true", REFUSED },
		{ "yes", REFUSED },
		{ "false", 0 },
		{ "no", 0 },
		{ "auto", REFUSED },
		{ "ask", REFUSED },
		{ "autoask", REFUSED },
	},
};

static const struct choices log_levels = {
	"QUIET, FATAL, ERROR, INFO, VERBOSE, DEBUG, DEBUG1, DEBUG2 or DEBUG3",
	NULL, {
		{ "QUIET", CONFIG_LOG_QUIET },
		{ "FATAL", CONFIG_LOG_FATAL },
		{ "ERROR", CONFIG_LOG_ERROR },
		{ "INFO", CONFIG_LOG_INFO },
		{ "VERBOSE", CONFIG_LOG_VERBOSE },
		{ "DEBUG", CONFIG_LOG_DEBUG1 },
		{ "DEBUG1", CONFIG_LOG_DEBUG1 },
		{ "DEBUG2", CONFIG_LOG_DEBUG2 },
		{ "DEBUG3", CONFIG_LOG_DEBUG3 },
	},
};

static const struct choices strictness = {
	"ask, yes or accept-new", "macSSH always checks host keys", {
		{ "true", CONFIG_STRICT_YES },
		{ "false", REFUSED },
		{ "yes", CONFIG_STRICT_YES },
		{ "no", REFUSED },
		{ "ask", CONFIG_STRICT_ASK },
		{ "off", REFUSED },
		{ "accept-new", CONFIG_STRICT_ACCEPT_NEW },
	},
};

static const struct choices tty_modes = {
	"auto, yes, no or force", NULL, {
		{ "true", CONFIG_TTY_YES },
		{ "yes", CONFIG_TTY_YES },
		{ "false", CONFIG_TTY_NO },
		{ "no", CONFIG_TTY_NO },
		{ "force", CONFIG_TTY_FORCE },
		{ "auto", CONFIG_TTY_AUTO },
	},
};

static const struct choices update_modes = {
	"yes or no",
	"macSSH does not ask, but takes keys the server proves it has", {
		{ "true", 1 },
		{ "false", 0 },
		{ "yes", 1 },
		{ "no", 0 },
		{ "ask", REFUSED },
	},
};

struct keyword {
	const char *name;
	enum type type;
	size_t field;			/* in struct config */
	int def;			/* the default, or CONFIG_UNSET */
	const struct choices *choices;	/* T_CHOICE's names */
	int min, max;			/* T_NUMBER's range */
	enum special kind;		/* T_SPECIAL's case */
	const char *value;		/* T_FIXED's, for -G; NULL for none */
};

/* Where field @f of struct config is: no build if it is not a @ctype. */
#define FIELD(f, ctype) \
	((size_t)(1 ? (&(*(struct config *)0).f) : (typeof(ctype) *)NULL))
#define KEYWORD(n, t, f, ctype)	.name = n, .type = t, .field = FIELD(f, ctype)
#define CHOICE(n, f, c, d) \
	{ KEYWORD(n, T_CHOICE, f, int), .def = d, .choices = &(c) }
#define COMMAND(n, f)		{ KEYWORD(n, T_COMMAND, f, char *) }
#define FIXED(n, v)		{ .name = n, .type = T_FIXED, .value = v }
#define FLAG(n, f, d)		{ KEYWORD(n, T_FLAG, f, int), .def = d }
#define LATER(n)		{ .name = n, .type = T_LATER }
#define NUMBER(n, f, lo, hi, d) \
	{ KEYWORD(n, T_NUMBER, f, int), .def = d, .min = lo, .max = hi }
#define SECONDS(n, f, d)	{ KEYWORD(n, T_SECONDS, f, int), .def = d }
#define SPECIAL(n, k)		{ .name = n, .type = T_SPECIAL, .kind = k }
#define STRING(n, f)		{ KEYWORD(n, T_STRING, f, char *) }

/*
 * Every keyword, one a line, sorted by name ignoring case: add one in
 * its place. A typed one needs only its field in struct config; the
 * rest follows from its type. A SPECIAL one has its case in special()
 * and in dump_special().
 */
static const struct keyword keywords[] = {
	FLAG("BatchMode", batch_mode, 0),
	SPECIAL("CanonicalDomains", S_CANONICAL_DOMAINS),
	FLAG("CanonicalizeFallbackLocal", canonicalize_fallback_local, 1),
	CHOICE("CanonicalizeHostname", canonicalize_hostname, canonicals,
	       CONFIG_CANONICAL_NO),
	NUMBER("CanonicalizeMaxDots", canonicalize_max_dots, 0,
	       CONFIG_TIMEOUT_MAX, CONFIG_MAX_DOTS_DEFAULT),
	SPECIAL("CanonicalizePermittedCNAMEs", S_PERMITTED_CNAMES),
	FIXED("CASignatureAlgorithms", NULL),
	FIXED("Ciphers", KEX_AES256_GCM "," KEX_CHACHA20),
	FLAG("ClearAllForwardings", clear_forwardings, 0),
	CHOICE("Compression", compression, compressions, 0),
	SECONDS("ConnectTimeout", connect_timeout, CONFIG_UNSET),
	CHOICE("ControlMaster", control_master, control_masters, 0),
	FIXED("FingerprintHash", "SHA256"),
	CHOICE("ForwardAgent", forward_agent, only_no, 0),
	CHOICE("ForwardX11", forward_x11, only_no, 0),
	SPECIAL("GlobalKnownHostsFile", S_GLOBAL_KNOWN_HOSTS),
	FLAG("HashKnownHosts", hash_known_hosts, 0),
	SPECIAL("Host", S_HOST),
	FIXED("HostbasedAcceptedAlgorithms", NULL),
	FIXED("HostbasedKeyTypes", NULL),
	FIXED("HostKeyAlgorithms", KEX_HOST_KEY_ALG),
	STRING("HostName", host_name),
	SPECIAL("IdentityAgent", S_IDENTITY_AGENT),
	SPECIAL("IdentityFile", S_IDENTITY_FILE),
	STRING("IgnoreUnknown", ignore_unknown),
	SPECIAL("Include", S_INCLUDE),
	FIXED("KexAlgorithms", KEX_METHOD),
	CHOICE("LogLevel", log_level, log_levels, CONFIG_LOG_INFO),
	FIXED("MACs", NULL),
	SPECIAL("Match", S_MATCH),
	CHOICE("PermitLocalCommand", permit_local_command, only_no, 0),
	SPECIAL("Port", S_PORT),
	SPECIAL("ProxyCommand", S_PROXY_COMMAND),
	LATER("ProxyJump"),
	FIXED("PubkeyAcceptedAlgorithms", KEX_HOST_KEY_ALG),
	FIXED("PubkeyAcceptedKeyTypes", NULL),
	SPECIAL("RefuseConnection", S_REFUSE_CONNECTION),
	COMMAND("RemoteCommand", remote_command),
	CHOICE("RequestTTY", request_tty, tty_modes, CONFIG_TTY_AUTO),
	FIXED("RequiredRSASize", NULL),
	SPECIAL("SendEnv", S_SEND_ENV),
	NUMBER("ServerAliveCountMax", alive_count_max, 0, CONFIG_TIMEOUT_MAX,
	       CONFIG_ALIVE_COUNT_DEFAULT),
	NUMBER("ServerAliveInterval", alive_interval, 0, CONFIG_TIMEOUT_MAX, 0),
	CHOICE("StrictHostKeyChecking", strict, strictness, CONFIG_STRICT_ASK),
	STRING("Tag", tag),
	CHOICE("UpdateHostKeys", update_host_keys, update_modes, CONFIG_UNSET),
	SPECIAL("User", S_USER),
	SPECIAL("UserKnownHostsFile", S_USER_KNOWN_HOSTS),
};

/*
 * The keywords in the order OpenSSH's ssh -G prints them, lowercase, as
 * dump_client_config() in readconf.c has them; then macSSH's own, which
 * are added at the end. Names that macSSH does not take are passed
 * over, so a keyword that OpenSSH has needs nothing here.
 */
static const char *const dump_order[] = {
	"user", "hostname", "port",
	/* yes or no, and choices */
	"addressfamily", "batchmode", "canonicalizefallbacklocal",
	"canonicalizehostname", "checkhostip", "compression", "controlmaster",
	"enablesshkeysign", "clearallforwardings", "exitonforwardfailure",
	"fingerprinthash", "forwardx11", "forwardx11trusted", "gatewayports",
	"gssapiauthentication", "gssapidelegatecredentials", "hashknownhosts",
	"hostbasedauthentication", "identitiesonly",
	"kbdinteractiveauthentication", "nohostauthenticationforlocalhost",
	"passwordauthentication", "permitlocalcommand", "proxyusefdpass",
	"pubkeyauthentication", "requesttty", "sessiontype", "stdinnull",
	"forkafterauthentication", "streamlocalbindunlink",
	"stricthostkeychecking", "tcpkeepalive", "tunnel", "verifyhostkeydns",
	"visualhostkey", "updatehostkeys", "enableescapecommandline",
	"warnweakcrypto",
	/* numbers */
	"canonicalizemaxdots", "connectionattempts", "forwardx11timeout",
	"numberofpasswordprompts", "serveralivecountmax", "serveraliveinterval",
	"requiredrsasize", "obscurekeystroketiming",
	/* strings */
	"bindaddress", "bindinterface", "ciphers", "controlpath",
	"hostkeyalgorithms", "hostkeyalias", "hostbasedacceptedalgorithms",
	"identityagent", "ignoreunknown", "kbdinteractivedevices",
	"kexalgorithms", "casignaturealgorithms", "localcommand",
	"remotecommand", "loglevel", "macs", "pkcs11provider",
	"securitykeyprovider", "preferredauthentications",
	"pubkeyacceptedalgorithms", "xauthlocation", "knownhostscommand", "tag",
	"versionaddendum",
	/* forwards */
	"dynamicforward", "localforward", "remoteforward",
	/* lists */
	"identityfile", "canonicaldomains", "certificatefile",
	"globalknownhostsfile", "userknownhostsfile", "revokedhostkeys",
	"sendenv", "setenv", "logverbose", "channeltimeout",
	/* the rest */
	"permitremoteopen", "addkeystoagent", "forwardagent", "connecttimeout",
	"tunneldevice", "canonicalizepermittedcnames", "controlpersist",
	"escapechar", "ipqos", "rekeylimit", "streamlocalbindmask",
	"syslogfacility", "proxycommand", "proxyjump",
	/* macSSH's own */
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

/* Where a line comes from, for messages. */
struct where {
	const char *file;	/* NULL for an option */
	unsigned long line;
	const char *dir;	/* put before the relative names of Include */
	int depth;		/* how many Include lines led to it */
	bool dead;		/* one of which does not apply: only check */
};

/* A line being taken: the words after its keyword, and its context. */
struct line {
	const struct where *w;
	const char *raw;	/* the line as it was, for commands */
	bool *active;		/* whether the line applies; Host sets it */
	char **arg;
	int argc;
};

int config_error(struct config *c, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(c->err, sizeof(c->err), fmt, ap);
	va_end(ap);

	return -EINVAL;
}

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

/* Whether keyword @k keeps its value in an int. */
static bool in_int(const struct keyword *k)
{
	return k->type == T_CHOICE || k->type == T_FLAG ||
	       k->type == T_NUMBER || k->type == T_SECONDS;
}

/* Whether keyword @k takes the rest of its line as it is. */
static bool is_command(const struct keyword *k)
{
	return k->type == T_COMMAND ||
	       (k->type == T_SPECIAL && k->kind == S_PROXY_COMMAND);
}

static int *int_field(struct config *c, const struct keyword *k)
{
	return (int *)((char *)c + k->field);
}

/* Whether keyword @k keeps its value in a char *. */
static bool in_string(const struct keyword *k)
{
	return k->type == T_STRING || k->type == T_COMMAND;
}

static char **string_field(struct config *c, const struct keyword *k)
{
	return (char **)((char *)c + k->field);
}

void config_init(struct config *c)
{
	memset(c, 0, sizeof(*c));

	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		if (in_int(&keywords[i]))
			*int_field(c, &keywords[i]) = CONFIG_UNSET;
	}
}

enum log_level config_log_level(int level)
{
	switch (level) {
	case CONFIG_LOG_QUIET:
	case CONFIG_LOG_FATAL:
	case CONFIG_LOG_ERROR:
		return LOG_ERR;
	case CONFIG_LOG_VERBOSE:
	case CONFIG_LOG_DEBUG1:
		return LOG_DEBUG;
	case CONFIG_LOG_DEBUG2:
	case CONFIG_LOG_DEBUG3:
		return LOG_TRACE;
	default:
		return LOG_INFO;
	}
}

const char *config_keyword(size_t i)
{
	return i < ARRAY_SIZE(keywords) ? keywords[i].name : NULL;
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
	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		char **s;

		if (!in_string(&keywords[i]))
			continue;

		/* NULL at once: two names may share a field. */
		s = string_field(c, &keywords[i]);
		free(*s);
		*s = NULL;
	}

	free(c->lookup_name);
	free(c->user);
	free(c->proxy_command);
	free_files(&c->user_known_hosts);
	free_files(&c->global_known_hosts);
	free_list(&c->identities);
	free_list(&c->send_env);
	free_list(&c->canonical_domains);
	free_list(&c->permitted_cnames);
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
 * would start ends the line. All are counted in *@argc, but @argv gets
 * the first CONFIG_ARGS_MAX only.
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

		out = s;

		if (n < CONFIG_ARGS_MAX)
			argv[n] = s;

		n++;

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

static const struct keyword *find_keyword(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		if (!strcasecmp(name, keywords[i].name))
			return &keywords[i];
	}

	return NULL;
}

/* A decimal number from @min to @max, nothing else. */
static int get_number(struct config *c, const struct where *w,
		      const char *what, const char *s, int min, int max,
		      int *v)
{
	char *end;
	long n;

	errno = 0;
	n = s[0] >= '0' && s[0] <= '9' ? strtol(s, &end, DECIMAL) : 0;
	if (s[0] < '0' || s[0] > '9' || *end || errno || n < min || n > max)
		return fail(c, w, "%s must be a number from %d to %d", what,
			    min, max);

	*v = n;

	return 0;
}

/* The value @s names among @ch, for @what; a REFUSED one is refused. */
static int choose(struct config *c, const struct where *w, const char *what,
		  const struct choices *ch, const char *s, int *v)
{
	for (size_t i = 0; i < CHOICES_MAX && ch->list[i].name; i++) {
		if (strcasecmp(s, ch->list[i].name))
			continue;

		if (ch->list[i].value == REFUSED)
			return fail(c, w, "%s: %s takes %s", ch->refused,
				    what, ch->takes);

		*v = ch->list[i].value;
		return 0;
	}

	return fail(c, w, "%s takes %s, not %s", what, ch->takes, s);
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

/*
 * The rest of @line after its keyword: for a command, taken whole. As
 * OpenSSH, every blank and = before it is passed over.
 */
static const char *rest(const char *line)
{
	line += strspn(line, " \t");
	line += strcspn(line, " \t=");

	return line + strspn(line, " \t=");
}

/* Drop blanks and a CR from the end of @s. */
static void trim(char *s)
{
	size_t n = strlen(s);

	while (n && (is_blank(s[n - 1]) || s[n - 1] == '\r'))
		s[--n] = '\0';
}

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

static int send_env(struct config *c, const struct line *l)
{
	int err = 0;

	if (!l->argc)
		return fail(c, l->w, "SendEnv needs a pattern");

	for (int i = 0; !err && i < l->argc; i++) {
		const char *pat = l->arg[i];

		if (strspn(pat, ENV_PATTERN_CHARS) != strlen(pat))
			err = fail(c, l->w, "SendEnv: %s is not a variable's "
				   "name or pattern", pat);
		else if (*l->active)
			err = add_item(c, l->w, &c->send_env, "SendEnv", pat);
	}

	return err;
}

/* One argument, the only one, or a message naming @name. */
static int one_arg(struct config *c, const struct where *w, const char *name,
		   int argc)
{
	if (argc == 1)
		return 0;

	if (argc)
		return fail(c, w, "%s takes one argument", name);

	return fail(c, w, "%s needs an argument", name);
}

/*
 * A command: the rest of the line as it is, quotes and all, as OpenSSH
 * takes it; none alone stays "none" until config_finish().
 */
static int take_command(struct config *c, const struct keyword *k,
			const struct line *l)
{
	char **field = string_field(c, k);

	/* Not by the words: what a # begins is part of the command. */
	if (!*rest(l->raw))
		return fail(c, l->w, "%s needs a command", k->name);

	if (!*l->active)
		return 0;

	if (l->argc == 1 && !strcasecmp(l->arg[0], "none"))
		return set_string(field, "none");

	return set_string(field, rest(l->raw));
}

/* A keyword of a type: its value, kept if it is the first. */
static int typed(struct config *c, const struct keyword *k,
		 const struct line *l)
{
	int err, v = 0;
	const char *s;

	if (k->type == T_COMMAND)
		return take_command(c, k, l);

	err = one_arg(c, l->w, k->name, l->argc);
	if (err)
		return err;

	s = l->arg[0];

	switch (k->type) {
	case T_CHOICE:
		err = choose(c, l->w, k->name, k->choices, s, &v);
		break;
	case T_FLAG:
		err = choose(c, l->w, k->name, &flags, s, &v);
		break;
	case T_NUMBER:
		err = get_number(c, l->w, k->name, s, k->min, k->max, &v);
		break;
	case T_SECONDS:
		/* As OpenSSH: none leaves it unset, for a later line. */
		if (!strcasecmp(s, "none"))
			return 0;

		err = get_number(c, l->w, k->name, s, 0, CONFIG_TIMEOUT_MAX,
				 &v);
		break;
	case T_STRING:
		return *l->active ? set_string(string_field(c, k), s) : 0;
	default:
		return -EINVAL;
	}

	if (!err && *l->active && *int_field(c, k) == CONFIG_UNSET)
		*int_field(c, k) = v;

	return err;
}

/* Include and what reads files call each other. */
static int read_file(struct config *c, struct where *w, bool required);

/* What is wrong in @c->err, after where that is. */
static int fail_there(struct config *c, const struct where *w)
{
	char why[CONFIG_ERR_MAX];

	memcpy(why, c->err, sizeof(why));

	return fail(c, w, "%s", why);
}

/* @s for glob() to take as it is. */
static char *quote_glob(const char *s)
{
	char *out, *p;

	out = malloc(strlen(s) * GLOB_QUOTED_MAX + 1);
	p = out;

	if (!out)
		return NULL;

	for (; *s; s++) {
		if (strchr(GLOB_SPECIAL, *s))
			*p++ = '\\';

		*p++ = *s;
	}

	*p = '\0';

	return out;
}

/*
 * The pattern for glob() of the name @arg in an Include line: a relative
 * one is in the directory of the configuration. NULL to pass over it.
 */
static int include_pattern(struct config *c, const struct line *l,
			   const char *arg, char **pattern)
{
	char *name = strdup(arg), *dir = NULL;
	struct tokens t = { 0 };
	int err = -ENOMEM;

	*pattern = NULL;

	if (!name)
		return err;

	err = tokens_now(&t, c);
	if (!err)
		err = expand(c, "Include", &name, &t, TOKENS_ALL, true);

	tokens_free(&t);

	/* What is needed only where the line applies may not be set here. */
	if (t.unset && !*l->active) {
		log_debug("%s:%lu: passed over: %s", l->w->file, l->w->line,
			  c->err);
		c->err[0] = '\0';
		err = 0;
		goto out;
	}

	if (err)
		goto out;

	dir = quote_glob(*name == '~' ? c->home : l->w->dir);
	if (!dir) {
		err = -ENOMEM;
		goto out;
	}

	if (*name == '~')
		err = expand_home(c, &name, dir);

	if (!err && asprintf(pattern, "%s%s", *name == '/' ? "" : dir,
			     name) < 0) {
		*pattern = NULL;
		err = -ENOMEM;
	}

out:
	free(dir);
	free(name);

	return err == -EINVAL ? fail_there(c, l->w) : err;
}

/*
 * Read the files that @arg of an Include line stands for, in the order
 * of their names. That there is none is no error. Where the line does not
 * apply they are read as well, as OpenSSH does, to find mistakes.
 */
static int include_files(struct config *c, const struct line *l,
			 const char *arg)
{
	struct where w;
	char *pattern;
	glob_t files;
	int err;

	err = include_pattern(c, l, arg, &pattern);
	if (err || !pattern)
		return err;

	switch (glob(pattern, 0, NULL, &files)) {
	case 0:
		if (l->w->depth == CONFIG_DEPTH_MAX)
			err = fail(c, l->w, "Include: more than %d deep",
				   CONFIG_DEPTH_MAX);

		for (size_t i = 0; !err && i < files.gl_pathc; i++) {
			w = (struct where){
				.file = files.gl_pathv[i],
				.dir = l->w->dir,
				.depth = l->w->depth + 1,
				.dead = !*l->active,
			};
			err = read_file(c, &w, false);
		}

		break;
	case GLOB_NOMATCH:
		log_debug("%s:%lu: Include: no file %s", l->w->file,
			  l->w->line, pattern);
		break;
	default:
		err = -ENOMEM;
	}

	globfree(&files);
	free(pattern);

	return err;
}

static int include(struct config *c, const struct line *l)
{
	int err = 0;

	if (!l->w->file)
		return fail(c, l->w, "Include is not an option");

	if (!l->argc)
		return fail(c, l->w, "Include needs a file");

	if (!empty_free(l->arg, l->argc))
		return fail(c, l->w, "Include: an empty name");

	for (int i = 0; !err && i < l->argc; i++)
		err = include_files(c, l, l->arg[i]);

	return err;
}

/* A domain's name, in lower case and without a dot at its end. */
static bool domain_word(char *word)
{
	size_t n = strlen(word);

	for (char *p = word; *p; p++)
		*p = match_lower(*p);

	if (!canonical_valid_domain(word))
		return false;

	if (word[n - 1] == '.')
		word[n - 1] = '\0';

	return true;
}

/* "sources:targets" in lower case, or * for *:*. */
static bool cname_word(char *word)
{
	char *targets = strchr(word, ':');

	for (char *p = word; *p; p++)
		*p = match_lower(*p);

	return !strcmp(word, "*") || (targets && targets[1]);
}

/* The words of the first line that applies, if each is @valid, or none. */
static int first_words(struct config *c, const struct line *l,
		       struct config_list *list, const char *name,
		       bool (*valid)(char *word))
{
	bool first = !list->n;
	int err = 0;

	if (!l->argc)
		return fail(c, l->w, "%s needs a value", name);

	for (int i = 0; !err && i < l->argc; i++) {
		const char *word = l->arg[i];

		if (!strcasecmp(word, "none") && l->argc == 1)
			word = "none";
		else if (!strcasecmp(word, "none") || !valid(l->arg[i]))
			return fail(c, l->w, "%s: %s is not taken here", name,
				    word);
		else if (!strcmp(word, "*"))
			word = "*:*";

		if (*l->active && first)
			err = add_item(c, l->w, list, name, word);
	}

	return err;
}

/* A keyword with a case of its own. */
static int special(struct config *c, const struct keyword *k,
		   const struct line *l)
{
	int argc = l->argc, err = 0, v;
	const struct where *w = l->w;
	char **arg = l->arg;
	const char *host;
	bool holds;

	switch (k->kind) {
	case S_CANONICAL_DOMAINS:
		return first_words(c, l, &c->canonical_domains, k->name,
				   domain_word);
	case S_GLOBAL_KNOWN_HOSTS:
	case S_USER_KNOWN_HOSTS:
		if (!argc)
			return fail(c, w, "%s needs a file", k->name);

		return set_files(c, w, k->kind == S_USER_KNOWN_HOSTS ?
				 &c->user_known_hosts : &c->global_known_hosts,
				 arg, argc, *l->active);
	case S_HOST:
		if (!w->file)
			return fail(c, w, "Host is not an option");

		if (!argc)
			return fail(c, w, "Host needs a pattern");

		if (!empty_free(arg, argc))
			return fail(c, w, "Host: an empty pattern");

		host = c->second ? c->host_name : c->host;
		*l->active = !w->dead && host_matches(arg, argc, host);
		return 0;
	case S_IDENTITY_AGENT:
		err = one_arg(c, w, k->name, argc);
		if (err || !*l->active || c->identity_agent_set)
			return err;

		c->identity_agent_set = true;

		if (!strcmp(arg[0], "none"))
			return 0;

		return set_string(&c->identity_agent, arg[0]);
	case S_IDENTITY_FILE:
		err = one_arg(c, w, k->name, argc);
		if (!err && *l->active)
			err = add_item(c, w, &c->identities, k->name, arg[0]);

		return err;
	case S_INCLUDE:
		return include(c, l);
	case S_MATCH:
		if (!w->file)
			return fail(c, w, "Match is not an option");

		err = match_line(c, arg, argc, w->dead, &holds);
		*l->active = !w->dead && !err && holds;

		return err == -EINVAL ? fail_there(c, w) : err;
	case S_PERMITTED_CNAMES:
		return first_words(c, l, &c->permitted_cnames, k->name,
				   cname_word);
	case S_PORT:
		err = one_arg(c, w, k->name, argc);
		if (!err)
			err = get_number(c, w, k->name, arg[0], 1,
					 CONFIG_PORT_MAX, &v);

		if (!err && *l->active && !c->port)
			c->port = v;

		return err;
	case S_PROXY_COMMAND:
		if (!*rest(l->raw))
			return fail(c, w, "ProxyCommand needs a command");

		if (!*l->active || c->proxy_command_set)
			return 0;

		c->proxy_command_set = true;

		if (argc == 1 && !strcasecmp(arg[0], "none"))
			return 0;

		return set_string(&c->proxy_command, rest(l->raw));
	case S_REFUSE_CONNECTION:
		err = one_arg(c, w, k->name, argc);

		/* As OpenSSH: where it applies, it ends everything. */
		if (!err && *l->active)
			err = fail(c, w, "RefuseConnection: %s", arg[0]);

		return err;
	case S_SEND_ENV:
		return send_env(c, l);
	case S_USER:
		err = one_arg(c, w, k->name, argc);

		/* One from -o is checked as the command line's is. */
		if (!err && *l->active && !c->user)
			c->user_from_option = !l->w->file;

		if (!err && *l->active)
			err = set_string(&c->user, arg[0]);

		return err;
	case S_NONE:
		break;
	}

	return -EINVAL;
}

static void say_ignored(const struct where *w, const char *keyword)
{
	if (w->file)
		log_debug("%s:%lu: ignoring unknown keyword %s", w->file,
			  w->line, keyword);
	else
		log_debug("-o: ignoring unknown keyword %s", keyword);
}

/*
 * One line, which may be changed. *@active says whether the lines apply
 * to the host, and a Host line changes it.
 */
static int take_line(struct config *c, const struct where *w, char *s,
		     bool *active)
{
	char *argv[CONFIG_ARGS_MAX + 1], *kw, *raw = strdup(s);
	struct line l = { .w = w, .active = active };
	const struct keyword *k;
	int argc, err;

	if (!raw)
		return -ENOMEM;

	l.raw = raw;

	/* "Keyword=value" and "Keyword = value": the = is a blank. */
	kw = s + strspn(s, " \t");
	kw += strcspn(kw, " \t=");
	kw += strspn(kw, " \t");
	if (*kw == '=')
		*kw = ' ';

	err = split(c, w, s, argv, &argc);
	if (err || !argc)
		goto out;

	k = find_keyword(argv[0]);

	/* As OpenSSH: what IgnoreUnknown names, once it is set, is passed. */
	if (!k && c->ignore_unknown &&
	    match_list(c->ignore_unknown, argv[0], true) == MATCH_FOUND) {
		say_ignored(w, argv[0]);
		goto out;
	}

	if (!k) {
		err = fail(c, w, "unknown keyword %s", argv[0]);
		goto out;
	}

	/* A command's words are only counted: the line is taken whole. */
	if (argc > CONFIG_ARGS_MAX && !is_command(k)) {
		err = fail(c, w, "too many arguments");
		goto out;
	}

	l.arg = argv + 1;
	l.argc = argc - 1;

	if (k->type == T_FIXED)
		err = fail(c, w, "%s: macSSH's algorithms are fixed "
			   "(mlkem768x25519-sha256, ssh-mldsa44-ed25519, "
			   "AES-256-GCM or ChaCha20-Poly1305), there is no "
			   "choice to make", k->name);
	else if (k->type == T_LATER)
		err = fail(c, w, "%s: not in macSSH yet", k->name);
	else if (k->type == T_SPECIAL)
		err = special(c, k, &l);
	else
		err = typed(c, k, &l);

out:
	free(raw);

	return err;
}

int config_target(struct config *c, const char *host, const char *user,
		  const char *home, const char *login)
{
	struct where w = { 0 };

	if (!shell_safe(host, ","))
		return fail(c, &w, "%s: not a host name macSSH takes", host);

	if (user && !shell_safe(user, ""))
		return fail(c, &w, "%s: not a user name macSSH takes", user);

	c->host = host;
	c->home = home;
	c->login = login;
	c->user_given = user;

	if (user) {
		free(c->user);
		c->user = strdup(user);
		if (!c->user)
			return -ENOMEM;
	}

	return 0;
}

int config_tag(struct config *c, const char *tag)
{
	return set_string(&c->tag, tag);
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
	err = take_line(c, &w, s, &active);
	free(s);

	return err;
}

/* Take the lines of @text, from @w. */
static int parse(struct config *c, const char *text, size_t len,
		 struct where *w)
{
	char buf[CONFIG_LINE_MAX + 1];
	bool active = !w->dead;
	size_t off = 0;
	int err = 0;

	if (memchr(text, '\0', len))
		return fail(c, w, "a NUL byte in the file");

	while (!err && off < len) {
		const char *nl = memchr(text + off, '\n', len - off);
		size_t n;

		n = nl ? (size_t)(nl - text) - off : len - off;

		w->line++;

		if (n > CONFIG_LINE_MAX)
			return fail(c, w, "line too long");

		memcpy(buf, text + off, n);
		buf[n] = '\0';
		trim(buf);
		err = take_line(c, w, buf, &active);
		off += n + 1;
	}

	return err;
}

int config_parse(struct config *c, const char *text, size_t len,
		 const char *file)
{
	struct where w = { .file = file, .dir = "" };

	return parse(c, text, len, &w);
}

/* Take the @len bytes of @fd, the file @w. */
static int read_lines(struct config *c, struct where *w, int fd, size_t len)
{
	char *text = malloc(len + 1);
	size_t n = 0;
	int err;

	if (!text)
		return -ENOMEM;

	while (n < len) {
		ssize_t got = read(fd, text + n, len - n);

		if (got <= 0)
			break;

		n += got;
	}

	if (n < len)
		err = fail(c, w, "cannot read");
	else
		err = parse(c, text, n, w);

	free(text);

	return err;
}

static int read_file(struct config *c, struct where *w, bool required)
{
	struct stat st;
	int err, fd;

	/* Read nothing, as with -F none. */
	if (!strcmp(w->file, "/dev/null"))
		return 0;

	/* What is no file must not make us wait for it to open. */
	fd = open(w->file, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
	if (fd < 0 && errno == ENOENT && !required)
		return 0;

	if (fd < 0)
		return fail(c, w, "cannot open: %s", strerror(errno));

	if (fstat(fd, &st)) {
		err = fail(c, w, "%s", strerror(errno));
		goto out;
	}

	/* A pattern of Include may take in directories. */
	if (w->depth && S_ISDIR(st.st_mode)) {
		err = 0;
		goto out;
	}

	/* It can name a command to run: no one else may change it. */
	if (!S_ISREG(st.st_mode) || (st.st_uid && st.st_uid != getuid()) ||
	    st.st_mode & WRITABLE_BY_OTHERS) {
		err = fail(c, w, "bad owner or permissions");
		goto out;
	}

	if (st.st_size > CONFIG_SIZE_MAX) {
		err = fail(c, w, "larger than %d bytes", CONFIG_SIZE_MAX);
		goto out;
	}

	log_debug("reading the configuration %s", w->file);
	err = read_lines(c, w, fd, st.st_size);

out:
	close(fd);

	return err;
}

int config_read(struct config *c, const char *path, bool required)
{
	const char *slash = strrchr(path, '/');
	struct where w = { .file = path };
	char *dir;
	int err;

	dir = strndup(path, slash ? slash - path + 1 : 0);
	if (!dir)
		return -ENOMEM;

	w.dir = dir;
	err = read_file(c, &w, required);
	free(dir);

	return err;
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

/*
 * The one address @name writes, in its usual form at @out: false if it
 * writes none. A numeric host is not looked up, so this does not block.
 */
static bool numeric_address(const char *name, char out[NI_MAXHOST])
{
	const struct addrinfo hints = {
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_NUMERICHOST,
	};
	struct addrinfo *ai;
	bool one;

	if (getaddrinfo(name, NULL, &hints, &ai))
		return false;

	one = ai && !ai->ai_next &&
	      !getnameinfo(ai->ai_addr, ai->ai_addrlen, out, NI_MAXHOST, NULL,
			   0, NI_NUMERICHOST);
	freeaddrinfo(ai);

	return one;
}

/*
 * Give the host name *@name one spelling, as OpenSSH's ssh.c does: an
 * address its usual form, unless only case tells them apart, and a name
 * in lower case. What looks like an address but is none, such as one
 * with a scope unknown here, stays as it is.
 */
static int one_spelling(char **name)
{
	char addr[NI_MAXHOST], *s = *name;

	if (numeric_address(s, addr)) {
		if (!strcasecmp(s, addr))
			return 0;

		free(s);
		*name = strdup(addr);

		return *name ? 0 : -ENOMEM;
	}

	if (strchr(s, '%') || strchr(s, ':'))
		return 0;

	for (; *s; s++)
		*s = match_lower(*s);

	return 0;
}

/* The host to connect to, by HostName or as it was given. */
static int fix_host(struct config *c)
{
	struct tokens t;
	int err;

	/* Only a HostName given is expanded: a host may hold a %. */
	if (c->host_name) {
		err = tokens_init(&t, c);
		if (!err)
			err = expand(c, "HostName", &c->host_name, &t,
				     TOKENS_HOST, false);
	} else {
		err = set_string(&c->host_name, c->host);
	}

	return err ? err : one_spelling(&c->host_name);
}

int config_again(struct config *c, bool *again)
{
	int err;

	*again = c->second_wanted ||
		 c->canonicalize_hostname > CONFIG_CANONICAL_NO;
	if (!*again)
		return 0;

	err = fix_host(c);
	if (!err)
		err = canonical_name(c, &c->host_name);

	c->second = true;

	return err;
}

/* The User of the configuration, checked if expanded or from -o. */
static int expand_user(struct config *c, struct tokens *t)
{
	bool check = c->user_from_option || strchr(c->user, '%') ||
		     strstr(c->user, VARIABLE_START);
	int err;

	err = expand(c, "User", &c->user, t, TOKENS_USER, true);
	if (err)
		return err;

	if (check && !shell_safe(c->user, ""))
		return fail(c, &(struct where){ 0 },
			    "%s: not a user name macSSH takes", c->user);

	return 0;
}

int config_finish(struct config *c)
{
	struct where w = { 0 };
	struct tokens t;
	int err;

	err = tokens_init(&t, c);
	if (err)
		return err;

	if (!c->port)
		c->port = CONFIG_DEFAULT_PORT;

	if (!c->second)
		err = fix_host(c);

	snprintf(t.port, sizeof(t.port), "%u", c->port);
	t.value['h'] = c->host_name;
	t.value['p'] = t.port;

	if (!err && !c->user_given && c->user)
		err = expand_user(c, &t);

	if (!err)
		err = set_string(&c->user, c->login);

	t.value['r'] = c->user;

	/* As OpenSSH's CLEAR_ON_NONE: a command of none is none. */
	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		char **s;

		if (keywords[i].type != T_COMMAND)
			continue;

		s = string_field(c, &keywords[i]);
		if (*s && !strcmp(*s, "none")) {
			free(*s);
			*s = NULL;
		}
	}

	if (!err && c->proxy_command)
		err = expand(c, "ProxyCommand", &c->proxy_command, &t,
			     TOKENS_PROXY, false);

	if (!err && c->remote_command)
		err = expand(c, "RemoteCommand", &c->remote_command, &t,
			     TOKENS_ALL, false);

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
		err = expand_path(c, "UserKnownHostsFile",
				  &c->user_known_hosts.path[i], &t);

	for (size_t i = 0; !err && i < c->global_known_hosts.n; i++)
		err = expand_home(c, &c->global_known_hosts.path[i], c->home);

	if (!err && !c->identities.n)
		err = add_item(c, &w, &c->identities, "IdentityFile",
			       CONFIG_DEFAULT_IDENTITY);

	for (size_t i = 0; !err && i < c->identities.n; i++)
		err = expand_path(c, "IdentityFile", &c->identities.item[i],
				  &t);

	if (!err && !c->identity_agent_set) {
		c->identity_agent_set = true;
		err = set_string(&c->identity_agent, CONFIG_AGENT_FROM_ENV);
	}

	if (!err && c->identity_agent)
		err = expand_path(c, "IdentityAgent", &c->identity_agent, &t);

	for (size_t i = 0; i < ARRAY_SIZE(keywords); i++) {
		const struct keyword *k = &keywords[i];

		if (in_int(k) && *int_field(c, k) == CONFIG_UNSET)
			*int_field(c, k) = k->def;
	}

	return err;
}

static int int_value(const struct config *c, const struct keyword *k)
{
	return *(const int *)((const char *)c + k->field);
}

static const char *string_value(const struct config *c,
				const struct keyword *k)
{
	return *(char *const *)((const char *)c + k->field);
}

/* The name of value @v among @ch, as -G shows it. */
static const char *choice_name(const struct choices *ch, int v)
{
	for (size_t i = 0; i < CHOICES_MAX && ch->list[i].name; i++) {
		if (ch->list[i].value == v)
			return ch->list[i].name;
	}

	return UNKNOWN;
}

static void dump_files(FILE *f, const char *name,
		       const struct config_files *files)
{
	fputs(name, f);

	if (!files->n)
		fputs(" none", f);

	for (size_t i = 0; i < files->n; i++)
		fprintf(f, " %s", files->path[i]);

	fputc('\n', f);
}

static void dump_list(FILE *f, const char *name, const struct config_list *l)
{
	for (size_t i = 0; i < l->n; i++)
		fprintf(f, "%s %s\n", name, l->item[i]);
}

/* The words of one line, or none. */
static void dump_words(FILE *f, const char *name, const struct config_list *l)
{
	fputs(name, f);

	for (size_t i = 0; i < l->n; i++)
		fprintf(f, " %s", l->item[i]);

	fputs(l->n ? "\n" : " none\n", f);
}

static void dump_special(FILE *f, const char *name, const struct config *c,
			 const struct keyword *k)
{
	switch (k->kind) {
	case S_CANONICAL_DOMAINS:
		dump_words(f, name, &c->canonical_domains);
		break;
	case S_GLOBAL_KNOWN_HOSTS:
		dump_files(f, name, &c->global_known_hosts);
		break;
	case S_IDENTITY_AGENT:
		fprintf(f, "%s %s\n", name,
			c->identity_agent ? c->identity_agent : "none");
		break;
	case S_IDENTITY_FILE:
		dump_list(f, name, &c->identities);
		break;
	case S_PORT:
		fprintf(f, "%s %u\n", name, c->port);
		break;
	case S_PROXY_COMMAND:
		if (c->proxy_command)
			fprintf(f, "%s %s\n", name, c->proxy_command);
		break;
	case S_SEND_ENV:
		dump_list(f, name, &c->send_env);
		break;
	case S_USER:
		fprintf(f, "%s %s\n", name, c->user);
		break;
	case S_USER_KNOWN_HOSTS:
		dump_files(f, name, &c->user_known_hosts);
		break;
	case S_PERMITTED_CNAMES:
		dump_words(f, name, &c->permitted_cnames);
		break;
	case S_HOST:
	case S_INCLUDE:
	case S_MATCH:
	case S_NONE:
	case S_REFUSE_CONNECTION:
		break;
	}
}

static void dump_keyword(FILE *f, const char *name, const struct config *c,
			 const struct keyword *k)
{
	switch (k->type) {
	case T_CHOICE:
		fprintf(f, "%s %s\n", name,
			choice_name(k->choices, int_value(c, k)));
		break;
	case T_FIXED:
		if (k->value)
			fprintf(f, "%s %s\n", name, k->value);
		break;
	case T_FLAG:
		fprintf(f, "%s %s\n", name, int_value(c, k) ? "yes" : "no");
		break;
	case T_LATER:
		break;
	case T_NUMBER:
		fprintf(f, "%s %d\n", name, int_value(c, k));
		break;
	case T_SECONDS:
		if (int_value(c, k) >= 0)
			fprintf(f, "%s %d\n", name, int_value(c, k));
		else
			fprintf(f, "%s none\n", name);
		break;
	case T_SPECIAL:
		dump_special(f, name, c, k);
		break;
	case T_COMMAND:
	case T_STRING:
		if (string_value(c, k))
			fprintf(f, "%s %s\n", name, string_value(c, k));
		break;
	}
}

int config_dump(const struct config *c, FILE *f)
{
	fprintf(f, "host %s\n", c->host);

	for (size_t i = 0; i < ARRAY_SIZE(dump_order); i++) {
		const struct keyword *k = find_keyword(dump_order[i]);

		if (k)
			dump_keyword(f, dump_order[i], c, k);
	}

	return fflush(f) || ferror(f) ? -EIO : 0;
}
