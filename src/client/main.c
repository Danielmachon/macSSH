// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "client/conn.h"
#include "client/explain.h"
#include "client/knownhosts.h"
#include "client/login.h"
#include "client/prompt.h"
#include "client/session.h"
#include "core/kex.h"
#include "crypto/crypto.h"
#include "util/log.h"
#include "util/mem.h"
#include "util/spawn.h"

/* As OpenSSH, 255 for macssh's own failures; 1 is a refusal. */
#define EXIT_REACHED	0
#define EXIT_REFUSED	1
#define EXIT_ERROR	255
/*
 * Options in order; getopt says nothing, so that our messages have our
 * prefix, and gives ':' for one that lacks its argument.
 */
#define SHORT_OPTS	"+:F:Ghl:o:p:P:Q:qtTvVx"
#define DECIMAL		10
#define URI_PREFIX	"ssh://"
/* The codeset of a locale whose text is shown as it is. */
#define UTF8_CODESET	"UTF-8"
/* The configuration, under $XDG_CONFIG_HOME or else ~/.config. */
#define CONFIG_HOME	".config"
#define CONFIG_FILE	"macssh/config"
/* For every user of the machine, read after theirs. test_cli has its own. */
#ifndef SYSTEM_CONFIG
#define SYSTEM_CONFIG	"/etc/macssh/config"
#endif
#define SSH_DIR		".ssh"
/* What -x stands for. */
#define NO_X11_OPT	"ForwardX11 no"
/* "Port " and a port number. */
#define PORT_OPT_SIZE	(sizeof("Port ") - 1 + CONFIG_PORT_SIZE)

/* -Q's answers, a name a line, as macSSH has no choice to offer. */
#define Q_CIPHERS	KEX_AES256_GCM "\n" KEX_CHACHA20 "\n"
#define Q_KEYS		KEX_HOST_KEY_ALG "\n"
#define Q_NONE		""
#define Q_HELP		"cipher\ncipher-auth\ncompression\nkex\nkey\n" \
			"key-cert\nkey-plain\nkey-sig\nmac\n" \
			"protocol-version\nsig\n"

enum {
	OPT_SELFTEST = UCHAR_MAX + 1,
	OPT_PROBE,
};

static const struct option long_opts[] = {
	{ "help", no_argument, NULL, 'h' },
	{ "version", no_argument, NULL, 'V' },
	{ "selftest", no_argument, NULL, OPT_SELFTEST },
	{ "probe", no_argument, NULL, OPT_PROBE },
	{ 0 }
};

/*
 * What -Q answers, to the queries of OpenSSH 10.7p2's ssh.c but for
 * AddressFamily, which macSSH does not have: its own names as given, the
 * keywords' in any case. Certificates and MACs are not used.
 */
static const struct {
	const char *name;
	bool keyword;
	const char *answer;
} queries[] = {
	{ "CASignatureAlgorithms", true, Q_NONE },
	{ "Ciphers", true, Q_CIPHERS },
	{ "HostKeyAlgorithms", true, Q_KEYS },
	{ "HostbasedAcceptedAlgorithms", true, Q_KEYS },
	{ "HostbasedAcceptedKeyTypes", true, Q_KEYS },
	{ "HostbasedKeyTypes", true, Q_KEYS },
	{ "KexAlgorithms", true, KEX_METHOD "\n" },
	{ "MACs", true, Q_NONE },
	{ "PubkeyAcceptedAlgorithms", true, Q_KEYS },
	{ "PubkeyAcceptedKeyTypes", true, Q_KEYS },
	{ "cipher", false, Q_CIPHERS },
	{ "cipher-auth", false, Q_CIPHERS },
	{ "compression", false, "none\n" },
	{ "help", false, Q_HELP },
	{ "kex", false, KEX_METHOD "\n" },
	{ "key", false, Q_KEYS },
	{ "key-ca-sign", false, Q_NONE },
	{ "key-cert", false, Q_NONE },
	{ "key-plain", false, Q_KEYS },
	{ "key-sig", false, Q_KEYS },
	{ "mac", false, Q_NONE },
	{ "protocol-version", false, "2\n" },
	{ "sig", false, Q_KEYS },
};

/* An -o option, or -p. */
struct opt {
	const char *text;
	const char *tag;	/* -P's, if not NULL */
	unsigned short port;	/* -p's, if not 0 */
};

/* What the command line asks for. */
struct args {
	bool help, version, selftest, probe, dump, no_x11;
	int level;		/* an enum config_log, -1 if not given */
	const char *query;	/* -Q */
	const char *config;	/* -F, NULL for the default file */
	const char *user;	/* -l or user@, whichever came first */
	char *host;
	char **command;		/* NULL-terminated, maybe empty */
	char *line;		/* the command in one; NULL if empty */
	int tty;		/* -t, -tt, -T; CONFIG_UNSET if none */
	/* -o and -p, in their order, the first value of each counting. */
	struct opt *opts;
	size_t n_opts;
};

static void print_usage(FILE *f)
{
	fprintf(f, "usage: macssh [-GqtTvx] [-F file] [-l user] [-o option] "
		"[-P tag] [-p port] [--probe] [user@]host [command]\n"
		"       macssh [-h] [-V] [-Q query] [--selftest]\n");
}

/* -Q: what macSSH offers of what @query names, as ssh -Q says it. */
static int answer_query(const char *what)
{
	for (size_t i = 0; i < ARRAY_SIZE(queries); i++) {
		bool match = queries[i].keyword ?
			     !strcasecmp(what, queries[i].name) :
			     !strcmp(what, queries[i].name);

		if (!match)
			continue;

		if (fputs(queries[i].answer, stdout) >= 0 && !fflush(stdout))
			return EXIT_SUCCESS;

		log_err("cannot write the answer: %s", strerror(errno));

		return EXIT_ERROR;
	}

	log_err("unsupported query \"%s\": -Q help lists them", what);

	return EXIT_ERROR;
}

/* What went wrong in a self-test: -EDOM is a wrong answer. */
static const char *selftest_error(int err)
{
	return err == -EDOM ? "wrong answer" : strerror(-err);
}

/* Name the self-tests that failed. */
static void log_selftest_failures(void)
{
	for (size_t i = 0; i < crypto_selftest_count(); i++) {
		int err = crypto_selftest_result(i, NULL);

		if (err)
			log_err("self-test %s failed: %s",
				crypto_selftest_name(i), selftest_error(err));
	}
}

/* Say why the crypto library cannot be used. */
static void log_crypto_error(int err)
{
	switch (err) {
	case -ENOTSUP:
		log_err("%s lacks what macssh needs: OpenSSL 3.5 or newer with "
			"ML-KEM-768, X25519, ML-DSA-44, Ed25519, AES-256-GCM "
			"and ChaCha20-Poly1305", crypto_version());
		break;
	case -EDOM:
		log_selftest_failures();
		log_err("the crypto self-tests failed, so %s cannot be "
			"trusted; refusing to start", crypto_version());
		break;
	default:
		log_err("cannot set up %s: %s", crypto_version(),
			strerror(-err));
		break;
	}
}

/*
 * Set up the crypto library, which runs the self-tests. macssh must not
 * go on if this fails.
 */
static int crypto_start(void)
{
	int err = crypto_init();

	if (err)
		log_crypto_error(err);

	return err;
}

/* Every self-test with its result and time. */
static int run_selftest(void)
{
	size_t passed = 0, n = crypto_selftest_count();
	int err = crypto_init();
	uint64_t total = 0;

	printf("macssh %s, %s\n", MACSSH_VERSION, crypto_version());

	/* -EDOM is a failed self-test, which the list below names. */
	if (err && err != -EDOM) {
		log_crypto_error(err);
		return EXIT_FAILURE;
	}

	for (size_t i = 0; i < n; i++) {
		uint64_t ns;
		int ret;

		ret = crypto_selftest_result(i, &ns);

		total += ns;

		if (!ret)
			passed++;

		printf("  %-4s  %-26s %8.3f ms%s%s\n", ret ? "FAIL" : "ok",
		       crypto_selftest_name(i), ns / 1e6, ret ? "  " : "",
		       ret ? selftest_error(ret) : "");
	}

	printf("%zu of %zu self-tests passed in %.3f ms\n", passed, n,
	       total / 1e6);

	if (err)
		log_crypto_error(err);

	crypto_exit();

	return err ? EXIT_FAILURE : EXIT_SUCCESS;
}

/* Keep -p @s as a Port option, if it is a port number. */
static int add_port(struct args *a, const char *s)
{
	unsigned long port;
	char *end;

	errno = 0;
	port = strtoul(s, &end, DECIMAL);
	if (*s < '0' || *s > '9' || *end || errno || !port ||
	    port > CONFIG_PORT_MAX) {
		log_err("bad port '%s'", s);
		return -EINVAL;
	}

	a->opts[a->n_opts++].port = port;

	return 0;
}

/* Take the options from @argv[1] on: the index of the first other. */
static int parse_opts(int argc, char **argv, struct args *a)
{
	int c;

	/* From the start: this is also run on what follows the host. */
	optind = 0;

	while ((c = getopt_long(argc, argv, SHORT_OPTS, long_opts, NULL)) !=
	       -1) {
		switch (c) {
		case 'F':
			a->config = optarg;
			break;
		case 'G':
			a->dump = true;
			break;
		case 'h':
			a->help = true;
			break;
		case 'l':
			if (!a->user)
				a->user = optarg;
			break;
		case 'o':
			a->opts[a->n_opts++].text = optarg;
			break;
		case 'p':
			if (add_port(a, optarg))
				return -EINVAL;
			break;
		case 'P':
			a->opts[a->n_opts++].tag = optarg;
			break;
		/* As ssh, which reads no further. */
		case 'Q':
			a->query = optarg;
			return optind;
		case 'q':
			a->level = CONFIG_LOG_QUIET;
			break;
		/* As OpenSSH: -t asks for a pty, -tt even without a tty. */
		case 't':
			a->tty = a->tty == CONFIG_TTY_YES ? CONFIG_TTY_FORCE :
							    CONFIG_TTY_YES;
			break;
		case 'T':
			a->tty = CONFIG_TTY_NO;
			break;
		case 'v':
			/* As OpenSSH: DEBUG1, then up to DEBUG3. */
			if (a->level < CONFIG_LOG_DEBUG1)
				a->level = CONFIG_LOG_DEBUG1;
			else if (a->level < CONFIG_LOG_DEBUG3)
				a->level++;
			break;
		case 'V':
			a->version = true;
			break;
		/* Once: an argument may group many, and opts has argc. */
		case 'x':
			if (!a->no_x11)
				a->opts[a->n_opts++].text = NO_X11_OPT;

			a->no_x11 = true;
			break;
		case OPT_SELFTEST:
			a->selftest = true;
			break;
		case OPT_PROBE:
			a->probe = true;
			break;
		case ':':
			log_err("option -%c needs an argument", optopt);
			return -EINVAL;
		default:
			/*
			 * A short one getopt does not know is in optopt,
			 * negative past 127 where char is signed; for a
			 * long one, optind has gone past it.
			 */
			if (optopt && optopt <= UCHAR_MAX &&
			    !strchr(SHORT_OPTS, optopt))
				log_err("unknown option -%c", optopt);
			else
				log_err("unknown option %s", argv[optind - 1]);

			return -EINVAL;
		}
	}

	return optind;
}

/*
 * As OpenSSH takes them: options, [user@]host, more options unless
 * "--" came before the host, and the command.
 */
static int parse_args(int argc, char **argv, struct args *a)
{
	int i = parse_opts(argc, argv, a);
	bool ended;
	char *at;

	if (i < 0)
		return i;

	if (a->help || a->version || a->selftest || a->query)
		return 0;

	if (i == argc)
		return -EINVAL;

	ended = !strcmp(argv[i - 1], "--");
	a->host = argv[i];
	if (!strncmp(a->host, URI_PREFIX, strlen(URI_PREFIX))) {
		log_err("%s: ssh:// URIs are not taken; give [user@]host, and "
			"-p for the port", a->host);
		return -EINVAL;
	}

	at = strrchr(a->host, '@');
	if (at == a->host)
		return -EINVAL;

	if (at) {
		*at = '\0';

		if (!a->user)
			a->user = a->host;

		a->host = at + 1;
	}

	if (!*a->host)
		return -EINVAL;

	if (!ended && i + 1 < argc) {
		/* Messages name argv[0]: macssh, not the host. */
		char *host = argv[i];
		int n;

		argv[i] = argv[0];
		n = parse_opts(argc - i, argv + i, a);
		argv[i] = host;

		if (n < 0)
			return n;

		if (a->query)
			return 0;

		i += n - 1;
	}

	a->command = argv + i + 1;
	if (a->probe && *a->command) {
		log_err("--probe runs no command");
		return -EINVAL;
	}

	return 0;
}

/* Say what is wrong with the configuration, after @err. */
static void say_config_error(const struct config *cfg, int err,
			     const char *opt)
{
	if (err != -EINVAL || !cfg->err[0])
		log_err("%s", strerror(-err));
	else if (opt)
		log_err("-o %s: %s", opt, cfg->err);
	else
		log_err("%s", cfg->err);
}

/*
 * The user's home directory and login name. $HOME is the user's to
 * set, as for git, if it is theirs: under sudo -E it is another user's,
 * and their known_hosts must not be written as root. Otherwise it is
 * the home OpenSSH takes, the password file's.
 */
static int find_user(const char **home, const char **login)
{
	struct passwd *pw = getpwuid(getuid());
	struct stat st;

	if (!pw) {
		log_err("no user exists for uid %lu", (unsigned long)getuid());
		return -ENOENT;
	}

	*login = pw->pw_name;
	*home = getenv("HOME");
	if (!*home || **home != '/' || stat(*home, &st) ||
	    st.st_uid != getuid())
		*home = pw->pw_dir;

	return 0;
}

/*
 * -F, else $XDG_CONFIG_HOME/macssh/config or ~/.config/macssh/config, and
 * then the machine's, for what the user's leaves unset.
 */
static int read_config(struct config *cfg, const struct args *a,
		       const char *home)
{
	const char *xdg = getenv("XDG_CONFIG_HOME");
	char path[PATH_MAX];
	int err, n;

	if (a->config && !strcmp(a->config, "none"))
		return 0;

	if (a->config)
		return config_read(cfg, a->config, true);

	/* A relative one is to be ignored, says the XDG spec. */
	if (xdg && *xdg == '/')
		n = snprintf(path, sizeof(path), "%s/%s", xdg, CONFIG_FILE);
	else
		n = snprintf(path, sizeof(path), "%s/%s/%s", home, CONFIG_HOME,
			     CONFIG_FILE);

	if (n < 0 || (size_t)n >= sizeof(path))
		return -ENAMETOOLONG;

	err = config_read(cfg, path, false);
	if (err)
		return err;

	return config_read_system(cfg, SYSTEM_CONFIG);
}

static int setup(struct config *cfg, const struct args *a, const char *home,
		 const char *login)
{
	int err;

	cfg->command = a->line;
	err = config_target(cfg, a->host, a->user, home, login);
	if (err) {
		say_config_error(cfg, err, NULL);
		return err;
	}

	for (size_t i = 0; i < a->n_opts; i++) {
		const char *text = a->opts[i].text;
		char port[PORT_OPT_SIZE];

		if (a->opts[i].port) {
			snprintf(port, sizeof(port), "Port %hu",
				 a->opts[i].port);
			text = port;
		}

		if (a->opts[i].tag)
			err = config_tag(cfg, a->opts[i].tag);
		else
			err = config_option(cfg, text);

		if (err) {
			say_config_error(cfg, err, text);
			return err;
		}
	}

	err = read_config(cfg, a, home);
	if (!err)
		err = config_finish(cfg);

	if (err) {
		say_config_error(cfg, err, NULL);
		return err;
	}

	/* As OpenSSH: one or the other. */
	if (a->line && cfg->remote_command) {
		log_err("there is a command, and RemoteCommand %s: only one "
			"can run", cfg->remote_command);
		return -EINVAL;
	}

	return 0;
}

/*
 * -G: the configuration for the host, as OpenSSH's ssh -G prints it,
 * with what the command line sets; nothing is connected.
 */
static int dump(const struct args *a)
{
	const char *home, *login;
	int ret = EXIT_ERROR;
	struct config cfg;

	config_init(&cfg);
	cfg.as_written = true;

	if (find_user(&home, &login) || setup(&cfg, a, home, login))
		goto out;

	if (a->level >= 0)
		cfg.log_level = a->level;

	if (a->tty != CONFIG_UNSET)
		cfg.request_tty = a->tty;

	if (config_dump(&cfg, stdout))
		log_err("cannot print the configuration: %s", strerror(EIO));
	else
		ret = EXIT_SUCCESS;

out:
	config_free(&cfg);

	return ret;
}

/* Print the known_hosts line for the key the server proved it holds. */
static int print_line(const struct conn *c)
{
	char line[KH_ENTRY_MAX];
	int err;

	err = kh_entry(line, c->name, c->host_pub, c->cfg->hash_known_hosts);
	if (!err && (printf("%s\n", line) < 0 || fflush(stdout)))
		err = -EIO;

	if (err)
		log_err("cannot print the known_hosts line: %s",
			strerror(-err));

	return err;
}

/* Whether to ask for a pty, as OpenSSH decides. */
static bool want_tty(enum config_tty mode, bool command)
{
	bool tty = isatty(STDIN_FILENO);

	if (mode == CONFIG_TTY_YES && !tty)
		log_warn("no pty is asked for, as stdin is not a terminal");

	switch (mode) {
	case CONFIG_TTY_FORCE:
		return true;
	case CONFIG_TTY_YES:
		return tty;
	case CONFIG_TTY_NO:
		return false;
	default:
		return tty && !command;
	}
}

/*
 * The words of the command as one line, as ssh sends them. An empty one
 * is none, as there: a shell is what it stands for.
 */
static int join(struct args *a)
{
	size_t len = 1;

	for (char **w = a->command; *w; w++)
		len += strlen(*w) + 1;

	a->line = malloc(len);
	if (!a->line)
		return -ENOMEM;

	a->line[0] = '\0';

	for (char **w = a->command; *w; w++) {
		if (w != a->command)
			strcat(a->line, " ");

		strcat(a->line, *w);
	}

	if (!a->line[0]) {
		free(a->line);
		a->line = NULL;
	}

	return 0;
}

/* Log in and run the session: the exit status. */
static int session(struct conn *c, const struct args *a)
{
	enum config_tty mode = a->tty != CONFIG_UNSET ? a->tty :
						       c->cfg->request_tty;
	struct session_opts o = {
		.in = STDIN_FILENO, .out = STDOUT_FILENO, .err = STDERR_FILENO,
	};
	int err = login_run(c);

	/* Refusals are said as they come; the connection's errors not. */
	if (err && err != -EACCES && err != -ENOKEY && err != -ENOTSUP &&
	    err != -EINVAL)
		conn_explain(c, err);

	if (err)
		return EXIT_ERROR;

	o.command = a->line ? a->line : c->cfg->remote_command;
	o.tty = want_tty(mode, o.command);

	return session_run(c, &o);
}

/* Connect as @a asks, and say what came of it. Returns the exit code. */
static int run(const struct args *a)
{
	struct conn_opts o = { .probe = a->probe, .tty = PROMPT_TTY };
	int err, n, ret = EXIT_ERROR;
	const char *home, *login;
	char ssh_dir[PATH_MAX];
	struct config cfg;
	struct conn c;

	config_init(&cfg);

	if (find_user(&home, &login))
		goto out;

	n = snprintf(ssh_dir, sizeof(ssh_dir), "%s/%s", home, SSH_DIR);
	if (n < 0 || (size_t)n >= sizeof(ssh_dir)) {
		log_err("%s: %s", home, strerror(ENAMETOOLONG));
		goto out;
	}

	o.ssh_dir = ssh_dir;

	if (setup(&cfg, a, home, login))
		goto out;

	if (a->level < 0)
		log_set_level(config_log_level(cfg.log_level));

	err = conn_open(&c, &cfg, &o);
	if (!err)
		err = conn_keyed(&c);

	if (err) {
		conn_explain(&c, err);
		if (conn_refused(&c, err))
			ret = EXIT_REFUSED;
	} else {
		conn_verdict(&c);

		if (!a->probe)
			ret = session(&c, a);
		else if (!print_line(&c))
			ret = EXIT_REACHED;
	}

	conn_close(&c);

out:
	config_free(&cfg);

	return ret;
}

/*
 * Whether the locale's codeset is UTF-8, so that text from servers in
 * it can be shown as it is, as OpenSSH shows it. The locale is put back
 * to "C" after, so that nothing else depends on it.
 */
static bool utf8_locale(void)
{
	bool utf8 = false;

	if (setlocale(LC_CTYPE, ""))
		utf8 = !strcmp(nl_langinfo(CODESET), UTF8_CODESET);

	setlocale(LC_CTYPE, "C");

	return utf8;
}

/*
 * As OpenSSH: stdin, stdout and stderr open, on /dev/null where they
 * were closed, so that nothing we open takes their place, which would
 * send our messages into the connection or a file.
 */
static int open_std_fds(void)
{
	for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
		if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF)
			continue;

		/* The lowest free descriptor: this one. */
		if (open(DEV_NULL, O_RDWR) < 0)
			return -errno;
	}

	return 0;
}

int main(int argc, char **argv)
{
	struct args a = { .level = -1, .tty = CONFIG_UNSET };
	int ret = EXIT_ERROR;

	if (open_std_fds())
		return EXIT_ERROR;

	log_set_utf8(utf8_locale());

	/*
	 * A pipe whose reader is gone, the ProxyCommand's or stdout's,
	 * is an error to handle, not a reason to die without a word.
	 */
	signal(SIGPIPE, SIG_IGN);

	/* No more options than arguments. */
	a.opts = calloc(argc, sizeof(*a.opts));
	if (!a.opts) {
		log_err("%s", strerror(ENOMEM));
		return EXIT_ERROR;
	}

	if (parse_args(argc, argv, &a)) {
		print_usage(stderr);
	} else if (a.help) {
		print_usage(stdout);
		ret = EXIT_SUCCESS;
	} else if (a.version) {
		printf("macssh %s\n", MACSSH_VERSION);
		ret = EXIT_SUCCESS;
	} else if (a.selftest) {
		ret = run_selftest();
	} else if (a.query) {
		ret = answer_query(a.query);
	} else if (join(&a)) {
		log_err("%s", strerror(ENOMEM));
	} else {
		if (a.level >= 0)
			log_set_level(config_log_level(a.level));

		if (a.dump) {
			ret = dump(&a);
		} else if (!crypto_start()) {
			ret = run(&a);
			crypto_exit();
		}
	}

	free(a.line);
	free(a.opts);

	return ret;
}
