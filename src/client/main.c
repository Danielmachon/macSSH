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
#include <sys/stat.h>
#include <unistd.h>

#include "client/config.h"
#include "client/conn.h"
#include "client/explain.h"
#include "client/knownhosts.h"
#include "client/login.h"
#include "client/prompt.h"
#include "client/session.h"
#include "crypto/crypto.h"
#include "util/log.h"

/* As OpenSSH, 255 for macssh's own failures; 1 is a refusal. */
#define EXIT_REACHED	0
#define EXIT_REFUSED	1
#define EXIT_ERROR	255
/* What a closed stdin, stdout or stderr is opened on. */
#define DEV_NULL	"/dev/null"
/*
 * Options in order; getopt says nothing, so that our messages have our
 * prefix, and gives ':' for one that lacks its argument.
 */
#define SHORT_OPTS	"+:F:fGhl:no:p:qtTvVx"
#define DECIMAL		10
#define URI_PREFIX	"ssh://"
/* The codeset of a locale whose text is shown as it is. */
#define UTF8_CODESET	"UTF-8"
/* The configuration, under $XDG_CONFIG_HOME or else ~/.config. */
#define CONFIG_HOME	".config"
#define CONFIG_FILE	"macssh/config"
#define SSH_DIR		".ssh"
/* What -x, -n and -f stand for, each added once. */
#define NO_X11_OPT	"ForwardX11 no"
#define STDIN_NULL_OPT	"StdinNull yes"
#define FORK_OPT	"ForkAfterAuthentication yes"
/* The most -o lines the options that stand for one add. */
#define ONCE_OPTS_MAX	3
/* "Port " and a port number. */
#define PORT_OPT_SIZE	(sizeof("Port ") - 1 + CONFIG_PORT_SIZE)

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

/* An -o option, or -p. */
struct opt {
	const char *text;
	unsigned short port;	/* -p's, if not 0 */
};

/* What the command line asks for. */
struct args {
	bool help, version, selftest, probe, dump;
	/* -x, -n, -f: their -o line is there */
	bool no_x11, stdin_null, fork;
	int level;		/* an enum config_log, -1 if not given */
	const char *config;	/* -F, NULL for the default file */
	const char *user;	/* -l or user@, whichever came first */
	char *host;
	char **command;		/* NULL-terminated, maybe empty */
	int tty;		/* -t, -tt, -T; CONFIG_UNSET if none */
	/* -o and -p, in their order, the first value of each counting. */
	struct opt *opts;
	size_t n_opts;
};

static void print_usage(FILE *f)
{
	fprintf(f, "usage: macssh [-fGnqtTvx] [-F file] [-l user] [-o option] "
		"[-p port] [--probe] [user@]host [command]\n"
		"       macssh [-h] [-V] [--selftest]\n");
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

/* Keep @text as an -o line, once however often its option is given. */
static void add_once(struct args *a, bool *added, const char *text)
{
	if (!*added)
		a->opts[a->n_opts++].text = text;

	*added = true;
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
		/* As OpenSSH: -f implies -n. */
		case 'f':
			add_once(a, &a->fork, FORK_OPT);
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
		case 'n':
			add_once(a, &a->stdin_null, STDIN_NULL_OPT);
			break;
		case 'o':
			a->opts[a->n_opts++].text = optarg;
			break;
		case 'p':
			if (add_port(a, optarg))
				return -EINVAL;
			break;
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
		case 'x':
			add_once(a, &a->no_x11, NO_X11_OPT);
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

	if (a->help || a->version || a->selftest)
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

/* -F, else $XDG_CONFIG_HOME/macssh/config or ~/.config/macssh/config. */
static int read_config(struct config *cfg, const struct args *a,
		       const char *home)
{
	const char *xdg = getenv("XDG_CONFIG_HOME");
	char path[PATH_MAX];
	int n;

	if (a->config && !strcmp(a->config, "none"))
		return 0;

	if (a->config)
		return config_read(cfg, a->config, a->host, true);

	/* A relative one is to be ignored, says the XDG spec. */
	if (xdg && *xdg == '/')
		n = snprintf(path, sizeof(path), "%s/%s", xdg, CONFIG_FILE);
	else
		n = snprintf(path, sizeof(path), "%s/%s/%s", home, CONFIG_HOME,
			     CONFIG_FILE);

	if (n < 0 || (size_t)n >= sizeof(path))
		return -ENAMETOOLONG;

	return config_read(cfg, path, a->host, false);
}

static int setup(struct config *cfg, const struct args *a, const char *home,
		 const char *login)
{
	int err;

	for (size_t i = 0; i < a->n_opts; i++) {
		const char *text = a->opts[i].text;
		char port[PORT_OPT_SIZE];

		if (a->opts[i].port) {
			snprintf(port, sizeof(port), "Port %hu",
				 a->opts[i].port);
			text = port;
		}

		err = config_option(cfg, text);
		if (err) {
			say_config_error(cfg, err, text);
			return err;
		}
	}

	err = read_config(cfg, a, home);
	if (!err)
		err = config_finish(cfg, a->host, a->user, home, login);

	if (err) {
		say_config_error(cfg, err, NULL);
		return err;
	}

	/* As OpenSSH: one or the other. */
	if (*a->command && cfg->remote_command) {
		log_err("there is a command, and RemoteCommand %s: only one "
			"can run", cfg->remote_command);
		return -EINVAL;
	}

	if (cfg->fork_after_auth && !*a->command && !cfg->remote_command) {
		log_err("-f, ForkAfterAuthentication: there is no command to "
			"run in the background");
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
	if (find_user(&home, &login) || setup(&cfg, a, home, login))
		goto out;

	if (a->level >= 0)
		cfg.log_level = a->level;

	if (a->tty != CONFIG_UNSET)
		cfg.request_tty = a->tty;

	if (config_dump(&cfg, a->host, stdout))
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
static bool want_tty(enum config_tty mode, bool command, bool stdin_null)
{
	bool tty = isatty(STDIN_FILENO) && !stdin_null;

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
 * -f: go on in the background, as OpenSSH's fork_postauth(): our parent
 * exits, and the session keeps copies of stdout and stderr while ours
 * go to /dev/null, as does stderr unless -v says to write there.
 */
static int go_background(struct session_opts *o, const struct args *a)
{
	bool keep_err = a->level >= CONFIG_LOG_DEBUG1;
	int out, err, null, saved;

	out = dup(o->out);
	err = dup(o->err);
	if (out < 0 || err < 0)
		goto fail;

	log_debug("going to the background");

	if (daemon(1, 1))
		goto fail;

	null = open(DEV_NULL, O_RDWR | O_CLOEXEC);
	if (null < 0 || dup2(null, STDIN_FILENO) < 0 ||
	    dup2(null, STDOUT_FILENO) < 0 ||
	    (!keep_err && dup2(null, STDERR_FILENO) < 0)) {
		if (null >= 0)
			close(null);

		goto fail;
	}

	close(null);
	o->out = out;
	o->err = err;

	return 0;

fail:
	saved = errno;
	log_err("cannot go to the background: %s", strerror(saved));

	if (out >= 0)
		close(out);

	if (err >= 0)
		close(err);

	return -saved;
}

/* The command's words, joined by spaces as OpenSSH joins them. */
static char *join(char **words)
{
	size_t len = 0;
	char *s;

	if (!*words)
		return NULL;

	for (char **w = words; *w; w++)
		len += strlen(*w) + 1;

	s = malloc(len);
	if (!s)
		return NULL;

	s[0] = '\0';

	for (char **w = words; *w; w++) {
		if (w != words)
			strcat(s, " ");

		strcat(s, *w);
	}

	return s;
}

/* Log in and run the session: the exit status. */
static int session(struct conn *c, const struct args *a)
{
	enum config_tty mode = a->tty != CONFIG_UNSET ? a->tty :
						       c->cfg->request_tty;
	int err = login_run(c), ret;
	struct session_opts o = {
		.in = STDIN_FILENO, .out = STDOUT_FILENO, .err = STDERR_FILENO,
	};
	char *command;

	/* Refusals are said as they come; the connection's errors not. */
	if (err && err != -EACCES && err != -ENOKEY && err != -ENOTSUP &&
	    err != -EINVAL)
		conn_explain(c, err);

	if (err)
		return EXIT_ERROR;

	command = join(a->command);
	if (*a->command && !command) {
		log_err("%s", strerror(ENOMEM));
		return EXIT_ERROR;
	}

	o.command = command ? command : c->cfg->remote_command;
	o.tty = want_tty(mode, o.command, c->cfg->stdin_null);

	/* As OpenSSH's -n: the session's input ends at once. */
	if (c->cfg->stdin_null) {
		o.in = open(DEV_NULL, O_RDONLY | O_CLOEXEC);
		if (o.in < 0) {
			log_err("%s: %s", DEV_NULL, strerror(errno));
			free(command);
			return EXIT_ERROR;
		}
	}

	if (c->cfg->fork_after_auth && go_background(&o, a)) {
		ret = EXIT_ERROR;
		goto out;
	}

	ret = session_run(c, &o);

out:
	if (o.in != STDIN_FILENO)
		close(o.in);

	if (o.out != STDOUT_FILENO)
		close(o.out);

	if (o.err != STDERR_FILENO)
		close(o.err);

	free(command);

	return ret;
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

	/* No more options than arguments, but the ones added once. */
	a.opts = calloc(argc + ONCE_OPTS_MAX, sizeof(*a.opts));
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

	free(a.opts);

	return ret;
}
