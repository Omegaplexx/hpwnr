#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <errno.h>
#ifndef _WIN32
#include <unistd.h>
#include <sys/stat.h>
#if defined(__linux__) && defined(__has_include) && !(defined(__ANDROID__) && (!defined(__ANDROID_API__) || __ANDROID_API__ < 28))
#if __has_include(<sys/random.h>)
#include <sys/random.h>
#define HAVE_GETRANDOM 1
#endif
#endif
#endif
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <shellapi.h>
extern BOOLEAN WINAPI SystemFunction036(PVOID, ULONG);
#endif
#include "hpwnr.h"
#include "msgs.h"

/* a library call collects stdout and stderr in buffers and feeds stdin from memory */
static HPWNR_TLS struct Buf *cap_out, *cap_err;
static HPWNR_TLS const void *cap_in;
static HPWNR_TLS size_t cap_in_len;
static HPWNR_TLS size_t cap_out_limit, cap_err_limit, cap_msg_bytes;
static HPWNR_TLS int cap_overflow;

void capture_limits(const hpwnr_limits *limits)
{
	cap_out_limit = limits ? limits->output_bytes : 0;
	cap_err_limit = limits ? limits->diagnostic_bytes : 0;
	cap_msg_bytes = 0;
	cap_overflow = 0;
}

int capture_overflowed(void) { return cap_overflow; }

void capture_begin(struct Buf *out, struct Buf *err, const void *in, size_t in_len)
{
	cap_out = out; cap_err = err; cap_in = in; cap_in_len = in_len;
	capture_limits(NULL);
}

#ifdef HPWNR_EXPORT
static HPWNR_TLS struct Msgs *cap_msgs;
static HPWNR_TLS const hpwnr_settings *cap_set;
void capture_msgs(struct Msgs *m) { cap_msgs = m; }
void capture_settings(const hpwnr_settings *st) { cap_set = st; }

/* the messages are the result of the call, so they are not freed with its memory */
static void keep_msg(int kind, const char *t)
{
	struct Msgs *m = cap_msgs;
	size_t bytes = strlen(t) + 1 + sizeof(hpwnr_message);
	char *c;
	if (cap_err_limit && (bytes > cap_err_limit || cap_msg_bytes > cap_err_limit - bytes)) return;
	c = strdup(t);
	if (m->n == m->cap) {
		size_t cap = m->cap ? m->cap * 2 : 8;
		hpwnr_message *nv = realloc(m->v, cap * sizeof *nv);
		if (!nv) { free(c); return; }
		m->v = nv;
		m->cap = cap;
	}
	if (!c) return;
	m->v[m->n].kind = kind;
	m->v[m->n++].text = c;
	cap_msg_bytes += bytes;
}

static const char *setting_for(const char *name)
{
	if (!strcasecmp(name, "SSL_CERT_FILE")) return cap_set->ca_file;
	if (!strcasecmp(name, "NO_PROXY")) return cap_set->no_proxy;
	if (!strcasecmp(name, "HTTPS_PROXY") || !strcasecmp(name, "HTTP_PROXY") || !strcasecmp(name, "ALL_PROXY")) return cap_set->proxy;
	return NULL;
}
#endif

void capture_end(void)
{
	cap_out = cap_err = NULL; cap_in = NULL; cap_in_len = 0;
	capture_limits(NULL);
#ifdef HPWNR_EXPORT
	cap_msgs = NULL;
	cap_set = NULL;
#endif
}

void emit(FILE *f, const char *s, size_t n)
{
	if (cap_out) {
		struct Buf *dest = f == stderr ? cap_err : cap_out;
		size_t limit = f == stderr ? cap_err_limit : cap_out_limit;
		if (limit && n > limit - dest->n) {
			if (f == stderr) {
				if (n >= limit) { s += n - limit; n = limit; dest->n = 0; }
				else { size_t drop = dest->n + n - limit; memmove(dest->p, dest->p + drop, dest->n - drop); dest->n -= drop; }
			} else { n = limit - dest->n; cap_overflow = 1; }
		}
		bput(dest, s, n);
		return;
	}
#ifdef _WIN32
	HANDLE h = GetStdHandle(f == stderr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
	DWORD mode, wr;
	if (n && GetConsoleMode(h, &mode)) {
		wchar_t w[4096];
		while (n) {
			size_t c = n < 4096 ? n : 4096;
			int k;
			while (c < n && c > 1 && ((unsigned char)s[c] & 0xC0) == 0x80) c--;
			k = MultiByteToWideChar(CP_UTF8, 0, s, (int)c, w, 4096);
			WriteConsoleW(h, w, (DWORD)k, &wr, NULL);
			s += c;
			n -= c;
		}
		return;
	}
#endif
	fwrite(s, 1, n, f);
}

static void vprint(FILE *out, const char *f, va_list args)
{
	va_list a;
	char buf[4096], *big = NULL;
	int n;
	va_copy(a, args);
	n = vsnprintf(buf, sizeof buf, f, a);
	va_end(a);
	if (n >= (int)sizeof buf) {
		big = xmalloc((size_t)n + 1);
		va_copy(a, args);
		vsnprintf(big, (size_t)n + 1, f, a);
		va_end(a);
	}
	emit(out, big ? big : buf, (size_t)n);
	xfree(big);
}

void eprint(const char *f, ...)
{
	va_list a;
	va_start(a, f);
	vprint(stderr, f, a);
	va_end(a);
}

/* a message is one line: control characters of the user's text become \xNN */
static char *one_line(const char *t)
{
	size_t n = strlen(t), i, o = 0;
	char *r = xmalloc(4 * n + 1);
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)t[i];
		if (c < 0x20 || c == 0x7f) o += (size_t)sprintf(r + o, "\\x%02x", c);
		else r[o++] = (char)c;
	}
	r[o] = 0;
	return r;
}

void report(int kind, const char *f, ...)
{
	static const char *const prefix[] = {"", MSG_PREFIX_WARNING, MSG_PREFIX_ERROR, MSG_PREFIX_KEY, MSG_PREFIX_SAVED, MSG_PREFIX_NAME, ""};
	va_list a, b;
	char *t, *shown;
	int n;
	va_start(a, f);
	va_copy(b, a);
	n = vsnprintf(NULL, 0, f, a);
	va_end(a);
	t = xmalloc((size_t)n + 1);
	vsnprintf(t, (size_t)n + 1, f, b);
	va_end(b);
	shown = one_line(t);
	eprint("%s%s\n", prefix[kind], shown);
#ifdef HPWNR_EXPORT
	/* a key, a path and a name reach the caller as they are */
	if (cap_msgs) keep_msg(kind, kind < HPWNR_MSG_KEY || kind == HPWNR_MSG_UNAVAILABLE ? shown : t);
#endif
	xfree(shown);
	xfree(t);
}

void oprint(const char *f, ...)
{
	va_list a;
	va_start(a, f);
	vprint(stdout, f, a);
	va_end(a);
	fflush(stdout);
}

void println(const char *s) { emit(stdout, s, strlen(s)); emit(stdout, "\n", 1); }

int rng(void *ctx, unsigned char *buf, size_t n)
{
	(void)ctx;
#ifdef _WIN32
	return SystemFunction036(buf, (ULONG)n) ? 0 : -1;
#elif defined(__wasi__)
	for (; n; buf += 256, n -= n < 256 ? n : 256)
		if (getentropy(buf, n < 256 ? n : 256)) return -1;
	return 0;
#else
#ifdef HAVE_GETRANDOM
	size_t got = 0;
	while (got < n) {
		ssize_t k = getrandom(buf + got, n - got, 0);
		if (k < 0 && errno == EINTR) continue;
		if (k <= 0) break;
		got += (size_t)k;
	}
	if (got == n) return 0;
#endif
	FILE *f = fopen("/dev/urandom", "rb");
	size_t r;
	if (!f) return -1;
	r = fread(buf, 1, n, f);
	fclose(f);
	return r == n ? 0 : -1;
#endif
}

static FILE *open_file(const char *path, const char *mode)
{
#ifdef _WIN32
	int n = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
	wchar_t *w, m[3];
	FILE *f;
	if (n <= 0) return NULL;
	w = xmalloc((size_t)n * sizeof *w);
	MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n);
	m[0] = (wchar_t)mode[0];
	m[1] = (wchar_t)mode[1];
	m[2] = 0;
	f = _wfopen(w, m);
	xfree(w);
	return f;
#else
	return fopen(path, mode);
#endif
}

unsigned char *read_stream(FILE *f, size_t *len)
{
	unsigned char *buf = NULL;
	size_t n = 0, cap = 0;
	for (;;) {
		size_t r;
		if (cap - n < 4096) { cap = cap ? cap * 2 : 8192; buf = xrealloc(buf, cap); }
		r = fread(buf + n, 1, cap - n, f);
		if (!r) break;
		n += r;
	}
	if (ferror(f) && !(f == stdin && errno == EBADF)) { xfree(buf); return NULL; }
	buf[n] = 0;
	*len = n;
	return buf;
}

unsigned char *read_file(const char *path, size_t *len)
{
	FILE *f = open_file(path, "rb");
	unsigned char *buf = f ? read_stream(f, len) : NULL;
	if (f) fclose(f);
	return buf;
}

int file_readable(const char *path)
{
	FILE *f = open_file(path, "rb");
	int ok;
	if (!f) return 0;
	(void)fgetc(f);
	ok = !ferror(f);
	fclose(f);
	return ok;
}

/* a copy of the environment variable, NULL when it is unset or empty */
char *get_env(const char *name)
{
#ifdef HPWNR_EXPORT
	const char *set = cap_set ? setting_for(name) : NULL;
	if (set) return *set ? xdup(set) : NULL;
#endif
#ifdef _WIN32
	wchar_t wn[64], w[4096];
	char *u;
	DWORD n;
	int k;
	MultiByteToWideChar(CP_UTF8, 0, name, -1, wn, 64);
	n = GetEnvironmentVariableW(wn, w, 4096);
	if (!n || n >= 4096) return NULL;
	k = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
	u = xmalloc((size_t)k);
	WideCharToMultiByte(CP_UTF8, 0, w, -1, u, k, NULL, NULL);
	return u;
#else
	const char *v = getenv(name);
	return v && *v ? xdup(v) : NULL;
#endif
}

int stdin_is_terminal(void)
{
	if (cap_out) return cap_in == NULL;
#ifdef _WIN32
	DWORD mode;
	return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
	return isatty(0);
#endif
}

unsigned char *read_stdin(size_t *len)
{
	unsigned char *b;
	if (cap_out) {
		b = xmalloc(cap_in_len + 1);
		if (cap_in_len) memcpy(b, cap_in, cap_in_len);
		b[*len = cap_in_len] = 0;
	} else {
#ifdef _WIN32
		_setmode(_fileno(stdin), _O_BINARY);
#endif
		b = read_stream(stdin, len);
	}
	if (!b) return fail(MSG_READ_STDIN);
	b = text_input(b, len);
	if (!utf8_ok(b, *len)) { xfree(b); return fail(MSG_STDIN_NOT_UTF8); }
	return b;
}

static char *write_direct(const char *path, const void *data, size_t n)
{
	FILE *f = open_file(path, "wb");
	int ok = 0, e;
	if (f) {
		ok = fwrite(data, 1, n, f) == n;
		ok = fclose(f) == 0 && ok;
	}
	if (ok) return NULL;
	e = errno;
	return fmt(MSG_OS_ERROR, strerror(e), e);
}

#ifdef _WIN32
static wchar_t *to_wide(const char *s)
{
	int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
	wchar_t *w;
	if (n <= 0) return NULL;
	w = xmalloc((size_t)n * sizeof *w);
	MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
	return w;
}
#endif

/* The file an atomic write replaces (itself or a link's target); NULL for a device, folder or broken link
	(written directly). *mode: mode of an existing file, -1 if none. */
static char *write_target(const char *path, int *mode)
{
	*mode = -1;
#ifdef _WIN32
	wchar_t *w = to_wide(path);
	DWORD a;
	if (!w) return NULL;
	a = GetFileAttributesW(w);
	xfree(w);
	if (a != INVALID_FILE_ATTRIBUTES && (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE))) return NULL;
	return xdup(path);
#else
	struct stat st;
	if (lstat(path, &st)) return errno == ENOENT ? xdup(path) : NULL;
	if (S_ISLNK(st.st_mode)) {
#ifdef __wasi__
		return NULL;
#else
		char *real = realpath(path, NULL), *r;
		if (!real) return NULL;
		if (stat(real, &st) || !S_ISREG(st.st_mode)) { xfree(real); return NULL; }
		*mode = (int)(st.st_mode & 07777);
		r = xdup(real);
		xfree(real);
		return r;
#endif
	}
	if (!S_ISREG(st.st_mode)) return NULL;
	*mode = (int)(st.st_mode & 07777);
	return xdup(path);
#endif
}

static int replace_file(const char *tmp, const char *path)
{
#ifdef _WIN32
	wchar_t *wa = to_wide(tmp), *wb = to_wide(path);
	int ok = wa && wb && MoveFileExW(wa, wb, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
	xfree(wa);
	xfree(wb);
	return ok;
#else
	return rename(tmp, path) == 0;
#endif
}

/* flushes to disk so that a power failure cannot leave an empty file */
static int flush_disk(FILE *f)
{
	if (fflush(f)) return 0;
#ifdef _WIN32
	return _commit(_fileno(f)) == 0;
#elif defined(__wasi__)
	return 1;
#else
	return fsync(fileno(f)) == 0 || errno == EINVAL || errno == ENOTSUP;
#endif
}

/* Writes to a temporary file that replaces the target; a failure leaves the old file.
	Falls back to direct writing where that cannot work. */
char *write_file(const char *path, const void *data, size_t n)
{
	static unsigned seq;
	int mode, ok;
	char *target = write_target(path, &mode), *tmp;
	FILE *f;
	if (!target) return write_direct(path, data, n);
#ifdef _WIN32
	tmp = fmt("%s.%lu.%u.tmp", target, (unsigned long)GetCurrentProcessId(), seq++);
#elif defined(__wasi__)
	tmp = fmt("%s.%u.tmp", target, seq++);
#else
	tmp = fmt("%s.%ld.%u.tmp", target, (long)getpid(), seq++);
#endif
	f = open_file(tmp, "wb");
	if (!f) { xfree(tmp); xfree(target); return write_direct(path, data, n); }
	ok = fwrite(data, 1, n, f) == n;
	ok = flush_disk(f) && ok;
	ok = fclose(f) == 0 && ok;
	if (!ok) {
		int e = errno;
		remove(tmp);
		xfree(tmp); xfree(target);
		return fmt(MSG_OS_ERROR, strerror(e), e);
	}
#ifndef _WIN32
	if (mode >= 0) chmod(tmp, (mode_t)mode);
#endif
	ok = replace_file(tmp, target);
	if (!ok) remove(tmp);
	xfree(tmp); xfree(target);
	return ok ? NULL : write_direct(path, data, n);
}

#ifdef _WIN32
int launched_by_double_click(void)
{
	DWORD buf[8], mode;
	/* only a human at its own console window: the process is alone in the console and both
		stdin and stderr are that console. A GUI parent (Java, Compose) gives pipes, so no pause */
	if (GetConsoleProcessList(buf, 8) != 1) return 0;
	return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode)
		&& GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode);
}
#else
int launched_by_double_click(void) { return 0; }
#endif

#ifdef _WIN32
static const char **g_quoted;
static int g_nquoted;

int is_quoted_arg(const char *a)
{
	int i;
	for (i = 0; i < g_nquoted; i++) if (g_quoted[i] == a) return 1;
	return 0;
}

/* walks the command line like CommandLineToArgvW and marks the arguments that had quotes */
static unsigned char *quote_flags(const wchar_t *s, int want)
{
	unsigned char *q = xmalloc((size_t)want + 1);
	int n = 1;
	memset(q, 0, (size_t)want + 1);
	if (*s == L'"') {
		for (s++; *s && *s != L'"'; s++) {}
		if (*s) s++;
	} else {
		while (*s && *s != L' ' && *s != L'\t') s++;
	}
	for (;;) {
		int inq = 0;
		while (*s == L' ' || *s == L'\t') s++;
		if (!*s) break;
		while (*s && (inq || (*s != L' ' && *s != L'\t'))) {
			int bs = 0;
			while (*s == L'\\') { bs++; s++; }
			if (*s == L'"') {
				if (bs % 2 == 0) {
					if (inq && s[1] == L'"') s++;
					else { inq = !inq; if (n <= want) q[n] = 1; }
				}
				s++;
			} else if (*s) {
				s++;
			}
		}
		n++;
	}
	if (n != want) { xfree(q); return NULL; }
	return q;
}

static char **win_args(int *argc)
{
	int n, i;
	wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
	char **a = xmalloc(sizeof(char *) * (size_t)(n + 1));
	unsigned char *q = quote_flags(GetCommandLineW(), n);
	g_quoted = xmalloc(sizeof(char *) * (size_t)(n + 1));
	for (i = 0; i < n; i++) {
		int len = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
		a[i] = xmalloc((size_t)len);
		WideCharToMultiByte(CP_UTF8, 0, w[i], -1, a[i], len, NULL, NULL);
		if (q && q[i]) g_quoted[g_nquoted++] = a[i];
	}
	xfree(q);
	*argc = n;
	return a;
}
#else
int is_quoted_arg(const char *a) { (void)a; return 0; }
#endif

void platform_init(int *argc, char ***argv)
{
#ifdef _WIN32
	*argv = win_args(argc);
	_setmode(_fileno(stdout), _O_BINARY);
	_setmode(_fileno(stderr), _O_BINARY);
#else
	(void)argc;
	(void)argv;
#endif
}

#ifdef HPWNR_CFG_USE_MBEDTLS
#include "tf-psa-crypto/build_info.h"
#include "psa/crypto.h"
/* Random bytes for all TF-PSA-Crypto users, including offline key operations. */
psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *ctx, uint8_t *output, size_t output_size, size_t *output_length)
{
	(void)ctx;
	if (rng(NULL, output, output_size)) return PSA_ERROR_INSUFFICIENT_ENTROPY;
	*output_length = output_size;
	return PSA_SUCCESS;
}
#endif
