#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_NET
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#else
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <poll.h>
#endif
#include "mbedtls/ssl.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include ROOTS_HEADER

#define MAXBODY (64u << 20)

/* Test-only overrides; normal builds use the fixed defaults. */
#ifndef HPWNR_TEST_CONNECT_MS
#define HPWNR_TEST_CONNECT_MS 7000
#endif
#ifndef HPWNR_TEST_READ_MS
#define HPWNR_TEST_READ_MS 7000
#endif

#ifdef HPWNR_EXPORT
static HPWNR_TLS unsigned t_connect_ms, t_read_ms;
static HPWNR_TLS volatile int *t_cancel;
#define CONNECT_MS (t_connect_ms ? (int)t_connect_ms : HPWNR_TEST_CONNECT_MS)
#define READ_MS (t_read_ms ? (int)t_read_ms : HPWNR_TEST_READ_MS)
#define CANCELLED() (t_cancel && FLAG_GET(t_cancel))
#else
#define CONNECT_MS HPWNR_TEST_CONNECT_MS
#define READ_MS HPWNR_TEST_READ_MS
#define CANCELLED() 0
#endif

/* this thread's limits: total time (0 none), largest body, end of the total time */
static HPWNR_TLS unsigned lim_total_ms;
static HPWNR_TLS size_t lim_body;
static HPWNR_TLS unsigned long long deadline_at;
static HPWNR_TLS int last_status;
static HPWNR_TLS int deny_local;
static HPWNR_TLS int refused; /* the last request was refused by the lan rule */

void http_limits(unsigned total_ms, size_t max_body, int no_local)
{
	lim_total_ms = total_ms;
	lim_body = max_body;
	deny_local = no_local;
}

#ifdef HPWNR_EXPORT
#define MAX_MS 3600000u
static unsigned cap_ms(unsigned v) { return v < MAX_MS ? v : MAX_MS; }

void http_call(const hpwnr_settings *st)
{
	t_connect_ms = st ? cap_ms(st->connect_ms) : 0;
	t_read_ms = st ? cap_ms(st->read_ms) : 0;
	lim_total_ms = st ? cap_ms(st->total_ms) : 0;
	t_cancel = st ? st->cancel : NULL;
}
#endif

/* waits for a socket; an error counts as ready. 1 ready, 0 time up, -1 failure (poll has no descriptor limit) */
static int wait_once(int fd, int for_write, int ms)
{
#ifdef _WIN32
	fd_set set, ex;
	struct timeval tv;
	FD_ZERO(&set);
	FD_ZERO(&ex);
	FD_SET((unsigned)fd, &set);
	FD_SET((unsigned)fd, &ex);
	tv.tv_sec = ms / 1000;
	tv.tv_usec = (ms % 1000) * 1000;
	return select(0, for_write ? NULL : &set, for_write ? &set : NULL, for_write ? &ex : NULL, &tv);
#else
	struct pollfd p;
	int r;
	p.fd = fd;
	p.events = for_write ? POLLOUT : POLLIN;
	p.revents = 0;
	do r = poll(&p, 1, ms); while (r < 0 && errno == EINTR);
	return r;
#endif
}

int net_wait(int fd, int for_write, int ms)
{
#ifdef HPWNR_EXPORT
	while (t_cancel) {   /* short waits, so that a cancel is seen */
		int step = ms < 100 ? ms : 100, r;
		if (FLAG_GET(t_cancel)) return 0;
		if ((r = wait_once(fd, for_write, step)) != 0 || (ms -= step) <= 0) return r;
	}
#endif
	return wait_once(fd, for_write, ms);
}

int net_recv_timeout(void *ctx, unsigned char *buf, size_t len, uint32_t ms)
{
	int r = ms ? net_wait(((mbedtls_net_context *)ctx)->fd, 0, (int)ms) : 1;
	if (r < 0) return MBEDTLS_ERR_NET_RECV_FAILED;
	if (!r) return MBEDTLS_ERR_SSL_TIMEOUT;
	return mbedtls_net_recv(ctx, buf, len);
}

unsigned long long now_ms(void)
{
#ifdef _WIN32
	return GetTickCount64();
#else
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (unsigned long long)t.tv_sec * 1000 + (unsigned long long)t.tv_nsec / 1000000;
#endif
}

/* one wait, cut to the time left of the total; 0 if spent */
static int wait_ms(int usual)
{
	unsigned long long now, left;
	if (CANCELLED()) return 0;
	if (!deadline_at) return usual;
	now = now_ms();
	if (now >= deadline_at) return 0;
	left = deadline_at - now;
	return left < (unsigned long long)usual ? (int)left : usual;
}

static size_t body_limit(void) { return lim_body ? lim_body : MAXBODY; }

static int ws(int c) { return c == ' ' || (c >= 9 && c <= 13); }
static int tchar(int c) { return isalpha_(c) || isdig(c) || (c > 0 && strchr("!#$%&'*+-.^_`|~", c)); }

/* abs: plain http via an http proxy (whole address); pauth: its login header value */
struct conn { mbedtls_net_context net; mbedtls_ssl_context ssl; mbedtls_ssl_config conf; mbedtls_x509_crt ca; int tls, timed_out, abs; char *pauth; };

static int c_write(struct conn *c, const unsigned char *b, size_t n)
{
	while (n) {
		int r = c->tls ? mbedtls_ssl_write(&c->ssl, b, n) : mbedtls_net_send(&c->net, b, n);
		if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
		if (r <= 0) return -1;
		b += r; n -= (size_t)r;
	}
	return 0;
}

static void *fail_timeout_ms(int usual_ms)
{
	if (CANCELLED()) return fail(MSG_CANCELLED);
	if (deadline_at && now_ms() + 50 >= deadline_at) return fail(MSG_TIMEOUT_TOTAL, lim_total_ms / 1000);
	return fail(MSG_TIMEOUT_IDLE, usual_ms / 1000);
}

static void *fail_timeout(void) { return fail_timeout_ms(READ_MS); }

static void *fail_tls(const char *detail)
{
	return fail(MSG_TLS_ERROR, detail);
}

static void *fail_tls_code(int code)
{
	char detail[32];
	snprintf(detail, sizeof detail, " (%d)", code);
	return fail_tls(detail);
}

static void *fail_tls_mbed(int code)
{
	char detail[32];
	snprintf(detail, sizeof detail, " (-0x%04x)", code);
	return fail_tls(detail);
}

static void *fail_tls_verify(const char *text)
{
	char detail[160];
	snprintf(detail, sizeof detail, ": %s", text);
	return fail_tls(detail);
}

/* sets the read limit of a TLS connection and returns it, 0 if the total time is spent */
static int arm(struct conn *c)
{
	int ms = wait_ms(READ_MS);
	if (ms && c->tls) mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t)ms);
	return ms;
}

static int c_read(struct conn *c, unsigned char *b, size_t n)
{
	int r, ms;
	do {
		if (!(ms = arm(c))) { c->timed_out = 1; return MBEDTLS_ERR_SSL_TIMEOUT; }
		r = c->tls ? mbedtls_ssl_read(&c->ssl, b, n) : net_recv_timeout(&c->net, b, n, (uint32_t)ms);
	} while (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
	if (r == MBEDTLS_ERR_SSL_TIMEOUT) c->timed_out = 1;
	return r;
}

static const char *sock_error(int e)
{
#ifdef _WIN32
	switch (e) {
	case WSAECONNREFUSED: return "Connection refused";
	case WSAENETUNREACH: return "Network is unreachable";
	case WSAEHOSTUNREACH: return "No route to host";
	case WSAETIMEDOUT: return "Connection timed out";
	case WSAEACCES: return "Permission denied";
	default: return fmt("error %d", e);
	}
#else
	return strerror(e);
#endif
}

static int last_sock_error(void)
{
#ifdef _WIN32
	return WSAGetLastError();
#else
	return errno;
#endif
}

static int connect_pending(int e)
{
#ifdef _WIN32
	/* Depending on the Winsock provider, a nonblocking connect may report
		any of these transient states.  A refused connection is deliberately
		not included: it must be reported immediately, not after the connect
		timeout. */
	return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY;
#else
	return e == EINPROGRESS || e == EINTR;
#endif
}

/* the addresses of this computer: 127.x, 0.x, ::1, :: and their IPv4-mapped forms */
static int is_local_addr(const struct sockaddr *sa)
{
	if (sa->sa_family == AF_INET) {
		const unsigned char *b = (const unsigned char *)&((const struct sockaddr_in *)sa)->sin_addr;
		return b[0] == 127 || b[0] == 0;
	}
	if (sa->sa_family == AF_INET6) {
		const unsigned char *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
		int k, zero = 1;
		for (k = 0; k < 10; k++) if (b[k]) zero = 0;
		if (zero && b[10] == 0xff && b[11] == 0xff) return b[12] == 127 || b[12] == 0;
		for (k = 0; k < 15; k++) if (b[k]) return 0;
		return b[15] <= 1;
	}
	return 0;
}

static int tcp_connect(mbedtls_net_context *n, const char *host, const char *port, int guard)
{
	struct addrinfo hints, *list, *a;
	int timed = 0, e = 0, blocked = 0;
#ifdef _WIN32
	WSADATA w;
	WSAStartup(MAKEWORD(2, 2), &w);
#elif defined(SIGPIPE)
	signal(SIGPIPE, SIG_IGN);
#endif
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;
	if (getaddrinfo(host, port, &hints, &list)) { fail(MSG_RESOLVE, host); return -1; }
	for (a = list; a; a = a->ai_next) {
		int s, done = 0, ms = wait_ms(CONNECT_MS);
		timed = 0;
		e = 0;
		if (!ms) { timed = 1; break; }
		if (guard && deny_local && is_local_addr(a->ai_addr)) { blocked = 1; continue; }
		s = (int)socket(a->ai_family, a->ai_socktype, a->ai_protocol);
		if (s < 0) { e = last_sock_error(); continue; }
		n->fd = s;
		if (mbedtls_net_set_nonblock(n) == 0) {
			if (connect(s, a->ai_addr, (socklen_t)a->ai_addrlen) == 0) done = 1;
			else if (connect_pending(e = last_sock_error())) {
				int r = net_wait(s, 1, ms);
				socklen_t l = sizeof e;
				if (r == 0) {
					/* Winsock can leave a refused nonblocking connect in the
						exception state without making select() report it as
						writable.  Inspect SO_ERROR even on a zero wait result
						so ECONNREFUSED is not misreported as a timeout. */
					if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &l) != 0 || !e)
						timed = 1;
				} else if (r > 0 && getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &l) == 0 && e == 0) done = 1;
			}
		}
		if (done && mbedtls_net_set_block(n) == 0) { freeaddrinfo(list); return 0; }
		mbedtls_net_free(n);
	}
	freeaddrinfo(list);
	if (timed) fail_timeout_ms(CONNECT_MS);
	else if (blocked && !e) { refused = 1; fail(MSG_LAN_REFUSED); }
	else fail(MSG_CONNECT, e ? sock_error(e) : MSG_NO_ADDRESS);
	return -1;
}

/* TLS: Android/Windows system roots, extra roots from SSL_CERT_FILE, verification error text */
#include "http_tls.inc"

#include "http_proxy.inc"

static int c_open(struct conn *c, const struct url *u)
{
	struct proxy px;
	int r, pr;
	char port[8];
	size_t i;
	memset(c, 0, sizeof *c);
	c->tls = u->tls;
	mbedtls_net_init(&c->net);
	snprintf(port, sizeof port, "%u", u->port);
	pr = proxy_for(u, &px);
	if (pr < 0) return -1;
	if (pr) {
		r = proxy_open(c, u, &px);
		proxy_free(&px);
		if (r) return -1;
	} else if (tcp_connect(&c->net, u->host, port, 1)) {
		return -1;
	}
	if (!u->tls) return 0;
	mbedtls_ssl_init(&c->ssl); mbedtls_ssl_config_init(&c->conf); mbedtls_x509_crt_init(&c->ca);
	if ((r = psa_crypto_init()) != PSA_SUCCESS) { fail_tls_code(r); return -1; }
	for (i = 0; i < sizeof root_b64 / sizeof root_b64[0]; i++) {
		size_t n = 0;
		unsigned char *der = b64_dec((const unsigned char *)root_b64[i], strlen(root_b64[i]), &n);
		if (der) mbedtls_x509_crt_parse_der(&c->ca, der, n);
		xfree(der);
	}
#if defined(HPWNR_JNI) || defined(_WIN32)
	system_roots(&c->ca);
#endif
	if (extra_roots(&c->ca)) return -1;
	mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
	mbedtls_ssl_conf_min_tls_version(&c->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_ca_chain(&c->conf, &c->ca, NULL);
	mbedtls_ssl_conf_read_timeout(&c->conf, READ_MS);
	if ((r = mbedtls_ssl_setup(&c->ssl, &c->conf)) || (r = mbedtls_ssl_set_hostname(&c->ssl, u->host))) {
		fail_tls_code(r);
		return -1;
	}
	mbedtls_ssl_set_bio(&c->ssl, &c->net, mbedtls_net_send, mbedtls_net_recv, net_recv_timeout);
	for (;;) {
		if (!arm(c)) { c->timed_out = 1; fail_timeout(); return -1; }
		r = mbedtls_ssl_handshake(&c->ssl);
		if (!r) return 0;
		if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
		if (r == MBEDTLS_ERR_SSL_TIMEOUT) fail_timeout();
		else if (r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) fail_tls_verify(verify_text(mbedtls_ssl_get_verify_result(&c->ssl)));
		else if (r == MBEDTLS_ERR_SSL_INVALID_RECORD || r == MBEDTLS_ERR_SSL_CONN_EOF || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == MBEDTLS_ERR_NET_CONN_RESET)
			fail_tls(" (http port?)");
		else fail_tls_mbed(-r);
		return -1;
	}
}

static void c_close(struct conn *c)
{
	if (c->tls) {
		mbedtls_ssl_close_notify(&c->ssl);
		mbedtls_ssl_free(&c->ssl); mbedtls_ssl_config_free(&c->conf); mbedtls_x509_crt_free(&c->ca);
	}
	mbedtls_net_free(&c->net);
	xfree(c->pauth);
}

/* a failed read counts as the end of the stream */
struct rd { struct conn *c; unsigned char *b; size_t len, cap, pos; int eof; };

#define MAXLINE (100 * 1024)

static int rd_more(struct rd *r)
{
	int n;
	if (r->eof) return 0;
	if (r->pos == r->len) r->pos = r->len = 0;
	if (r->cap - r->len < 4096) { r->cap = r->cap ? r->cap * 2 : 16384; r->b = xrealloc(r->b, r->cap); }
	n = c_read(r->c, r->b + r->len, r->cap - r->len);
	if (n <= 0) { r->eof = 1; return 0; }
	r->len += (size_t)n;
	return 1;
}

static int rd_byte(struct rd *r)
{
	if (r->pos == r->len && !rd_more(r)) return -1;
	return r->b[r->pos++];
}

/* next line without its line end, valid until the next read */
static const unsigned char *rd_line(struct rd *r, size_t *n)
{
	size_t from = 0;
	for (;;) {
		size_t avail = r->len - r->pos;
		const unsigned char *l = r->b + r->pos, *nl = avail > from ? memchr(l + from, '\n', avail - from) : NULL;
		if (nl) {
			size_t k = (size_t)(nl - l);
			if (k >= MAXLINE) return fail(MSG_HEADER_FIELD_LONG, MAXLINE);
			r->pos += k + 1;
			*n = k && l[k - 1] == '\r' ? k - 1 : k;
			return l;
		}
		from = r->len - r->pos;
		if (from >= MAXLINE) return fail(MSG_HEADER_FIELD_LONG, MAXLINE);
		if (!rd_more(r)) return r->c->timed_out ? fail_timeout() : fail(from ? MSG_HEADER_LINE_END : MSG_RESPONSE_EOF);
	}
}

static int take(struct rd *r, unsigned long long n, struct Buf *o, int strict)
{
	while (n) {
		size_t k = r->len - r->pos;
		if (!k) {
			if (rd_more(r)) continue;
			if (r->c->timed_out) { fail_timeout(); return -1; }
			if (!strict) return 0;
			fail(MSG_BODY_CLOSED);
			return -1;
		}
		if (k > n) k = (size_t)n;
		if (o->n + k > body_limit()) { fail(MSG_BODY_LARGE, (unsigned)(body_limit() >> 20)); return -1; }
		bput(o, (const char *)r->b + r->pos, k);
		r->pos += k; n -= k;
	}
	return 0;
}

/* chunk-size line (hex, optional ;ext); -1 if malformed */
static int chunk_size(struct rd *r, unsigned long long *out)
{
	unsigned char t[64];
	size_t n = 0, i, e;
	unsigned long long v = 0;
	int c;
	while ((c = rd_byte(r)) != '\r' && c != ';') {
		if (c < 0) return -1;
		if (n < sizeof t) t[n] = (unsigned char)c;
		n++;
	}
	if (c == ';') while ((c = rd_byte(r)) != '\r') if (c < 0) return -1;
	if (rd_byte(r) != '\n' || n > sizeof t) return -1;
	for (i = 0; i < n && ws(t[i]); i++) {}
	for (e = n; e > i && ws(t[e - 1]); e--) {}
	if (i < e && t[i] == '+') i++;
	if (i == e) return -1;
	for (; i < e; i++) {
		int h = hexv(t[i]);
		if (h < 0 || v > (~0ULL >> 4)) return -1;
		v = v << 4 | (unsigned)h;
	}
	*out = v;
	return 0;
}

static int chunked_body(struct rd *r, struct Buf *o)
{
	for (;;) {
		unsigned long long sz;
		if (chunk_size(r, &sz)) { fail(MSG_BAD_CHUNKS); return -1; }
		if (!sz) {
			int c = rd_byte(r);
			if (c >= 0 && (c != '\r' || ((c = rd_byte(r)) >= 0 && c != '\n'))) { fail(MSG_BAD_CHUNKS); return -1; }
			return 0;
		}
		if (take(r, sz, o, 1)) return -1;
		if (rd_byte(r) != '\r' || rd_byte(r) != '\n') { fail(MSG_BAD_CHUNKS); return -1; }
	}
}

static int bad_status(const char *m)
{
	fail(MSG_BAD_STATUS, m);
	return -1;
}

static int parse_status(const unsigned char *l, size_t n, int *ver10, int *status)
{
	const unsigned char *sp = memchr(l, ' ', n), *c, *ce;
	size_t i;
	for (i = 0; i < n; i++) if (l[i] >= 0x80) return bad_status("the status line is not ASCII");
	if (!sp) return bad_status("the status line has a wrong number of parts");
	if (n < 5 || memcmp(l, "HTTP/", 5)) return bad_status("HTTP version did not start with HTTP/");
	if (sp - l != 8) return bad_status("HTTP version was wrong length");
	if (!isdig(l[5]) || !isdig(l[7])) return bad_status("HTTP version did not match format");
	c = sp + 1;
	ce = memchr(c, ' ', n - (size_t)(c - l));
	if (!ce) ce = l + n;
	if (ce - c != 3 || !isdig(c[0]) || !isdig(c[1]) || !isdig(c[2])) return bad_status("the status code is not 3 digits");
	*ver10 = !memcmp(l + 5, "1.0", 3);
	*status = (c[0] - '0') * 100 + (c[1] - '0') * 10 + (c[2] - '0');
	return 0;
}

/* wide: bytes from 0x80 allowed (Location may hold UTF-8) */
static int value_ok(const char *v, size_t n, int wide)
{
	size_t i;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)v[i];
		if (c != ' ' && c != '\t' && (c < 0x21 || c == 0x7f || (c > 0x7e && !wide))) return 0;
	}
	return 1;
}

static char *hval(const unsigned char *v, size_t n, int wide)
{
	while (n && ws(*v)) { v++; n--; }
	while (n && ws(v[n - 1])) n--;
	return value_ok((const char *)v, n, wide) ? xdupn((const char *)v, n) : NULL;
}

static char *req_value(const char *name, const char *v)
{
	size_t n;
	while (*v == ' ' || *v == '\t') v++;
	n = strlen(v);
	while (n && (v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
	if (!value_ok(v, n, 0)) return fail(MSG_HEADER_VALUE, name, v);
	return xdupn(v, n);
}

static int parse_len(const char *s, unsigned long long *out)
{
	unsigned long long v = 0;
	if (*s == '+') s++;
	if (!*s) return 0;
	for (; *s; s++) {
		if (!isdig(*s) || v > (~0ULL - (unsigned)(*s - '0')) / 10) return 0;
		v = v * 10 + (unsigned)(*s - '0');
	}
	*out = v;
	return 1;
}

enum { H_LOC, H_TAG, H_TE, H_CL, H_CE, H_N };
static const char *const hname[H_N] = {"location", "encrypt-tag", "transfer-encoding", "content-length", "content-encoding"};

struct req { const char *ua, *hwid; struct hlist x; int own; struct Buf *head; };

/* for a repeated name the last custom value counts */
static const char *custom(const struct req *q, const char *name)
{
	int i;
	for (i = q->x.n; i-- > 0;) if (!strcasecmp(q->x.name[i], name)) return q->x.val[i];
	return NULL;
}

static void put_header(struct Buf *b, const char *name, const char *v)
{
	bputs(b, name); bputs(b, ": "); bputs(b, v); bputs(b, "\r\n");
}

/* a custom header replaces a built-in one (Host and Authorization: first host only) */
static void put_own(struct Buf *b, const struct req *q, const char *name, const char *def, int host_bound)
{
	const char *v = !host_bound || q->own ? custom(q, name) : NULL;
	if (v) def = v;
	if (def) put_header(b, name, def);
}

static int is_builtin(const char *n)
{
	static const char *const own[] = {"host", "accept", "user-agent", "x-hwid", "authorization", "proxy-authorization"};
	size_t i;
	for (i = 0; i < sizeof own / sizeof *own; i++) if (!strcasecmp(n, own[i])) return 1;
	return 0;
}

static int send_request(struct conn *c, const struct url *u, const struct req *q)
{
	struct Buf rq = {0};
	char *t = host_hdr(u), *auth = NULL;
	int rc, i, j;
	bputs(&rq, "GET ");
	if (c->abs) { bputs(&rq, "http://"); bputs(&rq, t); }
	bputs(&rq, u->path); bputs(&rq, " HTTP/1.1\r\n");
	put_own(&rq, q, "Host", t, 1);
	xfree(t);
	put_own(&rq, q, "Proxy-Authorization", c->pauth, 1);
	put_own(&rq, q, "Accept", "*/*", 0);
	put_header(&rq, "Connection", "close");
	put_own(&rq, q, "User-Agent", q->ua, 0);
	put_own(&rq, q, "X-HWID", *q->hwid ? q->hwid : NULL, 0);
	if (*u->auth) auth = b64_enc((const unsigned char *)u->auth, strlen(u->auth));
	t = auth ? fmt("Basic %s", auth) : NULL;
	put_own(&rq, q, "Authorization", t, 1);
	xfree(auth); xfree(t);
	for (i = 0; i < q->x.n; i++) {
		if (is_builtin(q->x.name[i])) continue;
		if (!q->own && (!strcasecmp(q->x.name[i], "cookie") || !strcasecmp(q->x.name[i], "proxy-authorization"))) continue;
		for (j = i + 1; j < q->x.n && strcasecmp(q->x.name[i], q->x.name[j]); j++) {}
		if (j == q->x.n) put_header(&rq, q->x.name[i], q->x.val[i]);
	}
	bputs(&rq, "\r\n");
	rc = c_write(c, (const unsigned char *)rq.p, rq.n);
	xfree(rq.p);
	if (rc) fail(MSG_WRITE_FAILED);
	return rc;
}

/* head (may be NULL) keeps the lines as they came */
static void keep_line(struct Buf *head, const unsigned char *l, size_t n)
{
	if (!head) return;
	bput(head, (const char *)l, n);
	bputc(head, '\n');
}

static int read_head(struct rd *r, int *ver10, int *status, char *h[H_N], struct Buf *head)
{
	int seen[H_N] = {0}, cnt = 0, i;
	const unsigned char *l;
	size_t n, k;
	if (!(l = rd_line(r, &n)) || parse_status(l, n, ver10, status)) return -1;
	keep_line(head, l, n);
	for (;;) {
		if (!(l = rd_line(r, &n))) return -1;
		if (!n) return 0;
		keep_line(head, l, n);
		for (k = 0; k < n && l[k] != ':' && tchar(l[k]); k++) {}
		if (k < n && l[k] != ':') continue;
		if (++cnt > 100) { fail(MSG_BAD_HEADERS_MANY); return -1; }
		for (i = 0; i < H_N && k < n; i++) {
			if (!seen[i] && k == strlen(hname[i]) && !strncasecmp((const char *)l, hname[i], k)) {
				seen[i] = 1;
				h[i] = hval(l + k + 1, n - k - 1, i == H_LOC);
			}
		}
	}
}

static int read_body(struct rd *r, int status, int ver10, char *const h[H_N], struct Buf *body)
{
	unsigned long long cl;
	if (status == 204 || status == 304) return 0;
	if (h[H_TE] && *h[H_TE] && !ver10) return chunked_body(r, body);
	if (h[H_CL] && parse_len(h[H_CL], &cl)) {
		if (cl > body_limit()) { fail(MSG_BODY_LARGE, (unsigned)(body_limit() >> 20)); return -1; }
		return take(r, cl, body, 1);
	}
	return take(r, ~0ULL, body, 0);
}

int http_status(void) { return last_status; }
int http_refused(void) { return refused; }

const char *http_reason(int code)
{
	switch (code) {
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 408: return "Request Timeout";
	case 410: return "Gone";
	case 414: return "URI Too Long";
	case 429: return "Too Many Requests";
	case 431: return "Request Header Fields Too Large";
	case 500: return "Internal Server Error";
	case 501: return "Not Implemented";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	case 504: return "Gateway Timeout";
	case 505: return "HTTP Version Not Supported";
	default: return code >= 500 ? "Server Error" : code >= 400 ? "Client Error" : code >= 300 ? "Redirect" : "Status";
	}
}

/* the body, or NULL with the error text set, or with next set to follow a redirect */
static unsigned char *get_once(const struct url *u, const struct req *q, int hops, size_t *blen,
								char *tag, size_t tagcap, struct url *next)
{
	struct conn c;
	struct rd r = {0};
	struct Buf body = {0};
	unsigned char *res = NULL;
	char *h[H_N] = {0};
	int ver10 = 0, status = 0, i;
	if (c_open(&c, u)) { c_close(&c); return NULL; }
	r.c = &c;
	r.b = xmalloc(r.cap = 16384);
	if (q->head) q->head->n = 0;
	if (send_request(&c, u, q) || read_head(&r, &ver10, &status, h, q->head)) goto done;
	last_status = status;
	if (status >= 300 && status < 399) {
		if (hops >= 4) { fail(MSG_REDIRECTS); goto done; }
		if (h[H_LOC]) {
			if (parse_url(h[H_LOC], u, next)) { fail(MSG_REDIRECT_ADDRESS, h[H_LOC]); goto done; }
			if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
				if (u->tls && !next->tls) {
					url_free(next);
					fail(MSG_REDIRECT_DOWNGRADE);
				}
				goto done;
			}
			url_free(next);
		}
	}
	if (h[H_CE] && (!strcmp(h[H_CE], "gzip") || !strcmp(h[H_CE], "x-gzip"))) {
		fail(MSG_CONTENT_ENCODING, h[H_CE]);
		goto done;
	}
	if (read_body(&r, status, ver10, h, &body)) goto done;
	if (h[H_TAG]) snprintf(tag, tagcap, "%s", h[H_TAG]);
	if (!body.p) bputs(&body, "");
	*blen = body.n;
	res = (unsigned char *)body.p;
	body.p = NULL;
done:
	if (!res && c.timed_out) fail_timeout();
	c_close(&c);
	xfree(r.b); xfree(body.p);
	for (i = 0; i < H_N; i++) xfree(h[i]);
	return res;
}

static int name_ok(const char *n)
{
	if (!*n) return 0;
	for (; *n; n++) if (!tchar((unsigned char)*n)) return 0;
	return 1;
}

/* the contradiction of two headers, or of a header and hwid or ua (heap text) */
static char *clash(char *a, const char *n2, const char *v2)
{
	char *b = fmt("header %s %s", n2, v2), *r = fmt(MSG_CONFLICT, a, b);
	xfree(a);
	xfree(b);
	return r;
}

/* NULL if the headers can be sent, else the reason (heap text): a bad name or value, Connection, a name given twice */
static char *list_problem(const struct hlist *x)
{
	int i, j;
	for (i = 0; i < x->n; i++) {
		char *v;
		if (!name_ok(x->name[i])) return fmt(MSG_HEADER_NAME, x->name[i]);
		if (!(v = req_value(x->name[i], x->val[i]))) return xdup(last_error());
		xfree(v);
		if (!strcasecmp(x->name[i], "connection") || !strcasecmp(x->name[i], "content-length") || !strcasecmp(x->name[i], "transfer-encoding"))
			return fmt(MSG_HEADER_FORBIDDEN, x->name[i]);
		for (j = 0; j < i; j++)
			if (!strcasecmp(x->name[j], x->name[i]))
				return clash(fmt("header %s %s", x->name[j], x->val[j]), x->name[i], x->val[i]);
	}
	return NULL;
}

/* NULL if the request can be made, else the reason (heap text). ua and hwid: as given, empty or NULL for none; x may be NULL.
	Besides list_problem: a bad ua or hwid, a header that sets the same as ua or hwid. */
char *header_problem(const struct hlist *x, const char *ua, const char *hwid)
{
	static const struct hlist none = {NULL, NULL, 0};
	char *v, *e;
	int i;
	if (ua && *ua) { if (!(v = req_value("User-Agent", ua))) return xdup(last_error()); xfree(v); }
	if (hwid && *hwid) { if (!(v = req_value("X-HWID", hwid))) return xdup(last_error()); xfree(v); }
	if (!x) x = &none;
	if ((e = list_problem(x)) != NULL) return e;
	for (i = 0; i < x->n; i++) {
		int is_hw = !strcasecmp(x->name[i], "x-hwid");
		if ((is_hw && hwid && *hwid) || (!strcasecmp(x->name[i], "user-agent") && ua && *ua))
			return clash(fmt("%s %s", is_hw ? "hwid" : "ua", is_hw ? hwid : ua), x->name[i], x->val[i]);
	}
	return NULL;
}

static int take_extra(struct req *q, const struct hlist *x)
{
	int i;
	char *bad;
	const char **nm, **vl;
	if (!x || !x->n) return 0;
	if ((bad = list_problem(x)) != NULL) { fail("%s", bad); xfree(bad); return -1; }
	nm = xmalloc(sizeof *nm * x->n);
	vl = xmalloc(sizeof *vl * x->n);
	q->x.name = nm; q->x.val = vl;
	for (i = 0; i < x->n; i++) {
		nm[i] = x->name[i];
		vl[i] = req_value(x->name[i], x->val[i]);
		q->x.n++;
	}
	return 0;
}

static void free_extra(struct req *q)
{
	int i;
	for (i = 0; i < q->x.n; i++) xfree((char *)q->x.val[i]);
	xfree((void *)q->x.name); xfree((void *)q->x.val);
}

static int same_origin(const struct url *a, const struct url *b)
{
	return a->tls == b->tls && a->port == b->port && !strcasecmp(a->host, b->host);
}

/* the address is shown cut at 100 bytes, a cut character becomes U+FFFD */
void *bad_url(const char *url)
{
	size_t n = strlen(url), shown;
	char *t = utf8_lossy((const unsigned char *)url, n > 100 ? 100 : n, &shown);
	void *r = fail(MSG_INVALID_URL, t, n > 100 ? "..." : "");
	xfree(t);
	return r;
}

unsigned char *http_get(const char *url, const char *ua, const char *hwid, const struct hlist *extra, size_t *blen,
						char *tag, size_t tagcap, struct Buf *head)
{
	struct url u, next, first;
	struct req q = {0};
	char *uav = req_value("User-Agent", ua), *hwv = uav ? req_value("X-HWID", hwid) : NULL;
	unsigned char *res = NULL;
	int hops;
	tag[0] = 0;
	last_status = 0;
	refused = 0;
	deadline_at = lim_total_ms ? now_ms() + lim_total_ms : 0;
	if (!hwv) { xfree(uav); return NULL; }
	q.ua = uav; q.hwid = hwv; q.own = 1; q.head = head;
	if (take_extra(&q, extra)) { free_extra(&q); xfree(uav); xfree(hwv); return NULL; }
	if (parse_url(url, NULL, &u)) { free_extra(&q); xfree(uav); xfree(hwv); return bad_url(url); }
	memset(&first, 0, sizeof first);
	first.host = xdup(u.host); first.port = u.port; first.tls = u.tls;
	for (hops = 0;; hops++) {
		memset(&next, 0, sizeof next);
		res = get_once(&u, &q, hops, blen, tag, tagcap, &next);
		url_free(&u);
		if (res || !next.host) break;
		u = next;
		q.own = same_origin(&first, &u);
	}
	xfree(first.host);
	free_extra(&q); xfree(uav); xfree(hwv);
	return res;
}

#endif
