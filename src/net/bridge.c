#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_BRIDGE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <signal.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#endif
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "version.h"

#define DEFAULT_PORT "8166"
#define HEAD_MAX 16384
#define SEND_MS 30000               /* drop a client that takes nothing for this long */
/* Test-only overrides for the total request limits in milliseconds. */
#ifndef HPWNR_TEST_BRIDGE_HEAD_MS
#define HPWNR_TEST_BRIDGE_HEAD_MS 15000
#endif
#ifndef HPWNR_TEST_BRIDGE_FETCH_MS
#define HPWNR_TEST_BRIDGE_FETCH_MS 60000
#endif
#define HEAD_MS HPWNR_TEST_BRIDGE_HEAD_MS
#define FETCH_MS HPWNR_TEST_BRIDGE_FETCH_MS
#define FETCH_MAX ((size_t)8 << 20) /* the largest provider answer */

struct job { mbedtls_net_context net; };
struct out { char *p; size_t n; };

static volatile sig_atomic_t stop;
static char g_port[8], g_lan[16];
static int g_open; /* lan mode */
#ifdef HPWNR_EXPORT
static int g_cli = 1; /* 0 when a program started the bridge: no printing, no Ctrl+C handler */
static hpwnr_settings g_set;
static int g_has_set;
static volatile int g_cancel; /* ends the requests that wait for the network */
static hpwnr_bridge_cb g_cb;
static void *g_cb_user;
static HPWNR_TLS unsigned long long t_start; /* when this thread took its request */
#else
#define g_cli 1
#endif

static void on_signal(int sig) { (void)sig; FLAG_SET(&stop, 1); }

/* GUI-managed CLI bridges accept an explicit stop command on stdin. */
static void stop_reader(void *arg)
{
	char line[64];
	(void)arg;
	while (fgets(line, sizeof line, stdin)) {
		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (!strcmp(p, "stop\n") || !strcmp(p, "stop\r\n") || !strcmp(p, "stop")) {
			FLAG_SET(&stop, 1);
			break;
		}
	}
}

static void nap(unsigned ms)
{
#ifdef _WIN32
	Sleep(ms);
#else
	struct timespec t;
	t.tv_sec = ms / 1000;
	t.tv_nsec = (long)(ms % 1000) * 1000000L;
	nanosleep(&t, NULL);
#endif
}

/* parameters follow '?' or sit in the path; in the path form a '?' belongs to the link */
static void param_region(const char *target, const char **p, size_t *n)
{
	const char *s = target + (*target == '/'), *q = strchr(s, '?');
	if (q && !memchr(s, '=', (size_t)(q - s))) s = q + 1;
	*p = s;
	*n = strlen(s);
}

static int is_sp(int c) { return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r'; }

/* 200 for HTTP/0.x and 1.x, 505 for newer, 400 if it is not a version */
static int version_status(const unsigned char *v, size_t n)
{
	size_t i = 5, a;
	unsigned long major = 0;
	if (n < 8 || memcmp(v, "HTTP/", 5)) return 400;
	for (a = i; i < n && isdig(v[i]); i++) if (major < 100000) major = major * 10 + (unsigned)(v[i] - '0');
	if (i == a || i >= n || v[i] != '.') return 400;
	for (a = ++i; i < n && isdig(v[i]); i++) {}
	if (i == a || i != n) return 400;
	return major >= 2 ? 505 : 200;
}

static int parse_line(const unsigned char *b, size_t n, char **target)
{
	const unsigned char *w[3] = {0};
	size_t wl[3] = {0}, i = 0;
	int nw = 0, st;
	if (memchr(b, 0, n)) return 400;
	while (i < n) {
		size_t s;
		while (i < n && is_sp(b[i])) i++;
		if (i == n) break;
		for (s = i; i < n && !is_sp(b[i]); i++) {}
		if (nw < 3) { w[nw] = b + s; wl[nw] = i - s; }
		nw++;
	}
	if (nw != 3) return 400;
	st = version_status(w[2], wl[2]);
	if (st != 200) return st;
	if (wl[0] != 3 || memcmp(w[0], "GET", 3)) return 501;
	*target = xdupn((const char *)w[1], wl[1]);
	return 200;
}

/* length of the request head, 0 if incomplete */
static size_t head_len(const unsigned char *b, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		if (b[i] != '\n') continue;
		if (i + 1 < n && b[i + 1] == '\n') return i + 2;
		if (i + 2 < n && b[i + 1] == '\r' && b[i + 2] == '\n') return i + 3;
	}
	return 0;
}

/* thread-safe gmtime and localtime */
static struct tm *tm_of(time_t t, struct tm *buf, int local)
{
#ifdef _WIN32
	struct tm *r = local ? localtime(&t) : gmtime(&t);
	if (!r) return NULL;
	*buf = *r;
	return buf;
#else
	return local ? localtime_r(&t, buf) : gmtime_r(&t, buf);
#endif
}

static void http_date(char *b, size_t cap)
{
	static const char *const wd[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
	static const char *const mo[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
	struct tm tv, *g = tm_of(time(NULL), &tv, 0);
	if (!g) { snprintf(b, cap, "Thu, 01 Jan 1970 00:00:00 GMT"); return; }
	snprintf(b, cap, "%s, %02d %s %04d %02d:%02d:%02d GMT", wd[g->tm_wday % 7], g->tm_mday % 100, mo[g->tm_mon % 12],
				(g->tm_year + 1900) % 10000, g->tm_hour % 100, g->tm_min % 100, g->tm_sec % 100);
}

static void clock_hms(char *b, size_t cap)
{
	struct tm tv, *l = tm_of(time(NULL), &tv, 1);
	if (!l) { snprintf(b, cap, "--:--:--"); return; }
	snprintf(b, cap, "%02d:%02d:%02d", l->tm_hour % 100, l->tm_min % 100, l->tm_sec % 100);
}

static void set_out(struct out *o, int code, const char *body, size_t bn)
{
	char date[48], head[400];
	int hn;
	http_date(date, sizeof date);
	hn = snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\nServer: hpwnr/" VERSION "\r\nDate: %s\r\n"
					"Content-Type: text/plain; charset=utf-8\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
					code, code == 200 ? "OK" : http_reason(code), date, (unsigned long)bn);
	xfree(o->p);
	o->p = xmalloc((size_t)hn + bn + 1);
	memcpy(o->p, head, (size_t)hn);
	memcpy(o->p + hn, body, bn);
	o->n = (size_t)hn + bn;
}

static void set_error(struct out *o, int code, const char *detail)
{
	char *body = fmt("%d %s\n%s%s", code, http_reason(code), detail ? detail : "", detail ? "\n" : "");
	set_out(o, code, body, strlen(body));
	xfree(body);
}

/* a request to the bridge itself only wastes a slot */
static int is_self(const char *url)
{
	struct url u;
	int r;
	memset(&u, 0, sizeof u);
	if (parse_url(url, NULL, &u)) return 0;
	r = u.port == (unsigned)atoi(g_port)
		&& (!strcmp(u.host, "localhost") || !strncmp(u.host, "127.", 4) || !strcmp(u.host, "::1") || !strcmp(u.host, "0.0.0.0")
			|| (g_lan[0] && !strcmp(u.host, g_lan)));
	url_free(&u);
	return r;
}

/* the console line, or the callback of a program */
static void log_result(const char *what, int code, const char *res)
{
	char *w = log_text(what, strlen(what), 200), hms[16];
	if (g_cli) {
		clock_hms(hms, sizeof hms);
		oprint("[%s] %s%s -> %s\n", hms, strcmp(w, "-") ? "GET " : "", w, res);
	}
#ifdef HPWNR_EXPORT
	cb_lock();
	if (g_cb) {
		hpwnr_bridge_event ev;
		ev.url = w;
		ev.status = code;
		ev.text = res;
		ev.ms = t_start ? (unsigned)(now_ms() - t_start) : 0;
		g_cb(g_cb_user, &ev);
	}
	cb_unlock();
#else
	(void)code;
#endif
	xfree(w);
}

static void refuse(struct out *o, int code, const char *detail, const char *what, const char *why)
{
	char res[96];
	set_error(o, code, detail);
	snprintf(res, sizeof res, "%d %s", code, why);
	log_result(what, code, res);
}

enum bridge_reason { BR_MISSING_URL, BR_INVALID_URL, BR_OWN_ADDRESS, BR_BAD_HOST };
static const char *bridge_reason_text(enum bridge_reason why)
{
	static const char *const text[] = {"missing url", "invalid url", "own address", "bad Host"};
	return text[why];
}

/* 1 if the url parameter can be fetched, else 0 with an error answer set */
static int request_url(struct out *o, const char *target, const char *url)
{
	char detail[160];
	struct url u;
	if (!url) {
		snprintf(detail, sizeof detail, MSG_BRIDGE_MISSING_URL, g_port);
		refuse(o, 400, detail, target, bridge_reason_text(BR_MISSING_URL));
		return 0;
	}
	if (!parse_url(url, NULL, &u)) {
		url_free(&u);
	} else {
		bad_url(url);
		refuse(o, 400, last_error(), url, bridge_reason_text(BR_INVALID_URL));
		return 0;
	}
	if (is_self(url)) {
		refuse(o, 400, MSG_BRIDGE_OWN_ADDRESS, url, bridge_reason_text(BR_OWN_ADDRESS));
		return 0;
	}
	return 1;
}

/* provider status (2xx, 4xx, 5xx) or 502; returns the status sent */
static int pass_on(struct out *o, const unsigned char *body, size_t n, int st)
{
	if (st >= 200 && st < 300) {
		set_out(o, 200, (const char *)body, n);
		return 200;
	}
	if (st >= 400 && st < 600) {
		set_out(o, st, (const char *)body, n);
	} else {
		char *d = fmt(MSG_BRIDGE_PROVIDER_STATUS, st);
		set_error(o, 502, d);
		xfree(d);
		return 502;
	}
	return st;
}

/* Canonical bridge formats use underscores: converter[_uri][_b64].  The converter
	names are mutually exclusive and the suffixes have one fixed order. */
static int format_find(const char *f)
{
	char *l = lower(f), *part, *save = NULL;
	int ops = 0, stage = 0, converter = 0;
	for (part = strtok_r(l, "_", &save); part; part = strtok_r(NULL, "_", &save)) {
		if (!strcmp(part, "sb")) {
			if (stage || converter) { ops = -1; break; }
			converter = 1; ops |= CV_SINGBOX; stage = 1;
		} else if (!strcmp(part, "mh")) {
			if (stage || converter) { ops = -1; break; }
			converter = 1; ops |= CV_MIHOMO; stage = 1;
		} else if (!strcmp(part, "uri")) {
			if (stage > 1) { ops = -1; break; }
			ops |= CV_LINKS; stage = 2;
		} else if (!strcmp(part, "b64")) {
			if (stage > 2) { ops = -1; break; }
			ops |= CV_B64; stage = 3;
		} else if (!*part) { ops = -1; break; }
		else { ops = -1; break; }
	}
	xfree(l);
	return ops;
}

/* the word of the format that this build does not have, or NULL */
static const char *no_format(int ops)
{
	(void)ops;
#ifdef HPWNR_NO_URI
	if (ops & CV_LINKS) return "uri";
#endif
#ifdef HPWNR_NO_SINGBOX
	if (ops & CV_SINGBOX) return "sb";
#endif
#ifdef HPWNR_NO_MIHOMO
	if (ops & CV_MIHOMO) return "mh";
#endif
#if defined(HPWNR_CFG_NO_CONVERT) || defined(HPWNR_NO_BASE64)
	if (ops & CV_B64) return "b64";
#endif
	return NULL;
}

#ifndef HPWNR_CFG_NO_CONVERT
/* the converted answer, or 502; the memory of the converter is freed here, the answer is built after that */
static int answer_converted(struct out *o, const unsigned char *body, size_t n, int ops, size_t *outn)
{
	const char *conv;
	char *copy = NULL;
	int ok;
	if (track_begin()) { set_error(o, 503, MSG_BRIDGE_OOM); return 503; }
	conv = cv_apply(body, n, ops, outn, &ok);
	if (ok && (copy = malloc(*outn + 1)) != NULL) memcpy(copy, conv, *outn);
	track_end();
	if (!copy) { set_error(o, ok ? 503 : 502, ok ? MSG_BRIDGE_OOM : MSG_NOT_CONVERTED); return ok ? 503 : 502; }
	set_out(o, 200, copy, *outn);
	free(copy);
	return 200;
}
#endif

#define MAX_H 16

/* What a bridge address says. The words are read with the rules of the command line (rules.c): hwid, ua, h (a header),
	f (the format of the answer) and url; a name that is not known is a warning. Warnings go to the console, an error is the answer 400. */
struct query {
	struct slot url, hwid, ua, f;
	struct hlist hdr;
	const char *hname[MAX_H], *hval[MAX_H];
	int ops;
	char **heap;
	size_t nheap, cheap;
	struct notes notes;
};

static char *keep(struct query *q, char *s)
{
	q->heap = vec_room(q->heap, q->nheap, &q->cheap, sizeof *q->heap);
	q->heap[q->nheap++] = s;
	return s;
}

/* h=name:value */
static void query_header(struct query *q, char *v, int state)
{
	char *c = state == VAL_GIVEN ? strchr(v, ':') : NULL;
	int k;
	if (!c || c == v) { rule_needs_pair(&q->notes, "h"); return; }
	*c++ = 0;
	while (*c == ' ' || *c == '\t') c++;
	for (k = 0; k < q->hdr.n && strcasecmp(q->hdr.name[k], v); k++) {}
	if (k == q->hdr.n && k == MAX_H) note_err(&q->notes, xdup(MSG_TOO_MANY_H));
	else rule_header(&q->notes, &q->hdr, v, c, '=');
}

static void query_word(struct query *q, const struct word *w, const char *name, char *v, int state)
{
	int ops;
	switch (w->id) {
	case W_URL: rule_value(&q->notes, &q->url, name, v, state, '='); break;
	case W_HWID: rule_value(&q->notes, &q->hwid, name, v, state, '='); break;
	case W_UA: rule_value(&q->notes, &q->ua, name, v, state, '='); break;
	case W_HEADER: query_header(q, v, state); break;
	case W_FORMAT:
		if (state != VAL_GIVEN) rule_needs_value(&q->notes, name, state);
		else if ((ops = format_find(v)) >= 0) rule_value(&q->notes, &q->f, name, mode_name(ops), state, '=');
		/* Unknown formats are ignored; without a known format the answer is not converted. */
		break;
	}
}

static void query_parse(struct query *q, const char *ps, size_t pn)
{
	const char *end = ps + pn;
	memset(q, 0, sizeof *q);
	q->hdr.name = q->hname;
	q->hdr.val = q->hval;
	while (ps < end) {
		const char *amp = memchr(ps, '&', (size_t)(end - ps)), *pe = amp ? amp : end, *eq = memchr(ps, '=', (size_t)(pe - ps)), *ne = eq ? eq : pe;
		size_t nl = (size_t)(ne - ps);
		char *name = nl ? keep(q, xdupn(ps, nl)) : NULL;
		const struct word *w = name ? word_find(name, IN_QUERY) : NULL;
		if (name && !w) {
			rule_unknown(&q->notes, name);
		} else if (w) {
			size_t dn;
			char *v = eq ? keep(q, pct_decode(eq + 1, (size_t)(pe - eq - 1), &dn, w->id != W_URL, 1)) : NULL;
			query_word(q, w, name, v, !eq ? VAL_MISSING : *skip_ws(v) ? VAL_GIVEN : VAL_EMPTY);
		}
		ps = amp ? amp + 1 : end;
	}
	q->ops = q->f.val ? format_find(q->f.val) : 0;
}

static void query_free(struct query *q)
{
	size_t k;
	for (k = 0; k < q->nheap; k++) xfree(q->heap[k]);
	notes_free(&q->notes);
	xfree(q->heap);
}

static void log_warning(const char *text)
{
	char hms[16];
	if (!g_cli) return;
	clock_hms(hms, sizeof hms);
	oprint("[%s] warning: %s\n", hms, text);
}

static void answer_fetch(struct out *o, const char *url, const struct query *q)
{
	size_t n = 0;
	char res[256];
	unsigned char *body = do_fetch(url, q->ua.val ? q->ua.val : "", q->hwid.val ? q->hwid.val : "", q->hdr.n ? &q->hdr : NULL, &n, NULL);
	int st = body ? http_status() : 0, code, ops = q->ops;
#ifdef HPWNR_CFG_NO_CONVERT
	(void)ops;
#endif
	if (!body) {
		const char *e = last_error();
		char *t = log_text(e, strlen(e), 200);
		code = http_refused() ? 400 : 502;
		set_error(o, code, e);
		snprintf(res, sizeof res, code == 400 ? "400 %s" : "error: %s", t);
		xfree(t);
#ifndef HPWNR_CFG_NO_CONVERT
	} else if (ops && st >= 200 && st < 300) {
		size_t cn = 0;
		code = answer_converted(o, body, n, ops, &cn);
		if (code == 200) snprintf(res, sizeof res, "200, %lu bytes, f=%s", (unsigned long)cn, mode_name(ops));
		else snprintf(res, sizeof res, "%d, f=%s failed", code, mode_name(ops));
#endif
	} else {
		code = pass_on(o, body, n, st);
		snprintf(res, sizeof res, "%d, %lu bytes", code, (unsigned long)n);
	}
	log_result(url, code, res);
	xfree(body);
}

static void answer_get(struct out *o, const char *target)
{
	const char *ps, *no;
	size_t pn, k;
	char *hp;
	struct query q;
	param_region(target, &ps, &pn);
	query_parse(&q, ps, pn);
	if (q.notes.nerr || q.notes.ninfo) {
		const char *message = q.notes.nerr ? q.notes.err[0] : q.notes.info[0];
		refuse(o, q.notes.ninfo && !q.notes.nerr ? 501 : 400, message, target, message);
	} else if (request_url(o, target, q.url.val)) {
		hp = header_problem(&q.hdr, q.ua.val, q.hwid.val);
		if ((no = no_format(q.ops)) != NULL) {
			char *why = fmt(MSG_NOT_INCLUDED, no);
			refuse(o, 501, why, q.url.val, why);
			xfree(why);
		} else if (hp) {
			refuse(o, 400, hp, q.url.val, hp);
		} else {
			for (k = 0; k < (size_t)q.notes.nwarn; k++) log_warning(q.notes.warn[k]);
			answer_fetch(o, q.url.val, &q);
		}
		xfree(hp);
	}
	query_free(&q);
}

/* only A-Z a-z 0-9 - . _ ~ stay */
static char *pct_encode(const char *s)
{
	static const char hex[] = "0123456789ABCDEF";
	char *r = xmalloc(strlen(s) * 3 + 1), *w = r;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (isalnum_(c) || c == '-' || c == '.' || c == '_' || c == '~') {
			*w++ = (char)c;
		} else {
			*w++ = '%';
			*w++ = hex[c >> 4];
			*w++ = hex[c & 15];
		}
	}
	*w = 0;
	return r;
}

static char *add_param(char *link, const char *name, const char *value)
{
	char *e = pct_encode(value), *r = fmt("%s&%s=%s", link, name, e);
	xfree(e);
	xfree(link);
	return r;
}

char *bridge_link(const char *url, const char *hwid, const char *ua, const struct hlist *hdr, const char *format, int port, const char *host)
{
	const char *h = host && *host ? host : "127.0.0.1";
	char *shown = strchr(h, ':') && *h != '[' ? fmt("[%s]", h) : xdup(h);
	char *e = pct_encode(url), *r = fmt("http://%s:%d/url=%s", shown, port ? port : atoi(DEFAULT_PORT), e);
	int i;
	xfree(e); xfree(shown);
	if (hwid[0]) r = add_param(r, "hwid", hwid);
	if (ua[0]) r = add_param(r, "ua", ua);
	for (i = 0; hdr && i < hdr->n; i++) {
		char *nv = fmt("%s:%s", hdr->name[i], hdr->val[i]);
		r = add_param(r, "h", nv);
		xfree(nv);
	}
	if (format) {
		char *t = fmt("%s&f=%s", r, format);
		xfree(r);
		r = t;
	}
	return r;
}

/* copy of a request header, NULL if absent */
static char *head_value(const unsigned char *in, size_t hl, const char *name)
{
	size_t nl = strlen(name), i = 0, e;
	while (i < hl && in[i] != '\n') i++;
	for (i++; i < hl; i = e + 1) {
		for (e = i; e < hl && in[e] != '\n'; e++) {}
		if (e - i > nl && in[i + nl] == ':' && !strncasecmp((const char *)in + i, name, nl)) {
			const unsigned char *v = in + i + nl + 1;
			size_t n = e - i - nl - 1;
			while (n && (*v == ' ' || *v == '\t')) { v++; n--; }
			while (n && (v[n - 1] == '\r' || v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
			return xdupn((const char *)v, n);
		}
	}
	return NULL;
}

/* a Host that is not an address, localhost or a local name is refused (DNS rebinding) */
static int host_ok(const char *h)
{
	size_t n, i;
	int digits = 1;
	if (*h == '[') return 1;
	n = strcspn(h, ":");
	if (!n) return 0;
	for (i = 0; i < n; i++) if (!isdig(h[i]) && h[i] != '.') digits = 0;
	if (digits || !memchr(h, '.', n)) return 1;
	return n > 6 && !strncasecmp(h + n - 6, ".local", 6);
}

static void answer(struct out *o, const unsigned char *in, size_t hl)
{
	const unsigned char *nl = memchr(in, '\n', hl);
	char *target = NULL, *host;
	int st = parse_line(in, (size_t)(nl - in), &target);
	if (st != 200) {
		set_error(o, st, NULL);
		log_result("-", st, st == 501 ? "501 only GET is served" : st == 505 ? "505 http version" : "400 bad request line");
		return;
	}
	host = head_value(in, hl, "Host");
	if (host && !host_ok(host)) refuse(o, 403, MSG_BRIDGE_BAD_HOST, target, bridge_reason_text(BR_BAD_HOST));
	else answer_get(o, target);
	xfree(host);
	xfree(target);
}

static void send_all(mbedtls_net_context *net, const char *p, size_t n)
{
	size_t off = 0;
	mbedtls_net_set_nonblock(net);
	while (off < n) {
		int r = mbedtls_net_send(net, (const unsigned char *)p + off, n - off);
		if (r > 0) off += (size_t)r;
		else if (r != MBEDTLS_ERR_SSL_WANT_WRITE || net_wait(net->fd, 1, SEND_MS) <= 0) return;
	}
}

static void handle(void *arg)
{
	struct job *j = arg;
	unsigned char in[HEAD_MAX];
	size_t inn = 0;
	struct out o = {0};
	unsigned long long end = now_ms() + HEAD_MS;
#ifdef HPWNR_EXPORT
	t_start = now_ms();
	if (g_has_set) { capture_settings(&g_set); http_call(&g_set); }
#endif
	http_limits(FETCH_MS, FETCH_MAX, g_open);
	for (;;) {
		size_t hl = head_len(in, inn);
		unsigned long long t;
		int r;
		if (hl) { answer(&o, in, hl); break; }
		if (inn >= HEAD_MAX) { set_error(&o, memchr(in, '\n', inn) ? 431 : 414, NULL); break; }
		t = now_ms();
		if (t >= end) { set_error(&o, 408, NULL); break; }
		if (FLAG_GET(&stop)) break;
		r = net_recv_timeout(&j->net, in + inn, HEAD_MAX - inn, (uint32_t)(end - t));
		if (r > 0) inn += (size_t)r;
		else if (r != MBEDTLS_ERR_SSL_TIMEOUT) break; /* the client left */
	}
	if (o.p) send_all(&j->net, o.p, o.n);
	xfree(o.p);
	mbedtls_net_free(&j->net);
	xfree(j);
	thread_count(-1);
}

/* no thread: a short answer */
static void too_busy(struct job *j)
{
	struct out o = {0};
	static time_t logged;
	time_t now = time(NULL);
	set_error(&o, 503, MSG_BRIDGE_BUSY);
	mbedtls_net_set_nonblock(&j->net);
	mbedtls_net_send(&j->net, (const unsigned char *)o.p, o.n);
	if (now != logged) { logged = now; log_result("-", 503, "503 no thread for the request"); }
	xfree(o.p);
	mbedtls_net_free(&j->net);
	xfree(j);
}

/* 0 if there was a connection */
static int accept_one(mbedtls_net_context *lsn)
{
	struct job *j = xmalloc(sizeof *j);
	mbedtls_net_init(&j->net);
	if (mbedtls_net_accept(lsn, &j->net, NULL, 0, NULL) != 0) { xfree(j); return -1; }
	thread_count(1);
	if (thread_start(handle, j)) { thread_count(-1); too_busy(j); }
	return 0;
}

/* local address used for the internet (sends nothing) */
static int lan_ip(char *out, size_t cap)
{
	mbedtls_net_context c;
	struct sockaddr_in a;
#ifdef _WIN32
	int len = sizeof a;
#else
	socklen_t len = sizeof a;
#endif
	int ok = 0;
	mbedtls_net_init(&c);
	if (mbedtls_net_connect(&c, "8.8.8.8", "80", MBEDTLS_NET_PROTO_UDP) == 0
		&& getsockname(c.fd, (struct sockaddr *)&a, &len) == 0 && a.sin_family == AF_INET) {
		const unsigned char *b = (const unsigned char *)&a.sin_addr;
		snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
		ok = 1;
	}
	mbedtls_net_free(&c);
	return ok;
}

static const char *listen_error(int r)
{
	if (r == MBEDTLS_ERR_NET_BIND_FAILED || r == MBEDTLS_ERR_NET_LISTEN_FAILED) return MSG_BRIDGE_PORT_BUSY;
	if (r == MBEDTLS_ERR_NET_SOCKET_FAILED) return MSG_BRIDGE_NO_SOCKET;
	return MSG_BRIDGE_NETWORK;
}

#ifdef _WIN32
/* bind by hand: mbedtls uses SO_REUSEADDR, which lets another program take a busy port on Windows */
static int bind_all(mbedtls_net_context *c, const char *port, int lan)
{
	WSADATA w;
	struct sockaddr_in a;
	SOCKET s;
	if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return MBEDTLS_ERR_NET_SOCKET_FAILED;
	s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (s == INVALID_SOCKET) return MBEDTLS_ERR_NET_SOCKET_FAILED;
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(lan ? INADDR_ANY : INADDR_LOOPBACK);
	a.sin_port = htons((unsigned short)atoi(port));
	if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { closesocket(s); return MBEDTLS_ERR_NET_BIND_FAILED; }
	if (listen(s, SOMAXCONN) != 0) { closesocket(s); return MBEDTLS_ERR_NET_LISTEN_FAILED; }
	c->fd = (int)s;
	return 0;
}
#endif

static int port_ok(const char *s, char *out)
{
	unsigned long v = 0;
	size_t i, n = strlen(s);
	if (!n || n > 5) return 0;
	for (i = 0; i < n; i++) {
		if (!isdig(s[i])) return 0;
		v = v * 10 + (unsigned)(s[i] - '0');
	}
	if (v > 65535) return 0;
	sprintf(out, "%lu", v);
	return 1;
}

static void (*old_int)(int);
static void (*old_term)(int);
#ifdef SIGPIPE
static void (*old_pipe)(int);
#endif

/* lan: all addresses of this machine, else only 127.0.0.1 */
static int listen_on(mbedtls_net_context *lsn, char *port, int lan)
{
	int r;
	mbedtls_net_init(lsn);
#ifdef _WIN32
	r = bind_all(lsn, port, lan);
#else
	r = mbedtls_net_bind(lsn, lan ? "0.0.0.0" : "127.0.0.1", port, MBEDTLS_NET_PROTO_TCP);
	if (r == 0) listen(lsn->fd, 128); /* mbedtls queues 10, bursts need more */
#endif
	if (r != 0) {
		report(HPWNR_MSG_ERROR, MSG_BRIDGE_LISTEN, port, listen_error(r), -r);
		return -1;
	}
	if (!strcmp(port, "0")) { /* port 0: report the chosen port */
		struct sockaddr_in a;
#ifdef _WIN32
		int len = sizeof a;
#else
		socklen_t len = sizeof a;
#endif
		if (getsockname(lsn->fd, (struct sockaddr *)&a, &len) == 0) snprintf(port, 8, "%u", (unsigned)ntohs(a.sin_port));
	}
	if (g_cli) {
		old_int = signal(SIGINT, on_signal);
#ifdef SIGTERM
		old_term = signal(SIGTERM, on_signal);
#endif
		if (!stdin_is_terminal()) thread_start(stop_reader, NULL);
	}
#ifdef SIGPIPE
	old_pipe = signal(SIGPIPE, SIG_IGN);
#endif
	if (lan && !lan_ip(g_lan, sizeof g_lan)) g_lan[0] = 0;
	if (!g_cli) return 0;
	if (lan) {
		oprint(MSG_LISTEN_LAN, port, port);
		if (g_lan[0]) oprint("%s:%s\n", g_lan, port);
		oprint(MSG_LISTEN_LAN_WARN);
	} else {
		oprint(MSG_LISTEN_LOCAL, port);
	}
	oprint(MSG_CTRL_C);
	return 0;
}

static void serve(mbedtls_net_context *lsn)
{
	int r, i, fails = 0;
	while (!FLAG_GET(&stop)) {
		r = mbedtls_net_poll(lsn, MBEDTLS_NET_POLL_READ, 250);
		if (r > 0) {
			if (accept_one(lsn)) nap(50);
		} else if (r < 0 && r != MBEDTLS_ERR_SSL_WANT_READ && ++fails > 100) {
			report(HPWNR_MSG_ERROR, MSG_BRIDGE_SOCKET_FAILED);
			break;
		}
		if (r >= 0) fails = 0;
	}
	for (i = 0; i < 20 && thread_count(0); i++) nap(50); /* a request that is nearly done may finish */
}

/* the words after bridge: lan and a port, in any order, each once. The first word that is neither (or comes twice) and all
	the words after it are not known. A number out of range, where a port is expected, is an error. */
static int bridge_words(int argc, char **args, char *port, int *lan, int final)
{
	int i, have_port = 0, rest = 0;
	for (i = 0; i < argc; i++) {
		const char *a = args[i];
		if (!rest && is_word(a, W_LAN) && !*lan) { *lan = 1; continue; }
		if (!rest && !have_port && *a && strspn(a, "0123456789") == strlen(a)) {
			if (port_ok(a, port)) { have_port = 1; continue; }
			if (!final) report(HPWNR_MSG_ERROR, MSG_BRIDGE_PORT, a);
			return 1;
		}
		rest = 1;
		if (final) report(HPWNR_MSG_ERROR, MSG_UNKNOWN, a);
	}
	return 0;
}

/* bridge [port] [lan], in any order */
int run_bridge(int argc, char **args)
{
	mbedtls_net_context lsn;
	char port[8] = DEFAULT_PORT;
	int lan = 0;
	if (argc && is_word(args[0], W_HELP)) { print_help(); return 0; }
	if (bridge_words(argc, args, port, &lan, 0)) return 1;
	lan = 0;
	bridge_words(argc, args, port, &lan, 1);
	FLAG_SET(&stop, 0);
#ifdef HPWNR_EXPORT
	g_cli = 1;
	g_has_set = 0;
#endif
	mbedtls_ssl_list_ciphersuites(); /* fills a table once, not from two threads */
	g_lan[0] = 0;
	g_open = lan;
	if (listen_on(&lsn, port, lan)) return 1;
	memcpy(g_port, port, sizeof g_port);
	serve(&lsn);
	signal(SIGINT, old_int);
#ifdef SIGTERM
	signal(SIGTERM, old_term);
#endif
#ifdef SIGPIPE
	signal(SIGPIPE, old_pipe);
#endif
	oprint(MSG_STOPPED);
	mbedtls_net_free(&lsn);
	return 0;
}
/* library API: start/stop, settings, worker thread */
#include "bridge_lib.inc"
#endif
