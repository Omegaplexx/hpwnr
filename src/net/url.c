#include "hpwnr.h"

#ifndef HPWNR_NO_NET
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void url_free(struct url *u)
{
	xfree(u->host); xfree(u->auth); xfree(u->path);
	memset(u, 0, sizeof *u);
}

static int slash(int c) { return c == '/' || c == '\\'; }

static int has_scheme(const char *s)
{
	if (!isalpha_(*s)) return 0;
	while (isalpha_(*s) || isdig(*s) || *s == '+' || *s == '-' || *s == '.') s++;
	return *s == ':';
}

/* percent-encode sets: 0 is the path, 1 the query, 2 the user info */
static int needs_pct(unsigned char c, int set)
{
	if (c <= ' ' || c >= 0x7f || strchr("\"<>#", c)) return 1;
	if (set == 1) return c == '\'';
	return strchr("`?{}", c) != NULL || (set == 2 && strchr("/:;=@[\\]^|", c) != NULL);
}

static void penc(struct Buf *b, const char *s, size_t n, int set)
{
	for (; n; s++, n--) {
		unsigned char c = (unsigned char)*s;
		if (needs_pct(c, set)) {
			bputc(b, '%');
			bputc(b, "0123456789ABCDEF"[c >> 4]);
			bputc(b, "0123456789ABCDEF"[c & 15]);
		} else {
			bputc(b, (char)c);
		}
	}
}

static int dotseg(const char *s, size_t n)
{
	int d = 0;
	while (n) {
		if (*s == '.') { s++; n--; }
		else if (n >= 3 && s[0] == '%' && s[1] == '2' && (s[2] | 32) == 'e') { s += 3; n -= 3; }
		else return 0;
		d++;
	}
	return d <= 2 ? d : 0;
}

static void norm_path(struct Buf *o, const char *s)
{
	size_t base = o->n, pl = strcspn(s, "?#"), ql;
	const char *p = s, *end = s + pl, *q;
	if (p < end && slash(*p)) p++;
	for (;;) {
		int d;
		for (q = p; q < end && !slash(*q); q++) {}
		d = dotseg(p, (size_t)(q - p));
		if (!d) {
			bputc(o, '/');
			penc(o, p, (size_t)(q - p), 0);
		} else {
			if (d == 2) while (o->n > base) if (o->p[--o->n] == '/') break;
			if (q == end) bputc(o, '/');
		}
		if (q == end) break;
		p = q + 1;
	}
	if (s[pl] == '?' && (ql = strcspn(s + pl + 1, "#")) != 0) {
		bputc(o, '?');
		penc(o, s + pl + 1, ql, 1);
	}
}

/* the URL without surrounding blanks and tab, CR, LF (as WHATWG does) */
static char *clean_url(const char *in)
{
	size_t n, i, j;
	char *s;
	while (*in && (unsigned char)*in <= ' ') in++;
	n = strlen(in);
	while (n && (unsigned char)in[n - 1] <= ' ') n--;
	s = xmalloc(n + 1);
	for (i = j = 0; i < n; i++) if (in[i] != '\t' && in[i] != '\n' && in[i] != '\r') s[j++] = in[i];
	s[j] = 0;
	return s;
}

static void resolve_ref(const char *rs, const struct url *base, struct url *o)
{
	struct Buf pb = {0}, rb = {0};
	const char *q = strchr(base->path, '?');
	size_t n = q ? (size_t)(q - base->path) : strlen(base->path);
	if (slash(*rs)) {
		bputs(&rb, rs);
	} else if (*rs == '?') {
		bput(&rb, base->path, n);
		bputs(&rb, rs);
	} else if (*rs == '#' || !*rs) {
		bputs(&rb, base->path);
	} else {
		while (n && base->path[n - 1] != '/') n--;
		bput(&rb, base->path, n);
		bputs(&rb, rs);
	}
	norm_path(&pb, rb.p);
	o->tls = base->tls;
	o->v6 = base->v6;
	o->port = base->port;
	o->host = xdup(base->host);
	o->auth = xdup(base->auth);
	o->path = pb.p;
	xfree(rb.p);
}

static void user_info(struct Buf *ab, const char *a, const char *at)
{
	const char *col = memchr(a, ':', (size_t)(at - a)), *ue = col ? col : at;
	if (ue > a || (col && col + 1 < at)) {
		penc(ab, a, (size_t)(ue - a), 2);
		bputc(ab, ':');
		if (col) penc(ab, col + 1, (size_t)(at - col - 1), 2);
	}
}

/* a host with %XX or non-ASCII bytes: decoded, then punycode */
static int ascii_host(struct url *o)
{
	char *h = o->host, *a;
	size_t n;
	int plain = 1;
	if (strchr(h, '%')) {
		h = pct_decode(h, strlen(h), &n, 0, 1);
		xfree(o->host);
		o->host = h;
	}
	for (a = h; *a; a++) if ((unsigned char)*a >= 0x80) plain = 0;
	if (plain) return 1;
	a = idna_to_ascii(h);
	xfree(o->host);
	o->host = a;
	return a != NULL && *a;
}

static int parse_host(const char *hs, const char *e, const char **he, struct url *o)
{
	char *p;
	if (*hs == '[') {
		*he = memchr(hs, ']', (size_t)(e - hs));
		if (!*he) return 0;
		o->v6 = 1;
		o->host = xdupn(hs + 1, (size_t)(*he - hs - 1));
		(*he)++;
	} else {
		*he = memchr(hs, ':', (size_t)(e - hs));
		if (!*he) *he = e;
		o->host = xdupn(hs, (size_t)(*he - hs));
	}
	if (!*o->host || (!o->v6 && !ascii_host(o))) return 0;
	for (p = o->host; *p; p++) {
		if (o->v6 ? (hexv((unsigned char)*p) < 0 && *p != ':' && *p != '.')
					: ((unsigned char)*p <= ' ' || *p == 0x7f || strchr("#%/:<>?@[\\]^|", *p))) return 0;
		if (*p >= 'A' && *p <= 'Z') *p += 32;
	}
	return 1;
}

static const char *parse_authority(const char *a, struct url *o, struct Buf *ab)
{
	const char *e = a + strcspn(a, "/\\?#"), *at = NULL, *q, *he;
	for (q = a; q < e; q++) if (*q == '@') at = q;
	if (at) user_info(ab, a, at);
	if (!parse_host(at ? at + 1 : a, e, &he, o)) return NULL;
	o->port = o->tls ? 443 : 80;
	if (he < e) {
		unsigned long v = 0;
		if (*he != ':') return NULL;
		for (q = he + 1; q < e; q++) if (!isdig(*q) || (v = v * 10 + (unsigned long)(*q - '0')) > 65535) return NULL;
		if (e > he + 1) o->port = (unsigned)v;
	}
	return e;
}

int parse_url(const char *in, const struct url *base, struct url *o)
{
	struct Buf pb = {0}, ab = {0};
	char *s = clean_url(in);
	const char *a = NULL, *e;
	memset(o, 0, sizeof *o);
	if (!strncasecmp(s, "https:", 6)) { o->tls = 1; a = s + 6; }
	else if (!strncasecmp(s, "http:", 5)) a = s + 5;
	else if (has_scheme(s) || !base) goto bad;
	if (!a || (base && base->tls == o->tls && !(slash(a[0]) && slash(a[1])))) {
		const char *rs = a ? a : s;
		if (!(slash(rs[0]) && slash(rs[1]))) {
			resolve_ref(rs, base, o);
			xfree(s);
			return 0;
		}
		o->tls = base->tls;
		a = rs + 2;
	} else {
		while (slash(*a)) a++;
	}
	e = parse_authority(a, o, &ab);
	if (!e) goto bad;
	norm_path(&pb, e);
	o->path = pb.p;
	o->auth = ab.p ? ab.p : xdup("");
	xfree(s);
	return 0;
bad:
	url_free(o);
	xfree(ab.p);
	xfree(s);
	return -1;
}

char *host_hdr(const struct url *u)
{
	char *h = u->v6 ? fmt("[%s]", u->host) : xdup(u->host), *r;
	if (u->port == (u->tls ? 443u : 80u)) return h;
	r = fmt("%s:%u", h, u->port);
	xfree(h);
	return r;
}

int is_http_url(const char *s)
{
	s = skip_ws(s);
	return sw_ci(s, "http://") || sw_ci(s, "https://");
}

#endif
