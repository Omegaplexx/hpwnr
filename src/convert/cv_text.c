#include "hpwnr.h"

#ifndef HPWNR_CFG_NO_CONVERT
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "xray.h"

/* Text and codec helpers, a port of com.happwner.text.TextCodec and JsonDepth, plus the small
	containers the Xray layer shares. */

void sl_add(struct StrList *l, const char *s) { VPUSH(l, xdup(s)); }

char *sl_join(const struct StrList *l, const char *sep)
{
	struct Buf b = {0, 0, 0};
	size_t i;
	for (i = 0; i < l->n; i++) {
		if (i) bputs(&b, sep);
		bputs(&b, l->v[i]);
	}
	return b.p ? b.p : xdup("");
}

void il_add(struct IntList *l, int x) { VPUSH(l, x); }

void xn_add(struct XNotes *n, const char *text) { VPUSH(n, xdup(text)); }

void xn_addf(struct XNotes *n, const char *f, ...)
{
	va_list ap;
	char small[512];
	char *text;
	int need;
	va_start(ap, f);
	need = vsnprintf(small, sizeof small, f, ap);
	va_end(ap);
	if (need < 0) need = 0;
	text = xmalloc((size_t)need + 1);
	va_start(ap, f);
	vsnprintf(text, (size_t)need + 1, f, ap);
	va_end(ap);
	VPUSH(n, text);
}

/* splits at every sep, keeping empty fields the way Kotlin's split does */
static void split_keep(const char *s, char sep, struct StrList *out)
{
	const char *st = s, *e;
	for (;;) {
		e = strchr(st, sep);
		if (!e) break;
		VPUSH(out, xdupn(st, (size_t)(e - st)));
		st = e + 1;
	}
	VPUSH(out, xdup(st));
}

void xn_add_all(struct XNotes *dst, const struct XNotes *src)
{
	size_t i;
	for (i = 0; i < src->n; i++) xn_add(dst, src->v[i]);
}

void xn_distinct(struct XNotes *n)
{
	size_t i, j, out = 0;
	for (i = 0; i < n->n; i++) {
		for (j = 0; j < out; j++) if (!strcmp(n->v[j], n->v[i])) break;
		if (j == out) n->v[out++] = n->v[i];
	}
	n->n = out;
}

char *cv_firstn(int n, ...)
{
	va_list ap;
	const char *v;
	char *t;
	va_start(ap, n);
	while (n-- > 0) {
		v = va_arg(ap, const char *);
		if (!v) continue;
		t = trim(v);
		if (*t) { va_end(ap); return t; }
	}
	va_end(ap);
	return "";
}

/* ---------- commented JSON ---------- */

static int closes_next(const char *data, size_t n, size_t from)
{
	size_t p = from;
	while (p < n) {
		char c = data[p];
		if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { p++; continue; }
		if (c == '/' && p + 1 < n && data[p + 1] == '/') {
			while (p < n && data[p] != '\n') p++;
			continue;
		}
		if (c == '/' && p + 1 < n && data[p + 1] == '*') {
			p += 2;
			while (p + 1 < n && !(data[p] == '*' && data[p + 1] == '/')) p++;
			p += 2;
			continue;
		}
		return c == '}' || c == ']';
	}
	return 0;
}

/* A comment is replaced by the newlines it held, so the text keeps its line structure. */
char *cv_strip_json_comments(const char *data)
{
	size_t n = strlen(data), p = 0;
	struct Buf b = {0, 0, 0};
	int in_string = 0, escaped = 0;
	while (p < n) {
		char c = data[p];
		if (in_string) {
			bputc(&b, c);
			if (escaped) escaped = 0;
			else if (c == '\\') escaped = 1;
			else if (c == '"') in_string = 0;
			p++;
			continue;
		}
		if (c == '"') { in_string = 1; bputc(&b, c); p++; }
		else if (c == '/' && p + 1 < n && data[p + 1] == '/') {
			while (p < n && data[p] != '\n') p++;
			if (p < n) { bputc(&b, '\n'); p++; }
		} else if (c == '/' && p + 1 < n && data[p + 1] == '*') {
			p += 2;
			while (p + 1 < n && !(data[p] == '*' && data[p + 1] == '/')) {
				if (data[p] == '\n') bputc(&b, '\n');
				p++;
			}
			p += 2;
		} else if (c == ',' && closes_next(data, n, p + 1)) {
			p++;
		} else {
			bputc(&b, c);
			p++;
		}
	}
	return b.p ? b.p : xdup("");
}

char *cv_without_comments(const char *text)
{
	char *trimmed = trim(text), *stripped, *body;
	if (!*trimmed || (trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '/')) return xdup(text);
	if (trimmed[0] != '/' && cv_is_whole_json(trimmed)) return xdup(text);
	stripped = cv_strip_json_comments(text);
	body = trim(stripped);
	if ((body[0] == '{' || body[0] == '[') && cv_is_whole_json(body)) return stripped;
	return xdup(text);
}

/* ---------- the nesting-depth gate, mirroring JSONTokener's lexer ---------- */

static size_t skip_eol(const char *s, size_t n, size_t from)
{
	while (from < n) {
		char c = s[from++];
		if (c == '\r' || c == '\n') break;
	}
	return from;
}

static size_t skip_quoted(const char *s, size_t n, size_t from, char quote)
{
	while (from < n) {
		char c = s[from];
		if (c == '\\') { from += 2; continue; }
		from++;
		if (c == quote) return from;
	}
	return n;
}

static size_t skip_literal(const char *s, size_t n, size_t from)
{
	while (from < n) {
		char c = s[from];
		if (c == '\r' || c == '\n' || strchr("{}[]/\\:,=;# \t\f", c)) return from;
		from++;
	}
	return from;
}

static int max_nesting(const char *s, int cap)
{
	size_t n = strlen(s), p = 0;
	int depth = 0, max = 0;
	while (p < n) {
		char c = s[p];
		switch (c) {
		case ' ': case '\t': case '\n': case '\r':
			p++;
			break;
		case '/':
			if (p + 1 < n && s[p + 1] == '*') {
				const char *end = strstr(s + p + 2, "*/");
				if (!end) return max;
				p = (size_t)(end - s) + 2;
			} else if (p + 1 < n && s[p + 1] == '/') {
				p = skip_eol(s, n, p + 2);
			} else {
				p++;
			}
			break;
		case '#':
			p = skip_eol(s, n, p + 1);
			break;
		case '"': case '\'':
			p = skip_quoted(s, n, p + 1, c);
			break;
		case '{': case '[':
			depth++;
			if (depth > max) {
				max = depth;
				if (max >= cap) return max;
			}
			p++;
			break;
		case '}': case ']':
			if (depth > 0) depth--;
			p++;
			break;
		case ':': case ',': case ';': case '=':
			p++;
			break;
		case '\\': case '\f':
			p++;
			break;
		default:
			p = skip_literal(s, n, p + 1);
		}
	}
	return max;
}

int cv_json_depth_exceeds(const char *text, int limit) { return max_nesting(text, limit + 1) > limit; }

char *cv_json_problem(const char *text)
{
	size_t used;
	Json *v;
	if (cv_json_depth_exceeds(text, XRAY_JSON_MAX_DEPTH))
		return xdup("it is nested deeper than a configuration ever is");
	v = j_parse_prefix(text, strlen(text), &used);
	if (!v) return xdup("it is not valid JSON");
	return used < strlen(text) ? xdup("text follows the closing bracket") : NULL;
}

int cv_is_whole_json(const char *text) { return cv_json_problem(text) == NULL; }

/* ---------- host:port, ports, IP literals ---------- */

struct CvHostPort cv_split_host_port(const char *raw)
{
	struct CvHostPort r;
	char *text = trim(raw ? raw : "");
	const char *rb;
	size_t colons = 0, i;
	r.host = xdup("");
	r.has_port = 0;
	r.port = 0;
	if (!*text) return r;
	if (text[0] == '[') {
		rb = strchr(text, ']');
		if (!rb) { r.host = text; return r; }
		xfree(r.host);
		r.host = xdupn(text + 1, (size_t)(rb - text - 1));
		if (rb[1] == ':') {
			const char *port = rb + 2;
			for (i = 0; port[i]; i++) if (!isdig((unsigned char)port[i])) return r;
			if (*port) {
				long value = strtol(port, NULL, 10);
				if (value <= 2147483647L) { r.has_port = 1; r.port = (int)value; }
			}
		}
		return r;
	}
	for (i = 0; text[i]; i++) if (text[i] == ':') colons++;
	if (colons == 1) {
		const char *idx = strchr(text, ':'), *port = idx + 1;
		if (*port) {
			for (i = 0; port[i]; i++) if (!isdig((unsigned char)port[i])) goto no_port;
			xfree(r.host);
			r.host = xdupn(text, (size_t)(idx - text));
			r.has_port = 1;
			r.port = (int)strtol(port, NULL, 10);
			return r;
		}
	}
no_port:
	xfree(r.host);
	r.host = text;
	return r;
}

int cv_parse_port(const char *text)
{
	char *t = trim(text);
	char *end;
	long port;
	if (!*t) return -1;
	port = strtol(t, &end, 10);
	if (*end || port <= 0 || port > 65535) return -1;
	return (int)port;
}

int cv_parse_inet4(const char *text)
{
	const char *p = text;
	int part = 0;
	for (;;) {
		int len = 0, value = 0;
		while (isdig((unsigned char)*p)) {
			value = value * 10 + (*p - '0');
			len++;
			p++;
			if (len > 3) return 0;
		}
		if (!len || value > 255 || (len > 1 && p[-len] == '0')) return 0;
		part++;
		if (*p != '.') break;
		p++;
	}
	return part == 4 && !*p;
}

int cv_parse_inet6(const char *text)
{
	char *core;
	const char *pc = strchr(text, '%'), *tail;
	int has_dc, embedded4;
	struct StrList parts = {0, 0, 0}, half = {0, 0, 0};
	size_t i;
	if (!*text) return 0;
	core = pc ? xdupn(text, (size_t)(pc - text)) : xdup(text);
	if (!*core) return 0;
	if (!strcmp(core, "::")) return 1;
	has_dc = strstr(core, "::") != NULL;
	tail = strrchr(core, ':');
	tail = tail ? tail + 1 : core;
	embedded4 = strchr(tail, '.') != NULL;
	if (has_dc) {
		const char *at = strstr(core, "::");
		char *left = xdupn(core, (size_t)(at - core));
		if (*left) {
			split_keep(left, ':', &half);
			for (i = 0; i < half.n; i++) sl_add(&parts, half.v[i]);
		}
		if (at[2]) {
			half.n = 0;
			split_keep(at + 2, ':', &half);
			for (i = 0; i < half.n; i++) sl_add(&parts, half.v[i]);
		}
	} else {
		split_keep(core, ':', &parts);
	}
	if (embedded4) {
		if (!parts.n || !cv_parse_inet4(parts.v[parts.n - 1])) return 0;
		parts.n--;
		sl_add(&parts, "0");
		sl_add(&parts, "0");
	}
	if (has_dc) {
		/* strictly fewer: "::" stands for one or more groups of zeros */
		if (parts.n >= 8) return 0;
	} else if (parts.n != 8) {
		return 0;
	}
	for (i = 0; i < parts.n; i++) {
		const char *g = parts.v[i], *c;
		if (!*g || strlen(g) > 4) return 0;
		for (c = g; *c; c++) if (hexv((unsigned char)*c) < 0) return 0;
	}
	return 1;
}

int cv_is_ip_literal(const char *text)
{
	if (!text || !*text) return 0;
	return cv_parse_inet4(text) || cv_parse_inet6(text);
}

char *cv_strip_brackets(const char *host)
{
	size_t n = strlen(host);
	if (n >= 2 && host[0] == '[' && host[n - 1] == ']') return xdupn(host + 1, n - 2);
	return xdup(host);
}

static void split_nonempty(const char *s, struct StrList *out)
{
	struct StrList raw = {0, 0, 0};
	size_t i;
	split_keep(s, ':', &raw);
	for (i = 0; i < raw.n; i++) if (*raw.v[i]) sl_add(out, raw.v[i]);
}

/* IPv4 as written; IPv6 as its eight groups in decimal numbers, zone kept. */
char *cv_canonical_ip(const char *text)
{
	const char *zone, *tail, *dc;
	char *core;
	struct StrList left = {0, 0, 0}, right = {0, 0, 0};
	int groups[8];
	int nleft, nright, i;
	struct Buf b = {0, 0, 0};
	if (cv_parse_inet4(text)) return xdup(text);
	if (!cv_parse_inet6(text)) return NULL;
	zone = strchr(text, '%');
	core = zone ? xdupn(text, (size_t)(zone - text)) : xdup(text);
	tail = strrchr(core, ':');
	tail = tail ? tail + 1 : core;
	if (strchr(tail, '.')) {
		int a, b4, c, d;
		if (sscanf(tail, "%d.%d.%d.%d", &a, &b4, &c, &d) != 4) return NULL;
		core[strlen(core) - strlen(tail)] = 0;
		core = fmt("%s%x:%x", core, a * 256 + b4, c * 256 + d);
	}
	dc = strstr(core, "::");
	split_nonempty(dc ? xdupn(core, (size_t)(dc - core)) : core, &left);
	if (dc) split_nonempty(dc + 2, &right);
	nleft = (int)left.n;
	nright = (int)right.n;
	if (nleft + nright > 8) return NULL;
	for (i = 0; i < nleft; i++) groups[i] = (int)strtol(left.v[i], NULL, 16);
	for (i = nleft; i < 8 - nright; i++) groups[i] = 0;
	for (i = 0; i < nright; i++) groups[8 - nright + i] = (int)strtol(right.v[i], NULL, 16);
	for (i = 0; i < 8; i++) {
		if (i) bputc(&b, ':');
		bputs(&b, fmt("%d", groups[i]));
	}
	if (zone && zone[1]) { bputc(&b, '%'); bputs(&b, zone + 1); }
	return b.p ? b.p : xdup("");
}

/* ---------- base64 ---------- */

static const char B64_STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char B64_URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

unsigned char *cv_b64_decode(const char *input, int url_safe, int padded, size_t *outn)
{
	const char *alphabet = url_safe ? B64_URL : B64_STD;
	char *text = trim(input);
	size_t n = strlen(text), body = n, i, out = 0, pad = 0;
	unsigned char *buf;
	unsigned acc = 0;
	int bits = 0;
	*outn = 0;
	if (!n) { *outn = 0; return (unsigned char *)xdup(""); }
	if (padded) {
		if (n % 4) return NULL;
	} else {
		if (strchr(text, '=') || n % 4 == 1) return NULL;
	}
	while (body && text[body - 1] == '=') { body--; pad++; }
	if (pad > 2) return NULL;
	buf = xmalloc(body * 3 / 4 + 3);
	for (i = 0; i < body; i++) {
		const char *at = strchr(alphabet, text[i]);
		if (!at) return NULL;
		acc = (acc << 6) | (unsigned)(at - alphabet);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			buf[out++] = (unsigned char)((acc >> bits) & 0xFF);
		}
	}
	/* leftover bits must be zero padding, never data */
	if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) return NULL;
	*outn = out;
	return buf;
}

unsigned char *cv_b64_decode_any(const char *text, size_t *outn)
{
	unsigned char *r;
	r = cv_b64_decode(text, 0, 1, outn);
	if (r) return r;
	r = cv_b64_decode(text, 0, 0, outn);
	if (r) return r;
	r = cv_b64_decode(text, 1, 1, outn);
	if (r) return r;
	return cv_b64_decode(text, 1, 0, outn);
}

unsigned char *cv_b64_decode_raw_url(const char *text, size_t *outn) { return cv_b64_decode(text, 1, 0, outn); }

char *cv_b64_encode_std(const unsigned char *d, size_t n)
{
	struct Buf b = {0, 0, 0};
	size_t p = 0;
	while (p + 2 < n) {
		unsigned t = (d[p] << 16) | (d[p + 1] << 8) | d[p + 2];
		bputc(&b, B64_STD[(t >> 18) & 63]);
		bputc(&b, B64_STD[(t >> 12) & 63]);
		bputc(&b, B64_STD[(t >> 6) & 63]);
		bputc(&b, B64_STD[t & 63]);
		p += 3;
	}
	if (n - p == 1) {
		unsigned t = d[p] << 16;
		bputc(&b, B64_STD[(t >> 18) & 63]);
		bputc(&b, B64_STD[(t >> 12) & 63]);
		bputs(&b, "==");
	} else if (n - p == 2) {
		unsigned t = (d[p] << 16) | (d[p + 1] << 8);
		bputc(&b, B64_STD[(t >> 18) & 63]);
		bputc(&b, B64_STD[(t >> 12) & 63]);
		bputc(&b, B64_STD[(t >> 6) & 63]);
		bputc(&b, '=');
	}
	return b.p ? b.p : xdup("");
}

char *cv_to_hex(const unsigned char *d, size_t n)
{
	static const char hx[] = "0123456789abcdef";
	char *out = xmalloc(n * 2 + 1);
	size_t i;
	for (i = 0; i < n; i++) {
		out[i * 2] = hx[d[i] >> 4];
		out[i * 2 + 1] = hx[d[i] & 15];
	}
	out[n * 2] = 0;
	return out;
}

unsigned char *cv_from_hex(const char *text, size_t *outn)
{
	size_t n = strlen(text), i;
	unsigned char *out;
	if (n % 2) return NULL;
	out = xmalloc(n / 2 + 1);
	for (i = 0; i < n / 2; i++) {
		int hi = hexv((unsigned char)text[i * 2]), lo = hexv((unsigned char)text[i * 2 + 1]);
		if (hi < 0 || lo < 0) return NULL;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	*outn = n / 2;
	return out;
}

int cv_b64_alphabet(const char *text, int allow_ws)
{
	int standard = 0, url_safe = 0;
	const char *p;
	for (p = text; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (isalnum_(c) || c == '=') continue;
		if (c == '+' || c == '/') { standard = 1; continue; }
		if (c == '-' || c == '_') { url_safe = 1; continue; }
		if (allow_ws && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) continue;
		return CV_B64_NONE;
	}
	if (standard && url_safe) return CV_B64_NONE;
	if (standard) return CV_B64_STD;
	if (url_safe) return CV_B64_URL;
	return CV_B64_EITHER;
}

int cv_b64_flag(const char *text)
{
	int has = 0, alphabet;
	const char *p;
	for (p = text; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (isalnum_(c) || c == '+' || c == '/' || c == '-' || c == '_') { has = 1; break; }
	}
	if (!has) return CV_B64_NONE;
	alphabet = cv_b64_alphabet(text, 1);
	if (alphabet == CV_B64_NONE) return CV_B64_NONE;
	return alphabet == CV_B64_URL ? CV_B64_URL : CV_B64_STD;
}

int cv_has_binary_controls(const char *text, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)text[i];
		if (c == 0x7f || (c < 0x20 && c != 0x09 && c != 0x0a && c != 0x0d)) return 1;
	}
	return 0;
}

char *cv_pad_b64(const char *text)
{
	size_t n = strlen(text);
	if (n % 4 == 2) return fmt("%s==", text);
	if (n % 4 == 3) return fmt("%s=", text);
	return xdup(text);
}

#endif
