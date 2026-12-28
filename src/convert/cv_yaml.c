#include "hpwnr.h"
#ifndef HPWNR_NO_MIHOMO
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include "xray.h"

/* MihomoYaml.kt: an insertion-ordered, deliberately small YAML 1.1 emitter. */

static struct YVal *ynew(int t)
{
	struct YVal *v = xmalloc(sizeof *v);
	memset(v, 0, sizeof *v);
	v->t = t;
	return v;
}
struct YVal *y_str(const char *s) { struct YVal *v = ynew(Y_STR); v->s = xdup(s); return v; }
struct YVal *y_int(int64_t i) { struct YVal *v = ynew(Y_INT); v->i = i; return v; }
struct YVal *y_bool(int b) { struct YVal *v = ynew(Y_BOOL); v->i = b != 0; return v; }
struct YVal *y_map(void) { struct YVal *v = ynew(Y_MAP); v->map = xmalloc(sizeof *v->map); memset(v->map, 0, sizeof *v->map); return v; }
struct YVal *y_seq(int flow) { struct YVal *v = ynew(flow ? Y_FLOW : Y_SEQ); v->seq = xmalloc(sizeof *v->seq); memset(v->seq, 0, sizeof *v->seq); return v; }
struct YVal *y_commented(const char *comment, struct YVal *value)
{
	struct YVal *v = ynew(Y_COMMENTED);
	v->comment = xdup(comment);
	v->inner = value;
	return v;
}

void ym_set(struct YVal *map, const char *key, struct YVal *value)
{
	size_t i;
	if (!value) return;
	if ((value->t == Y_MAP && !value->map->n) || ((value->t == Y_SEQ || value->t == Y_FLOW) && !value->seq->n)) return;
	for (i = 0; i < map->map->n; i++) if (!strcmp(map->map->v[i].key, key)) {
		map->map->v[i].val = value;
		return;
	}
	VPUSH(map->map, ((struct YMapEnt){xdup(key), value}));
}
void ym_set_string(struct YVal *map, const char *key, const char *value) { if (value && *value) ym_set(map, key, y_str(value)); }
void ym_set_range(struct YVal *map, const char *key, const char *rendered)
{
	char *t = trim(rendered);
	int64_t one;
	if (!*t) return;
	if (parse_i64(t, &one) && one >= -2147483648LL && one <= 2147483647LL) ym_set_int(map, key, one);
	else ym_set(map, key, y_str(t));
}
void ym_set_int(struct YVal *map, const char *key, int64_t value) { if (value) ym_set(map, key, y_int(value)); }
void ym_set_bool_true(struct YVal *map, const char *key, int value) { if (value) ym_set(map, key, y_bool(1)); }
struct YVal *ym_get(const struct YVal *map, const char *key)
{
	size_t i;
	if (!map || map->t != Y_MAP) return NULL;
	for (i = 0; i < map->map->n; i++) if (!strcmp(map->map->v[i].key, key)) return map->map->v[i].val;
	return NULL;
}
int ym_has(const struct YVal *map, const char *key) { return ym_get(map, key) != NULL; }
void ys_push(struct YVal *seq, struct YVal *value) { if (value) VPUSH(seq->seq, value); }

struct YVal *y_flow_seq_of(const struct StrList *items)
{
	struct YVal *v = y_seq(1);
	size_t i;
	for (i = 0; i < items->n; i++) {
		char *t = trim(items->v[i]);
		if (*t) ys_push(v, y_str(t));
	}
	return v;
}

static int digit_for(char c, int base)
{
	int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
		c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
	return d >= 0 && d < base ? d : -1;
}

static int timestamp_like(const char *s)
{
	size_t n = strlen(s), p = 5;
	int digits = 0, i;
	if (n < 8) return 0;
	for (i = 0; i < 4; i++) if (!isdig((unsigned char)s[i])) return 0;
	if (s[4] != '-') return 0;
	while (p < n && isdig((unsigned char)s[p])) { p++; digits++; }
	if (digits < 1 || digits > 2 || p >= n || s[p++] != '-') return 0;
	digits = 0;
	while (p < n && isdig((unsigned char)s[p])) { p++; digits++; }
	if (digits < 1 || digits > 2) return 0;
	return p == n || s[p] == 'T' || s[p] == 't' || s[p] == ' ';
}

static int float_like(const char *s)
{
	const char *p = s;
	int before = 0, after = 0;
	if (*p == '+' || *p == '-') p++;
	while (isdig((unsigned char)*p)) { before = 1; p++; }
	if (*p == '.') {
		p++;
		while (isdig((unsigned char)*p)) { after = 1; p++; }
		if (!before && !after) return 0;
	} else if (!before) return 0;
	if (*p == 'e' || *p == 'E') {
		int exponent = 0;
		p++;
		if (*p == '+' || *p == '-') p++;
		while (isdig((unsigned char)*p)) { exponent = 1; p++; }
		if (!exponent) return 0;
	}
	return !*p;
}

static int number_like(const char *plain)
{
	const char *body = plain, *digits;
	int base = 10, any = 0;
	if (*body == '+' || *body == '-') body++;
	if (!*body) return 0;
	if (body[0] == '0' && (body[1] == 'x' || body[1] == 'X')) { base = 16; body += 2; }
	else if (body[0] == '0' && (body[1] == 'o' || body[1] == 'O')) { base = 8; body += 2; }
	else if (body[0] == '0' && (body[1] == 'b' || body[1] == 'B')) { base = 2; body += 2; }
	if (base != 10) {
		if (!*body) return 0;
		for (digits = body; *digits; digits++) if (digit_for(*digits, base) < 0) return 0;
		return 1;
	}
	for (digits = body; *digits; digits++) {
		if (!isdig((unsigned char)*digits)) { any = 1; break; }
	}
	if (!any) return 1;
	return float_like(plain);
}

static int sexagesimal(const char *text)
{
	const char *p = text, *part;
	int parts = 0;
	if (*p == '-' || *p == '+') p++;
	part = p;
	for (;;) {
		if (*p == ':' || !*p) {
			const char *q;
			if (p == part) return 0;
			for (q = part; q < p; q++) if (!isdig((unsigned char)*q)) return 0;
			parts++;
			if (!*p) break;
			part = ++p;
		} else p++;
	}
	return parts >= 2;
}

static int non_string(const char *text)
{
	static const char *const words[] = {"true","false","yes","no","on","off","y","n","null","~","nil","<<",NULL};
	char *folded = lower(text), *plain;
	size_t i, j, n = strlen(text);
	for (i = 0; words[i]; i++) if (!strcmp(folded, words[i])) return 1;
	if (!strcmp(folded, ".inf") || !strcmp(folded, "-.inf") || !strcmp(folded, "+.inf") || !strcmp(folded, ".nan")) return 1;
	if (timestamp_like(text)) return 1;
	plain = xmalloc(n + 1);
	for (i = j = 0; i < n; i++) if (text[i] != '_') plain[j++] = text[i];
	plain[j] = 0;
	if (j && number_like(plain)) return 1;
	return strchr(text, ':') && sexagesimal(text);
}

static unsigned utf8_next(const char *s, size_t n, size_t *at)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t i = *at;
	unsigned c = p[i++];
	if (c < 0x80) { *at = i; return c; }
	if ((c & 0xe0) == 0xc0 && i < n) { *at = i + 1; return ((c & 31) << 6) | (p[i] & 63); }
	if ((c & 0xf0) == 0xe0 && i + 1 < n) {
		*at = i + 2;
		return ((c & 15) << 12) | ((p[i] & 63) << 6) | (p[i + 1] & 63);
	}
	if ((c & 0xf8) == 0xf0 && i + 2 < n) {
		*at = i + 3;
		return ((c & 7) << 18) | ((p[i] & 63) << 12) | ((p[i + 1] & 63) << 6) | (p[i + 2] & 63);
	}
	*at = i;
	return c;
}
static int must_escape(unsigned c) { return c < 0x20 || c == 0x7f || c == 0x85 || c == 0x2028 || c == 0x2029 || c == 0xfeff; }

static int needs_quote(const char *text, int flow)
{
	static const char *leading = "-?:,[]{}#&*!|>'\"%@`";
	static const char *flowchars = ",[]{}?";
	size_t n = strlen(text), i = 0;
	if (!n) return 1;
	while (i < n) {
		unsigned c = utf8_next(text, n, &i);
		if (must_escape(c)) return 1;
		if (flow && c < 128 && strchr(flowchars, (char)c)) return 1;
	}
	if (text[0] == ' ' || text[n - 1] == ' ' || strchr(leading, text[0])) return 1;
	if (strstr(text, ": ") || strstr(text, " #") || text[n - 1] == ':') return 1;
	return non_string(text);
}

static char *double_quote(const char *text)
{
	struct Buf b = {0, 0, 0};
	size_t n = strlen(text), at = 0;
	bputc(&b, '"');
	while (at < n) {
		size_t before = at;
		unsigned c = utf8_next(text, n, &at);
		if (c == '"') bputs(&b, "\\\"");
		else if (c == '\\') bputs(&b, "\\\\");
		else if (c == '\n') bputs(&b, "\\n");
		else if (c == '\r') bputs(&b, "\\r");
		else if (c == '\t') bputs(&b, "\\t");
		else if (c == 0) bputs(&b, "\\0");
		else if (c < 0x20 || c == 0x7f || c == 0x85) bputs(&b, fmt("\\x%02x", c));
		else if (c == 0x2028 || c == 0x2029 || c == 0xfeff) bputs(&b, fmt("\\u%04x", c));
		else bputs(&b, xdupn(text + before, at - before));
	}
	bputc(&b, '"');
	return b.p;
}

char *yaml_quote_scalar(const char *text, int flow)
{
	struct Buf b = {0, 0, 0};
	size_t n = strlen(text), at = 0;
	const char *p;
	if (!needs_quote(text, flow)) return xdup(text);
	while (at < n) if (must_escape(utf8_next(text, n, &at))) return double_quote(text);
	bputc(&b, '\'');
	for (p = text; *p; p++) {
		if (*p == '\'') bputs(&b, "''");
		else bputc(&b, *p);
	}
	bputc(&b, '\'');
	return b.p;
}
char *yaml_quote_string(const char *text) { return yaml_quote_scalar(text, 0); }

static void indent(struct Buf *b, int n) { while (n-- > 0) bputc(b, ' '); }
static void scalar(struct Buf *b, const struct YVal *v, int flow)
{
	if (v->t == Y_STR) bputs(b, yaml_quote_scalar(v->s, flow));
	else if (v->t == Y_INT) bputs(b, fmt("%lld", (long long)v->i));
	else if (v->t == Y_BOOL) bputs(b, v->i ? "true" : "false");
}
static void flow_seq(struct Buf *b, const struct YVal *v)
{
	size_t i;
	bputc(b, '[');
	for (i = 0; i < v->seq->n; i++) {
		if (i) bputs(b, ", ");
		scalar(b, v->seq->v[i], 1);
	}
	bputc(b, ']');
}
static void encode_value(struct Buf *b, const struct YVal *v, int ind, int inline_);

static void comment(struct Buf *b, const char *text, int ind)
{
	const char *p = text;
	int line = 0;
	for (;;) {
		struct Buf clean = {0, 0, 0};
		size_t n;
		while (*p) {
			size_t at = (size_t)(p - text), next = at;
			unsigned c = utf8_next(text, strlen(text), &next);
			if (c == '\r' || c == '\n' || c == 0x85 || c == 0x2028 || c == 0x2029) break;
			if (c >= 0x20 && c != 0x7f) bputs(&clean, xdupn(p, next - at));
			p = text + next;
		}
		if (line++) indent(b, ind);
		bputs(b, "# ");
		n = clean.n;
		while (n && (clean.p[n - 1] == ' ' || clean.p[n - 1] == '\t')) n--;
		if (n) bputs(b, xdupn(clean.p, n));
		bputc(b, '\n');
		if (!*p) break;
		if (*p == '\r' && p[1] == '\n') p += 2;
		else if ((unsigned char)*p == 0xc2 && (unsigned char)p[1] == 0x85) p += 2;
		else if ((unsigned char)*p == 0xe2 && (unsigned char)p[1] == 0x80) p += 3;
		else p++;
	}
}

static void encode_map(struct Buf *b, const struct YVal *v, int ind, int inline_)
{
	size_t i;
	if (!v->map->n) { if (!inline_) indent(b, ind); bputs(b, "{}\n"); return; }
	for (i = 0; i < v->map->n; i++) {
		struct YVal *child = v->map->v[i].val;
		if (i || !inline_) indent(b, ind);
		bputs(b, yaml_quote_string(v->map->v[i].key));
		bputc(b, ':');
		if (child->t == Y_MAP || child->t == Y_SEQ) {
			bputc(b, '\n');
			encode_value(b, child, ind + 2, 0);
		} else if (child->t == Y_FLOW) {
			bputc(b, ' '); flow_seq(b, child); bputc(b, '\n');
		} else {
			bputc(b, ' '); scalar(b, child, 0); bputc(b, '\n');
		}
	}
}
static void encode_seq(struct Buf *b, const struct YVal *v, int ind, int inline_)
{
	size_t i;
	for (i = 0; i < v->seq->n; i++) {
		struct YVal *item = v->seq->v[i];
		if (i || !inline_) indent(b, ind);
		if (item->t == Y_COMMENTED) {
			comment(b, item->comment, ind);
			indent(b, ind);
			bputs(b, "- ");
			encode_value(b, item->inner, ind + 2, 1);
		} else {
			bputs(b, "- ");
			encode_value(b, item, ind + 2, 1);
		}
	}
}
static void encode_value(struct Buf *b, const struct YVal *v, int ind, int inline_)
{
	if (v->t == Y_MAP) encode_map(b, v, ind, inline_);
	else if (v->t == Y_SEQ) encode_seq(b, v, ind, inline_);
	else if (v->t == Y_FLOW) { if (!inline_) indent(b, ind); flow_seq(b, v); bputc(b, '\n'); }
	else { if (!inline_) indent(b, ind); scalar(b, v, 0); bputc(b, '\n'); }
}
char *yaml_encode(const struct YVal *value)
{
	struct Buf b = {0, 0, 0};
	encode_value(&b, value, 0, 0);
	return b.p ? b.p : xdup("");
}
#endif
