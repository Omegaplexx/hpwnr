#include "hpwnr.h"

#ifdef HPWNR_CFG_USE_JSON
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <strings.h>
#include <math.h>

#define MAX_DEPTH 256

/* ---------- memory ---------- */

char *i64s(int64_t v) { return fmt("%lld", (long long)v); }

static void bfmt(struct Buf *b, const char *f, ...)
{
	va_list a, c;
	int n;
	va_start(a, f);
	va_copy(c, a);
	n = vsnprintf(NULL, 0, f, a);
	va_end(a);
	bgrow(b, (size_t)n);
	vsnprintf(b->p + b->n, (size_t)n + 1, f, c);
	va_end(c);
	b->n += (size_t)n;
}

/* ---------- numbers ---------- */

int64_t f2i(double d)
{
	if (d != d) return 0;
	if (d >= 9223372036854775807.0) return INT64_MAX;
	if (d <= -9223372036854775808.0) return INT64_MIN;
	return (int64_t)d;
}

/* shortest digits that read back as the same double, ties round up */
#define BL 40
typedef struct { uint32_t d[BL]; } Big;

static void bset(Big *b, uint64_t v)
{
	memset(b, 0, sizeof *b);
	b->d[0] = (uint32_t)v;
	b->d[1] = (uint32_t)(v >> 32);
}

static void bmul(Big *b, uint32_t m)
{
	uint64_t c = 0;
	int i;
	for (i = 0; i < BL; i++) { c += (uint64_t)b->d[i] * m; b->d[i] = (uint32_t)c; c >>= 32; }
}

static void bshl(Big *b, int s)
{
	int w = s / 32, r = s % 32, i;
	for (i = BL - 1; i >= 0; i--) {
		uint32_t hi = i >= w ? b->d[i - w] : 0, lo = i > w ? b->d[i - w - 1] : 0;
		b->d[i] = r ? (hi << r) | (lo >> (32 - r)) : hi;
	}
}

static void bpow10(Big *b, int k)
{
	for (; k >= 9; k -= 9) bmul(b, 1000000000u);
	while (k-- > 0) bmul(b, 10);
}

static int bigcmp(const Big *a, const Big *b)
{
	int i;
	for (i = BL - 1; i >= 0; i--) if (a->d[i] != b->d[i]) return a->d[i] < b->d[i] ? -1 : 1;
	return 0;
}

static void badd(Big *a, const Big *b)
{
	uint64_t c = 0;
	int i;
	for (i = 0; i < BL; i++) { c += (uint64_t)a->d[i] + b->d[i]; a->d[i] = (uint32_t)c; c >>= 32; }
}

static void bsub(Big *a, const Big *b)
{
	int64_t c = 0;
	int i;
	for (i = 0; i < BL; i++) { c += (int64_t)a->d[i] - b->d[i]; a->d[i] = (uint32_t)c; c >>= 32; }
}

static int below(const Big *a, const Big *b, int incl)
{
	int c = bigcmp(a, b);
	return incl ? c <= 0 : c < 0;
}

/* ax is finite and positive; digits go to buf (not terminated), the value is 0.DIGITS * 10^k */
static int shortest(double ax, char *buf, int *kout)
{
	uint64_t bits, frac, mant, plus = 1, minus = 1, v;
	int e, exp, even, k, nb = 0, n = 0, down, up;
	Big m, lo, hi, sc, t;
	memcpy(&bits, &ax, 8);
	e = (int)((bits >> 52) & 0x7ff);
	frac = bits & 0xfffffffffffffULL;
	mant = e ? (frac | 0x10000000000000ULL) : frac << 1;
	exp = e - 1075;
	even = !(mant & 1);
	if (e && !frac) { mant <<= 2; plus = 2; exp -= 2; }
	else if (e) { mant <<= 1; exp -= 1; }
	for (v = mant + plus - 1; v; v >>= 1) nb++;
	k = (int)(((int64_t)(nb + exp) * 1292913986LL) >> 32);
	bset(&m, mant);
	bset(&lo, minus);
	bset(&hi, plus);
	bset(&sc, 1);
	if (exp < 0) bshl(&sc, -exp);
	else { bshl(&m, exp); bshl(&lo, exp); bshl(&hi, exp); }
	if (k >= 0) bpow10(&sc, k);
	else { bpow10(&m, -k); bpow10(&lo, -k); bpow10(&hi, -k); }
	t = m;
	badd(&t, &hi);
	if (below(&sc, &t, even)) k++;
	else { bmul(&m, 10); bmul(&lo, 10); bmul(&hi, 10); }
	for (;;) {
		int dg = 0;
		while (bigcmp(&m, &sc) >= 0) { bsub(&m, &sc); dg++; }
		buf[n++] = (char)('0' + dg);
		down = below(&m, &lo, even);
		t = m;
		badd(&t, &hi);
		up = below(&sc, &t, even);
		if (down || up) break;
		bmul(&m, 10);
		bmul(&lo, 10);
		bmul(&hi, 10);
	}
	t = m;
	bshl(&t, 1);
	/* when the last digit rounds up it is below 9, so there is no carry */
	if (up && (!down || bigcmp(&t, &sc) >= 0)) buf[n - 1]++;
	*kout = k;
	return n;
}

/* whole numbers print without a fraction, others as the shortest decimal (no exponent) */
static char *fmt_num(double x)
{
	char dig[32], *r;
	int neg = x < 0, n, k;
	double ax = neg ? -x : x;
	size_t l = 0;
	if (ax > 1.7976931348623157e308) return xdup(neg ? "-inf" : "inf");
	if (ax < 9.007e15 && ax == (double)(long long)ax) return i64s((int64_t)x);
	n = shortest(ax, dig, &k);
	r = xmalloc((size_t)n + 400);
	if (neg) r[l++] = '-';
	if (k <= 0) {
		r[l++] = '0';
		r[l++] = '.';
		memset(r + l, '0', (size_t)-k);
		l += (size_t)-k;
		memcpy(r + l, dig, (size_t)n);
		l += (size_t)n;
	} else if (k < n) {
		memcpy(r + l, dig, (size_t)k);
		l += (size_t)k;
		r[l++] = '.';
		memcpy(r + l, dig + k, (size_t)(n - k));
		l += (size_t)(n - k);
	} else {
		memcpy(r + l, dig, (size_t)n);
		l += (size_t)n;
		memset(r + l, '0', (size_t)(k - n));
		l += (size_t)(k - n);
	}
	r[l] = 0;
	return r;
}

int parse_i64(const char *s, int64_t *out)
{
	unsigned long long v = 0;
	int neg = 0;
	if (*s == '+') s++;
	else if (*s == '-') { neg = 1; s++; }
	if (!*s) return 0;
	for (; *s; s++) {
		unsigned d;
		if (*s < '0' || *s > '9') return 0;
		d = (unsigned)(*s - '0');
		if (v > (18446744073709551615ULL - d) / 10) return 0;
		v = v * 10 + d;
	}
	if (neg) {
		if (v > 9223372036854775808ULL) return 0;
		*out = v == 9223372036854775808ULL ? INT64_MIN : -(int64_t)v;
	} else {
		if (v > 9223372036854775807ULL) return 0;
		*out = (int64_t)v;
	}
	return 1;
}

static int parse_f64_lenient(const char *s, double *out)
{
	const char *p = s;
	size_t nd = 0;
	if (*p == '+' || *p == '-') p++;
	if (!strcasecmp(p, "inf") || !strcasecmp(p, "infinity")) { *out = *s == '-' ? -INFINITY : INFINITY; return 1; }
	if (!strcasecmp(p, "nan")) { *out = NAN; return 1; }
	while (*p >= '0' && *p <= '9') { p++; nd++; }
	if (*p == '.') {
		p++;
		while (*p >= '0' && *p <= '9') { p++; nd++; }
	}
	if (!nd) return 0;
	if (*p == 'e' || *p == 'E') {
		size_t ed = 0;
		p++;
		if (*p == '+' || *p == '-') p++;
		while (*p >= '0' && *p <= '9') { p++; ed++; }
		if (!ed) return 0;
	}
	if (*p) return 0;
	*out = strtod(s, NULL);
	return 1;
}

/* ---------- constructors ---------- */

static Json *mk(int t)
{
	Json *j = xmalloc(sizeof *j);
	memset(j, 0, sizeof *j);
	j->t = t;
	return j;
}

Json *j_null(void) { return mk(J_NULL); }
Json *j_bool(int b) { Json *j = mk(J_BOOL); j->b = b != 0; return j; }
Json *j_num(double n) { Json *j = mk(J_NUM); j->n = n; return j; }
Json *j_int(int64_t n) { return j_num((double)n); }

static Json *j_strn(const char *s, size_t n)
{
	Json *j = mk(J_STR);
	j->s = xdupn(s, n);
	j->sl = n;
	return j;
}

Json *j_str(const char *s) { return j_strn(s, strlen(s)); }
Json *j_obj(void) { return mk(J_OBJ); }
Json *j_arr(void) { return mk(J_ARR); }

static void jgrow(Json *j)
{
	size_t cap = j->cap;
	j->v = vec_room(j->v, j->len, &cap, sizeof *j->v);
	if (j->t == J_OBJ) {
		size_t c1 = j->cap, c2 = c1;
		j->k = vec_room(j->k, j->len, &c1, sizeof *j->k);
		j->kl = vec_room(j->kl, j->len, &c2, sizeof *j->kl);
	}
	j->cap = cap;
}

void j_push(Json *arr, Json *v)
{
	if (!arr || arr->t != J_ARR) return;
	jgrow(arr);
	arr->v[arr->len++] = v;
}

static void j_push_member(Json *o, const char *k, size_t kl, Json *v)
{
	jgrow(o);
	o->k[o->len] = xdupn(k, kl);
	o->kl[o->len] = kl;
	o->v[o->len] = v;
	o->len++;
}

static long j_find(const Json *o, const char *key)
{
	size_t i, n = strlen(key);
	for (i = 0; i < o->len; i++) if (o->kl[i] == n && !memcmp(o->k[i], key, n)) return (long)i;
	return -1;
}

void j_set(Json *obj, const char *key, Json *val)
{
	long i;
	if (!obj || obj->t != J_OBJ) return;
	i = j_find(obj, key);
	if (i >= 0) obj->v[i] = val;
	else j_push_member(obj, key, strlen(key), val);
}

void j_remove(Json *obj, const char *key)
{
	long i;
	size_t n;
	if (!obj || obj->t != J_OBJ) return;
	n = strlen(key);
	for (i = 0; (size_t)i < obj->len;) {
		if (obj->kl[i] == n && !memcmp(obj->k[i], key, n)) {
			size_t j;
			for (j = (size_t)i; j + 1 < obj->len; j++) {
				obj->v[j] = obj->v[j + 1];
				obj->k[j] = obj->k[j + 1];
				obj->kl[j] = obj->kl[j + 1];
			}
			obj->len--;
		} else {
			i++;
		}
	}
}

Json *j_clone(const Json *j)
{
	Json *c;
	size_t i;
	if (!j) return NULL;
	c = mk(j->t);
	c->b = j->b;
	c->n = j->n;
	if (j->t == J_STR) { c->s = xdupn(j->s, j->sl); c->sl = j->sl; }
	if (j->t == J_ARR) for (i = 0; i < j->len; i++) j_push(c, j_clone(j->v[i]));
	if (j->t == J_OBJ) for (i = 0; i < j->len; i++) j_push_member(c, j->k[i], j->kl[i], j_clone(j->v[i]));
	return c;
}

void j_set_all(Json *dst, const Json *src)
{
	size_t i;
	for (i = 0; i < src->len; i++) j_set(dst, src->k[i], j_clone(j_get(src, src->k[i])));
}

/* ---------- accessors ---------- */

Json *j_get(const Json *o, const char *key)
{
	long i;
	if (!o || o->t != J_OBJ) return NULL;
	i = j_find(o, key);
	return i >= 0 ? o->v[i] : NULL;
}

int j_has(const Json *o, const char *key) { return j_get(o, key) != NULL; }

static Json *j_field(const Json *o, const char *key)
{
	Json *v = j_get(o, key);
	return v && v->t != J_NULL ? v : NULL;
}

static const char *j_coerce(const Json *v)
{
	if (!v) return NULL;
	switch (v->t) {
	case J_STR: return v->s;
	case J_NUM: return fmt_num(v->n);
	case J_BOOL: return v->b ? "true" : "false";
	default: return NULL;
	}
}

const char *j_opt_str(const Json *o, const char *key, const char *def)
{
	const char *s = j_coerce(j_field(o, key));
	return s ? s : def;
}

const char *j_get_str(const Json *o, const char *key) { return j_coerce(j_field(o, key)); }

static int int_lenient(const char *s, int64_t *out)
{
	char *t = trim(s);
	double d;
	if (parse_i64(t, out)) return 1;
	if (parse_f64_lenient(t, &d)) { *out = f2i(d); return 1; }
	return 0;
}

int j_get_int(const Json *o, const char *key, int64_t *out)
{
	Json *v = j_field(o, key);
	if (!v) return 0;
	if (v->t == J_NUM) { *out = f2i(v->n); return 1; }
	if (v->t == J_STR) return int_lenient(v->s, out);
	return 0;
}

int64_t j_opt_int(const Json *o, const char *key, int64_t def)
{
	int64_t r;
	return j_get_int(o, key, &r) ? r : def;
}

Json *j_opt_obj(const Json *o, const char *key)
{
	Json *v = j_field(o, key);
	return v && v->t == J_OBJ ? v : NULL;
}

Json *j_opt_arr(const Json *o, const char *key)
{
	Json *v = j_field(o, key);
	return v && v->t == J_ARR ? v : NULL;
}

int j_opt_bool(const Json *o, const char *key, int def)
{
	Json *v = j_field(o, key);
	if (!v) return def;
	if (v->t == J_BOOL) return v->b;
	if (v->t == J_STR) {
		if (!strcasecmp(v->s, "true")) return 1;
		if (!strcasecmp(v->s, "false")) return 0;
	}
	return def;
}

int j_is_null(const Json *o, const char *key) { return j_field(o, key) == NULL; }

const char *j_to_string(const Json *v)
{
	switch (v->t) {
	case J_NULL: return "null";
	case J_BOOL: return v->b ? "true" : "false";
	case J_NUM: return fmt_num(v->n);
	case J_STR: return v->s;
	default: return j_compact(v);
	}
}

const char *j_arr_str(const Json *a, size_t i)
{
	Json *v = a && a->t == J_ARR && i < a->len ? a->v[i] : NULL;
	const char *s = v ? j_coerce(v) : NULL;
	return s ? s : "";
}

Json *j_arr_obj(const Json *a, size_t i)
{
	Json *v = a && a->t == J_ARR && i < a->len ? a->v[i] : NULL;
	return v && v->t == J_OBJ ? v : NULL;
}

/* ---------- parser ---------- */

struct P { const unsigned char *b; size_t n, i; };

static void pws(struct P *p)
{
	while (p->i < p->n && (p->b[p->i] == ' ' || p->b[p->i] == '\t' || p->b[p->i] == '\n' || p->b[p->i] == '\r')) p->i++;
}

static int phex4(struct P *p, unsigned long *v)
{
	int j;
	*v = 0;
	for (j = 0; j < 4; j++) {
		int d;
		if (p->i >= p->n) return 0;
		d = hexv(p->b[p->i++]);
		if (d < 0) return 0;
		*v = *v * 16 + (unsigned long)d;
	}
	return 1;
}

static size_t put_utf8(unsigned char *o, unsigned long cp)
{
	if (cp < 0x80) { o[0] = (unsigned char)cp; return 1; }
	if (cp < 0x800) { o[0] = (unsigned char)(0xC0 | cp >> 6); o[1] = (unsigned char)(0x80 | (cp & 0x3F)); return 2; }
	if (cp < 0x10000) {
		o[0] = (unsigned char)(0xE0 | cp >> 12);
		o[1] = (unsigned char)(0x80 | (cp >> 6 & 0x3F));
		o[2] = (unsigned char)(0x80 | (cp & 0x3F));
		return 3;
	}
	o[0] = (unsigned char)(0xF0 | cp >> 18); o[1] = (unsigned char)(0x80 | (cp >> 12 & 0x3F));
	o[2] = (unsigned char)(0x80 | (cp >> 6 & 0x3F)); o[3] = (unsigned char)(0x80 | (cp & 0x3F));
	return 4;
}

static int pu_escape(struct P *p, unsigned long *cp)
{
	unsigned long lo;
	if (!phex4(p, cp) || (*cp >= 0xDC00 && *cp <= 0xDFFF)) return 0;
	if (*cp < 0xD800 || *cp > 0xDBFF) return 1;
	if (p->i + 1 >= p->n || p->b[p->i] != '\\' || p->b[p->i + 1] != 'u') return 0;
	p->i += 2;
	if (!phex4(p, &lo) || lo < 0xDC00 || lo > 0xDFFF) return 0;
	*cp = 0x10000 + ((*cp - 0xD800) << 10) + (lo - 0xDC00);
	return 1;
}

static int simple_escape(unsigned char c)
{
	static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
	const char *k = c ? strchr(from, c) : NULL;
	return k ? (unsigned char)to[k - from] : -1;
}

/* a NUL inside a string is kept as the pair C0 80, so that C strings can carry it (see unnul) */
static char *hide_nul(const unsigned char *buf, size_t o, size_t *olen)
{
	size_t i, k = 0;
	char *r = xmalloc(o * 2 + 1);
	for (i = 0; i < o; i++) {
		if (buf[i]) r[k++] = (char)buf[i];
		else { r[k++] = (char)0xC0; r[k++] = (char)0x80; }
	}
	r[k] = 0;
	*olen = k;
	return r;
}

static int pstr(struct P *p, char **out, size_t *olen)
{
	unsigned char *buf = xmalloc(p->n - p->i + 1);
	size_t o = 0;
	p->i++;
	for (;;) {
		unsigned char c;
		unsigned long cp;
		int e;
		if (p->i >= p->n) goto bad;
		c = p->b[p->i++];
		if (c == '"') break;
		if (c != '\\') { buf[o++] = c; continue; }
		if (p->i >= p->n) goto bad;
		c = p->b[p->i++];
		if (c == 'u') {
			if (!pu_escape(p, &cp)) goto bad;
			o += put_utf8(buf + o, cp);
		} else if ((e = simple_escape(c)) >= 0) {
			buf[o++] = (unsigned char)e;
		} else {
			goto bad;
		}
	}
	*out = hide_nul(buf, o, olen);
	xfree(buf);
	return 1;
bad:
	xfree(buf);
	return 0;
}

static Json *pval(struct P *p, int depth);

static Json *pnum(struct P *p)
{
	size_t st = p->i, nd = 0;
	char *tmp;
	if (p->b[p->i] == '-') p->i++;
	while (p->i < p->n && p->b[p->i] >= '0' && p->b[p->i] <= '9') { p->i++; nd++; }
	if (p->i < p->n && p->b[p->i] == '.') {
		p->i++;
		while (p->i < p->n && p->b[p->i] >= '0' && p->b[p->i] <= '9') { p->i++; nd++; }
	}
	if (p->i < p->n && (p->b[p->i] == 'e' || p->b[p->i] == 'E')) {
		size_t ed = 0;
		p->i++;
		if (p->i < p->n && (p->b[p->i] == '+' || p->b[p->i] == '-')) p->i++;
		while (p->i < p->n && p->b[p->i] >= '0' && p->b[p->i] <= '9') { p->i++; ed++; }
		if (!ed) return NULL;
	}
	if (!nd) return NULL;
	tmp = xdupn((const char *)p->b + st, p->i - st);
	return j_num(strtod(tmp, NULL));
}

static Json *plit(struct P *p, const char *kw, Json *v)
{
	size_t l = strlen(kw);
	if (p->n - p->i < l || memcmp(p->b + p->i, kw, l)) return NULL;
	p->i += l;
	return v;
}

static Json *pgroup(struct P *p, int depth, int is_obj)
{
	Json *c = is_obj ? j_obj() : j_arr();
	unsigned char close = is_obj ? '}' : ']';
	p->i++;
	pws(p);
	if (p->i >= p->n) return NULL;
	if (p->b[p->i] == close) { p->i++; return c; }
	for (;;) {
		char *key = NULL;
		size_t kl = 0;
		Json *v;
		pws(p);
		if (is_obj) {
			if (p->i >= p->n || p->b[p->i] != '"' || !pstr(p, &key, &kl)) return NULL;
			pws(p);
			if (p->i >= p->n || p->b[p->i] != ':') return NULL;
			p->i++;
		}
		v = pval(p, depth + 1);
		if (!v) return NULL;
		if (is_obj) j_push_member(c, key, kl, v);
		else j_push(c, v);
		pws(p);
		if (p->i >= p->n) return NULL;
		if (p->b[p->i] == ',') { p->i++; continue; }
		if (p->b[p->i] == close) { p->i++; return c; }
		return NULL;
	}
}

static Json *pval(struct P *p, int depth)
{
	if (depth > MAX_DEPTH) return NULL;
	pws(p);
	if (p->i >= p->n) return NULL;
	switch (p->b[p->i]) {
	case '{': return pgroup(p, depth, 1);
	case '[': return pgroup(p, depth, 0);
	case '"': {
		char *s;
		size_t l;
		if (!pstr(p, &s, &l)) return NULL;
		return j_strn(s, l);
	}
	case 't': return plit(p, "true", j_bool(1));
	case 'f': return plit(p, "false", j_bool(0));
	case 'n': return plit(p, "null", j_null());
	default:
		if (p->b[p->i] == '-' || (p->b[p->i] >= '0' && p->b[p->i] <= '9')) return pnum(p);
		return NULL;
	}
}

Json *j_parse_prefix(const char *s, size_t n, size_t *used)
{
	struct P p;
	Json *v;
	p.b = (const unsigned char *)s;
	p.n = n;
	p.i = 0;
	v = pval(&p, 0);
	if (!v) return NULL;
	pws(&p);
	if (used) *used = p.i;
	return v;
}

Json *j_parse(const char *s, size_t n)
{
	size_t used;
	Json *v = j_parse_prefix(s, n, &used);
	return v && used == n ? v : NULL;
}

/* C0 80 pairs (a NUL kept inside a string) back to zero bytes, in place */
size_t unnul(char *s, size_t n)
{
	size_t i, o = 0;
	for (i = 0; i < n; i++) {
		if ((unsigned char)s[i] == 0xC0) { s[o++] = 0; i++; }
		else s[o++] = s[i];
	}
	return o;
}

/* ---------- writer ---------- */

static void wstr(struct Buf *b, const char *s, size_t n)
{
	size_t i;
	bputc(b, '"');
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"': bputs(b, "\\\""); break;
		case '\\': bputs(b, "\\\\"); break;
		case '\n': bputs(b, "\\n"); break;
		case '\r': bputs(b, "\\r"); break;
		case '\t': bputs(b, "\\t"); break;
		case 8: bputs(b, "\\b"); break;
		case 12: bputs(b, "\\f"); break;
		default:
			if (c == 0xC0) { bputs(b, "\\u0000"); i++; }
			else if (c < 0x20) bfmt(b, "\\u%04x", c);
			else bputc(b, (char)c);
		}
	}
	bputc(b, '"');
}

static void j_write(struct Buf *b, const Json *j)
{
	size_t i;
	switch (j->t) {
	case J_NULL: bputs(b, "null"); break;
	case J_BOOL: bputs(b, j->b ? "true" : "false"); break;
	case J_NUM: bputs(b, fmt_num(j->n)); break;
	case J_STR: wstr(b, j->s, j->sl); break;
	case J_ARR:
		bputc(b, '[');
		for (i = 0; i < j->len; i++) {
			if (i) bputc(b, ',');
			j_write(b, j->v[i]);
		}
		bputc(b, ']');
		break;
	default:
		bputc(b, '{');
		for (i = 0; i < j->len; i++) {
			if (i) bputc(b, ',');
			wstr(b, j->k[i], j->kl[i]);
			bputc(b, ':');
			j_write(b, j->v[i]);
		}
		bputc(b, '}');
	}
}

char *j_compact(const Json *j)
{
	struct Buf b = {0, 0, 0};
	j_write(&b, j);
	return b.p;
}

static void indent(struct Buf *b, int n)
{
	while (n-- > 0) bputc(b, ' ');
}

static void wpretty(struct Buf *b, const Json *j, int ind, int depth)
{
	size_t i;
	if (j->t == J_OBJ) {
		if (!j->len) { bputs(b, "{}"); return; }
		bputc(b, '{');
		for (i = 0; i < j->len; i++) {
			if (i) bputc(b, ',');
			bputc(b, '\n');
			indent(b, ind * (depth + 1));
			wstr(b, j->k[i], j->kl[i]);
			bputs(b, ": ");
			wpretty(b, j->v[i], ind, depth + 1);
		}
		bputc(b, '\n');
		indent(b, ind * depth);
		bputc(b, '}');
	} else if (j->t == J_ARR) {
		if (!j->len) { bputs(b, "[]"); return; }
		bputc(b, '[');
		for (i = 0; i < j->len; i++) {
			if (i) bputc(b, ',');
			bputc(b, '\n');
			indent(b, ind * (depth + 1));
			wpretty(b, j->v[i], ind, depth + 1);
		}
		bputc(b, '\n');
		indent(b, ind * depth);
		bputc(b, ']');
	} else {
		j_write(b, j);
	}
}

char *j_pretty(const Json *j, int ind)
{
	struct Buf b = {0, 0, 0};
	wpretty(&b, j, ind, 0);
	return b.p;
}

#endif
