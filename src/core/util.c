#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <stdint.h>
#ifndef __wasi__
#include <setjmp.h>
#endif
#include "hpwnr.h"
#include "msgs.h"

void bgrow(struct Buf *b, size_t extra)
{
	if (b->n + extra + 1 > b->cap) {
		size_t c = b->cap ? b->cap : 64;
		while (c < b->n + extra + 1) c *= 2;
		b->p = xrealloc(b->p, c);
		b->cap = c;
	}
}

void bput(struct Buf *b, const char *s, size_t n)
{
	bgrow(b, n);
	memcpy(b->p + b->n, s, n);
	b->n += n;
	b->p[b->n] = 0;
}

void bputs(struct Buf *b, const char *s) { bput(b, s, strlen(s)); }

void bputc(struct Buf *b, char c) { bput(b, &c, 1); }

static HPWNR_TLS char g_err[600];
static HPWNR_TLS int g_err_kind;

void *fail(const char *f, ...)
{
	char tmp[sizeof g_err];
	va_list a;
	va_start(a, f);
	vsnprintf(tmp, sizeof tmp, f, a);
	va_end(a);
	memcpy(g_err, tmp, sizeof g_err);
	g_err_kind = HPWNR_MSG_ERROR;
	return NULL;
}

const char *last_error(void) { return g_err; }
int last_error_kind(void) { return g_err_kind; }

void *unavailable(const char *name)
{
	fail(MSG_NOT_INCLUDED, name);
	g_err_kind = HPWNR_MSG_UNAVAILABLE;
	return NULL;
}

void *bad_link(void) { return fail(MSG_BAD_LINK); }

/* a library call sets a jump point so that out of memory ends the call, not the process (not on WASI) */
#ifndef __wasi__
static HPWNR_TLS void *oom_jump;
void set_oom_jump(void *jb) { oom_jump = jb; }
#else
void set_oom_jump(void *jb) { (void)jb; }
#endif

_Noreturn static void oom(void)
{
#ifndef __wasi__
	if (oom_jump) longjmp(*(jmp_buf *)oom_jump, 1);
#endif
	fputs(MSG_OOM_LINE, stderr);
	exit(1);
}

#ifdef HPWNR_CFG_TRACK
/* The live blocks of this thread's library call, an open-addressing set of pointers. */
static HPWNR_TLS struct { void **v; size_t n, mask; } *trk;

static size_t slot(uintptr_t key)
{
	uintptr_t h = key >> 4;
	return (size_t)((h ^ (h >> 17)) * 2654435761u) & trk->mask;
}

static int track_add(void *p)
{
	size_t i;
	if ((trk->n + 1) * 2 > trk->mask + 1) {
		void **old = trk->v, **nv;
		size_t k, cap = trk->mask + 1;
		if (!(nv = calloc(cap * 2, sizeof *nv))) return -1;
		trk->v = nv;
		trk->mask = cap * 2 - 1;
		for (k = 0; k < cap; k++) {
			if (!old[k]) continue;
			for (i = slot((uintptr_t)old[k]); trk->v[i]; i = (i + 1) & trk->mask) {}
			trk->v[i] = old[k];
		}
		free(old);
	}
	for (i = slot((uintptr_t)p); trk->v[i]; i = (i + 1) & trk->mask) {}
	trk->v[i] = p;
	trk->n++;
	return 0;
}

static void track_del(uintptr_t key)
{
	size_t i = slot(key), j, k;
	while (trk->v[i] && (uintptr_t)trk->v[i] != key) i = (i + 1) & trk->mask;
	if (!trk->v[i]) return;
	trk->n--;
	for (j = i;;) {
		trk->v[i] = NULL;
		for (;;) {
			j = (j + 1) & trk->mask;
			if (!trk->v[j]) return;
			k = slot((uintptr_t)trk->v[j]);
			if (i <= j ? (i < k && k <= j) : (i < k || k <= j)) continue;
			break;
		}
		trk->v[i] = trk->v[j];
		i = j;
	}
}

int track_begin(void)
{
	if (!(trk = calloc(1, sizeof *trk))) return -1;
	trk->mask = 255;
	if (!(trk->v = calloc(256, sizeof *trk->v))) { free(trk); trk = NULL; return -1; }
	return 0;
}

void track_end(void)
{
	size_t i;
	if (!trk) return;
	for (i = 0; i <= trk->mask; i++) free(trk->v[i]);
	free(trk->v);
	free(trk);
	trk = NULL;
}

void xfree(void *p)
{
	if (trk && p) track_del((uintptr_t)p);
	free(p);
}
#endif

void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);
	if (!p) oom();
#ifdef HPWNR_CFG_TRACK
	if (trk && track_add(p)) { free(p); oom(); }
#endif
	return p;
}

void *xrealloc(void *p, size_t n)
{
#ifdef HPWNR_CFG_TRACK
	uintptr_t was = (uintptr_t)p;
#endif
	void *q = realloc(p, n ? n : 1);
	if (!q) oom();
#ifdef HPWNR_CFG_TRACK
	if (trk && was != (uintptr_t)q) {
		if (was) track_del(was);
		if (track_add(q)) { free(q); oom(); }
	}
#endif
	return q;
}

void *vec_room(void *v, size_t n, size_t *cap, size_t sz)
{
	if (n == *cap) {
		*cap = *cap ? *cap * 2 : 8;
		v = xrealloc(v, *cap * sz);
	}
	return v;
}

char *xdupn(const char *s, size_t n) { char *r = xmalloc(n + 1); memcpy(r, s, n); r[n] = 0; return r; }
char *xdup(const char *s) { return xdupn(s, strlen(s)); }

char *fmt(const char *f, ...)
{
	va_list a, b;
	int n;
	char *r;
	va_start(a, f);
	va_copy(b, a);
	n = vsnprintf(NULL, 0, f, a);
	va_end(a);
	r = xmalloc((size_t)n + 1);
	vsnprintf(r, (size_t)n + 1, f, b);
	va_end(b);
	return r;
}

size_t ws_at(const unsigned char *s, size_t n)
{
	if (!n) return 0;
	if (s[0] == ' ' || (s[0] >= 9 && s[0] <= 13)) return 1;
	if (n >= 2 && s[0] == 0xC2 && (s[1] == 0x85 || s[1] == 0xA0)) return 2;
	if (n >= 3 && ((s[0] == 0xE1 && s[1] == 0x9A && s[2] == 0x80) || (s[0] == 0xE3 && s[1] == 0x80 && s[2] == 0x80) ||
					(s[0] == 0xE2 && s[1] == 0x80 &&
					((s[2] >= 0x80 && s[2] <= 0x8A) || s[2] == 0xA8 || s[2] == 0xA9 || s[2] == 0xAF)) ||
					(s[0] == 0xE2 && s[1] == 0x81 && s[2] == 0x9F))) return 3;
	return 0;
}

size_t ws_lead(const char *s, size_t n)
{
	size_t i = 0, k;
	while (i < n && (k = ws_at((const unsigned char *)s + i, n - i)) != 0) i += k;
	return i;
}

const char *skip_ws(const char *s) { return s + ws_lead(s, strlen(s)); }

size_t trim_span(const char *s, size_t n, size_t *start)
{
	size_t i = ws_lead(s, n), last = i, k;
	*start = i;
	while (i < n) {
		k = ws_at((const unsigned char *)s + i, n - i);
		if (!k) {
			k = 1;
			while (i + k < n && ((unsigned char)s[i + k] & 0xC0) == 0x80) k++;
			last = i + k;
		}
		i += k;
	}
	return last - *start;
}

char *trim(const char *s)
{
	size_t st, n = trim_span(s, strlen(s), &st);
	return xdupn(s + st, n);
}

char *lower(const char *s)
{
	char *r = xdup(s), *p;
	for (p = r; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
	return r;
}

/* text for a message: control characters and backslashes as \xNN, cut after max bytes with ... */
char *log_text(const char *s, size_t n, size_t max)
{
	char *r = xmalloc(4 * (n < max ? n : max) + 4);
	size_t i, o = 0;
	for (i = 0; i < n && i < max; i++) {
		unsigned char ch = (unsigned char)s[i];
		if (ch < 0x20 || ch == 0x7f || ch == '\\') o += (size_t)sprintf(r + o, "\\x%02x", ch);
		else r[o++] = (char)ch;
	}
	if (i < n) { memcpy(r + o, "...", 3); o += 3; }
	r[o] = 0;
	return r;
}

int in_list(const char *s, const char *list)
{
	size_t n = strlen(s);
	for (;;) {
		const char *e = strchr(list, '|');
		size_t l = e ? (size_t)(e - list) : strlen(list);
		if (l == n && !memcmp(list, s, n)) return 1;
		if (!e) return 0;
		list = e + 1;
	}
}

int sw_ci(const char *s, const char *p) { return strncasecmp(s, p, strlen(p)) == 0; }
const char *strip_ci(const char *s, const char *p) { return sw_ci(s, p) ? s + strlen(p) : NULL; }

int has_ci(const char *s, const char *needle)
{
	size_t n = strlen(needle);
	for (; *s; s++) if (strncasecmp(s, needle, n) == 0) return 1;
	return 0;
}

int hexv(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

char *utf8_lossy(const unsigned char *s, size_t n, size_t *outn)
{
	char *r = xmalloc(n * 3 + 1);
	size_t i = 0, o = 0;
	while (i < n) {
		unsigned char c = s[i], lo = 0x80, hi = 0xBF;
		size_t need = 0, j = 1;
		if (c < 0x80) { r[o++] = (char)c; i++; continue; }
		if (c >= 0xC2 && c <= 0xDF) need = 1;
		else if (c >= 0xE0 && c <= 0xEF) { need = 2; if (c == 0xE0) lo = 0xA0; else if (c == 0xED) hi = 0x9F; }
		else if (c >= 0xF0 && c <= 0xF4) { need = 3; if (c == 0xF0) lo = 0x90; else if (c == 0xF4) hi = 0x8F; }
		while (j <= need && i + j < n && s[i + j] >= (j == 1 ? lo : 0x80) && s[i + j] <= (j == 1 ? hi : 0xBF)) j++;
		if (need && j > need) { memcpy(r + o, s + i, need + 1); o += need + 1; i += need + 1; }
		else { memcpy(r + o, "\xEF\xBF\xBD", 3); o += 3; i += j; }
	}
	r[o] = 0;
	*outn = o;
	return r;
}

char *pct_decode(const char *s, size_t len, size_t *n, int plus, int keep_nul)
{
	char *r = xmalloc(len + 1);
	size_t i = 0, o = 0;
	while (i < len) {
		int hi = i + 2 < len && s[i] == '%' ? hexv(s[i + 1]) : -1, lo = hi >= 0 ? hexv(s[i + 2]) : -1;
		if (s[i] == '+' && plus) {
			r[o++] = ' ';
			i++;
		} else if (hi >= 0 && lo >= 0 && (!keep_nul || (hi | lo) != 0)) {
			r[o++] = (char)(hi * 16 + lo);
			i += 3;
		} else {
			r[o++] = s[i++];
		}
	}
	r[o] = 0;
	*n = o;
	return r;
}

char *pdecode(const char *s)
{
	size_t n, m;
	char *r = pct_decode(s, strlen(s), &n, 0, 0), *t = utf8_lossy((unsigned char *)r, n, &m);
	xfree(r);
	return t;
}

int utf8_ok(const unsigned char *s, size_t n)
{
	size_t i = 0;
	while (i < n) {
		unsigned char c = s[i];
		size_t k, j;
		unsigned long cp;
		if (c < 0x80) { i++; continue; }
		if (c >= 0xC2 && c <= 0xDF) { k = 1; cp = c & 0x1F; }
		else if (c >= 0xE0 && c <= 0xEF) { k = 2; cp = c & 0x0F; }
		else if (c >= 0xF0 && c <= 0xF4) { k = 3; cp = c & 0x07; }
		else return 0;
		if (i + k >= n) return 0;
		for (j = 1; j <= k; j++) {
			if ((s[i + j] & 0xC0) != 0x80) return 0;
			cp = (cp << 6) | (s[i + j] & 0x3F);
		}
		if ((k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
		i += k + 1;
	}
	return 1;
}

static unsigned u16(const unsigned char *p, int be) { return be ? (unsigned)p[0] << 8 | p[1] : (unsigned)p[1] << 8 | p[0]; }

/* PowerShell 5.1 writes UTF-16 with a BOM (> and Out-File) or UTF-8 with a BOM (Set-Content) */
unsigned char *text_input(unsigned char *b, size_t *len)
{
	size_t n = *len, i, o = 0;
	int be;
	unsigned char *r;
	if (n >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) {
		memmove(b, b + 3, n - 3);
		b[*len = n - 3] = 0;
		return b;
	}
	if (n < 2 || !((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))) return b;
	be = b[0] == 0xFE;
	n = (n - 2) / 2;
	r = xmalloc(n * 3 + 1);
	for (i = 0; i < n; i++) {
		unsigned cp = u16(b + 2 + 2 * i, be);
		if (cp >= 0xD800 && cp < 0xE000) {
			unsigned lo = i + 1 < n ? u16(b + 4 + 2 * i, be) : 0;
			if (cp < 0xDC00 && lo >= 0xDC00 && lo < 0xE000) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); i++; }
			else cp = 0xFFFD;
		}
		if (cp < 0x80) r[o++] = (unsigned char)cp;
		else if (cp < 0x800) { r[o++] = (unsigned char)(0xC0 | cp >> 6); r[o++] = (unsigned char)(0x80 | (cp & 63)); }
		else if (cp < 0x10000) { r[o++] = (unsigned char)(0xE0 | cp >> 12); r[o++] = (unsigned char)(0x80 | (cp >> 6 & 63)); r[o++] = (unsigned char)(0x80 | (cp & 63)); }
		else { r[o++] = (unsigned char)(0xF0 | cp >> 18); r[o++] = (unsigned char)(0x80 | (cp >> 12 & 63)); r[o++] = (unsigned char)(0x80 | (cp >> 6 & 63)); r[o++] = (unsigned char)(0x80 | (cp & 63)); }
	}
	r[o] = 0;
	xfree(b);
	*len = o;
	return r;
}

int no_ctrl(const unsigned char *s, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) if (s[i] == 0x7f || (s[i] < 0x20 && s[i] != '\t' && s[i] != '\n' && s[i] != '\r')) return 0;
	return 1;
}

int is_text(const unsigned char *s, size_t n) { return no_ctrl(s, n) && utf8_ok(s, n); }
