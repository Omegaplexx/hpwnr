#include "hpwnr.h"

#if !defined(HPWNR_NO_NET) || !defined(HPWNR_CFG_NO_CONVERT)
#include <stdlib.h>
#include <string.h>

/* Host names with non-ASCII letters as punycode (RFC 3492). Letters are lowercased for Latin, Greek,
	Cyrillic and Armenian; there is no Unicode normalization. */

enum { BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, MAXLABEL = 63, MAXHOST = 253 };

static unsigned adapt(unsigned delta, unsigned points, int first)
{
	unsigned k = 0;
	delta = first ? delta / DAMP : delta / 2;
	delta += delta / points;
	while (delta > ((BASE - TMIN) * TMAX) / 2) { delta /= BASE - TMIN; k += BASE; }
	return k + (BASE - TMIN + 1) * delta / (delta + SKEW);
}

static char digit(unsigned d) { return (char)(d < 26 ? 'a' + d : '0' + (d - 26)); }

/* appends the punycode of cp[0..n); 0 on overflow */
static int puny(struct Buf *b, const unsigned *cp, size_t n)
{
	unsigned delta = 0, bias = 72, m, h, next = 128;
	size_t i, basic = 0;
	for (i = 0; i < n; i++) if (cp[i] < 128) { bputc(b, (char)cp[i]); basic++; }
	h = (unsigned)basic;
	if (basic) bputc(b, '-');
	while (h < n) {
		m = 0xFFFFFFFFu;
		for (i = 0; i < n; i++) if (cp[i] >= next && cp[i] < m) m = cp[i];
		if (m - next > (0xFFFFFFFFu - delta) / (h + 1)) return 0;
		delta += (m - next) * (h + 1);
		next = m;
		for (i = 0; i < n; i++) {
			if (cp[i] < next && ++delta == 0) return 0;
			if (cp[i] == next) {
				unsigned q = delta, k;
				for (k = BASE;; k += BASE) {
					unsigned t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
					if (q < t) break;
					bputc(b, digit(t + (q - t) % (BASE - t)));
					q = (q - t) / (BASE - t);
				}
				bputc(b, digit(q));
				bias = adapt(delta, h + 1, h == basic);
				delta = 0;
				h++;
			}
		}
		delta++;
		next++;
	}
	return 1;
}

static unsigned fold(unsigned c)
{
	if (c < 0x80) return c >= 'A' && c <= 'Z' ? c + 32 : c;
	if (c >= 0xFF21 && c <= 0xFF3A) return c - 0xFF21 + 'a';
	if (c >= 0xFF41 && c <= 0xFF5A) return c - 0xFF41 + 'a';
	if (c >= 0xFF10 && c <= 0xFF19) return c - 0xFF10 + '0';
	if (c >= 0xC0 && c <= 0xDE) return c == 0xD7 ? c : c + 32;
	if (c >= 0x100 && c <= 0x17F) {
		if (c == 0x130 || c == 0x131 || c == 0x138 || c == 0x149) return c;
		if (c == 0x178) return 0xFF;
		if (c == 0x17F) return 's';
		if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E)) return c & 1 ? c + 1 : c;
		return c & 1 ? c : c + 1;
	}
	if (c == 0x386) return 0x3AC;
	if (c >= 0x388 && c <= 0x38A) return c + 37;
	if (c == 0x38C) return 0x3CC;
	if (c == 0x38E || c == 0x38F) return c + 63;
	if (c >= 0x391 && c <= 0x3AB && c != 0x3A2) return c + 32;
	if (c >= 0x400 && c <= 0x40F) return c + 80;
	if (c >= 0x410 && c <= 0x42F) return c + 32;
	if (c == 0x4C0) return 0x4CF;
	if (c >= 0x4C1 && c <= 0x4CE) return c & 1 ? c + 1 : c;
	if ((c >= 0x460 && c <= 0x481) || (c >= 0x48A && c <= 0x4BF) || (c >= 0x4D0 && c <= 0x52F)) return c & 1 ? c : c + 1;
	if (c >= 0x531 && c <= 0x556) return c + 48;
	if ((c >= 0x1E00 && c <= 0x1E95) || (c >= 0x1EA0 && c <= 0x1EFF)) return c & 1 ? c : c + 1;
	return c;
}

/* the code point at s[*i], strict UTF-8; 0 if the text is not valid */
static int next_cp(const unsigned char *s, size_t n, size_t *i, unsigned *cp)
{
	unsigned char c = s[*i];
	size_t k, j;
	unsigned v;
	if (c < 0x80) { *cp = c; (*i)++; return 1; }
	if (c >= 0xC2 && c <= 0xDF) { k = 1; v = c & 0x1F; }
	else if (c >= 0xE0 && c <= 0xEF) { k = 2; v = c & 0x0F; }
	else if (c >= 0xF0 && c <= 0xF4) { k = 3; v = c & 0x07; }
	else return 0;
	if (*i + k >= n) return 0;
	for (j = 1; j <= k; j++) {
		if ((s[*i + j] & 0xC0) != 0x80) return 0;
		v = (v << 6) | (s[*i + j] & 0x3F);
	}
	if ((k == 2 && v < 0x800) || (k == 3 && v < 0x10000) || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 0;
	*cp = v;
	*i += k + 1;
	return 1;
}

/* adds the label cp[0..k) to b; 0 if it is too long */
static int put_label(struct Buf *b, const unsigned *cp, size_t k)
{
	size_t start = b->n, i;
	int ascii = 1;
	for (i = 0; i < k; i++) if (cp[i] >= 128) ascii = 0;
	if (ascii) {
		for (i = 0; i < k; i++) bputc(b, (char)cp[i]);
	} else {
		bputs(b, "xn--");
		if (!puny(b, cp, k)) return 0;
	}
	return b->n - start <= MAXLABEL;
}

char *idna_to_ascii(const char *host)
{
	const unsigned char *s = (const unsigned char *)host;
	size_t n = strlen(host), i = 0, k = 0;
	unsigned *cp = xmalloc(sizeof *cp * (n + 1)), c;
	struct Buf b = {0, 0, 0};
	int ok = 1;
	while (ok && i < n) {
		if (!next_cp(s, n, &i, &c)) { ok = 0; break; }
		if (c == '.' || c == 0x3002 || c == 0xFF0E || c == 0xFF61) {
			ok = put_label(&b, cp, k);
			bputc(&b, '.');
			k = 0;
		} else if (c != 0xAD && c != 0x200B && c != 0x2060 && c != 0xFEFF) {
			cp[k++] = fold(c);
		}
	}
	if (ok) ok = put_label(&b, cp, k);
	xfree(cp);
	if (!ok || b.n > MAXHOST) { xfree(b.p); return NULL; }
	return b.p ? b.p : xdup("");
}

#endif
