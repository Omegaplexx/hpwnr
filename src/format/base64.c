#include <stdlib.h>
#include <string.h>
#include "hpwnr.h"

#ifndef HPWNR_NO_BASE64

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* reading is lenient, decoding is strict */
unsigned char *b64_dec(const unsigned char *s, size_t n, size_t *outlen)
{
	size_t i, m = 0, o = 0, q;
	char *t = xmalloc(n + 4);
	unsigned char *out;
	for (i = 0; i < n; i++) {
		char c = (char)s[i];
		if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
		t[m++] = c == '-' ? '+' : c == '_' ? '/' : c;
	}
	while (m % 4) t[m++] = '=';
	out = xmalloc(m / 4 * 3 + 3);
	for (q = 0; q < m; q += 4) {
		unsigned v[4], pad = 0, acc;
		int j;
		for (j = 0; j < 4; j++) {
			char c = t[q + j];
			const char *p;
			if (c == '=') {
				if (q + 4 != m || j < 2) goto bad;
				pad++;
				v[j] = 0;
			} else {
				if (pad) goto bad;
				p = c ? strchr(B64, c) : NULL;
				if (!p) goto bad;
				v[j] = (unsigned)(p - B64);
			}
		}
		if ((pad == 1 && (v[2] & 3)) || (pad == 2 && (v[1] & 15))) goto bad;
		acc = v[0] << 18 | v[1] << 12 | v[2] << 6 | v[3];
		out[o++] = (unsigned char)(acc >> 16);
		if (pad < 2) out[o++] = (unsigned char)(acc >> 8);
		if (pad < 1) out[o++] = (unsigned char)acc;
	}
	xfree(t);
	*outlen = o;
	return out;
bad:
	xfree(t);
	xfree(out);
	return NULL;
}

char *b64_enc(const unsigned char *d, size_t n)
{
	size_t i, o = 0;
	char *out = xmalloc((n + 2) / 3 * 4 + 1);
	for (i = 0; i < n; i += 3) {
		unsigned v = (unsigned)d[i] << 16;
		if (i + 1 < n) v |= (unsigned)d[i + 1] << 8;
		if (i + 2 < n) v |= d[i + 2];
		out[o++] = B64[v >> 18 & 63];
		out[o++] = B64[v >> 12 & 63];
		out[o++] = i + 1 < n ? B64[v >> 6 & 63] : '=';
		out[o++] = i + 2 < n ? B64[v & 63] : '=';
	}
	out[o] = 0;
	return out;
}

/* one alphabet only: +/ or -_ */
int b64_one_alphabet(const char *s, size_t n, const char *extra)
{
	size_t i;
	int has_std = 0, has_url = 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (isalnum_(c) || c == '=' || (c && strchr(extra, c))) continue;
		if (c == '+' || c == '/') has_std = 1;
		else if (c == '-' || c == '_') has_url = 1;
		else return 0;
	}
	return !(has_std && has_url);
}

char *b64u_enc(const unsigned char *d, size_t n)
{
	char *r = b64_enc(d, n), *p;
	size_t l;
	for (p = r; *p; p++) { if (*p == '+') *p = '-'; else if (*p == '/') *p = '_'; }
	l = strlen(r);
	while (l && r[l - 1] == '=') r[--l] = 0;
	return r;
}

#endif
