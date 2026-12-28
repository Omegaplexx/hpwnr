#include <string.h>
#include <strings.h>
#include "hpwnr.h"

int looks_like_scheme_link(const char *s)
{
	size_t i;
	s = skip_ws(s);
	if (!isalpha_((unsigned char)s[0])) return 0;
	for (i = 1; s[i]; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == ':') return s[i + 1] == '/' && s[i + 2] == '/';
		if (isalnum_(c) || c == '+' || c == '.' || c == '-') continue;
		return 0;
	}
	return 0;
}

static const char *strip_either(const char *s, const char *a, const char *b)
{
	const char *r = strip_ci(s, a);
	return r ? r : strip_ci(s, b);
}

static char *decode_base64_link(const char *s)
{
#ifdef HPWNR_NO_BASE64
	(void)s;
	return NULL;
#else
	char *c = trim(s);
	size_t n = strlen(c), i, dl;
	unsigned char *data;
	if (n < 8 || !b64_one_alphabet(c, n, "")) return NULL;
	data = b64_dec((unsigned char *)c, n, &dl);
	if (!data) return NULL;
	for (i = 0; i < dl; i++)
		if (!((data[i] >= 0x20 && data[i] <= 0x7e) || data[i] == 9 || data[i] == 10 || data[i] == 13)) return NULL;
	c = trim(fmt("%.*s", (int)dl, (char *)data));
	return looks_like_scheme_link(c) ? c : NULL;
#endif
}

static char *unwrap_wrapper(const char *s)
{
	char *t = trim(s), *rest, *b;
	const char *inner = strip_either(t, "happ://add/", "v2raytun://import/");
	if (!inner) return NULL;
	rest = trim(inner);
	if (!*rest) return NULL;
	if (strchr(rest, '%')) {
		char *dec = pdecode(rest);
		if (*dec) rest = trim(dec);
	}
	if (looks_like_scheme_link(rest)) return rest;
	b = decode_base64_link(rest);
	if (b) return b;
	return *rest ? rest : NULL;
}

static int is_link_delim(unsigned char c)
{
	if (c < 0x20 || c > 0x7e) return 1;
	return strchr(" &#\"'`<>\\|^{}[]", c) != NULL;
}

static long index_of_scheme(const char *s, const char *scheme)
{
	size_t n = strlen(s), m = strlen(scheme), i;
	for (i = 0; i + m <= n; i++) {
		if (strncasecmp(s + i, scheme, m) == 0) {
			size_t r = i + m;
			if (r + 3 <= n && !memcmp(s + r, "://", 3)) return (long)i;
			if (r + 3 <= n && s[r] == '%' && s[r + 1] == '3' && (s[r + 2] == 'a' || s[r + 2] == 'A')) return (long)i;
		}
	}
	return -1;
}

static char *carve(const char *s, size_t start)
{
	size_t end = start;
	while (s[end] && !is_link_delim((unsigned char)s[end])) end++;
	return xdupn(s + start, end - start);
}

static char *extract_embedded(const char *raw, const char *scheme, int depth)
{
	char *trimmed = trim(raw), *pre = fmt("%s%%", scheme);
	long start = index_of_scheme(trimmed, scheme);
	if (start < 0) {
		if (depth < 2 && has_ci(trimmed, pre)) {
			char *once = pdecode(trimmed);
			if (strcmp(once, trimmed)) return extract_embedded(once, scheme, depth + 1);
		}
		return NULL;
	}
	return trim(pdecode(carve(trimmed, (size_t)start)));
}

static char *embedded_link(const char *url)
{
	static const char *const schemes[] = {"happ", "v2raytun", "incy"};
	size_t i;
	for (i = 0; i < sizeof schemes / sizeof *schemes; i++) {
		char *r = extract_embedded(url, schemes[i], 0);
		int ok = r && (i < 2 ? sw_ci(r, fmt("%s://", schemes[i])) && strlen(r) > strlen(schemes[i]) + 3
								: strip_either(r, "incy://add/", "incy://import/") != NULL);
		if (ok) return r;
	}
	return NULL;
}

static int incy_scheme(const char *s)
{
	static const char *p[] = {"http://", "https://", "vless://", "vmess://", "trojan://", "ss://", "hy2://",
								"hysteria2://", "socks://", "socks5://", "wireguard://", "wg://"};
	size_t i;
	for (i = 0; i < sizeof p / sizeof *p; i++) if (sw_ci(s, p[i])) return 1;
	return 0;
}

static char *incy_b64_or_null(const char *s)
{
#ifdef HPWNR_NO_BASE64
	(void)s;
	return NULL;
#else
	size_t n = strlen(s), dl, i;
	unsigned char *d;
	for (i = 0; i < n; i++)
		if (!isalnum_((unsigned char)s[i]) && !strchr("+/=-_", s[i])) return NULL;
	d = b64_dec((const unsigned char *)s, n, &dl);
	return d ? utf8_lossy(d, dl, &i) : NULL;
#endif
}

static char *strip_incy_prefix(const char *link)
{
	const char *x = strip_either(trim(link), "incy://add/", "incy://import/");
	char *tail, *decoded;
	if (!x) return NULL;
	tail = trim(x);
	if (!*tail) return NULL;
	decoded = pdecode(tail);
	if (!*decoded) decoded = tail;
	return incy_scheme(decoded) ? decoded : incy_b64_or_null(decoded);
}

static char *unwrap_once(const char *s)
{
	char *t = trim(s), *r;
	if ((r = unwrap_wrapper(t))) return r;
	if ((r = strip_incy_prefix(t))) return r;
	return sw_ci(t, "http://") || sw_ci(t, "https://") ? embedded_link(t) : NULL;
}

char *unwrap_link(const char *s)
{
	char *cur = trim(s);
	int i;
	for (i = 0; i < 6; i++) {
		char *next = unwrap_once(cur);
		if (!next) break;
		cur = next;
	}
	return cur;
}
