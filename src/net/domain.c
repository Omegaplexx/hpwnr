#include "hpwnr.h"

#ifndef HPWNR_NO_NET
#include <string.h>
#include "psl.h"

static int psl_has(const char *prefix, const char *cand)
{
	char *needle = fmt("%s%s", prefix, cand);
	size_t nl = strlen(needle);
	/* one rule per line: suffix, *.rule or !rule */
	const char *p = psl_txt;
	while (*p) {
		const char *eol = strchr(p, '\n');
		size_t ll = eol ? (size_t)(eol - p) : strlen(p);
		if (ll == nl && !memcmp(p, needle, nl)) return 1;
		p = eol ? eol + 1 : p + ll;
	}
	return 0;
}

static char *join_labels(char **l, size_t from, size_t n)
{
	size_t i, tot = 1;
	char *r;
	for (i = from; i < n; i++) tot += strlen(l[i]) + 1;
	r = xmalloc(tot);
	r[0] = 0;
	for (i = from; i < n; i++) { if (i > from) strcat(r, "."); strcat(r, l[i]); }
	return r;
}

static size_t public_suffix_len(char **l, size_t n)
{
	size_t i, best = 1;
	for (i = 0; i < n; i++) {
		char *cand = join_labels(l, i, n);
		if (psl_has("!", cand)) return (n - i) - 1;
	}
	for (i = 0; i < n; i++) {
		size_t len = n - i;
		if (psl_has("", join_labels(l, i, n)) && len > best) best = len;
		if (len >= 2 && psl_has("*.", join_labels(l, i + 1, n)) && len > best) best = len;
	}
	return best;
}

char *registrable_label(const char *host)
{
	char *h = lower(host), *tok, **labels = xmalloc(sizeof(char *) * (strlen(h) + 1));
	size_t n = 0, i, sl;
	int alldig = 1;
	for (tok = h; *tok;) {
		char *dot = strchr(tok, '.');
		size_t len = dot ? (size_t)(dot - tok) : strlen(tok);
		if (len) labels[n++] = xdupn(tok, len);
		tok += len + (dot ? 1 : 0);
	}
	if (!n) return xdup("sub");
	for (i = 0; i < n; i++) { char *p; for (p = labels[i]; *p; p++) if (!isdig((unsigned char)*p)) alldig = 0; }
	if (alldig) {
		char *r = xmalloc(strlen(h) + 2);
		r[0] = 0;
		for (i = 0; i < n; i++) { if (i) strcat(r, "_"); strcat(r, labels[i]); }
		return r;
	}
	sl = public_suffix_len(labels, n);
	return n > sl ? labels[n - sl - 1] : labels[0];
}

char *domain_from_url(const char *raw)
{
	struct url u;
	char *h;
	if (parse_url(raw, NULL, &u)) return xdup("sub");
	h = xdup(u.host);
	url_free(&u);
	return h;
}

#endif
