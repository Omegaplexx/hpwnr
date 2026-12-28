#include "hpwnr.h"

#ifndef HPWNR_CFG_NO_CONVERT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "convert.h"
#include "xray.h"
#ifndef HPWNR_NO_SINGBOX
#include "singbox.h"
#endif
#ifndef HPWNR_NO_MIHOMO
#include "mihomo.h"
#endif

void cv_diag_add(struct CvDiagnostics *d, const char *text)
{
	if (d && text && *text) VPUSH(d, xdup(text));
}

void cv_diag_free(struct CvDiagnostics *d)
{
	size_t i;
	if (!d) return;
	for (i = 0; i < d->n; i++) xfree(d->v[i]);
	xfree(d->v); d->v = NULL; d->n = d->cap = 0;
}

static const char *const PROXY_SCHEMES[] = {
	"vless://", "vmess://", "trojan://", "ss://", "ssr://", "hysteria://", "hysteria2://",
	"hy2://", "tuic://", "socks://", "http://", "https://", "happ://"
};

/* ---------- text helpers ---------- */

Sv sv_mk(const char *p, size_t n) { Sv s; s.p = p; s.n = n; return s; }

Sv sv_trim(Sv s)
{
	size_t st, l = trim_span(s.p, s.n, &st);
	return sv_mk(s.p + st, l);
}

#ifndef HPWNR_NO_BASE64
static Sv sv_trim_start(Sv s)
{
	size_t i = ws_lead(s.p, s.n);
	return sv_mk(s.p + i, s.n - i);
}
#endif

int sv_lead(Sv s, int c) { return s.n && (unsigned char)s.p[0] == (unsigned)c; }
int sv_lead_brace(Sv s) { return sv_lead(s, '{') || sv_lead(s, '['); }

static int has_proxy_scheme(Sv s);

static Sv join_trim(const struct SvList *l, int dedup_uri)
{
	struct Buf b = {0, 0, 0};
	struct SvList unique = {0};
	size_t i, j;
	Sv r;
	if (!dedup_uri) {
		for (i = 0; i < l->n; i++) {
			if (i) bputc(&b, '\n');
			bput(&b, l->v[i].p, l->v[i].n);
		}
		if (!b.p) return sv_mk("", 0);
		r = sv_mk(b.p, b.n);
		return sv_trim(r);
	}
	for (i = 0; i < l->n; i++) {
		size_t pos = 0;
		Sv line;
		Sv item = sv_trim(l->v[i]);
		if (sv_lead_brace(item)) {
			VPUSH(&unique, l->v[i]);
			continue;
		}
		while (sv_next_line(l->v[i], &pos, &line)) {
			int duplicate = 0;
			if (!line.n) continue;
			if (has_proxy_scheme(line)) {
				for (j = 0; j < unique.n; j++)
					if (line.n == unique.v[j].n && !memcmp(line.p, unique.v[j].p, line.n)) { duplicate = 1; break; }
			}
			if (!duplicate) VPUSH(&unique, line);
		}
	}
	for (i = 0; i < unique.n; i++) {
		if (i) bputc(&b, '\n');
		bput(&b, unique.v[i].p, unique.v[i].n);
	}
	if (!b.p) return sv_mk("", 0);
	r = sv_mk(b.p, b.n);
	return sv_trim(r);
}

static int starts_ci(Sv s, const char *prefix)
{
	size_t pl = strlen(prefix);
	return s.n >= pl && !strncasecmp(s.p, prefix, pl);
}

/* the first 1024 chars hold no CR or LF */
int sv_is_compact(Sv s)
{
	size_t i, chars = 0;
	for (i = 0; i < s.n; i++) {
		unsigned char c = (unsigned char)s.p[i];
		if ((c & 0xC0) == 0x80) continue;
		if (chars >= 1024) break;
		chars++;
		if (c == '\n' || c == '\r') return 0;
	}
	return 1;
}

int sv_is_json(Sv s) { return j_parse(s.p, s.n) != NULL; }

/* ---------- base64 unwrap ---------- */

static int has_proxy_scheme(Sv s)
{
	size_t i;
	for (i = 0; i < sizeof PROXY_SCHEMES / sizeof *PROXY_SCHEMES; i++) if (starts_ci(s, PROXY_SCHEMES[i])) return 1;
	return 0;
}

int sv_unbase64(Sv input, Sv *out)
{
#ifdef HPWNR_NO_BASE64
	(void)input; (void)out;
	return 0;
#else
	Sv cleaned, dec;
	size_t i, nl = 0, dl = 0;
	char *norm;
	unsigned char *data;
	if (input.n < 10) return 0;
	cleaned = sv_trim(input);
	if (!cleaned.n || !b64_one_alphabet(cleaned.p, cleaned.n, " \t\r\n")) return 0;
	norm = xmalloc(cleaned.n);
	for (i = 0; i < cleaned.n; i++) if (cleaned.p[i] != '=') norm[nl++] = cleaned.p[i];
	data = b64_dec((const unsigned char *)norm, nl, &dl);
	if (data && dl && is_text(data, dl)) {
		dec = sv_trim_start(sv_mk((const char *)data, dl));
		if (dec.n && (sv_lead_brace(dec) || has_proxy_scheme(dec))) {
			*out = dec;
			return 1;
		}
	}
	xfree(data);
	return 0;
#endif
}

int sv_next_line(Sv in, size_t *pos, Sv *line)
{
	size_t e = *pos;
	if (e > in.n) return 0;
	while (e < in.n && in.p[e] != '\n') e++;
	*line = sv_trim(sv_mk(in.p + *pos, e - *pos));
	*pos = e + 1;
	return 1;
}

Sv sv_unwrap_ex(Sv input, int json_to_uri, int depth, int mihomo)
{
	struct SvList res = {0, 0, 0};
	Sv dec, t;
	size_t pos = 0;
	if (depth > 8) return sv_trim(input);

	if (sv_unbase64(input, &dec)) return sv_unwrap_ex(dec, json_to_uri, depth + 1, mihomo);

#ifndef HPWNR_NO_URI
	if (json_to_uri) {
		Sv whole = sv_trim(input);
		if (sv_lead_brace(whole)) {
			Json *v = j_parse(whole.p, whole.n);
			if (v) {
				uri_emit_ex(v, whole, &res, mihomo);
				return join_trim(&res, json_to_uri);
			}
		}
	}
#endif

	while (sv_next_line(input, &pos, &t)) {
		if (!t.n) continue;
		if (sv_unbase64(t, &dec)) {
			VPUSH(&res, sv_unwrap_ex(dec, json_to_uri, depth + 1, mihomo));
		} else {
#ifndef HPWNR_NO_URI
			Json *v = json_to_uri && sv_lead_brace(t) ? j_parse(t.p, t.n) : NULL;
			if (v) { uri_emit_ex(v, t, &res, mihomo); continue; }
#endif
			VPUSH(&res, t);
		}
	}
	return join_trim(&res, json_to_uri);
}

Sv sv_unwrap(Sv input, int json_to_uri, int depth)
{
	return sv_unwrap_ex(input, json_to_uri, depth, 0);
}

static Sv convert_all(Sv input, int json_to_uri, int xray_to_sb, int xray_to_mihomo)
{
#ifndef HPWNR_NO_MIHOMO
	if (xray_to_mihomo) return mh_convert_all(input, json_to_uri);
#else
	(void)xray_to_mihomo;
#endif
#ifndef HPWNR_NO_SINGBOX
	if (xray_to_sb) return sb_convert_all(input, json_to_uri);
#else
	(void)xray_to_sb;
#endif
	return sv_unwrap(input, json_to_uri, 0);
}

/* ---------- what counts as a profile ---------- */

int cv_is_profile(const char *in, size_t n)
{
	Sv all = sv_trim(sv_mk(in, n)), dec, t;
	size_t pos = 0;
	if (!all.n) return 0;
	if (sv_unbase64(all, &dec)) return 1;
	if (sv_lead_brace(all) && sv_is_json(all)) return 1;
	while (sv_next_line(all, &pos, &t)) {
		if (!t.n) continue;
		if (has_proxy_scheme(t)) return 1;
		if (sv_lead_brace(t) && sv_is_json(t)) return 1;
		if (sv_unbase64(t, &dec)) return 1;
	}
	return 0;
}

/* ---------- entry point ---------- */

const char *cv_convert(const char *in, size_t n, int ops, size_t *outlen)
{
	Sv r = convert_all(sv_mk(in, n), (ops & CV_LINKS) != 0, (ops & CV_SINGBOX) != 0, (ops & CV_MIHOMO) != 0);
	if (memchr(r.p, 0xC0, r.n)) {
		char *c = xdupn(r.p, r.n);
		r.n = unnul(c, r.n);
		r.p = c;
	}
	*outlen = r.n;
	return r.p;
}

/* the result holds a link: JSON that has nothing to convert passes the converter unchanged */
static int has_link(const char *o, size_t n)
{
	Sv all = sv_mk(o, n), t;
	size_t pos = 0;
	while (sv_next_line(all, &pos, &t)) if (has_proxy_scheme(t)) return 1;
	return 0;
}

/* a sing-box config with at least one entry in "outbounds" */
static int has_outbounds(const char *o, size_t n)
{
	static const char key[] = "\"outbounds\"";
	size_t i, j, kl = sizeof key - 1;
	for (i = 0; i + kl <= n; i++) {
		if (o[i] != '"' || memcmp(o + i, key, kl)) continue;
		j = i + kl;
		j += ws_lead(o + j, n - j);
		if (j >= n || o[j++] != ':') continue;
		j += ws_lead(o + j, n - j);
		if (j >= n || o[j++] != '[') continue;
		j += ws_lead(o + j, n - j);
		if (j < n && o[j] != ']') return 1;
	}
	return 0;
}

static int has_mihomo(const char *o, size_t n)
{
	return n >= 8 && (strstr(o, "proxies:") != NULL || strstr(o, "proxy-groups:") != NULL);
}

/* the same non-empty lines: the converter changed nothing */
static int same_lines(const char *a, size_t an, const char *b, size_t bn)
{
	Sv x = sv_mk(a, an), y = sv_mk(b, bn), s, t;
	size_t px = 0, py = 0;
	for (;;) {
		int hx, hy;
		while ((hx = sv_next_line(x, &px, &s)) && !s.n) {}
		while ((hy = sv_next_line(y, &py, &t)) && !t.n) {}
		if (!hx || !hy) return hx == hy;
		if (s.n != t.n || memcmp(s.p, t.p, s.n)) return 0;
	}
}

#ifndef HPWNR_NO_URI
static void uri_diag_outbound(struct CvDiagnostics *diagnostics, const Json *outbound, size_t index)
{
	Json *config, *outbounds;
	struct SvList links = {0};
	char *text;
	size_t i;
	const char *proto = xj_protocol(outbound);
	if (!*proto || xj_non_proxy(proto)) return;
	config = j_obj(); outbounds = j_arr();
	j_push(outbounds, j_clone(outbound)); j_set(config, "outbounds", outbounds);
	text = j_compact(config);
	uri_emit(config, sv_mk(text, strlen(text)), &links);
	for (i = 0; i < links.n; i++) {
		if (links.v[i].n && has_proxy_scheme(links.v[i])) return;
	}
	cv_diag_add(diagnostics, fmt("URI conversion skipped outbound %zu (%s): no usable link was produced", index, proto));
}

static void uri_diagnostics(const char *text, size_t n, struct CvDiagnostics *diagnostics)
{
	Json *root = j_parse(text, n), *outbounds;
	size_t i;
	if (!root || !diagnostics) return;
	if (root->t == J_OBJ) {
		outbounds = j_opt_arr(root, "outbounds");
		if (outbounds) {
			for (i = 0; i < outbounds->len; i++) {
				Json *outbound = j_arr_obj(outbounds, i);
				if (outbound) uri_diag_outbound(diagnostics, outbound, i);
			}
		}
	} else if (root->t == J_ARR) {
		for (i = 0; i < root->len; i++) {
			Json *item = j_arr_obj(root, i), *items;
			if (!item) continue;
			items = j_opt_arr(item, "outbounds");
			if (!items) continue;
			{
				size_t j;
				for (j = 0; j < items->len; j++) {
					Json *outbound = j_arr_obj(items, j);
					if (outbound) uri_diag_outbound(diagnostics, outbound, j);
				}
			}
		}
	}
}
#endif

static void xnotes_to_diagnostics(struct CvDiagnostics *diagnostics, const char *kind,
									const struct XNotes *notes)
{
	size_t i;
	if (!diagnostics || !notes) return;
	for (i = 0; i < notes->n; i++) cv_diag_add(diagnostics, fmt("%s: %s", kind, notes->v[i]));
}

static void converter_diagnostics(const char *text, size_t n, int ops,
									struct CvDiagnostics *diagnostics)
{
	if (!diagnostics) return;
#ifndef HPWNR_NO_SINGBOX
	if ((ops & CV_SINGBOX) && !(ops & CV_LINKS)) {
		Json *root = j_parse(text, n);
		size_t i;
		if (root && root->t == J_ARR) {
			/* Subscription files commonly contain a JSON array of Xray documents.
				Diagnose every document, not only the array as a non-document. */
			for (i = 0; i < root->len; i++) if (root->v[i]->t == J_OBJ) {
				char *one = j_compact(root->v[i]);
				struct SbResult result;
				int status = sb_convert_ex(one, strlen(one), "", &result);
				(void)status;
				xnotes_to_diagnostics(diagnostics, "sing-box", &result.notes);
			}
			return;
		}
		{
			struct SbResult result;
			int status = sb_convert_ex(text, n, "", &result);
			(void)status;
			xnotes_to_diagnostics(diagnostics, "sing-box", &result.notes);
		}
	}
#endif
#ifndef HPWNR_NO_MIHOMO
	if ((ops & CV_MIHOMO) && !(ops & CV_LINKS)) {
		struct MhResult result;
		int status = mh_convert_ex(text, n, &result);
		(void)status;
		for (size_t i = 0; i < result.notes.n; i++)
			cv_diag_add(diagnostics, fmt("mihomo: %s", result.notes.v[i]));
		mh_result_free(&result);
	}
#endif
}

const char *cv_apply_ex(const unsigned char *b, size_t n, int ops, size_t *outn, int *ok,
						struct CvDiagnostics *diagnostics)
{
	const char *o = (const char *)b;
	int conv = ops & (CV_LINKS | CV_SINGBOX | CV_MIHOMO);
	*outn = n;
	*ok = 1;
	if (conv) {
		size_t m, cn;
		char *t = utf8_lossy(b, n, &m);
		const char *c = cv_convert(t, m, conv, &cn);
		int found = cv_is_profile(t, m) && cn && ((conv & CV_LINKS) ? has_link(c, cn) : (conv & CV_MIHOMO) ? has_mihomo(c, cn) : has_outbounds(c, cn));
		*ok = !found ? 0 : same_lines(t, m, c, cn) ? 2 : 1;
		#ifndef HPWNR_NO_URI
		if ((ops & CV_LINKS) && diagnostics) {
			uri_diagnostics((const char *)t, m, diagnostics);
		}
		#endif
		converter_diagnostics((const char *)t, m, ops, diagnostics);
		if (!found && diagnostics) {
			/* The CLI already reports MSG_NOT_CONVERTED. Protocol diagnostics above add detail;
				a non-profile must not receive a misleading URI warning in sb/mihomo mode. */
		}
		if (*ok == 1) { o = c; *outn = cn; }
	}
#ifndef HPWNR_NO_BASE64
	if (ops & CV_B64) {
		char *e = b64_enc((const unsigned char *)o, *outn);
		o = e;
		*outn = strlen(e);
	}
#endif
	return o;
}

const char *cv_apply(const unsigned char *b, size_t n, int ops, size_t *outn, int *ok)
{
	return cv_apply_ex(b, n, ops, outn, ok, NULL);
}

#endif
