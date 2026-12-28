#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "hpwnr.h"
#include "msgs.h"

/* Phases, so that the order of the words never matters: collect, prune (words that only encrypt are dropped next to a request),
	resolve (contradictions), finish (the text and the checks of the whole command) */

struct words { const char **v; size_t n, cap; };

struct tok {
	const struct word *w;   /* NULL: no word of ours, so text, a file or a mistyped word */
	const char *raw, *a;    /* as typed; in lower case without dashes */
	const char *v1, *v2;    /* the arguments of the word: the value, or the name and the value of header */
	const char *label;      /* how a message calls the word (hwid 7, header X-A 1, fetch) */
	int state, used;        /* VAL_*; the arguments taken, the word itself included */
	int gone;               /* dropped: a repeat or without effect */
};

struct state {
	struct pargs p;
	struct tok *t;
	int nt;
	int mode;
	const char *mode_label, *key_word, *conv_label;
	const char *fetch_label; /* the first word of a request */
	int plain_fetch; /* the word fetch was given */
	int saw_decrypt; /* the word decrypt was given, used or not */
	struct slot hwid, ua, name, outfile, bridge_host;
	struct words unknown, cw; /* cw: the crypt words, read when the whole command is known */
};

static int is_link_like(const char *s)
{
	static const char *const prefix[] = {"http://", "https://", "happ://", "v2raytun://", "incy://"};
	size_t i;
	s = skip_ws(s);
	for (i = 0; i < sizeof prefix / sizeof *prefix; i++) if (sw_ci(s, prefix[i])) return 1;
	return 0;
}

static const char *strip_dashes(const char *s) { while (*s == '-') s++; return s; }

#ifndef HPWNR_CFG_NO_KEYNN
static int is_encrypted_link(const char *s)
{
	char *arg = trim(s), *norm = unwrap_link(arg);
#ifndef HPWNR_NO_NET
	if (is_http_url(arg)) return 0;
#endif
	return is_crypt_link(norm) || strcmp(norm, arg) != 0;
}

static void not_v2_scheme(struct pargs *p, const char *w, int scheme_given)
{
	if (scheme_given) note_warn(&p->notes, fmt(MSG_NOT_V2_SCHEME, w));
	else note_warn(&p->notes, fmt(MSG_NOT_V2_SCHEME_DEFAULT, w));
}
#endif

/* ---- 1 collect ---- */

/* the arguments of a word that takes some; a value is never a link */
static void take_arguments(struct tok *t, int argc, char **args, int i)
{
	const char *next = i + 1 < argc ? args[i + 1] : NULL;
	t->state = VAL_MISSING;
	switch (t->w->value) {
	case V_ONE:
		if (next && !is_link_like(next)) { t->used = 2; t->v1 = next; t->state = *skip_ws(next) ? VAL_GIVEN : VAL_EMPTY; }
		break;
	case V_PAIR:
		if (next && !is_link_like(next)) t->used = i + 2 < argc ? 3 : argc - i;
		if (t->used == 3) { t->v1 = args[i + 1]; t->v2 = args[i + 2]; t->state = VAL_GIVEN; }
		break;
	case V_PORT:
		if (next && *next && strspn(next, "0123456789") == strlen(next)) { t->used = 2; t->v1 = next; }
		break;
	}
}

/* a word of a request, with the value it needs */
static int is_request(const struct tok *t)
{
	if (!t->w || t->w->kind != K_REQUEST || !word_built(t->w)) return 0;
	return t->w->value == V_NONE || t->w->value == V_PORT || t->state == VAL_GIVEN;
}

static void collect(struct state *s, int argc, char **args)
{
	struct words seen = {0};
	int i = 0;
	while (i < argc) {
		struct tok *t = &s->t[s->nt++];
		size_t k;
		const char *key;
		memset(t, 0, sizeof *t);
		t->raw = args[i];
		t->a = lower(strip_dashes(t->raw));
		t->used = 1;
		t->w = is_quoted_arg(t->raw) ? NULL : word_find(t->a, IN_CLI);
		t->label = t->a;
		if (t->w) {
			if (t->w->value != V_NONE) take_arguments(t, argc, args, i);
			if (t->w->value == V_NONE && t->w->kind != K_ALONE) { /* the same word again; the aliases are one word */
				key = t->w->id == W_SUBKEY ? t->a : t->w->names;
				for (k = 0; k < seen.n && strcmp(seen.v[k], key); k++) {}
				if (k < seen.n) { t->gone = 1; rule_twice(&s->p.notes, t->raw); }
				else VPUSH(&seen, key);
			}
			if (is_request(t)) {
				if (t->w->id == W_HWID || t->w->id == W_UA) t->label = fmt("%s %s", t->a, t->v1);
				else if (t->w->id == W_HEADER) t->label = fmt("header %s %s", t->v1, t->v2);
			}
		}
		i += t->used;
	}
}

/* ---- 2 prune ---- */

/* a word that only encrypts a link (incy, v2, the Happ keys) does nothing when a request is made, whatever the order */
static int crypt_missing(const char *a);

static void prune(struct state *s)
{
	int k;
	for (k = 0; k < s->nt && !s->fetch_label; k++) {
		struct tok *t = &s->t[k];
		if (!t->gone && is_request(t)) s->fetch_label = t->label;
	}
	if (!s->fetch_label) return;
	for (k = 0; k < s->nt; k++) {
		struct tok *t = &s->t[k];
		if (t->gone || !t->w || t->w->kind != K_ENCRYPT || !word_built(t->w)) continue;
		if (t->w->id >= W_CRYPT && t->w->id <= W_CRYPT5OLD && crypt_missing(t->a)) continue;
		t->gone = 1;
		rule_no_effect(&s->p.notes, t->a, s->fetch_label);
	}
}

/* ---- 3 resolve ---- */

/* 1 if the word fits the mode so far. A word that contradicts it is an error. */
static int claim(struct state *s, int want, const char *label)
{
	int j = mode_join(s->mode, want);
	if (!j) {
		rule_conflict(&s->p.notes, s->mode_label, label);
		return 0;
	}
	if (j == 2) {
		s->mode = want;
		s->mode_label = xdup(label);
	}
	return 1;
}

#ifndef HPWNR_NO_BRIDGE
/* the number after bridgelink; the first good one counts */
static void set_port(struct state *s, const char *v)
{
	long n = strlen(v) <= 5 ? atol(v) : 0;
	if (n < 1 || n > 65535) note_err(&s->p.notes, fmt(MSG_PORT_IGNORED, v));
	else if (!s->p.port) s->p.port = (int)n;
}

/* bridgelink [port]: a number after it is the port of the address; again, the same port or none is a repeat, another port a contradiction */
static void bridgelink_word(struct state *s, const struct tok *t)
{
	struct pargs *p = &s->p;
	if (!claim(s, M_FETCH, t->a)) return;
	if (p->bridgelink) {
		long n = t->v1 && strlen(t->v1) <= 5 ? atol(t->v1) : 0;
		if (n >= 1 && n <= 65535 && p->port && n != p->port) rule_conflict(&p->notes, fmt("%s %d", t->a, p->port), fmt("%s %s", t->a, t->v1));
		else {
			rule_twice(&p->notes, t->v1 ? fmt("%s %s", t->raw, t->v1) : t->raw);
			if (t->v1) set_port(s, t->v1);
		}
		return;
	}
	p->bridgelink = 1;
	if (t->v1) set_port(s, t->v1);
}
#endif

/* key index of a crypt word (v2RayTun keys in v2 mode), -1 if none */
static int key_of_word(const char *a, int v2)
{
	if (v2) return !strcmp(a, "crypt3") ? 0 : !strcmp(a, "crypt4") ? 1 : !strcmp(a, "key3") ? 2 : -1;
	if (!strcmp(a, "crypt")) return 0;
	if (!strcmp(a, "crypt2")) return 1;
	if (!strcmp(a, "crypt3")) return 2;
	if (!strcmp(a, "crypt4")) return 3;
	if (!strcmp(a, "key3")) return -1;
	return 4;
}

/* a Happ key that this build does not have */
static int crypt_missing(const char *a)
{
	int key = key_of_word(a, 0);
#ifdef HPWNR_NO_CRYPT5
	if (key == 4) return 1;
#endif
#ifdef HPWNR_NO_CRYPT1_4
	if (key >= 0 && key < 4) return 1;
#endif
	(void)key;
	return 0;
}

/* the crypt words mean something else after v2, so they are read once all words are known */
static void crypt_final(struct state *s)
{
	struct pargs *p = &s->p;
	int v2 = s->mode == M_V2;
	size_t k;
	for (k = 0; k < s->cw.n; k++) {
		const char *raw = s->cw.v[k], *a = lower(strip_dashes(raw));
		int key = key_of_word(a, v2), legacy = strlen(a) > 6 && !strncmp(a, "crypt5", 6);
		if (key < 0) {
			if (v2) rule_conflict(&p->notes, "v2", a);
			else VPUSH(&s->unknown, raw);
			continue;
		}
		if (!v2 && crypt_missing(a)) { rule_missing(&p->notes, raw); continue; }
		if (!v2 && !claim(s, M_HAPP, a)) continue;
		if (!s->key_word) { p->ordinal = key; p->crypt5_legacy = legacy; s->key_word = a; }
		else if (p->ordinal != key || p->crypt5_legacy != legacy) rule_conflict(&p->notes, s->key_word, a);
	}
}

static void resolve(struct state *s)
{
	struct pargs *p = &s->p;
	int k;
	int saw_operation_word = 0;
	for (k = 0; k < s->nt; k++) {
		const struct tok *t = &s->t[k];
		const char *a = t->a, *val = t->v1;
		int ops = 0;
		if (t->gone) continue;
		if (!t->w) { VPUSH(&s->unknown, t->raw); continue; }
		if (!word_built(t->w)) { rule_missing(&p->notes, t->raw); continue; }
		switch (t->w->id) {
		case W_HELP: case W_VERSION: note_warn(&p->notes, fmt(MSG_ALONE, t->raw)); break;
		case W_BRIDGE: note_warn(&p->notes, fmt(MSG_FIRST_ARG, t->raw)); break;
		case W_FETCH:
			if (claim(s, M_FETCH, a)) p->fetch = s->plain_fetch = 1;
			break;
		case W_FULL:
			if (claim(s, M_FETCH, a)) p->fetch = p->full = 1;
			break;
		case W_HWID: case W_UA: {
			struct slot *slot = t->w->id == W_HWID ? &s->hwid : &s->ua;
			if (t->state != VAL_GIVEN) rule_needs_value(&p->notes, a, t->state);
			else if (claim(s, M_FETCH, t->label)) rule_value(&p->notes, slot, a, val, VAL_GIVEN, ' ');
			break;
		}
		case W_HEADER:
			if (t->state != VAL_GIVEN) rule_needs_pair(&p->notes, a);
			else if (claim(s, M_FETCH, t->label)) rule_header(&p->notes, &p->hdr, t->v1, t->v2, ' ');
			break;
		case W_BRIDGELINK:
#ifndef HPWNR_NO_BRIDGE
			bridgelink_word(s, t);
#endif
			break;
		case W_BRIDGEHOST:
			rule_value(&p->notes, &s->bridge_host, a, val, t->state, ' ');
			break;
		case W_URI: ops = CV_LINKS; break;
		case W_SB: ops = CV_SINGBOX; break;
		case W_MIHOMO: ops = CV_MIHOMO; break;
		case W_B64: ops = CV_B64; break;
		case W_DECRYPT:
			s->saw_decrypt = 1;
			if (claim(s, M_DECRYPT, a)) p->decrypt = 1;
			break;
		case W_SUBKEY:
			if (!p->subkey) p->subkey = xdup(a);
			else if (strcmp(p->subkey, a)) rule_conflict(&p->notes, p->subkey, a);
			break;
		case W_INCY:
			if (claim(s, M_INCY, a)) p->incy = 1;
			break;
		case W_V2:
			if (claim(s, M_V2, a)) p->v2mode = 1;
			break;
		case W_HAPP:
			if (claim(s, M_HAPP, a)) p->happ = 1;
			break;
		case W_NAME: rule_value(&p->notes, &s->name, a, val, t->state, ' '); break;
		case W_OUTPUT: rule_value(&p->notes, &s->outfile, a, val, t->state, ' '); break;
		case W_STDOUT: p->to_stdout = 1; break;
		default: VPUSH(&s->cw, t->raw); break; /* the crypt words and key3 */
		}
		if (ops) {
			int conv = ops & (CV_LINKS | CV_SINGBOX | CV_MIHOMO);
			if (conv && (p->ops & (CV_SINGBOX | CV_MIHOMO)) &&
						(((p->ops & CV_SINGBOX) && (conv & CV_MIHOMO)) ||
						((p->ops & CV_MIHOMO) && (conv & CV_SINGBOX))))
				rule_conflict(&p->notes, s->conv_label ? s->conv_label : "converter", a);
			else if (claim(s, M_CONVERT, a)) {
				p->ops |= ops;
				if (!s->conv_label && conv) s->conv_label = a;
			}
		}
	}
}

/* ---- 4 finish ---- */

static void unknown_word(struct state *s, const char *w)
{
#ifndef HPWNR_NO_V2RAYTUN
	if (!strcasecmp(strip_dashes(w), "key3")) {
		s->p.suppress_no_operation = 1;
		if (s->mode == M_INCY || s->mode == M_HAPP) rule_no_effect(&s->p.notes, w, s->mode_label);
		else note_warn(&s->p.notes, fmt(MSG_NO_EFFECT_WITHOUT, w, "v2"));
		return;
	}
#endif
	rule_unknown(&s->p.notes, w);
}

/* a single word like -x or --foo that is not a file: a mistyped option, not a text; -- and - stay text */
static int is_option_like(const char *w)
{
	return *w == '-' && isalnum_((unsigned char)*strip_dashes(w)) && !strpbrk(w, " \t\r\n") && !file_readable(w);
}

/* text: the first link, else the first file, else the first word that is not an option.
	Another link or file is a second thing to work on: the same again is a warning, another one an error. */
static void take_texts(struct state *s)
{
	struct pargs *p = &s->p;
	int saw_operation_word = 0;
	size_t k, text = s->unknown.n;
	for (k = 0; k < s->unknown.n && text == s->unknown.n; k++) if (is_link_like(s->unknown.v[k])) text = k;
	for (k = 0; k < s->unknown.n && text == s->unknown.n; k++) if (file_readable(s->unknown.v[k])) text = k;
	for (k = 0; k < s->unknown.n && text == s->unknown.n; k++) if (!is_option_like(s->unknown.v[k])) text = k;
	for (k = 0; k < s->unknown.n; k++) {
		const char *w = s->unknown.v[k];
		if (k == text) p->texts[p->ntexts++] = xdup(w);
		else if (text < s->unknown.n && (is_link_like(w) || file_readable(w))) {
			if (!strcmp(w, s->unknown.v[text])) rule_twice(&p->notes, w);
			else rule_conflict(&p->notes, s->unknown.v[text], w);
		} else {
			unknown_word(s, w);
		}
	}
	/* Unknown words still count as an attempted operation (e.g. key3 without v2). */
	for (k = 0; k < s->nt; k++) {
		const struct tok *t = &s->t[k];
		if (!t->gone && t->w && t->w->kind == K_ENCRYPT) saw_operation_word = 1;
	}
	if (saw_operation_word) p->suppress_no_operation = 1;
}

#ifndef HPWNR_CFG_NO_KEYNN
/* keyNN is dropped when there is nothing to encrypt or decrypt */
static void check_subkey(struct state *s)
{
	struct pargs *p = &s->p;
	int bare = s->mode == M_NONE && p->ntexts == 1;
	if (p->bridgelink) {
		rule_no_effect(&p->notes, p->subkey, "bridgelink");
		p->subkey = NULL;
		return;
	}
#ifndef HPWNR_NO_NET
	if (bare && is_link_like(p->texts[0])) p->fetch = 1;
#endif
	if (p->decrypt || p->ops || does_fetch(p) || (bare && file_readable(p->texts[0]))) return;
	if (s->mode == M_V2) not_v2_scheme(p, p->subkey, s->key_word != NULL);
	else if (s->mode == M_INCY || s->mode == M_HAPP) rule_no_effect(&p->notes, p->subkey, s->mode_label);
	else note_warn(&p->notes, fmt(MSG_NO_EFFECT_NEEDS, p->subkey, MSG_SUBKEY_NEEDS));
	p->subkey = NULL;
}
#endif

static void finish(struct state *s)
{
	struct pargs *p = &s->p;
#ifndef HPWNR_NO_NET
	p->hwid = s->hwid.val ? s->hwid.val : "";
	p->ua = s->ua.val ? s->ua.val : "";
#endif
	if (s->bridge_host.val) {
		if (!p->bridgelink) note_err(&p->notes, fmt(MSG_NEEDS_WORD, "bridgehost", "bridgelink"));
		const unsigned char *h = (const unsigned char *)s->bridge_host.val;
		for (; *h; h++) {
			if (*h <= 0x20 || *h == 0x7f || *h == '/' || *h == '?' || *h == '#' || *h == '@' || *h == '&' || *h == '=') {
				note_err(&p->notes, fmt(MSG_INVALID_BRIDGE_HOST, s->bridge_host.val));
				break;
			}
		}
	}
	p->name = s->name.val;
	p->outfile = s->outfile.val;
	p->bridge_host = s->bridge_host.val;
	if (p->name && !p->incy) { p->name = NULL; note_warn(&p->notes, fmt(MSG_NO_EFFECT_WITHOUT, "name", "incy")); }
	if (p->bridgelink && p->full) { p->full = 0; rule_no_effect(&p->notes, "full", "bridgelink"); }
	if (p->bridgelink && s->plain_fetch) rule_no_effect(&p->notes, "fetch", "bridgelink");
	crypt_final(s);
	take_texts(s);
#ifndef HPWNR_NO_NET
	if (s->saw_decrypt && p->ntexts == 1 && is_http_url(p->texts[0])) note_err(&p->notes, xdup(MSG_DECRYPT_URL));
	{
		char *e = header_problem(&p->hdr, p->ua, p->hwid);
		if (e) note_err(&p->notes, e);
	}
#endif
#ifndef HPWNR_CFG_NO_KEYNN
	if (p->decrypt && p->ntexts == 1 && is_encrypted_link(p->texts[0])) {
		note_warn(&p->notes, xdup(MSG_DECRYPT_LINK));
		p->decrypt = 0;
		s->mode = M_NONE;
	}
	if (p->subkey) check_subkey(s);
#endif
}

struct pargs parse_all_args(int argc, char **args)
{
	struct state s;
	memset(&s, 0, sizeof s);
	s.mode = M_NONE;
	s.p.ordinal = -1;
	s.t = xmalloc(sizeof *s.t * (size_t)(argc + 1));
	s.p.texts = xmalloc(sizeof(char *) * (size_t)(argc + 1));
	s.p.hdr.name = xmalloc(sizeof(char *) * (size_t)(argc / 3 + 1));
	s.p.hdr.val = xmalloc(sizeof(char *) * (size_t)(argc / 3 + 1));
	collect(&s, argc, args);
	prune(&s);
	resolve(&s);
	finish(&s);
	return s.p;
}

int does_fetch(const struct pargs *p)
{
#ifndef HPWNR_NO_NET
	return p->fetch || p->hwid[0] || p->ua[0] || p->hdr.n || (p->ops && p->ntexts == 1 && is_http_url(p->texts[0]));
#else
	(void)p;
	return 0;
#endif
}

int is_word(const char *s, int id)
{
	char *a = lower(strip_dashes(s));
	const struct word *w = word_find(a, id == W_LAN ? IN_BRIDGE : IN_CLI);
	xfree(a);
	return w && w->id == id;
}
