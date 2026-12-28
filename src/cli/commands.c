#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hpwnr.h"
#include "msgs.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include "convert.h"
#endif

static int fail_with(const char *msg)
{
	report(msg == last_error() ? last_error_kind() : HPWNR_MSG_ERROR, "%s", msg);
	return 1;
}

/* some command reads or writes data */
#if !defined(HPWNR_NO_NET) || !defined(HPWNR_CFG_NO_CONVERT) || !defined(HPWNR_CFG_NO_KEYNN)
#define HAVE_IO 1
#endif

static void print_body(const unsigned char *b, size_t n)
{
	emit(stdout, (const char *)b, n);
	if (n && b[n - 1] != '\n') emit(stdout, "\n", 1);
}

/* note: the key or name, reported before "saved to" */
static int output(const struct pargs *p, const struct note *note, const char *file, const unsigned char *out, size_t n)
{
	const char *e;
#ifdef HPWNR_EXPORT
	if (!p->outfile) file = NULL; /* a library prints to stdout; only 'output <file>' saves a file */
#endif
	if (p->outfile) file = p->outfile;
	if (!file || (p->outfile && p->to_stdout)) {
		print_body(out, n);
		fflush(stdout);
	}
	if (note && note->text) report(note->kind, "%s", note->text);
	if (!file) return 0;
	e = write_file(file, out, n);
	if (e) return fail_with(fmt(MSG_WRITE_FILE, e));
	report(HPWNR_MSG_SAVED, "%s", file);
	return 0;
}

static char *join_texts(char **t, int n, const char *sep)
{
	size_t tot = 1, i;
	char *r;
	for (i = 0; i < (size_t)n; i++) tot += strlen(t[i]) + strlen(sep);
	r = xmalloc(tot);
	r[0] = 0;
	for (i = 0; i < (size_t)n; i++) { if (i) strcat(r, sep); strcat(r, t[i]); }
	return r;
}

#if !defined(HPWNR_CFG_NO_CONVERT) || !defined(HPWNR_CFG_NO_KEYNN)
static int is_blank(const unsigned char *b, size_t n)
{
	while (n && (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n')) { b++; n--; }
	return !n;
}

/* input: stdin, a file or the arguments; *path is the file name or NULL. No text at all is one error for every word. */
static unsigned char *read_input(const struct pargs *p, size_t *len, char **path)
{
	unsigned char *buf;
	char *name;
	*path = NULL;
	if (!p->ntexts) {
		if (stdin_is_terminal()) { fail_with(MSG_NO_TEXT); return NULL; }
		buf = read_stdin(len);
		if (!buf) fail_with(last_error());
		else if (is_blank(buf, *len)) { xfree(buf); fail_with(MSG_NO_TEXT); return NULL; }
		return buf;
	}
	name = join_texts(p->texts, p->ntexts, " ");
	buf = read_file(name, len);
	if (buf) {
		buf = text_input(buf, len);
		if (is_blank(buf, *len)) { xfree(buf); xfree(name); fail_with(MSG_NO_TEXT); return NULL; }
		*path = name;
	} else {
		if (!*trim(name)) { fail_with(MSG_NO_TEXT); return NULL; }
		buf = (unsigned char *)join_texts(p->texts, p->ntexts, "\n");
		*len = strlen((char *)buf);
	}
	return buf;
}

/* a file saved with 'full' starts with the response head (status line, headers, empty line); its length, else 0 */
static size_t full_head(const unsigned char *b, size_t n)
{
	size_t i = 5, e;
	if (n < 5 || memcmp(b, "HTTP/", 5)) return 0;
	while (i < n && (isdig(b[i]) || b[i] == '.')) i++;
	if (i + 4 > n || b[i] != ' ' || !isdig(b[i + 1]) || !isdig(b[i + 2]) || !isdig(b[i + 3])) return 0;
	if (i + 4 < n && b[i + 4] != ' ' && b[i + 4] != '\r' && b[i + 4] != '\n') return 0;
	for (i = 0; i < n; i = e + 1) {
		for (e = i; e < n && b[e] != '\n'; e++) {}
		if (e == n) return 0;
		if (e == i || (e == i + 1 && b[i] == '\r')) return e + 1;
	}
	return 0;
}
#endif

#ifdef HAVE_IO
/* *ops keeps the words that took effect: a failed sb or uri is dropped with a warning; NULL with the error reported */
static const unsigned char *apply_conv(const unsigned char *b, size_t n, int *ops, size_t *outn)
{
	*outn = n;
#ifndef HPWNR_CFG_NO_CONVERT
	if (*ops) {
		int ok;
		struct CvDiagnostics diagnostics = {0};
		const unsigned char *o = (const unsigned char *)cv_apply_ex(b, n, *ops, outn, &ok, &diagnostics);
		size_t i;
		for (i = 0; i < diagnostics.n; i++) report(HPWNR_MSG_WARNING, "%s", diagnostics.v[i]);
		cv_diag_free(&diagnostics);
		if (ok != 1) {
			report(HPWNR_MSG_WARNING, MSG_NOT_CONVERTED);
			*ops &= ~(CV_LINKS | CV_SINGBOX | CV_MIHOMO);
		}
		return o;
	}
#else
	(void)ops;
#endif
	return b;
}

static int lock_output(const struct pargs *p, const unsigned char **out, size_t *outn)
{
#ifndef HPWNR_CFG_NO_KEYNN
	char *b;
	if (!p->subkey) return 0;
	b = sub_encrypt(sub_key(p->subkey), *out, *outn);
	if (!b) return fail_with(MSG_ENCRYPTION_FAILED);
	*out = (const unsigned char *)b;
	*outn = strlen(b);
#else
	(void)p; (void)out; (void)outn;
#endif
	return 0;
}

/* the head (it ends with the empty line), then the body */
static unsigned char *join_head(const unsigned char *head, size_t hn, const unsigned char *body, size_t n, size_t *outn)
{
	struct Buf b = {0};
	bput(&b, (const char *)head, hn);
	bput(&b, (const char *)body, n);
	*outn = b.n;
	return (unsigned char *)b.p;
}
#endif

#ifndef HPWNR_NO_NET
static int run_fetch(const struct pargs *p)
{
	char *norm, *target = NULL;
	unsigned char *body;
	const unsigned char *out;
	size_t n = 0, outn;
	struct Buf head = {0};
	int d, st, ops = p->ops;
	if (!p->ntexts) return fail_with(MSG_NO_URL_OR_LINK);
	norm = unwrap_link(join_texts(p->texts, p->ntexts, " "));
	d = decrypt_link(norm, &target, NULL);
	if (d < 0) return fail_with(last_error());
	if (d == 0) target = norm;
	body = do_fetch(target, p->ua[0] ? resolve_ua(p->ua) : "", p->hwid, &p->hdr, &n, p->full ? &head : NULL);
	if (!body) return fail_with(last_error());
	if (p->full) bputc(&head, '\n'); /* the empty line after the head */
	st = http_status();
	if (st < 200 || st >= 300) {
		if (p->full) {
			out = join_head((const unsigned char *)head.p, head.n, body, n, &outn);
			output(p, NULL, NULL, out, outn);
		}
		{ char detail[96], message[128];
		  snprintf(detail, sizeof detail, "%d %s", st, http_reason(st));
		  snprintf(message, sizeof message, MSG_HTTP_ERROR, detail);
		  return fail_with(message); }
	}
	if (!n) report(HPWNR_MSG_WARNING, MSG_ANSWER_EMPTY);
	out = apply_conv(body, n, &ops, &outn);
	if (!out || lock_output(p, &out, &outn)) return 1;
	if (p->full) out = join_head((const unsigned char *)head.p, head.n, out, outn, &outn);
	return output(p, NULL,
					outn > 15000 && !p->to_stdout ? answer_file_name(registrable_label(domain_from_url(target)), ops, p->full, p->subkey) : NULL,
					out, outn);
}
#endif

#ifndef HPWNR_NO_BRIDGE
/* the address of the bridge for the link, nothing is fetched */
static int run_bridgelink(const struct pargs *p)
{
	char *norm, *target = NULL, *link;
	int d, bits = p->ops & (CV_LINKS | CV_SINGBOX | CV_MIHOMO | CV_B64);
	const char *f = bits ? mode_name(bits) : NULL;
	if (!p->ntexts) return fail_with(MSG_NO_URL_OR_LINK);
	norm = unwrap_link(join_texts(p->texts, p->ntexts, " "));
	d = decrypt_link(norm, &target, NULL);
	if (d < 0) return fail_with(last_error());
	if (d == 0) target = norm;
	if (!is_http_url(target)) return fail_with(MSG_BRIDGELINK_NEEDS_URL);
	link = bridge_link(target, p->hwid, p->ua[0] ? resolve_ua(p->ua) : "", &p->hdr, f, p->port, p->bridge_host);
	link = fmt("%s\n", link);
	return output(p, NULL, NULL, (const unsigned char *)link, strlen(link));
}
#endif

#ifndef HPWNR_CFG_NO_CONVERT
static int run_convert(const struct pargs *p)
{
	unsigned char *buf;
	const unsigned char *out;
	size_t len, outn, hl;
	char *path;
	int ops = p->ops;
	int requested_conversion = ops & (CV_LINKS | CV_SINGBOX | CV_MIHOMO);
	buf = read_input(p, &len, &path);
	if (!buf) return 1;
	hl = full_head(buf, len);
	out = apply_conv(buf + hl, len - hl, &ops, &outn);
	if (!out) return 1;
	/* A text argument that produced no conversion must not be echoed as if it were a result. */
	if (requested_conversion && !(ops & (CV_LINKS | CV_SINGBOX | CV_MIHOMO | CV_B64)) && p->ntexts && !p->subkey) return 0;
	if (path && !ops && !p->subkey) return 0; /* nothing was converted or locked: no file */
	if (lock_output(p, &out, &outn)) return 1;
	if (hl) out = join_head(buf, hl, out, outn, &outn);
	if (path && !p->to_stdout) path = ops ? convert_file_name(path, ops, p->subkey) : encrypt_file_name(path, p->subkey);
	else path = NULL;
	return output(p, NULL, path, out, outn);
}
#endif

#ifndef HPWNR_CFG_NO_KEYNN
static int run_encrypt_file(const struct pargs *p)
{
	const unsigned char *in, *out;
	size_t n, outn, hl;
	char *path;
	if (!p->ntexts) return fail_with(MSG_NO_TEXT);
	path = join_texts(p->texts, p->ntexts, " ");
	in = read_file(path, &n);
	if (!in) return fail_with(fmt(MSG_READ_FILE, path));
	hl = full_head(in, n);
	out = in + hl;
	outn = n - hl;
	if (lock_output(p, &out, &outn)) return 1;
	if (hl) out = join_head(in, hl, out, outn, &outn);
	return output(p, NULL, p->to_stdout ? NULL : encrypt_file_name(path, p->subkey), out, outn);
}

/* the first bytes are enough to rule out most wrong keys; with unwrap the plain text is Base64 and its decoding is the answer */
static unsigned char *open_with(const unsigned char *key, const unsigned char *ct, size_t cl, int unwrap, size_t *outn)
{
	unsigned char *pt, *u;
	if (cl > 32) {
		int plausible;
		pt = sub_decrypt_notag(key, ct, 32);
		plausible = pt && no_ctrl(pt, 32);
		xfree(pt);
		if (!plausible) return NULL;
	}
	pt = sub_decrypt_notag(key, ct, cl);
	*outn = cl;
	if (pt && unwrap) {
		u = b64_dec(pt, cl, outn);
		xfree(pt);
		pt = u;
	}
#ifndef HPWNR_CFG_NO_CONVERT
	if (pt && is_text(pt, *outn) && cv_is_profile((const char *)pt, *outn)) return pt;
#else
	if (pt && is_text(pt, *outn)) return pt; /* no JSON or link check without converters */
#endif
	xfree(pt);
	return NULL;
}

static unsigned char *try_keys(const unsigned char *ct, size_t cl, const char *only, const char *skip, int unwrap, char *used, size_t *outn)
{
	int k;
	for (k = 0; k < 90; k++) {
		char name[6];
		const unsigned char *key = sub_key_at(k, name);
		unsigned char *pt;
		if ((only && strcmp(only, name)) || (skip && !strcmp(skip, name))) continue;
		pt = open_with(key, ct, cl, unwrap, outn);
		if (pt) { strcpy(used, name); return pt; }
	}
	return NULL;
}

/* the key of the command, else the key in the file name (a hint only), else any key */
static unsigned char *find_plain(const struct pargs *p, const char *hint, const unsigned char *ct, size_t n, int unwrap, char *used, size_t *outn)
{
	unsigned char *pt;
	if (p->subkey) return try_keys(ct, n, p->subkey, NULL, unwrap, used, outn);
	if (!*hint) return try_keys(ct, n, NULL, NULL, unwrap, used, outn);
	pt = try_keys(ct, n, hint, NULL, unwrap, used, outn);
	if (pt) return pt;
	report(HPWNR_MSG_WARNING, MSG_DECRYPT_TRYING, hint);
	return try_keys(ct, n, NULL, hint, unwrap, used, outn);
}

static int decrypt_failed(const struct pargs *p)
{
	return fail_with(p->subkey ? fmt(MSG_DECRYPT_WITH, p->subkey) : MSG_DECRYPT);
}

/* A file named _b64 is decoded (after its key, if the name has one). Without a key and a label Base64 text is decoded,
	else the keys are tried. */
static int run_decrypt(const struct pargs *p)
{
	unsigned char *buf, *ct, *pt;
	const unsigned char *out;
	size_t len, ctn, ptn, outn, hl;
	char *path, used[6], hint[6] = "";
	int ops = p->ops, unwrap = 0, b64_only;
	buf = read_input(p, &len, &path);
	if (!buf) return 1;
	if (path) file_labels(path, hint, &unwrap);
	hl = full_head(buf, len);
	ct = b64_dec(buf + hl, len - hl, &ctn);
	if (!ct) return decrypt_failed(p);
	if (!ctn) return fail_with(MSG_NO_TEXT);
	b64_only = !p->subkey && !*hint && (unwrap || is_text(ct, ctn));
	if (b64_only) {
		pt = ct;
		ptn = ctn;
		report(HPWNR_MSG_INFO, MSG_DECODED_B64);
	} else {
		pt = find_plain(p, hint, ct, ctn, unwrap, used, &ptn);
		if (!pt) return decrypt_failed(p);
	}
	if (!p->subkey && !b64_only) report(HPWNR_MSG_KEY, "%s", used);
	out = apply_conv(pt, ptn, &ops, &outn);
	if (!out) return 1;
	if (hl) out = join_head(buf, hl, out, outn, &outn);
	return output(p, NULL, path && !p->to_stdout ? decrypt_file_name(path, ops) : NULL, out, outn);
}
#endif

static int has_target(const struct pargs *p) { return p->happ || p->incy || p->v2mode || p->ordinal != -1; }

static int encrypt_to(const struct pargs *p, const char *text, const struct note *note)
{
	char *r;
	if (!*trim(text)) return fail_with(MSG_NO_TEXT);
	r = encrypt_link(p->incy ? LK_INCY : p->v2mode ? LK_V2RAYTUN : LK_HAPP, p->ordinal, p->crypt5_legacy, p->name, text);
	if (!r) return fail_with(last_error());
	r = fmt("%s\n", r);
	return output(p, note, NULL, (const unsigned char *)r, strlen(r));
}

/* opens an encrypted or wrapped link; a format word re-encrypts it; -1 if not a link */
static int try_decrypt(const struct pargs *p)
{
	char *arg = trim(p->texts[0]), *norm = unwrap_link(arg), *plain = NULL, *line;
	struct note note;
	int d;
	d = decrypt_link(norm, &plain, &note);
	if (d < 0) return fail_with(last_error());
	if (!d && !strcmp(norm, arg)) return -1;
	if (has_target(p)) return encrypt_to(p, d ? plain : norm, &note);
	line = fmt("%s\n", d ? plain : norm);
	return output(p, &note, NULL, (const unsigned char *)line, strlen(line));
}

static int run_encrypt(const struct pargs *p)
{
	char *text;
	if (!p->ntexts) return fail_with(MSG_NO_TEXT);
	text = join_texts(p->texts, p->ntexts, " ");
	if (file_readable(text)) report(HPWNR_MSG_WARNING, MSG_FILE_AS_TEXT);
	return encrypt_to(p, text, NULL);
}

int run_command(const struct pargs *p)
{
	int r;
#ifndef HPWNR_NO_BRIDGE
	if (p->bridgelink) return run_bridgelink(p);
#endif
#ifndef HPWNR_CFG_NO_KEYNN
	if (p->decrypt) return run_decrypt(p);
#endif
#ifndef HPWNR_NO_NET
	if (does_fetch(p)) return run_fetch(p);
#endif
#ifndef HPWNR_CFG_NO_CONVERT
	if (p->ops) return run_convert(p);
#endif
#ifndef HPWNR_CFG_NO_KEYNN
	if (p->subkey) return run_encrypt_file(p);
#endif
	if (p->ntexts == 1 && (r = try_decrypt(p)) >= 0) return r;
	if (has_target(p)) return run_encrypt(p);
	if (!p->ntexts) return fail_with(MSG_NO_TEXT);
	if (!*trim(p->texts[0])) return fail_with(MSG_NO_TEXT);
	if (p->suppress_no_operation) return 0;
	return fail_with(MSG_NO_OPERATION);
}
