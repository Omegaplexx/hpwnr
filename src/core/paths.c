#include <string.h>
#include "hpwnr.h"

#if defined(_WIN32) || defined(HPWNR_TEST_WIN_PATHS)
#define PATH_WIN 1
#else
#define PATH_WIN 0
#endif

static int is_psep(int c) { return c == '/' || (PATH_WIN && c == '\\'); }

static size_t trim_path_end(const char *p, size_t len, size_t keep)
{
	while (len > keep) {
		size_t i = len, start, extra, cl;
		while (i > keep && !is_psep(p[i - 1])) i--;
		if (i > keep) { start = i; extra = 1; } else { start = keep; extra = 0; }
		cl = len - start;
		if (cl == 0 || (cl == 1 && p[start] == '.')) { len -= cl + extra; continue; }
		break;
	}
	return len;
}

const char *mode_name(int ops)
{
	static const char *const names[] = {"", "uri", "sb", "sb_uri", "b64", "uri_b64", "sb_b64", "sb_uri_b64",
		"mh", "mh_uri", "mh_sb", "mh_sb_uri", "mh_b64", "mh_uri_b64", "mh_sb_b64", "mh_sb_uri_b64"};
	return names[ops & 15];
}

struct pparts { size_t plen, pre, stem, extlen; const char *file, *ext; };

/* File labels are short; CLI/bridge format names remain unchanged. */
static const char *file_mode_name(int ops)
{
	if (ops == CV_MIHOMO) return "mh";
	if (ops == (CV_MIHOMO | CV_B64)) return "mh_b64";
	return mode_name(ops);
}

static void split_path(const char *path, struct pparts *q)
{
	size_t n = strlen(path), pre = 0, root, cur, keep, end, s, dot, plen;
	if (PATH_WIN && n >= 2 && isalpha_((unsigned char)path[0]) && path[1] == ':') pre = 2;
	root = pre < n && is_psep(path[pre]);
	cur = !root && pre < n && path[pre] == '.' && (pre + 1 == n || is_psep(path[pre + 1]));
	keep = pre + root + cur;
	end = trim_path_end(path, n, keep);
	s = end;
	while (s > keep && !is_psep(path[s - 1])) s--;
	if (end == keep || (end - s == 2 && path[s] == '.' && path[s + 1] == '.')) {
		end = n;
		s = 0;
		plen = 0;
	} else {
		plen = trim_path_end(path, s > keep ? s - 1 : s, keep);
	}
	dot = end;
	while (dot > s && path[dot - 1] != '.') dot--;
	if (dot > s + 1) { q->stem = dot - 1 - s; q->ext = path + dot - 1; }
	else { q->stem = end - s; q->ext = path + end; }
	q->file = path + s;
	q->extlen = (size_t)(path + end - q->ext);
	q->plen = plen;
	q->pre = pre;
}

static char *join_name(const char *path, const struct pparts *q, const char *name)
{
	if (!q->plen) return xdup(name);
	return fmt("%.*s%s%s", (int)q->plen, path,
				(is_psep(path[q->plen - 1]) || (PATH_WIN && q->plen == 2 && q->pre == 2)) ? "" : (PATH_WIN ? "\\" : "/"), name);
}

static size_t strip_mode(const char *file, size_t stem)
{
	static const char *const olds[] = {"_mh_uri_b64", "_mh_b64", "_mh_uri", "_mh", "_sb_uri_b64", "_uri_b64", "_sb_b64", "_sb_uri", "_b64", "_sb", "_uri"};
	size_t k;
	for (k = 0; k < sizeof olds / sizeof *olds; k++) {
		size_t ol = strlen(olds[k]);
		if (stem >= ol && !memcmp(file + stem - ol, olds[k], ol)) return stem - ol;
	}
	return stem;
}

/* a converted file gets the extension of its format: sb is JSON, uri and sb_uri are text, the rest (Base64, encrypted) keeps its own */
static void conv_ext(int ops, struct pparts *q)
{
	const char *e = ops == CV_SINGBOX ? ".json" : ops == CV_MIHOMO ? ".yaml" : ops == CV_LINKS || ops == (CV_LINKS | CV_SINGBOX) ? ".txt" : NULL;
	if (e) { q->ext = e; q->extlen = strlen(e); }
}

char *convert_file_name(const char *path, int ops, const char *key)
{
	struct pparts q;
	char *name;
	split_path(path, &q);
	if (!key) conv_ext(ops, &q);
	name = fmt("%.*s_%s%s%s%.*s", (int)strip_mode(q.file, q.stem), q.file, file_mode_name(ops), key ? "_" : "", key ? key : "",
				(int)q.extlen, q.ext);
	return join_name(path, &q, name);
}

char *encrypt_file_name(const char *path, const char *key)
{
	struct pparts q;
	char *name;
	split_path(path, &q);
	name = fmt("%.*s_%s%.*s", (int)q.stem, q.file, key, (int)q.extlen, q.ext);
	return join_name(path, &q, name);
}

static int key_in_stem(const char *file, size_t stem, char *key)
{
	const char *k;
	int v;
	if (stem <= 6) return 0;
	k = file + stem - 5;
	if (file[stem - 6] != '_' || memcmp(k, "key", 3) || !isdig(k[3]) || !isdig(k[4])) return 0;
	v = (k[3] - '0') * 10 + (k[4] - '0');
	if (v < 1 || v > 90) return 0;
	memcpy(key, k, 5);
	key[5] = 0;
	return 1;
}

/* the stem without the key label and the _b64 label after it; what was there is reported */
static size_t bare_stem(const struct pparts *q, char *key, int *b64)
{
	size_t stem = q->stem;
	if (key_in_stem(q->file, stem, key)) stem -= 6;
	else key[0] = 0;
	*b64 = stem > 4 && !memcmp(q->file + stem - 4, "_b64", 4);
	return *b64 ? stem - 4 : stem;
}

void file_labels(const char *path, char *key, int *b64)
{
	struct pparts q;
	split_path(path, &q);
	bare_stem(&q, key, b64);
}

/* no key and _b64 labels; with ops the mode replaces the old one; _decrypted if there was no label */
char *decrypt_file_name(const char *path, int ops)
{
	struct pparts q;
	char key[6], *name;
	size_t stem;
	int b64;
	split_path(path, &q);
	stem = bare_stem(&q, key, &b64);
	conv_ext(ops, &q);
	if (ops) name = fmt("%.*s_%s%.*s", (int)strip_mode(q.file, stem), q.file, file_mode_name(ops), (int)q.extlen, q.ext);
	else name = fmt("%.*s%s%.*s", (int)stem, q.file, *key || b64 ? "" : "_decrypted", (int)q.extlen, q.ext);
	return join_name(path, &q, name);
}

char *answer_file_name(const char *label, int ops, int full, const char *key)
{
	char *l = xdup(label), *p;
	for (p = l; *p; p++) if ((unsigned char)*p < 0x20 || strchr("<>:\"/\\|?*", *p)) *p = '_';
	label = l;
	return fmt("hpwnresp_%s%s%s%s%s%s.txt", label, full ? "_full" : "", ops ? "_" : "", ops ? file_mode_name(ops) : "", key ? "_" : "", key ? key : "");
}
