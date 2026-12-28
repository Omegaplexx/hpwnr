/* libFuzzer target: the first byte picks what the rest is fed to. Build and run: see tests/README.md */
#include <stdlib.h>
#include <string.h>
#include "hpwnr.h"
#include "hpwnr_lib.h"

static void call(int argc, const char *const *argv, const void *in, size_t n)
{
	hpwnr_result r;
	hpwnr_run(argc, argv, in, n, NULL, &r);
	hpwnr_free(&r);
}

/* the bytes as a text without NUL and without a line break, the way an argument can look */
static char *text_of(const unsigned char *d, size_t n)
{
	char *t = malloc(n + 1);
	size_t i;
	for (i = 0; i < n; i++) t[i] = d[i] ? (char)d[i] : 'x';
	t[n] = 0;
	return t;
}

int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n)
{
	static const char *const stdin_args[][3] = {{"b64"}, {"uri"}, {"sb"}, {"uri", "sb"}, {"decrypt"}, {"key01", "decrypt"}, {"decrypt", "sb"}};
	static const int stdin_n[] = {1, 1, 1, 2, 1, 2, 2};
	unsigned pick;
	char *t;
	if (!n) return 0;
	pick = d[0] % 12;
	d++;
	n--;
	if (pick < 7) {
		call(stdin_n[pick], stdin_args[pick], d, n);
	} else if (pick == 7) {
		const char *a[1];
		t = text_of(d, n);
		a[0] = t;
		call(1, a, NULL, 0);
		free(t);
	} else if (pick == 8) {
		Json *j;
		track_begin();
		j = j_parse((const char *)d, n);
		if (j) { xfree(j_compact(j)); xfree(j_pretty(j, 2)); }
		track_end();
	} else if (pick == 9) {
		struct url u;
		t = text_of(d, n);
		track_begin();
		if (!parse_url(t, NULL, &u)) { xfree(host_hdr(&u)); url_free(&u); }
		track_end();
		free(t);
	} else if (pick == 10) {
		const char *a[3];
		t = text_of(d, n);
		a[0] = "hpwnr";
		a[1] = t;
		a[2] = "crypt5";
		call(2, a + 1, NULL, 0);
		free(t);
	} else {
		char *args[9];
		char *t2 = text_of(d, n), *p = t2;
		int k = 0;
		while (k < 8 && p) {
			char *e = strchr(p, '\n');
			args[k++] = p;
			if (e) *e++ = 0;
			p = e;
		}
		track_begin();
		parse_all_args(k, args);
		track_end();
		free(t2);
	}
	return 0;
}
