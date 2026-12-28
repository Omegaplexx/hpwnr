#include <string.h>
#include "hpwnr.h"
#include "msgs.h"

#ifdef HPWNR_CFG_SOME_LINK_OFF
static int no_module(const char *name)
{
	unavailable(name);
	return -1;
}
#endif

static const struct { const char *p; int o; } pf[] = {
	{"happ://crypt5/", 4}, {"happ://crypt4/", 3}, {"happ://crypt3/", 2}, {"happ://crypt2/", 1}, {"happ://crypt/", 0}};

int is_crypt_link(const char *s)
{
	size_t i;
	if (sw_ci(s, "v2raytun://crypt/") || sw_ci(skip_ws(s), "incy://crypt")) return 1;
	for (i = 0; i < sizeof pf / sizeof *pf; i++) if (sw_ci(s, pf[i].p)) return 1;
	return 0;
}

int decrypt_link(const char *s, char **out, struct note *note)
{
	size_t i = 0;
	const char *key = NULL;
	char *r = NULL, *name = NULL;
	if (note) note->text = NULL;
	if (sw_ci(s, "v2raytun://crypt/")) {
#ifndef HPWNR_NO_V2RAYTUN
		r = v2_dec(s + 17, &key);
#else
		return no_module("v2raytun");
#endif
	} else if (sw_ci(skip_ws(s), "incy://crypt")) {
#ifndef HPWNR_NO_INCY
		r = incy_dec(s, &name);
#else
		return no_module("incy");
#endif
	} else {
		while (i < sizeof pf / sizeof *pf && !sw_ci(s, pf[i].p)) i++;
		if (i == sizeof pf / sizeof *pf) return 0;
		if (pf[i].o == 4) {
#ifndef HPWNR_NO_CRYPT5
			r = crypt5_dec(s + strlen(pf[i].p));
#else
			return no_module("crypt5");
#endif
		} else {
#ifndef HPWNR_NO_CRYPT1_4
			r = crypt_dec(pf[i].o, s + strlen(pf[i].p));
#elif defined(HPWNR_CFG_NO_HAPP_LINKS)
			return no_module("happ");
#else
			return no_module("crypt1-4");
#endif
		}
	}
	if (!r) return -1;
	if (note && key) { note->kind = HPWNR_MSG_KEY; note->text = xdup(key); }
	if (note && name) { note->kind = HPWNR_MSG_NAME; note->text = xdup(name); }
	*out = r;
	return 1;
}

char *encrypt_link(int kind, int ord, int legacy5, const char *name, const char *text)
{
	(void)ord; (void)legacy5; (void)name; (void)text;
	if (kind == LK_INCY) {
#ifndef HPWNR_NO_INCY
		return incy_enc(text, name);
#else
		no_module("incy");
		return NULL;
#endif
	}
	if (kind == LK_V2RAYTUN) {
#ifndef HPWNR_NO_V2RAYTUN
		return v2_enc(ord < 0 ? 0 : ord, text);
#else
		no_module("v2raytun");
		return NULL;
#endif
	}
#ifdef HPWNR_CFG_NO_HAPP_LINKS
	no_module("happ");
	return NULL;
#else
#ifndef HPWNR_NO_CRYPT5
	if (ord == -1) ord = 4;
	if (ord == 4) return crypt5_enc(text, !legacy5);
#else
	if (ord == 4) { no_module("crypt5"); return NULL; }
#endif
#ifndef HPWNR_NO_CRYPT1_4
	if (ord == -1) ord = 3; /* the newest key this build has */
	return crypt_enc(ord, text);
#else
	no_module("crypt1-4");
	return NULL;
#endif
#endif
}
