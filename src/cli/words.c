#include <string.h>
#include "hpwnr.h"

#define W_ROW(id, names, query, kind, value, where, need) {id, names, query, kind, value, where, need},
static const struct word table[] = {HPWNR_WORDS(W_ROW)};

/* key01 to key90 */
static int is_subkey(const char *a)
{
	int n = strlen(a) == 5 && !memcmp(a, "key", 3) && isdig(a[3]) && isdig(a[4]) ? (a[3] - '0') * 10 + (a[4] - '0') : 0;
	return n >= 1 && n <= 90;
}

const struct word *word_find(const char *name, int where)
{
	size_t k;
	if (!*name) return NULL;
	if ((where & IN_CLI) && is_subkey(name)) return &table[W_SUBKEY];
	for (k = 0; k < sizeof table / sizeof *table; k++) {
		const struct word *w = &table[k];
		const char *list = where & IN_QUERY ? w->query : w->names;
		if ((w->where & where) && *list && w->id != W_SUBKEY && in_list(name, list)) return w;
	}
	return NULL;
}

int word_built(const struct word *w)
{
	switch (w->need) {
#ifdef HPWNR_CFG_NO_HAPP_LINKS
	case F_HAPP: return 0;
#endif
#ifdef HPWNR_NO_NET
	case F_NET: return 0;
#endif
#ifdef HPWNR_NO_BRIDGE
	case F_BRIDGE: return 0;
#endif
#ifdef HPWNR_NO_INCY
	case F_INCY: return 0;
#endif
#ifdef HPWNR_NO_V2RAYTUN
	case F_V2: return 0;
#endif
#ifdef HPWNR_CFG_NO_KEYNN
	case F_KEYNN: return 0;
#endif
#ifdef HPWNR_NO_URI
	case F_URI: return 0;
#endif
#ifdef HPWNR_NO_SINGBOX
	case F_SINGBOX: return 0;
#endif
#ifdef HPWNR_NO_MIHOMO
	case F_MIHOMO: return 0;
#endif
#if defined(HPWNR_CFG_NO_CONVERT) || defined(HPWNR_NO_BASE64)
	case F_BASE64: return 0;
#endif
	default: return 1;
	}
}

/* [mode so far][mode of the new word]: a fetch can be converted; a convert word goes with fetch and decrypt and the later
	of the two decides what the command is; the words that only encrypt go with nothing else */
int mode_join(int cur, int want)
{
	static const signed char join[M_COUNT][M_COUNT] = {
		/*             FETCH CONVERT INCY V2 HAPP DECRYPT */
		/* FETCH   */ {1, 1, 0, 0, 0, 0},
		/* CONVERT */ {2, 1, 0, 0, 0, 2},
		/* INCY    */ {0, 0, 1, 0, 0, 0},
		/* V2      */ {0, 0, 0, 1, 0, 0},
		/* HAPP    */ {0, 0, 0, 0, 1, 0},
		/* DECRYPT */ {0, 1, 0, 0, 0, 1},
	};
	if (cur == M_NONE) return 2;
	return join[cur][want];
}
