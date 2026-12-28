#ifndef HPWNR_WORDS_H
#define HPWNR_WORDS_H

/* Every word of hpwnr: W(id, names, query, kind, value, where, need). names are typed on the command line, query is a parameter
	of a bridge address (aliases split by |); the parser, the bridge and tests/rules.py all read this table. */

enum { K_REQUEST, K_CONVERT, K_ENCRYPT, K_KEY, K_DECRYPT, K_OUT, K_ALONE }; /* K_ENCRYPT only encrypts, K_ALONE works on its own */
enum { V_NONE, V_ONE, V_PAIR, V_PORT }; /* the next argument, the next two, the next if it is a number */
enum { IN_CLI = 1, IN_LINK = 2, IN_BRIDGE = 4, IN_QUERY = 8 }; /* IN_LINK: goes into the address bridgelink makes */
/* the build switch a word needs; without it, the feature is reported as unavailable */
enum { F_ALWAYS, F_NET, F_BRIDGE, F_INCY, F_V2, F_KEYNN, F_URI, F_SINGBOX, F_MIHOMO, F_BASE64, F_HAPP };

#define HPWNR_WORDS(W) \
	W(W_FETCH, "fetch", "", K_REQUEST, V_NONE, IN_CLI, F_NET) \
	W(W_FULL, "full", "", K_REQUEST, V_NONE, IN_CLI, F_NET) \
	W(W_HWID, "hwid|x-hwid", "hwid|x-hwid", K_REQUEST, V_ONE, IN_CLI | IN_LINK | IN_QUERY, F_NET) \
	W(W_UA, "ua|user-agent", "ua|user-agent", K_REQUEST, V_ONE, IN_CLI | IN_LINK | IN_QUERY, F_NET) \
	W(W_HEADER, "header", "h", K_REQUEST, V_PAIR, IN_CLI | IN_LINK | IN_QUERY, F_NET) \
	W(W_BRIDGELINK, "bridgelink", "", K_REQUEST, V_PORT, IN_CLI, F_BRIDGE) \
	W(W_BRIDGEHOST, "bridgehost", "", K_KEY, V_ONE, IN_CLI, F_BRIDGE) \
	W(W_URL, "", "url", K_REQUEST, V_ONE, IN_QUERY, F_ALWAYS) \
	W(W_FORMAT, "", "f", K_CONVERT, V_ONE, IN_QUERY, F_ALWAYS) \
	W(W_URI, "uri|link|links", "", K_CONVERT, V_NONE, IN_CLI | IN_LINK, F_URI) \
	W(W_SB, "sb|sing-box|singbox", "", K_CONVERT, V_NONE, IN_CLI | IN_LINK, F_SINGBOX) \
	W(W_MIHOMO, "mihomo|mh", "", K_CONVERT, V_NONE, IN_CLI | IN_LINK, F_MIHOMO) \
	W(W_B64, "b64|base64", "", K_CONVERT, V_NONE, IN_CLI | IN_LINK, F_BASE64) \
	W(W_DECRYPT, "decrypt", "", K_DECRYPT, V_NONE, IN_CLI, F_KEYNN) \
	W(W_INCY, "incy", "", K_ENCRYPT, V_NONE, IN_CLI, F_INCY) \
	W(W_NAME, "name", "", K_KEY, V_ONE, IN_CLI, F_INCY) \
	W(W_V2, "v2|v2raytun", "", K_ENCRYPT, V_NONE, IN_CLI, F_V2) \
	W(W_HAPP, "happ", "", K_ENCRYPT, V_NONE, IN_CLI, F_HAPP) \
	W(W_CRYPT, "crypt", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_CRYPT2, "crypt2", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_CRYPT3, "crypt3", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_CRYPT4, "crypt4", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_CRYPT5, "crypt5", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_CRYPT5OLD, "crypt5old|crypt5legacy|crypt5-old|crypt5-legacy", "", K_ENCRYPT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_KEY3, "key3", "", K_KEY, V_NONE, IN_CLI, F_V2) \
	W(W_SUBKEY, "keyNN", "", K_KEY, V_NONE, IN_CLI, F_KEYNN) \
	W(W_STDOUT, "stdout", "", K_OUT, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_OUTPUT, "output", "", K_OUT, V_ONE, IN_CLI, F_ALWAYS) \
	W(W_HELP, "h|help", "", K_ALONE, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_VERSION, "v|version", "", K_ALONE, V_NONE, IN_CLI, F_ALWAYS) \
	W(W_BRIDGE, "bridge|server", "", K_ALONE, V_NONE, IN_CLI, F_BRIDGE) \
	W(W_LAN, "lan", "", K_ALONE, V_NONE, IN_BRIDGE, F_ALWAYS)

#define W_ID(id, names, query, kind, value, where, need) id,
enum { HPWNR_WORDS(W_ID) W_COUNT };

struct word {
	int id;
	const char *names, *query;
	int kind, value, where, need;
};

/* the word for a name in lower case without dashes (the pattern keyNN also), NULL if there is none in that place */
const struct word *word_find(const char *name, int where);
/* 1 if an argument is that word (dashes in front and the case do not count) */
int is_word(const char *s, int id);
/* 1 if this build has the word */
int word_built(const struct word *w);

/* Which words go together: the mode of the command so far (M_*) and the mode a new word asks for.
	0 contradiction, 1 fits and the mode stays, 2 fits and the new mode takes over. */
enum { M_NONE = -1, M_FETCH, M_CONVERT, M_INCY, M_V2, M_HAPP, M_DECRYPT, M_COUNT };
int mode_join(int cur, int want);

#endif
