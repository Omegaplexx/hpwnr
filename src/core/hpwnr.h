#ifndef HPWNR_H
#define HPWNR_H

#include "hpwnr_lib.h"
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include "hpwnr_features.h"
#include "words.h"
#ifdef HPWNR_CFG_USE_RSA
#include "mbedtls/pk.h"
typedef struct { mbedtls_svc_key_id_t id; size_t len; } hpwnr_rsa_key;
#endif

/* util */
/* The converters leave their memory, so a thread counts it where it has to free it: a library call, the bridge */
#if defined(HPWNR_EXPORT) || (!defined(HPWNR_NO_BRIDGE) && !defined(HPWNR_CFG_NO_CONVERT))
#define HPWNR_CFG_TRACK 1
#endif
/* Memory helpers abort when out of memory. A library call frees all they gave it when it ends */
void *xmalloc(size_t n);
void set_oom_jump(void *jb);
void *xrealloc(void *p, size_t n);
#ifdef HPWNR_EXPORT
/* flags that another thread sets: stop, cancel */
#define FLAG_GET(p) __atomic_load_n((p), __ATOMIC_SEQ_CST)
#define FLAG_SET(p, v) __atomic_store_n((p), (v), __ATOMIC_SEQ_CST)
#else
#define FLAG_GET(p) (*(p))
#define FLAG_SET(p, v) (*(p) = (v))
#endif
#ifdef HPWNR_CFG_TRACK
void xfree(void *p);
int track_begin(void);
void track_end(void);
#else
#define xfree free
#endif
char *xdupn(const char *s, size_t n);
char *xdup(const char *s);
char *fmt(const char *f, ...);
void *vec_room(void *v, size_t n, size_t *cap, size_t sz);
#define VPUSH(l, x) ((l)->v = vec_room((l)->v, (l)->n, &(l)->cap, sizeof *(l)->v), (l)->v[(l)->n++] = (x))

/* fail() stores the error text (per thread) and returns NULL */
#define HPWNR_TLS __thread
void *fail(const char *f, ...);
void *unavailable(const char *name);
int last_error_kind(void);
const char *last_error(void);
void *bad_link(void);

static inline int isdig(int c) { return c >= '0' && c <= '9'; }
static inline int isalpha_(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static inline int isalnum_(int c) { return isalpha_(c) || isdig(c); }

size_t ws_at(const unsigned char *s, size_t n);
size_t ws_lead(const char *s, size_t n);
const char *skip_ws(const char *s);
size_t trim_span(const char *s, size_t n, size_t *start);
char *trim(const char *s);
char *lower(const char *s);
char *log_text(const char *s, size_t n, size_t max);

int in_list(const char *s, const char *list);

int sw_ci(const char *s, const char *p);
const char *strip_ci(const char *s, const char *p);
int has_ci(const char *s, const char *needle);

int hexv(int c);
int utf8_ok(const unsigned char *s, size_t n);
int no_ctrl(const unsigned char *s, size_t n);
int is_text(const unsigned char *s, size_t n);
char *utf8_lossy(const unsigned char *s, size_t n, size_t *outn);
/* percent decoding; a bad %XX stays, '+' is a space if plus */
char *pct_decode(const char *s, size_t len, size_t *n, int plus, int keep_nul);
char *pdecode(const char *s);

/* platform */

/* Windows: UTF-8 arguments, binary stdout and stderr */
void platform_init(int *argc, char ***argv);
int launched_by_double_click(void);
int stdin_is_terminal(void);
struct Buf;
void capture_begin(struct Buf *out, struct Buf *err, const void *in, size_t in_len);
void capture_end(void);
void capture_limits(const hpwnr_limits *limits);
int capture_overflowed(void);
/* 1 if the argument was quoted (Windows only) */
int is_quoted_arg(const char *a);

int rng(void *ctx, unsigned char *buf, size_t n);

/* UTF-8 text to a stream, as wide characters when it is a Windows console */
void emit(FILE *f, const char *s, size_t n);
void eprint(const char *f, ...);
/* a message for stderr: the prefix of its kind, the text, a new line; a library call also records it */
void report(int kind, const char *f, ...);
struct Msgs { hpwnr_message *v; size_t n, cap; };
void capture_msgs(struct Msgs *m);
#ifdef HPWNR_EXPORT
int bridge_start(unsigned port, int lan, const hpwnr_settings *st, hpwnr_bridge_cb cb, void *user);
void bridge_stop(void);
int bridge_running(void);
#endif
/* the settings of this thread's library call replace the environment (NULL ends them) */
void capture_settings(const hpwnr_settings *st);
/* printf to stdout, flushed */
void oprint(const char *f, ...);
void println(const char *s);

unsigned char *read_stream(FILE *f, size_t *len);
unsigned char *read_file(const char *path, size_t *len);
/* 1 if the file can be opened and read (a folder or a missing file: 0) */
int file_readable(const char *path);
char *get_env(const char *name);
/* stdin as UTF-8 text (a BOM is dropped, UTF-16 is converted); NULL with the error text set */
unsigned char *read_stdin(size_t *len);
/* the same for bytes already read (a file): the result may be a new buffer */
unsigned char *text_input(unsigned char *buf, size_t *len);
char *write_file(const char *path, const void *data, size_t n);

#ifndef HPWNR_NO_BASE64
/* lenient reading, strict decoding; NULL if invalid */
unsigned char *b64_dec(const unsigned char *s, size_t n, size_t *outlen);
char *b64_enc(const unsigned char *d, size_t n);
char *b64u_enc(const unsigned char *d, size_t n);
int b64_one_alphabet(const char *s, size_t n, const char *extra);
#endif

struct Buf { char *p; size_t n, cap; };
void bgrow(struct Buf *b, size_t extra);
void bput(struct Buf *b, const char *s, size_t n);
void bputs(struct Buf *b, const char *s);
void bputc(struct Buf *b, char c);

/* json */
char *i64s(int64_t v);
size_t unnul(char *s, size_t n);

enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

typedef struct Json Json;
struct Json {
	int t, b;
	double n;
	char *s;
	size_t sl;
	size_t len, cap;
	Json **v;
	char **k;
	size_t *kl;
};

struct JVec { Json **v; size_t n, cap; };

Json *j_null(void);
Json *j_bool(int b);
Json *j_num(double n);
Json *j_int(int64_t n);
Json *j_str(const char *s);
Json *j_obj(void);
Json *j_arr(void);
Json *j_clone(const Json *j);
void j_set_all(Json *dst, const Json *src);

void j_push(Json *arr, Json *v);
void j_set(Json *obj, const char *key, Json *val);
void j_remove(Json *obj, const char *key);

Json *j_parse(const char *s, size_t n);
Json *j_parse_prefix(const char *s, size_t n, size_t *used);
char *j_compact(const Json *j);
char *j_pretty(const Json *j, int ind);

Json *j_get(const Json *o, const char *key);
int j_has(const Json *o, const char *key);
const char *j_opt_str(const Json *o, const char *key, const char *def);
const char *j_get_str(const Json *o, const char *key);
int64_t j_opt_int(const Json *o, const char *key, int64_t def);
int j_get_int(const Json *o, const char *key, int64_t *out);
Json *j_opt_obj(const Json *o, const char *key);
Json *j_opt_arr(const Json *o, const char *key);
int j_opt_bool(const Json *o, const char *key, int def);
int j_is_null(const Json *o, const char *key);
const char *j_to_string(const Json *v);
const char *j_arr_str(const Json *a, size_t i);
Json *j_arr_obj(const Json *a, size_t i);

int64_t f2i(double d);
int parse_i64(const char *s, int64_t *out);

/* url */
/* auth is "user:pass", path holds the query, both percent-encoded */
struct url { int tls, v6; unsigned port; char *host, *auth, *path; };

void url_free(struct url *u);
/* in is absolute or relative to base (may be NULL); -1 if not an http(s) URL */
int parse_url(const char *in, const struct url *base, struct url *o);
char *host_hdr(const struct url *u);
/* a host name with non-ASCII letters as ASCII (punycode), NULL if it is not valid */
char *idna_to_ascii(const char *host);
int is_http_url(const char *s);
/* sets the error "invalid url '...'" (the address cut at 100 bytes), returns NULL */
void *bad_url(const char *url);

/* args */
struct hlist { const char **name, **val; int n; };

/* Warnings do not stop the command; errors and neutral unavailable notices do. */
struct notes { char **warn, **err, **info; int nwarn, nerr, ninfo; size_t cwarn, cerr, cinfo; };
void notes_free(struct notes *n);
struct pargs {
	int v2mode, ordinal, crypt5_legacy, fetch, incy, decrypt, to_stdout, full, bridgelink, port, happ;
	int suppress_no_operation;
	char **texts; int ntexts;
	const char *hwid, *ua, *name, *outfile;
	const char *bridge_host;
	struct hlist hdr;
	const char *subkey;
	int ops; /* the convert words as CV_* bits */
	struct notes notes;
};

/* rules.c: the rules of the words, the same on the command line and in a bridge address */
enum { VAL_MISSING, VAL_EMPTY, VAL_GIVEN }; /* what came after a word that takes a value */
struct slot { const char *word, *val; };    /* the first value of a word, and the word as it was typed */
void note_warn(struct notes *n, char *text);
void note_err(struct notes *n, char *text);
void note_info(struct notes *n, char *text);
void rule_conflict(struct notes *n, const char *a, const char *b);
void rule_twice(struct notes *n, const char *what);
void rule_no_effect(struct notes *n, const char *what, const char *with);
void rule_unknown(struct notes *n, const char *word);
void rule_needs_value(struct notes *n, const char *word, int state);
void rule_needs_pair(struct notes *n, const char *word);
void rule_missing(struct notes *n, const char *word);
void rule_value(struct notes *n, struct slot *s, const char *word, const char *val, int state, char style);
int rule_header(struct notes *n, struct hlist *h, const char *name, const char *val, char style);

struct pargs parse_all_args(int argc, char **args);

/* rsakey */
#ifdef HPWNR_CFG_USE_RSA
int rsa_load_key(const char *b64, hpwnr_rsa_key *key);
void rsa_free_key(hpwnr_rsa_key *key);
int rsa_encrypt(hpwnr_rsa_key *key, size_t n, const unsigned char *in, unsigned char *out);
int rsa_decrypt(hpwnr_rsa_key *key, size_t *n, const unsigned char *in, unsigned char *out, size_t cap);
unsigned char *rsa_dec_blocks(hpwnr_rsa_key *rsa, const unsigned char *ct, size_t n, size_t *outn);
#endif

/* the command for the arguments (no program name); returns the exit code */
int hpwnr_dispatch(int argc, char **args);

/* commands */
int run_command(const struct pargs *p);
int does_fetch(const struct pargs *p);

/* convert */
enum { CV_LINKS = 1, CV_SINGBOX = 2, CV_B64 = 4, CV_MIHOMO = 8 };

/* ops are CV_* bits; the result is not NUL terminated, see outlen */
const char *cv_convert(const char *in, size_t n, int ops, size_t *outlen);
int cv_is_profile(const char *in, size_t n);
/* converts bytes and wraps the result if CV_B64 is set; *ok is 1 if sb or uri converted something, 2 if the input already had that
	format, 0 if it holds no profile; the input is the result unless *ok is 1 */
struct CvDiagnostics;
const char *cv_apply(const unsigned char *b, size_t n, int ops, size_t *outn, int *ok);
const char *cv_apply_ex(const unsigned char *b, size_t n, int ops, size_t *outn, int *ok,
						struct CvDiagnostics *diagnostics);

struct note { int kind; char *text; };
/* 1 decrypted into *out, 0 not a link, -1 error; note (may be NULL) gets the key or name for a message */
int decrypt_link(const char *s, char **out, struct note *note);
enum { LK_HAPP, LK_V2RAYTUN, LK_INCY };
/* ord: Happ 0..4 (crypt..crypt5), v2RayTun 0..2, -1 newest; legacy5: old crypt5 layout */
char *encrypt_link(int kind, int ord, int legacy5, const char *name, const char *text);

/* domain */
char *registrable_label(const char *host);
/* the host of a URL, "sub" if it cannot be read */
char *domain_from_url(const char *raw);

/* fetch */
char *resolve_ua(const char *alias);
/* NULL if the request can be made, else the reason (heap text): a bad header, ua or hwid, Connection, a name given twice,
	a header that sets the same as ua or hwid; ua, hwid and x may be NULL */
char *header_problem(const struct hlist *x, const char *ua, const char *hwid);
/* ua as is, empty for Happ/4.13.0; extra (may be NULL): more headers; NULL on failure; head: see http_get */
unsigned char *do_fetch(const char *url, const char *ua, const char *hwid, const struct hlist *extra, size_t *n, struct Buf *head);

/* keys_happ.c, keys_crypt5.c, keys_nn.c */
struct keys5_entry { const char *m, *b64; };
extern const char *const pkcs1_keys[4];
extern const struct keys5_entry keys5[36];
extern const char aeskeys[90][17];

/* happ */
/* ord 0..3 is crypt..crypt4, crypt5 has its own pair; NULL with the error set */
char *crypt_dec(int ord, const char *payload);
char *crypt_enc(int ord, const char *text);
char *crypt5_dec(const char *payload);
char *crypt5_enc(const char *text, int salted);

/* http */
/* body or NULL with the error set; up to 4 redirects; tag gets Encrypt-Tag;
	head (may be NULL) gets the status line and header lines of the last response, each ending with a new line */
unsigned char *http_get(const char *url, const char *ua, const char *hwid, const struct hlist *extra, size_t *blen,
						char *tag, size_t tagcap, struct Buf *head);
int http_status(void);
int http_refused(void);
const char *http_reason(int code);
/* this thread's limits: total time (0 none), largest body (0 default), 1 refuses this computer's addresses */
void http_limits(unsigned total_ms, size_t max_body, int no_local);
/* this thread's library call: time limits and the cancel flag (NULL ends it) */
void http_call(const hpwnr_settings *st);
/* wait for a socket: 1 ready, 0 time is up, -1 failure */
int net_wait(int fd, int for_write, int ms);
/* Mbed TLS receive callback with a timeout in ms (0 waits) */
int net_recv_timeout(void *ctx, unsigned char *buf, size_t len, uint32_t ms);
unsigned long long now_ms(void);

/* incy */

char *incy_dec(const char *link, char **name);
char *incy_enc(const char *url, const char *name);

/* link */
int looks_like_scheme_link(const char *s);

/* peels happ://add/, v2raytun://import/, incy://add/ and embedded http(s) links, up to 6 layers */
char *unwrap_link(const char *s);
/* 1 if the text starts like an encrypted link */
int is_crypt_link(const char *s);

/* paths */
char *convert_file_name(const char *path, int ops, const char *key);
char *encrypt_file_name(const char *path, const char *key);
/* the keyNN label of the file name (empty if none) and whether _b64 comes before it */
void file_labels(const char *path, char *key, int *b64);
char *decrypt_file_name(const char *path, int ops);
char *answer_file_name(const char *label, int ops, int full, const char *key);
/* empty for none, else the canonical converter name and optional _uri/_b64 suffixes */
const char *mode_name(int ops);

/* bridge */
int run_bridge(int argc, char **args);
#ifndef HPWNR_NO_BRIDGE
/* the address of a local bridge for a link; format is like the f parameter or NULL; hwid and ua may be empty, port 0 is the default */
char *bridge_link(const char *url, const char *hwid, const char *ua, const struct hlist *hdr, const char *format, int port, const char *host);
#endif

/* bridge threads; threads_init() runs first in main() */
#ifdef HPWNR_NO_BRIDGE
#define threads_init() ((void)0)
#else
void threads_init(void);
int thread_start(void (*fn)(void *), void *arg);
int thread_count(int add);
/* the bridge callback runs under this lock */
void cb_lock(void);
void cb_unlock(void);
#endif

/* singbox */
enum { SB_OK = 0, SB_NOT_XRAY = 1, SB_UNSUPPORTED = 2 };

int sb_convert(const char *input, size_t n, Json **out);
int sb_classify(const char *input, size_t n);
Json *sb_merge_unified(Json *const *cfgs, size_t ncfg);
const char *sb_normalize_flow(const char *flow);

/* mihomo: see src/convert/mihomo.h */

/* subkeys */

#define SUB_IV "kkkkkkkkkkkk"

const unsigned char *sub_key(const char *name);
char *sub_encrypt(const unsigned char *key, const unsigned char *text, size_t n);
const unsigned char *sub_key_at(int i, char *name);
unsigned char *sub_decrypt_notag(const unsigned char *key, const unsigned char *ct, size_t n);

/* usage */
void print_help(void);

/* v2raytun */
char *v2_dec(const char *payload, const char **key);
char *v2_enc(int idx, const char *text);

#endif
