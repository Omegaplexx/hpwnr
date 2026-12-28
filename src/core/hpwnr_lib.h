#ifndef HPWNR_LIB_H
#define HPWNR_LIB_H

#include <stddef.h>

#if defined(HPWNR_EXPORT) && !defined(HPWNR_STATIC)
#ifdef _WIN32
#define HPWNR_API __declspec(dllexport)
#else
#define HPWNR_API __attribute__((visibility("default")))
#endif
#else
#define HPWNR_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* The text of KEY is a key, of SAVED a path, of NAME an INCY link name. UNAVAILABLE is a neutral omitted-feature notice. */
enum { HPWNR_MSG_INFO, HPWNR_MSG_WARNING, HPWNR_MSG_ERROR, HPWNR_MSG_KEY, HPWNR_MSG_SAVED, HPWNR_MSG_NAME, HPWNR_MSG_UNAVAILABLE };

typedef struct {
	int kind;
	char *text;
} hpwnr_message;

typedef struct {
	int code;                   /* 0 is success */
	char *out;
	size_t out_len;
	char *err;
	size_t err_len;
	hpwnr_message *msgs;
	size_t nmsgs;
} hpwnr_result;

/* A string replaces the environment variable named in its comment; "" means none, NULL keeps the variable.
	A time of 0 is the default. */
typedef struct {
	const char *proxy;          /* HTTPS_PROXY, http_proxy, ALL_PROXY: http://host:port or socks5://host:port */
	const char *no_proxy;       /* NO_PROXY */
	const char *ca_file;        /* SSL_CERT_FILE: PEM file with more trusted certificates */
	unsigned connect_ms;        /* default 7000 */
	unsigned read_ms;           /* default 7000 */
	unsigned total_ms;          /* a request with redirects, default no limit */
	volatile int *cancel;       /* set by hpwnr_cancel */
} hpwnr_settings;

/* Limits apply to captured output/messages, not all intermediate allocations. Zero is unlimited. */
typedef struct {
	size_t output_bytes;
	size_t diagnostic_bytes;
} hpwnr_limits;

/* A request the bridge has answered; the texts are valid only during the callback. */
typedef struct {
	const char *url;            /* the link asked for, else the request path; control characters escaped, long ones cut */
	int status;                 /* the HTTP status the client gets */
	const char *text;           /* what the console shows after "->": "200, 1234 bytes, f=sb", "502, f=sb failed" */
	unsigned ms;                /* how long the request took */
} hpwnr_bridge_event;

/* Called when the answer is ready, by one thread at a time and never after hpwnr_bridge_stop has returned.
	Keep it short and call no hpwnr function from it. */
typedef void (*hpwnr_bridge_cb)(void *user, const hpwnr_bridge_event *ev);

/* Once, before the first call. */
HPWNR_API void hpwnr_init(void);

HPWNR_API const char *hpwnr_version(void);

/* input is stdin or NULL, st may be NULL. Returns res->code. */
HPWNR_API int hpwnr_run(int argc, const char *const *argv, const void *input, size_t input_len, const hpwnr_settings *st,
						hpwnr_result *res);
HPWNR_API int hpwnr_run_limited(int argc, const char *const *argv, const void *input, size_t input_len,
				const hpwnr_settings *st, const hpwnr_limits *limits, hpwnr_result *res);

/* Returns the port (0 picks one) or 0 with the error in res. cb may be NULL; user goes to it as it is. */
HPWNR_API int hpwnr_bridge_start(unsigned port, int lan, const hpwnr_settings *st, hpwnr_bridge_cb cb, void *user,
									hpwnr_result *res);

HPWNR_API void hpwnr_bridge_stop(void);
HPWNR_API int hpwnr_bridge_running(void);

/* The call ends with the error "cancelled". The flag is 0 before the call. */
HPWNR_API void hpwnr_cancel(volatile int *flag);
/* Reset only when no call uses this flag. Read/write through these functions across threads. */
HPWNR_API void hpwnr_cancel_reset(volatile int *flag);
HPWNR_API int hpwnr_is_cancelled(const volatile int *flag);

HPWNR_API void hpwnr_free(hpwnr_result *res);

#ifdef __cplusplus
}
#endif

#endif
