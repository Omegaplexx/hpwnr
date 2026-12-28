#ifndef __wasi__
#include <setjmp.h>
#endif
#include <stdlib.h>
#include <string.h>
#include "hpwnr.h"
#include "msgs.h"
#include "hpwnr_lib.h"
#include "version.h"

static int g_inited;

void hpwnr_init(void)
{
	if (g_inited) return;
	g_inited = 1;
	threads_init();
}

const char *hpwnr_version(void) { return VERSION; }

void hpwnr_cancel(volatile int *flag)
{
	if (flag) FLAG_SET(flag, 1);
}

void hpwnr_cancel_reset(volatile int *flag) { if (flag) FLAG_SET(flag, 0); }
int hpwnr_is_cancelled(const volatile int *flag) { return flag ? FLAG_GET(flag) : 0; }

static char *copy_buf(struct Buf *b, size_t *n)
{
	char *r = malloc(b->n + 1);
	if (!r) { *n = 0; return NULL; }
	if (b->n) memcpy(r, b->p, b->n);
	r[b->n] = 0;
	*n = b->n;
	return r;
}

/* the result outlives the call, so it is made with malloc, not with the call's memory */
static void oom_result(hpwnr_result *res, struct Msgs *msgs)
{
	static const char text[] = MSG_OOM_LINE;
	hpwnr_message *nv = realloc(msgs->v, sizeof *msgs->v * (msgs->n + 1));
	res->err = malloc(sizeof text);
	if (res->err) { memcpy(res->err, text, sizeof text); res->err_len = sizeof text - 1; }
	if (!nv) return;
	msgs->v = nv;
	msgs->v[msgs->n].kind = HPWNR_MSG_ERROR;
	if ((msgs->v[msgs->n].text = strdup(MSG_BRIDGE_OOM)) != NULL) msgs->n++;
}

int hpwnr_run(int argc, const char *const *argv, const void *input, size_t input_len, const hpwnr_settings *st,
				hpwnr_result *res)
{
	return hpwnr_run_limited(argc, argv, input, input_len, st, NULL, res);
}

int hpwnr_run_limited(int argc, const char *const *argv, const void *input, size_t input_len, const hpwnr_settings *st,
				const hpwnr_limits *limits, hpwnr_result *res)
{
	struct Buf *out = calloc(1, sizeof *out), *err = calloc(1, sizeof *err);
	struct Msgs msgs = {0};
	char **args = malloc(sizeof *args * (size_t)(argc > 0 ? argc + 1 : 1));
#ifndef __wasi__
	jmp_buf jb;
#endif
	volatile int code = 1, oom = 0;
	int i;
	memset(res, 0, sizeof *res);
	hpwnr_init();
	if (!out || !err || !args || argc < 0 || track_begin()) {
		free(out); free(err); free(args);
		res->code = 1;
		return 1;
	}
	for (i = 0; i < argc; i++) args[i] = (char *)argv[i];
	capture_begin(out, err, input, input_len);
	capture_limits(limits);
	capture_msgs(&msgs);
	capture_settings(st);
#ifndef HPWNR_NO_NET
	http_call(st);
#endif
#ifndef __wasi__
	if (setjmp(jb)) {
		oom = 1;
	} else
#endif
	{
#ifndef __wasi__
		set_oom_jump(&jb);
#endif
		if (argc && is_word(args[0], W_BRIDGE)) {
#ifdef HPWNR_NO_BRIDGE
			report(HPWNR_MSG_UNAVAILABLE, MSG_NOT_INCLUDED, args[0]);
#else
			report(HPWNR_MSG_ERROR, MSG_LIB_BRIDGE_RUN);
#endif
			code = 1;
		} else {
			code = hpwnr_dispatch(argc, args);
		}
		if (capture_overflowed()) { code = 1; report(HPWNR_MSG_ERROR, MSG_LIB_OUTPUT_LIMIT); }
	}
	set_oom_jump(NULL);
	capture_end();
#ifndef HPWNR_NO_NET
	http_call(NULL);
#endif
	res->code = oom ? 1 : code;
	res->out = copy_buf(out, &res->out_len);
	if (oom) oom_result(res, &msgs);
	else res->err = copy_buf(err, &res->err_len);
	res->msgs = msgs.v;
	res->nmsgs = msgs.n;
	track_end();
	free(out); free(err); free(args);
	return res->code;
}

int hpwnr_bridge_start(unsigned port, int lan, const hpwnr_settings *st, hpwnr_bridge_cb cb, void *user, hpwnr_result *res)
{
	struct Buf out = {0}, err = {0};
	struct Msgs msgs = {0};
	int p = 0;
	memset(res, 0, sizeof *res);
	hpwnr_init();
	capture_begin(&out, &err, NULL, 0);
	capture_msgs(&msgs);
#ifdef HPWNR_NO_BRIDGE
	report(HPWNR_MSG_UNAVAILABLE, MSG_NOT_INCLUDED, "bridge");
	(void)port; (void)lan; (void)st; (void)cb; (void)user;
#else
	p = bridge_start(port, lan, st, cb, user);
#endif
	capture_end();
	res->code = p ? 0 : 1;
	res->out = copy_buf(&out, &res->out_len);
	res->err = copy_buf(&err, &res->err_len);
	res->msgs = msgs.v;
	res->nmsgs = msgs.n;
	free(out.p); free(err.p);
	return p;
}

void hpwnr_bridge_stop(void)
{
#ifndef HPWNR_NO_BRIDGE
	bridge_stop();
#endif
}

int hpwnr_bridge_running(void)
{
#ifndef HPWNR_NO_BRIDGE
	return bridge_running();
#else
	return 0;
#endif
}

void hpwnr_free(hpwnr_result *res)
{
	size_t i;
	for (i = 0; i < res->nmsgs; i++) free(res->msgs[i].text);
	free(res->msgs);
	free(res->out);
	free(res->err);
	memset(res, 0, sizeof *res);
}
