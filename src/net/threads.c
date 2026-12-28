#include "hpwnr.h"

#ifndef HPWNR_NO_BRIDGE
#include <stdlib.h>
#include "mbedtls/threading.h"
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#else
#include <pthread.h>
#endif

#ifdef _WIN32
typedef CRITICAL_SECTION lock_t;
static void lk_init(lock_t *l) { InitializeCriticalSection(l); }
static void lk_free(lock_t *l) { DeleteCriticalSection(l); }
static void lk_lock(lock_t *l) { EnterCriticalSection(l); }
static void lk_unlock(lock_t *l) { LeaveCriticalSection(l); }
#else
typedef pthread_mutex_t lock_t;
static void lk_init(lock_t *l) { pthread_mutex_init(l, NULL); }
static void lk_free(lock_t *l) { pthread_mutex_destroy(l); }
static void lk_lock(lock_t *l) { pthread_mutex_lock(l); }
static void lk_unlock(lock_t *l) { pthread_mutex_unlock(l); }
#endif

static int tls_mutex_init(mbedtls_platform_mutex_t *m)
{
	m->p = malloc(sizeof(lock_t));
	if (!m->p) return PSA_ERROR_INSUFFICIENT_MEMORY;
	lk_init(m->p);
	return 0;
}

static void tls_mutex_free(mbedtls_platform_mutex_t *m)
{
	if (!m->p) return;
	lk_free(m->p);
	free(m->p);
	m->p = NULL;
}

static int tls_mutex_lock(mbedtls_platform_mutex_t *m)
{
	if (!m->p) return MBEDTLS_ERR_THREADING_USAGE_ERROR;
	lk_lock(m->p);
	return 0;
}

static int tls_mutex_unlock(mbedtls_platform_mutex_t *m)
{
	if (!m->p) return MBEDTLS_ERR_THREADING_USAGE_ERROR;
	lk_unlock(m->p);
	return 0;
}

static lock_t count_lk, cb_lk;
static int count_n;

#ifdef _WIN32
typedef CONDITION_VARIABLE cond_t;
#else
typedef pthread_cond_t cond_t;
#endif
static int tls_cond_init(mbedtls_platform_condition_variable_t *c)
{
	c->p = malloc(sizeof(cond_t));
	if (!c->p) return PSA_ERROR_INSUFFICIENT_MEMORY;
#ifdef _WIN32
	InitializeConditionVariable(c->p);
	return 0;
#else
	if (pthread_cond_init(c->p, NULL)) { free(c->p); c->p = NULL; return MBEDTLS_ERR_THREADING_USAGE_ERROR; }
	return 0;
#endif
}
static void tls_cond_free(mbedtls_platform_condition_variable_t *c)
{
	if (!c->p) return;
#ifndef _WIN32
	pthread_cond_destroy(c->p);
#endif
	free(c->p); c->p = NULL;
}
static int tls_cond_signal(mbedtls_platform_condition_variable_t *c)
{
#ifdef _WIN32
	WakeConditionVariable(c->p); return 0;
#else
	return pthread_cond_signal(c->p);
#endif
}
static int tls_cond_broadcast(mbedtls_platform_condition_variable_t *c)
{
#ifdef _WIN32
	WakeAllConditionVariable(c->p); return 0;
#else
	return pthread_cond_broadcast(c->p);
#endif
}
static int tls_cond_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
#ifdef _WIN32
	return SleepConditionVariableCS(c->p, m->p, INFINITE) ? 0 : MBEDTLS_ERR_THREADING_USAGE_ERROR;
#else
	return pthread_cond_wait(c->p, m->p);
#endif
}

void cb_lock(void) { lk_lock(&cb_lk); }
void cb_unlock(void) { lk_unlock(&cb_lk); }

void threads_init(void)
{
	lk_init(&count_lk);
	lk_init(&cb_lk);
	mbedtls_threading_set_alt(tls_mutex_init, tls_mutex_free, tls_mutex_lock, tls_mutex_unlock,
		tls_cond_init, tls_cond_free, tls_cond_signal, tls_cond_broadcast, tls_cond_wait);
}

struct start { void (*fn)(void *); void *arg; };

#ifdef _WIN32
static unsigned __stdcall entry(void *p)
{
	struct start s = *(struct start *)p;
	xfree(p);
	s.fn(s.arg);
	return 0;
}

int thread_start(void (*fn)(void *), void *arg)
{
	struct start *s = xmalloc(sizeof *s);
	uintptr_t h;
	s->fn = fn;
	s->arg = arg;
	h = _beginthreadex(NULL, 0, entry, s, 0, NULL);
	if (!h) { xfree(s); return -1; }
	CloseHandle((HANDLE)h);
	return 0;
}
#else
static void *entry(void *p)
{
	struct start s = *(struct start *)p;
	xfree(p);
	s.fn(s.arg);
	return NULL;
}

/* small stack, but TLS needs some room (musl default is 128 KB) */
int thread_start(void (*fn)(void *), void *arg)
{
	struct start *s = xmalloc(sizeof *s);
	pthread_t t;
	pthread_attr_t a;
	int r;
	s->fn = fn;
	s->arg = arg;
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&a, 1024 * 1024);
	r = pthread_create(&t, &a, entry, s);
	pthread_attr_destroy(&a);
	if (r) { xfree(s); return -1; }
	return 0;
}
#endif

/* running threads; add changes the count (0 reads it) */
int thread_count(int add)
{
	int r;
	lk_lock(&count_lk);
	count_n += add;
	r = count_n;
	lk_unlock(&count_lk);
	return r;
}
#endif
