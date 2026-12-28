/* The JNI layer of io.github.omegaplexx.hpwnr.Hpwnr. Texts travel as UTF-8 byte arrays. */
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "hpwnr_lib.h"

#ifndef HPWNR_EXPORT
#error "build with -DHPWNR_EXPORT as well"
#endif

#define NATIVE(ret, name) JNIEXPORT ret JNICALL Java_io_github_omegaplexx_hpwnr_Hpwnr_##name

static void throw_oom(JNIEnv *e)
{
	jclass c = (*e)->FindClass(e, "java/lang/OutOfMemoryError");
	if (c) (*e)->ThrowNew(e, c, "hpwnr");
}

/* a NUL-terminated copy of the bytes, NULL for null */
static char *copy(JNIEnv *e, jbyteArray a)
{
	jsize n;
	char *r;
	if (!a) return NULL;
	n = (*e)->GetArrayLength(e, a);
	if (!(r = malloc((size_t)n + 1))) return NULL;
	(*e)->GetByteArrayRegion(e, a, 0, n, (jbyte *)r);
	r[n] = 0;
	return r;
}

static jbyteArray to_java(JNIEnv *e, const char *p, size_t n)
{
	jbyteArray a = (*e)->NewByteArray(e, (jsize)n);
	if (a && n) (*e)->SetByteArrayRegion(e, a, 0, (jsize)n, (const jbyte *)p);
	return a;
}

struct set { hpwnr_settings s; char *proxy, *no_proxy, *ca_file; };

static void set_init(JNIEnv *e, struct set *x, jbyteArray proxy, jbyteArray no_proxy, jbyteArray ca_file, jint connect_ms, jint read_ms, jint total_ms)
{
	memset(x, 0, sizeof *x);
	x->s.proxy = x->proxy = copy(e, proxy);
	x->s.no_proxy = x->no_proxy = copy(e, no_proxy);
	x->s.ca_file = x->ca_file = copy(e, ca_file);
	x->s.connect_ms = connect_ms > 0 ? (unsigned)connect_ms : 0;
	x->s.read_ms = read_ms > 0 ? (unsigned)read_ms : 0;
	x->s.total_ms = total_ms > 0 ? (unsigned)total_ms : 0;
}

static void set_free(struct set *x) { free(x->proxy); free(x->no_proxy); free(x->ca_file); }

/* { int[]{code}, byte[] out, byte[] err, int[] kinds, byte[][] texts } */
static jobjectArray pack(JNIEnv *e, int code, const hpwnr_result *r)
{
	jclass obj = (*e)->FindClass(e, "java/lang/Object"), bytes = (*e)->FindClass(e, "[B");
	jobjectArray res = (*e)->NewObjectArray(e, 5, obj, NULL), texts = (*e)->NewObjectArray(e, (jsize)r->nmsgs, bytes, NULL);
	jintArray c = (*e)->NewIntArray(e, 1), kinds = (*e)->NewIntArray(e, (jsize)r->nmsgs);
	size_t i;
	if (!res || !texts || !c || !kinds) return NULL;
	(*e)->SetIntArrayRegion(e, c, 0, 1, &code);
	for (i = 0; i < r->nmsgs; i++) {
		jint k = r->msgs[i].kind;
		jbyteArray t = to_java(e, r->msgs[i].text, strlen(r->msgs[i].text));
		if (!t) return NULL;
		(*e)->SetIntArrayRegion(e, kinds, (jsize)i, 1, &k);
		(*e)->SetObjectArrayElement(e, texts, (jsize)i, t);
		(*e)->DeleteLocalRef(e, t);
	}
	(*e)->SetObjectArrayElement(e, res, 0, c);
	(*e)->SetObjectArrayElement(e, res, 1, to_java(e, r->out ? r->out : "", r->out_len));
	(*e)->SetObjectArrayElement(e, res, 2, to_java(e, r->err ? r->err : "", r->err_len));
	(*e)->SetObjectArrayElement(e, res, 3, kinds);
	(*e)->SetObjectArrayElement(e, res, 4, texts);
	return res;
}

static JavaVM *g_vm;
static jclass g_class;        /* Hpwnr, found here: a thread of the library cannot find app classes */
static jmethodID g_dispatch;
static jobject g_listener;    /* of the running bridge */

/* the library starts here, in one thread, before any call */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	g_vm = vm;
	hpwnr_init();
	return JNI_VERSION_1_6;
}

/* runs in a thread of the bridge, which Java does not know; one thread at a time */
static void on_request(void *user, const hpwnr_bridge_event *ev)
{
	JNIEnv *e = NULL;
	int attached = 0;
	jbyteArray url, text;
	if ((*g_vm)->GetEnv(g_vm, (void **)&e, JNI_VERSION_1_6) != JNI_OK) {
		if ((*g_vm)->AttachCurrentThread(g_vm, (void *)&e, NULL) != JNI_OK) return;
		attached = 1;
	}
	url = to_java(e, ev->url, strlen(ev->url));
	text = to_java(e, ev->text, strlen(ev->text));
	if (url && text) (*e)->CallStaticVoidMethod(e, g_class, g_dispatch, (jobject)user, url, (jint)ev->status, text, (jint)ev->ms);
	if ((*e)->ExceptionCheck(e)) (*e)->ExceptionClear(e);
	if (url) (*e)->DeleteLocalRef(e, url);
	if (text) (*e)->DeleteLocalRef(e, text);
	if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

NATIVE(jstring, version)(JNIEnv *e, jclass c)
{
	(void)c;
	return (*e)->NewStringUTF(e, hpwnr_version());
}

NATIVE(jobjectArray, run0)(JNIEnv *e, jclass c, jobjectArray args, jbyteArray in, jbyteArray proxy, jbyteArray no_proxy,
							jbyteArray ca_file, jint connect_ms, jint read_ms, jint total_ms, jlong cancel)
{
	jsize argc = args ? (*e)->GetArrayLength(e, args) : 0, i;
	char **argv = calloc((size_t)argc + 1, sizeof *argv), *input = copy(e, in);
	jsize in_len = in ? (*e)->GetArrayLength(e, in) : 0;
	struct set st;
	hpwnr_result r;
	jobjectArray res = NULL;
	int code, ok = argv != NULL && (!in || input);
	(void)c;
	set_init(e, &st, proxy, no_proxy, ca_file, connect_ms, read_ms, total_ms);
	st.s.cancel = (volatile int *)(intptr_t)cancel;
	for (i = 0; ok && i < argc; i++) {
		jbyteArray a = (*e)->GetObjectArrayElement(e, args, i);
		argv[i] = copy(e, a);
		(*e)->DeleteLocalRef(e, a);
		if (!argv[i]) ok = 0;
	}
	if (ok) {
		code = hpwnr_run((int)argc, (const char *const *)argv, input, (size_t)in_len, &st.s, &r);
		res = pack(e, code, &r);
		hpwnr_free(&r);
	}
	if (!res && !(*e)->ExceptionCheck(e)) throw_oom(e);
	if (argv) for (i = 0; i < argc; i++) free(argv[i]);
	free(argv);
	free(input);
	set_free(&st);
	return res;
}

NATIVE(jobjectArray, bridgeStart0)(JNIEnv *e, jclass c, jint port, jboolean lan, jbyteArray proxy, jbyteArray no_proxy,
									jbyteArray ca_file, jint connect_ms, jint read_ms, jobject listener)
{
	struct set st;
	hpwnr_result r;
	jobjectArray res;
	jobject ref = NULL;
	int p;
	if (listener) { /* a failure leaves its exception for Java */
		if (!g_class) {
			if (!(g_dispatch = (*e)->GetStaticMethodID(e, c, "dispatch", "(Lio/github/omegaplexx/hpwnr/Hpwnr$BridgeListener;[BI[BI)V"))) return NULL;
			if (!(g_class = (*e)->NewGlobalRef(e, c))) return NULL;
		}
		if (!(ref = (*e)->NewGlobalRef(e, listener))) return NULL;
	}
	set_init(e, &st, proxy, no_proxy, ca_file, connect_ms, read_ms, 0);
	p = hpwnr_bridge_start(port < 0 ? 65536u : (unsigned)port, lan != JNI_FALSE, &st.s, ref ? on_request : NULL, ref, &r);
	if (p && ref) g_listener = ref;
	else if (ref) (*e)->DeleteGlobalRef(e, ref);
	res = pack(e, p, &r);
	hpwnr_free(&r);
	set_free(&st);
	if (!res && !(*e)->ExceptionCheck(e)) throw_oom(e);
	return res;
}

NATIVE(void, bridgeStop0)(JNIEnv *e, jclass c)
{
	(void)c;
	hpwnr_bridge_stop(); /* no callback runs after this */
	if (g_listener) (*e)->DeleteGlobalRef(e, g_listener);
	g_listener = NULL;
}

NATIVE(jlong, newCancel0)(JNIEnv *e, jclass c)
{
	(void)e; (void)c;
	return (jlong)(intptr_t)calloc(1, sizeof(int));
}

NATIVE(void, cancel0)(JNIEnv *e, jclass c, jlong h)
{
	(void)e; (void)c;
	hpwnr_cancel((volatile int *)(intptr_t)h);
}

NATIVE(void, freeCancel0)(JNIEnv *e, jclass c, jlong h)
{
	(void)e; (void)c;
	free((void *)(intptr_t)h);
}
