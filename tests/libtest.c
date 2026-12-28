/* the library calls: encrypt, decrypt, stdin, messages, settings, cancel, threads, running out of memory */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#include <windows.h>
#define close closesocket
#define access _access
#define usleep(usec) Sleep((DWORD)((usec) / 1000))
#define setenv(name, value, overwrite) _putenv_s((name), (value))
#define unsetenv(name) _putenv_s((name), "")
typedef SOCKET lt_socket;
#define lt_bad_socket INVALID_SOCKET
#define lt_recv(s, b, n) recv((s), (b), (int)(n), 0)
#define lt_send(s, b, n) send((s), (b), (int)(n), 0)
#else
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int lt_socket;
#define lt_bad_socket (-1)
#define lt_recv(s, b, n) read((s), (b), (n))
#define lt_send(s, b, n) write((s), (b), (n))
#endif
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hpwnr_lib.h"

#ifdef _WIN32
#define LT_IN ".\\hpwnr_lt_in.txt"
#define LT_OUT ".\\hpwnr_lt_out.txt"
#define LT_MSG ".\\hpwnr_libtest_out.txt"
#else
#define LT_IN "/tmp/hpwnr_lt_in.txt"
#define LT_OUT "/tmp/hpwnr_lt_out.txt"
#define LT_MSG "/tmp/hpwnr_libtest_out.txt"
#endif

static int fails, checks;

static void ok(int c, const char *what)
{
	checks++;
	if (getenv("HPWNR_TEST_VERBOSE")) { printf("%s %s\n", c ? "PASS" : "FAIL", what); fflush(stdout); }
	if (!c) { fails++; printf("FAIL %s\n", what); }
}

static void *worker(void *arg)
{
	int i;
	for (i = 0; i < 40; i++) {
		hpwnr_result r, d;
		const char *a[] = {"https://example.com/sub", "crypt4"};
		char *link;
		const char *b[1];
		hpwnr_run(2, a, NULL, 0, NULL, &r);
		if (r.code || !r.out) { *(int *)arg = 1; hpwnr_free(&r); break; }
		link = strdup(r.out);
		if (!link) { *(int *)arg = 1; hpwnr_free(&r); break; }
		link[strcspn(link, "\n")] = 0;
		b[0] = link;
		hpwnr_run(1, b, NULL, 0, NULL, &d);
		if (d.code != 0 || !d.out || strcmp(d.out, "https://example.com/sub\n")) *(int *)arg = 1;
		free(link);
		hpwnr_free(&r);
		hpwnr_free(&d);
	}
	return NULL;
}

static int has_msg(const hpwnr_result *r, int kind, const char *text)
{
	size_t i;
	for (i = 0; i < r->nmsgs; i++)
		if (r->msgs[i].kind == kind && !strcmp(r->msgs[i].text, text)) return 1;
	return 0;
}

static void messages_test(void)
{
	hpwnr_result r;
	const char *warn[] = {"hello", "key3", "happ"}, *named[] = {"https://example.com/sub", "incy", "name", "My Sub"}, *v2[] = {"https://example.com/sub", "v2"};
	const char *b64[] = {"b64"}, *save[] = {"https://example.com/sub", "happ", "output", LT_MSG}, *dec[1];
	char link[2000];
	hpwnr_run(3, warn, NULL, 0, NULL, &r);
	ok(r.code == 0 && r.nmsgs == 1 && has_msg(&r, HPWNR_MSG_WARNING, "'key3' has no effect with 'happ', ignored")
		&& !strcmp(r.err, "warning: 'key3' has no effect with 'happ', ignored\n"), "warning message");
	hpwnr_free(&r);
	hpwnr_run(1, b64, NULL, 0, NULL, &r);
	ok(r.code == 1 && r.nmsgs == 1 && has_msg(&r, HPWNR_MSG_ERROR, "no text provided"), "error message");
	hpwnr_free(&r);
#ifdef HPWNR_NO_SINGBOX
	{
		const char *missing[] = {"profile.txt", "sb"};
		hpwnr_run(2, missing, NULL, 0, NULL, &r);
		ok(r.code == 1 && r.nmsgs == 1 && has_msg(&r, HPWNR_MSG_UNAVAILABLE, "'sb' is not included in this build")
			&& !strcmp(r.err, "'sb' is not included in this build\n"), "unavailable feature has its own neutral kind");
		hpwnr_free(&r);
	}
#endif
	hpwnr_run(4, named, NULL, 0, NULL, &r);
	snprintf(link, sizeof link, "%s", r.out);
	link[strcspn(link, "\n")] = 0;
	hpwnr_free(&r);
	dec[0] = link;
	hpwnr_run(1, dec, NULL, 0, NULL, &r);
	ok(r.code == 0 && has_msg(&r, HPWNR_MSG_NAME, "My Sub"), "name message");
	hpwnr_free(&r);
	hpwnr_run(4, save, NULL, 0, NULL, &r);
	ok(r.code == 0 && has_msg(&r, HPWNR_MSG_SAVED, LT_MSG), "saved message");
	hpwnr_free(&r);
	remove(LT_MSG);
	hpwnr_run(2, v2, NULL, 0, NULL, &r);
	snprintf(link, sizeof link, "%s", r.out);
	link[strcspn(link, "\n")] = 0;
	hpwnr_free(&r);
	hpwnr_run(1, dec, NULL, 0, NULL, &r);
	ok(r.code == 0 && has_msg(&r, HPWNR_MSG_KEY, "crypt3"), "key message");
	hpwnr_free(&r);
}

/* a library prints a file result, only 'output' saves a file */
static void files_test(void)
{
	hpwnr_result r;
	const char *conv[] = {LT_IN, "uri", "b64"}, *save[] = {LT_IN, "b64", "output", LT_OUT};
	FILE *f = fopen(LT_IN, "w");
	if (!f) exit(2);
	fputs("dmxlc3M6Ly91QGV4YW1wbGUuY29tOjQ0Mz9zZWN1cml0eT10bHMjbgo=\n", f); /* Base64 of a link */
	fclose(f);
	hpwnr_run(3, conv, NULL, 0, NULL, &r);
	ok(r.code == 0 && strstr(r.out, "dmxlc3M6Ly91") && r.nmsgs == 0, "a file result is printed, not saved");
	hpwnr_free(&r);
	hpwnr_run(4, save, NULL, 0, NULL, &r);
	ok(r.code == 0 && r.out_len == 0 && has_msg(&r, HPWNR_MSG_SAVED, LT_OUT) && access(LT_OUT, F_OK) == 0, "output saves the file");
	hpwnr_free(&r);
	remove(LT_IN);
	remove(LT_OUT);
}

/* a local server for the settings tests: mode 'p' answers like a proxy, 's' stays silent until the client leaves */
struct srv { lt_socket fd; int port, count; char mode, line[200]; };

static void *serve(void *arg)
{
	static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nproxy!";
	struct srv *s = arg;
	int i;
	for (i = 0; i < s->count; i++) {
		char buf[2048];
		ssize_t n = 0, k;
		lt_socket c = accept(s->fd, NULL, NULL);
		if (c == lt_bad_socket) break;
		if (s->mode == 'p') {
			while (n < (ssize_t)sizeof buf - 1 && (k = lt_recv(c, buf + n, sizeof buf - 1 - (size_t)n)) > 0) {
				n += k;
				buf[n] = 0;
				if (strstr(buf, "\r\n\r\n")) break;
			}
			buf[n > 0 ? n : 0] = 0;
			buf[strcspn(buf, "\r\n")] = 0;
			snprintf(s->line, sizeof s->line, "%.199s", buf);
			if (lt_send(c, answer, sizeof answer - 1) < 0) {}
		} else {
			while (lt_recv(c, buf, sizeof buf) > 0) {}
		}
		close(c);
	}
	return NULL;
}

static pthread_t start_srv(struct srv *s, char mode, int count)
{
	struct sockaddr_in a;
	socklen_t l = sizeof a;
	pthread_t t;
	memset(s, 0, sizeof *s);
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	s->fd = socket(AF_INET, SOCK_STREAM, 0);
	if (s->fd == lt_bad_socket || bind(s->fd, (struct sockaddr *)&a, sizeof a) || listen(s->fd, 8) || getsockname(s->fd, (struct sockaddr *)&a, &l)) exit(2);
	s->port = ntohs(a.sin_port);
	s->mode = mode;
	s->count = count;
	pthread_create(&t, NULL, serve, s);
	return t;
}

static double now_s(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void *canceller(void *arg)
{
	usleep(300000);
	hpwnr_cancel(arg);
	return NULL;
}

static void settings_test(void)
{
	struct srv px, quiet;
	pthread_t tp, tq, tc;
	hpwnr_result r;
	hpwnr_settings st;
	char url[100], purl[100];
	const char *a[] = {"fetch", url}, *tls[] = {"fetch", "https://127.0.0.1:1/"};
	volatile int flag = 0;
	double t0;

	ok(hpwnr_version() && hpwnr_version()[0] >= '0' && hpwnr_version()[0] <= '9', "version");

	/* proxy: the setting, the environment, and "" for none */
	tp = start_srv(&px, 'p', 3);
	snprintf(purl, sizeof purl, "http://127.0.0.1:%d", px.port);
	memset(&st, 0, sizeof st);
	st.proxy = purl;
	hpwnr_run(2, (const char *[]){"fetch", "http://example.test/ok"}, NULL, 0, &st, &r);
	ok(r.code == 0 && strstr(r.out, "proxy!") && !strncmp(px.line, "GET http://example.test/ok ", 27), "proxy setting");
	hpwnr_free(&r);
	hpwnr_run(3, (const char *[]){"fetch", "http://example.test/ok", "full"}, NULL, 0, &st, &r);
	ok(r.code == 0 && !strcmp(r.out, "HTTP/1.1 200 OK\nContent-Length: 6\nConnection: close\n\nproxy!\n"), "full gives the head and the answer");
	hpwnr_free(&r);
	setenv("http_proxy", purl, 1);
	hpwnr_run(2, (const char *[]){"fetch", "http://example.test/ok"}, NULL, 0, NULL, &r);
	ok(r.code == 0 && strstr(r.out, "proxy!"), "proxy from the environment");
	hpwnr_free(&r);
	pthread_join(tp, NULL);
	st.proxy = "";
	hpwnr_run(2, (const char *[]){"fetch", "http://example.test/ok"}, NULL, 0, &st, &r);
	ok(r.code == 1 && strstr(r.err, "could not resolve"), "empty proxy setting ignores the environment");
	hpwnr_free(&r);
	unsetenv("http_proxy");
	close(px.fd);

	/* ca_file, the time limits and cancel use a server that never answers */
	tq = start_srv(&quiet, 's', 4);
	snprintf(url, sizeof url, "https://127.0.0.1:%d/", quiet.port);
	memset(&st, 0, sizeof st);
	st.ca_file = "/nonexistent/ca.pem";
	hpwnr_run(2, a, NULL, 0, &st, &r);
	ok(r.code == 1 && strstr(r.err, "could not read the file"), "ca_file setting");
	hpwnr_free(&r);
	setenv("SSL_CERT_FILE", "/nonexistent/env.pem", 1);
	st.ca_file = "";
	st.read_ms = 1000;
	t0 = now_s();
	hpwnr_run(2, a, NULL, 0, &st, &r);
	ok(r.code == 1 && strstr(r.err, "timed out, no answer for 1 s") && now_s() - t0 < 3, "read_ms, empty ca_file ignores the environment");
	hpwnr_free(&r);
	unsetenv("SSL_CERT_FILE");
	snprintf(url, sizeof url, "http://127.0.0.1:%d/", quiet.port);
	memset(&st, 0, sizeof st);
	st.total_ms = 1000;
	t0 = now_s();
	hpwnr_run(2, a, NULL, 0, &st, &r);
	ok(r.code == 1 && strstr(r.err, "took longer than 1 s") && now_s() - t0 < 3, "total_ms");
	hpwnr_free(&r);
	memset(&st, 0, sizeof st);
	st.cancel = &flag;
	pthread_create(&tc, NULL, canceller, (void *)&flag);
	t0 = now_s();
	hpwnr_run(2, a, NULL, 0, &st, &r);
	ok(r.code == 1 && strstr(r.err, "cancelled") && now_s() - t0 < 3, "cancel");
	hpwnr_free(&r);
	pthread_join(tc, NULL);
	ok(hpwnr_run(2, tls, NULL, 0, &st, &r) == 1 && strstr(r.err, "cancelled"), "a cancelled flag stops the next call at once");
	hpwnr_free(&r);
	flag = 0;
	pthread_join(tq, NULL);
	close(quiet.fd);
}

/* one request to the bridge, the whole answer (until the bridge closes) */
static char *ask(int port, const char *path, int *status)
{
	struct sockaddr_in a;
	char req[600], *buf = calloc(1, 65536);
	size_t n = 0;
	ssize_t k;
	lt_socket fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	a.sin_port = htons((unsigned short)port);
	*status = 0;
	if (connect(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return buf; }
	snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", path, port);
	if (lt_send(fd, req, strlen(req)) < 0) {}
	while (n < 65535 && (k = lt_recv(fd, buf + n, 65535 - n)) > 0) n += (size_t)k;
	close(fd);
	if (n > 12) *status = atoi(buf + 9);
	return buf;
}

struct ev { char url[200], text[100]; int status; };
static struct ev evs[16];
static int nev, in_cb, overlap, stopped;

/* user is &nev; a second callback at the same time or one after stop is a failure */
static void on_req(void *user, const hpwnr_bridge_event *ev)
{
	struct ev *e;
	in_cb++;
	usleep(1000);
	if (in_cb != 1 || stopped || user != &nev) overlap = 1;
	if (nev < 16) {
		e = &evs[nev++];
		snprintf(e->url, sizeof e->url, "%s", ev->url);
		snprintf(e->text, sizeof e->text, "%s", ev->text);
		e->status = ev->status;
	}
	in_cb--;
}

static void *ask_many(void *arg)
{
	int st;
	free(ask(*(int *)arg, "/", &st));
	return NULL;
}

static void *stopper(void *arg)
{
	(void)arg;
	usleep(300000);
	hpwnr_bridge_stop();
	return NULL;
}

static void bridge_test(void)
{
	struct srv px, quiet;
	pthread_t tp, tq, ts;
	hpwnr_result r;
	hpwnr_settings st;
	char path[200], *ans;
	int port, st_code;
	double t0;

	tp = start_srv(&px, 'p', 3);
	snprintf(path, sizeof path, "http://127.0.0.1:%d", px.port);
	memset(&st, 0, sizeof st);
	st.proxy = path;
	port = hpwnr_bridge_start(0, 0, &st, on_req, &nev, &r);
	ok(port > 0 && r.code == 0 && r.err_len == 0, "bridge starts on a free port");
	hpwnr_free(&r);
	ok(hpwnr_bridge_start(0, 0, NULL, NULL, NULL, &r) == 0 && r.code == 1 && strstr(r.err, "already running"), "a second bridge is refused");
	hpwnr_free(&r);
	ans = ask(port, "/url=http%3A%2F%2Fexample.test%2Fok&hwid=x", &st_code);
	ok(st_code == 200 && strstr(ans, "proxy!") && !strncmp(px.line, "GET http://example.test/ok ", 27), "bridge fetches through the proxy setting");
	ok(nev == 1 && !strcmp(evs[0].url, "http://example.test/ok") && evs[0].status == 200 && !strncmp(evs[0].text, "200, ", 5), "callback: a fetched answer");
	free(ans);
	ans = ask(port, "/url=http%3A%2F%2Fexample.test%2Fok&f=zip", &st_code);
	ok(st_code == 200 && strstr(ans, "proxy!"), "bridge ignores an unknown f");
	ok(nev == 2 && evs[1].status == 200 && !strcmp(evs[1].text, "200, 6 bytes"), "callback: an unknown f is unconverted");
	free(ans);
	ans = ask(port, "/url=http%3A%2F%2Fexample.test%2Fok&f=sb", &st_code);
	ok(st_code == 502 && strstr(ans, "nothing has been converted"), "bridge: f=sb of a text with no profile");
	free(ans);
	pthread_join(tp, NULL);
	close(px.fd);

	/* stop ends a request that waits for the network */
	hpwnr_bridge_stop();
	memset(&st, 0, sizeof st);
	st.proxy = "";
	port = hpwnr_bridge_start(0, 0, &st, on_req, &nev, &r);
	ok(port > 0 && r.code == 0, "bridge restarts without the closed proxy");
	hpwnr_free(&r);
	tq = start_srv(&quiet, 's', 1);
	snprintf(path, sizeof path, "/url=http%%3A%%2F%%2F127.0.0.1%%3A%d%%2F&hwid=x", quiet.port);
	pthread_create(&ts, NULL, stopper, NULL);
	t0 = now_s();
	ans = ask(port, path, &st_code);
	pthread_join(ts, NULL);
	ok(now_s() - t0 < 5, "stop ends a waiting request");
	ok(nev == 4 && evs[3].status == 502 && !strncmp(evs[3].text, "error: ", 7), "callback: the cancelled request is reported before stop returns");
	free(ans);
	pthread_join(tq, NULL);
	close(quiet.fd);
	ans = ask(port, "/", &st_code);
	ok(st_code == 0, "nothing listens after stop");
	free(ans);
	hpwnr_bridge_stop();

	nev = 0;
	port = hpwnr_bridge_start(0, 0, NULL, on_req, &nev, &r);
	ok(port > 0, "bridge starts again");
	hpwnr_free(&r);
	ans = ask(port, "/", &st_code);
	ok(st_code == 400, "bridge answers");
	ok(nev == 1 && !strcmp(evs[0].url, "/") && evs[0].status == 400 && !strcmp(evs[0].text, "400 missing url"), "callback: a request with no link");
	free(ans);
	{
		pthread_t th[6];
		int i;
		for (i = 0; i < 6; i++) pthread_create(&th[i], NULL, ask_many, &port);
		for (i = 0; i < 6; i++) pthread_join(th[i], NULL);
	}
	ok(nev == 7 && !overlap, "callback: six requests at once are reported one at a time");
	hpwnr_bridge_stop();
	stopped = 1;
	ans = ask(port, "/", &st_code);
	free(ans);
	ok(nev == 7 && !overlap, "callback: nothing after stop");
	ok(hpwnr_bridge_start(70000, 0, NULL, NULL, NULL, &r) == 0 && strstr(r.err, "not a port"), "bad port");
	hpwnr_free(&r);
}

#ifdef main
#undef main
#endif
int main(void)
{
	hpwnr_result r;
	const char *enc[] = {"https://example.com/sub", "crypt4"}, *conv[] = {"b64"}, *br[] = {"bridge"}, *dec[1];
	char link[2000];
	pthread_t t[8];
	int bad[8] = {0}, i, any = 0;
#ifndef _WIN32
	struct rlimit rl;
	struct rlimit old_rl;
#endif
	char *big;
	size_t bigsz = 80u << 20;
#ifdef _WIN32
	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
#endif

	hpwnr_init();
	ok(hpwnr_run(2, enc, NULL, 0, NULL, &r) == 0 && !strncmp(r.out, "happ://crypt4/", 14) && r.err_len == 0 && r.out_len == strlen(r.out), "encrypt");
	snprintf(link, sizeof link, "%s", r.out);
	link[strcspn(link, "\n")] = 0;
	hpwnr_free(&r);
	dec[0] = link;
	ok(hpwnr_run(1, dec, NULL, 0, NULL, &r) == 0 && !strcmp(r.out, "https://example.com/sub\n"), "decrypt");
	hpwnr_free(&r);
	ok(hpwnr_run(1, conv, NULL, 0, NULL, &r) == 1 && !strcmp(r.err, "error: no text provided\n") && r.out_len == 0, "no stdin");
	hpwnr_free(&r);
	{
		const char *bl[] = {"https://example.com/sub", "hwid", "1", "bridgelink"}, *bl2[2];
		ok(hpwnr_run(4, bl, NULL, 0, NULL, &r) == 0 && !strcmp(r.out, "http://127.0.0.1:8166/url=https%3A%2F%2Fexample.com%2Fsub&hwid=1\n"), "bridgelink");
		hpwnr_free(&r);
		bl2[0] = link;
		bl2[1] = "bridgelink";
		ok(hpwnr_run(2, bl2, NULL, 0, NULL, &r) == 0 && !strcmp(r.out, "http://127.0.0.1:8166/url=https%3A%2F%2Fexample.com%2Fsub\n"), "bridgelink of an encrypted link");
		hpwnr_free(&r);
		{
			const char *bp[] = {"https://example.com/sub", "header", "a", "b", "b64", "bridgelink", "9000"};
			ok(hpwnr_run(7, bp, NULL, 0, NULL, &r) == 0 && !strcmp(r.out, "http://127.0.0.1:9000/url=https%3A%2F%2Fexample.com%2Fsub&h=a%3Ab&f=b64\n"), "bridgelink with port, header and b64");
			hpwnr_free(&r);
		}
	}
	messages_test();
	files_test();
	settings_test();
	bridge_test();
	ok(hpwnr_run(1, conv, "vless://u@example.com:443?security=tls#n\n", 41, NULL, &r) == 0 && r.out_len > 0, "stdin text");
	hpwnr_free(&r);
	ok(hpwnr_run(1, br, NULL, 0, NULL, &r) == 1 && strstr(r.err, "hpwnr_bridge_start"), "bridge refused");
	hpwnr_free(&r);
	ok(hpwnr_run(0, NULL, NULL, 0, NULL, &r) == 0 && r.err_len > 0, "no arguments");
	hpwnr_free(&r);

	for (i = 0; i < 8; i++) pthread_create(&t[i], NULL, worker, &bad[i]);
	for (i = 0; i < 8; i++) { pthread_join(t[i], NULL); any |= bad[i]; }
	ok(!any, "8 threads");

	if (getenv("HPWNR_TEST_NO_OOM")) goto done; /* a sanitizer needs the address space the limit takes away */
#ifdef _WIN32
	/* Windows has no portable RLIMIT_AS or /proc/self/statm equivalent. */
	goto done;
#else
	/* Skip explicitly when the platform cannot establish the intended limit.
	 * Keep the hard limit and restore the soft limit before checking recovery. */
	big = malloc(bigsz);
	if (!big) { printf("SKIP allocation failure exercise: cannot allocate fixture\n"); goto done; }
	memset(big, 'a', bigsz);
	{
		FILE *f = fopen("/proc/self/statm", "r");
		unsigned long pages = 0;
		long page_size = sysconf(_SC_PAGESIZE);
		if (f) { if (fscanf(f, "%lu", &pages) != 1) pages = 0; fclose(f); }
		if (!pages || page_size <= 0 || getrlimit(RLIMIT_AS, &old_rl)) {
			printf("SKIP allocation failure exercise: address-space accounting unavailable\n");
			free(big); goto done;
		}
		rl = old_rl;
		rl.rlim_cur = (rlim_t)pages * (rlim_t)page_size + (150UL << 20);
		if ((old_rl.rlim_max != RLIM_INFINITY && rl.rlim_cur > old_rl.rlim_max) || setrlimit(RLIMIT_AS, &rl)) {
			printf("SKIP allocation failure exercise: cannot set address-space limit\n");
			free(big); goto done;
		}
	}
	ok(hpwnr_run(1, conv, big, bigsz, NULL, &r) == 1 && strstr(r.err, "out of memory"), "out of memory ends the call");
	hpwnr_free(&r);
	ok(setrlimit(RLIMIT_AS, &old_rl) == 0, "address-space limit is restored");
	free(big);
	ok(hpwnr_run(2, enc, NULL, 0, NULL, &r) == 0 && !strncmp(r.out, "happ://crypt4/", 14), "works after running out of memory");
	hpwnr_free(&r);
#endif

done:
	printf("libtest: %d checks, %d failures\n", checks, fails);
#ifdef _WIN32
	WSACleanup();
#endif
	return fails != 0;
}
