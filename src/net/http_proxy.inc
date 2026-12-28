/* ---- proxy: HTTPS_PROXY, ALL_PROXY (http:// and socks5:// addresses), NO_PROXY ---- */

struct proxy { int socks; char *host, *auth; char port[8]; };

static void proxy_free(struct proxy *p) { xfree(p->host); xfree(p->auth); memset(p, 0, sizeof *p); }

static int loopback_name(const char *h)
{
	size_t n = strlen(h);
	return !strcasecmp(h, "localhost") || (n > 10 && !strcasecmp(h + n - 10, ".localhost")) || !strncmp(h, "127.", 4) || !strcmp(h, "::1");
}

/* NO_PROXY: a list of names or name endings separated by commas, * for all */
static int no_proxy(const char *host)
{
	char *l = get_env("NO_PROXY"), *p, *e;
	size_t hn = strlen(host);
	int hit = 0;
	if (!l) l = get_env("no_proxy");
	if (!l) return 0;
	for (p = l; *p && !hit; p = *e ? e + 1 : e) {
		size_t n;
		e = p + strcspn(p, ", ");
		n = (size_t)(e - p);
		if (n && p[0] == '.') { p++; n--; }
		if (n == 1 && p[0] == '*') hit = 1;
		else if (n && (n == hn ? !strncasecmp(host, p, n) : n < hn && host[hn - n - 1] == '.' && !strncasecmp(host + hn - n, p, n))) hit = 1;
	}
	xfree(l);
	return hit;
}

static int proxy_spec(const char *spec, const char *var, struct proxy *px)
{
	const char *p = skip_ws(spec), *at, *e, *h;
	char *auth = NULL, *host;
	unsigned long port = 0;
	size_t i;
	memset(px, 0, sizeof *px);
	if (sw_ci(p, "socks5h://")) { px->socks = 1; p += 10; }
	else if (sw_ci(p, "socks5://")) { px->socks = 1; p += 9; }
	else if (sw_ci(p, "http://")) p += 7;
	else if (strstr(p, "://")) { fail(MSG_PROXY_SCHEME, var); return -1; }
	e = p + strcspn(p, "/?# \t");
	for (at = NULL, h = p; h < e; h++) if (*h == '@') at = h;
	if (at) {
		char *raw = xdupn(p, (size_t)(at - p)), *d = pdecode(raw);
		xfree(raw);
		auth = d;
		p = at + 1;
	}
	if (*p == '[') {
		h = strchr(p, ']');
		if (!h || h > e) goto bad;
		host = xdupn(p + 1, (size_t)(h - p - 1));
		p = h + 1;
	} else {
		h = p + strcspn(p, ":/?# \t");
		host = xdupn(p, (size_t)(h - p));
		p = h;
	}
	if (*p == ':') {
		for (p++, i = 0; isdig(p[i]); i++) port = port * 10 + (unsigned)(p[i] - '0');
		if (!i || i > 5 || port < 1 || port > 65535) { xfree(host); goto bad; }
		p += i;
	} else {
		port = px->socks ? 1080 : 8080;
	}
	if (!*host || (*p && *p != '/')) { xfree(host); goto bad; }
	px->host = host;
	px->auth = auth;
	snprintf(px->port, sizeof px->port, "%lu", port);
	return 0;
bad:
	xfree(auth);
	fail(MSG_PROXY_ADDRESS, var);
	return -1;
}

/* 1 and px set when the request goes through a proxy, 0 when not, -1 with the error set */
static int proxy_for(const struct url *u, struct proxy *px)
{
	static const char *const https[] = {"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"};
	static const char *const http[] = {"http_proxy", "ALL_PROXY", "all_proxy"};
	const char *const *names = u->tls ? https : http;
	size_t i, n = u->tls ? sizeof https / sizeof *https : sizeof http / sizeof *http;
	if (loopback_name(u->host) || no_proxy(u->host)) return 0;
	for (i = 0; i < n; i++) {
		char *v = get_env(names[i]);
		int r;
		if (!v) continue;
		r = proxy_spec(v, names[i], px);
		xfree(v);
		return r ? -1 : 1;
	}
	return 0;
}

/* a proxy resolves the name, so the bridge checks the name itself */
static int target_is_local(const char *host)
{
	struct addrinfo hints, *list, *a;
	int hit = loopback_name(host);
	if (hit) return 1;
	memset(&hints, 0, sizeof hints);
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, NULL, &hints, &list)) return 0;
	for (a = list; a && !hit; a = a->ai_next) hit = is_local_addr(a->ai_addr);
	freeaddrinfo(list);
	return hit;
}

static int raw_write(mbedtls_net_context *n, const unsigned char *b, size_t len)
{
	while (len) {
		int r = mbedtls_net_send(n, b, len);
		if (r <= 0) { fail(MSG_PROXY_WRITE); return -1; }
		b += r; len -= (size_t)r;
	}
	return 0;
}

static int raw_read(mbedtls_net_context *n, unsigned char *b, size_t len)
{
	while (len) {
		int ms = wait_ms(CONNECT_MS), r;
		if (!ms || !(r = net_wait(n->fd, 0, ms))) { fail_timeout_ms(CONNECT_MS); return -1; }
		if (r > 0) r = mbedtls_net_recv(n, b, len);
		if (r <= 0) { fail(MSG_PROXY_CLOSED); return -1; }
		b += r; len -= (size_t)r;
	}
	return 0;
}

static char *basic(const char *auth)
{
	char *b = b64_enc((const unsigned char *)auth, strlen(auth)), *r = fmt("Basic %s", b);
	xfree(b);
	return r;
}

/* the target as host:port, with brackets around an IPv6 address */
static char *target_of(const struct url *u)
{
	return fmt(u->v6 ? "[%s]:%u" : "%s:%u", u->host, u->port);
}

static int http_connect(mbedtls_net_context *n, const struct proxy *px, const struct url *u)
{
	struct Buf rq = {0};
	char *t = target_of(u), head[8192];
	size_t len = 0;
	int rc, st = 0;
	bputs(&rq, "CONNECT "); bputs(&rq, t); bputs(&rq, " HTTP/1.1\r\nHost: "); bputs(&rq, t); bputs(&rq, "\r\n");
	if (px->auth) { char *a = basic(px->auth); bputs(&rq, "Proxy-Authorization: "); bputs(&rq, a); bputs(&rq, "\r\n"); xfree(a); }
	bputs(&rq, "\r\n");
	rc = raw_write(n, (const unsigned char *)rq.p, rq.n);
	xfree(rq.p); xfree(t);
	if (rc) return -1;
	while (len < 4 || memcmp(head + len - 4, "\r\n\r\n", 4)) {
		if (len == sizeof head) { fail(MSG_PROXY_HEADER_LONG); return -1; }
		if (raw_read(n, (unsigned char *)head + len, 1)) return -1;
		len++;
	}
	if (len < 12 || memcmp(head, "HTTP/1.", 7) || !isdig(head[9]) || !isdig(head[10]) || !isdig(head[11])) { fail(MSG_PROXY_NOT_HTTP); return -1; }
	st = (head[9] - '0') * 100 + (head[10] - '0') * 10 + (head[11] - '0');
	if (st / 100 == 2) return 0;
	if (st == 407) fail(MSG_PROXY_AUTH_HTTP);
	else { char *why = fmt("%d %s", st, http_reason(st)); fail(MSG_PROXY_REFUSED, why); xfree(why); }
	return -1;
}

static const char *socks_reply(int r)
{
	static const char *const t[] = {"succeeded", "general failure", "not allowed by the proxy rules", "network unreachable", "host unreachable",
									"connection refused", "TTL expired", "command not supported", "address type not supported"};
	return r >= 0 && r < 9 ? t[r] : "unknown reply";
}

static int socks5_open(mbedtls_net_context *n, const struct proxy *px, const struct url *u)
{
	unsigned char b[600], *p = b;
	struct addrinfo hints, *lit = NULL;
	size_t hl = strlen(u->host), ul = 0, pl = 0;
	int atyp = 3, k, c;
	if (px->auth) {
		const char *col = strchr(px->auth, ':');
		ul = col ? (size_t)(col - px->auth) : strlen(px->auth);
		pl = col ? strlen(col + 1) : 0;
		if (ul > 255 || pl > 255) { fail(MSG_PROXY_LOGIN_LONG); return -1; }
	}
	p[0] = 5; p[1] = px->auth ? 2 : 1; p[2] = 0; p[3] = 2;
	if (raw_write(n, p, px->auth ? 4 : 3) || raw_read(n, b, 2)) return -1;
	if (b[0] != 5 || (b[1] != 0 && b[1] != 2 && b[1] != 0xff)) { fail(MSG_PROXY_NOT_SOCKS); return -1; }
	if (b[1] == 0xff || (b[1] == 2 && !px->auth)) {
		fail(MSG_PROXY_AUTH_SOCKS);
		return -1;
	}
	if (b[1] == 2) {
		p = b;
		*p++ = 1; *p++ = (unsigned char)ul; memcpy(p, px->auth, ul); p += ul;
		*p++ = (unsigned char)pl; if (pl) memcpy(p, px->auth + ul + 1, pl); p += pl;
		if (raw_write(n, b, (size_t)(p - b)) || raw_read(n, b, 2)) return -1;
		if (b[1] != 0) { fail(MSG_PROXY_LOGIN_REJECTED); return -1; }
	}
	memset(&hints, 0, sizeof hints);
	hints.ai_flags = AI_NUMERICHOST;
	hints.ai_socktype = SOCK_STREAM;
	p = b;
	*p++ = 5; *p++ = 1; *p++ = 0;
	if (!getaddrinfo(u->host, NULL, &hints, &lit) && lit && lit->ai_family == AF_INET) {
		*p++ = 1; memcpy(p, &((struct sockaddr_in *)lit->ai_addr)->sin_addr, 4); p += 4; atyp = 1;
	} else if (lit && lit->ai_family == AF_INET6) {
		*p++ = 4; memcpy(p, &((struct sockaddr_in6 *)lit->ai_addr)->sin6_addr, 16); p += 16; atyp = 4;
	}
	if (lit) freeaddrinfo(lit);
	if (atyp == 3) {
		if (hl > 255) { fail(MSG_PROXY_HOST_LONG); return -1; }
		*p++ = 3; *p++ = (unsigned char)hl; memcpy(p, u->host, hl); p += hl;
	}
	*p++ = (unsigned char)(u->port >> 8); *p++ = (unsigned char)(u->port & 255);
	if (raw_write(n, b, (size_t)(p - b)) || raw_read(n, b, 4)) return -1;
	if (b[0] != 5) { fail(MSG_PROXY_NOT_SOCKS); return -1; }
	if (b[1] != 0) { fail(MSG_PROXY_REFUSED, socks_reply(b[1])); return -1; }
	k = b[3] == 1 ? 4 : b[3] == 4 ? 16 : 0;
	if (b[3] == 3) { if (raw_read(n, b, 1)) return -1; k = b[0]; }
	else if (!k) { fail(MSG_PROXY_NOT_SOCKS); return -1; }
	for (k += 2; k > 0; k -= c) {
		c = k < (int)sizeof b ? k : (int)sizeof b;
		if (raw_read(n, b, (size_t)c)) return -1;
	}
	return 0;
}

/* connects to the proxy and asks it for the target (plain http via an http proxy needs no asking) */
static int proxy_open(struct conn *c, const struct url *u, struct proxy *px)
{
	int rc = 0;
	if (tcp_connect(&c->net, px->host, px->port, 0)) {
		fail(MSG_PROXY_REACH, px->host, px->port, last_error());
		return -1;
	}
	if (deny_local && target_is_local(u->host)) {
		refused = 1;
		fail(MSG_LAN_REFUSED);
		return -1;
	}
	if (px->socks) rc = socks5_open(&c->net, px, u);
	else if (u->tls) rc = http_connect(&c->net, px, u);
	else { c->abs = 1; if (px->auth) c->pauth = basic(px->auth); }
	return rc;
}
