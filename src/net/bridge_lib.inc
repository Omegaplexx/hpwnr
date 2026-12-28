#ifdef HPWNR_EXPORT
static mbedtls_net_context g_lsn;
static volatile int g_up;

int bridge_running(void) { return FLAG_GET(&g_up); }

static void listener(void *arg)
{
	(void)arg;
	serve(&g_lsn);
	mbedtls_net_free(&g_lsn);
	FLAG_SET(&g_up, 0);
}

static void drop_set(void)
{
	if (!g_has_set) return;
	g_has_set = 0;
	free((char *)g_set.proxy); free((char *)g_set.no_proxy); free((char *)g_set.ca_file);
}

static const char *own(const char *s) { return s ? strdup(s) : NULL; }

static void set_cb(hpwnr_bridge_cb cb, void *user)
{
	cb_lock();
	g_cb = cb;
	g_cb_user = user;
	cb_unlock();
}

/* the port, or 0 with the error reported; the program calls this, not the command line */
int bridge_start(unsigned port, int lan, const hpwnr_settings *st, hpwnr_bridge_cb cb, void *user)
{
	char p[8];
	if (FLAG_GET(&g_up)) { report(HPWNR_MSG_ERROR, MSG_BRIDGE_RUNNING); return 0; }
	if (port > 65535) { report(HPWNR_MSG_ERROR, MSG_BRIDGE_PORT_NUM, port); return 0; }
	if (!thread_count(0)) drop_set();
	sprintf(p, "%u", port);
	FLAG_SET(&stop, 0);
	FLAG_SET(&g_cancel, 0);
	g_cli = 0;
	g_lan[0] = 0;
	g_open = lan;
	memset(&g_set, 0, sizeof g_set);
	if (st) {
		g_set.proxy = own(st->proxy);
		g_set.no_proxy = own(st->no_proxy);
		g_set.ca_file = own(st->ca_file);
		g_set.connect_ms = st->connect_ms;
		g_set.read_ms = st->read_ms;
	}
	g_set.cancel = &g_cancel;
	g_has_set = 1;
	mbedtls_ssl_list_ciphersuites();
	if (listen_on(&g_lsn, p, lan)) { drop_set(); return 0; }
	memcpy(g_port, p, sizeof g_port);
	set_cb(cb, user);
	FLAG_SET(&g_up, 1);
	if (thread_start(listener, NULL)) {
		FLAG_SET(&g_up, 0);
		set_cb(NULL, NULL);
		mbedtls_net_free(&g_lsn);
		drop_set();
		report(HPWNR_MSG_ERROR, MSG_BRIDGE_THREAD);
		return 0;
	}
	return atoi(p);
}

void bridge_stop(void)
{
	int i;
	if (FLAG_GET(&g_up)) {
		FLAG_SET(&stop, 1);
		FLAG_SET(&g_cancel, 1);
		while (FLAG_GET(&g_up)) nap(20);
		for (i = 0; i < 100 && thread_count(0); i++) nap(50);
	}
	set_cb(NULL, NULL); /* waits for a callback that is running */
	if (!thread_count(0)) drop_set();
}
#endif
