#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_NET
#include <stdlib.h>
#include <string.h>
#ifndef HPWNR_CFG_NO_KEYNN
#include "mbedtls/private/gcm.h"
#endif

#ifndef HPWNR_CFG_NO_KEYNN
static void url_key_param(const char *url, char *out, size_t cap)
{
	const char *q = strchr(url, '?'), *end;
	out[0] = 0;
	if (!q) return;
	q++;
	end = q + strcspn(q, "#");
	while (q < end) {
		const char *amp = memchr(q, '&', (size_t)(end - q));
		const char *pe = amp ? amp : end, *eq = memchr(q, '=', (size_t)(pe - q));
		size_t kl = (size_t)((eq ? eq : pe) - q);
		if (kl == 3 && !memcmp(q, "key", 3)) {
			size_t vl = eq ? (size_t)(pe - eq - 1) : 0;
			if (vl >= cap) vl = cap - 1;
			if (eq) memcpy(out, eq + 1, vl);
			out[vl] = 0;
			return;
		}
		q = pe + 1;
	}
}

/* returns the new body, or NULL to keep the original */
static unsigned char *decrypt_body(const char *url, const unsigned char *body, size_t n, const char *tag_b64, size_t *outlen)
{
	char kn[64];
	size_t cl = 0, tl = 0;
	const unsigned char *key;
	unsigned char *ct, *tag, *out = NULL;
	mbedtls_gcm_context g;
	url_key_param(url, kn, sizeof kn);
	if (!kn[0] || !tag_b64[0]) return NULL;
	key = sub_key(kn);
	if (!key) return NULL;
	ct = b64_dec(body, n, &cl);
	tag = b64_dec((const unsigned char *)tag_b64, strlen(tag_b64), &tl);
	if (ct && tag && tl == 16) {
		out = xmalloc(cl + 1);
		mbedtls_gcm_init(&g);
		if (mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128) == 0
			&& mbedtls_gcm_auth_decrypt(&g, cl, (const unsigned char *)SUB_IV, 12, NULL, 0, tag, 16, ct, out) == 0) {
			out[cl] = 0;
			*outlen = cl;
		} else {
			xfree(out);
			out = NULL;
		}
		mbedtls_gcm_free(&g);
	}
	xfree(ct); xfree(tag);
	if (!out) report(HPWNR_MSG_WARNING, MSG_ANSWER_NOT_DECRYPTED, kn);
	return out;
}
#endif

#define HAPP_UA "Happ/4.13.0"

/* short names, anything else is the user agent itself */
char *resolve_ua(const char *ua)
{
	char *l = lower(ua);
	if (!strcmp(l, "happ")) return xdup(HAPP_UA);
	if (!strcmp(l, "incy")) return xdup("INCY/4.0.3");
	if (!strcmp(l, "v2") || !strcmp(l, "v2raytun")) return xdup("v2raytun/5.27.84");
	return xdup(ua);
}

unsigned char *do_fetch(const char *url, const char *ua, const char *hwid, const struct hlist *extra, size_t *n, struct Buf *head)
{
	char tag[128];
	unsigned char *b;
#ifndef HPWNR_CFG_NO_KEYNN
	unsigned char *d;
	size_t dn = 0;
#endif
	struct url u;
	if (parse_url(url, NULL, &u)) return bad_url(url);
	url_free(&u);
	b = http_get(url, ua[0] ? ua : HAPP_UA, hwid, extra, n, tag, sizeof tag, head);
	if (!b) return http_refused() ? NULL : fail(MSG_HTTP_ERROR, last_error());
#ifndef HPWNR_CFG_NO_KEYNN
	d = decrypt_body(url, b, *n, tag, &dn);
	if (d) { xfree(b); *n = dn; return d; }
#endif
	return b;
}

#endif
