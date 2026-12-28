#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_INCY
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mbedtls/private/gcm.h"
#include "mbedtls/private/sha256.h"
#include "keys_incy.h"

/* K1 = SHA-256("incydeepcrypt1v2026.06" + keymat_a[1024..1056] + keymat_b[2048..2080]) */
static const unsigned char *incy_key(void)
{
	static unsigned char k[32];
	static int done;
	if (!done) {
		size_t al, bl;
		unsigned char *a = b64_dec((const unsigned char *)keymat_a_b64, sizeof keymat_a_b64 - 1, &al);
		unsigned char *b = b64_dec((const unsigned char *)keymat_b_b64, sizeof keymat_b_b64 - 1, &bl);
		mbedtls_sha256_context c;
		mbedtls_sha256_init(&c);
		mbedtls_sha256_starts(&c, 0);
		mbedtls_sha256_update(&c, (const unsigned char *)"incydeepcrypt1v2026.06", 22);
		mbedtls_sha256_update(&c, a + 1024, 32);
		mbedtls_sha256_update(&c, b + 2048, 32);
		mbedtls_sha256_finish(&c, k);
		mbedtls_sha256_free(&c);
		xfree(a);
		xfree(b);
		done = 1;
	}
	return k;
}

char *incy_dec(const char *link, char **name)
{
	char *t = trim(link), *p;
	const char *rest = strip_ci(t, "incy://crypt1/");
	size_t n, wl = 0;
	unsigned char *wire, *plain;
	mbedtls_gcm_context g;
	Json *root;
	int rc;
	if (name) *name = NULL;
	if (!rest) return bad_link();
	p = trim(rest);
	n = strlen(p);
	while (n && p[n - 1] == '/') p[--n] = 0;
	p = trim(p);
	if (!*p) return bad_link();
	wire = b64_dec((const unsigned char *)p, strlen(p), &wl);
	if (!wire) return bad_link();
	if (wl <= 28) return bad_link();
	plain = xmalloc(wl);
	mbedtls_gcm_init(&g);
	rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, incy_key(), 256);
	if (!rc) rc = mbedtls_gcm_auth_decrypt(&g, wl - 28, wire, 12, NULL, 0, wire + wl - 16, 16, wire + 12, plain);
	mbedtls_gcm_free(&g);
	if (rc) return bad_link();
	n = wl - 28;
	if (!utf8_ok(plain, n)) return bad_link();
	root = j_parse((const char *)plain, n);
	if (!root) return bad_link();
	p = trim(j_opt_str(root, "url", ""));
	if (!*p) return bad_link();
	if (name) {
		char *nm = trim(j_opt_str(root, "n", ""));
		if (*nm) *name = nm;
	}
	return p;
}

char *incy_enc(const char *url, const char *name)
{
	char *u = trim(url), *json, *nm = NULL;
	unsigned char iv[12], *wire;
	mbedtls_gcm_context g;
	Json *o;
	size_t jl;
	int rc;
	if (name) nm = trim(name);
	o = j_obj();
	j_set(o, "url", j_str(u));
	j_set(o, "v", j_num(1));
	if (nm && *nm) j_set(o, "n", j_str(nm));
	json = j_compact(o);
	jl = strlen(json);
	if (rng(NULL, iv, sizeof iv)) return fail(MSG_ENCRYPTION_FAILED);
	wire = xmalloc(jl + 28);
	memcpy(wire, iv, 12);
	mbedtls_gcm_init(&g);
	rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, incy_key(), 256);
	if (!rc) rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, jl, iv, 12, NULL, 0, (const unsigned char *)json,
											wire + 12, 16, wire + 12 + jl);
	mbedtls_gcm_free(&g);
	if (rc) return fail(MSG_ENCRYPTION_FAILED);
	return fmt("incy://crypt1/%s", b64u_enc(wire, jl + 28));
}

#endif
