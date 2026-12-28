#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_V2RAYTUN
#include <stdlib.h>
#include <string.h>
#include "mbedtls/pk.h"
#include "keys_v2raytun.h"

char *v2_dec(const char *payload, const char **key)
{
	size_t ctlen = 0, k;
	unsigned char *ct = b64_dec((const unsigned char *)payload, strlen(payload), &ctlen);
	if (!ct || !ctlen) return bad_link();
	for (k = 0; k < sizeof v2keys / sizeof v2keys[0]; k++) {
		hpwnr_rsa_key pk;
		unsigned char *out = NULL;
		size_t o = 0;
		if (rsa_load_key(v2keys[k].b64, &pk)) return bad_link();
		out = rsa_dec_blocks(&pk, ct, ctlen, &o);
		rsa_free_key(&pk);
		if (out && o && is_text(out, o)) {
			char *t = trim((char *)out);
			if (*t) { *key = v2keys[k].n; return t; }
		}
	}
	return bad_link();
}

char *v2_enc(int idx, const char *text)
{
	hpwnr_rsa_key pk, *rsa;
	size_t ks, maxb, n = strlen(text), t;
	if (rsa_load_key(v2keys[idx].b64, &pk)) return fail(MSG_ENCRYPTION_FAILED);
	rsa = &pk;
	ks = rsa->len;
	maxb = ks - 11;
	if (n > maxb) {
		rsa_free_key(&pk);
		return fail(MSG_V2_TOO_BIG, (unsigned long)n, (unsigned long)maxb);
	}
	/* as in the original hpwnr: a result with "__" or "--" is made again, and every result must decrypt back */
	for (t = 0; t < 10000; t++) {
		unsigned char ct[512], back[512];
		size_t bl = 0;
		char *b64;
		if (rsa_encrypt(rsa, n, (const unsigned char *)text, ct)) {
			rsa_free_key(&pk);
			return fail(MSG_ENCRYPTION_FAILED);
		}
		b64 = b64u_enc(ct, ks);
		if (strstr(b64, "__") || strstr(b64, "--")) { xfree(b64); continue; }
		if (rsa_decrypt(rsa, &bl, ct, back, sizeof back) || bl != n || memcmp(back, text, n)) {
			xfree(b64);
			continue;
		}
		rsa_free_key(&pk);
		return fmt("v2raytun://crypt/%s", b64);
	}
	rsa_free_key(&pk);
	return fail(MSG_ENCRYPTION_FAILED);
}

#endif
