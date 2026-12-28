#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_CRYPT1_4
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mbedtls/pk.h"

static const char *MODE_NAMES[4] = {"crypt", "crypt2", "crypt3", "crypt4"};

char *crypt_dec(int ord, const char *payload)
{
	hpwnr_rsa_key pk;
	size_t ctlen = 0, n = 0;
	unsigned char *ct = b64_dec((const unsigned char *)payload, strlen(payload), &ctlen), *out = NULL;
	char *res = NULL;
	if (ct && !rsa_load_key(pkcs1_keys[ord], &pk)) {
		out = rsa_dec_blocks(&pk, ct, ctlen, &n);
		rsa_free_key(&pk);
	}
	xfree(ct);
	if (!out) return bad_link();
	res = utf8_lossy(out, n, &ctlen);
	xfree(out);
	return res;
}

char *crypt_enc(int ord, const char *text)
{
	hpwnr_rsa_key pk, *rsa;
	size_t ks, maxc, n = strlen(text), off, ol = 0;
	unsigned char *buf;
	char *b64, *r;
	if (rsa_load_key(pkcs1_keys[ord], &pk)) return fail(MSG_ENCRYPTION_FAILED);
	rsa = &pk;
	ks = rsa->len;
	maxc = ks - 11;
	buf = xmalloc((n / maxc + 1) * ks);
	for (off = 0; off < n; off += maxc) {
		size_t c = n - off < maxc ? n - off : maxc;
		if (rsa_encrypt(rsa, c, (const unsigned char *)text + off, buf + ol)) {
			rsa_free_key(&pk);
			xfree(buf);
			return fail(MSG_ENCRYPTION_FAILED);
		}
		ol += ks;
	}
	b64 = b64_enc(buf, ol);
	r = fmt("happ://%s/%s", MODE_NAMES[ord], b64);
	xfree(b64);
	xfree(buf);
	rsa_free_key(&pk);
	return r;
}

#endif
