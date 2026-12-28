#include "hpwnr.h"

#ifndef HPWNR_CFG_NO_KEYNN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mbedtls/private/gcm.h"

const unsigned char *sub_key(const char *name)
{
	int i;
	if (strlen(name) != 5) return NULL;
	for (i = 0; i < 90; i++) if (!memcmp(aeskeys[i], name, 5)) return (const unsigned char *)aeskeys[i];
	return NULL;
}

static int gcm_run(int mode, const unsigned char *key, const unsigned char *in, unsigned char *out, size_t n)
{
	mbedtls_gcm_context g;
	unsigned char tag[16];
	int r;
	mbedtls_gcm_init(&g);
	r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 128);
	if (!r) r = mbedtls_gcm_crypt_and_tag(&g, mode, n, (const unsigned char *)SUB_IV, 12, NULL, 0, in, out, sizeof tag, tag);
	mbedtls_gcm_free(&g);
	return r;
}

char *sub_encrypt(const unsigned char *key, const unsigned char *text, size_t n)
{
	unsigned char *ct = xmalloc(n + 1);
	char *body = gcm_run(MBEDTLS_GCM_ENCRYPT, key, text, ct, n) ? NULL : b64_enc(ct, n);
	xfree(ct);
	return body;
}

const unsigned char *sub_key_at(int i, char *name)
{
	memcpy(name, "key", 3);
	name[3] = (char)('0' + (i + 1) / 10);
	name[4] = (char)('0' + (i + 1) % 10);
	name[5] = 0;
	return (const unsigned char *)aeskeys[i];
}

unsigned char *sub_decrypt_notag(const unsigned char *key, const unsigned char *ct, size_t n)
{
	unsigned char *pt = xmalloc(n + 1);
	if (gcm_run(MBEDTLS_GCM_DECRYPT, key, ct, pt, n)) { xfree(pt); return NULL; }
	pt[n] = 0;
	return pt;
}
#endif
