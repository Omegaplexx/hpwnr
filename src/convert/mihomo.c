#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdlib.h>

void mh_result_free(struct MhResult *result)
{
	size_t i;
	if (!result) return;
	xfree(result->yaml);
	result->yaml = NULL;
	for (i = 0; i < result->notes.n; i++) xfree(result->notes.v[i]);
	xfree(result->notes.v);
	result->notes.v = NULL; result->notes.n = result->notes.cap = 0;
	result->status = MH_NOT_XRAY;
	result->converted = result->skipped = 0;
}

int mh_convert(const char *input, size_t n, char **yaml)
{
	struct MhResult result;
	int status = mh_convert_ex(input, n, &result);
	*yaml = status == MH_OK ? result.yaml : NULL;
	if (status == MH_OK) result.yaml = NULL;
	mh_result_free(&result);
	return status;
}
int mh_classify(const char *input, size_t n)
{
	struct MhResult result;
	int status = mh_convert_ex(input, n, &result);
	mh_result_free(&result);
	return status;
}

#endif
