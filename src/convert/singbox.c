#include "hpwnr.h"

#ifndef HPWNR_NO_SINGBOX
#include "singbox.h"

int sb_convert(const char *input, size_t n, Json **out)
{
	struct SbResult result;
	int status = sb_convert_ex(input, n, "", &result);
	if (status == SB_OK) *out = result.config;
	return status;
}

int sb_classify(const char *input, size_t n)
{
	struct SbResult result;
	return sb_convert_ex(input, n, "", &result);
}

Json *sb_merge_unified(Json *const *configs, size_t n)
{
	struct XNotes notes = {0, 0, 0};
	return sb_merge_ex(configs, n, &notes);
}

const char *sb_normalize_flow(const char *flow)
{
	return xs_normalize_flow(flow);
}

#endif
