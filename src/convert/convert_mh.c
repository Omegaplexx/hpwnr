#include "hpwnr.h"
#ifndef HPWNR_NO_MIHOMO
#include <string.h>
#include "convert.h"
#include "mihomo.h"

/* Mihomo's whole-document gate for URI output. It must not use sing-box's
 * classifier: the two targets support different protocols and transports. */
static int config_supported(Sv text)
{
	struct MhResult result;
	int status = mh_convert_ex(text.p, text.n, &result);
	mh_result_free(&result);
	return status == MH_OK;
}

static int filter_one(Sv text, Sv *out)
{
	Json *root = j_parse(text.p, text.n);
	struct JVec keep = {0};
	size_t i;
	if (!root || (root->t != J_OBJ && root->t != J_ARR)) return 0;
	if (root->t == J_OBJ) {
		if (!xj_arr(root, "outbounds")) return 0;
		if (!config_supported(text)) { *out = sv_mk("", 0); return 1; }
		*out = text; return 1;
	}
	for (i = 0; i < root->len; i++) {
		Json *v = root->v[i];
		if (v->t != J_OBJ) { if (v->t != J_NULL) VPUSH(&keep, v); continue; }
		{ char *one = j_compact(v); Sv item = sv_mk(one, strlen(one));
			if (config_supported(item)) VPUSH(&keep, v); }
	}
	if (!keep.n) { *out = sv_mk("", 0); return 1; }
	{ Json *array = j_arr(); char *encoded;
		for (i = 0; i < keep.n; i++) j_push(array, keep.v[i]);
		encoded = sv_is_compact(text) ? j_compact(array) : j_pretty(array, 2);
		*out = sv_mk(encoded, strlen(encoded)); }
	return 1;
}

static Sv filter_for_uri(Sv input)
{
	Sv trimmed = sv_trim(input), text, line;
	struct Buf result = {0};
	size_t pos = 0;
	int filtered = 0;
	if (sv_lead_brace(trimmed) && sv_is_json(trimmed) && filter_one(trimmed, &text)) return text;
	while (sv_next_line(input, &pos, &line)) {
		if (!line.n) continue;
		if (filter_one(line, &text)) {
			filtered = 1;
			if (text.n) { bput(&result, text.p, text.n); bputc(&result, '\n'); }
		} else { bput(&result, line.p, line.n); bputc(&result, '\n'); }
	}
	if (!filtered) return input;
	while (result.n && result.p[result.n - 1] == '\n') result.n--;
	return sv_mk(result.p ? result.p : "", result.n);
}

int mh_uri_keeps(const char *text)
{
	struct MhResult result;
	int status = mh_convert_ex(text, strlen(text), &result);
	mh_result_free(&result);
	return status != MH_UNSUPPORTED;
}

Sv mh_convert_all(Sv input, int json_to_uri)
{
	struct MhResult result;
	int status;
	if (json_to_uri) return sv_unwrap_ex(filter_for_uri(input), 1, 0, 1);
	status = mh_convert_ex(input.p, input.n, &result);
	if (status == MH_OK) {
		char *yaml = result.yaml;
		result.yaml = NULL;
		mh_result_free(&result);
		return sv_mk(yaml, strlen(yaml));
	}
	mh_result_free(&result);
	return sv_unwrap(input, 0, 0);
}
#endif
