#include "hpwnr.h"

#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "convert.h"

/* ---------- Xray to sing-box ---------- */

static Sv format_json(const Json *v, int compact)
{
	char *s = compact ? j_compact(v) : j_pretty(v, 2);
	return sv_mk(s, strlen(s));
}

static Json *arr_from(const struct JVec *l)
{
	Json *a = j_arr();
	size_t i;
	for (i = 0; i < l->n; i++) j_push(a, l->v[i]);
	return a;
}

static int norm_vnext_flow(Json *vn)
{
	Json *users = j_opt_arr(vn, "users");
	size_t i;
	int changed = 0;
	if (!users) return 0;
	for (i = 0; i < users->len; i++) {
		Json *user = users->v[i];
		const char *flow = j_opt_str(user, "flow", ""), *norm;
		if (!*flow) continue;
		norm = sb_normalize_flow(flow);
		if (strcmp(norm, flow)) {
			j_set(user, "flow", j_str(norm));
			changed = 1;
		}
	}
	return changed;
}

static int norm_outbound_flow(Json *ob)
{
	Json *settings, *vnext;
	size_t i;
	int changed = 0;
	if (strcmp(j_opt_str(ob, "protocol", ""), "vless")) return 0;
	settings = j_opt_obj(ob, "settings");
	if (!settings) return 0;
	vnext = j_opt_arr(settings, "vnext");
	if (!vnext) return 0;
	for (i = 0; i < vnext->len; i++) if (norm_vnext_flow(vnext->v[i])) changed = 1;
	return changed;
}

static int norm_config_flows(Json *cfg)
{
	Json *outs = j_opt_arr(cfg, "outbounds");
	size_t i;
	int changed = 0;
	if (!outs) return 0;
	for (i = 0; i < outs->len; i++) if (norm_outbound_flow(outs->v[i])) changed = 1;
	return changed;
}

static int pre_filter_one(Sv t, Sv *out)
{
	Json *v = j_parse(t.p, t.n);
	int r;
	if (!v) return 0;
	if (t.p[0] == '{') {
		r = sb_classify(t.p, t.n);
		if (r == SB_OK) {
			*out = norm_config_flows(v) ? format_json(v, 1) : t;
			return 1;
		}
		if (r != SB_UNSUPPORTED) return 0;
		*out = sv_mk("", 0);
		return 1;
	}
	if (t.p[0] == '[') {
		struct JVec keep = {0, 0, 0};
		int any_xray = 0;
		size_t i;
		for (i = 0; i < v->len; i++) {
			Json *el = v->v[i];
			if (el->t == J_OBJ) {
				char *c = j_compact(el);
				r = sb_classify(c, strlen(c));
				if (r == SB_OK) {
					norm_config_flows(el);
					VPUSH(&keep, el);
					any_xray = 1;
				} else if (r == SB_UNSUPPORTED) {
					any_xray = 1;
				} else {
					VPUSH(&keep, el);
				}
			} else if (el->t != J_NULL) {
				VPUSH(&keep, el);
			}
		}
		if (!any_xray) return 0;
		*out = format_json(arr_from(&keep), sv_is_compact(t));
		return 1;
	}
	return 0;
}

static Sv pre_filter_unsupported(Sv input)
{
	Sv trimmed = sv_trim(input), text, t;
	struct Buf res = {0, 0, 0};
	int any_filtered = 0;
	size_t pos = 0;
	if (sv_lead_brace(trimmed) && sv_is_json(trimmed) && pre_filter_one(trimmed, &text)) return text;
	while (sv_next_line(input, &pos, &t)) {
		if (!t.n) continue;
		if (pre_filter_one(t, &text)) {
			any_filtered = 1;
			if (text.n) { bput(&res, text.p, text.n); bputc(&res, '\n'); }
		} else {
			bput(&res, t.p, t.n);
			bputc(&res, '\n');
		}
	}
	if (!any_filtered) return input;
	while (res.n && res.p[res.n - 1] == '\n') res.n--;
	return sv_mk(res.p ? res.p : "", res.n);
}

static int ingest_text(Sv t, struct JVec *configs, int *had_xray)
{
	Json *v, *cfg;
	size_t i;
	int r, any = 0;
	if (!sv_lead_brace(t)) return 0;
	v = j_parse(t.p, t.n);
	if (!v) return 0;
	if (v->t == J_OBJ) {
		r = sb_convert(t.p, t.n, &cfg);
		if (r == SB_NOT_XRAY) return 0;
		if (r == SB_OK) VPUSH(configs, cfg);
		*had_xray = 1;
		return 1;
	}
	for (i = 0; i < v->len; i++) {
		char *c;
		if (v->v[i]->t != J_OBJ) continue;
		c = j_compact(v->v[i]);
		r = sb_convert(c, strlen(c), &cfg);
		if (r == SB_OK) VPUSH(configs, cfg);
		if (r != SB_NOT_XRAY) any = 1;
	}
	if (any) *had_xray = 1;
	return any;
}

static int convert_xray_to_singbox(Sv input, Sv trimmed, int compact, Sv *out)
{
	struct JVec configs = {0, 0, 0};
	struct SvList pass = {0, 0, 0};
	struct Buf b = {0, 0, 0};
	int had_xray = 0;
	size_t i, pos = 0;
	Sv t;
	if (!ingest_text(trimmed, &configs, &had_xray)) {
		while (sv_next_line(input, &pos, &t)) if (t.n && !ingest_text(t, &configs, &had_xray)) VPUSH(&pass, t);
	}
	if (!had_xray || (!configs.n && !pass.n)) return 0;
	if (configs.n) {
		Sv f = format_json(sb_merge_unified(configs.v, configs.n), compact);
		bput(&b, f.p, f.n);
	}
	for (i = 0; i < pass.n; i++) {
		if (b.n) bputc(&b, '\n');
		bput(&b, pass.v[i].p, pass.v[i].n);
	}
	*out = sv_mk(b.p, b.n);
	return 1;
}

static int try_convert_xray_array(Sv text, int compact, Sv *out)
{
	Json *v = j_parse(text.p, text.n);
	struct JVec keep = {0, 0, 0};
	int any_xray = 0;
	size_t i, j;
	for (i = 0; i < v->len && !any_xray; i++) {
		Json *el = v->v[i], *outs;
		if (el->t != J_OBJ) continue;
		outs = j_opt_arr(el, "outbounds");
		if (!outs) continue;
		for (j = 0; j < outs->len; j++) {
			Json *o = j_arr_obj(outs, j);
			if (o && j_has(o, "protocol")) { any_xray = 1; break; }
		}
	}
	if (!any_xray) return 0;
	for (i = 0; i < v->len; i++) {
		Json *el = v->v[i], *cfg;
		if (el->t == J_OBJ) {
			char *c = j_compact(el);
			if (sb_convert(c, strlen(c), &cfg) != SB_UNSUPPORTED) VPUSH(&keep, el);
		} else if (el->t != J_NULL) {
			VPUSH(&keep, el);
		}
	}
	*out = format_json(arr_from(&keep), compact);
	return 1;
}

Sv sb_convert_all(Sv input, int json_to_uri)
{
	Sv trimmed, dec, out, t;
	Json *cfg;
	struct Buf res = {0, 0, 0};
	size_t pos = 0;
	int compact;
	if (sv_unbase64(input, &dec)) return sb_convert_all(dec, json_to_uri);
	if (json_to_uri) return sv_unwrap(pre_filter_unsupported(input), 1, 0);

	trimmed = sv_trim(input);
	compact = sv_is_compact(trimmed);
	if (convert_xray_to_singbox(input, trimmed, compact, &out)) return out;

	/* no supported config is left here, only unsupported ones and other text */
	if (sv_lead(trimmed, '[') && sv_is_json(trimmed) && try_convert_xray_array(trimmed, compact, &out)) return out;
	while (sv_next_line(input, &pos, &t)) {
		if (!t.n) continue;
		if (sv_unbase64(t, &dec)) {
			out = sb_convert_all(dec, 0);
		} else if (sv_lead(t, '{') && sv_is_json(t) && sb_convert(t.p, t.n, &cfg) == SB_UNSUPPORTED) {
			continue;
		} else if (!(sv_lead(t, '[') && sv_is_json(t) && try_convert_xray_array(t, sv_is_compact(t), &out))) {
			out = t;
		}
		bput(&res, out.p, out.n);
		bputc(&res, '\n');
	}
	return sv_trim(sv_mk(res.p ? res.p : "", res.n));
}

#endif
