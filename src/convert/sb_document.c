#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct Origin { Json *json; char *place; };
struct Fragments { char **tag; Json **settings; size_t n, cap; };

struct Conversion {
	const Json *xray, *outs, *routing;
	struct XNotes notes;
	struct JVec inbounds, xray_proxies, proxy_outs, aux_outs, endpoints, balancer_outs, sb_outbounds, endpoints_dedup;
	struct StrList resolve_inbounds, proxy_tags, special_drop, rule_sets;
	struct SbMap rename, special_remap, balancer_map;
	struct UniqueNames names;
	struct Origin *origins;
	size_t norigins, corigins;
	struct Fragments fragments;
	struct SbRules rules;
	Json *selector, *route;
	char *remarks, *selector_tag, *primary_balancer, *final_tag, *rules_detour, *dns_detour;
	struct XProbe probe;
	int any_sniff;
};

static Json *array(const struct JVec *items) { return sb_obj_array(items); }

static const char *origin_of(struct Conversion *c, const Json *json)
{
	size_t i;
	for (i = 0; i < c->norigins; i++) if (c->origins[i].json == json) return c->origins[i].place;
	return NULL;
}

static void remember_origin(struct Conversion *c, Json *json, const char *place)
{
	if (c->norigins == c->corigins) {
		c->corigins = c->corigins ? c->corigins * 2 : 16;
		c->origins = xrealloc(c->origins, c->corigins * sizeof *c->origins);
	}
	c->origins[c->norigins++] = (struct Origin){json, xdup(place)};
}

static void remember_fragment(struct Conversion *c, const char *tag, Json *settings)
{
	if (c->fragments.n == c->fragments.cap) {
		c->fragments.cap = c->fragments.cap ? c->fragments.cap * 2 : 4;
		c->fragments.tag = xrealloc(c->fragments.tag, c->fragments.cap * sizeof *c->fragments.tag);
		c->fragments.settings = xrealloc(c->fragments.settings, c->fragments.cap * sizeof *c->fragments.settings);
	}
	c->fragments.tag[c->fragments.n] = xdup(tag); c->fragments.settings[c->fragments.n] = settings; c->fragments.n++;
}

static Json *fragment_of(struct Conversion *c, const char *tag)
{
	size_t i;
	for (i = 0; i < c->fragments.n; i++) if (!strcmp(c->fragments.tag[i], tag)) return c->fragments.settings[i];
	return NULL;
}

static int supported_proxy(const Json *outbound)
{
	struct JVec expanded;
	size_t i;
	if (!in_list(xj_protocol(outbound), XS_PROTOCOLS_PROXY)) return 0;
	expanded = xj_expand_endpoints(outbound);
	for (i = 0; i < expanded.n; i++) if (!sb_unsupported_reason(expanded.v[i])) return 1;
	return 0;
}

static void read_inbounds(struct Conversion *c)
{
	Json *inbounds = xj_arr(c->xray, "inbounds");
	struct StrList used = {0, 0, 0};
	size_t i, k;
	for (i = 0; inbounds && i < inbounds->len; i++) {
		Json *source = j_arr_obj(inbounds, i);
		struct SbInbound converted;
		char *base, *tag;
		if (!source) continue;
		converted = sb_build_inbound(source);
		for (k = 0; k < converted.notes.n; k++) xn_addf(&c->notes, "inbounds[%zu]: %s", i, converted.notes.v[k]);
		if (!converted.inbound) {
			if (converted.refusal) xn_addf(&c->notes, "inbounds[%zu]: %s", i, converted.refusal);
			continue;
		}
		base = xj_str(converted.inbound, "tag"); if (!*base) base = xj_str(converted.inbound, "type");
		if (!*base) base = xdup("in");
		tag = sb_unique_tag(base, &used); j_set(converted.inbound, "tag", j_str(tag)); sb_add(&used, tag);
		VPUSH(&c->inbounds, converted.inbound);
		if (converted.sniff_resolves) sb_add(&c->resolve_inbounds, tag);
		if (converted.sniff_enabled) c->any_sniff = 1;
	}
}

static void plan_names(struct Conversion *c)
{
	size_t i;
	for (i = 0; c->outs && i < c->outs->len; i++) {
		Json *outbound = j_arr_obj(c->outs, i);
		if (outbound && supported_proxy(outbound)) VPUSH(&c->xray_proxies, outbound);
	}
	if (!*c->remarks) return;
	if (xj_proxy_count(c->outs) == 1 && c->xray_proxies.n == 1) {
		sbm_set(&c->rename, sb_trimmed(j_opt_str(c->xray_proxies.v[0], "tag", "")), c->remarks);
	} else if (c->xray_proxies.n) {
		for (i = 0; i < c->xray_proxies.n; i++) {
			char *old = sb_trimmed(j_opt_str(c->xray_proxies.v[i], "tag", ""));
			sbm_set(&c->rename, old, *old ? fmt("%s #%s", c->remarks, old) : c->remarks);
		}
	}
}

static char *unnamed(struct Conversion *c, const char *proto, const Json *converted)
{
	const char *mapped = sbm_get(&c->rename, "");
	Json *peer = xj_arr(converted, "peers");
	if (mapped) return xdup(mapped);
	peer = peer && peer->len ? j_arr_obj(peer, 0) : NULL;
	return peer ? xj_address_name(proto, j_opt_str(peer, "address", ""), j_opt_int(peer, "port", 0)) :
		xj_address_name(proto, j_opt_str(converted, "server", ""), j_opt_int(converted, "server_port", 0));
}

static void string_list_remove(struct StrList *list, const char *text)
{
	size_t i;
	for (i = 0; i < list->n;) {
		if (!strcmp(list->v[i], text)) { memmove(list->v + i, list->v + i + 1, (list->n - i - 1) * sizeof *list->v); list->n--; }
		else i++;
	}
}

static void convert_outbounds(struct Conversion *c)
{
	char **claimed = xmalloc((c->outs ? c->outs->len : 1) * sizeof *claimed);
	size_t i, k;
	memset(claimed, 0, (c->outs ? c->outs->len : 1) * sizeof *claimed);
	for (i = 0; c->outs && i < c->outs->len; i++) {
		Json *outbound = j_arr_obj(c->outs, i);
		const char *tag;
		const char *mapped;
		if (!outbound) continue;
		tag = j_opt_str(outbound, "tag", "");
		if (*tag && in_list(xj_protocol(outbound), XS_PROTOCOLS_PROXY)) {
			mapped = sbm_get(&c->rename, tag); claimed[i] = un_take(&c->names, mapped ? mapped : tag);
		}
	}
	for (i = 0; c->outs && i < c->outs->len; i++) {
		Json *outbound = j_arr_obj(c->outs, i);
		const char *otag, *proto, *own;
		struct JVec expanded;
		char **reasons;
		struct StrList member_tags = {0, 0, 0};
		int all_bad = 1;
		if (!outbound) continue;
		otag = j_opt_str(outbound, "tag", ""); proto = xj_protocol(outbound);
		if (!strcmp(proto, "freedom")) {
			Json *fragment = xj_obj(xj_obj(outbound, "settings"), "fragment"); if (fragment) remember_fragment(c, otag, fragment);
		}
		if (!strcmp(proto, "blackhole")) {
			char *note;
			sbm_set(&c->special_remap, otag, "reject"); note = sb_blackhole_note(outbound, i); if (note) xn_add(&c->notes, note); continue;
		}
		if (!strcmp(proto, "dns")) {
			char *note = xj_dns_outbound_note(outbound);
			sbm_set(&c->special_remap, otag, "hijack-dns"); if (note) xn_addf(&c->notes, "outbounds[%zu] (dns): %s", i, note); continue;
		}
		if (!strcmp(proto, "loopback")) { sb_add_unique(&c->special_drop, otag); continue; }
		expanded = xj_expand_endpoints(outbound);
		{ char *ignored = xj_ignored_server_list_note(outbound); if (ignored)
			xn_addf(&c->notes, "outbounds[%zu] (%s): %s", i, *proto ? proto : "no protocol", ignored); }
		reasons = xmalloc((expanded.n ? expanded.n : 1) * sizeof *reasons);
		for (k = 0; k < expanded.n; k++) { reasons[k] = sb_unsupported_reason(expanded.v[k]); if (!reasons[k]) all_bad = 0; }
		if (expanded.n && all_bad) {
			sb_add_unique(&c->special_drop, otag);
			xn_addf(&c->notes, "skipped: outbounds[%zu] (%s): %s", i, *proto ? proto : "no protocol", reasons[0]); continue;
		}
		own = claimed[i];
		for (k = 0; k < expanded.n; k++) {
			struct SbOutbound converted;
			Json *node;
			char *new_tag, *place;
			size_t z;
			if (reasons[k]) { xn_addf(&c->notes, "skipped: outbounds[%zu] (%s): %s", i, proto, reasons[k]); continue; }
			converted = sb_build_outbound(expanded.v[k], "local");
			for (z = 0; z < converted.notes.n; z++)
				xn_addf(&c->notes, "%soutbounds[%zu] (%s): %s", !converted.outbound && z + 1 == converted.notes.n ? "skipped: " : "", i, proto, converted.notes.v[z]);
			if (!converted.outbound) continue;
			node = converted.outbound; place = fmt("outbounds[%zu] (%s)", i, proto); remember_origin(c, node, place);
			if (!strcmp(converted.kind, "aux")) {
				const char *tag = j_opt_str(node, "tag", ""), *mapped = sbm_get(&c->rename, tag);
				j_set(node, "tag", j_str(mapped ? mapped : tag)); VPUSH(&c->aux_outs, node); continue;
			}
			if (!own) new_tag = un_take(&c->names, unnamed(c, proto, node));
			else if (expanded.n == 1) new_tag = xdup(own);
			else new_tag = un_take(&c->names, fmt("%s %s:%d", own, j_opt_str(node, "server", ""), j_opt_int(node, "server_port", 0)));
			j_set(node, "tag", j_str(new_tag));
			VPUSH(!strcmp(converted.kind, "wireguard") ? &c->endpoints : &c->proxy_outs, node);
			sb_add(&member_tags, new_tag);
		}
		if (own && member_tags.n > 1) {
			Json *group = j_obj(); j_set(group, "type", j_str("urltest")); j_set(group, "tag", j_str(own));
			j_set(group, "outbounds", sb_str_array(&member_tags)); VPUSH(&c->proxy_outs, group); sb_add(&c->proxy_tags, own);
		} else for (k = 0; k < member_tags.n; k++) sb_add(&c->proxy_tags, member_tags.v[k]);
	}
}

static void ensure_direct(struct Conversion *c)
{
	size_t i;
	for (i = 0; i < c->aux_outs.n; i++)
		if (!strcmp(j_opt_str(c->aux_outs.v[i], "type", ""), "direct") && !strcmp(j_opt_str(c->aux_outs.v[i], "tag", ""), "direct")) return;
	VPUSH(&c->aux_outs, sb_direct());
}

static Json *by_tag(struct Conversion *c, const char *tag)
{
	size_t i;
	for (i = 0; i < c->proxy_outs.n; i++) if (!strcmp(j_opt_str(c->proxy_outs.v[i], "tag", ""), tag)) return c->proxy_outs.v[i];
	for (i = 0; i < c->endpoints.n; i++) if (!strcmp(j_opt_str(c->endpoints.v[i], "tag", ""), tag)) return c->endpoints.v[i];
	for (i = 0; i < c->aux_outs.n; i++) if (!strcmp(j_opt_str(c->aux_outs.v[i], "tag", ""), tag)) return c->aux_outs.v[i];
	return NULL;
}

static int contains_json(const struct JVec *items, const Json *needle)
{
	size_t i;
	for (i = 0; items && i < items->n; i++) if (items->v[i] == needle) return 1;
	return 0;
}

static void remove_node(struct Conversion *c, Json *node)
{
	size_t i;
	struct JVec *lists[] = {&c->proxy_outs, &c->endpoints, &c->aux_outs};
	size_t k;
	for (k = 0; k < 3; k++) for (i = 0; i < lists[k]->n; i++) if (lists[k]->v[i] == node) {
		sb_jv_remove(lists[k], i); string_list_remove(&c->proxy_tags, j_opt_str(node, "tag", "")); return;
	}
}

static int leads_back(struct Conversion *c, Json *start)
{
	struct JVec seen = {0, 0, 0};
	Json *current = start;
	for (;;) {
		const char *detour = j_opt_str(current, "detour", ""), *mapped;
		Json *next;
		if (!*detour) return 0;
		mapped = sbm_get(&c->rename, detour); next = by_tag(c, mapped ? mapped : detour);
		if (!next) return 0;
		if (next == start) return 1;
		if (contains_json(&seen, next)) return 0;
		VPUSH(&seen, next); current = next;
	}
}

static void resolve_chains(struct Conversion *c)
{
	struct StrList written = {0, 0, 0};
	size_t i;
	for (i = 0; i < c->proxy_outs.n + c->endpoints.n + c->aux_outs.n; i++) {
		Json *node = i < c->proxy_outs.n ? c->proxy_outs.v[i] : i < c->proxy_outs.n + c->endpoints.n ?
			c->endpoints.v[i - c->proxy_outs.n] : c->aux_outs.v[i - c->proxy_outs.n - c->endpoints.n];
		sb_add_unique(&written, j_opt_str(node, "tag", ""));
	}
	for (;;) {
		struct JVec fallen = {0, 0, 0}, circling = {0, 0, 0};
		for (i = 0; i < c->proxy_outs.n + c->endpoints.n + c->aux_outs.n; i++) {
			Json *node = i < c->proxy_outs.n ? c->proxy_outs.v[i] : i < c->proxy_outs.n + c->endpoints.n ?
				c->endpoints.v[i - c->proxy_outs.n] : c->aux_outs.v[i - c->proxy_outs.n - c->endpoints.n];
			const char *detour = j_opt_str(node, "detour", ""), *mapped;
			if (*detour) { mapped = sbm_get(&c->rename, detour); if (!by_tag(c, mapped ? mapped : detour)) VPUSH(&fallen, node); }
		}
		if (!fallen.n) for (i = 0; i < c->proxy_outs.n + c->endpoints.n + c->aux_outs.n; i++) {
			Json *node = i < c->proxy_outs.n ? c->proxy_outs.v[i] : i < c->proxy_outs.n + c->endpoints.n ?
				c->endpoints.v[i - c->proxy_outs.n] : c->aux_outs.v[i - c->proxy_outs.n - c->endpoints.n];
			if (leads_back(c, node)) VPUSH(&circling, node);
		}
		if (!fallen.n && !circling.n) break;
		for (i = 0; i < circling.n; i++) {
			Json *node = circling.v[i];
			const char *place = origin_of(c, node), *detour = j_opt_str(node, "detour", "");
			xn_addf(&c->notes, "skipped: %s: dials through \"%s\", which leads back to it in a circle",
				place ? place : fmt("\"%s\"", j_opt_str(node, "tag", "")), detour);
		}
		for (i = 0; i < fallen.n; i++) {
			Json *node = fallen.v[i];
			const char *place = origin_of(c, node), *detour = j_opt_str(node, "detour", ""), *mapped = sbm_get(&c->rename, detour);
			const char *target = mapped ? mapped : detour;
			xn_addf(&c->notes, "skipped: %s: dials through \"%s\", which %s", place ? place : fmt("\"%s\"", j_opt_str(node, "tag", "")),
				detour, sb_has(&written, target) ? "was left out itself" : "produced no outbound here");
		}
		for (i = 0; i < circling.n; i++) remove_node(c, circling.v[i]);
		for (i = 0; i < fallen.n; i++) remove_node(c, fallen.v[i]);
	}
	{
		struct SbMap aliases = {0};
		struct JVec directs = {0, 0, 0};
		for (i = 0; i < c->aux_outs.n; i++) {
			Json *node = c->aux_outs.v[i];
			if (!strcmp(j_opt_str(node, "type", ""), "direct") && *j_opt_str(node, "detour", "")) {
				VPUSH(&directs, node); sbm_set(&aliases, j_opt_str(node, "tag", ""), j_opt_str(node, "detour", ""));
			}
		}
		for (i = 0; i < directs.n; i++) {
			Json *node = directs.v[i];
			const char *tag = j_opt_str(node, "tag", ""), *place = origin_of(c, node);
			char *target = xdup(tag);
			struct StrList seen = {0, 0, 0};
			while (sb_add_unique(&seen, target), sb_has(&seen, target)) {
				const char *alias = sbm_get(&aliases, target), *mapped;
				if (!alias) break;
				mapped = sbm_get(&c->rename, alias); target = xdup(mapped ? mapped : alias);
				if (sb_has(&seen, target)) break;
			}
			sbm_set(&c->rename, tag, target);
			xn_addf(&c->notes, "%s: dials through \"%s\", and a sing-box direct outbound dials through nothing, so \"%s\" takes what goes to it%s",
				place ? place : fmt("\"%s\"", tag), sbm_get(&aliases, tag), target, j_has(node, "domain_resolver") ? ", without the freedom's domainStrategy" : "");
			remove_node(c, node);
		}
	}
	for (i = 0; i < c->proxy_outs.n + c->endpoints.n + c->aux_outs.n; i++) {
		Json *node = i < c->proxy_outs.n ? c->proxy_outs.v[i] : i < c->proxy_outs.n + c->endpoints.n ?
			c->endpoints.v[i - c->proxy_outs.n] : c->aux_outs.v[i - c->proxy_outs.n - c->endpoints.n];
		const char *detour = j_opt_str(node, "detour", ""), *mapped;
		Json *fragment;
		int applied = 0;
		if (!*detour) continue;
		fragment = fragment_of(c, detour);
		if (fragment && !sb_sends_over_udp(node) && contains_json(&c->proxy_outs, node)) {
			const char *place = origin_of(c, node);
			char *through = fmt("%s: dials through freedom \"%s\"", place ? place : fmt("\"%s\"", j_opt_str(node, "tag", "")), detour);
			sb_apply_tls_fragment(node, fragment, &applied);
			if (applied) xn_addf(&c->notes, "%s with its fragment: %s", through, sb_tls_fragment_note());
			else xn_addf(&c->notes, "%s without its fragment, which sing-box does only to the Client Hello - the first packet - of its own TLS naming a server, not REALITY's", through);
		}
		mapped = sbm_get(&c->rename, detour); j_set(node, "detour", j_str(mapped ? mapped : detour));
	}
}

static int compare_strings(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static void build_balancers(struct Conversion *c)
{
	Json *balancers = xj_arr(c->routing, "balancers");
	size_t i, k, z;
	for (i = 0; balancers && i < balancers->len; i++) {
		Json *balancer = j_arr_obj(balancers, i), *group;
		const char *tag, *fallback;
		struct StrList prefixes = {0, 0, 0}, matched = {0, 0, 0}, members = {0, 0, 0};
		char *at, *strategy;
		if (!balancer) continue;
		tag = j_opt_str(balancer, "tag", ""); if (!*tag) continue;
		at = fmt("routing.balancers[%zu] (%s): the balancer", i, tag);
		for (k = 0; xj_arr(balancer, "selector") && k < xj_arr(balancer, "selector")->len; k++) {
			Json *v = xj_arr(balancer, "selector")->v[k]; if (v->t == J_STR) sl_add(&prefixes, v->s);
		}
		for (k = 0; k < c->xray_proxies.n; k++) {
			const char *old = j_opt_str(c->xray_proxies.v[k], "tag", "");
			int match = 0;
			if (!*old) continue;
			for (z = 0; z < prefixes.n; z++) if (!strncmp(old, prefixes.v[z], strlen(prefixes.v[z]))) match = 1;
			if (match) sl_add(&matched, old);
		}
		qsort(matched.v, matched.n, sizeof *matched.v, compare_strings);
		for (k = 0; k < matched.n; k++) {
			const char *mapped = sbm_get(&c->rename, matched.v[k]), *name = mapped ? mapped : matched.v[k];
			if (sb_has(&c->proxy_tags, name)) sl_add(&members, name);
		}
		if (!members.n) {
			xn_addf(&c->notes, "%s selects no outbound written here by its prefixes [%s], so it was dropped", at, sl_join(&prefixes, ", "));
			sb_add_unique(&c->special_drop, tag); continue;
		}
		fallback = j_opt_str(balancer, "fallbackTag", "");
		if (*fallback) xn_addf(&c->notes, "%s names \"%s\" as its fallback, which a sing-box urltest group has no field for, so the fallback was dropped", at, fallback);
		strategy = xj_balancer_note(balancer, "sing-box", "urltest"); if (strategy) xn_addf(&c->notes, "%s %s", at, strategy);
		group = j_obj(); j_set(group, "type", j_str("urltest")); j_set(group, "tag", j_str(tag));
		j_set(group, "outbounds", sb_str_array(&members));
		if (*c->probe.url) j_set(group, "url", j_str(c->probe.url));
		if (c->probe.has_interval) j_set(group, "interval", j_str(fmt("%ds", c->probe.interval)));
		VPUSH(&c->balancer_outs, group); sbm_set(&c->balancer_map, tag, tag);
		if (!c->primary_balancer) c->primary_balancer = xdup(tag);
	}
}

static void build_selector(struct Conversion *c)
{
	struct StrList existing = {0, 0, 0};
	size_t i;
	for (i = 0; i < c->proxy_tags.n; i++) sb_add_unique(&existing, c->proxy_tags.v[i]);
	for (i = 0; i < c->balancer_outs.n; i++) sb_add_unique(&existing, j_opt_str(c->balancer_outs.v[i], "tag", ""));
	for (i = 0; i < c->aux_outs.n; i++) sb_add_unique(&existing, j_opt_str(c->aux_outs.v[i], "tag", ""));
	while (sb_has(&existing, c->selector_tag)) c->selector_tag = fmt("%s \xE2\x8A\x99", c->selector_tag);
	if (c->proxy_tags.n && (c->proxy_tags.n > 1 || c->balancer_outs.n)) {
		Json *selector = j_obj(), *members = j_arr();
		for (i = 0; i < c->balancer_outs.n; i++) j_push(members, j_str(j_opt_str(c->balancer_outs.v[i], "tag", "")));
		for (i = 0; i < c->proxy_tags.n; i++) j_push(members, j_str(c->proxy_tags.v[i]));
		j_set(selector, "type", j_str("selector")); j_set(selector, "tag", j_str(c->selector_tag));
		j_set(selector, "outbounds", members);
		j_set(selector, "default", j_str(c->balancer_outs.n ? j_opt_str(c->balancer_outs.v[0], "tag", "") : c->proxy_tags.v[0]));
		c->selector = selector;
	}
}

static struct JVec dedupe_tags(const struct JVec *items, struct StrList *used)
{
	struct JVec out = {0, 0, 0};
	size_t i;
	for (i = 0; items && i < items->n; i++) {
		const char *tag = j_opt_str(items->v[i], "tag", "");
		if (!*tag || sb_has(used, tag)) continue;
		sb_add(used, tag); VPUSH(&out, items->v[i]);
	}
	return out;
}

static void assemble_outbounds(struct Conversion *c)
{
	struct StrList used = {0, 0, 0};
	size_t i;
	if (c->selector) VPUSH(&c->sb_outbounds, c->selector);
	sb_jv_append(&c->sb_outbounds, &c->balancer_outs); sb_jv_append(&c->sb_outbounds, &c->proxy_outs); sb_jv_append(&c->sb_outbounds, &c->aux_outs);
	c->sb_outbounds = dedupe_tags(&c->sb_outbounds, &used); c->endpoints_dedup = dedupe_tags(&c->endpoints, &used);
	if (c->selector) c->final_tag = c->selector_tag;
	else if (c->primary_balancer) c->final_tag = c->primary_balancer;
	else {
		c->final_tag = xdup("direct");
		for (i = 0; i < c->proxy_tags.n; i++) if (*c->proxy_tags.v[i]) { c->final_tag = c->proxy_tags.v[i]; break; }
	}
	c->rules_detour = c->final_tag; c->dns_detour = NULL;
	for (i = 0; i < c->proxy_tags.n; i++) if (*c->proxy_tags.v[i]) { c->dns_detour = c->proxy_tags.v[i]; break; }
}

static Json *action_rule(const char *action)
{
	Json *rule = j_obj(); j_set(rule, "action", j_str(action)); return rule;
}

static void build_route(struct Conversion *c)
{
	struct JVec all = {0, 0, 0};
	int *origins = NULL;
	size_t norig = 0, corig = 0, i;
	struct StrList seen = {0, 0, 0};
	int sniffs;
	c->rules = sb_build_route_rules(c->routing, &c->balancer_map, &c->special_remap, &c->special_drop, &c->rule_sets, &c->notes);
	for (i = 0; i < c->rules.rules.n; i++) {
		const char *target = j_opt_str(c->rules.rules.v[i], "outbound", ""), *mapped;
		if (*target && (mapped = sbm_get(&c->rename, target)) != NULL) j_set(c->rules.rules.v[i], "outbound", j_str(mapped));
	}
	sniffs = c->any_sniff || !xj_arr(c->xray, "inbounds") || !xj_arr(c->xray, "inbounds")->len;
	if (sniffs) VPUSH(&all, action_rule("sniff"));
	else xn_add(&c->notes, "no inbound written into the document asks to sniff, so the document does not either; rules that name domains match only what a name is known for");
	{
		Json *dns = action_rule("hijack-dns"), *port = action_rule("hijack-dns"), *ports = j_arr();
		j_set(dns, "protocol", j_str("dns")); j_push(ports, j_int(53)); j_set(port, "port", ports); VPUSH(&all, dns); VPUSH(&all, port);
	}
	if (c->resolve_inbounds.n) {
		Json *resolve = action_rule("resolve"); j_set(resolve, "inbound", sb_str_array(&c->resolve_inbounds)); VPUSH(&all, resolve);
	} else if (xj_routing_resolves(j_opt_str(c->routing, "domainStrategy", ""))) {
		size_t at = c->rules.rules.n;
		for (i = 0; i < c->rules.rules.n; i++) if (sb_matches_address(c->rules.rules.v[i])) { at = i; break; }
		if (at < c->rules.rules.n) {
			Json *resolve = action_rule("resolve");
			if (c->rules.rules.n == c->rules.rules.cap) {
				c->rules.rules.cap = c->rules.rules.cap ? c->rules.rules.cap * 2 : 8;
				c->rules.rules.v = xrealloc(c->rules.rules.v, c->rules.rules.cap * sizeof *c->rules.rules.v);
				c->rules.origin = xrealloc(c->rules.origin, c->rules.rules.cap * sizeof *c->rules.origin);
			}
			memmove(c->rules.rules.v + at + 1, c->rules.rules.v + at, (c->rules.rules.n - at) * sizeof *c->rules.rules.v);
			memmove(c->rules.origin + at + 1, c->rules.origin + at, (c->rules.rules.n - at) * sizeof *c->rules.origin);
			c->rules.rules.v[at] = resolve; c->rules.origin[at] = -1; c->rules.rules.n++; c->rules.n++;
		}
	}
	corig = all.n + c->rules.rules.n; origins = xmalloc((corig ? corig : 1) * sizeof *origins);
	for (i = 0; i < all.n; i++) origins[norig++] = -1;
	for (i = 0; i < c->rules.rules.n; i++) { VPUSH(&all, c->rules.rules.v[i]); origins[norig++] = c->rules.origin[i]; }
	{
		Json *rules = j_arr();
		struct JVec kept = {0, 0, 0};
		int *kept_origins = xmalloc((all.n ? all.n : 1) * sizeof *kept_origins);
		size_t nkept = 0;
		for (i = 0; i < all.n; i++) {
			char *canonical = sb_canonical_json(all.v[i]);
			if (sb_has(&seen, canonical)) continue;
			sb_add(&seen, canonical); VPUSH(&kept, all.v[i]); kept_origins[nkept++] = origins[i];
		}
		c->route = j_obj();
		for (i = 0; i < kept.n; i++) {
			j_push(rules, kept.v[i]);
			if (kept_origins[i] >= 0) remember_origin(c, kept.v[i], fmt("routing.rules[%d]", kept_origins[i]));
		}
		j_set(c->route, "rules", rules);
	}
	j_set(c->route, "auto_detect_interface", j_bool(1)); j_set(c->route, "final", j_str(c->final_tag));
	{
		Json *resolver = j_obj();
		char *name = xj_domain_strategy_name(j_opt_str(c->routing, "domainStrategy", ""));
		const char *strategy = NULL;
		j_set(resolver, "server", j_str("local"));
		if (xj_routing_resolves(name)) strategy = xj_domain_strategy(name);
		else if (xj_obj(c->xray, "dns")) strategy = sb_query_strategy(j_opt_str(xj_obj(c->xray, "dns"), "queryStrategy", ""));
		if (strategy && *strategy) j_set(resolver, "strategy", j_str(strategy));
		j_set(c->route, "default_domain_resolver", resolver);
	}
}

static Json *build_dns_sets(struct Conversion *c)
{
	const Json *fake = xj_opt(c->xray, "fakedns"), *dns = xj_obj(c->xray, "dns");
	Json *out;
	if (!fake) fake = xj_opt(dns, "fakedns");
	out = sb_build_dns(dns, fake, c->dns_detour, &c->rule_sets, &c->notes);
	if (c->rule_sets.n) {
		Json *sets = j_arr();
		size_t i;
		qsort(c->rule_sets.v, c->rule_sets.n, sizeof *c->rule_sets.v, compare_strings);
		for (i = 0; i < c->rule_sets.n; i++) {
			const char *tag = c->rule_sets.v[i], *base;
			Json *set = j_obj();
			if (strncmp(tag, "geosite-", 8) && strncmp(tag, "geoip-", 6)) continue;
			base = !strncmp(tag, "geosite-", 8) ? "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/%s.srs" :
				"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/%s.srs";
			j_set(set, "type", j_str("remote")); j_set(set, "tag", j_str(tag)); j_set(set, "format", j_str("binary"));
			j_set(set, "url", j_str(fmt(base, tag))); j_set(set, "download_detour", j_str(c->rules_detour));
			j_set(set, "update_interval", j_str("1d")); j_push(sets, set);
		}
		j_set(c->route, "rule_set", sets);
	}
	return out;
}

static void report_blocks(struct Conversion *c)
{
	if (xj_has(c->xray, "transport"))
		xn_add(&c->notes, "the global transport block was removed from Xray, which refuses a configuration carrying it, so nothing here was taken from it");
	if (xj_has(c->xray, "reverse"))
		xn_add(&c->notes, "reverse builds a tunnel back through this client, which sing-box has no form for, so the reverse block was dropped");
	if (xj_has(c->xray, "policy"))
		xn_add(&c->notes, "policy sets Xray's own timeouts and buffers per user level, which sing-box decides for itself, so the policy block was dropped");
}

static Json *assemble_document(struct Conversion *c, Json *dns)
{
	Json *config = j_obj(), *log = j_obj(), *experimental = j_obj(), *cache = j_obj();
	const char *level = j_opt_str(xj_obj(c->xray, "log"), "loglevel", "warning");
	struct StrList tags = {0, 0, 0};
	Json *rules = j_arr(), *old_rules;
	size_t i;
	report_blocks(c);
	if (strcmp(level, "debug") && strcmp(level, "info") && strcmp(level, "warning") && strcmp(level, "warn") && strcmp(level, "error") && strcmp(level, "none")) level = "warn";
	if (!strcmp(level, "warning")) level = "warn"; else if (!strcmp(level, "none")) level = "fatal";
	j_set(log, "level", j_str(level)); j_set(log, "timestamp", j_bool(1)); j_set(config, "log", log);
	j_set(config, "dns", dns); j_set(config, "inbounds", array(&c->inbounds)); j_set(config, "outbounds", array(&c->sb_outbounds)); j_set(config, "route", c->route);
	for (i = 0; i < c->sb_outbounds.n; i++) sb_add_unique(&tags, j_opt_str(c->sb_outbounds.v[i], "tag", ""));
	for (i = 0; i < c->endpoints_dedup.n; i++) sb_add_unique(&tags, j_opt_str(c->endpoints_dedup.v[i], "tag", ""));
	old_rules = xj_arr(c->route, "rules");
	for (i = 0; old_rules && i < old_rules->len; i++) {
		Json *rule = j_arr_obj(old_rules, i);
		const char *target = j_opt_str(rule, "outbound", ""), *place;
		if (*target && !sb_has(&tags, target)) {
			place = origin_of(c, rule);
			xn_addf(&c->notes, "%s points at \"%s\", which produced no outbound here; the rule was dropped", place ? place : "a routing rule", target);
			continue;
		}
		j_push(rules, rule);
	}
	j_set(c->route, "rules", rules);
	if (*j_opt_str(c->route, "final", "") && !sb_has(&tags, j_opt_str(c->route, "final", ""))) j_remove(c->route, "final");
	j_set(cache, "enabled", j_bool(1)); j_set(experimental, "cache_file", cache); j_set(config, "experimental", experimental);
	if (c->endpoints_dedup.n) j_set(config, "endpoints", array(&c->endpoints_dedup));
	sb_drop_empty_direct_detours(config);
	return config;
}

Json *sb_convert_document(const Json *xray, const char *fallback, struct XNotes *notes)
{
	struct Conversion c;
	Json *dns;
	memset(&c, 0, sizeof c);
	c.xray = xray; c.outs = xj_arr(xray, "outbounds"); c.routing = xj_obj(xray, "routing");
	if (!c.routing) c.routing = j_obj();
	c.remarks = xj_config_label(xray); if (!*c.remarks) c.remarks = sb_trimmed(fallback);
	c.selector_tag = xdup(*c.remarks ? c.remarks : "select"); c.probe = xj_probe(xray);
	read_inbounds(&c); plan_names(&c); convert_outbounds(&c);
	if (!c.proxy_outs.n && !c.endpoints.n) goto nothing;
	ensure_direct(&c); resolve_chains(&c);
	if (!c.proxy_outs.n && !c.endpoints.n) goto nothing;
	build_balancers(&c); build_selector(&c); assemble_outbounds(&c); build_route(&c); dns = build_dns_sets(&c);
	{
		Json *config = assemble_document(&c, dns); xn_add_all(notes, &c.notes); return config;
	}
nothing:
	if (!c.notes.n) xn_add(&c.notes, "no proxy outbound in this configuration; there was nothing to convert");
	xn_add_all(notes, &c.notes); return j_obj();
}

static int looks_xray(const Json *document)
{
	Json *outbounds = xj_arr(document, "outbounds");
	size_t i;
	if (!outbounds || !outbounds->len) return 0;
	for (i = 0; i < outbounds->len; i++) {
		Json *outbound = j_arr_obj(outbounds, i); if (outbound && j_has(outbound, "protocol")) return 1;
	}
	return 0;
}

static int looks_singbox(const Json *document)
{
	Json *outbounds, *first;
	if (!j_has(document, "route") || !j_has(document, "outbounds")) return 0;
	outbounds = xj_arr(document, "outbounds"); if (!outbounds || !outbounds->len) return 0;
	first = j_arr_obj(outbounds, 0); if (!first) return 0;
	return in_list(j_opt_str(first, "type", ""),
		"vless|vmess|trojan|shadowsocks|hysteria|hysteria2|tuic|wireguard|anytls|ssh|naive|shadowtls|selector|urltest|direct|block|dns|socks|http");
}

static Json *as_xray_config(Json *node, int *lone)
{
	if (looks_xray(node)) { *lone = 0; return node; }
	if (j_has(node, "outbounds") || (!j_has(node, "settings") && !j_has(node, "server"))) return NULL;
	if (!in_list(xj_protocol(node), XS_PROTOCOLS_PROXY)) return NULL;
	*lone = !j_has(node, "settings");
	{
		Json *config = j_obj(), *outbounds = j_arr(); j_push(outbounds, node); j_set(config, "outbounds", outbounds); return config;
	}
}

static Json *parse_input(const char *input, size_t n)
{
	char *text = sb_trimmed(xdupn(input, n));
	Json *root;
	if (!*text || *text != '{' || cv_json_depth_exceeds(text, XRAY_JSON_MAX_DEPTH)) return NULL;
	root = j_parse(text, strlen(text)); if (!root || root->t != J_OBJ) return NULL;
	xk_canonicalize(root); return xj_with_outbounds(root);
}

int sb_convert_ex(const char *input, size_t n, const char *fallback, struct SbResult *out)
{
	Json *xray, *config;
	int lone = 0;
	memset(out, 0, sizeof *out); out->status = SB_NOT_XRAY;
	xray = parse_input(input, n); if (!xray || looks_singbox(xray)) return out->status;
	config = as_xray_config(xray, &lone); if (!config) return out->status;
	out->config = sb_convert_document(config, fallback, &out->notes);
	if (!out->config->len) { out->config = NULL; out->status = lone ? SB_AS_WRITTEN : SB_UNSUPPORTED; return out->status; }
	out->status = SB_OK; return out->status;
}

int sb_convert_outbounds_ex(const char *input, size_t n, const char *fallback, struct SbOutbounds *out)
{
	Json *xray, *config, *outs;
	char *remarks;
	size_t i, k;
	int lone = 0, single;
	struct JVec supported_indices = {0, 0, 0};
	memset(out, 0, sizeof *out); out->status = SB_NOT_XRAY;
	xray = parse_input(input, n); if (!xray || looks_singbox(xray)) return out->status;
	config = as_xray_config(xray, &lone); if (!config) return out->status;
	remarks = xj_config_label(config); if (!*remarks) remarks = sb_trimmed(fallback);
	outs = xj_arr(config, "outbounds"); if (!outs) { out->status = SB_UNSUPPORTED; return out->status; }
	for (i = 0; i < outs->len; i++) {
		Json *outbound = j_arr_obj(outs, i);
		struct JVec expanded;
		const char *proto;
		int all_bad = 1;
		if (!outbound) continue;
		proto = xj_protocol(outbound);
		if (in_list(proto, XS_PROTOCOLS_AUX)) {
			char *note = !strcmp(proto, "blackhole") ? sb_blackhole_note(outbound, i) : NULL; if (note) xn_add(&out->notes, note); continue;
		}
		expanded = xj_expand_endpoints(outbound);
		for (k = 0; k < expanded.n; k++) if (!sb_unsupported_reason(expanded.v[k])) all_bad = 0;
		if (all_bad && expanded.n) {
			xn_addf(&out->notes, "skipped: outbounds[%zu] (%s): %s", i, *proto ? proto : "no protocol", sb_unsupported_reason(expanded.v[0])); continue;
		}
		VPUSH(&supported_indices, outbound);
	}
	if (!supported_indices.n) {
		if (!out->notes.n) xn_add(&out->notes, "no proxy outbound in this configuration; there was nothing to convert");
		out->status = SB_UNSUPPORTED; return out->status;
	}
	single = xj_proxy_count(outs) == 1;
	for (i = 0; i < supported_indices.n; i++) {
		Json *outbound = supported_indices.v[i];
		struct JVec expanded;
		const char *proto = xj_protocol(outbound), *original = sb_trimmed(j_opt_str(outbound, "tag", ""));
		size_t source_index = 0;
		for (k = 0; k < outs->len; k++) if (outs->v[k] == outbound) { source_index = k; break; }
		expanded = xj_expand_endpoints(outbound);
		{ char *ignored = xj_ignored_server_list_note(outbound); if (ignored)
			xn_addf(&out->notes, "outbounds[%zu] (%s): %s", source_index, *proto ? proto : "no protocol", ignored); }
		for (k = 0; k < expanded.n; k++) {
			char *reason = sb_unsupported_reason(expanded.v[k]);
			struct SbOutbound converted;
			Json *node;
			char *base, *tag;
			size_t z;
			if (reason) { xn_addf(&out->notes, "skipped: outbounds[%zu] (%s): %s", source_index, *proto ? proto : "no protocol", reason); continue; }
			converted = sb_build_outbound(expanded.v[k], NULL);
			for (z = 0; z < converted.notes.n; z++)
				xn_addf(&out->notes, "%soutbounds[%zu] (%s): %s", !converted.outbound && z + 1 == converted.notes.n ? "skipped: " : "", source_index, *proto ? proto : "no protocol", converted.notes.v[z]);
			if (!converted.outbound) continue;
			node = converted.outbound; j_remove(node, "detour");
			base = xj_labelled_name(remarks, original, single); if (!*base) base = xdup(*original ? original : "proxy");
			tag = expanded.n == 1 ? base : fmt("%s %s:%d", base, j_opt_str(node, "server", ""), j_opt_int(node, "server_port", 0));
			j_set(node, "tag", j_str(tag)); VPUSH(&out->outbounds, node);
		}
	}
	out->status = out->outbounds.n ? SB_OK : SB_UNSUPPORTED;
	return out->status;
}

#endif
