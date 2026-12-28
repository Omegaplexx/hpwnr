#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct Merge {
	Json *const *configs;
	size_t n;
	struct XNotes *notes;
	struct SbMap *out_renames, *dns_renames;
	struct StrList used_out, used_dns, used_sets, leaf_tags, endpoint_tags, conflicts;
	struct JVec leaf, endpoints, dns_servers, dns_rules, route_rules, rule_set;
	int catch_all_said, has_local, has_direct;
};

static int action_key(const char *key) { return in_list(key, "outbound|action|invert|server|strategy"); }

static Json *conditions(const Json *rule)
{
	Json *out = j_obj();
	size_t i;
	for (i = 0; rule && i < rule->len; i++) if (!action_key(rule->k[i])) j_set(out, rule->k[i], j_clone(rule->v[i]));
	return out;
}

static int same_condition(const Json *one, const Json *other)
{
	Json *a = conditions(one), *b = conditions(other); return sb_json_same(a, b);
}

static const char *decision(const Json *rule)
{
	return *j_opt_str(rule, "outbound", "") ? j_opt_str(rule, "outbound", "") : j_opt_str(rule, "action", "");
}

static int reaches_everything(const Json *rule)
{
	Json *condition = conditions(rule), *network;
	int tcp = 0, udp = 0;
	size_t i;
	if (!*j_opt_str(rule, "outbound", "")) return 0;
	if (!condition->len) return 1;
	if (condition->len != 1 || !j_has(condition, "network")) return 0;
	network = xj_arr(rule, "network"); if (!network) return 0;
	for (i = 0; i < network->len; i++) {
		const char *name = j_arr_str(network, i); if (!strcmp(name, "tcp")) tcp = 1; else if (!strcmp(name, "udp")) udp = 1; else return 0;
	}
	return tcp && udp;
}

static int pre_rule(const Json *rule)
{
	const char *action = j_opt_str(rule, "action", "");
	if (!strcmp(action, "sniff") && rule->len == 1) return 1;
	if (!strcmp(action, "hijack-dns") && (j_has(rule, "protocol") || j_has(rule, "port"))) return 1;
	if (!strcmp(action, "resolve") && j_has(rule, "inbound")) return 1;
	return 0;
}

static void rename_string(Json *object, const char *key, const struct SbMap *rename)
{
	Json *value = xj_opt(object, key);
	const char *mapped;
	if (!value || value->t != J_STR || !value->sl) return;
	mapped = sbm_get(rename, value->s); if (mapped && strcmp(mapped, value->s)) j_set(object, key, j_str(mapped));
}

static void rename_array(Json *object, const char *key, const struct SbMap *rename)
{
	Json *array = xj_arr(object, key), *replacement;
	size_t i;
	int changed = 0;
	if (!array) return;
	replacement = j_arr();
	for (i = 0; i < array->len; i++) {
		Json *item = array->v[i];
		if (item->t == J_STR) {
			const char *mapped = sbm_get(rename, item->s);
			if (mapped && strcmp(mapped, item->s)) { j_push(replacement, j_str(mapped)); changed = 1; }
			else j_push(replacement, j_clone(item));
		} else j_push(replacement, j_clone(item));
	}
	if (changed) j_set(object, key, replacement);
}

static void rename_resolver(Json *holder, const struct SbMap *dns)
{
	Json *raw = xj_opt(holder, "domain_resolver");
	if (raw && raw->t == J_STR && raw->sl) {
		const char *mapped = sbm_get(dns, raw->s); if (mapped && strcmp(mapped, raw->s)) j_set(holder, "domain_resolver", j_str(mapped));
	} else if (raw && raw->t == J_OBJ) rename_string(raw, "server", dns);
}

static void rewrite_outbound(Json *outbound, const struct SbMap *out, const struct SbMap *dns)
{
	rename_string(outbound, "tag", out); rename_string(outbound, "detour", out); rename_array(outbound, "outbounds", out);
	rename_string(outbound, "default", out); rename_resolver(outbound, dns);
}

static void rewrite_dns_server(Json *server, const struct SbMap *out, const struct SbMap *dns)
{
	rename_string(server, "tag", dns); rename_string(server, "detour", out); rename_resolver(server, dns);
}

static void rewrite_rule(Json *rule, const struct SbMap *out, const struct SbMap *dns)
{
	rename_string(rule, "server", dns); rename_string(rule, "outbound", out);
}

static char *dns_content(const Json *server)
{
	Json *copy = j_clone(server); j_remove(copy, "tag"); return sb_canonical_json(copy);
}

static void plan_tags(struct Merge *m, size_t index)
{
	Json *config = m->configs[index], *outbounds = xj_arr(config, "outbounds"), *endpoints = xj_arr(config, "endpoints");
	Json *servers = xj_arr(xj_obj(config, "dns"), "servers");
	size_t i;
	for (i = 0; outbounds && i < outbounds->len; i++) {
		Json *outbound = j_arr_obj(outbounds, i);
		const char *old, *type;
		char *tag;
		if (!outbound) continue;
		old = j_opt_str(outbound, "tag", ""); type = j_opt_str(outbound, "type", ""); if (!*old) continue;
		if (!strcmp(type, "selector") || !strcmp(type, "urltest")) { sbm_set(&m->out_renames[index], old, "proxy"); continue; }
		if (!strcmp(type, "direct")) { sbm_set(&m->out_renames[index], old, "direct"); continue; }
		tag = sb_unique_tag(old, &m->used_out); sb_add(&m->used_out, tag); sbm_set(&m->out_renames[index], old, tag);
	}
	for (i = 0; endpoints && i < endpoints->len; i++) {
		Json *endpoint = j_arr_obj(endpoints, i);
		const char *old;
		char *tag;
		if (!endpoint) continue;
		old = j_opt_str(endpoint, "tag", ""); if (!*old) continue;
		tag = sb_unique_tag(old, &m->used_out); sb_add(&m->used_out, tag); sbm_set(&m->out_renames[index], old, tag);
	}
	for (i = 0; servers && i < servers->len; i++) {
		Json *server = j_arr_obj(servers, i);
		const char *old;
		char *tag;
		if (!server) continue;
		old = j_opt_str(server, "tag", "");
		if (!strcmp(old, "local") && !strcmp(j_opt_str(server, "type", ""), "local")) { sbm_set(&m->dns_renames[index], old, "local"); continue; }
		tag = sb_unique_tag(old, &m->used_dns); sb_add(&m->used_dns, tag); sbm_set(&m->dns_renames[index], old, tag);
	}
}

static void copy_outbounds(struct Merge *m, size_t index)
{
	Json *outbounds = xj_arr(m->configs[index], "outbounds");
	size_t i;
	for (i = 0; outbounds && i < outbounds->len; i++) {
		Json *copy = j_clone(j_arr_obj(outbounds, i));
		const char *type;
		if (!copy) continue;
		type = j_opt_str(copy, "type", ""); if (!strcmp(type, "selector") || !strcmp(type, "urltest")) continue;
		rewrite_outbound(copy, &m->out_renames[index], &m->dns_renames[index]);
		if (!strcmp(j_opt_str(copy, "type", ""), "direct") && !strcmp(j_opt_str(copy, "tag", ""), "direct")) {
			if (m->has_direct) continue;
			m->has_direct = 1; VPUSH(&m->leaf, copy); continue;
		}
		sb_add(&m->leaf_tags, j_opt_str(copy, "tag", "")); VPUSH(&m->leaf, copy);
	}
}

static void copy_endpoints(struct Merge *m, size_t index)
{
	Json *endpoints = xj_arr(m->configs[index], "endpoints");
	size_t i;
	for (i = 0; endpoints && i < endpoints->len; i++) {
		Json *copy = j_clone(j_arr_obj(endpoints, i));
		if (!copy) continue;
		rewrite_outbound(copy, &m->out_renames[index], &m->dns_renames[index]);
		VPUSH(&m->endpoints, copy); sb_add(&m->endpoint_tags, j_opt_str(copy, "tag", ""));
	}
}

static void copy_dns(struct Merge *m, size_t index)
{
	Json *dns = xj_obj(m->configs[index], "dns"), *servers = xj_arr(dns, "servers"), *rules = xj_arr(dns, "rules");
	size_t i, k;
	for (i = 0; servers && i < servers->len; i++) {
		Json *server = j_arr_obj(servers, i), *copy;
		char *content;
		const char *detour;
		int duplicate = 0;
		if (!server) continue;
		copy = j_clone(server); rewrite_dns_server(copy, &m->out_renames[index], &m->dns_renames[index]);
		detour = j_opt_str(copy, "detour", ""); if (*detour && strcmp(detour, "direct")) j_set(copy, "detour", j_str("proxy"));
		if (!strcmp(j_opt_str(copy, "type", ""), "local") && !strcmp(j_opt_str(copy, "tag", ""), "local")) {
			if (m->has_local) continue;
			m->has_local = 1;
		}
		content = dns_content(copy);
		for (k = 0; k < m->dns_servers.n; k++) if (!strcmp(dns_content(m->dns_servers.v[k]), content)) {
			sbm_set(&m->dns_renames[index], j_opt_str(server, "tag", ""), j_opt_str(m->dns_servers.v[k], "tag", "")); duplicate = 1; break;
		}
		if (!duplicate) VPUSH(&m->dns_servers, copy);
	}
	for (i = 0; rules && i < rules->len; i++) {
		Json *copy = j_clone(j_arr_obj(rules, i));
		int found = 0;
		if (!copy) continue;
		rewrite_rule(copy, &m->out_renames[index], &m->dns_renames[index]);
		for (k = 0; k < m->dns_rules.n; k++) if (sb_json_same(m->dns_rules.v[k], copy)) { found = 1; break; }
		if (!found) VPUSH(&m->dns_rules, copy);
	}
}

static void copy_route(struct Merge *m, size_t index)
{
	Json *route = xj_obj(m->configs[index], "route"), *rules = xj_arr(route, "rules"), *sets = xj_arr(route, "rule_set");
	size_t i, k;
	for (i = 0; rules && i < rules->len; i++) {
		Json *rule = j_arr_obj(rules, i), *copy, *earlier = NULL;
		if (!rule || (index > 0 && pre_rule(rule))) continue;
		copy = j_clone(rule); rewrite_rule(copy, &m->out_renames[index], &m->dns_renames[index]);
		if (reaches_everything(copy)) {
			if (!m->catch_all_said) {
				m->catch_all_said = 1;
				xn_add(m->notes, "each configuration's rule for everything else was dropped, so that the selected outbound decides where that traffic goes");
			}
			continue;
		}
		for (k = 0; k < m->route_rules.n; k++) if (same_condition(m->route_rules.v[k], copy)) { earlier = m->route_rules.v[k]; break; }
		if (earlier) {
			if (!sb_json_same(earlier, copy)) {
				char *key = sb_canonical_json(conditions(copy));
				if (!sb_has(&m->conflicts, key)) {
					sb_add(&m->conflicts, key);
					xn_addf(m->notes, "two configurations route the same traffic to different places (\"%s\" and \"%s\"); the first one decides and the other was dropped", decision(earlier), decision(copy));
				}
			}
			continue;
		}
		VPUSH(&m->route_rules, copy);
	}
	for (i = 0; sets && i < sets->len; i++) {
		Json *set = j_arr_obj(sets, i), *copy;
		const char *tag, *detour;
		if (!set) continue;
		tag = j_opt_str(set, "tag", ""); if (!*tag || sb_has(&m->used_sets, tag)) continue;
		sb_add(&m->used_sets, tag); copy = j_clone(set); detour = j_opt_str(copy, "download_detour", "");
		if (*detour && strcmp(detour, "direct")) j_set(copy, "download_detour", j_str("proxy"));
		VPUSH(&m->rule_set, copy);
	}
}

static Json *assemble_merged(struct Merge *m)
{
	struct StrList all = {0, 0, 0};
	Json *selector = j_obj(), *urltest = j_obj(), *selector_outs = j_arr(), *auto_outs = j_arr();
	Json *merged = j_obj(), *dns = j_obj(), *route = j_obj(), *resolver = j_obj(), *outbounds = j_arr();
	Json *first = m->configs[0], *first_dns = xj_obj(first, "dns"), *first_inbounds = xj_arr(first, "inbounds");
	size_t i;
	const char *subnet, *final, *mapped;
	for (i = 0; i < m->leaf_tags.n; i++) sl_add(&all, m->leaf_tags.v[i]);
	for (i = 0; i < m->endpoint_tags.n; i++) sl_add(&all, m->endpoint_tags.v[i]);
	if (!m->has_direct) VPUSH(&m->leaf, sb_direct());
	j_set(selector, "type", j_str("selector")); j_set(selector, "tag", j_str("proxy"));
	j_push(selector_outs, j_str("auto"));
	for (i = 0; i < all.n; i++) { j_push(selector_outs, j_str(all.v[i])); j_push(auto_outs, j_str(all.v[i])); }
	j_push(selector_outs, j_str("direct")); j_set(selector, "outbounds", selector_outs); j_set(selector, "default", j_str("auto"));
	j_set(urltest, "type", j_str("urltest")); j_set(urltest, "tag", j_str("auto")); j_set(urltest, "outbounds", auto_outs);
	j_set(urltest, "url", j_str("https://www.gstatic.com/generate_204")); j_set(urltest, "interval", j_str("5m"));
	j_set(merged, "log", j_clone(xj_obj(first, "log")));
	j_set(dns, "servers", sb_obj_array(&m->dns_servers)); if (m->dns_rules.n) j_set(dns, "rules", sb_obj_array(&m->dns_rules));
	subnet = j_opt_str(first_dns, "client_subnet", ""); if (*subnet) j_set(dns, "client_subnet", j_str(subnet));
	final = j_opt_str(first_dns, "final", "");
	if (*final) { mapped = sbm_get(&m->dns_renames[0], final); j_set(dns, "final", j_str(mapped ? mapped : final)); }
	j_set(merged, "dns", dns);
	if (first_inbounds && first_inbounds->len) j_set(merged, "inbounds", j_clone(first_inbounds));
	else {
		Json *inbounds = j_arr(), *mixed = j_obj();
		j_set(mixed, "type", j_str("mixed")); j_set(mixed, "tag", j_str("mixed-in")); j_set(mixed, "listen", j_str("127.0.0.1"));
		j_set(mixed, "listen_port", j_int(2080)); j_push(inbounds, mixed); j_set(merged, "inbounds", inbounds);
	}
	j_push(outbounds, selector); j_push(outbounds, urltest);
	for (i = 0; i < m->leaf.n; i++) j_push(outbounds, m->leaf.v[i]);
	j_set(merged, "outbounds", outbounds); if (m->endpoints.n) j_set(merged, "endpoints", sb_obj_array(&m->endpoints));
	if (m->route_rules.n) j_set(route, "rules", sb_obj_array(&m->route_rules));
	if (m->rule_set.n) j_set(route, "rule_set", sb_obj_array(&m->rule_set));
	j_set(route, "auto_detect_interface", j_bool(1)); j_set(route, "final", j_str("proxy"));
	j_set(resolver, "server", j_str("local")); j_set(route, "default_domain_resolver", resolver); j_set(merged, "route", route);
	j_set(merged, "experimental", j_clone(xj_obj(first, "experimental")));
	sb_drop_empty_direct_detours(merged);
	return merged;
}

Json *sb_merge_ex(Json *const *configs, size_t n, struct XNotes *notes)
{
	struct Merge m;
	size_t i;
	if (!n) return NULL;
	if (n == 1) return j_clone(configs[0]);
	memset(&m, 0, sizeof m); m.configs = configs; m.n = n; m.notes = notes;
	m.out_renames = xmalloc(n * sizeof *m.out_renames); m.dns_renames = xmalloc(n * sizeof *m.dns_renames);
	memset(m.out_renames, 0, n * sizeof *m.out_renames); memset(m.dns_renames, 0, n * sizeof *m.dns_renames);
	sl_add(&m.used_out, "proxy"); sl_add(&m.used_out, "auto"); sl_add(&m.used_out, "direct"); sl_add(&m.used_out, "mixed-in");
	sl_add(&m.used_dns, "local");
	for (i = 0; i < n; i++) plan_tags(&m, i);
	for (i = 0; i < n; i++) { copy_outbounds(&m, i); copy_endpoints(&m, i); copy_dns(&m, i); copy_route(&m, i); }
	if (!m.leaf_tags.n && !m.endpoint_tags.n) return NULL;
	return assemble_merged(&m);
}

#endif
