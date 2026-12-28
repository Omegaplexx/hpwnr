#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct DomainSplitDns { struct StrList full, suffix, keyword, regex, geosite; };
struct IpSplitDns { struct StrList cidr, geoip, geoip_not; int is_private, not_private; };

static struct DomainSplitDns domains_of(const struct JVec *values)
{
	struct DomainSplitDns out = {0};
	size_t i;
	for (i = 0; values && i < values->n; i++) {
		struct XName name;
		if (values->v[i]->t != J_STR) continue;
		name = xc_name(values->v[i]->s);
		if (name.kind == XN_EXACT) sl_add(&out.full, name.value);
		else if (name.kind == XN_SUFFIX) sl_add(&out.suffix, name.value);
		else if (name.kind == XN_KEYWORD) sl_add(&out.keyword, name.value);
		else if (name.kind == XN_PATTERN) sl_add(&out.regex, name.value);
		else if (name.kind == XN_GEOSITE) sl_add(&out.geosite, name.value);
	}
	return out;
}

static struct IpSplitDns ips_of(const struct StrList *values, struct StrList *dropped)
{
	struct IpSplitDns out = {0};
	size_t i;
	for (i = 0; values && i < values->n; i++) {
		struct XAddress address = xc_address(values->v[i]);
		if (address.kind == XA_CIDR) sl_add(&out.cidr, address.value);
		else if (address.kind == XA_COUNTRY) sl_add(&out.geoip, address.value);
		else if (address.kind == XA_NOT_COUNTRY) sl_add(&out.geoip_not, address.value);
		else if (address.kind == XA_PRIVATE) out.is_private = 1;
		else if (address.kind == XA_NOT_PRIVATE) out.not_private = 1;
		else if (address.kind == XA_EXTERNAL || *sb_trimmed(values->v[i])) sl_add(dropped, values->v[i]);
	}
	return out;
}

static char *country(const char *code, struct StrList *sets)
{
	char *tag = fmt("geoip-%s", sb_lower(code)); sb_add_unique(sets, tag); return tag;
}

static void add_sets(Json *rule, const struct StrList *tags)
{
	struct StrList all = {0, 0, 0};
	Json *old = xj_arr(rule, "rule_set");
	size_t i;
	for (i = 0; old && i < old->len; i++) sl_add(&all, j_arr_str(old, i));
	for (i = 0; tags && i < tags->n; i++) sb_add_unique(&all, tags->v[i]);
	j_set(rule, "rule_set", sb_str_array(&all));
}

static void apply_domain_split(Json *rule, const struct DomainSplitDns *split, struct StrList *sets)
{
	struct StrList tags = {0, 0, 0};
	size_t i;
	if (split->full.n) j_set(rule, "domain", sb_str_array(&split->full));
	if (split->suffix.n) j_set(rule, "domain_suffix", sb_str_array(&split->suffix));
	if (split->keyword.n) j_set(rule, "domain_keyword", sb_str_array(&split->keyword));
	if (split->regex.n) j_set(rule, "domain_regex", sb_str_array(&split->regex));
	for (i = 0; i < split->geosite.n; i++) {
		char *tag = fmt("geosite-%s", sb_lower(split->geosite.v[i])); sb_add_unique(sets, tag); sb_add_unique(&tags, tag);
	}
	if (tags.n) add_sets(rule, &tags);
}

static Json *dns_rule(const Json *object, const char *tag, struct StrList *sets)
{
	struct JVec values = sb_list(xj_opt(object, "domains"));
	struct DomainSplitDns split;
	Json *rule;
	if (!values.n) return NULL;
	rule = j_obj(); j_set(rule, "server", j_str(tag));
	split = domains_of(&values); apply_domain_split(rule, &split, sets);
	return rule;
}

struct AnswerFilter { char *tag, *address; Json *rule; struct StrList countries; };
struct DnsBuilder {
	const Json *xray, *fakedns;
	const char *detour;
	struct StrList *rule_sets;
	struct XNotes *notes;
	Json *out, *servers_arr;
	struct StrList seen, scoped, no_fallback;
	int has_local, has_fakeip, has_fakeip_server, next;
	char *fakeip_tag, *first_tag;
	struct AnswerFilter *filters;
	size_t nfilters, cfilters;
};

static int remote_type(const char *type) { return in_list(type, "https|h3|tls|quic|tcp|udp"); }
static int encrypted_type(const char *type) { return in_list(type, "https|h3|tls|quic|tcp"); }
static Json *servers(struct DnsBuilder *b) { return xj_arr(b->out, "servers"); }
static Json *rules(struct DnsBuilder *b) { return xj_arr(b->out, "rules"); }

static void fake_ranges(struct DnsBuilder *b, char **v4, char **v6)
{
	struct JVec pools = sb_list(b->fakedns);
	size_t i;
	*v4 = xdup("198.18.0.0/15"); *v6 = xdup("fc00::/18");
	for (i = 0; i < pools.n; i++) {
		Json *pool = pools.v[i];
		char *text;
		if (!pool || pool->t != J_OBJ) continue;
		text = xj_str(pool, "ipPool");
		if (xc_fake_ip_pool_bits(text, 0) >= 0) *v4 = text;
		else if (xc_fake_ip_pool_bits(text, 1) >= 0) *v6 = text;
		else xn_add(b->notes, xc_fake_ip_pool_dropped_note(text));
	}
}

static void answer_note(struct DnsBuilder *b, const char *address, const char *why)
{
	xn_addf(b->notes, "dns server \"%s\": the answer filter (expectIPs/unexpectedIPs) was dropped - %s", address, why);
}

static struct AnswerFilter *filter_for(struct DnsBuilder *b, const char *tag)
{
	size_t i;
	for (i = 0; i < b->nfilters; i++) if (!strcmp(b->filters[i].tag, tag)) return &b->filters[i];
	return NULL;
}

static void read_answer_filter(struct DnsBuilder *b, const Json *server, const char *address,
	const char *tag, int narrowed, int first)
{
	struct StrList dropped = {0, 0, 0}, expected = xj_expected_ips(server), unexpected = xj_str_list(server, "unexpectedIPs");
	struct IpSplitDns split = ips_of(&expected, &dropped);
	const char *why = NULL;
	Json *rule;
	if (xj_asks_first_alone(b->xray)) why = xj_first_alone_filter_reason(first);
	else if (xj_bool(server, "finalQuery")) why = XJ_FINAL_QUERY_FILTER_REASON;
	else if (unexpected.n || dropped.n || split.geoip_not.n || split.not_private)
		why = "a negated or unreadable entry, or an unexpectedIPs list, has no sing-box answer filter";
	else if (b->has_fakeip_server) why = "a 1.14 core refuses it beside the query types of the fakeip server's rule";
	else if (narrowed) why = "on a server narrowed to domains it would share one rule with them";
	if (why) { answer_note(b, address, why); return; }
	rule = j_obj();
	if (split.cidr.n) j_set(rule, "ip_cidr", sb_str_array(&split.cidr));
	if (split.is_private) j_set(rule, "ip_is_private", j_bool(1));
	if (!rule->len && !split.geoip.n) return;
	j_set(rule, "server", j_str(tag));
	if (b->nfilters == b->cfilters) {
		b->cfilters = b->cfilters ? b->cfilters * 2 : 4;
		b->filters = xrealloc(b->filters, b->cfilters * sizeof *b->filters);
	}
	b->filters[b->nfilters++] = (struct AnswerFilter){xdup(tag), xdup(address), rule, split.geoip};
}

static void add_servers(struct DnsBuilder *b)
{
	size_t i, k;
	for (i = 0; b->servers_arr && i < b->servers_arr->len; i++) {
		Json *raw = b->servers_arr->v[i], *object, *srv, *rule;
		char *address, *tag;
		struct XDnsAddr parsed;
		const char *type;
		int same_fakeip;
		if (raw->t == J_STR) { address = xdup(raw->s); object = j_obj(); }
		else if (raw->t == J_OBJ) { address = xj_str(raw, "address"); object = raw; }
		else continue;
		parsed = xd_parse(address);
		if (parsed.kind == XD_NONE) { xn_add(b->notes, xd_dropped_reason(address)); continue; }
		type = parsed.kind == XD_FAKEDNS ? "fakeip" : parsed.kind == XD_LOCAL ? "local" : parsed.kind == XD_DHCP ? "dhcp" : parsed.scheme;
		same_fakeip = !strcmp(type, "fakeip") && b->fakeip_tag != NULL;
		srv = j_obj(); j_set(srv, "type", j_str(type));
		tag = same_fakeip ? b->fakeip_tag : xj_str(object, "tag");
		if (!same_fakeip) {
			if (!strcmp(type, "local")) tag = xdup("local");
			if (!*tag) tag = fmt("dns-%d", b->next++);
			while (sb_has(&b->seen, tag)) tag = fmt("%s-%d", tag, b->next++);
			sb_add(&b->seen, tag);
		}
		j_set(srv, "tag", j_str(tag)); if (!i) b->first_tag = tag;
		if (parsed.kind == XD_REMOTE) {
			j_set(srv, "server", j_str(parsed.host));
			if (parsed.has_port) j_set(srv, "server_port", j_int(parsed.port));
			if (*parsed.path) j_set(srv, "path", j_str(fmt("/%s", parsed.path)));
		} else if (parsed.kind == XD_DHCP && *parsed.iface) j_set(srv, "interface", j_str(parsed.iface));
		if (!j_has(srv, "server_port") && xj_truthy(xj_opt(object, "port"))) j_set(srv, "server_port", j_int(xj_int(object, "port")));
		if (*xs_normalize_query_strategy(j_opt_str(object, "queryStrategy", "")))
			xn_add(b->notes, "dns.servers[].queryStrategy asks which address types the queries return, which a sing-box server has no field for; the document-level queryStrategy is carried");
		{
			const char *detour = parsed.direct ? "direct" : b->detour;
			if (encrypted_type(type)) {
				if (detour) j_set(srv, "detour", j_str(detour)); j_set(srv, "domain_resolver", j_str("local"));
			} else if (!strcmp(type, "udp")) { if (detour) j_set(srv, "detour", j_str(detour)); }
			else if (!strcmp(type, "local")) b->has_local = 1;
			else if (!strcmp(type, "fakeip") && !same_fakeip) {
				char *v4, *v6; fake_ranges(b, &v4, &v6);
				j_set(srv, "inet4_range", j_str(v4)); j_set(srv, "inet6_range", j_str(v6));
				b->has_fakeip = 1; b->fakeip_tag = tag;
			}
		}
		if (!same_fakeip) j_push(servers(b), srv);
		if (j_opt_bool(object, "skipFallback", 0)) sb_add_unique(&b->no_fallback, tag);
		rule = dns_rule(object, tag, b->rule_sets);
		if (xj_expected_ips(object).n || xj_str_list(object, "unexpectedIPs").n)
			read_answer_filter(b, object, address, tag, rule != NULL, i == 0);
		if (rule) {
			char *sci = xj_str(object, "clientIp");
			sb_add_unique(&b->scoped, tag);
			if (!strcmp(type, "fakeip") && !j_has(rule, "query_type")) {
				Json *types = j_arr(); j_push(types, j_str("A")); j_push(types, j_str("AAAA")); j_set(rule, "query_type", types);
			}
			if (*sci) {
				char *subnet = xj_client_subnet(sci);
				if (subnet) j_set(rule, "client_subnet", j_str(subnet));
				else xn_add(b->notes, xj_unreadable_client_ip(fmt("dns.servers[%zu].clientIP", i), sci));
			}
			j_push(rules(b), rule);
		} else if (*xj_str(object, "clientIp")) {
			xn_addf(b->notes, "dns.servers[%zu].clientIP: sing-box scopes the client subnet to a DNS rule, and this server has no domains to build one from, so it was dropped", i);
		}
	}
	(void)k;
}

static void place_filters(struct DnsBuilder *b)
{
	struct StrList order = {0, 0, 0}, lead = {0, 0, 0}, placed = {0, 0, 0};
	size_t i, lead_count = 0;
	for (i = 0; servers(b) && i < servers(b)->len; i++) {
		Json *server = j_arr_obj(servers(b), i);
		const char *tag;
		if (!server || !remote_type(j_opt_str(server, "type", ""))) continue;
		tag = j_opt_str(server, "tag", "");
		if (!sb_has(&b->no_fallback, tag) && !sb_has(&b->scoped, tag)) sl_add(&order, tag);
	}
	for (i = 0; i < order.n; i++) {
		if (!filter_for(b, order.v[i])) break;
		sl_add(&lead, order.v[i]); lead_count++;
	}
	for (i = 0; i < lead_count; i++) {
		struct AnswerFilter *f;
		if (lead_count == order.n && i + 1 == lead_count) continue;
		f = filter_for(b, lead.v[i]);
		if (f->countries.n) {
			struct StrList tags = {0, 0, 0}; size_t k;
			for (k = 0; k < f->countries.n; k++) sl_add(&tags, country(f->countries.v[k], b->rule_sets));
			j_set(f->rule, "rule_set", sb_str_array(&tags));
		}
		j_push(rules(b), f->rule); sb_add_unique(&b->scoped, f->tag); sb_add_unique(&placed, f->tag);
	}
	for (i = 0; i < b->nfilters; i++) {
		struct AnswerFilter *f = &b->filters[i];
		if (sb_has(&placed, f->tag)) continue;
		answer_note(b, f->address, sb_has(&lead, f->tag) ? "no server comes after it for sing-box to move on to" :
			"a server Xray asks before it answers every name, so it never decides");
	}
}

static void prepend(Json *array, Json *value)
{
	Json *replacement = j_arr();
	size_t i;
	j_push(replacement, value);
	for (i = 0; array && i < array->len; i++) j_push(replacement, array->v[i]);
	*array = *replacement;
}

static void add_hosts(struct DnsBuilder *b)
{
	Json *hosts = xj_obj(b->xray, "hosts"), *predefined = j_obj();
	size_t pass, i;
	if (hosts && hosts->len) {
		for (pass = 0; pass < 2; pass++) for (i = 0; i < hosts->len; i++) {
			const char *host = hosts->k[i], *name = host;
			Json *value = hosts->v[i];
			struct JVec values;
			struct StrList ips = {0, 0, 0};
			size_t k;
			int is_domain = !strncmp(host, "domain:", 7);
			if ((pass == 0) == is_domain) continue;
			if (!strncmp(host, "full:", 5)) name = host + 5;
			else if (is_domain) name = host + 7;
			else {
				const char *colon = strchr(host, ':');
				char *kind = colon ? xdupn(host, (size_t)(colon - host)) : xdup("");
				if (in_list(kind, "keyword|regexp|geosite|ext")) {
					xn_addf(b->notes, "dns.hosts entry \"%s\" has no hosts form in sing-box and was dropped", host); continue;
				}
			}
			values = sb_list(value);
			for (k = 0; k < values.n; k++) {
				if (values.v[k]->t == J_STR && cv_is_ip_literal(values.v[k]->s)) sl_add(&ips, values.v[k]->s);
			}
			if (ips.n < values.n)
				xn_addf(b->notes, "dns.hosts entry \"%s\" maps to a name rather than an address, which sing-box's hosts server has no form for, so that part was dropped", host);
			if (!ips.n) continue;
			if (!is_domain) { j_set(predefined, name, sb_str_array(&ips)); continue; }
			{
				int own = j_has(predefined, name);
				if (!own) j_set(predefined, name, sb_str_array(&ips));
				xn_addf(b->notes, "dns.hosts entry \"%s\": sing-box's hosts server matches whole names, so \"%s\" %s and the names under it resolve as usual",
					host, name, own ? "keeps its own entry" : "is carried");
			}
		}
		if (predefined->len) {
			Json *server = j_obj(), *rule = j_obj(), *names = j_arr();
			j_set(server, "type", j_str("hosts")); j_set(server, "tag", j_str("hosts")); j_set(server, "predefined", predefined);
			prepend(servers(b), server);
			for (i = 0; i < predefined->len; i++) j_push(names, j_str(predefined->k[i]));
			j_set(rule, "domain", names); j_set(rule, "server", j_str("hosts")); prepend(rules(b), rule);
		}
	}
	if (!b->has_local) {
		Json *local = j_obj(); j_set(local, "type", j_str("local")); j_set(local, "tag", j_str("local")); j_push(servers(b), local);
	}
	if (b->has_fakeip && b->fakeip_tag) {
		int found = 0;
		for (i = 0; rules(b) && i < rules(b)->len; i++)
			if (!strcmp(j_opt_str(j_arr_obj(rules(b), i), "server", ""), b->fakeip_tag)) { found = 1; break; }
		if (!found) {
			Json *rule = j_obj(), *types = j_arr(); j_push(types, j_str("A")); j_push(types, j_str("AAAA"));
			j_set(rule, "query_type", types); j_set(rule, "server", j_str(b->fakeip_tag)); j_push(rules(b), rule);
		}
	}
}

static int final_rank(struct DnsBuilder *b, const Json *server)
{
	const char *tag = j_opt_str(server, "tag", "");
	int rank = sb_has(&b->no_fallback, tag) ? 4 : 0;
	if (b->detour && strcmp(j_opt_str(server, "detour", ""), b->detour)) rank += 2;
	if (sb_has(&b->scoped, tag)) rank += 1;
	return rank;
}

static void pick_final(struct DnsBuilder *b)
{
	Json *best = NULL, *fallback = NULL;
	const char *final_tag = NULL;
	int best_rank = 0, first_alone = xj_asks_first_alone(b->xray), spare = 0;
	size_t i;
	if (first_alone && b->first_tag) {
		for (i = 0; servers(b) && i < servers(b)->len; i++) {
			Json *server = j_arr_obj(servers(b), i);
			if (server && !strcmp(j_opt_str(server, "tag", ""), b->first_tag) &&
				!in_list(j_opt_str(server, "type", ""), "fakeip|hosts")) {
				j_set(b->out, "final", j_str(b->first_tag)); return;
			}
		}
		xn_add(b->notes, xj_first_server_note(xj_first_server(b->xray)));
	}
	for (i = 0; servers(b) && i < servers(b)->len; i++) {
		Json *server = j_arr_obj(servers(b), i);
		int rank;
		if (!server) continue;
		if (!fallback && !in_list(j_opt_str(server, "type", ""), "fakeip|hosts")) fallback = server;
		if (!remote_type(j_opt_str(server, "type", ""))) continue;
		rank = final_rank(b, server);
		if (!best || rank < best_rank) { best = server; best_rank = rank; }
	}
	if (best) final_tag = j_opt_str(best, "tag", "");
	else if (fallback) final_tag = j_opt_str(fallback, "tag", "");
	if (final_tag && *final_tag) j_set(b->out, "final", j_str(final_tag));
	for (i = 0; servers(b) && i < servers(b)->len; i++) {
		Json *server = j_arr_obj(servers(b), i);
		const char *tag;
		if (!server || !remote_type(j_opt_str(server, "type", ""))) continue;
		tag = j_opt_str(server, "tag", "");
		if (!sb_has(&b->no_fallback, tag) && !sb_has(&b->scoped, tag) && (!final_tag || strcmp(tag, final_tag))) spare++;
	}
	if (spare && !first_alone) {
		if (spare == 1) xn_add(b->notes, "dns.servers: sing-box asks its default server and stops, so the server Xray would have asked next is carried but never reached");
		else xn_addf(b->notes, "dns.servers: sing-box asks its default server and stops, so the %d servers Xray would have asked next are carried but never reached", spare);
	}
}

Json *sb_build_dns(const Json *dns, const Json *fakedns, const char *detour,
	struct StrList *rule_sets, struct XNotes *notes)
{
	struct DnsBuilder b;
	char *client;
	size_t i;
	memset(&b, 0, sizeof b);
	b.xray = dns; b.fakedns = fakedns; b.detour = detour; b.rule_sets = rule_sets; b.notes = notes;
	b.out = j_obj(); j_set(b.out, "servers", j_arr()); j_set(b.out, "rules", j_arr());
	b.servers_arr = xj_arr(dns, "servers");
	for (i = 0; b.servers_arr && i < b.servers_arr->len; i++) {
		Json *raw = b.servers_arr->v[i];
		char *address = raw->t == J_OBJ ? xj_str(raw, "address") : raw->t == J_STR ? raw->s : "";
		if (xd_parse(address).kind == XD_FAKEDNS) { b.has_fakeip_server = 1; break; }
	}
	client = xj_str(dns, "clientIp");
	if (*client) {
		char *subnet = xj_client_subnet(client);
		if (subnet) j_set(b.out, "client_subnet", j_str(subnet));
		else xn_add(notes, xj_unreadable_client_ip("dns.clientIp", client));
	}
	add_servers(&b); place_filters(&b); add_hosts(&b); pick_final(&b);
	if (j_opt_bool(dns, "disableCache", 0)) j_set(b.out, "disable_cache", j_bool(1));
	return b.out;
}

#endif
