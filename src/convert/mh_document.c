#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct MhMap { char **key, **value; size_t n, cap; };
static const char *map_get(const struct MhMap *map, const char *key)
{
	size_t i;
	for (i = 0; map && i < map->n; i++) if (!strcmp(map->key[i], key)) return map->value[i];
	return NULL;
}
static void map_set(struct MhMap *map, const char *key, const char *value)
{
	size_t i;
	for (i = 0; i < map->n; i++) if (!strcmp(map->key[i], key)) { map->value[i] = xdup(value); return; }
	if (map->n == map->cap) {
		map->cap = map->cap ? map->cap * 2 : 8;
		map->key = xrealloc(map->key, map->cap * sizeof *map->key);
		map->value = xrealloc(map->value, map->cap * sizeof *map->value);
	}
	map->key[map->n] = xdup(key); map->value[map->n] = xdup(value); map->n++;
}
static struct JVec config_balancers(const Json *config)
{
	struct JVec all = xj_obj_list(xj_obj(config, "routing"), "balancers"), out = {0};
	size_t i;
	for (i = 0; i < all.n; i++) if (*xj_str(all.v[i], "tag") && xj_str_list(all.v[i], "selector").n) VPUSH(&out, all.v[i]);
	return out;
}
static int proxy_present(const struct YVec *proxies, const struct YVal *proxy)
{
	size_t i;
	for (i = 0; i < proxies->n; i++) if (proxies->v[i] == proxy) return 1;
	return 0;
}
struct ChainPath { struct StrList passed; char *end; };
static struct ChainPath through_freedoms(const char *tag, const struct MhTagNames *tags,
	const struct MhTagNames *freedoms)
{
	struct ChainPath path = {0};
	char *at = xdup(tag);
	for (;;) {
		struct MhTagName *names = mh_tag((struct MhTagNames *)tags, at, 0);
		struct MhTagName *freedom;
		char *next;
		if (names && names->names.n) break;
		freedom = mh_tag((struct MhTagNames *)freedoms, at, 0);
		if (!freedom) break;
		if (mh_has(&path.passed, at)) { path.end = NULL; return path; }
		sl_add(&path.passed, at);
		next = xj_chain_tag(freedom->outbound);
		if (!*next) break;
		at = next;
	}
	path.end = at; return path;
}
static void remove_tag_name(struct MhTagNames *tags, const char *name)
{
	size_t i, j;
	if (!name) return;
	for (i = 0; i < tags->n; i++) for (j = 0; j < tags->v[i].names.n;) {
		if (!strcmp(tags->v[i].names.v[j], name)) {
			memmove(tags->v[i].names.v + j, tags->v[i].names.v + j + 1, (tags->v[i].names.n - j - 1) * sizeof *tags->v[i].names.v);
			tags->v[i].names.n--;
		} else j++;
	}
}
static void leave_out(struct MhConversion *c, struct YVec *proxies, struct MhTagNames *tags,
	struct MhChain *chain, const char *why)
{
	struct YVal *name = ym_get(chain->proxy, "name");
	c->src = chain->source;
	mh_skip(c, fmt("dials through \"%s\", which %s", chain->tag, why));
	yv_remove(proxies, chain->proxy); c->converted--;
	remove_tag_name(tags, name && name->t == Y_STR ? name->s : NULL);
}
struct MhNext { char *name, *next; };
static int leads_back(const char *start, struct MhNext *next, size_t n)
{
	struct StrList seen = {0};
	const char *current = NULL;
	size_t i;
	if (!start) return 0;
	for (i = 0; i < n; i++) if (!strcmp(next[i].name, start)) { current = next[i].next; break; }
	if (!current) return 0;
	for (;;) {
		if (!strcmp(current, start)) return 1;
		if (mh_has(&seen, current)) return 0;
		sl_add(&seen, current);
		for (i = 0; i < n; i++) if (!strcmp(next[i].name, current)) { current = next[i].next; break; }
		if (i == n) return 0;
	}
}
void mh_resolve_chains(struct MhConversion *c, struct YVec *proxies,
	const struct MhTagNames *tags, const struct MhTagNames *freedoms)
{
	struct MhChains chains = {0}, circled = {0}, original = c->chains;
	struct StrList written = {0};
	size_t i, j;
	for (i = 0; i < tags->n; i++) if (tags->v[i].names.n) sl_add(&written, tags->v[i].tag);
	for (i = 0; i < original.n; i++) {
		struct MhChain chain = original.v[i];
		struct ChainPath path = through_freedoms(chain.tag, tags, freedoms);
		struct MhTagName *straight;
		if (!path.end) { VPUSH(&circled, chain); continue; }
		straight = mh_tag((struct MhTagNames *)freedoms, path.end, 0);
		if (!straight) VPUSH(&chains, chain);
		if (!straight) {
			struct MhTagName *target = mh_tag((struct MhTagNames *)tags, path.end, 0);
			if (!target || !target->names.n) continue;
		}
		c->src = chain.source;
		for (j = 0; j < path.passed.n; j++) {
			struct MhTagName *freedom = mh_tag((struct MhTagNames *)freedoms, path.passed.v[j], 0);
			Json *settings = xj_obj(freedom->outbound, "settings");
			struct StrList lost = {0};
			if (xj_has(settings, "fragment")) sl_add(&lost, "fragment");
			if (xj_has(settings, "noises")) sl_add(&lost, "noises");
			if (*xj_str(settings, "redirect")) sl_add(&lost, "redirect");
			if (lost.n) mh_warnf(c, "dials through freedom \"%s\", %s, but without its %s, which mihomo has no option for",
				path.passed.v[j], straight ? "straight out as Xray does" : fmt("which dials through \"%s\"", path.end), sl_join(&lost, " and "));
		}
	}
	c->chains.n = 0;
	for (i = 0; i < circled.n; i++) leave_out(c, proxies, (struct MhTagNames *)tags, &circled.v[i], "goes round in a circle of freedom outbounds");
	for (;;) {
		int fallen = 0;
		for (i = 0; i < chains.n; i++) {
			struct MhChain *chain = &chains.v[i];
			struct MhTagName *target;
			if (!proxy_present(proxies, chain->proxy)) continue;
			target = mh_tag((struct MhTagNames *)tags, chain->tag, 0);
			if (target && target->names.n) continue;
			leave_out(c, proxies, (struct MhTagNames *)tags, chain, mh_has(&written, chain->tag) ? "was left out itself" : "produced no proxy here");
			fallen = 1;
		}
		if (fallen) continue;
		{
			struct MhNext *next = NULL;
			size_t n = 0;
			int circles = 0;
			for (i = 0; i < chains.n; i++) {
				struct MhChain *chain = &chains.v[i];
				struct MhTagName *target;
				struct YVal *name;
				if (!proxy_present(proxies, chain->proxy)) continue;
				target = mh_tag((struct MhTagNames *)tags, chain->tag, 0); name = ym_get(chain->proxy, "name");
				if (!target || !target->names.n || !name || name->t != Y_STR) continue;
				next = xrealloc(next, (n + 1) * sizeof *next); next[n].name = name->s; next[n].next = target->names.v[0]; n++;
			}
			for (i = 0; i < chains.n; i++) {
				struct YVal *name;
				if (!proxy_present(proxies, chains.v[i].proxy)) continue;
				name = ym_get(chains.v[i].proxy, "name");
				if (leads_back(name && name->t == Y_STR ? name->s : NULL, next, n)) {
					leave_out(c, proxies, (struct MhTagNames *)tags, &chains.v[i], "leads back to it in a circle"); circles = 1;
				}
			}
			if (!circles) break;
		}
	}
	for (i = 0; i < chains.n; i++) {
		struct MhChain *chain = &chains.v[i];
		struct MhTagName *target;
		if (!proxy_present(proxies, chain->proxy)) continue;
		target = mh_tag((struct MhTagNames *)tags, chain->tag, 0);
		c->src = chain->source; ym_set(chain->proxy, "dialer-proxy", y_str(target->names.v[0]));
		if (target->names.n > 1) mh_warnf(c, "dials through \"%s\", which became %zu proxies; the first, \"%s\", was used",
			chain->tag, target->names.n, target->names.v[0]);
	}
}

static struct MhGroup *add_group(struct MhConversion *c, const char *name, const char *type,
	const struct StrList *members, const char *strategy, const char *note)
{
	struct MhGroup *group;
	size_t i;
	if (c->groups.n == c->groups.cap) {
		c->groups.cap = c->groups.cap ? c->groups.cap * 2 : 8; c->groups.v = xrealloc(c->groups.v, c->groups.cap * sizeof *c->groups.v);
	}
	group = &c->groups.v[c->groups.n++]; memset(group, 0, sizeof *group);
	group->name = xdup(name); group->type = xdup(type); group->strategy = xdup(strategy ? strategy : ""); group->note = xdup(note ? note : "");
	for (i = 0; members && i < members->n; i++) sl_add(&group->members, members->v[i]);
	return group;
}
static char *balancer_group_name(struct MhConversion *c, const Json *balancer, const char *label, size_t count)
{
	char *tag = xj_str(balancer, "tag"), *candidate;
	if (!*label) candidate = tag;
	else if (count > 1) candidate = fmt("%s (%s)", label, tag);
	else candidate = xdup(label);
	return un_take(&c->names, mh_sanitize_name(candidate));
}
static void balancer_group(struct MhConversion *c, const Json *balancer, char **type, char **strategy)
{
	char *named = mh_lower(xj_str(xj_obj(balancer, "strategy"), "type"));
	if (!strcmp(named, "roundrobin")) { *type = xdup("load-balance"); *strategy = xdup("round-robin"); return; }
	if (!*named || !strcmp(named, "random")) {
		mh_warnf(c, "the balancer %s, which picks a node at random for each connection; mihomo has no random pick, so its load-balance group takes the nodes in turn",
			!*named ? "names no strategy, so it ran Xray's default, random" : fmt("uses the %s strategy", named));
		*type = xdup("load-balance"); *strategy = xdup("round-robin"); return;
	}
	{ char *note = xj_balancer_note(balancer, "mihomo", "url-test"); if (note) mh_warnf(c, "the balancer %s", note); }
	*type = xdup("url-test"); *strategy = xdup("");
}
static struct StrList balancer_members(const Json *balancer, const struct MhTagNames *tags)
{
	struct StrList selectors = xj_str_list(balancer, "selector"), selected = {0}, members = {0};
	size_t i, j, k;
	for (i = 0; i < tags->n; i++) for (j = 0; j < selectors.n; j++) if (!strncmp(tags->v[i].tag, selectors.v[j], strlen(selectors.v[j]))) {
		sl_add(&selected, tags->v[i].tag); break;
	}
	for (i = 0; i < selected.n; i++) for (j = i + 1; j < selected.n; j++) if (strcmp(selected.v[i], selected.v[j]) > 0) {
		char *tmp = selected.v[i]; selected.v[i] = selected.v[j]; selected.v[j] = tmp;
	}
	for (i = 0; i < selected.n; i++) {
		struct MhTagName *tag = mh_tag((struct MhTagNames *)tags, selected.v[i], 0);
		for (k = 0; k < tag->names.n; k++) sl_add(&members, tag->names.v[k]);
	}
	return members;
}
static struct StrList build_balancers(struct MhConversion *c, const Json *config, int config_index,
	const struct MhTagNames *tags)
{
	struct JVec balancers = config_balancers(config), rules = xj_obj_list(xj_obj(config, "routing"), "rules");
	struct StrList claimed = {0}, routed = {0};
	char *label = xj_config_label(config);
	size_t i, j;
	for (i = 0; i < rules.n; i++) if (!*xj_str(rules.v[i], "outboundTag") && *xj_str(rules.v[i], "balancerTag"))
		mh_add_unique(&routed, xj_str(rules.v[i], "balancerTag"));
	for (i = 0; i < balancers.n; i++) {
		Json *balancer = balancers.v[i];
		char *tag = xj_str(balancer, "tag"), *name, *type, *strategy, *display;
		struct StrList members;
		struct MhGroup *group;
		if (c->config_count > 1) c->src = fmt("config[%d].routing.balancers[%zu] (%s)", config_index, i, tag);
		else c->src = fmt("routing.balancers[%zu] (%s)", i, tag);
		members = balancer_members(balancer, tags);
		if (!members.n) { mh_warn(c, "the balancer selected no node that could be converted; it was dropped"); continue; }
		name = balancer_group_name(c, balancer, label, balancers.n); balancer_group(c, balancer, &type, &strategy);
		display = xj_str(xj_obj(balancer, "strategy"), "type"); if (!*display) display = xdup("random");
		group = add_group(c, name, type, &members, strategy, fmt("Xray balancer \"%s\", strategy %s", tag, display));
		if (rules.n && !mh_has(&routed, tag)) mh_warn(c, "no routing rule uses the balancer; its nodes were grouped anyway");
		for (j = 0; j < members.n; j++) mh_add_unique(&claimed, members.v[j]);
		{
			char *fallback = xj_str(balancer, "fallbackTag");
			if (*fallback) {
				struct MhTagName *spares = mh_tag((struct MhTagNames *)tags, fallback, 0);
				if (!spares || !spares->names.n) mh_warnf(c, "fallbackTag \"%s\" does not name a converted outbound; it was dropped", fallback);
				else {
					struct MhGroup inner = *group;
					struct StrList outer_members = {0};
					char *outer_name = xdup(group->name);
					char *inner_name = un_take(&c->names, fmt("%s pool", outer_name));
					c->groups.n--;
					add_group(c, inner_name, inner.type, &inner.members, inner.strategy, inner.note);
					sl_add(&outer_members, inner_name); for (j = 0; j < spares->names.n; j++) sl_add(&outer_members, spares->names.v[j]);
					add_group(c, outer_name, "fallback", &outer_members, "", fmt("Xray balancer fallbackTag \"%s\"", fallback));
					for (j = 0; j < spares->names.n; j++) mh_add_unique(&claimed, spares->names.v[j]);
				}
			}
		}
	}
	for (i = 0; i < claimed.n; i++) mh_add_unique(&c->balanced, claimed.v[i]);
	return claimed;
}

struct RuleContext { struct MhConversion *c; struct MhTagNames *tags; struct MhMap *aux; };
static const char *target_for(void *opaque, const char *tag)
{
	struct RuleContext *ctx = opaque;
	const char *aux;
	struct MhTagName *names;
	size_t i;
	if (!*tag) return NULL;
	aux = map_get(ctx->aux, tag); if (aux) return aux;
	names = mh_tag(ctx->tags, tag, 0); if (names && names->names.n) return names->names.v[0];
	for (i = 0; i < ctx->c->groups.n; i++) if (!strcmp(ctx->c->groups.v[i].name, tag)) return ctx->c->groups.v[i].name;
	for (i = 0; i < ctx->c->groups.n; i++) if (strstr(ctx->c->groups.v[i].note, fmt("\"%s\"", tag))) return ctx->c->groups.v[i].name;
	return NULL;
}
static char *rule_condition(const char *rule)
{
	char *text = xdup(rule), *last;
	size_t n = strlen(text);
	if (n >= 11 && !strcmp(text + n - 11, ",no-resolve")) text[n - 11] = 0;
	last = strrchr(text, ','); if (last) *last = 0;
	return text;
}
static const char *rule_target(const char *rule)
{
	char *text = xdup(rule), *last;
	size_t n = strlen(text);
	if (n >= 11 && !strcmp(text + n - 11, ",no-resolve")) text[n - 11] = 0;
	last = strrchr(text, ','); return last ? last + 1 : text;
}
static void capture_routing_dns(struct MhConversion *c, const Json *config, int config_index,
	struct MhTagNames *tags, const struct MhTagNames *freedoms)
{
	Json *routing, *dns;
	struct MhMap aux = {0};
	struct JVec outbounds;
	struct RuleContext ctx;
	struct StrList converted = {0};
	size_t i;
	if (!c->sniffer_block) {
		mh_place(c, config_index, "inbounds"); c->sniffer_block = mh_sniffer(c, config);
	}
	mh_place(c, config_index, "");
	if (xj_has(config, "transport")) mh_warn(c, "the global transport block was removed from Xray, which refuses a configuration carrying it, so nothing here was taken from it");
	if (xj_has(config, "reverse")) mh_warn(c, "reverse builds a tunnel back through this client, which mihomo has no form for, so the reverse block was dropped");
	if (xj_has(config, "policy")) mh_warn(c, "policy sets Xray's own timeouts and buffers per user level, which mihomo decides for itself, so the policy block was dropped");
	routing = xj_obj(config, "routing"); dns = xj_obj(config, "dns"); if (!routing && !dns) return;
	outbounds = xj_obj_list(config, "outbounds");
	for (i = 0; i < outbounds.n; i++) {
		Json *outbound = outbounds.v[i];
		char *tag = xj_str(outbound, "tag");
		const char *proto = xj_protocol(outbound);
		if (!*tag) continue;
		if (!strcmp(proto, "freedom")) {
			struct ChainPath path = through_freedoms(tag, tags, freedoms);
			struct MhTagName *node = path.end ? mh_tag(tags, path.end, 0) : NULL;
			if (node && node->names.n) map_set(&aux, tag, node->names.v[0]);
			else if (path.end && mh_tag((struct MhTagNames *)freedoms, path.end, 0)) map_set(&aux, tag, "DIRECT");
		} else if (!strcmp(proto, "blackhole")) map_set(&aux, tag, "REJECT");
	}
	if (routing) {
		mh_place(c, config_index, "routing"); ctx.c = c; ctx.tags = tags; ctx.aux = &aux;
		mh_routing_rules(c, routing, target_for, &ctx, &converted);
		for (i = 0; i < converted.n; i++) {
			char *condition = rule_condition(converted.v[i]);
			size_t j;
			for (j = 0; j < c->routing_rules.n; j++) if (!strcmp(rule_condition(c->routing_rules.v[j]), condition)) break;
			if (j == c->routing_rules.n) sl_add(&c->routing_rules, converted.v[i]);
			else if (strcmp(c->routing_rules.v[j], converted.v[i]) && !mh_has(&c->conflicts, condition)) {
				sl_add(&c->conflicts, condition);
				mh_warnf(c, "two configurations route the same traffic to different places (\"%s\" and \"%s\"); the first one decides and the other was dropped",
					rule_target(c->routing_rules.v[j]), rule_target(converted.v[i]));
			}
		}
	}
	if (dns) {
		if (!c->dns_block) {
			mh_place(c, config_index, "dns"); c->dns_block = mh_dns(c, config); c->hosts_block = mh_hosts(c, config);
		} else if (!c->routing_source_reported) {
			c->routing_source_reported = 1; mh_place(c, config_index, "dns");
			mh_warn(c, "the DNS block was taken from the first configuration that carried one; the ones after it were dropped");
		}
	}
}
static void convert_one(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *made)
{
	const char *proto = xj_protocol(outbound);
	char *refusal;
	refusal = xj_core_block_of(outbound); if (refusal) { mh_fail(c, refusal); return; }
	refusal = xs_security_refusal(xj_obj(outbound, "streamSettings")); if (refusal) { mh_fail(c, refusal); return; }
	{ char *note = xj_chain_conflict_note(outbound); if (note) mh_warn(c, note); }
	refusal = xs_finalmask_refusal(outbound); if (refusal) { mh_fail(c, refusal); return; }
	refusal = xs_transport_refusal(outbound); if (refusal) { mh_fail(c, refusal); return; }
	{ const char *network = xs_own_transport_of(outbound); if (network) { mh_fail(c, xs_own_transport_refusal(network)); return; } }
	if (!strcmp(proto, "vless")) mh_vless(c, outbound, preferred, made);
	else if (!strcmp(proto, "vmess")) mh_vmess(c, outbound, preferred, made);
	else if (!strcmp(proto, "trojan")) mh_trojan(c, outbound, preferred, made);
	else if (!strcmp(proto, "shadowsocks") || !strcmp(proto, "ss")) mh_shadowsocks(c, outbound, preferred, made);
	else if (!strcmp(proto, "socks") || !strcmp(proto, "socks5")) mh_socks(c, outbound, preferred, made);
	else if (!strcmp(proto, "http") || !strcmp(proto, "https")) mh_http(c, outbound, preferred, made);
	else if (!strcmp(proto, "wireguard")) mh_wireguard(c, outbound, preferred, made);
	else if (!strcmp(proto, "hysteria2") || !strcmp(proto, "hy2")) mh_hysteria2(c, outbound, preferred, made);
	else if (!strcmp(proto, "hysteria") || !strcmp(proto, "hy")) mh_hysteria(c, outbound, preferred, made);
	else if (!strcmp(proto, "tuic")) mh_tuic(c, outbound, preferred, made);
	else if (!strcmp(proto, "vlite")) mh_fail(c, "the VLITE protocol has no mihomo equivalent");
	else if (!strcmp(proto, "mtproto")) mh_fail(c, "the MTProto protocol has no mihomo equivalent");
	else if (!strcmp(proto, "masque")) mh_fail(c, XS_MASQUE_OUTBOUND_REFUSAL);
	else mh_failf(c, "unsupported protocol \"%s\"", proto);
}
static void convert_all(struct MhConversion *c, const struct JVec *configs)
{
	size_t config_index;
	c->config_count = (int)configs->n;
	for (config_index = 0; config_index < configs->n; config_index++) {
		Json *config = configs->v[config_index];
		char *label = xj_config_label(config);
		struct JVec balancers = config_balancers(config), outbounds = xj_obj_list(config, "outbounds");
		struct MhTagNames tags = {0}, freedoms = {0};
		int proxy_count = xj_proxy_count(xj_arr(config, "outbounds"));
		size_t i;
		for (i = 0; i < outbounds.n; i++) {
			Json *outbound = outbounds.v[i], *read;
			const char *proto = xj_protocol(outbound), *protocol_name = *proto ? proto : "no protocol";
			char *preferred, *ignored;
			struct YVec made = {0};
			size_t j;
			if (xj_non_proxy(proto)) {
				if (!strcmp(proto, "dns")) {
					char *note = xj_dns_outbound_note(outbound);
					if (note) { if (c->config_count > 1) c->src = fmt("config[%zu].outbounds[%zu] (dns)", config_index, i); else c->src = fmt("outbounds[%zu] (dns)", i); mh_warn(c, note); }
				}
				continue;
			}
			if (c->config_count > 1) c->src = fmt("config[%zu].outbounds[%zu] (%s)", config_index, i, protocol_name);
			else c->src = fmt("outbounds[%zu] (%s)", i, protocol_name);
			preferred = xj_labelled_name(label, xj_str(outbound, "tag"), proxy_count == 1 && !balancers.n);
			ignored = xj_ignored_server_list_note(outbound); if (ignored) mh_warn(c, ignored);
			read = xj_as_read(outbound); c->refusal = NULL; convert_one(c, read, preferred, &made);
			if (c->refusal) { mh_skip(c, c->refusal); continue; }
			for (j = 0; j < made.n; j++) {
				struct YVal *name;
				yv_push(&c->proxies, made.v[j]); c->converted++;
				name = ym_get(made.v[j], "name"); if (name && name->t == Y_STR) mh_tag_add(&tags, xj_str(outbound, "tag"), name->s);
			}
		}
		for (i = 0; i < outbounds.n; i++) if (!strcmp(xj_protocol(outbounds.v[i]), "freedom")) {
			struct MhTagName *freedom = mh_tag(&freedoms, xj_str(outbounds.v[i], "tag"), 1); freedom->outbound = outbounds.v[i];
		}
		mh_resolve_chains(c, &c->proxies, &tags, &freedoms);
		build_balancers(c, config, (int)config_index, &tags);
		capture_routing_dns(c, config, (int)config_index, &tags, &freedoms);
	}
	if (configs->n > 1) {
		int found = 0;
		size_t i;
		for (i = 0; i < c->routing_rules.n;) {
			if (!strncmp(c->routing_rules.v[i], "MATCH,", 6)) {
				memmove(c->routing_rules.v + i, c->routing_rules.v + i + 1, (c->routing_rules.n - i - 1) * sizeof *c->routing_rules.v);
				c->routing_rules.n--; found = 1;
			} else i++;
		}
		if (found) { c->src = xdup("routing"); mh_warn(c, "a configuration's rule for everything else was dropped, so that the group you pick decides where that traffic goes rather than one configuration deciding for all of them"); }
	}
}

static struct YVal *default_dns(void)
{
	struct YVal *dns = y_map();
	struct StrList servers = {0};
	ym_set(dns, "enable", y_bool(1)); ym_set(dns, "ipv6", y_bool(1)); ym_set(dns, "enhanced-mode", y_str("fake-ip"));
	ym_set(dns, "fake-ip-range", y_str("198.18.0.1/16"));
	sl_add(&servers, "https://1.1.1.1/dns-query"); sl_add(&servers, "https://8.8.8.8/dns-query");
	ym_set(dns, "nameserver", mh_flow(&servers)); return dns;
}
static struct YVal *default_rules(void)
{
	static const char *const ranges[] = {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", NULL};
	struct YVal *rules = y_seq(0);
	size_t i;
	for (i = 0; ranges[i]; i++) ys_push(rules, y_str(fmt("IP-CIDR,%s,DIRECT,no-resolve", ranges[i])));
	ys_push(rules, y_str("MATCH," MIHOMO_SELECT_GROUP)); return rules;
}
static struct StrList selectable(struct MhConversion *c)
{
	struct StrList inner = {0}, out = {0};
	size_t i, j;
	for (i = 0; i < c->groups.n; i++) for (j = 0; j < c->groups.v[i].members.n; j++) mh_add_unique(&inner, c->groups.v[i].members.v[j]);
	for (i = 0; i < c->groups.n; i++) if (!mh_has(&inner, c->groups.v[i].name)) sl_add(&out, c->groups.v[i].name);
	for (i = 0; i < c->proxies.n; i++) {
		struct YVal *name = ym_get(c->proxies.v[i], "name");
		if (name && name->t == Y_STR && !mh_has(&c->balanced, name->s)) sl_add(&out, name->s);
	}
	return out;
}
static struct YVal *render_group(const struct MhGroup *group, struct MhHealthCheck health)
{
	struct YVal *out = y_map();
	ym_set(out, "name", y_str(group->name)); ym_set(out, "type", y_str(group->type));
	if (in_list(group->type, "url-test|fallback|load-balance")) { ym_set(out, "url", y_str(health.url)); ym_set(out, "interval", y_int(health.interval)); }
	if (!strcmp(group->type, "url-test")) ym_set(out, "tolerance", y_int(50));
	ym_set_string(out, "strategy", group->strategy); ym_set(out, "proxies", mh_strings(&group->members, 0)); return out;
}
struct YVal *mh_build_document(struct MhConversion *c, struct MhHealthCheck health)
{
	struct YVal *doc = y_map(), *groups = y_seq(0), *rules = y_seq(0), *selector, *automatic;
	struct StrList names = selectable(c), select_names = {0};
	size_t i;
	ym_set(doc, "mixed-port", y_int(7890)); ym_set(doc, "allow-lan", y_bool(0)); ym_set(doc, "mode", y_str("rule"));
	ym_set(doc, "log-level", y_str("info")); ym_set(doc, "ipv6", y_bool(1)); ym_set(doc, "external-controller", y_str("127.0.0.1:9090"));
	ym_set(doc, "dns", c->dns_block ? c->dns_block : default_dns());
	if (c->hosts_block) ym_set(doc, "hosts", c->hosts_block); if (c->sniffer_block) ym_set(doc, "sniffer", c->sniffer_block);
	if (c->trusted_certificates.n) {
		struct YVal *tls = y_map(); ym_set(tls, "custom-certifactes", mh_strings(&c->trusted_certificates, 0)); ym_set(doc, "tls", tls);
	}
	{ struct YVal *proxies = y_seq(0); for (i = 0; i < c->proxies.n; i++) ys_push(proxies, c->proxies.v[i]); ym_set(doc, "proxies", proxies); }
	for (i = 0; i < c->groups.n; i++) {
		struct YVal *group = render_group(&c->groups.v[i], health);
		ys_push(groups, *c->groups.v[i].note ? y_commented(c->groups.v[i].note, group) : group);
	}
	sl_add(&select_names, MIHOMO_AUTO_GROUP); for (i = 0; i < names.n; i++) sl_add(&select_names, names.v[i]); sl_add(&select_names, "DIRECT");
	selector = y_map(); ym_set(selector, "name", y_str(MIHOMO_SELECT_GROUP)); ym_set(selector, "type", y_str("select")); ym_set(selector, "proxies", mh_strings(&select_names, 0));
	automatic = y_map(); ym_set(automatic, "name", y_str(MIHOMO_AUTO_GROUP)); ym_set(automatic, "type", y_str("url-test"));
	ym_set(automatic, "url", y_str(health.url)); ym_set(automatic, "interval", y_int(health.interval)); ym_set(automatic, "tolerance", y_int(50)); ym_set(automatic, "proxies", mh_strings(&names, 0));
	ys_push(groups, selector); ys_push(groups, automatic); ym_set(doc, "proxy-groups", groups);
	if (c->routing_rules.n) {
		int match = 0;
		for (i = 0; i < c->routing_rules.n; i++) { ys_push(rules, y_str(c->routing_rules.v[i])); if (!strncmp(c->routing_rules.v[i], "MATCH,", 6)) match = 1; }
		if (!match) ys_push(rules, y_str("MATCH," MIHOMO_SELECT_GROUP));
	} else rules = default_rules();
	ym_set(doc, "rules", rules); return doc;
}

static int looks_xray(const Json *config)
{
	struct JVec outbounds = xj_obj_list(config, "outbounds");
	size_t i;
	for (i = 0; i < outbounds.n; i++) if (xj_has(outbounds.v[i], "protocol")) return 1;
	return 0;
}
static Json *normalize_config(Json *item)
{
	Json *config = xj_with_outbounds(item), *outbounds, *list;
	if (xj_arr(config, "outbounds")) return config;
	if (!xj_has(item, "protocol")) return NULL;
	outbounds = j_obj(); list = j_arr(); j_push(list, item); j_set(outbounds, "outbounds", list); return outbounds;
}
static int parse_configs(const char *input, size_t n, struct JVec *configs)
{
	char *raw = xdupn(input, n), *stripped = cv_strip_json_comments(raw), *text = mh_trim(stripped);
	Json *root;
	struct JVec items = {0};
	size_t i;
	int any = 0;
	if (!*text || (*text != '[' && *text != '{') || cv_json_depth_exceeds(text, XRAY_JSON_MAX_DEPTH) || !cv_is_whole_json(text)) return 0;
	root = j_parse(text, strlen(text)); if (!root) return 0;
	xk_canonicalize(root);
	if (root->t == J_ARR) {
		for (i = 0; i < root->len; i++) if (root->v[i]->t == J_OBJ) VPUSH(&items, root->v[i]);
	} else if (root->t == J_OBJ) VPUSH(&items, root);
	else return 0;
	if (!items.n) return 0;
	for (i = 0; i < items.n; i++) {
		Json *config = normalize_config(items.v[i]);
		if (!config) continue;
		if (looks_xray(config)) any = 1;
		VPUSH(configs, config);
	}
	return any;
}
int mh_convert_ex(const char *input, size_t n, struct MhResult *out)
{
	struct JVec configs = {0};
	struct MhConversion c;
	struct MhHealthCheck health = {"https://www.gstatic.com/generate_204", 300};
	size_t i;
	memset(out, 0, sizeof *out); out->status = MH_NOT_XRAY;
	if (!parse_configs(input, n, &configs)) return out->status;
	mh_init(&c); convert_all(&c, &configs);
	out->converted = c.converted; out->skipped = c.skipped;
	mh_render_notes(&c, &out->notes);
	if (!c.proxies.n) { out->status = MH_UNSUPPORTED; return out->status; }
	for (i = 0; i < configs.n; i++) {
		struct XProbe probe = xj_probe(configs.v[i]);
		if (*probe.url || probe.has_interval) {
			if (*probe.url) health.url = probe.url;
			if (probe.has_interval && probe.interval > 0) health.interval = probe.interval;
			break;
		}
	}
	out->yaml = yaml_encode(mh_build_document(&c, health)); out->status = MH_OK; return out->status;
}

#endif
