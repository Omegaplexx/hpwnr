#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include "xray.h"

/* XrayStream.kt: finalmask and SIP003 readers. */

static int udp_mode(const char *mode) { return in_list(mode,"intervallocal|intervalremote|perconnremote"); }
static struct StrList udp_modes(const Json *settings)
{
	struct StrList out = {0,0,0};
	char *raw = xj_str_raw(settings,"mode"), *p = raw;
	for (;;) {
		char *comma = strchr(p,',');
		sl_add(&out,lower(comma?xdupn(p,(size_t)(comma-p)):p));
		if(!comma)break; p=comma+1;
	}
	return out;
}
int xs_udp_hop_mask(const Json *stream, struct UdpHop *out)
{
	Json *settings = xj_obj(xs_udp_mask(stream,"udphop"),"settings");
	struct StrList modes;
	size_t i;
	int remote = 0, interval_remote = 0;
	char *interval;
	memset(out,0,sizeof *out);
	if(!settings)return 0;
	modes=udp_modes(settings);
	for(i=0;i<modes.n;i++){
		if(!strcmp(modes.v[i],"intervallocal"))sl_add(&out->notes,"the udphop mask's intervalLocal mode renews the client's own port, which no core does, so that part was dropped");
		if(!strcmp(modes.v[i],"intervalremote")){remote=1;interval_remote=1;}
		if(!strcmp(modes.v[i],"perconnremote"))remote=1;
	}
	for(i=0;i<modes.n;i++)if(!strcmp(modes.v[i],"perconnremote")&&!interval_remote){sl_add(&out->notes,"the udphop mask's perConnRemote mode picks the server port once per connection; the cores pick it anew by the interval");break;}
	if(xj_str_list(settings,"remoteIPs").n)sl_add(&out->notes,"udphop remoteIPs hop between server addresses, which no core does, so they were dropped and the node dials its own address");
	interval=xj_str(settings,"interval");
	if(*interval){struct HopInterval h=xh_hop_interval(interval);if(!*h.low)sl_add(&out->notes,fmt("the udphop mask's interval \"%s\" is no number of seconds, so the cores hop by their own default",interval));}
	out->remote_ports=remote?xj_port_list(settings,"remotePorts"):xdup("");
	out->interval=interval;
	return 1;
}
static char *udp_hop_refusal(const Json *finalmask,int carried_whole)
{
	struct JVec masks=xj_obj_list(finalmask,"udp");
	Json *settings=NULL;
	struct StrList modes;
	size_t i;
	const char *never="which Xray refuses the configuration over, so the node never worked";
	for(i=0;i<masks.n;i++)if(!strcasecmp(xj_str(masks.v[i],"type"),"udphop")){settings=xj_obj(masks.v[i],"settings");break;}
	if(!settings)return NULL;
	modes=udp_modes(settings);
	for(i=0;i<modes.n;i++)if(!udp_mode(modes.v[i]))return fmt("finalmask.udp mask \"udphop\" %s, %s",*modes.v[i]?fmt("names the mode \"%s\"",modes.v[i]):"names no mode",never);
	if(!carried_whole)return NULL;
	{
		char *interval=xj_str_raw(settings,"interval");
		struct XRange range=xj_range(settings,"interval");
		int unreadable=*interval&&(strcmp(interval,trim(interval))||!range.set);
		int short_interval=range.set&&range.from<MIN_HOP_INTERVAL&&!(range.from==0&&range.to==0);
		if(unreadable||short_interval)return fmt("finalmask.udp mask \"udphop\" has the interval \"%s\", not whole seconds from %d up, %s",interval,MIN_HOP_INTERVAL,never);
	}
	{
		struct StrList ips=xj_str_list(settings,"remoteIPs");
		for(i=0;i<ips.n;i++)if(!xc_wg_interface_prefix(j_str(ips.v[i])))return fmt("finalmask.udp mask \"udphop\" names the remote IP \"%s\", which is no address, %s",ips.v[i],never);
	}
	return NULL;
}

static int kcp_mask_type(const char *type){return !strcmp(type,"mkcp-aes128gcm")||!strcmp(type,"mkcp-original")||!strcmp(type,"mkcp-legacy")||(!strncmp(type,"header-",7)&&strcmp(type,"header-custom"));}
static const char *final_header(const char *name)
{
	if(!strcmp(name,"header-srtp"))return "srtp";if(!strcmp(name,"header-utp"))return "utp";
	if(!strcmp(name,"header-wechat"))return "wechat-video";if(!strcmp(name,"header-dtls"))return "dtls";
	if(!strcmp(name,"header-wireguard"))return "wireguard";if(!strcmp(name,"header-dns"))return "dns";return NULL;
}
static struct KcpMask kcp_settings_mask(const Json *kcp)
{
	struct KcpMask r;
	Json *header=xj_obj(kcp,"header");
	char *type;
	int headed,seeded;
	memset(&r,0,sizeof r);
	headed=kcp&&j_has(kcp,"header");type=xj_str(header,"type");
	seeded=kcp&&j_get(kcp,"seed")&&j_get(kcp,"seed")->t==J_STR;
	r.seed=xj_str_raw(kcp,"seed");r.header_type=type;r.domain=xj_str(header,"domain");
	r.stated=seeded||headed;r.blank_seed=seeded&&!*r.seed;
	if(headed&&!in_list(lower(type),"none|srtp|utp|wechat-video|dtls|wireguard|dns"))
		r.refusal=fmt("kcpSettings names %s, which no Xray has, so the node never worked as written",
			!header?"an mKCP header that is no object":!*type?"an mKCP header of no type":fmt("the mKCP header \"%s\"",type));
	return r;
}
static struct KcpMask finalmask_kcp(const struct JVec *masks)
{
	struct KcpMask r;
	size_t i;
	int legacy=0,seeds=0,headers=0,header_inside=0,keyed=0;
	char *unknown=xdup(""),*unlike=NULL;
	memset(&r,0,sizeof r);r.seed=xdup("");r.header_type=xdup("");r.domain=xdup("");
	for(i=0;i<masks->n;i++)if(!strcmp(lower(xj_str(masks->v[i],"type")),"mkcp-legacy"))legacy++;
	for(i=0;i<masks->n;i++){
		size_t place=legacy?masks->n-1-i:i;
		Json *mask=masks->v[place],*settings=xj_obj(mask,"settings");
		char *type=lower(xj_str(mask,"type")),*named=NULL;
		const char *known;
		if(strcmp(type,"mkcp-legacy")){if(!strncmp(type,"header-",7))named=type;}
		else {char *h=lower(xj_str_raw(settings,"header"));if(*h)named=fmt("header-%s",h);}
		if(!named){
			if(seeds++>0)continue;
			if(!strcmp(type,"mkcp-aes128gcm"))r.seed=xj_str_raw(settings,"password");
			else if(!strcmp(type,"mkcp-legacy"))r.seed=xj_str_raw(settings,"value");
			else r.seed=xdup("");
			keyed=!strcmp(type,"mkcp-aes128gcm")||*r.seed;
			continue;
		}
		if(i>0)header_inside=1;
		headers++;
		known=final_header(named);
		if(!known)unknown=xdup(!strncmp(named,"header-",7)?named+7:named);
		if(!known||*r.header_type)continue;
		r.header_type=xdup(known);
		if(!strcmp(known,"dns"))r.domain=xj_str(settings,!strcmp(type,"mkcp-legacy")?"value":"domain");
	}
	if(legacy>=1&&(size_t)legacy<masks->n)r.refusal=xdup("finalmask mixes the mKCP masks of two Xray generations, and an Xray that reads either refuses the configuration over the other, so the node never worked");
	else if(*unknown)r.refusal=fmt("finalmask names the mKCP header \"%s\", which no Xray has, so it refuses the configuration and the node never worked",unknown);
	if(!seeds)unlike=xdup("finalmask names an mKCP header with no seed or original mask under it");
	else if(seeds>1||headers>1)unlike=xdup("finalmask names more than one mKCP header, or more than one seed or original mask");
	else if(header_inside)unlike=fmt("finalmask puts the mKCP header under the seed or original mask%s",legacy?", as Xray wraps mkcp-legacy masks from 26.6.22 (a 26.6.1 server wraps them the other way, the header outside)":"");
	r.stated=1;r.blank_seed=keyed&&!*r.seed;r.unlike=unlike;r.in_finalmask=1;r.several_legacy=legacy>1;
	return r;
}
struct KcpMask xs_kcp_mask(const Json *stream)
{
	struct JVec all=xj_obj_list(xj_obj(stream,"finalmask"),"udp"),masks={0,0,0};
	struct KcpMask written=kcp_settings_mask(xj_obj(stream,"kcpSettings"));
	size_t i;int legacy=0;
	for(i=0;i<all.n;i++){char *t=lower(xj_str(all.v[i],"type"));if(kcp_mask_type(t)){VPUSH(&masks,all.v[i]);if(!strcmp(t,"mkcp-legacy"))legacy=1;}}
	if(!masks.n||(written.stated&&!legacy))return written;
	return finalmask_kcp(&masks);
}
static int hysteria_node(const Json *outbound)
{
	const char *p=xj_protocol(outbound);return in_list(p,"hysteria|hysteria2")||!strcmp(xs_network(xj_obj(outbound,"streamSettings")),"hysteria");
}
static int xhttp_h3(const Json *stream)
{
	char *sec=lower(xj_str(stream,"security"));struct StrList alpn=xj_str_list(xj_obj(stream,"tlsSettings"),"alpn");
	return in_list(sec,"tls|xtls")&&alpn.n==1&&!strcmp(alpn.v[0],"h3");
}
static int mask_carried(const Json *outbound,const char *side,const Json *mask)
{
	char *type=lower(xj_str(mask,"type"));
	return (!strcmp(xs_network(xj_obj(outbound,"streamSettings")),"kcp")&&kcp_mask_type(type))||
		(hysteria_node(outbound)&&!strcmp(side,"udp")&&in_list(type,"salamander|udphop"));
}
struct StrList xs_finalmask_features(const Json *outbound,int tls_fragment)
{
	struct StrList out={0,0,0};Json *stream=xj_obj(outbound,"streamSettings"),*fm=xj_obj(stream,"finalmask");
	static const char *const sides[]={"tcp","udp"};size_t s,i;
	if(!fm)return out;
	for(s=0;s<2;s++){
		Json *entries=j_get(fm,sides[s]);struct JVec objects=xj_obj_list(fm,sides[s]);int carried=0;
		if(!entries||entries->t!=J_ARR)continue;
		for(i=0;i<objects.n;i++)if(mask_carried(outbound,sides[s],objects.v[i])||(tls_fragment&&!strcmp(sides[s],"tcp")&&!strcasecmp(xj_str(objects.v[i],"type"),"fragment")))carried++;
		if(entries->len>(size_t)carried)sl_add(&out,fmt("finalmask.%s",sides[s]));
	}
	if(xs_quic_params(stream)&&!hysteria_node(outbound))sl_add(&out,"finalmask.quicParams");
	return out;
}
static char *gecko_refusal(const Json *fm)
{
	struct JVec masks=xj_obj_list(fm,"udp");size_t i;
	for(i=0;i<masks.n;i++){
		char *type=lower(xj_str(masks.v[i],"type"));struct XRange size;
		if(!strcmp(type,"gecko"))return xdup("finalmask.udp mask \"gecko\" is no mask type Xray has - gecko is salamander with a packetSize - so the node never worked");
		if(strcmp(type,"salamander"))continue;
		size=xj_range(xj_obj(masks.v[i],"settings"),"packetSize");
		if(!size.set||size.to<=0||(size.from>=1&&size.to<=2048))continue;
		return fmt("finalmask.udp mask \"salamander\" has packetSize \"%s\" outside the 1 to 2048 gecko takes, which Xray refuses the configuration over, so the node never worked",xr_render(&size));
	}
	return NULL;
}
char *xs_mask_refusal(const Json *outbound,int carried_whole)
{
	Json *stream=xj_obj(outbound,"streamSettings"),*fm;
	char *why;
	if(!strcmp(xs_network(stream),"kcp")){why=xs_kcp_mask(stream).refusal;if(why)return why;}
	fm=xj_obj(stream,"finalmask");if(!fm)return NULL;
	why=gecko_refusal(fm);return why?why:udp_hop_refusal(fm,carried_whole);
}
char *xs_finalmask_refusal(const Json *outbound)
{
	char *why=xs_mask_refusal(outbound,0);Json *fm;const char *side;struct JVec masks;size_t i;
	if(why)return why;
	fm=xj_obj(xj_obj(outbound,"streamSettings"),"finalmask");if(!fm)return NULL;
	side=in_list(xj_protocol(outbound),"wireguard|hysteria|hysteria2|tuic")||
		in_list(xs_network(xj_obj(outbound,"streamSettings")),"kcp|hysteria")||
		(!strcmp(xs_network(xj_obj(outbound,"streamSettings")),"xhttp")&&xhttp_h3(xj_obj(outbound,"streamSettings")))?"udp":"tcp";
	if(!strcmp(side,"udp")&&!hysteria_node(outbound)){
		struct UdpHop hop;
		if(xs_udp_hop_mask(xj_obj(outbound,"streamSettings"),&hop)&&*hop.remote_ports)
			return xdup("finalmask.udp mask \"udphop\" sends this node to the server ports in remotePorts alone, which no core does outside Hysteria, so without it the node dials a port Xray never does");
	}
	masks=xj_obj_list(fm,side);
	for(i=0;i<masks.n;i++){
		char *type=lower(xj_str(masks.v[i],"type"));
		if(!in_list(type,"fragment|noise|udphop")&&!mask_carried(outbound,side,masks.v[i]))
			return fmt("finalmask.%s mask \"%s\" rewrites the bytes for both ends, which only Xray does, so the node never connects without it",side,xj_str(masks.v[i],"type"));
	}
	return NULL;
}

/* SIP003 */
const char *sip_get(const struct Sip003 *o,const char *key){size_t i;for(i=0;i<o->n;i++)if(!strcmp(o->key[i],key))return o->value[i];return NULL;}
int sip_has(const struct Sip003 *o,const char *key){return sip_get(o,key)!=NULL;}
void sip_set(struct Sip003 *o,const char *key,const char *value)
{
	size_t i;for(i=0;i<o->n;i++)if(!strcmp(o->key[i],key)){o->value[i]=xdup(value);return;}
	{size_t kc=o->cap,vc=o->cap;o->key=vec_room(o->key,o->n,&kc,sizeof*o->key);o->value=vec_room(o->value,o->n,&vc,sizeof*o->value);o->cap=kc;o->key[o->n]=xdup(key);o->value[o->n]=xdup(value);o->n++;}
}
void sip_remove(struct Sip003 *o,const char *key)
{
	size_t i,j;for(i=0;i<o->n;){if(!strcmp(o->key[i],key)){for(j=i;j+1<o->n;j++){o->key[j]=o->key[j+1];o->value[j]=o->value[j+1];}o->n--;}else i++;}
}
int xs_sip003_options(const char *text,struct Sip003 *out)
{
	size_t i=0,n=strlen(text);memset(out,0,sizeof*out);
	while(i<n){
		struct Buf key={0,0,0},value={0,0,0};
		while(i<n&&text[i]!='='&&text[i]!=';'){
			if(text[i]=='\\'&&++i>=n)return 0;
			bputc(&key,text[i++]);
		}
		if(!key.n)return 0;
		if(i<n&&text[i]=='='){
			i++;
			while(i<n&&text[i]!=';'){
				if(text[i]=='\\'&&++i>=n)return 0;
				bputc(&value,text[i++]);
			}
		}else bputs(&value,"1");
		if(!sip_has(out,key.p))sip_set(out,key.p,value.p?value.p:"");
		i++;
	}
	return 1;
}
static char *sip_escape(const char *text,const char *special)
{
	struct Buf b={0,0,0};const char *p;for(p=text;*p;p++){if(*p=='\\'||strchr(special,*p))bputc(&b,'\\');bputc(&b,*p);}return b.p?b.p:xdup("");
}
char *sip_render(const char *name,const struct Sip003 *o)
{
	struct Buf b={0,0,0};size_t i;bputs(&b,name);bputc(&b,';');
	for(i=0;i<o->n;i++){
		char *key=sip_escape(o->key[i],"=;");
		if(i)bputc(&b,';');bputs(&b,key);
		if(*o->value[i]){bputc(&b,'=');bputs(&b,sip_escape(o->value[i],";"));}
	}
	return b.p;
}
static int go_atoi(const char *s,int64_t *v){return parse_i64(s,v);}
static char *plugin_refusal(const char *stated,const char *why){return fmt("the server's plugin \"%s\" %s, so the node never connects there",stated,why);}
struct ServerPlugin xs_server_plugin_of(const Json *server)
{
	struct ServerPlugin p;char *stated=xj_str(server,"plugin");Json *raw;size_t i;
	memset(&p,0,sizeof p);if(!*stated)return p;
	if(in_list(stated,"obfs-local|simple-obfs|obfs"))p.name=xdup("obfs-local");
	else if(!strcmp(stated,"v2ray-plugin"))p.name=xdup("v2ray-plugin");
	else{p.refusal=plugin_refusal(stated,"is neither obfs-local nor v2ray-plugin, the only plugins both cores run");return p;}
	raw=j_get(server,"plugin_opts");if(!raw||raw->t==J_NULL)raw=j_get(server,"pluginOpts");
	if(!raw||raw->t==J_NULL){}
	else if(raw->t==J_STR){if(!xs_sip003_options(raw->s,&p.options)){p.refusal=plugin_refusal(stated,fmt("takes options \"%s\" that do not read as SIP003",raw->s));p.name=NULL;return p;}}
	else if(raw->t==J_OBJ){
		for(i=0;i<raw->len;i++){
			Json *v=raw->v[i];if(v->t==J_NULL)continue;
			if(v->t==J_BOOL&&!v->b){if(strcmp(raw->k[i],"tls"))sip_set(&p.options,raw->k[i],"0");}
			else if(v->t==J_BOOL)sip_set(&p.options,raw->k[i],"1");
			else sip_set(&p.options,raw->k[i],j_to_string(v));
		}
	}else{p.refusal=plugin_refusal(stated,"takes options that are neither SIP003 text nor an object");p.name=NULL;return p;}
	if(!strcmp(stated,"obfs")){
		const char *mode=sip_get(&p.options,"mode"),*host=sip_get(&p.options,"host");
		if(mode){char *v=xdup(mode);sip_remove(&p.options,"mode");if(!sip_has(&p.options,"obfs"))sip_set(&p.options,"obfs",v);}
		if(host){char *v=xdup(host);sip_remove(&p.options,"host");if(!sip_has(&p.options,"obfs-host"))sip_set(&p.options,"obfs-host",v);}
	}
	if(!strcmp(p.name,"obfs-local")){
		const char *mode=sip_get(&p.options,"obfs");if(!mode)mode="http";
		if(strcmp(mode,"http")&&strcmp(mode,"tls")){p.refusal=plugin_refusal(stated,fmt("asks for obfs \"%s\", neither http nor tls",mode));p.name=NULL;return p;}
	}else{
		const char *mode=sip_get(&p.options,"mode");if(!mode)mode="websocket";
		const char *mux=sip_get(&p.options,"mux");int64_t number;
		if(strcmp(mode,"websocket")&&strcmp(mode,"quic")){p.refusal=plugin_refusal(stated,fmt("asks for mode \"%s\", neither websocket nor quic",mode));p.name=NULL;return p;}
		if(!strcmp(mode,"quic")&&!sip_has(&p.options,"tls")){p.refusal=plugin_refusal(stated,"runs quic without tls, which quic cannot do");p.name=NULL;return p;}
		if(!strcmp(mode,"websocket")&&mux&&!go_atoi(mux,&number)){p.refusal=plugin_refusal(stated,fmt("takes mux \"%s\", not a number",mux));p.name=NULL;return p;}
		if(sip_has(&p.options,"tls")&&sip_get(&p.options,"cert")){
			sip_remove(&p.options,"cert");sl_add(&p.notes,"the server's plugin names a cert file on the machine that wrote the configuration, so it was dropped");
		}
		if(sip_has(&p.options,"tls")&&sip_get(&p.options,"certRaw")){
			char *pem=fmt("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----",sip_get(&p.options,"certRaw"));
			Json *v=j_str(pem);
			if(!xc_readable_certificate(v)){sip_remove(&p.options,"certRaw");sl_add(&p.notes,"the server's plugin certRaw does not read as a certificate, so it was dropped");}
		}
	}
	sl_add(&p.notes,fmt("the server names the SIP003 plugin \"%s\", which Xray never reads; it was carried for the core",stated));
	p.present=1;return p;
}
char *xs_displaced_transport_note(const struct ServerPlugin *own,int transport_tls)
{
	return fmt("the server's own plugin \"%s\" takes the place of the ws transport%s under the outbound, so that was dropped",own->name,transport_tls?" over tls":"");
}
void xs_plugin_own_defaults(struct ServerPlugin *p)
{
	const char *key=!strcmp(p->name,"obfs-local")?"obfs-host":"host";
	if(!sip_has(&p->options,key))sip_set(&p->options,key,!strcmp(p->name,"obfs-local")?"cloudfront.net":"cloudfront.com");
}
void xs_plugin_for_link(struct ServerPlugin *p)
{
	struct Sip003 old,new={0};const char *key;size_t i;
	xs_plugin_own_defaults(p);key=!strcmp(p->name,"obfs-local")?"obfs":"mode";
	if(sip_has(&p->options,key))return;
	old=p->options;sip_set(&new,key,!strcmp(p->name,"obfs-local")?"http":"websocket");
	for(i=0;i<old.n;i++)sip_set(&new,old.key[i],old.value[i]);p->options=new;
}
int xs_plugin_mux_on(const struct ServerPlugin *p)
{
	const char *mux=sip_get(&p->options,"mux");int64_t n;if(!mux)return 1;return !go_atoi(mux,&n)||n!=0;
}
void xs_plugin_fill_host(struct ServerPlugin *p,const char *address)
{
	struct Sip003 old,new={0};size_t i;
	if(!p->present||sip_has(&p->options,"host"))return;
	old=p->options;sip_set(&new,"mode",sip_get(&old,"mode")?sip_get(&old,"mode"):"websocket");sip_set(&new,"host",xs_address_string(address));
	for(i=0;i<old.n;i++)if(!sip_has(&new,old.key[i]))sip_set(&new,old.key[i],old.value[i]);p->options=new;
}
char *xs_plugin_insecure_lost(const struct ServerPlugin *p)
{
	return p->present&&p->insecure?xdup("tlsSettings.allowInsecure has no place in the v2ray-plugin options here, so the plugin verifies the certificate"):NULL;
}
struct TransportForm xs_transport_form_of(const char *proto,const Json *stream)
{
	struct TransportForm form;const char *net,*sec;char *header;int masquerade;
	memset(&form,0,sizeof form);if(!stream)return form;
	net=xs_network(stream);sec=xs_security(stream);header=lower(xj_str(xj_obj(xs_tcp(stream),"header"),"type"));masquerade=*header&&strcmp(header,"none");
	if(!strcmp(net,"tcp")&&masquerade){form.refusal=fmt("%s over raw with an HTTP masquerade has no form in any core: the proxy type carries no transport, and a node written without the masquerade connects to nothing",proto);return form;}
	if(!strcmp(net,"tcp")&&!strcmp(sec,"none"))return form;
	if(!strcmp(net,"tcp")&&!strcmp(sec,"tls")){
		if(strcmp(proto,"shadowsocks"))return form;
		form.refusal=xdup("shadowsocks over TLS without WebSocket has no plugin form in any core");return form;
	}
	if(!strcmp(proto,"shadowsocks")&&!strcmp(net,"ws")&&in_list(sec,"none|tls")){
		Json *ws=xs_ws(stream),*tls=xs_tls(stream);char *host,*path;
		form.has_plugin=1;form.plugin.present=1;form.plugin.name=xdup("v2ray-plugin");sip_set(&form.plugin.options,"mode","websocket");
		host=xs_header_host(ws);host=cv_firstn(3,xj_str(ws,"host"),host,xj_str(tls,"serverName"));
		if(*host)sip_set(&form.plugin.options,"host",host);
		path=xj_str(ws,"path");if(*path)sip_set(&form.plugin.options,"path",path[0]=='/'?path:fmt("/%s",path));
		if(!strcmp(sec,"tls"))sip_set(&form.plugin.options,"tls","");
		form.plugin.insecure=!strcmp(sec,"tls")&&xj_bool(tls,"allowInsecure");return form;
	}
	form.refusal=fmt("%s over %s has no form in any core: the proxy type carries no transport, and a node written without one connects to nothing",proto,
		!strcmp(sec,"reality")?fmt("%s over REALITY",net):strcmp(sec,"none")?fmt("%s over %s",net,sec):net);
	return form;
}
#endif
