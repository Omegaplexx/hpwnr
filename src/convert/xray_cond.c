#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include "xray.h"

/* XrayConditions.kt: routing values and core-loadability checks. */

struct XName xc_name(const char *raw)
{
	struct XName n;char *entry=trim(raw),*value=NULL;
	n.kind=XN_UNUSABLE;n.value=xdup("");
	if(!*entry||entry[0]=='!')return n;
	if(!strncmp(entry,"full:",5)){n.kind=XN_EXACT;value=trim(entry+5);}
	else if(!strncmp(entry,"domain:",7)){n.kind=XN_SUFFIX;value=trim(entry+7);}
	else if(!strncmp(entry,"keyword:",8)){n.kind=XN_KEYWORD;value=trim(entry+8);}
	else if(!strncmp(entry,"geosite:",8)){n.kind=XN_GEOSITE;value=trim(entry+8);}
	else if(!strncmp(entry,"regexp:",7)){value=trim(entry+7);if(xc_usable_regex(value)){n.kind=XN_PATTERN;n.value=value;return n;}return n;}
	else if(!strncmp(entry,"ext:",4)||!strncmp(entry,"ext-domain:",11)||!strncmp(entry,"ext-site:",9)){n.kind=XN_EXTERNAL;return n;}
	else{n.kind=XN_KEYWORD;n.value=entry;return n;}
	if(!*value){n.kind=XN_UNUSABLE;return n;}n.value=value;return n;
}
struct XAddress xc_address(const char *raw)
{
	struct XAddress a;char *entry=trim(raw),*code,*cidr;int reverse=0;
	a.kind=XA_UNUSABLE;a.value=xdup("");if(!*entry)return a;
	while(*entry=='!'){entry++;reverse=!reverse;}
	if(!strncmp(entry,"geoip:",6)){
		code=entry+6;while(*code=='!'){code++;reverse=!reverse;}
		entry=fmt("geoip:%s%s",reverse?"!":"",code);reverse=0;
	}
	if(reverse)return a;
	if(!strcmp(entry,"geoip:private")){a.kind=XA_PRIVATE;return a;}
	if(!strcmp(entry,"geoip:!private")){a.kind=XA_NOT_PRIVATE;return a;}
	if(!strncmp(entry,"geoip:!",7)){code=trim(entry+7);if(*code){a.kind=XA_NOT_COUNTRY;a.value=code;}return a;}
	if(!strncmp(entry,"geoip:",6)){code=trim(entry+6);if(*code){a.kind=XA_COUNTRY;a.value=code;}return a;}
	if(!strncmp(entry,"ext:",4)||!strncmp(entry,"ext-ip:",7)){a.kind=XA_EXTERNAL;return a;}
	cidr=xc_normalized_cidr(entry);if(cidr){a.kind=XA_CIDR;a.value=cidr;}return a;
}
static void port_range(struct PortRanges *r,int lo,int hi)
{
	size_t lc=r->cap,hc=r->cap;r->lo=vec_room(r->lo,r->n,&lc,sizeof*r->lo);r->hi=vec_room(r->hi,r->n,&hc,sizeof*r->hi);r->cap=lc;r->lo[r->n]=lo;r->hi[r->n]=hi;r->n++;
}
struct RulePorts xc_rule_ports(const Json *value)
{
	struct RulePorts out;struct StrList items={0,0,0};size_t i;
	memset(&out,0,sizeof out);
	if(!value||value->t==J_NULL)return out;
	if(value->t==J_ARR)for(i=0;i<value->len;i++)sl_add(&items,j_to_string(value->v[i]));else sl_add(&items,j_to_string(value));
	for(i=0;i<items.n;i++){
		char *p=items.v[i];
		for(;;){
			char *comma=strchr(p,','),*tok=trim(comma?xdupn(p,(size_t)(comma-p)):p);
			if(*tok){
				char *dash=strchr(tok,'-'),*second=dash?strchr(dash+1,'-'):NULL;
				int64_t lo,hi;
				if(!dash&&parse_i64(tok,&lo)&&lo>=0&&lo<=65535)il_add(&out.singles,(int)lo);
				else if(dash&&!second){char *a=trim(xdupn(tok,(size_t)(dash-tok))),*b=trim(dash+1);
					if(parse_i64(a,&lo)&&parse_i64(b,&hi)&&lo>=0&&hi>=0&&lo<=65535&&hi<=65535&&lo<=hi)port_range(&out.ranges,(int)lo,(int)hi);else sl_add(&out.dropped,tok);
				}else sl_add(&out.dropped,tok);
			}
			if(!comma)break;p=comma+1;
		}
	}
	return out;
}
char *xc_normalized_cidr(const char *raw)
{
	char *value=trim(raw),*slash=strrchr(value,'/'),*addr=slash?xdupn(value,(size_t)(slash-value)):value;
	const char *mask=slash?slash+1:NULL;int ipv6=strchr(addr,':')!=NULL,max=ipv6?128:32;int64_t bits;size_t i;
	if(ipv6){int colons=0;for(i=0;addr[i];i++){unsigned char c=addr[i];if(!isalnum_(c)&&c!=':'&&c!='.')return NULL;if(c==':')colons++;}if(!strstr(addr,"::")&&colons!=7)return NULL;}
	else{struct StrList parts={0,0,0};const char*p=addr,*e;do{e=strchr(p,'.');sl_add(&parts,e?xdupn(p,(size_t)(e-p)):p);p=e?e+1:NULL;}while(p);
		if(parts.n!=4)return NULL;for(i=0;i<4;i++){char*part=parts.v[i];const char*q;long v;if(!*part||strlen(part)>3)return NULL;for(q=part;*q;q++)if(!isdig((unsigned char)*q))return NULL;v=strtol(part,NULL,10);if(v>255)return NULL;}}
	if(!mask)return fmt("%s/%d",addr,max);if(!parse_i64(mask,&bits)||bits<0||bits>max)return NULL;return fmt("%s/%lld",addr,(long long)bits);
}
static int escaped(const char *s,size_t at){size_t n=0;while(at>n&&s[at-n-1]=='\\')n++;return(n&1)!=0;}
int xc_usable_regex(const char *raw)
{
	size_t i,n=strlen(raw);int parens=0,brackets=0,brace=0,prev_atom=0;
	if(!n)return 0;
	for(i=0;i<n;i++){
		char c=raw[i];
		if(c=='\\'){
			char d;
			if(escaped(raw,i)) {prev_atom=1;continue;}
			if(++i>=n)return 0;d=raw[i];
			if((d>='1'&&d<='9')||d=='G'||d=='Z')return 0;
			if(d=='k'&&i+1<n&&raw[i+1]=='<')return 0;
			if(d=='Q'){const char *e=strstr(raw+i+1,"\\E");if(!e)return 0;i=(size_t)(e-raw)+1;prev_atom=1;continue;}
			prev_atom=1;continue;
		}
		if(brackets){if(c==']')brackets=0;continue;}
		if(c=='['){brackets=1;prev_atom=0;continue;}
		if(c=='('){
			if(i+1<n&&raw[i+1]=='?'){
				char d=i+2<n?raw[i+2]:0;
				if(d=='='||d=='!'||d=='>'||d=='(')return 0;
				if(d=='<'&&i+3<n&&(raw[i+3]=='='||raw[i+3]=='!'))return 0;
			}
			parens++;prev_atom=0;continue;
		}
		if(c==')'){if(!parens)return 0;parens--;prev_atom=1;continue;}
		if(c=='{'){brace++;prev_atom=0;continue;}if(c=='}'){if(brace)brace--;prev_atom=1;}
		if(c=='?'&&i>0&&raw[i-1]=='(')continue;
		if((c=='*'||c=='+'||c=='?'||c=='}')&&i+1<n&&raw[i+1]=='+'&&(i+2>=n||(raw[i+2]!='?'&&raw[i+2]!='*'&&raw[i+2]!='+')))return 0;
		if(c=='*'||c=='+'||c=='?'){if(!prev_atom)return 0;prev_atom=0;continue;}
		if(c=='|'){prev_atom=0;continue;}
		prev_atom=1;
	}
	return !parens&&!brackets&&!brace;
}
int xc_usable_short_id(const char *v){size_t n=strlen(v),i;if(!n)return 1;if(n>16||(n&1))return 0;for(i=0;i<n;i++)if(hexv((unsigned char)v[i])<0)return 0;return 1;}
int xc_usable_reality_key(const char *v){size_t i;if(strlen(v)!=43)return 0;for(i=0;i<43;i++){unsigned char c=v[i];if(!isalnum_(c)&&c!='-'&&c!='_')return 0;}return 1;}
char *xc_pem_text(const Json *value)
{
	struct Buf b={0,0,0};size_t i;if(!value)return NULL;
	if(value->t==J_STR)return xdup(value->s);
	if(value->t!=J_ARR)return NULL;
	/* JSONArray.optString(i) is scalar coercion here. */
	for(i=0;i<value->len;i++){if(i)bputc(&b,'\n');bputs(&b,xj_scalar(value->v[i]));}
	return b.p?b.p:xdup("");
}
const char XC_ISSUE_CERTIFICATE_NOTE[] = "tlsSettings.certificates with usage \"issue\" signs other certificates, which is a server's job, so it was dropped";
unsigned char *xc_wireguard_key_bytes(const char *v,size_t *outn)
{
	unsigned char *out;char *text;size_t n=strlen(v);
	*outn=0;if(n==64){out=cv_from_hex(v,outn);if(out)return out;}
	text=xdup(v);if(n&&text[n-1]=='=')text[--n]=0;
	if(!*text)return NULL;for(n=0;text[n];n++)if(text[n]==' '||text[n]=='\t'||text[n]=='\r'||text[n]=='\n')return NULL;
	out=cv_b64_decode(text,!strchr(text,'+')&&!strchr(text,'/'),0,outn);
	if(!out||*outn!=32)return NULL;return out;
}
char *xc_canonical_wireguard_key(const char *v){size_t n;unsigned char*b=xc_wireguard_key_bytes(v,&n);return b?cv_b64_encode_std(b,n):xdup(v);}
char *xc_wg_key_refusal(const Json *settings)
{
	const char *secret=j_opt_str(settings,"secretKey","");Json *peers;size_t i;size_t n;
	if(!xc_wireguard_key_bytes(secret,&n))return xdup("the wireguard secretKey is not a key of 32 bytes in hex or base64, so the node never worked");
	peers=j_opt_arr(settings,"peers");if(!peers)return NULL;
	for(i=0;i<peers->len;i++){Json*p=j_arr_obj(peers,i);size_t f;static const char*const fields[]={"publicKey","preSharedKey"};if(!p)continue;for(f=0;f<2;f++){const char*k=j_opt_str(p,fields[f],"");if(*k&&!xc_wireguard_key_bytes(k,&n))return fmt("a WireGuard peer's %s is not a key of 32 bytes in hex or base64, so the node never worked",fields[f]);}}
	return NULL;
}
static int host_port(const Json *endpoint)
{
	struct CvHostPort hp;if(!endpoint||endpoint->t!=J_STR)return 0;hp=cv_split_host_port(endpoint->s);return hp.has_port&&hp.port<=65535;
}
char *xc_wg_peer_problem(const Json *peer)
{
	static const char*const fields[]={"publicKey","preSharedKey"};size_t i,n;Json*endpoint;
	for(i=0;i<2;i++){const char*k=j_opt_str(peer,fields[i],"");if(*k&&!xc_wireguard_key_bytes(k,&n))return fmt("its %s is not a key of 32 bytes",fields[i]);}
	if(!*j_opt_str(peer,"publicKey",""))return xdup("it has no publicKey");
	endpoint=j_get(peer,"endpoint");if(!endpoint||endpoint->t==J_NULL||(endpoint->t==J_STR&&!*endpoint->s))return xdup("it has no endpoint");
	if(!host_port(endpoint))return fmt("its endpoint \"%s\" is not host:port",j_to_string(endpoint));return NULL;
}
struct JVec xc_wg_usable_peers(const Json *settings)
{
	struct JVec all=xj_obj_list(settings,"peers"),out={0,0,0};size_t i;for(i=0;i<all.n;i++)if(!xc_wg_peer_problem(all.v[i]))VPUSH(&out,all.v[i]);return out;
}
char *xc_wg_peer_trouble(const Json *settings)
{
	char *why=xc_wg_key_refusal(settings);Json*peers;size_t i;if(why)return why;peers=j_opt_arr(settings,"peers");if(!peers)return NULL;
	for(i=0;i<peers->len;i++){
		Json*p=j_arr_obj(peers,i),*endpoint;const char*pub=p?j_opt_str(p,"publicKey",""):"";
		if(!*pub)return xdup("a WireGuard peer has no publicKey, so the tunnel has no one to reach");
		endpoint=j_get(p,"endpoint");if(!endpoint||endpoint->t==J_NULL||(endpoint->t==J_STR&&!*endpoint->s))return xdup("a WireGuard peer has no endpoint, which Xray refuses, so the node never worked");
		if(!host_port(endpoint))return fmt("a WireGuard peer's endpoint \"%s\" is not host:port, which fails Xray's whole tunnel, so the node never worked",j_to_string(endpoint));
	}return NULL;
}
char *xc_wg_refusal(const Json *settings)
{
	Json*peers;size_t n;if(!settings||!*j_opt_str(settings,"secretKey",""))return xdup("the wireguard outbound has no secretKey, which Xray refuses, so the node never worked");
	if(!xc_wireguard_key_bytes(j_opt_str(settings,"secretKey",""),&n))return xc_wg_key_refusal(settings);
	peers=j_opt_arr(settings,"peers");if(!peers||!peers->len)return xdup("the wireguard outbound has no peer, so the tunnel has no one to reach");
	if(xc_wg_usable_peers(settings).n)return NULL;return xc_wg_peer_trouble(settings);
}
struct StrList xc_wg_dropped_peer_notes(const Json *settings)
{
	struct StrList out={0,0,0};Json*peers=j_opt_arr(settings,"peers");size_t i;if(!peers||!xc_wg_usable_peers(settings).n)return out;
	for(i=0;i<peers->len;i++){
		Json*p=j_arr_obj(peers,i);char*problem=p?xc_wg_peer_problem(p):xdup("it is not an object");struct StrList routed;char*joined;
		if(!problem)continue;routed=p?xj_str_list(p,"allowedIPs"):(struct StrList){0,0,0};if(!routed.n){sl_add(&routed,"0.0.0.0/0");sl_add(&routed,"::/0");}joined=sl_join(&routed,", ");
		sl_add(&out,fmt("WireGuard peer %llu was dropped because %s, over which Xray refuses the whole tunnel; the node keeps its other peers, and %s reaches none unless one of theirs covers it",(unsigned long long)(i+1),problem,joined));
	}return out;
}
int xc_fake_ip_pool_bits(const char *pool,int ipv6)
{
	const char*slash=strchr(pool,'/'),*bits=slash?slash+1:"";char*addr=slash?xdupn(pool,(size_t)(slash-pool)):xdup("");int64_t n;size_t i;
	if(!*bits||strlen(bits)>3||(strlen(bits)>1&&bits[0]=='0'))return-1;for(i=0;bits[i];i++)if(!isdig((unsigned char)bits[i]))return-1;
	if(!parse_i64(bits,&n)||n<0||n>(ipv6?128:32))return-1;if(ipv6){if(strchr(addr,'%')||!cv_parse_inet6(addr))return-1;}else if(!cv_parse_inet4(addr))return-1;return(int)n;
}
char *xc_fake_ip_pool_dropped_note(const char *pool){return fmt("fakedns ipPool \"%s\" is no fake-IP range the core takes, so it was dropped",pool);}
char *xc_wg_interface_prefix(const Json *entry)
{
	char*text,*ip,*slash;int width;int64_t bits;if(!entry||entry->t!=J_STR)return NULL;text=trim(entry->s);if(!*text)return NULL;
	slash=strchr(text,'/');ip=slash?xdupn(text,(size_t)(slash-text)):text;if(strchr(ip,'%')||!cv_is_ip_literal(ip))return NULL;width=cv_parse_inet4(ip)?32:128;
	if(slash){if(!parse_i64(slash+1,&bits))return NULL;}else bits=width;if(bits<0||bits>width)return NULL;return fmt("%s/%lld",ip,(long long)bits);
}
char *xc_wg_address_dropped_note(const Json *entry){return fmt("wireguard address \"%s\" is no interface address (an IP, with or without its length), so it was dropped",entry?j_to_string(entry):"null");}
int xc_usable_uuid(const char *v)
{
	static const int lengths[]={8,4,4,4,12};const char*p=v;size_t part,i;for(part=0;part<5;part++){for(i=0;i<(size_t)lengths[part];i++){if(hexv((unsigned char)p[i])<0)return 0;}p+=lengths[part];if(part<4){if(*p!='-')return 0;p++;}}return!*p;
}
int xc_usable_2022_key(const char *method,const char *key)
{
	int want;size_t expected;char*trimmed,*p;if(strncmp(method,"2022-blake3",11))return 1;want=strstr(method,"aes-128")?16:32;expected=((want+2)/3)*4;trimmed=trim(key);p=trimmed;
	if(!*p)return 0;for(;;){char*colon=strchr(p,':');size_t n=colon?(size_t)(colon-p):strlen(p),i;if(n!=expected)return 0;for(i=0;i<n;i++){unsigned char c=p[i];if(!isalnum_(c)&&c!='+'&&c!='/'&&c!='='&&c!='-'&&c!='_')return 0;}if(!colon)break;p=colon+1;if(!*p)return 0;}return 1;
}
char *xc_ss2022_key_refusal(const char *method,const char *key){return xc_usable_2022_key(method,key)?NULL:fmt("the %s key is not the length that method needs (16 bytes for aes-128, 32 otherwise); both cores refuse the whole document over it, so the node was dropped",method);}
int xc_condition_stated(const char *field,const Json *value){if(!value||value->t==J_NULL)return 0;if(!strcmp(field,"localPort")||!strcmp(field,"vlessRoute"))return 1;if(value->t==J_ARR)return value->len>0;return 1;}
int xc_webhook_stated(const Json *rule){Json*v=j_get(j_opt_obj(rule,"webhook"),"url");return v&&v->t==J_STR&&*v->s;}
#endif
