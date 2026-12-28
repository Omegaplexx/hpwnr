#ifndef HPWNR_CONVERT_H
#define HPWNR_CONVERT_H
#include "hpwnr.h"

typedef struct { const char *p; size_t n; } Sv;
struct SvList { Sv *v; size_t n, cap; };

/* Diagnostics are kept outside the converted body and owned by the caller. */
struct CvDiagnostics { char **v; size_t n, cap; };
void cv_diag_add(struct CvDiagnostics *d, const char *text);
void cv_diag_free(struct CvDiagnostics *d);

Sv sv_mk(const char *p, size_t n);
Sv sv_trim(Sv s);
int sv_lead(Sv s, int c);
int sv_lead_brace(Sv s);
int sv_is_compact(Sv s);
int sv_is_json(Sv s);
int sv_next_line(Sv in, size_t *pos, Sv *line);
/* 1 and the decoded text if s is Base64 of text that looks like configs or links */
int sv_unbase64(Sv input, Sv *out);
Sv sv_unwrap(Sv input, int json_to_uri, int depth);
Sv sv_unwrap_ex(Sv input, int json_to_uri, int depth, int mihomo);

#ifndef HPWNR_NO_URI
void uri_emit(const Json *v, Sv fallback, struct SvList *res);
void uri_emit_ex(const Json *v, Sv fallback, struct SvList *res, int mihomo);
#endif
#ifndef HPWNR_NO_SINGBOX
Sv sb_convert_all(Sv input, int json_to_uri);
#endif
#ifndef HPWNR_NO_MIHOMO
Sv mh_convert_all(Sv input, int json_to_uri);
int mh_uri_keeps(const char *text);
#endif

#endif
