#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "hpwnr.h"
#include "msgs.h"

/* The rules of the words, the same on the command line and in a bridge address (the README lists them); the texts are in msgs.h */

void note_warn(struct notes *n, char *text)
{
	n->warn = vec_room(n->warn, n->nwarn, &n->cwarn, sizeof *n->warn);
	n->warn[n->nwarn++] = text;
}

void note_err(struct notes *n, char *text)
{
	n->err = vec_room(n->err, n->nerr, &n->cerr, sizeof *n->err);
	n->err[n->nerr++] = text;
}

void note_info(struct notes *n, char *text)
{
	n->info = vec_room(n->info, n->ninfo, &n->cinfo, sizeof *n->info);
	n->info[n->ninfo++] = text;
}

void notes_free(struct notes *n)
{
	int i;
	if (!n) return;
	for (i = 0; i < n->nwarn; i++) xfree(n->warn[i]);
	for (i = 0; i < n->nerr; i++) xfree(n->err[i]);
	for (i = 0; i < n->ninfo; i++) xfree(n->info[i]);
	xfree(n->warn); xfree(n->err); xfree(n->info);
	memset(n, 0, sizeof *n);
}

/* a word as it is written in a message: a space or = before its value, shortened and without control characters */
static char *label(char style, const char *word, const char *val)
{
	char *v = log_text(val, strlen(val), 60), *r = fmt(style == '=' ? "%s=%s" : "%s %s", word, v);
	xfree(v);
	return r;
}

static char *label_header(char style, const char *name, const char *val)
{
	char *nm = log_text(name, strlen(name), 60), *v = log_text(val, strlen(val), 60);
	char *r = fmt(style == '=' ? "h=%s:%s" : "header %s %s", nm, v);
	xfree(nm);
	xfree(v);
	return r;
}

static void conflict_texts(struct notes *n, char *a, char *b)
{
	note_err(n, fmt(MSG_CONFLICT, a, b));
	xfree(a);
	xfree(b);
}

void rule_conflict(struct notes *n, const char *a, const char *b) { note_err(n, fmt(MSG_CONFLICT, a, b)); }
void rule_twice(struct notes *n, const char *what) { note_warn(n, fmt(MSG_TWICE, what)); }
void rule_no_effect(struct notes *n, const char *what, const char *with) { note_warn(n, fmt(MSG_NO_EFFECT, what, with)); }

void rule_unknown(struct notes *n, const char *word)
{
	char *w = log_text(word, strlen(word), 60);
	note_err(n, fmt(MSG_UNKNOWN, w));
	xfree(w);
}

void rule_needs_value(struct notes *n, const char *word, int state)
{
	(void)state;
	note_err(n, fmt(MSG_NEEDS_VALUE, word));
}

void rule_needs_pair(struct notes *n, const char *word) { note_err(n, fmt(MSG_NEEDS_PAIR, word)); }

/* A word with a value: the first value stays, the same again is a repeat, another one a contradiction.
	word is as typed (hwid or x-hwid); style ' ' or '=' is how the value follows it in the messages. */
void rule_value(struct notes *n, struct slot *s, const char *word, const char *val, int state, char style)
{
	char *b, *a;
	if (state != VAL_GIVEN) { rule_needs_value(n, word, state); return; }
	if (!s->val) { s->word = word; s->val = val; return; }
	a = label(style, s->word, s->val);
	b = label(style, word, val);
	if (!strcmp(s->val, val)) { rule_twice(n, b); xfree(a); xfree(b); }
	else conflict_texts(n, a, b);
}

/* A header: the same name (in any case) with the same value is a repeat, with another value a contradiction. 1 if added. */
int rule_header(struct notes *n, struct hlist *h, const char *name, const char *val, char style)
{
	int k;
	for (k = 0; k < h->n; k++) {
		char *a, *b;
		if (strcasecmp(h->name[k], name)) continue;
		a = label_header(style, h->name[k], h->val[k]);
		b = label_header(style, name, val);
		if (!strcmp(h->val[k], val)) { rule_twice(n, b); xfree(a); xfree(b); }
		else conflict_texts(n, a, b);
		return 0;
	}
	h->name[h->n] = name;
	h->val[h->n++] = val;
	return 1;
}

/* a word that is not in this build */
void rule_missing(struct notes *n, const char *word) { note_info(n, fmt(MSG_NOT_INCLUDED, word)); }
