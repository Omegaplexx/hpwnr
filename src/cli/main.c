#include <stdio.h>
#include <string.h>
#include "version.h"
#include "hpwnr.h"
#include "msgs.h"

int hpwnr_dispatch(int argc, char **args)
{
	struct pargs p;
	int k, plain = argc >= 1 && !is_quoted_arg(args[0]);
	if (argc == 1 && plain) {
		if (is_word(args[0], W_HELP)) { print_help(); return 0; }
		if (is_word(args[0], W_VERSION)) { println(VERSION); return 0; }
	}
#ifndef HPWNR_NO_BRIDGE
	if (plain && is_word(args[0], W_BRIDGE)) return run_bridge(argc - 1, args + 1);
#endif
	if (argc == 0) {
#ifdef HPWNR_NO_HELP
		report(HPWNR_MSG_INFO, MSG_INTRO, "");
#else
		report(HPWNR_MSG_INFO, MSG_INTRO, launched_by_double_click() ? "" : MSG_HELP_HINT);
#endif
		return 0;
	}
	p = parse_all_args(argc, args);
	for (k = 0; k < p.notes.ninfo; k++) report(HPWNR_MSG_UNAVAILABLE, "%s", p.notes.info[k]);
	for (k = 0; k < p.notes.nerr; k++) report(HPWNR_MSG_ERROR, "%s", p.notes.err[k]);
	for (k = 0; k < p.notes.nwarn && !p.notes.nerr && !p.notes.ninfo; k++) report(HPWNR_MSG_WARNING, "%s", p.notes.warn[k]);
	{
		int rc = p.notes.nerr || p.notes.ninfo ? 1 : run_command(&p);
		notes_free(&p.notes);
		return rc;
	}
}

/* library build: -Dmain=hpwnr_main -fvisibility=hidden -DHPWNR_EXPORT export only the entry point */
#ifdef HPWNR_EXPORT
__attribute__((visibility("default")))
#endif
int main(int argc, char **argv)
{
	int code, c, dc = launched_by_double_click();
	threads_init();
	platform_init(&argc, &argv);
	code = hpwnr_dispatch(argc - 1, argv + 1);
	if (dc) {
		eprint(MSG_DOUBLE_CLICK);
		eprint(MSG_PRESS_ENTER);
		c = getchar();
		(void)c;
	}
	fflush(stdout);
	return code;
}
