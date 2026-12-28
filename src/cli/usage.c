#include "hpwnr.h"
#include "version.h"
#include "msgs.h"

#ifdef HPWNR_NO_HELP
void print_help(void)
{
	println(MSG_HELP_NOT_IN_BUILD);
}
#else
#include "help.h"

void print_help(void)
{
	emit(stdout, help_txt, sizeof help_txt - 1);
}
#endif
