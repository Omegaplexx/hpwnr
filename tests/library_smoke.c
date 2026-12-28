/* Minimal consumer: also links when network and optional modules are omitted. */
#include <stdio.h>
#include <string.h>
#include "hpwnr_lib.h"

int main(void)
{
	hpwnr_result result;
	const char *args[] = {"v"};
	int ok;
	hpwnr_init();
	hpwnr_run(1, args, NULL, 0, NULL, &result);
	ok = result.code == 0 && result.out && hpwnr_version() &&
		result.out_len > 0 && strstr(result.out, hpwnr_version()) != NULL;
	hpwnr_free(&result);
	if (!ok) return 1;
	puts("library consumer: OK");
	return 0;
}
