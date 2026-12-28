/* Capture bounds and additive C API contracts, for static and shared builds. */
#include <stdio.h>
#include <string.h>
#include "hpwnr_lib.h"

int main(void)
{
	const char *args[] = {"https://example.com/subscription", "bridgelink", "stdout"};
	const char *warn[] = {"https://example.com/subscription", "bridgelink", "stdout", "stdout"};
	hpwnr_limits limits = {8, 128};
	hpwnr_result result;
	volatile int cancel = 0;
	int failures = 0;
	hpwnr_init();
	hpwnr_run_limited(3, args, NULL, 0, NULL, &limits, &result);
	failures += !(result.code != 0 && result.out_len == 8 && result.err_len <= 128 && strstr(result.err, "size limit"));
	hpwnr_free(&result);
	limits.output_bytes = 0; limits.diagnostic_bytes = 8;
	hpwnr_run_limited(4, warn, NULL, 0, NULL, &limits, &result);
	failures += !(result.code == 0 && result.out_len > 8 && result.err_len <= 8 && result.nmsgs == 0);
	hpwnr_free(&result);
	hpwnr_run(3, args, NULL, 0, NULL, &result);
	failures += !(result.code == 0 && result.out_len > 8 && result.err_len == 0);
	hpwnr_free(&result);
	failures += hpwnr_is_cancelled(&cancel) != 0;
	hpwnr_cancel(&cancel); failures += hpwnr_is_cancelled(&cancel) != 1;
	hpwnr_cancel_reset(&cancel); failures += hpwnr_is_cancelled(&cancel) != 0;
	failures += hpwnr_bridge_running() != 0;
	printf("library limits: %d failures\n", failures);
	return failures != 0;
}
