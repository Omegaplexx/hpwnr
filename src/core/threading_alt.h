#ifndef HPWNR_THREADING_ALT_H
#define HPWNR_THREADING_ALT_H

/* mutex type of Mbed TLS (THREADING_ALT) */
typedef struct { void *p; } mbedtls_platform_mutex_t;
typedef struct { void *p; } mbedtls_platform_condition_variable_t;

#endif
