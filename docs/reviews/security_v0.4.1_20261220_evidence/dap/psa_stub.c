/* link stubs: md.c PSA error helpers are never called in this config */
#include <stdlib.h>
int psa_status_to_mbedtls(int s, const void *t, unsigned long n, int f) { (void)s;(void)t;(void)n;(void)f; abort(); }
int psa_generic_status_to_mbedtls(int s) { (void)s; abort(); }
const int psa_to_md_errors[1] = {0};
