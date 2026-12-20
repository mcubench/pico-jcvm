/* Use the Pico SDK's Mbed TLS settings, but disable its optional AES-NI
 * module for the portable host emulator build. */
#include "mbedtls/mbedtls_config.h"
#undef MBEDTLS_AESNI_C
/* GP DAP only uses the PKCS#1 v1.5 verifier. */
#undef MBEDTLS_PKCS1_V21
#undef MBEDTLS_X509_RSASSA_PSS_SUPPORT
