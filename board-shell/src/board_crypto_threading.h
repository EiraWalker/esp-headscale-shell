/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_CRYPTO_THREADING_H
#define BOARD_CRYPTO_THREADING_H

/* Use TF-PSA-Crypto's native mutex adapter, backed by Zephyr POSIX threads. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD

#endif