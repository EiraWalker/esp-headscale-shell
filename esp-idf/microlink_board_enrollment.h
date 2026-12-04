/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include "microlink.h"

/* The HTTPS controller last accepted the same machine/node keypair in NVS.
 * This is local evidence to permit an attempt, not proof of current validity. */
esp_err_t microlink_board_find_enrollment(const char *server);

typedef enum {
    ML_BOARD_AUTH_PENDING,
    ML_BOARD_AUTH_ENROLLED,
    ML_BOARD_AUTH_NOT_SAVED,
    ML_BOARD_AUTH_REJECTED,
    ML_BOARD_AUTH_EXPIRED,
} microlink_board_auth_t;

/* An enrolled/not-saved result means the coordinator no longer reads the
 * borrowed auth_key buffer. Rejected/expired are terminal for this instance. */
microlink_board_auth_t microlink_board_auth_state(const microlink_t *ml);
