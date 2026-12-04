/* SPDX-License-Identifier: Apache-2.0 */
/* Appended to the pinned microlink.c; use its exact keys and X25519 implementation. */
#include "microlink_board_enrollment.h"

#define NVS_BOARD_ENROLLMENT "board_enroll_v1"

struct board_enrollment {
    char server[64];
    uint8_t machine[32], node[32];
};

static esp_err_t board_read_blob(nvs_handle_t nvs, const char *key, void *value, size_t size) {
    size_t len = size;
    const esp_err_t err = nvs_get_blob(nvs, key, value, &len);
    if (err == ESP_ERR_NVS_INVALID_LENGTH || err == ESP_ERR_NVS_TYPE_MISMATCH ||
        (err == ESP_OK && len != size)) return ESP_ERR_NVS_NOT_FOUND;
    return err;
}

static esp_err_t board_match_keypair(nvs_handle_t nvs, const char *priv_key, const char *pub_key,
                                    const uint8_t enrolled[32]) {
    uint8_t stored[32], secret[32], derived[32];
    esp_err_t err = board_read_blob(nvs, pub_key, stored, sizeof(stored));
    if (err != ESP_OK) return err;
    if (memcmp(stored, enrolled, sizeof(stored))) return ESP_ERR_NVS_NOT_FOUND;
    err = board_read_blob(nvs, priv_key, secret, sizeof(secret));
    if (err == ESP_OK) ml_x25519_base(derived, secret, 1);
    for (volatile uint8_t *p = secret; p < secret + sizeof(secret); ++p) *p = 0;
    if (err == ESP_OK && memcmp(derived, enrolled, sizeof(derived))) return ESP_ERR_NVS_NOT_FOUND;
    return err;
}

static esp_err_t board_match_keys(nvs_handle_t nvs, const struct board_enrollment *enrollment) {
    esp_err_t err = board_match_keypair(nvs, NVS_KEY_MACHINE_PRI, NVS_KEY_MACHINE_PUB, enrollment->machine);
    return err == ESP_OK ? board_match_keypair(nvs, NVS_KEY_WG_PRI, NVS_KEY_WG_PUB, enrollment->node) : err;
}

esp_err_t microlink_board_find_enrollment(const char *server) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err != ESP_OK) return err;
    struct board_enrollment saved;
    err = board_read_blob(nvs, NVS_BOARD_ENROLLMENT, &saved, sizeof(saved));
    if (err == ESP_OK) {
        err = strncmp(server, saved.server, sizeof(saved.server)) == 0 ?
              board_match_keys(nvs, &saved) : ESP_ERR_NVS_NOT_FOUND;
    }
    nvs_close(nvs);
    return err;
}

static esp_err_t board_update_enrollment(const microlink_t *ml, bool accepted) {
    const char *server = ml->config.ctrl_host;
    struct board_enrollment current = {0}, saved;
    if (!server || !*server || strlcpy(current.server, server, sizeof(current.server)) >= sizeof(current.server))
        return ESP_ERR_INVALID_ARG;
    memcpy(current.machine, ml->machine_public_key, sizeof(current.machine));
    memcpy(current.node, ml->wg_public_key, sizeof(current.node));

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;
    err = board_read_blob(nvs, NVS_BOARD_ENROLLMENT, &saved, sizeof(saved));
    if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) {
        const bool same = err == ESP_OK && memcmp(&current, &saved, sizeof(current)) == 0;
        if (accepted && !same) {
            /* Some upstream key-storage failures fall back to RAM. Never
             * claim that those keys will survive a new client or restart. */
            err = board_match_keys(nvs, &current);
            if (err == ESP_OK) err = nvs_set_blob(nvs, NVS_BOARD_ENROLLMENT, &current, sizeof(current));
            if (err == ESP_OK) err = nvs_commit(nvs);
        } else if (!accepted && same) {
            err = nvs_erase_key(nvs, NVS_BOARD_ENROLLMENT);
            if (err == ESP_OK) err = nvs_commit(nvs);
        } else {
            err = ESP_OK;
        }
    }
    nvs_close(nvs);
    return err;
}

microlink_board_auth_t microlink_board_auth_state(const microlink_t *ml) {
    return atomic_load_explicit(&ml->board_auth, memory_order_acquire);
}

void ml_board_forget_enrollment(const microlink_t *ml) {
    const esp_err_t err = board_update_enrollment(ml, false);
    if (err != ESP_OK) ESP_LOGW(TAG, "Could not clear board enrollment evidence: %s", esp_err_to_name(err));
}

/* Called only by the coordinator, after a complete RegisterResponse or an
 * expiry from the authenticated self-map. Do not touch the record on I/O errors. */
void ml_board_report_auth(microlink_t *ml, microlink_board_auth_t result) {
    const bool accepted = result == ML_BOARD_AUTH_ENROLLED;
    esp_err_t err = board_update_enrollment(ml, accepted);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not %s board enrollment evidence: %s", accepted ? "save" : "clear", esp_err_to_name(err));
    }
    if (accepted) {
        /* One-time PreAuthKeys are for enrollment, not ongoing reconnection. */
        ml->config.auth_key = NULL;
        if (err != ESP_OK) result = ML_BOARD_AUTH_NOT_SAVED;
    }
    atomic_store_explicit(&ml->board_auth, result, memory_order_release);
}
