# SPDX-License-Identifier: Apache-2.0
# Native board enrollment tracking for the pinned MicroLink sources.
set(_ml_board_enrollment_dir "${CMAKE_CURRENT_LIST_DIR}")

function(ml_enrollment_replace var needle replacement)
  string(FIND "${${var}}" "${needle}" found)
  if(found EQUAL -1)
    message(FATAL_ERROR "Pinned MicroLink enrollment patch anchor not found: ${needle}")
  endif()
  string(REPLACE "${needle}" "${replacement}" value "${${var}}")
  set(${var} "${value}" PARENT_SCOPE)
endfunction()

function(prepare_microlink_enrollment component build_dir coord_result)
  set(ml "${component}/src/microlink.c")
  set(internal "${component}/include/microlink_internal.h")
  file(SHA256 "${ml}" ml_digest)
  file(SHA256 "${internal}" internal_digest)
  if(NOT ml_digest STREQUAL "2bf3301d6e56e885cad21660cd4518f781363baaaf0e8305bd3d0102431ae2d6" OR
     NOT internal_digest STREQUAL "2cddd7614d40ff27d6a6b7d6404e3fc9aacac2262058760641b2bfe6d15f9e8f")
    message(FATAL_ERROR "MicroLink identity internals changed: revalidate enrollment tracking before building")
  endif()
  set(enrollment "${_ml_board_enrollment_dir}/microlink_board_enrollment.inc")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${ml}" "${internal}" "${enrollment}")
  file(READ "${ml}" ml_source)
  file(READ "${internal}" internal_source)
  file(READ "${enrollment}" enrollment_source)
  ml_enrollment_replace(internal_source "struct microlink_s {"
    "#include <stdatomic.h>\n\nstruct microlink_s {\n    atomic_int board_auth;")
  ml_enrollment_replace(ml_source "    ml->config = *config;"
    "    ml->config = *config;\n    atomic_init(&ml->board_auth, 0);")
  string(APPEND ml_source "\n${enrollment_source}")
  write_microlink_source("${build_dir}/microlink/src/microlink.c" "${ml_source}")
  write_microlink_source("${build_dir}/microlink/include/microlink_internal.h" "${internal_source}")
  configure_file("${_ml_board_enrollment_dir}/microlink_board_enrollment.h"
    "${build_dir}/microlink/include/microlink_board_enrollment.h" COPYONLY)

  set(coord_source "${${coord_result}}")
  set(h2_status [=[
/* Headscale's Go HTTP/2 server uses the HPACK static index for :status 200
 * as the first field. 5xx errors (including RegisterResponse.Error on a 503)
 * are retryable, not evidence that the controller rejected this identity. */
static bool board_register_http_ok(const uint8_t *p, size_t len, uint8_t flags) {
    if (flags & 0x08) {  /* PADDED */
        if (!len || *p >= len) return false;
        len -= (size_t)*p + 1;
        ++p;
    }
    if (flags & 0x20) {  /* PRIORITY */
        if (len < 5) return false;
        p += 5;
        len -= 5;
    }
    while (len && (*p & 0xe0) == 0x20) { /* HPACK dynamic-table size update */
        bool more = (*p & 0x1f) == 0x1f;
        ++p;
        --len;
        while (more && len) {
            more = (*p++ & 0x80) != 0;
            --len;
        }
    }
    return len && *p == 0x88; /* :status 200, static index 8 */
}

]=])
  ml_enrollment_replace(coord_source [=[#include "microlink_internal.h"]=]
    [=[#include "microlink_internal.h"
#include "microlink_board_enrollment.h"
void ml_board_report_auth(microlink_t *ml, microlink_board_auth_t result);
void ml_board_forget_enrollment(const microlink_t *ml);]=])
  ml_enrollment_replace(coord_source "static int do_register(microlink_t *ml, ml_noise_state_t *noise) {"
    "${h2_status}static int do_register(microlink_t *ml, ml_noise_state_t *noise) {")
  ml_enrollment_replace(coord_source "    /* Parse H2 frames from accumulated buffer */\n    bool got_end_stream = false;"
    "    /* Parse H2 frames from accumulated buffer */\n    bool got_headers = false, http_ok = false;")
  ml_enrollment_replace(coord_source "                if (f_flags & 0x01) got_end_stream = true;\n            }\n            if (f_type == 0x01 && (f_flags & 0x01)) got_end_stream = true;"
    [=[            }
            if (f_type == 0x01 && !got_headers) {
                got_headers = true;
                http_ok = board_register_http_ok(h2_resp + fpos, f_len, f_flags);
            }]=])
  ml_enrollment_replace(coord_source [=[    if (resp_total == 0) {
        ESP_LOGW(TAG, "No DATA frame in RegisterResponse");
        free(resp_buf);
        /* Not fatal - server may just return headers-only 200 */
        return 0;
    }]=] [=[    if (!got_register_end || resp_total == 0 || !http_ok) {
        ESP_LOGW(TAG, "Incomplete or non-OK RegisterResponse; retrying");
        free(resp_buf);
        return -1;
    }]=])
  set(raw_register_dump [=[    /* Hex dump first 32 bytes for debugging prefix issues */
    {
        int dump = json_data_len < 32 ? (int)json_data_len : 32;
        char hexbuf[97];
        for (int i = 0; i < dump; i++) {
            sprintf(hexbuf + i * 3, "%02x ", json_data[i]);
        }
        hexbuf[dump * 3] = '\0';
        ESP_LOGI(TAG, "RegisterResponse first %d bytes (hex): %s", dump, hexbuf);
    }

]=])
  ml_enrollment_replace(coord_source "${raw_register_dump}" "")
  ml_enrollment_replace(coord_source [=[        ESP_LOGW(TAG, "No '{' found in RegisterResponse data");
        free(resp_buf);
        return 0;]=] [=[        ESP_LOGW(TAG, "No JSON in RegisterResponse");
        free(resp_buf);
        return -1;]=])
  ml_enrollment_replace(coord_source [=[    cJSON *resp_json = cJSON_Parse(parse_start);
    if (!resp_json) {
        ESP_LOGW(TAG, "Failed to parse RegisterResponse JSON (len=%d)", (int)parse_len);
        ESP_LOGW(TAG, "First 100 chars: %.100s", parse_start);
        parse_start[parse_len] = saved;
        free(resp_buf);
        return 0;  /* Not fatal - we'll get peers in MapResponse */
    }]=] [=[    cJSON *resp_json = cJSON_ParseWithOpts(parse_start, NULL, true);
    if (!cJSON_IsObject(resp_json)) {
        ESP_LOGW(TAG, "Invalid RegisterResponse JSON");
        cJSON_Delete(resp_json);
        free(resp_buf);
        return -1;
    }]=])
  ml_enrollment_replace(coord_source [=[            ESP_LOGE(TAG, "RegisterResponse.Error: %s", err_j->valuestring);
            ESP_LOGE(TAG, "  Registration was refused by the control plane. "
                          "Check the auth_key is valid and not expired.");]=] [=[            ESP_LOGW(TAG, "The controller refused registration");
            ml_board_report_auth(ml, ML_BOARD_AUTH_REJECTED);]=])
  ml_enrollment_replace(coord_source [=[            cJSON_Delete(resp_json);
            ml_rotate_node_key(ml);]=] [=[            cJSON_Delete(resp_json);
            if (!ml->config.auth_key || !ml->config.auth_key[0]) {
                ml_board_report_auth(ml, ML_BOARD_AUTH_EXPIRED);
                return -1;
            }
            /* With a supplied key, rotate and try enrollment again. */
            ml_board_forget_enrollment(ml);
            ml_rotate_node_key(ml);]=])
  ml_enrollment_replace(coord_source [=[        if (url_j && cJSON_IsString(url_j) && url_j->valuestring && *url_j->valuestring) {
            ESP_LOGW(TAG, "RegisterResponse.AuthURL set - authorization is pending. "
                          "Approve this node at: %s", url_j->valuestring);
        }]=] [=[        cJSON *authorized = cJSON_GetObjectItem(resp_json, "MachineAuthorized");
        if ((cJSON_IsString(url_j) && url_j->valuestring && *url_j->valuestring) || cJSON_IsFalse(authorized)) {
            /* Board provisioning never follows interactive authorization URLs. */
            ml_board_report_auth(ml, ML_BOARD_AUTH_REJECTED);
            cJSON_Delete(resp_json);
            return -1;
        }
        if (!cJSON_IsTrue(authorized)) {
            cJSON_Delete(resp_json);
            return -1;
        }
        ml_board_report_auth(ml, ML_BOARD_AUTH_ENROLLED);]=])
  ml_enrollment_replace(coord_source [=[        ESP_LOGW(TAG, "Node key expired (%s) - a new one is saved, the instance has to be restarted",
                 expired_flag ? "Node.Expired" : "KeyExpiry reached by the control clock");
        ml_rotate_node_key(ml);
        ml->restart_requested = true;   /* once per instance: the new one registers with the new key */]=]
    [=[        ESP_LOGW(TAG, "Controller reported that the board's node key expired");
        ml_board_report_auth(ml, ML_BOARD_AUTH_EXPIRED);]=])
  ml_enrollment_replace(coord_source [=[        /* DERP reconnect is now handled by the DERP I/O task itself.
         * The I/O task checks ML_EVT_DERP_RECONNECT directly. */]=] [=[        const microlink_board_auth_t auth = microlink_board_auth_state(ml);
        if (auth == ML_BOARD_AUTH_REJECTED || auth == ML_BOARD_AUTH_EXPIRED) {
            ml_conn_close(ml);
            vTaskDelay(pdMS_TO_TICKS(100));
            continue; /* Board worker owns instance shutdown and replacement. */
        }

        /* DERP reconnect is now handled by the DERP I/O task itself.
         * The I/O task checks ML_EVT_DERP_RECONNECT directly. */]=])
  set(${coord_result} "${coord_source}" PARENT_SCOPE)
endfunction()
